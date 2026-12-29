# SPDX-License-Identifier: BSD-3-Clause
"""User-scoped pinned installation primitives for Dispatch Core.

No service is changed by importing this module. Callers must verify supervisor
retirement and journal quiescence before switching an installation.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import zipfile
from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .fields import pairs, strings
from .wheels import verify_wheel as verify_wheel
from .wheels import wheel_requirements


@dataclass(frozen=True)
class Layout:
    data: Path
    config: Path
    state: Path
    service: Path


def _xdg(home: Path, overrides: dict[str, str], key: str, default: str) -> Path:
    value = overrides.get(key)
    if value is None:
        return home / default
    path = Path(value)
    if (
        not path.is_absolute()
        or ".." in path.parts
        or path.resolve(strict=True) != path
    ):
        raise ValueError("unsafe XDG override")
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o022
    ):
        raise ValueError("unsafe XDG override")
    return path


def layout(home: Path, platform: str, *, xdg: dict[str, str] | None = None) -> Layout:
    """Select user paths; unsupported or untrusted overrides fail closed."""
    if not home.is_absolute() or home.resolve(strict=True) != home:
        raise ValueError("home must be absolute and unlinked")
    if platform == "darwin":
        base = home / "Library/Application Support/dispatch-core"
        return Layout(
            base, base / "config", base / "state", home / "Library/LaunchAgents"
        )
    if platform == "linux":
        values = {} if xdg is None else xdg
        data = _xdg(home, values, "XDG_DATA_HOME", ".local/share") / "dispatch-core"
        config = _xdg(home, values, "XDG_CONFIG_HOME", ".config") / "dispatch-core"
        state = _xdg(home, values, "XDG_STATE_HOME", ".local/state") / "dispatch-core"
        return Layout(data, config, state, state / "service")
    raise ValueError("unsupported platform")


def private_directory(path: Path, home: Path) -> None:
    """Create owner-controlled directories without following symlink components."""
    if not path.is_relative_to(home) or home.resolve(strict=True) != home:
        raise ValueError("directory outside trusted home")
    current = home
    for part in path.relative_to(home).parts:
        current /= part
        try:
            current.mkdir(mode=0o700)
        except FileExistsError:
            pass
        info = current.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o022
        ):
            raise ValueError("unsafe user directory")


def private_json(path: Path) -> dict[str, object]:
    import json

    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
        or info.st_size > 1_048_576
        or path.resolve(strict=True) != path
    ):
        raise ValueError("unsafe service configuration")

    with path.open("rb") as stream:
        data = stream.read(1_048_577)
    if len(data) != info.st_size:
        raise ValueError("service configuration changed")
    after = path.lstat()
    if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise ValueError("service configuration changed")
    value = json.loads(data, object_pairs_hook=pairs)
    if not isinstance(value, dict):
        raise TypeError("invalid service configuration")
    return cast(dict[str, object], value)


def _journal_path(value: object) -> Path:
    if not isinstance(value, str):
        raise TypeError("invalid journal path")
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("journal path is missing or linked")
    return path


def journal_paths(config: Path) -> tuple[Path, ...]:
    """Locate every referenced worker and receiver journal without reading secrets."""
    result: set[Path] = set()

    from .cli import worker_journal

    for name in ("worker.json", "receive.json"):
        path = config / name
        if not path.exists() and not path.is_symlink():
            continue
        if name == "worker.json":
            result.add(_journal_path(str(worker_journal(path))))
            continue
        result.update(_intake_journals(path))
    headless = config / "headless.json"
    if headless.exists() or headless.is_symlink():
        root = private_json(headless).get("root")
        if not isinstance(root, str):
            raise ValueError("invalid headless journal root")
        result.add(_journal_path(str(Path(root) / "dispatch.sqlite")))
    return tuple(sorted(result))


def _intake_journals(path: Path) -> set[Path]:
    from .cli import worker_journal

    result: set[Path] = set()
    value = private_json(path)
    if value.get("schema") != "dispatch-intake-v1" or not isinstance(
        value.get("rules"), list
    ):
        raise ValueError("invalid receiver configuration")
    for item in cast(list[object], value["rules"]):
        if not isinstance(item, dict):
            raise TypeError("expected a receiver rule")
        row = cast(dict[str, object], item)
        if row.get("kind") not in (
            "routes",
            "pull",
            "completion",
            "replay",
            "enqueue",
        ):
            raise ValueError("unsupported receiver rule")
        if row["kind"] != "enqueue":
            result.add(_journal_path(row.get("journal")))
        elif "journal" in row:
            result.add(_journal_path(row["journal"]))
        if row["kind"] == "enqueue":
            target = row.get("config")
            if not isinstance(target, str):
                raise ValueError("missing target configuration")
            result.add(_journal_path(str(worker_journal(Path(target)))))
    return result


def _check_work(db: object) -> None:
    connection = cast(sqlite3.Connection, db)
    phases = {row[0] for row in connection.execute("SELECT DISTINCT phase FROM work")}
    if "expired" in phases:
        # The worker owns authentication and retirement. The installer only
        # accepts its completed transition, never a bare expired lease.
        invalid = connection.execute(
            """SELECT 1 FROM work w LEFT JOIN worker_jobs j ON w.id=j.id
            WHERE w.phase='expired' AND (j.id IS NULL OR w.generation IS NOT j.nonce
            OR j.output IS NOT NULL OR w.evidence IS NULL OR w.evidence NOT GLOB 'broker-expiry-v1:*'
            OR substr(w.evidence,18) GLOB '*[^a-f0-9]*'
            OR length(substr(w.evidence,18)) NOT BETWEEN 76 AND 32768
            OR length(substr(w.evidence,18)) % 2 != 0) LIMIT 1"""
        ).fetchone()
        if invalid:
            raise ValueError("missing broker expiry acknowledgement")
    if phases - {"queued", "waiting", "qualified", "failed", "expired"}:
        raise ValueError("journal has active or uncertain work")
    table = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='notifications'"
    ).fetchone()
    if table:
        states = {
            row[0]
            for row in connection.execute("SELECT DISTINCT state FROM notifications")
        }
        if states - {"pending", "consumed"}:
            raise ValueError("journal has an uncertain notification")


@contextmanager
def held_journals(paths: tuple[Path, ...]) -> Generator[tuple[sqlite3.Connection, ...]]:
    """Hold all known journals in canonical order through a stopped-service switch."""
    if paths != tuple(sorted(set(paths))):
        raise ValueError("journal paths must be unique and canonical")
    with ExitStack() as stack:
        connections: list[sqlite3.Connection] = []
        for path in paths:
            info = path.lstat()
            parent = path.parent.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or not stat.S_ISDIR(parent.st_mode)
                or parent.st_uid != os.getuid()
                or parent.st_mode & 0o077
                or path.resolve(strict=True) != path
            ):
                raise ValueError("unsafe journal")
            db = sqlite3.connect(
                path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=5
            )
            stack.callback(db.close)
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("BEGIN IMMEDIATE")
            stack.callback(db.rollback)
            connections.append(db)
            _check_work(db)
        yield tuple(connections)


def _supervise(argv: list[str], *, home: Path) -> tuple[int, bytes]:
    """Run a fixed local tool with bounded capture and verified group retirement."""
    import tempfile

    from verified_tooling.process.process_group import run_group

    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "LANG": "C",
        "LC_ALL": "C",
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_NO_INDEX": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:

        def check() -> None:
            if (
                os.fstat(output.fileno()).st_size > 1_048_576
                or os.fstat(errors.fileno()).st_size > 1_048_576
            ):
                raise ValueError("installer output exceeds limit")

        status = run_group(
            argv,
            env=env,
            timeout=180,
            check=check,
            stdout=output.fileno(),
            stderr=errors.fileno(),
        )
        check()
        if status and "pip" in argv and "--python" in argv:
            errors.seek(0)
            detail = errors.read(1_048_577)
            if b"No module named pip" in detail:
                raise ValueError("bootstrap interpreter lacks pip")
            if b"no such option: --python" in detail:
                raise ValueError("bootstrap pip lacks --python support")
            if b"not a supported wheel" in detail:
                raise ValueError("wheel incompatible with interpreter")
            raise ValueError(
                f"offline wheel installation failed ({status}); stderr sha256={hashlib.sha256(detail).hexdigest()}"
            )
        output.seek(0)
        return status, output.read(1_048_577)


def run_tool(argv: list[str], *, home: Path) -> bytes:
    status, result = _supervise(argv, home=home)
    if status != 0:
        raise ValueError(f"installer tool failed: {status}")
    return result


def _verify_installed(
    python: Path, wheel: Path, tooling_wheel: Path, *, home: Path
) -> None:
    """Require both distributions, their exact metadata and all package bytes."""
    import json

    probe = (
        "import importlib.metadata as m,json,pathlib,dispatch_core,verified_tooling.process; "
        f"assert m.distribution('dispatch-core').requires == {wheel_requirements(tooling=False)!r}; "
        f"assert m.distribution('verified-tooling').requires == {wheel_requirements(tooling=True)!r}; "
        "print(json.dumps([str(pathlib.Path(dispatch_core.__file__).resolve().parent),str(pathlib.Path(verified_tooling.__file__).resolve().parent)]))"
    )
    locations = strings(
        json.loads(run_tool([str(python), "-I", "-B", "-c", probe], home=home))
    )
    if len(locations) != 2:
        raise ValueError("invalid installed package locations")
    for archive_path, package, raw_location in zip(
        (wheel, tooling_wheel),
        ("dispatch_core", "verified_tooling"),
        locations,
        strict=True,
    ):
        location = Path(raw_location)
        if not location.is_relative_to(python.parent.parent.resolve(strict=True)):
            raise ValueError("installed module outside selected environment")
        with zipfile.ZipFile(archive_path) as archive:
            for name in archive.namelist():
                if not name.startswith(package + "/") or name.endswith("/"):
                    continue
                relative = Path(name).relative_to(package)
                if ".." in relative.parts:
                    raise ValueError("invalid wheel member")
                target = location / relative
                info = target.lstat()
                if (
                    not stat.S_ISREG(info.st_mode)
                    or target.resolve(strict=True) != target
                    or target.read_bytes() != archive.read(name)
                ):
                    raise ValueError("installed module differs from pinned wheel")


def stage_environment(
    layout_value: Layout,
    wheel: Path,
    digest: str,
    revision: str,
    bootstrap: Path,
    tooling_wheel: Path,
    tooling_digest: str,
) -> Path:
    """Stage a pinned, offline environment; never switch a live service."""
    import tempfile

    verify_wheel(wheel, digest)
    verify_wheel(tooling_wheel, tooling_digest, tooling=True)
    if re.fullmatch(r"[0-9a-f]{40}", revision) is None or not revision.strip("0"):
        raise ValueError("full source revision required")
    if not bootstrap.is_absolute() or not bootstrap.is_file():
        raise ValueError("absolute bootstrap interpreter required")
    executable = bootstrap.resolve(strict=True).stat()
    if (
        not stat.S_ISREG(executable.st_mode)
        or executable.st_uid not in (0, os.getuid())
        or executable.st_mode & 0o022
        or not executable.st_mode & 0o111
    ):
        raise ValueError("untrusted bootstrap interpreter")
    versions = layout_value.data / "versions"
    versions.mkdir(mode=0o700, exist_ok=True)
    info = versions.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("unsafe environment directory")
    final = versions / digest
    if final.exists() or final.is_symlink():
        marker = private_json(final / "install.json")
        if marker != {
            "schema": "dispatch-install-v2",
            "revision": revision,
            "wheel_sha256": digest,
            "tooling_sha256": tooling_digest,
        }:
            raise ValueError("existing environment identity mismatch")
        _verify_installed(
            final / "bin/python", wheel, tooling_wheel, home=layout_value.data
        )
        return final
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=versions) as temp:
        pinned = Path(temp) / wheel.name
        pinned.write_bytes(wheel.read_bytes())
        pinned.chmod(0o600)
        verify_wheel(pinned, digest)
        pinned_tooling = Path(temp) / tooling_wheel.name
        pinned_tooling.write_bytes(tooling_wheel.read_bytes())
        pinned_tooling.chmod(0o600)
        verify_wheel(pinned_tooling, tooling_digest, tooling=True)
        _stage_version(
            Path(temp),
            pinned,
            digest,
            revision,
            bootstrap,
            layout_value.data,
            final,
            pinned_tooling,
            tooling_digest,
        )
    _verify_installed(
        final / "bin/python", wheel, tooling_wheel, home=layout_value.data
    )
    verify_wheel(wheel, digest)
    verify_wheel(tooling_wheel, tooling_digest, tooling=True)
    return final


def _stage_version(
    temp: Path,
    wheel: Path,
    digest: str,
    revision: str,
    bootstrap: Path,
    home: Path,
    final: Path,
    tooling_wheel: Path,
    tooling_digest: str,
) -> None:
    import json

    stage = temp / "venv"
    run_tool(
        [str(bootstrap), "-I", "-B", "-m", "venv", "--without-pip", str(stage)],
        home=home,
    )
    python = stage / "bin/python"
    run_tool(
        [
            str(bootstrap),
            "-I",
            "-B",
            "-m",
            "pip",
            "--python",
            str(python),
            "install",
            "--no-index",
            "--no-compile",
            str(wheel),
            str(tooling_wheel),
        ],
        home=home,
    )
    _verify_installed(python, wheel, tooling_wheel, home=home)
    from .installed import headless_launcher, launcher

    publish_file(stage / "bin/dispatch", launcher(final), 0o700)
    publish_file(stage / "bin/dispatch-headless", headless_launcher(final), 0o700)
    marker_path = stage / "install.json"
    marker_path.write_text(
        json.dumps(
            {
                "schema": "dispatch-install-v2",
                "revision": revision,
                "wheel_sha256": digest,
                "tooling_sha256": tooling_digest,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    marker_path.chmod(0o600)
    if final.exists() or final.is_symlink():
        raise ValueError("environment destination appeared")
    stage.rename(final)


LABEL = "org.dispatch-core.service"


def _service_down(paths: Layout, platform: str) -> None:
    from .installed import service_down

    service_down(paths.service, paths.data, platform, _supervise)


def publish_file(path: Path, data: bytes, mode: int) -> None:
    import tempfile

    fd, name = tempfile.mkstemp(prefix=".dispatch-", dir=path.parent)
    tmp = Path(name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def managed_files(
    home: Path, platform: str, paths: Layout, python: Path, final: Path
) -> dict[Path, bytes]:
    from .installed import service_files

    return service_files(
        home,
        platform,
        paths.config,
        paths.data,
        paths.state,
        paths.service,
        python,
        final,
        private_json,
    )


def _existing_manifest(paths: Layout) -> dict[str, object] | None:
    marker = paths.state / "installation.json"
    if not marker.exists() and not marker.is_symlink():
        return None
    value = private_json(marker)
    if (
        set(value) != {"schema", "revision", "wheel_sha256", "role", "files"}
        or value.get("schema") != "dispatch-user-install-v1"
        or not isinstance(value.get("files"), dict)
    ):
        raise ValueError("invalid installation manifest")
    return value


def check_managed(
    files: dict[Path, bytes],
    previous: dict[str, object] | None,
    *,
    allow_additions: bool = False,
) -> None:
    old = {} if previous is None else cast(dict[str, str], previous["files"])
    if previous is not None and (
        not set(old).issubset({str(path) for path in files})
        or (not allow_additions and set(old) != {str(path) for path in files})
    ):
        raise ValueError("managed service paths changed")
    for path in files:
        if not path.exists() and not path.is_symlink():
            if str(path) in old:
                raise ValueError("managed service file is missing")
            continue
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
            or path.resolve(strict=True) != path
            or str(path) not in old
            or hashlib.sha256(path.read_bytes()).hexdigest() != old[str(path)]
        ):
            raise ValueError("unmanaged or modified service file")


def _link(path: Path, target: str) -> None:
    import tempfile

    fd, name = tempfile.mkstemp(prefix=".dispatch-link-", dir=path.parent)
    os.close(fd)
    os.unlink(name)
    try:
        os.symlink(target, name)
        os.replace(name, path)
    finally:
        if os.path.lexists(name):
            os.unlink(name)


def _ensure(path: Path, home: Path, overrides: dict[str, str]) -> None:
    candidates = [home, *(Path(value) for value in overrides.values())]
    roots = [base for base in candidates if path.is_relative_to(base)]
    if not roots:
        raise ValueError("path lacks trusted user root")
    private_directory(path, max(roots, key=lambda p: len(p.parts)))


def _prepare_paths(home: Path, platform: str, xdg: dict[str, str] | None) -> Layout:
    overrides = (
        {}
        if xdg is None or platform != "linux"
        else {
            k: v
            for k, v in xdg.items()
            if k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME")
        }
    )
    paths = layout(home, platform, xdg=overrides)
    for directory in (paths.data, paths.config, paths.state, paths.service):
        _ensure(directory, home, overrides)
        if (directory != paths.service or platform == "linux") and (
            directory.lstat().st_mode & 0o077
        ):
            raise ValueError("application directories must be private")
    if platform == "linux":
        _ensure(paths.config.parent / "autostart", home, overrides)
    return paths


def _install(
    home: Path,
    platform: str,
    wheel: Path,
    digest: str,
    revision: str,
    *,
    bootstrap: Path,
    tooling_wheel: Path,
    tooling_digest: str,
    xdg: dict[str, str] | None = None,
) -> str:
    """Stage and register one stopped user service, preserving prior journals."""
    paths = _prepare_paths(home, platform, xdg)
    previous = _existing_manifest(paths)
    final = stage_environment(
        paths, wheel, digest, revision, bootstrap, tooling_wheel, tooling_digest
    )
    if platform == "darwin" and (paths.config / "headless.json").exists():
        from .installed import verify_headless_launcher

        verify_headless_launcher(final)
    current = paths.data / "venv"
    target = str(final.relative_to(paths.data))
    files = managed_files(home, platform, paths, current / "bin/python", final)
    check_managed(files, previous, allow_additions=True)
    if (
        previous is not None
        and previous["revision"] == revision
        and previous["wheel_sha256"] == digest
        and current.is_symlink()
        and os.readlink(current) == target
        and set(cast(dict[str, str], previous["files"]))
        == {str(path) for path in files}
        and all(path.read_bytes() == data for path, data in files.items())
    ):
        return "unchanged"
    if (current.exists() or current.is_symlink()) and (
        previous is None
        or not current.is_symlink()
        or os.readlink(current) != "versions/" + str(previous["wheel_sha256"])
    ):
        raise ValueError("unmanaged current environment")
    _switch(paths, platform, current, target, files, digest, revision)
    return "installed"


def _switch(
    paths: Layout,
    platform: str,
    current: Path,
    target: str,
    files: dict[Path, bytes],
    digest: str,
    revision: str,
) -> None:
    _service_down(paths, platform)
    journals = journal_paths(paths.config)
    backups = {path: path.read_bytes() if path.exists() else None for path in files}
    old_link = os.readlink(current) if current.is_symlink() else None
    changed = False
    marker_path = paths.state / "installation.json"
    old_marker = marker_path.read_bytes() if marker_path.exists() else None
    with held_journals(journals) as connections:
        _service_down(paths, platform)
        for connection in connections:
            _check_work(connection)
        try:
            _link(current, target)
            changed = True
            for path, data in files.items():
                publish_file(path, data, 0o700 if path.name == "run" else 0o600)
            record = {
                "schema": "dispatch-user-install-v1",
                "revision": revision,
                "wheel_sha256": digest,
                "role": "receive" if platform == "darwin" else "worker",
                "files": {
                    str(path): hashlib.sha256(data).hexdigest()
                    for path, data in files.items()
                },
            }
            import json

            publish_file(
                paths.state / "installation.json",
                json.dumps(record, sort_keys=True).encode() + b"\n",
                0o600,
            )
        except BaseException:
            if changed:
                _rollback(current, old_link, backups, marker_path, old_marker)
            raise


def _rollback(
    current: Path,
    old_link: str | None,
    backups: dict[Path, bytes | None],
    marker_path: Path,
    old_marker: bytes | None,
) -> None:
    if old_link is None:
        current.unlink(missing_ok=True)
    else:
        _link(current, old_link)
    for path, original in backups.items():
        if original is None:
            path.unlink(missing_ok=True)
        else:
            publish_file(path, original, 0o700 if path.name == "run" else 0o600)
    if old_marker is None:
        marker_path.unlink(missing_ok=True)
    else:
        publish_file(marker_path, old_marker, 0o600)


def firewall_status(home: Path, python: Path) -> str:
    """Report the Application Firewall decision without modifying any rules."""
    try:
        code, output = _supervise(
            [
                "/usr/libexec/ApplicationFirewall/socketfilterfw",
                "--getappblocked",
                str(python),
            ],
            home=home,
        )
    except (OSError, TimeoutError, ValueError):
        return "unknown: check the macOS incoming connections prompt"
    message = output.strip()
    if (
        code == 0
        and message == f"Incoming connection to {python} is permitted.".encode()
    ):
        return "permitted"
    return (
        "user approval may be needed: check macOS Firewall for the installed receiver"
    )


def status(
    home: Path, platform: str, *, xdg: dict[str, str] | None = None
) -> dict[str, object]:
    """Report managed registration after checking exact local file identities."""
    paths = layout(home, platform, xdg=xdg)
    if not paths.state.exists():
        return {"status": "absent"}
    record = _existing_manifest(paths)
    if record is None:
        return {"status": "absent"}
    if record["role"] != ("receive" if platform == "darwin" else "worker"):
        raise ValueError("installed role differs from platform")
    current = paths.data / "venv"
    digest = record["wheel_sha256"]
    revision = record["revision"]
    if (
        not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or not isinstance(revision, str)
        or re.fullmatch(r"[0-9a-f]{40}", revision) is None
        or not current.is_symlink()
        or os.readlink(current) != "versions/" + digest
    ):
        raise ValueError("installed environment identity differs")
    marker = private_json(paths.data / "versions" / digest / "install.json")
    old_marker = {
        "schema": "dispatch-install-v1",
        "revision": revision,
        "wheel_sha256": digest,
    }
    new_marker = {
        "schema": "dispatch-install-v2",
        "revision": revision,
        "wheel_sha256": digest,
        "tooling_sha256": marker.get("tooling_sha256"),
    }
    if marker != old_marker and (
        marker != new_marker
        or not isinstance(marker.get("tooling_sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", str(marker.get("tooling_sha256"))) is None
    ):
        raise ValueError("installed environment marker differs")
    files = managed_files(
        home, platform, paths, current / "bin/python", paths.data / "versions" / digest
    )
    old = cast(dict[str, str], record["files"])
    check_managed(files, record)
    pending = set(old) != {str(path) for path in files}
    return {
        "status": "configured",
        "pending_service_additions": pending,
        "role": record["role"],
        "revision": revision,
        "wheel_sha256": digest,
        "service_state": "not_checked",
        "incoming_connections": firewall_status(home, current / "bin/python")
        if platform == "darwin"
        else "not applicable",
    }


def _uninstall(home: Path, platform: str, *, xdg: dict[str, str] | None = None) -> str:
    """Remove only our stopped service registration and pointer, never journals."""
    paths = layout(home, platform, xdg=xdg)
    if status(home, platform, xdg=xdg)["status"] == "absent":
        return "absent"
    record = _existing_manifest(paths)
    assert record is not None
    current = paths.data / "venv"
    files = managed_files(
        home,
        platform,
        paths,
        current / "bin/python",
        paths.data / "versions" / str(record["wheel_sha256"]),
    )
    old = cast(dict[str, str], record["files"])
    check_managed(files, record)
    files = {path: data for path, data in files.items() if str(path) in old}
    _service_down(paths, platform)
    journals = journal_paths(paths.config)
    old_link = os.readlink(current)
    marker = paths.state / "installation.json"
    marker_data = marker.read_bytes()
    backups = {path: path.read_bytes() for path in files}
    with held_journals(journals) as connections:
        _service_down(paths, platform)
        for connection in connections:
            _check_work(connection)
        try:
            for path in files:
                path.unlink()
            current.unlink()
            marker.unlink()
        except BaseException:
            _link(current, old_link)
            for path, data in backups.items():
                publish_file(path, data, 0o700 if path.name == "run" else 0o600)
            publish_file(marker, marker_data, 0o600)
            raise
    return "uninstalled"


@contextmanager
def installation_lock(state: Path) -> Generator[None]:
    """Serialize installers without replacing or unlinking the lock inode."""
    import fcntl

    path = state / "installer.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or os.stat(path, follow_symlinks=False).st_ino != info.st_ino
        ):
            raise ValueError("unsafe installer lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def install(
    home: Path,
    platform: str,
    wheel: Path,
    digest: str,
    revision: str,
    *,
    bootstrap: Path,
    tooling_wheel: Path,
    tooling_digest: str,
    xdg: dict[str, str] | None = None,
    agent_profile: Path | None = None,
) -> str:
    """Install a stopped service under the local installer lock."""
    if agent_profile is not None:
        from .agent_profile import load_profile

        load_profile(agent_profile)
    overrides = (
        {}
        if xdg is None or platform != "linux"
        else {
            k: v
            for k, v in xdg.items()
            if k in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME")
        }
    )
    paths = layout(home, platform, xdg=overrides)
    _ensure(paths.state, home, overrides)
    if paths.state.lstat().st_mode & 0o077:
        raise ValueError("state directory must be private")
    with installation_lock(paths.state):
        return _install(
            home,
            platform,
            wheel,
            digest,
            revision,
            bootstrap=bootstrap,
            tooling_wheel=tooling_wheel,
            tooling_digest=tooling_digest,
            xdg=xdg,
        )


def uninstall(home: Path, platform: str, *, xdg: dict[str, str] | None = None) -> str:
    paths = layout(home, platform, xdg=xdg)
    if not paths.state.exists():
        return "absent"
    if paths.state.lstat().st_mode & 0o077:
        raise ValueError("state directory must be private")
    with installation_lock(paths.state):
        return _uninstall(home, platform, xdg=xdg)


def main() -> None:
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    create = sub.add_parser("install")
    create.add_argument("--wheel", type=Path, required=True)
    create.add_argument("--sha256", required=True)
    create.add_argument("--tooling-wheel", type=Path, required=True)
    create.add_argument("--tooling-sha256", required=True)
    create.add_argument("--revision", required=True)
    create.add_argument("--agent-profile", type=Path)
    sub.add_parser("status")
    sub.add_parser("uninstall")
    args = parser.parse_args()
    home = Path.home().resolve(strict=True)
    platform = "linux" if sys.platform.startswith("linux") else sys.platform
    xdg = {
        key: os.environ[key]
        for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME")
        if key in os.environ
    }
    if args.action == "install":
        value: object = install(
            home,
            platform,
            args.wheel,
            args.sha256,
            args.revision,
            bootstrap=Path(sys.executable),
            tooling_wheel=args.tooling_wheel,
            tooling_digest=args.tooling_sha256,
            xdg=xdg,
            agent_profile=args.agent_profile,
        )
    elif args.action == "uninstall":
        value = uninstall(home, platform, xdg=xdg)
    else:
        value = status(home, platform, xdg=xdg)
    print(json.dumps(value, sort_keys=True))


if __name__ == "__main__":
    main()
