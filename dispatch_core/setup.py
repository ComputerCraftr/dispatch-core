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
from pathlib import Path, PurePosixPath
from typing import cast

from .fields import pairs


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


def verify_wheel(path: Path, expected_sha256: str) -> str:
    """Authenticate a bounded, dependency-free Dispatch Core wheel."""
    if re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None:
        raise ValueError("expected full SHA-256")
    info = path.lstat()
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.getuid())
        or info.st_mode & 0o022
        or info.st_nlink != 1
        or not 0 < info.st_size <= 32 * 1024 * 1024
    ):
        raise ValueError("unsafe wheel")
    data = path.read_bytes()
    after = path.lstat()
    if (
        (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        or len(data) != info.st_size
        or hashlib.sha256(data).hexdigest() != expected_sha256
    ):
        raise ValueError("wheel changed or digest mismatch")
    _verify_contents(data)
    return expected_sha256


def _verify_contents(data: bytes) -> None:
    import io

    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        members = wheel.infolist()
        names = [member.filename for member in members]
        if (
            len(names) > 10000
            or sum(member.file_size for member in members) > 64 * 1024 * 1024
            or any(member.file_size > 16 * 1024 * 1024 for member in members)
            or any(stat.S_ISLNK(member.external_attr >> 16) for member in members)
            or len(names) != len(set(names))
            or "dispatch_core/cli.py" not in names
            or "dispatch_core/host_lease/process_group.py" not in names
            or any(
                not (
                    name.startswith("dispatch_core/")
                    or name.startswith("dispatch_core-")
                    and ".dist-info/" in name
                )
                or name.endswith((".pyc", ".pyo"))
                or "\\" in name
                or ".." in PurePosixPath(name).parts
                for name in names
            )
        ):
            raise ValueError("wheel content mismatch")
        metadata = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(metadata) != 1 or any(
            line.startswith(b"Requires-Dist:")
            for line in wheel.read(metadata[0]).splitlines()
        ):
            raise ValueError("wheel has runtime dependencies")


def _private_json(path: Path) -> dict[str, object]:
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
    return tuple(sorted(result))


def _intake_journals(path: Path) -> set[Path]:
    from .cli import worker_journal

    result: set[Path] = set()
    value = _private_json(path)
    if value.get("schema") != "dispatch-intake-v1" or not isinstance(
        value.get("rules"), list
    ):
        raise ValueError("invalid receiver configuration")
    for item in cast(list[object], value["rules"]):
        if not isinstance(item, dict):
            raise TypeError("expected a receiver rule")
        row = cast(dict[str, object], item)
        if row.get("kind") not in (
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
    if phases - {"queued", "waiting", "qualified", "failed"}:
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

    from .host_lease.process_group import run_group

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


def _run(argv: list[str], *, home: Path) -> bytes:
    status, result = _supervise(argv, home=home)
    if status != 0:
        raise ValueError(f"installer tool failed: {status}")
    return result


def _verify_installed(python: Path, wheel: Path, *, home: Path) -> None:
    """Verify installed package bytes and dependency-free distribution metadata."""
    import zipfile

    probe = (
        "import importlib.metadata as m,pathlib,dispatch_core; "
        'assert not (m.distribution("dispatch-core").requires or []); '
        "print(pathlib.Path(dispatch_core.__file__).resolve().parent)"
    )
    location = Path(
        _run([str(python), "-I", "-B", "-c", probe], home=home).decode().strip()
    )
    if not location.is_relative_to(python.parent.parent.resolve(strict=True)):
        raise ValueError("installed module outside selected environment")
    with zipfile.ZipFile(wheel) as archive:
        for name in archive.namelist():
            if not name.startswith("dispatch_core/") or name.endswith("/"):
                continue
            relative = Path(name).relative_to("dispatch_core")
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
    layout_value: Layout, wheel: Path, digest: str, revision: str, bootstrap: Path
) -> Path:
    """Stage a pinned, offline environment; never switch a live service."""
    import tempfile

    verify_wheel(wheel, digest)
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
        marker = _private_json(final / "install.json")
        if marker != {
            "schema": "dispatch-install-v1",
            "revision": revision,
            "wheel_sha256": digest,
        }:
            raise ValueError("existing environment identity mismatch")
        _verify_installed(final / "bin/python", wheel, home=layout_value.data)
        return final
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=versions) as temp:
        pinned = Path(temp) / wheel.name
        pinned.write_bytes(wheel.read_bytes())
        pinned.chmod(0o600)
        verify_wheel(pinned, digest)
        _stage_version(
            Path(temp), pinned, digest, revision, bootstrap, layout_value.data, final
        )
    _verify_installed(final / "bin/python", wheel, home=layout_value.data)
    verify_wheel(wheel, digest)
    return final


def _stage_version(
    temp: Path,
    wheel: Path,
    digest: str,
    revision: str,
    bootstrap: Path,
    home: Path,
    final: Path,
) -> None:
    import json

    stage = temp / "venv"
    _run(
        [str(bootstrap), "-I", "-B", "-m", "venv", "--without-pip", str(stage)],
        home=home,
    )
    python = stage / "bin/python"
    _run(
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
            "--no-deps",
            "--no-compile",
            str(wheel),
        ],
        home=home,
    )
    _verify_installed(python, wheel, home=home)
    marker_path = stage / "install.json"
    marker_path.write_text(
        json.dumps(
            {
                "schema": "dispatch-install-v1",
                "revision": revision,
                "wheel_sha256": digest,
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
    """Prove the managed supervisor is not active; uncertainty refuses changes."""
    if platform == "darwin":
        status, output = _supervise(["/bin/launchctl", "list"], home=paths.data)
        if status != 0:
            raise ValueError("launchd state is unknown")
        if any(
            line.split()[-1:] == [LABEL] for line in output.decode("utf-8").splitlines()
        ):
            raise ValueError("managed launchd service must be stopped")
    elif platform == "linux":
        if not (paths.service / "run").exists():
            if (paths.service / "supervise").exists():
                raise ValueError("unrecognized runit supervision state")
            return
        status, output = _supervise(
            ["/usr/bin/sv", "status", str(paths.service)], home=paths.data
        )
        if status != 0 or not output.startswith(b"down:"):
            raise ValueError("managed runit service must be confirmed down")
    else:
        raise ValueError("unsupported platform")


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


def _files(home: Path, platform: str, paths: Layout, python: Path) -> dict[Path, bytes]:
    import plistlib
    import shlex

    cfg = paths.config / ("receive.json" if platform == "darwin" else "worker.json")
    _private_json(cfg)
    command = [str(python), "-IBu", "-m", "dispatch_core.cli", "--config", str(cfg)]
    command += ["receive"] if platform == "darwin" else ["worker", "--serve"]
    if platform == "darwin":
        from .launchd import template

        document = plistlib.loads(
            template(LABEL, python, python, cfg, paths.state / "service.log")
        )
        document["ProgramArguments"] = [
            "/usr/bin/env",
            "-i",
            "HOME=" + str(home),
            "PATH=/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE=1",
            *command,
        ]
        return {
            paths.service / (LABEL + ".plist"): plistlib.dumps(document, sort_keys=True)
        }
    run = (
        "#!/bin/sh\numask 077\nexec /usr/bin/env -i "
        + " ".join(
            shlex.quote(arg)
            for arg in ["HOME=" + str(home), "PATH=/usr/bin:/bin", *command]
        )
        + "\n"
    )
    service = (
        str(paths.service)
        .replace("%", "%%")
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("`", "\\`")
    )
    desktop = (
        '[Desktop Entry]\nType=Application\nName=Dispatch Core\nTerminal=false\nExec=/usr/bin/runsv "'
        + service
        + '"\n'
    )
    result = {paths.service / "run": run.encode()}
    tree = home / "service/dispatch-core"
    desktop_path = paths.config.parent / "autostart/dispatch-core.desktop"
    if tree.exists() or tree.is_symlink():
        if not tree.is_symlink() or tree.resolve(strict=True) != paths.service:
            raise ValueError("unrecognized supervision tree entry")
        if desktop_path.exists() or desktop_path.is_symlink():
            raise ValueError("both supervision tree and desktop autostart exist")
    else:
        result[desktop_path] = desktop.encode()
    return result


def _existing_manifest(paths: Layout) -> dict[str, object] | None:
    marker = paths.state / "installation.json"
    if not marker.exists() and not marker.is_symlink():
        return None
    value = _private_json(marker)
    if (
        set(value) != {"schema", "revision", "wheel_sha256", "role", "files"}
        or value.get("schema") != "dispatch-user-install-v1"
        or not isinstance(value.get("files"), dict)
    ):
        raise ValueError("invalid installation manifest")
    return value


def _check_managed(
    files: dict[Path, bytes], previous: dict[str, object] | None
) -> None:
    old = {} if previous is None else cast(dict[str, str], previous["files"])
    if previous is not None and set(old) != {str(path) for path in files}:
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
    xdg: dict[str, str] | None = None,
) -> str:
    """Stage and register one stopped user service, preserving prior journals."""
    paths = _prepare_paths(home, platform, xdg)
    previous = _existing_manifest(paths)
    final = stage_environment(paths, wheel, digest, revision, bootstrap)
    current = paths.data / "venv"
    target = str(final.relative_to(paths.data))
    files = _files(home, platform, paths, current / "bin/python")
    _check_managed(files, previous)
    if (
        previous is not None
        and previous["revision"] == revision
        and previous["wheel_sha256"] == digest
        and current.is_symlink()
        and os.readlink(current) == target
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
    marker = _private_json(paths.data / "versions" / digest / "install.json")
    if marker != {
        "schema": "dispatch-install-v1",
        "revision": revision,
        "wheel_sha256": digest,
    }:
        raise ValueError("installed environment marker differs")
    files = _files(home, platform, paths, current / "bin/python")
    _check_managed(files, record)
    return {
        "status": "configured",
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
    files = _files(home, platform, paths, current / "bin/python")
    _check_managed(files, record)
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
            home, platform, wheel, digest, revision, bootstrap=bootstrap, xdg=xdg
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
