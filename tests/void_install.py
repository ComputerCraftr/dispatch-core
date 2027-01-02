# SPDX-License-Identifier: BSD-3-Clause
"""Run the offline installer lifecycle only in a disposable Void container.

The image supplies one wheel of each distribution and a root-owned SHA256SUMS
in /opt/wheels, plus CI_TEST_REVISION. The invoking image user is
mira-ci (45123:45124), with /home/mira-ci as HOME.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import cast

WHEELS = Path("/opt/wheels")
CHECKS = Path("/opt/source/tests/void_checks.py")
RUNSVDIR = "/usr/bin/runsvdir"
SV = "/usr/bin/sv"


def _manifest() -> dict[str, str]:
    path = WHEELS / "SHA256SUMS"
    info = path.lstat()
    if (
        path.resolve(strict=True) != path
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
        or info.st_nlink != 1
        or not 0 < info.st_size <= 4096
    ):
        raise ValueError("untrusted wheel manifest")
    rows: dict[str, str] = {}
    for line in path.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9_.+-]+[.]whl)", line)
        if match is None or match[2] in rows:
            raise ValueError("invalid wheel manifest")
        rows[match[2]] = match[1]
    if len(rows) != 2:
        raise ValueError("expected two wheel entries")
    return rows


def _artifact(pattern: str, expected: str) -> Path:
    matches = tuple(WHEELS.glob(pattern))
    if len(matches) != 1 or re.fullmatch("[a-f0-9]{64}", expected) is None:
        raise ValueError("expected exactly one wheel and its SHA-256")
    path = matches[0]
    info = path.lstat()
    if (
        path.resolve(strict=True) != path
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.getuid())
        or info.st_mode & 0o022
        or info.st_nlink != 1
        or not 0 < info.st_size <= 32 * 1024 * 1024
        or hashlib.sha256(path.read_bytes()).hexdigest() != expected
    ):
        raise ValueError("wheel identity or ownership mismatch")
    return path


def _run(command: list[str], env: dict[str, str], root: Path) -> str:
    phase = "fixture command"
    if command[0] == SV:
        phase = "runit " + command[1]
    elif "dispatch_core.setup" in command:
        phase = "setup " + command[command.index("dispatch_core.setup") + 1]
    elif "pip" in command:
        phase = "offline wheel bootstrap"
    elif "venv" in command:
        phase = "bootstrap environment"
    elif str(CHECKS) in command:
        phase = "backend controls"
    elif "-c" in command:
        phase = "worker initialization"
    process = subprocess.Popen(
        command,
        cwd=root,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=90)
    except subprocess.TimeoutExpired:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.communicate(timeout=5)
        print(f"::error title=Void fixture::{phase} timed out", file=sys.stderr)
        raise
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        pass
    else:
        raise RuntimeError(f"{phase} left a process group; retain fixture")
    if len(stdout) > 65536 or len(stderr) > 65536:
        raise RuntimeError("fixture command output exceeded bound")
    if process.returncode:
        print(f"::error title=Void fixture::{phase} failed", file=sys.stderr)
        raise RuntimeError(
            f"{command[0]} exited {process.returncode}: {stderr[:1000]!r}"
        )
    return stdout


def _state(service: Path, env: dict[str, str], root: Path, expected: str) -> str:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        result = subprocess.run(
            [SV, "status", str(service)],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0 and result.stdout.startswith(expected + ":"):
            return result.stdout
        time.sleep(0.1)
    print("::error title=Void fixture::runit status timed out", file=sys.stderr)
    raise TimeoutError(f"runit service did not reach {expected}")


def _stop_supervisor(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    raise RuntimeError("supervisor process group remains; retain fixture")


def main() -> None:
    if (
        sys.platform != "linux"
        or (os.getuid(), os.getgid()) != (45123, 45124)
        or Path(os.environ.get("HOME", "")) != Path("/home/mira-ci")
        or not (Path("/.dockerenv").is_file() or Path("/run/.containerenv").is_file())
        or re.search(r'(?m)^ID=["\']?void["\']?$', Path("/etc/os-release").read_text())
        is None
    ):
        raise PermissionError(
            "disposable Void container and designated non-root user required"
        )
    revision = os.environ.get("CI_TEST_REVISION", "")
    if re.fullmatch("[a-f0-9]{40}", revision) is None or not revision.strip("0"):
        raise ValueError("exact source revision required")
    rows = _manifest()
    dispatch_names = [name for name in rows if name.startswith("dispatch_core-")]
    tooling_names = [name for name in rows if name.startswith("verified_tooling-")]
    if len(dispatch_names) != 1 or len(tooling_names) != 1:
        raise ValueError("unexpected wheel names")
    dispatch_hash = rows[dispatch_names[0]]
    tooling_hash = rows[tooling_names[0]]
    wheel = _artifact("dispatch_core-*.whl", dispatch_hash)
    tooling = _artifact("verified_tooling-*.whl", tooling_hash)
    parent = Path("/home/mira-ci")
    if (
        parent.resolve(strict=True) != parent
        or parent.stat().st_uid != os.getuid()
        or parent.stat().st_mode & 0o022
    ):
        raise ValueError("untrusted fixture home")
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix="dispatch-void-", dir=parent))
    completed = False
    try:
        _exercise(root, wheel, tooling, dispatch_hash, tooling_hash, revision)
        completed = True
    finally:
        if completed:
            shutil.rmtree(root)
        else:
            print(f"fixture retained for inspection: {root}", file=sys.stderr)


def _exercise(
    root: Path,
    wheel: Path,
    tooling: Path,
    dispatch_hash: str,
    tooling_hash: str,
    revision: str,
) -> None:
    home = root / "alternate-home"
    home.mkdir(mode=0o700)
    bases = {
        key: home / name
        for key, name in (
            ("XDG_DATA_HOME", "isolated-data"),
            ("XDG_CONFIG_HOME", "isolated-config"),
            ("XDG_STATE_HOME", "isolated-state"),
        )
    }
    for path in bases.values():
        path.mkdir(mode=0o700)
    env = {
        "HOME": str(home),
        "USER": "mira-ci",
        "LOGNAME": "mira-ci",
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "PIP_NO_INDEX": "1",
        "PIP_CONFIG_FILE": "/dev/null",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        **{key: str(value) for key, value in bases.items()},
    }
    bootstrap = root / "bootstrap"
    _run([sys.executable, "-IB", "-m", "venv", "--copies", str(bootstrap)], env, root)
    python = bootstrap / "bin/python"
    _run(
        [
            str(python),
            "-IB",
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--no-compile",
            str(wheel),
            str(tooling),
        ],
        env,
        root,
    )
    config = bases["XDG_CONFIG_HOME"] / "dispatch-core"
    service = bases["XDG_STATE_HOME"] / "dispatch-core/service"
    config.mkdir(mode=0o700)
    service.mkdir(mode=0o700, parents=True)
    service.parent.chmod(0o700)
    queue = home / "queue"
    queue.mkdir(mode=0o700)
    worker = config / "worker.json"
    worker.write_text(
        json.dumps(
            {
                "schema": "dispatch-config-v1",
                "root": str(queue),
                "budget": {"max_jobs": 1, "cpu": 1, "memory": 1024, "disk": 1024},
                "targets": {
                    "inert": {
                        "argv": ["/usr/bin/true"],
                        "validator": ["/usr/bin/true", "{output}"],
                        "cwd": str(queue),
                        "timeout": 5,
                        "priority": 0,
                        "resources": {
                            "cpu": 1,
                            "memory": 1,
                            "disk": 1,
                            "exclusive": [],
                        },
                    }
                },
            }
        )
    )
    worker.chmod(0o600)
    init = "from pathlib import Path; import sys; from dispatch_core.cli import configured_worker; configured_worker(Path(sys.argv[1]))"
    _run([str(python), "-IB", "-c", init, str(worker)], env, root)
    journal = queue / "dispatch.sqlite"
    with sqlite3.connect(journal) as db:
        if db.execute("SELECT COUNT(*) FROM work").fetchone() != (0,):
            raise RuntimeError("fresh worker is not empty")
    services = home / "service"
    services.mkdir(mode=0o700)
    link = services / "dispatch-core"
    link.symlink_to(service)
    setup = [str(python), "-IB", "-m", "dispatch_core.setup"]

    def install(path: Path, digest: str) -> None:
        result = _run(
            [
                *setup,
                "install",
                "--wheel",
                str(path),
                "--sha256",
                digest,
                "--tooling-wheel",
                str(tooling),
                "--tooling-sha256",
                tooling_hash,
                "--revision",
                revision,
            ],
            env,
            root,
        )
        if json.loads(result) != "installed":
            raise RuntimeError("installation did not switch")

    def status() -> dict[str, object]:
        value: object = json.loads(_run([*setup, "status"], env, root))
        if not isinstance(value, dict):
            raise TypeError("invalid setup status")
        return cast(dict[str, object], value)

    install(wheel, dispatch_hash)
    if status().get("status") != "configured":
        raise RuntimeError("initial registration failed")
    (service / "down").touch(mode=0o600)
    process = subprocess.Popen(
        [RUNSVDIR, str(services)],
        cwd=root,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    closed = False
    try:
        _state(service, env, root, "down")
        _run([SV, "up", str(service)], env, root)
        _state(service, env, root, "run")
        _run([SV, "down", str(service)], env, root)
        _state(service, env, root, "down")
        second_dir = root / "upgrade"
        second_dir.mkdir(mode=0o700)
        second = second_dir / wheel.name
        shutil.copyfile(wheel, second)
        second.chmod(0o600)
        with zipfile.ZipFile(second, "a") as archive:
            archive.comment = b"disposable upgrade identity"
        second_hash = hashlib.sha256(second.read_bytes()).hexdigest()
        install(second, second_hash)
        if status().get("wheel_sha256") != second_hash:
            raise RuntimeError("upgrade did not select the second wheel")
        _run([SV, "up", str(service)], env, root)
        _state(service, env, root, "run")
        _run([SV, "down", str(service)], env, root)
        _state(service, env, root, "down")
        if json.loads(_run([*setup, "uninstall"], env, root)) != "uninstalled":
            raise RuntimeError("uninstall failed")
        if status().get("status") != "absent":
            raise RuntimeError("registration remains")
        with sqlite3.connect(journal) as db:
            if db.execute("SELECT COUNT(*) FROM work").fetchone() != (0,):
                raise RuntimeError("fixture unexpectedly ran work")
        if not worker.is_file():
            raise RuntimeError("uninstall removed configuration")
        link.unlink()
        _run([SV, "exit", str(service)], env, root)
        closed = True
    finally:
        if not closed:
            link.unlink(missing_ok=True)
            try:
                _run([SV, "exit", str(service)], env, root)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                pass
        _stop_supervisor(process)
    checks = _run([str(python), "-IB", str(CHECKS)], env, root)
    print(checks, end="" if checks.endswith("\n") else "\n")
    print(
        json.dumps(
            {
                "status": "passed",
                "revision": revision,
                "initial_wheel": dispatch_hash,
                "upgrade_wheel": second_hash,
                "tooling_wheel": tooling_hash,
                "worker_tasks": 0,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("::error title=Void fixture::lifecycle failed", file=sys.stderr)
        raise
