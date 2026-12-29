# SPDX-License-Identifier: BSD-3-Clause
"""Build an isolated wheel from HEAD and exercise its installed local runtime.

Requires an existing Python >=3.12 with pip and setuptools >=77.0.3.
No network, build isolation, checkout submodule, or global install is used.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(
    argv: list[str], *, cwd: Path, env: dict[str, str], timeout: int = 120
) -> bytes:
    result = subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    if result.returncode:
        raise RuntimeError(
            f"{argv[:4]} failed ({result.returncode}): {result.stderr.decode(errors='replace')[-4000:]}"
        )
    return result.stdout


def requirements() -> None:
    for package in ("pip", "setuptools"):
        importlib.metadata.version(package)
    raw = importlib.metadata.version("setuptools").split(".")
    if len(raw) < 3 or tuple(int(part) for part in raw[:3]) < (77, 0, 3):
        raise ValueError("setuptools >=77.0.3 required")


def inspect_wheel(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        if (
            len(names) != len(set(names))
            or not any(x == "dispatch_core/cli.py" for x in names)
            or not any(x == "dispatch_core/host_lease/process_group.py" for x in names)
        ):
            raise ValueError("wheel content is incomplete or duplicated")
        if any(
            not (
                n.startswith("dispatch_core/")
                or n.startswith("dispatch_core-")
                and ".dist-info/" in n
            )
            or n.endswith((".pyc", ".pyo"))
            or "verified_tooling" in n
            for n in names
        ):
            raise ValueError("unexpected wheel content")
        metadata = [n for n in names if n.endswith(".dist-info/METADATA")]
        if len(metadata) != 1 or any(
            line.startswith(b"Requires-Dist:")
            for line in archive.read(metadata[0]).splitlines()
        ):
            raise ValueError("unexpected runtime dependency")


def consumer_python() -> str:
    """Choose a trusted interpreter without modifying a shared binary."""
    for candidate in (Path(sys.executable), Path("/usr/bin/python3")):
        path = candidate.resolve()
        if not path.is_file():
            continue
        info = path.stat()
        if (
            info.st_uid in (0, os.getuid())
            and not info.st_mode & 0o022
            and os.access(path, os.X_OK)
        ):
            return str(path)
    raise ValueError("no trusted wake consumer interpreter")


def smoke(python: Path, root: Path, env: dict[str, str]) -> None:
    queue = root / "queue"
    queue.mkdir(mode=0o700)
    command = [str(python), "-I", "-B", "-c", "print('local-control')"]
    validator = [
        str(python),
        "-I",
        "-B",
        "-c",
        "import pathlib,sys; assert pathlib.Path(sys.argv[1]).read_bytes()==b'local-control\\n'; print('verified')",
        "{output}",
    ]
    config: dict[str, object] = {
        "schema": "dispatch-config-v1",
        "root": str(queue),
        "budget": {"max_jobs": 1, "cpu": 1, "memory": 1024, "disk": 1024},
        "targets": {
            "control": {
                "argv": command,
                "validator": validator,
                "cwd": str(root),
                "timeout": 15,
                "priority": 0,
                "resources": {"cpu": 1, "memory": 1, "disk": 1, "exclusive": []},
            }
        },
    }
    path = root / "config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    path.chmod(0o600)
    base = [str(python), "-I", "-B", "-m", "dispatch_core.cli", "--config", str(path)]
    task = json.loads(
        run([*base, "submit", "--target", "control", "--", *command], cwd=root, env=env)
    )["task"]
    if json.loads(run([*base, "worker", "--once"], cwd=root, env=env))["task"] != task:
        raise ValueError("worker selected wrong task")
    status = json.loads(run([*base, "status", task], cwd=root, env=env))
    if status != {
        "phase": "qualified",
        "receipt_sha256": hashlib.sha256(b"verified\n").hexdigest(),
    }:
        raise ValueError("installed worker did not qualify expected receipt")
    consumer = consumer_python()
    wake = {
        "schema": "dispatch-wake-v1",
        "root": str(queue),
        "argv": [
            consumer,
            "-I",
            "-B",
            "-c",
            "import sys; sys.stdout.write(sys.stdin.read())",
        ],
        "timeout": 10,
        "retry_seconds": 1,
    }
    wake_path = root / "wake.json"
    wake_path.write_text(json.dumps(wake), encoding="utf-8")
    wake_path.chmod(0o600)
    wake_cmd = [
        str(python),
        "-I",
        "-B",
        "-m",
        "dispatch_core.wake",
        "--config",
        str(wake_path),
    ]
    if json.loads(run(wake_cmd, cwd=root, env=env)) != {
        "status": "consumed"
    } or json.loads(run(wake_cmd, cwd=root, env=env)) != {"status": "idle"}:
        raise ValueError("installed wake delivery did not acknowledge exactly once")


def main() -> None:
    requirements()
    executable = sys.executable
    if not executable or not Path(executable).is_absolute():
        raise ValueError("absolute build interpreter required")
    with tempfile.TemporaryDirectory(prefix="dispatch-wheel-") as temporary:
        scratch = Path(temporary).resolve()
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(scratch),
            "LANG": "C",
            "LC_ALL": "C",
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_NO_INDEX": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1",
        }
        revision = (
            run(["git", "--no-replace-objects", "rev-parse", "HEAD"], cwd=ROOT, env=env)
            .decode("ascii")
            .strip()
        )
        export = scratch / "export"
        export.mkdir()
        archive = scratch / "source.tar"
        run(
            [
                "git",
                "--no-replace-objects",
                "archive",
                "--format=tar",
                "-o",
                str(archive),
                revision,
            ],
            cwd=ROOT,
            env=env,
        )
        with tarfile.open(archive) as source:
            source.extractall(export, filter="data")
        placeholder = export / "verified_tooling"
        if placeholder.is_dir() and not placeholder.is_symlink():
            placeholder.rmdir()  # git archive emits an empty Gitlink directory.
        if (
            placeholder.exists()
            or placeholder.is_symlink()
            or (export / ".git").exists()
        ):
            raise ValueError("export contains checkout or submodule")
        wheels = scratch / "wheels"
        wheels.mkdir()
        run(
            [
                executable,
                "-I",
                "-B",
                "-m",
                "pip",
                "wheel",
                "--no-index",
                "--no-build-isolation",
                "--no-deps",
                "--no-cache-dir",
                "--wheel-dir",
                str(wheels),
                str(export),
            ],
            cwd=scratch,
            env=env,
        )
        files = list(wheels.glob("*.whl"))
        if len(files) != 1:
            raise ValueError("expected one wheel")
        inspect_wheel(files[0])
        venv = scratch / "venv"
        run(
            [executable, "-I", "-B", "-m", "venv", "--without-pip", str(venv)],
            cwd=scratch,
            env=env,
        )
        python = venv / "bin/python"
        run(
            [
                executable,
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
                str(files[0]),
            ],
            cwd=scratch,
            env=env,
        )
        script = 'import importlib.metadata as m, importlib.util as u, pathlib, sys, dispatch_core; p=pathlib.Path(dispatch_core.__file__).resolve(); assert p.is_relative_to(pathlib.Path(sys.prefix).resolve()); assert not (m.distribution("dispatch-core").requires or []); assert u.find_spec("pip") is None; print(p)'
        run([str(python), "-I", "-B", "-c", script], cwd=scratch, env=env)
        smoke(python, scratch, env)
        if any(
            p.name == "__pycache__" or p.suffix in (".pyc", ".pyo")
            for p in venv.rglob("*")
        ):
            raise ValueError("installed venv contains bytecode")
        if (
            run(["git", "--no-replace-objects", "rev-parse", "HEAD"], cwd=ROOT, env=env)
            .decode("ascii")
            .strip()
            != revision
        ):
            raise ValueError("source HEAD changed during guard")
        print(
            json.dumps(
                {
                    "revision": revision,
                    "wheel_sha256": hashlib.sha256(files[0].read_bytes()).hexdigest(),
                    "status": "passed",
                },
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    main()
