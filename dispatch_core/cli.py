# SPDX-License-Identifier: BSD-3-Clause
"""Owner-configured exact-argv queue and supervised local worker."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import secrets
import signal
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import scratch
from .fields import arguments, fields, pairs, strings
from .host_lease import linux_reaper
from .host_lease.process_group import GroupInterrupted, run_group
from .worker import MAX_OUTPUT, Budget, Claim, Resources, Worker

MAX_CONFIG = 1_048_576
_service_stop = threading.Event()


def _path(value: object) -> Path:
    if not isinstance(value, str) or not value or "\0" in value:
        raise ValueError("invalid path")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("absolute normalized path required")
    return path


def _read_config(path: Path) -> dict[str, Any]:
    path = _path(str(path))
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
        or info.st_size > MAX_CONFIG
        or path.resolve(strict=True) != path
    ):
        raise ValueError("private immutable configuration file required")
    data = path.read_bytes()
    after = path.lstat()
    if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ) or len(data) != info.st_size:
        raise ValueError("configuration changed while reading")
    result = fields(
        json.loads(data, object_pairs_hook=pairs),
        {"schema", "root", "budget", "targets"},
    )
    if (
        result["schema"] != "dispatch-config-v1"
        or not isinstance(result["targets"], dict)
        or not result["targets"]
    ):
        raise ValueError("invalid dispatch config")
    return result


def _budget(value: object) -> Budget:
    data = fields(value, {"max_jobs", "cpu", "memory", "disk"})
    return Budget(**data)


def _target(value: object) -> dict[str, Any]:
    data = fields(
        value, {"argv", "validator", "cwd", "timeout", "priority", "resources"}
    )
    argv, validator = arguments(data["argv"]), arguments(data["validator"])
    if sum(arg == "{output}" for arg in validator) != 1 or any(
        "{output}" in arg and arg != "{output}" for arg in validator
    ):
        raise ValueError("validator requires one output file token")
    cwd = _path(data["cwd"])
    if cwd.resolve(strict=True) != cwd or not cwd.is_dir():
        raise ValueError("working directory must be an unlinked directory")
    timeout, priority = data["timeout"], data["priority"]
    if (
        type(timeout) is not int
        or not 1 <= timeout <= 86400
        or type(priority) is not int
        or not 0 <= priority <= 1000
    ):
        raise ValueError("invalid timeout or priority")
    resources = fields(data["resources"], {"cpu", "memory", "disk", "exclusive"})
    charge = Resources(
        resources["cpu"],
        resources["memory"],
        resources["disk"],
        strings(resources["exclusive"]),
    )
    return {
        "argv": argv,
        "validator": validator,
        "cwd": str(cwd),
        "timeout": timeout,
        "priority": priority,
        "resources": charge,
    }


def _binding(target: str, value: object) -> str:
    return hashlib.sha256(
        json.dumps([target, value], sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _scratch_capable() -> bool:
    if sys.platform != "linux":
        return False
    try:
        tasks = Path("/proc/self/task")
        return (
            not linux_reaper.active()
            and not linux_reaper.has_children()
            and len(list(tasks.iterdir())) == 1
        )
    except OSError:
        return False


def _capture(
    argv: tuple[str, ...],
    cwd: Path,
    deadline: float,
    directory: Path | None,
    retired: list[bool],
    started: list[bool],
) -> bytes:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("target timeout")
    with (
        tempfile.TemporaryFile(dir=directory) as output,
        tempfile.TemporaryFile(dir=directory) as errors,
    ):

        def check() -> None:
            if _service_stop.is_set():
                raise InterruptedError("worker stop requested")
            if any(
                os.fstat(stream.fileno()).st_size > MAX_OUTPUT
                for stream in (output, errors)
            ):
                raise ValueError("output exceeds limit")

        started.append(True)
        code = run_group(
            argv,
            cwd=cwd,
            env=(
                {
                    **os.environ,
                    "TMPDIR": str(directory),
                    "TMP": str(directory),
                    "TEMP": str(directory),
                }
                if directory is not None
                else None
            ),
            on_tree_retired=(lambda: retired.append(True))
            if directory is not None
            else None,
            timeout=remaining,
            check=check,
            stdout=output.fileno(),
            stderr=errors.fileno(),
        )
        check()
        if directory is not None and len(retired) != len(started):
            raise RuntimeError("whole-tree retirement was not established")
        if code != 0:
            raise ValueError(f"supervised command failed: {code}")
        output.seek(0)
        return output.read(MAX_OUTPUT + 1)


def _callback(
    policy: dict[str, Any], root: Path, expected: bytes
) -> Callable[[bytes, Claim], bytes]:
    def execute(payload: bytes, claim: Claim) -> bytes:
        if payload != expected:
            raise ValueError("queued target binding differs")
        own = _scratch_capable()
        fallback: tempfile.TemporaryDirectory[str] | None = None
        record: Path | None = None
        if own:
            directory, record = scratch.create(root, claim, Path(policy["cwd"]))
        else:
            fallback = tempfile.TemporaryDirectory(prefix="dispatch-output-", dir=root)
            directory = Path(fallback.name)
        retired: list[bool] = []
        started: list[bool] = []
        capture_dir = directory if own else None
        try:
            deadline = time.monotonic() + policy["timeout"]
            output = _capture(
                policy["argv"],
                Path(policy["cwd"]),
                deadline,
                capture_dir,
                retired,
                started,
            )
            fd, name = tempfile.mkstemp(prefix="output-", dir=directory)
            source = Path(name)
            with os.fdopen(fd, "wb") as stream:
                stream.write(output)
            validator = tuple(
                str(source) if value == "{output}" else value
                for value in policy["validator"]
            )
            receipt = _capture(
                validator, Path(policy["cwd"]), deadline, capture_dir, retired, started
            )
            if not receipt or len(receipt) > MAX_OUTPUT:
                raise ValueError("validator produced no bounded receipt")
            return receipt
        finally:
            if fallback is not None:
                fallback.cleanup()
            elif record is not None and started and len(retired) == len(started):
                scratch.retire(root, claim, directory, record)

    return execute


def worker_journal(path: Path) -> Path:
    """Validate every configured target without starting a worker or creating state."""
    value = _read_config(path)
    _budget(value["budget"])
    for policy in value["targets"].values():
        _target(policy)
    return _path(value["root"]) / "dispatch.sqlite"


def _configured(
    config_path: Path,
) -> tuple[Worker, dict[str, tuple[dict[str, Any], str]]]:
    config = _read_config(config_path)
    root = _path(config["root"])
    targets: dict[str, tuple[dict[str, Any], str]] = {}
    callbacks: dict[str, Callable[[bytes, Claim], bytes]] = {}
    for name, raw in config["targets"].items():
        if not isinstance(name, str) or not name or len(name) > 128:
            raise ValueError("invalid target name")
        policy = _target(raw)
        binding = _binding(name, raw)
        targets[name] = (policy, binding)
        callbacks[binding] = _callback(policy, root, binding.encode())
    return Worker(root, callbacks, budget=_budget(config["budget"])), targets


def configured_worker(config_path: Path) -> Worker:
    """Construct the worker from authenticated local policy; never launch work."""
    return _configured(config_path)[0]


def start_worker(config_path: Path) -> Worker:
    """Resume committed cleanup before starting worker execution."""
    worker = configured_worker(config_path)
    if (worker.root / "scratch-records").exists():
        scratch.sweep_verified(worker)
    return worker


def enqueue_target(config_path: Path, target: str, argv: tuple[str, ...]) -> str:
    """Queue only an exact registered command, without running it."""
    worker, targets = _configured(config_path)
    if target not in targets:
        raise ValueError("unknown target")
    policy, binding = targets[target]
    if argv != policy["argv"]:
        raise ValueError("command does not match target policy")
    task = secrets.token_hex(24)
    worker.enqueue(
        task,
        binding,
        binding.encode(),
        priority=policy["priority"],
        resources=policy["resources"],
    )
    return task


def target_binding(config_path: Path, target: str) -> str:
    """Compute the approved target policy digest without launching or queueing."""
    config = _read_config(config_path)
    if target not in config["targets"]:
        raise ValueError("unknown target")
    raw = config["targets"][target]
    _target(raw)
    return _binding(target, raw)


def enqueue_bound(
    config_path: Path,
    target: str,
    expected_policy_sha256: str,
    *,
    task_id: str | None = None,
) -> str:
    """Queue a preapproved target only after matching its complete policy digest."""
    worker, targets = _configured(config_path)
    if target not in targets:
        raise ValueError("unknown target")
    policy, binding = targets[target]
    if expected_policy_sha256 != binding:
        raise ValueError("target policy digest mismatch")
    task = secrets.token_hex(24) if task_id is None else task_id
    worker.enqueue(
        task,
        binding,
        binding.encode(),
        priority=policy["priority"],
        resources=policy["resources"],
    )
    return task


def serve_worker(config_path: Path, *, idle_seconds: float = 0.25) -> None:
    """Run a main-thread worker until TERM/INT, retaining uncertain claims."""
    if not 0 < idle_seconds <= 5:
        raise ValueError("invalid idle interval")
    _service_stop.clear()
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}

    def stop(_signum: int, _frame: object) -> None:
        _service_stop.set()

    try:
        for sig in previous:
            signal.signal(sig, stop)
        worker = start_worker(config_path)
        while not _service_stop.is_set():
            if worker.run_once() is None:
                _service_stop.wait(idle_seconds)
    except GroupInterrupted:
        _service_stop.set()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        _service_stop.clear()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    sub = parser.add_subparsers(dest="action", required=True)
    submit = sub.add_parser("submit")
    submit.add_argument("--target", required=True)
    submit.add_argument("argv", nargs=argparse.REMAINDER)
    status = sub.add_parser("status")
    status.add_argument("task")
    worker = sub.add_parser("worker")
    modes = worker.add_mutually_exclusive_group(required=True)
    modes.add_argument("--once", action="store_true")
    modes.add_argument("--serve", action="store_true")
    sub.add_parser("receive")
    args = parser.parse_args()
    if args.action == "submit":
        argv = args.argv[1:] if args.argv and args.argv[0] == "--" else args.argv
        print(
            json.dumps({"task": enqueue_target(args.config, args.target, tuple(argv))})
        )
    elif args.action == "status":
        phase, output = configured_worker(args.config).result(args.task)
        print(
            json.dumps(
                {
                    "phase": phase,
                    "receipt_sha256": hashlib.sha256(output).hexdigest()
                    if output is not None
                    else None,
                }
            )
        )
    elif args.action == "worker":
        if args.serve:
            serve_worker(args.config)
        else:
            claim = start_worker(args.config).run_once()
            print(json.dumps({"task": claim.task if claim else None}))
    else:
        receiver = importlib.import_module(f"{__package__}.receiver")
        receiver.serve(args.config)


if __name__ == "__main__":
    main()
