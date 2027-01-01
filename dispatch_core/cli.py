# SPDX-License-Identifier: BSD-3-Clause
"""Owner-configured exact-argv queue and supervised local worker."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib
import json
import os
import re
import secrets
import signal
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from verified_tooling.process import linux_reaper
from verified_tooling.process.process_group import GroupInterrupted, run_group

from . import database, lifecycle, scratch, workloads
from .fields import arguments, fields, pairs, strings
from .worker import MAX_OUTPUT, Budget, Claim, Resources, RetiredFailure, Worker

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


def _resolved(name: str, raw: Any) -> tuple[dict[str, Any], str]:
    if "contract" in raw:
        policy = workloads.resolve(name, raw, producer=False)
        attachment = policy.pop("attachment", None)
        result = _target(policy) | {"authority": (name, raw)}
        if attachment is not None:
            result["attachment"] = attachment
        return result, raw["contract_sha256"]
    return _target(raw), _binding(name, raw)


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


def check_parameters(path: Path, expected: bytes, identity: tuple[int, int]) -> None:
    before = path.lstat()
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or before.st_mode & 0o077
        or before.st_size != len(expected)
        or (before.st_dev, before.st_ino) != identity
    ):
        raise ValueError("routed parameters changed")
    content = path.read_bytes()
    after = path.lstat()
    if (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ) or content != expected:
        raise ValueError("routed parameters changed")


def _check_optional_parameters(
    path: Path | None, expected: bytes | None, identity: tuple[int, int] | None
) -> None:
    if path is None:
        return
    if expected is None or identity is None:
        raise ValueError("missing routed parameter identity")
    check_parameters(path, expected, identity)


class _RoutedFailure(Exception):
    def __init__(self, category: str, output: bytes) -> None:
        self.category = category
        self.output = output
        super().__init__("supervised routed command failed")


def _capture(
    argv: tuple[str, ...],
    cwd: Path,
    deadline: float,
    directory: Path | None,
    retired: list[bool],
    started: list[bool],
    parameter_file: Path | None = None,
    lease_check: Callable[[], None] | None = None,
) -> bytes:
    environment = os.environ.copy()
    if parameter_file is not None and "request" in json.loads(
        parameter_file.read_bytes()
    ):
        environment = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(parameter_file.parent),
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    environment.pop("OPENSSL_CONF", None)
    if directory is not None:
        environment.update(
            {"TMPDIR": str(directory), "TMP": str(directory), "TEMP": str(directory)}
        )
    if parameter_file is not None:
        environment["DISPATCH_PARAMETERS_FILE"] = str(parameter_file)
    else:
        environment.pop("DISPATCH_PARAMETERS_FILE", None)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        if (
            parameter_file is not None
            and directory is not None
            and started
            and len(retired) == len(started)
        ):
            raise _RoutedFailure("execution_timeout", b"")
        raise TimeoutError("target timeout")
    with (
        tempfile.TemporaryFile(dir=directory) as output,
        tempfile.TemporaryFile(dir=directory) as errors,
    ):

        def check() -> None:
            if lease_check is not None:
                lease_check()
            if _service_stop.is_set():
                raise InterruptedError("worker stop requested")
            if any(
                os.fstat(stream.fileno()).st_size > MAX_OUTPUT
                for stream in (output, errors)
            ):
                raise ValueError("output exceeds limit")

        started.append(True)
        try:
            code = run_group(
                argv,
                cwd=cwd,
                env=environment,
                on_tree_retired=(lambda: retired.append(True))
                if directory is not None
                else None,
                timeout=remaining,
                check=check,
                stdout=output.fileno(),
                stderr=errors.fileno(),
            )
        except TimeoutError as error:
            if parameter_file is None:
                raise
            output.seek(0)
            errors.seek(0)
            raise _RoutedFailure(
                "execution_timeout", (output.read(32768) + errors.read(32768))[:65536]
            ) from error
        check()
        if directory is not None and len(retired) != len(started):
            raise RuntimeError("whole-tree retirement was not established")
        if code != 0:
            if parameter_file is not None:
                output.seek(0)
                errors.seek(0)
                raise _RoutedFailure(
                    "execution_nonzero",
                    (output.read(32768) + errors.read(32768))[:65536],
                )
            raise ValueError(f"supervised command failed: {code}")
        output.seek(0)
        return output.read(MAX_OUTPUT + 1)


def _recheck(policy: dict[str, Any]) -> None:
    if "authority" in policy:
        name, raw = policy["authority"]
        if _resolved(name, raw)[0] != policy:
            raise ValueError("worker authority changed")


def _callback(
    policy: dict[str, Any],
    root: Path,
    expected: bytes,
    lease_check: Callable[[], None] | None = None,
    lease_commit_check: Callable[[], None] | None = None,
) -> Callable[[bytes, Claim], bytes]:
    def execute(payload: bytes, claim: Claim) -> bytes:
        parameters: bytes | None = None
        if payload != expected:
            envelope = fields(
                json.loads(payload, object_pairs_hook=pairs),
                {"schema", "binding", "parameters"},
            )
            if (
                envelope["schema"] != "dispatch-routed-v1"
                or envelope["binding"].encode() != expected
                or not isinstance(envelope["parameters"], str)
            ):
                raise ValueError("queued target binding differs")
            parameters = base64.b64decode(envelope["parameters"], validate=True)
            if lease_check is None or lease_commit_check is None:
                raise ValueError("routed work requires a monitored lease")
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
        failure: _RoutedFailure | None = None
        parameter_file: Path | None = None
        parameter_identity: tuple[int, int] | None = None
        try:
            if parameters is not None:
                parameter_fd, parameter_name = tempfile.mkstemp(
                    prefix="parameters-", dir=directory
                )
                parameter_file = Path(parameter_name)
                with os.fdopen(parameter_fd, "wb") as stream:
                    stream.write(parameters)
                    info = os.fstat(stream.fileno())
                    parameter_identity = (info.st_dev, info.st_ino)
            if parameters is not None:
                lifecycle.progress(root, claim, "admitting", "running")
            deadline = time.monotonic() + policy["timeout"]
            _recheck(policy)
            output = _capture(
                policy["argv"],
                Path(policy["cwd"]),
                deadline,
                capture_dir,
                retired,
                started,
                parameter_file,
                lease_check,
            )
            _check_optional_parameters(parameter_file, parameters, parameter_identity)
            fd, name = tempfile.mkstemp(prefix="output-", dir=directory)
            source = Path(name)
            with os.fdopen(fd, "wb") as stream:
                stream.write(output)
            validator = tuple(
                str(source) if value == "{output}" else value
                for value in policy["validator"]
            )
            _recheck(policy)
            receipt = _capture(
                validator,
                Path(policy["cwd"]),
                deadline,
                capture_dir,
                retired,
                started,
                parameter_file,
                lease_check,
            )
            _check_optional_parameters(parameter_file, parameters, parameter_identity)
            _recheck(policy)
            if not receipt or len(receipt) > MAX_OUTPUT:
                raise ValueError("validator produced no bounded receipt")
            return receipt
        except _RoutedFailure as error:
            _check_optional_parameters(parameter_file, parameters, parameter_identity)
            failure = error
            raise
        finally:
            if fallback is not None:
                fallback.cleanup()
            elif record is not None and started and len(retired) == len(started):
                if parameters is not None:
                    lifecycle.progress(root, claim, "running", "killing_tree")
                    lifecycle.progress(root, claim, "killing_tree", "cleaning_scratch")
                scratch.retire(root, claim, directory, record)
                scratch.record_tree_retired(root, claim, len(retired))
                if failure is not None:
                    raise RetiredFailure(failure.category, failure.output) from failure

    return execute


def worker_journal(path: Path) -> Path:
    """Validate every configured target without starting a worker or creating state."""
    value = _read_config(path)
    _budget(value["budget"])
    for name, policy in value["targets"].items():
        _resolved(name, policy)
    return _path(value["root"]) / "dispatch.sqlite"


def _configured(
    config_path: Path,
    lease_check: Callable[[], None] | None = None,
    lease_commit_check: Callable[[], None] | None = None,
) -> tuple[Worker, dict[str, tuple[dict[str, Any], str]]]:
    config = _read_config(config_path)
    root = _path(config["root"])
    targets: dict[str, tuple[dict[str, Any], str]] = {}
    callbacks: dict[str, Callable[[bytes, Claim], bytes]] = {}
    for name, raw in config["targets"].items():
        if not isinstance(name, str) or not name or len(name) > 128:
            raise ValueError("invalid target name")
        policy, binding = _resolved(name, raw)
        targets[name] = (policy, binding)
        callbacks[binding] = _callback(
            policy, root, binding.encode(), lease_check, lease_commit_check
        )
    return Worker(
        root,
        callbacks,
        budget=_budget(config["budget"]),
        lease_check=lease_check,
        lease_commit_check=lease_commit_check,
    ), targets


def configured_worker(config_path: Path) -> Worker:
    """Construct the worker from authenticated local policy; never launch work."""
    return _configured(config_path)[0]


def start_worker(
    config_path: Path,
    *,
    lease_check: Callable[[], None] | None = None,
    lease_commit_check: Callable[[], None] | None = None,
) -> Worker:
    """Resume committed cleanup before starting worker execution."""
    worker = _configured(config_path, lease_check, lease_commit_check)[0]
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
    return _resolved(target, raw)[1]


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


def routed_caps(config_path: Path, target: str) -> tuple[int, int, int, int]:
    """Return the exact configured lane charges and timeout without queuing."""
    config = _read_config(config_path)
    if target not in config["targets"]:
        raise ValueError("unknown target")
    policy, _ = _resolved(target, config["targets"][target])
    resource: Resources = policy["resources"]
    return resource.cpu, resource.memory, resource.disk, policy["timeout"]


def enqueue_routed(
    config_path: Path, target: str, binding: str, task: str, parameters: bytes
) -> str:
    """Persist a prevalidated routed payload under the exact local policy."""
    worker, targets = _configured(config_path)
    if target not in targets:
        raise ValueError("unknown target")
    policy, actual = targets[target]
    if actual != binding or len(parameters) > 32000:
        raise ValueError("routed policy mismatch or oversized parameters")
    if re.fullmatch(r"[0-9a-f]{64}", task) is None:
        raise ValueError("invalid routed task")
    from . import routing

    if routing.parameters(parameters) != parameters:
        raise ValueError("noncanonical routed parameters")
    data = json.loads(parameters, object_pairs_hook=pairs)
    authority = policy.get("authority")
    if "request" in data:
        if (
            not authority
            or policy.get("attachment")
            or not workloads.accepts_request(authority[1], producer=False)
        ):
            raise ValueError("unapproved request format")
    elif authority and authority[1]["capability"] == "opaque-runner-v1":
        raise ValueError("expected opaque request")
    if "attachment" in data and policy.get("attachment") != "sha256-bytes-v1":
        raise ValueError("attachment not authorized for worker lane")
    resources = policy["resources"]
    for key in ("cpu", "memory", "disk", "timeout"):
        bound = policy["timeout"] if key == "timeout" else getattr(resources, key)
        if type(data[key]) is not int or data[key] != bound:
            raise ValueError("routed resource differs from local policy")
    payload = routing.worker_input(binding, parameters)
    worker.enqueue(
        task,
        binding,
        payload,
        routed=True,
        priority=policy["priority"],
        resources=policy["resources"],
    )
    return task


def routed_capacity(config_path: Path) -> tuple[int, tuple[int, int, int]]:
    """Snapshot the same durable charges enforced by the worker admission."""
    worker = configured_worker(config_path)
    with database.transaction(worker.root / "dispatch.sqlite") as db:
        rows = db.execute(lifecycle.ACTIVE).fetchall()
    used = [0, 0, 0]
    for (raw,) in rows:
        if not isinstance(raw, str) or not raw:
            raise ValueError("unknown active resource charge")
        value = fields(
            json.loads(raw, object_pairs_hook=pairs),
            {"cpu", "memory", "disk", "exclusive"},
        )
        resource = Resources(
            value["cpu"], value["memory"], value["disk"], strings(value["exclusive"])
        )
        for index, number in enumerate((resource.cpu, resource.memory, resource.disk)):
            used[index] += number
    budget = worker.budget
    capacity = tuple(
        max(0, limit - amount)
        for limit, amount in zip(
            (budget.cpu, budget.memory, budget.disk), used, strict=True
        )
    )
    return max(0, budget.max_jobs - len(rows)), (capacity[0], capacity[1], capacity[2])


def routed_limits(config_path: Path, target: str) -> Resources:
    """Return an authenticated local lane's fixed admission charge."""
    _, targets = _configured(config_path)
    if target not in targets:
        raise ValueError("unknown target")
    return cast(Resources, targets[target][0]["resources"])


def routed_fits(config_path: Path, target: str) -> bool:
    """Check fixed local lane charge against the current durable claims."""
    worker, targets = _configured(config_path)
    if target not in targets:
        raise ValueError("unknown target")
    wanted: Resources = targets[target][0]["resources"]
    with database.transaction(worker.root / "dispatch.sqlite") as db:
        rows = db.execute(lifecycle.ACTIVE).fetchall()
    if len(rows) >= worker.budget.max_jobs:
        return False
    active: list[Resources] = []
    for (raw,) in rows:
        if not isinstance(raw, str) or not raw:
            raise ValueError("unknown active resource charge")
        value = fields(
            json.loads(raw, object_pairs_hook=pairs),
            {"cpu", "memory", "disk", "exclusive"},
        )
        active.append(
            Resources(
                value["cpu"],
                value["memory"],
                value["disk"],
                strings(value["exclusive"]),
            )
        )
    return (
        sum(x.cpu for x in active) + wanted.cpu <= worker.budget.cpu
        and sum(x.memory for x in active) + wanted.memory <= worker.budget.memory
        and sum(x.disk for x in active) + wanted.disk <= worker.budget.disk
        and not any(set(x.exclusive) & set(wanted.exclusive) for x in active)
    )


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


def _route(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.on_renewal and not (args.ready_only or args.after_task):
        parser.error("--on-renewal requires --ready-only or --after-task")
    module = "kinds" if args.kind else "approval"
    producer = importlib.import_module(f"{__package__}.{module}")
    if args.source_id is not None and not args.kind:
        parser.error("--source-id requires --kind")
    if args.after_task is not None and not args.kind:
        parser.error("--after-task requires --kind")
    if args.ready_only and not args.kind:
        parser.error("--ready-only requires --kind")
    task = (
        producer.submit(
            args.config,
            args.kind,
            args.source_id,
            after_task=args.after_task,
            ready_only=args.ready_only,
            on_renewal=args.on_renewal,
        )
        if args.kind
        else producer.submit(args.config, args.task)
    )
    print(
        json.dumps(
            {
                "armed"
                if args.after_task is not None or args.ready_only
                else "task": task
            }
        )
    )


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
    route = sub.add_parser("route")
    route_mode = route.add_mutually_exclusive_group(required=True)
    route_mode.add_argument("--task")
    route_mode.add_argument("--kind")
    route.add_argument("--source-id")
    route.add_argument("--on-renewal", action="store_true")
    timing = route.add_mutually_exclusive_group()
    timing.add_argument("--after-task")
    timing.add_argument("--ready-only", action="store_true")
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
    elif args.action == "route":
        _route(parser, args)
    else:
        receiver = importlib.import_module(f"{__package__}.receiver")
        receiver.serve(args.config)


if __name__ == "__main__":
    main()
