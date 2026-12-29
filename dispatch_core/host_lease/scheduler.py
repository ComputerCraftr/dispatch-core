# SPDX-License-Identifier: BSD-3-Clause
"""Private resource-aware POSIX admission, separate from the host mutex.

The module reads a `dispatch-scheduler-request-v1` JSON object on stdin:
`runtime_root` is an absolute existing private mode-0700 directory; `limits`
contains max_parallel, cpu_units, memory_bytes, disk_bytes,
min_free_memory_bytes, min_free_disk_bytes and max_load_milli; `request`
contains cpu_units, memory_bytes, disk_bytes, resources, wait_seconds and
timeout_seconds; `command` is a nonempty argv. Resource strings are
`target:/absolute/path`, `cache:/absolute/path`, `prune:/absolute/path` or
`daemon:name`. Overlapping filesystem paths conflict; equal daemon names
conflict. All participants must share the same runtime root and limits. A zero
max_load_milli disables the load threshold. macOS allows one active job.

The module emits one `dispatch-scheduler-receipt-v1` JSON line on stdout;
child stdout and stderr go to stderr. Python callers may use `run_request`.
Receipts identify job_id, generation, status, exit_code and private scratch;
errors before enrollment instead contain schema, status and error. The CLI exits
zero only for status passed. Capacity claims are not usage enforcement.
Live free memory and disk are separate incremental admission checks. Unsupported probes fail closed.

A dead owner with an absent known group receives an abandoned receipt before
release. A missing launch-group identity, live/unknown owner or surviving group
is retained. Group supervision does not cover a child that changes process
session or group, and a supervisor crash cannot prove such detached processes
retired. PID start strings and random generations are not cryptographic identity.

Fair v2 optionally accepts `legacy_lock`, an absolute path to an existing
caller-owned lock. Its path and inode are bound to the ledger profile; all
participants must agree. This bridge is for a quiescent cutover only: drain
all unmodified flock callers and prevent new raw contenders before use. A
plain flock can be released by process death while descendants survive, so it
is not safe coexistence with such raw callers. Unknown group retirement stays
reserved in the ledger. An inode change is held for explicit investigation.

Optional `docker` contains exactly `context` and `engine_id`, and the command
must begin `docker --context CONTEXT run`. The scheduler owns the CID file and
unique run label. After timeout or interruption it requests an engine-side stop
only after client retirement and rechecks the bound CID before release.
An unverified or lost CID holds the reservation and scratch;
recovery requires a previously observed matching container on the same engine,
then an independent terminal or absent result after the client group is gone.
The caller must control all clients able to restart an observed stopped
container. A run removed before it is first observed remains held. These
provisions do not cover malicious detached clients or hostile daemon changes.
"""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Protocol, cast
from uuid import uuid4

from . import legacy_bridge, scratch_retirement
from .capacity import available as _available
from .commands import groups as _groups
from .commands import process
from .docker_lifecycle import ContainerIdentity, confirmed_removal, observe, stop_owned
from .executor import target_headroom
from .platforms import supported
from .profile import expand
from .requeue import alive as requeue_alive
from .requeue import boot_identity
from .resources import resources, resources_conflict
from .runtime import RuntimePaths, create_run_scratch, resource_directory
from .scheduler_lock import SchedulerError as _SchedulerError
from .scheduler_lock import require_settled_cache
from .scheduler_lock import transaction as _transaction
from .scheduler_request import validate as _validate
from .scheduler_state import entries as _entries
from .scheduler_storage import atomic as _atomic
from .scheduler_values import duration as _duration
from .scheduler_values import has_key as _has_key
from .scheduler_values import integer as _integer
from .scheduler_values import object_fields as _object

groups = _groups
SchedulerError = _SchedulerError

_RECEIPT_SCHEMA = "dispatch-scheduler-receipt-v1"
_STATE_SCHEMA = "dispatch-scheduler-state-v1"


class SchedulerCancelled(SchedulerError):
    """A waiting request received an interrupt."""


def _ps_env() -> dict[str, str]:
    return {**os.environ, "LC_ALL": "C", "TZ": "UTC"}


def _start(pid: int) -> str:
    value = process.check_output(
        ["ps", "-p", str(pid), "-o", "lstart="], text=True, timeout=2, env=_ps_env()
    )
    result = " ".join(value.split())
    if not result:
        raise SchedulerError("process start identity unavailable")
    return result


def _start_table() -> dict[int, str]:
    """Read one bounded identity snapshot, rather than launching ps per entry."""
    output = process.check_output(
        ["ps", "-axo", "pid=,lstart="], text=True, timeout=2, env=_ps_env()
    )
    table: dict[int, str] = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            raise SchedulerError("malformed process identity snapshot")
        try:
            pid = int(parts[0])
        except ValueError as error:
            raise SchedulerError("malformed process identity snapshot") from error
        if pid <= 0 or pid in table:
            raise SchedulerError("duplicate process identity")
        table[pid] = " ".join(parts[1:])
    if not table:
        raise SchedulerError("empty process identity snapshot")
    return table


_start_cache: dict[int, str] = {}
_start_cache_time = 0.0


def _cached_start_table() -> dict[int, str]:
    # A stale positive match only delays recovery. A failed snapshot is never
    # replaced with per-entry ps calls or treated as proof of death.
    global _start_cache, _start_cache_time
    now = time.monotonic()
    if _start_cache and now - _start_cache_time < 0.5:
        return _start_cache
    table = _start_table()
    _start_cache = table
    _start_cache_time = now
    return table


def _owner_state(entry: dict[str, object], starts: dict[int, str] | None = None) -> str:
    pid = _integer(entry.get("pid"), minimum=1)
    token = entry.get("start")
    if not isinstance(token, str) or not token:
        raise SchedulerError("invalid owner identity")
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "dead"
    except (PermissionError, OverflowError):
        return "unknown"
    try:
        actual = _start(pid) if starts is None else starts.get(pid)
        if actual is None:
            return "unknown"
        return "alive" if actual == token else "dead"
    except (OSError, SchedulerError, subprocess.SubprocessError):
        return "unknown"


def _group_absent(entry: dict[str, object]) -> bool:
    pid = _integer(entry.get("group"), minimum=1)
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except (PermissionError, OverflowError):
        return False
    return False


def reservation_receipt(
    entry: dict[str, object], status: str, exit_code: int | None
) -> dict[str, object]:
    record: dict[str, object] = {
        "schema": _RECEIPT_SCHEMA,
        "job_id": entry["job_id"],
        "generation": entry["generation"],
        "status": status,
        "exit_code": exit_code,
        "scratch": entry["scratch"],
    }
    if "shard" in entry:
        record["shard_id"] = entry["shard"]
    return record


def read_state(
    directory: Path,
    limits: dict[str, object],
    lock_identity: tuple[int, int],
    profile: str,
) -> dict[str, object]:
    path = directory / "state.json"
    if not path.exists() and not path.is_symlink():
        return {
            "schema": _STATE_SCHEMA,
            "limits": limits,
            "next_ticket": 0,
            "entries": [],
            "lock_identity": list(lock_identity),
            "profile": profile,
        }
    if path.is_symlink() or not path.is_file():
        raise SchedulerError("unsafe scheduler state")
    if path.stat().st_size > 16 * 1024 * 1024:
        raise SchedulerError("scheduler state exceeds size bound")
    raw: object = json.loads(path.read_bytes())
    state_keys = {"schema", "limits", "next_ticket", "entries", "lock_identity"}
    if _has_key(raw, "profile"):
        state_keys.add("profile")
    state = _object(raw, state_keys)
    stored_profile = state.get("profile", "v1")
    if stored_profile != profile:
        raise SchedulerError("scheduler profile differs; drain and migrate explicitly")
    if (
        state["schema"] != _STATE_SCHEMA
        or state["limits"] != limits
        or state["lock_identity"] != list(lock_identity)
        or not isinstance(state["entries"], list)
    ):
        raise SchedulerError("scheduler state or configured limits differ")
    _integer(state["next_ticket"])
    return state


def _recover_receipt(
    directory: Path,
    entry: dict[str, object],
    receipt: Path,
    phase: object,
    scratch_value: str,
) -> bool:
    """Validate or publish a recovery receipt; retain unconfirmed completions."""
    if receipt.is_file():
        raw: object = json.loads(receipt.read_bytes())
        if not isinstance(raw, dict):
            raise SchedulerError("completion receipt mismatch")
        receipt_data = cast(dict[str, object], raw)
        status = receipt_data.get("status")
        code = receipt_data.get("exit_code")
        if (
            receipt_data.get("job_id") != entry["job_id"]
            or receipt_data.get("generation") != entry["generation"]
            or receipt_data.get("schema") != _RECEIPT_SCHEMA
            or receipt_data.get("scratch") != entry["scratch"]
            or status
            not in {
                "passed",
                "failed",
                "timeout",
                "interrupted",
                "error",
                "unverified",
                "abandoned",
                "requeue",
            }
            or (code is not None and type(code) is not int)
            or (status == "passed" and (type(code) is not int or code != 0))
            or (status == "failed" and (type(code) is not int or code == 0))
            or (
                status in {"timeout", "error", "unverified", "abandoned", "requeue"}
                and code is not None
            )
            or (status == "interrupted" and (type(code) is not int or code < 128))
        ):
            raise SchedulerError("completion receipt mismatch")
        if status == "requeue":
            if phase != "waiting" or scratch_value:
                raise SchedulerError("requeue receipt does not match waiting state")
            _atomic(
                directory / f"receipt-{entry['job_id']}-abandoned.json",
                reservation_receipt(entry, "abandoned", None),
            )
    elif phase == "completed":
        return False
    else:
        _atomic(receipt, reservation_receipt(entry, "abandoned", None))
    return True


def _recover_abandoned(
    directory: Path, entry: dict[str, object], phase: object, docker_result: str | None
) -> bool:
    """Recover only safely owned scratch and authenticated completed receipts."""
    scratch_value = cast(str, entry["scratch"])
    scratch = Path(scratch_value) if scratch_value else None
    group_safe = (entry["group"] is not None and _group_absent(entry)) or (
        entry["group"] is None and phase in {"waiting", "reserved"}
    )
    if scratch is not None:
        if (
            scratch.parent == directory
            and not group_safe
            and scratch_retirement.pending(scratch)
        ):
            return False
        if (
            scratch.parent == directory
            and group_safe
            and scratch_retirement.resume(scratch, entry)
        ):
            return True
        if scratch.parent != directory or scratch.is_symlink() or not scratch.is_dir():
            raise SchedulerError("unsafe abandoned scratch")
        receipt = scratch / "receipt.json"
    else:
        if phase not in {"waiting", "reserved"}:
            raise SchedulerError("missing active scratch")
        receipt = directory / f"receipt-{entry['job_id']}.json"
    if receipt.is_symlink():
        raise SchedulerError("unsafe completion receipt")
    if not _recover_receipt(directory, entry, receipt, phase, scratch_value):
        return False
    if docker_result is not None:
        recorded: object = json.loads(receipt.read_bytes())
        if not isinstance(recorded, dict):
            raise SchedulerError("invalid Docker recovery receipt")
        durable = cast(dict[str, object], recorded)
        durable["docker"] = entry["docker"]
        durable["docker_observation"] = docker_result
        _atomic(receipt, durable)
    if scratch is not None and group_safe:
        scratch_retirement.recover(scratch, entry, _atomic)

    return True


def read_cid(path: Path) -> str:
    """Read only an owned single-link CID file through its pinned descriptor."""
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_mode & 0o022
            or info.st_size > 65
        ):
            raise ValueError("unsafe CID file")
        return stream.read(66).decode("ascii").strip()


def _recover_container(
    directory: Path, entry: dict[str, object], already_probed: bool
) -> tuple[str, str | None]:
    """Bound recovery to one engine observation and retain uncertain ownership."""
    phase = entry["phase"]
    if "docker" not in entry or phase not in {
        "launching",
        "running",
        "uncertain",
        "completed",
    }:
        return "none", None
    docker = _object(entry["docker"], {"context", "engine_id", "cid", "label"})
    if not all(isinstance(docker[k], str) for k in ("context", "engine_id", "label")):
        return "keep", None
    if already_probed:
        return "defer", None
    try:
        cid = docker["cid"]
        if (
            cid is None
            and phase == "uncertain"
            and docker["label"] == entry["generation"]
        ):
            root = Path(str(entry["scratch"]))
            if (
                root.parent != directory
                or root.is_symlink()
                or root.stat().st_uid != os.getuid()
            ):
                return "keep", None
            cid = read_cid(root / "docker.cid")
        if not isinstance(cid, str):
            return "keep", None
        identity = ContainerIdentity(
            cast(str, docker["context"]),
            cast(str, docker["engine_id"]),
            cid,
            "dispatch.scheduler",
            cast(str, docker["label"]),
        )
        if docker["cid"] is None:
            if not confirmed_removal(identity):
                return "pending", None
            entry["docker"] = {**docker, "cid": cid}
            return "ready", "absent"
        observed = observe(identity, timeout=1)
    except (OSError, ValueError):
        return "pending", None
    return (
        ("ready", observed) if observed in {"terminal", "absent"} else ("pending", None)
    )


def _recovery_owner(entry: dict[str, object], starts: dict[int, str]) -> str:
    if entry["phase"] == "bridge-uncertain":
        return "keep"
    if entry["phase"] == "requeue":
        record = _object(entry.get("resume"), {"token_hash", "boot", "expires"})
        return (
            "keep"
            if requeue_alive(record, now=time.monotonic(), boot=boot_identity())
            else "drop"
        )
    return "process" if _owner_state(entry, starts) == "dead" else "keep"


def recover_entries(
    directory: Path, state: dict[str, object]
) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    deferred: list[dict[str, object]] = []
    docker_probed = False
    probed_pending: dict[str, object] | None = None
    entries = _entries(state)
    try:
        starts = _cached_start_table() if entries else {}
    except (OSError, SchedulerError, subprocess.SubprocessError):
        starts = {}
    for entry in entries:
        owner = _recovery_owner(entry, starts)
        if owner == "keep":
            result.append(entry)
            continue
        if owner == "drop":
            continue
        phase = entry["phase"]
        docker_result: str | None = None
        if phase == "launching" or (
            phase in {"running", "uncertain"}
            and (entry["group"] is None or not _group_absent(entry))
        ):
            result.append(entry)
            continue
        action, docker_result = _recover_container(directory, entry, docker_probed)
        if action == "keep":
            result.append(entry)
            continue
        if action == "defer":
            deferred.append(entry)
            continue
        if action in {"ready", "pending"}:
            docker_probed = True
        if action == "pending":
            probed_pending = entry
            continue
        if not _recover_abandoned(directory, entry, phase, docker_result):
            result.append(entry)
    result.extend(deferred)
    if probed_pending is not None:
        result.append(probed_pending)
    state["entries"] = result
    return result


def fits(
    entry: dict[str, object],
    active: list[dict[str, object]],
    limits: dict[str, object],
    directory: Path,
    earlier: tuple[dict[str, object], ...] = (),
) -> bool:
    require_settled_cache(directory)
    if earlier and (sys.platform != "darwin" or active):
        return False
    if len(active) >= _integer(limits["max_parallel"], minimum=1):
        return False
    keys = cast(list[str], entry["resources"])
    if any(
        resources_conflict(keys, cast(list[str], item["resources"])) for item in active
    ):
        return False
    claimed = {
        name: _integer(cast(dict[str, object], entry["claims"])[name])
        + sum(
            _integer(cast(dict[str, object], item["claims"])[name]) for item in active
        )
        for name in ("cpu_units", "memory_bytes", "disk_bytes")
    }
    if any(claimed[name] > _integer(limits[name]) for name in claimed):
        return False
    cpus, memory, disk, load = _available(directory)
    # On an idle Mac the measured memory budget is host-wide. An oversized
    # waiter keeps its ticket and priority as soon as it can fit again.
    room = memory - _integer(limits["min_free_memory_bytes"])
    if any(
        _integer(cast(dict[str, object], older["claims"])["memory_bytes"]) <= room
        for older in earlier
    ):
        return False
    disk = target_headroom(keys, disk)
    incoming = cast(dict[str, object], entry["claims"])
    if (
        memory <= 0
        or claimed["cpu_units"] > cpus
        or memory
        < _integer(incoming["memory_bytes"]) + _integer(limits["min_free_memory_bytes"])
        or disk
        < _integer(incoming["disk_bytes"]) + _integer(limits["min_free_disk_bytes"])
    ):
        return False
    max_load = _integer(limits["max_load_milli"])
    return max_load == 0 or load * 1000 <= max_load


class ReservationUpdate(Protocol):
    def __call__(
        self,
        phase: str,
        *,
        group: int | None = None,
        receipt: dict[str, object] | None = None,
        remove: bool = False,
        docker_cid: str | None = None,
        admitted_scratch: str | None = None,
    ) -> None: ...


def _supervise_request(
    command: list[str],
    request: dict[str, object],
    entry: dict[str, object],
    paths: RuntimePaths,
    pending: list[int],
    bridge_identity: legacy_bridge.Identity | None,
    bridge_fd: int | None,
    docker_config: dict[str, object] | None,
    generation: str,
    stdout: int | None,
    update: ReservationUpdate,
) -> dict[str, object]:
    def started(group: int) -> None:
        update("running", group=group)

    last_probe = 0.0
    bridge_failed = False
    last_docker_observation: str | None = None

    active_container: ContainerIdentity | None = None

    def check_docker() -> bool:
        nonlocal last_docker_observation, active_container
        active_container = None
        if docker_config is None:
            return True
        last_docker_observation = "invalid-cidfile"
        path = paths.run_dir / "docker.cid"
        try:
            cid = read_cid(path)
            identity = ContainerIdentity(
                cast(str, docker_config["context"]),
                cast(str, docker_config["engine_id"]),
                cid,
                "dispatch.scheduler",
                generation,
            )
            stored = cast(dict[str, object], entry["docker"])
            if stored["cid"] is not None and stored["cid"] != cid:
                last_docker_observation = "cid-changed"
                return False
            observed = observe(identity, timeout=1)
            last_docker_observation = observed
            if observed in {"active", "terminal"}:
                if stored["cid"] is None:
                    update("running", docker_cid=cid)
                if observed == "active":
                    active_container = identity
                return observed == "terminal"
            if (
                observed == "absent"
                and stored["cid"] is None
                and confirmed_removal(identity)
            ):
                update("running", docker_cid=cid)
                return True
            return observed == "absent" and stored["cid"] == cid
        except (OSError, ValueError, UnicodeError):
            return False

    def check_cancelled() -> None:
        nonlocal last_probe, bridge_failed
        if pending:
            raise groups.GroupInterrupted(pending[0])
        if bridge_identity is not None and bridge_fd is not None:
            try:
                legacy_bridge.verify(bridge_fd, bridge_identity)
            except SchedulerError:
                bridge_failed = True
                raise
        if docker_config is not None and time.monotonic() - last_probe >= 1:
            last_probe = time.monotonic()
            check_docker()

    def tree_retired() -> None:
        if request["_retire_scratch"]:
            scratch_retirement.attest(paths.run_dir, entry, _atomic)

    try:
        exit_code = groups.run_group(
            command,
            timeout=_duration(request["timeout_seconds"], maximum=86400),
            on_spawn=started,
            on_tree_retired=tree_retired,
            check=check_cancelled,
            stdout=stdout,
        )
        status = "passed" if exit_code == 0 else "failed"
    except groups.GroupInterrupted as error:
        exit_code = 128 + int(error.signum)
        status = "interrupted"
    except TimeoutError:
        exit_code = None
        status = "timeout"
    except groups.GroupUnverified as error:
        result = reservation_receipt(entry, "unverified", None)
        result["error"] = str(error)[:500]
        result["group"] = entry["group"]
        if docker_config is not None:
            result["docker"] = entry["docker"]
            result["docker_observation"] = last_docker_observation
        update("bridge-uncertain" if bridge_failed else "uncertain", receipt=result)
        return result
    except BaseException as error:
        if not isinstance(error, Exception):
            raise
        if bridge_failed:
            result = reservation_receipt(entry, "unverified", None)
            result["error"] = str(error)[:500]
            update("bridge-uncertain", receipt=result)
            return result
        if docker_config is not None:
            result = reservation_receipt(entry, "unverified", None)
            result["error"] = str(error)[:500]
            update("uncertain", receipt=result)
            return result
        result = reservation_receipt(entry, "error", None)
        result["error"] = str(error)[:500]
        update("completed", receipt=result)
        update("completed", remove=True)
        return result
    retired = check_docker()
    if status in {"timeout", "interrupted"} and active_container is not None:
        stop_owned(active_container)
        # Re-authenticate even when stop lost its reply or the run exited concurrently.
        retired = check_docker()
    if not retired:
        result = reservation_receipt(entry, "unverified", None)
        result["client_status"] = status
        result["docker"] = entry["docker"]
        result["docker_observation"] = last_docker_observation
        update("uncertain", receipt=result)
        return result
    result = reservation_receipt(entry, status, exit_code)
    if docker_config is not None:
        result["docker"] = entry["docker"]
        result["docker_observation"] = last_docker_observation
    update("completed", receipt=result)
    if request["_retire_scratch"]:
        scratch_retirement.retire(paths.run_dir, entry, result, _atomic)
    update("completed", remove=True)
    return result


def run_request(value: object, *, stdout: int | None = None) -> dict[str, object]:
    """Queue, supervise, durably record, then release one resource reservation."""
    from .scheduler_admission import admission_failure as _admission_failure
    from .scheduler_admission import enroll_request as _enroll_request
    from .scheduler_admission import wait_for_reservation as _wait_for_reservation

    if os.name != "posix" or not supported(sys.platform):
        raise SchedulerError("scheduler requires a supported POSIX platform")
    root, limits, request, command, docker_config, fair_id = _validate(
        expand(value), resources
    )
    legacy_path = request["_legacy_lock"]
    bridge_identity = (
        legacy_bridge.identify(cast(str, legacy_path))
        if legacy_path is not None
        else None
    )
    profile = (
        "v1"
        if fair_id is None
        else "fair-v2:"
        + (
            json.dumps(
                [bridge_identity.path, bridge_identity.device, bridge_identity.inode],
                separators=(",", ":"),
            )
            if bridge_identity is not None
            else "no-bridge"
        )
    )
    bridge_fd: int | None = None
    directory = resource_directory(root, "scheduler")
    paths: RuntimePaths | None = None
    job_id, generation = uuid4().hex, uuid4().hex
    pid, start = os.getpid(), _start(os.getpid())
    deadline = time.monotonic() + _duration(request["wait_seconds"], maximum=3600)
    entry: dict[str, object] = {
        "job_id": job_id,
        "generation": generation,
        "pid": pid,
        "start": start,
        "ticket": 0,
        "phase": "waiting",
        "group": None,
        "claims": {
            name: request[name] for name in ("cpu_units", "memory_bytes", "disk_bytes")
        },
        "resources": sorted(cast(list[str], request["resources"])),
        "scratch": "",
    }
    if fair_id is not None:
        entry["shard"] = fair_id
    if docker_config is not None:
        entry["docker"] = {**docker_config, "cid": None, "label": generation}
    pending: list[int] = []

    def interrupted(signum: int, _frame: object) -> None:
        if not pending:
            pending.append(signum)

    if threading.current_thread() is not threading.main_thread():
        raise SchedulerError("scheduler requires the main thread")
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in previous:
        signal.signal(sig, interrupted)
    enrolled = [False]
    entry_ref = [entry]
    spawn_may_exist = False

    def transaction_deadline() -> float:
        # Teardown must get a fresh bounded attempt after the admission deadline.
        return time.monotonic() + 5

    def update(
        phase: str,
        *,
        group: int | None = None,
        receipt: dict[str, object] | None = None,
        remove: bool = False,
        docker_cid: str | None = None,
        admitted_scratch: str | None = None,
    ) -> None:
        with _transaction(directory, transaction_deadline()) as lock_identity:
            state = read_state(directory, limits, lock_identity, profile)
            entries = recover_entries(directory, state)
            own = next(
                (
                    item
                    for item in entries
                    if item["job_id"] == job_id and item["generation"] == generation
                ),
                None,
            )
            if own is None:
                raise SchedulerError("scheduler reservation is missing")
            if receipt is not None:
                receipt_path = (
                    paths.run_dir / "receipt.json"
                    if paths is not None
                    else directory / f"receipt-{job_id}.json"
                )
                _atomic(receipt_path, receipt)
            own["phase"] = phase
            if admitted_scratch is not None:
                own["scratch"] = admitted_scratch
                entry["scratch"] = admitted_scratch
            if docker_cid is not None:
                stored = _object(
                    own.get("docker"), {"context", "engine_id", "cid", "label"}
                )
                stored["cid"] = docker_cid
                own["docker"] = stored
                entry["docker"] = stored
            if group is not None:
                entry["group"] = group
                own["group"] = group
            if remove:
                if bridge_identity is not None and bridge_fd is not None:
                    try:
                        legacy_bridge.verify(bridge_fd, bridge_identity)
                    except SchedulerError:
                        own["phase"] = "bridge-uncertain"
                        state["entries"] = entries
                        _atomic(directory / "state.json", state)
                        raise
                entries.remove(own)
            state["entries"] = entries
            _atomic(directory / "state.json", state)
            if remove and bridge_identity is not None and bridge_fd is not None:
                try:
                    legacy_bridge.verify(bridge_fd, bridge_identity)
                except SchedulerError:
                    own["phase"] = "bridge-uncertain"
                    entries.append(own)
                    state["entries"] = entries
                    _atomic(directory / "state.json", state)
                    raise

    try:
        entry, duplicate = _enroll_request(
            directory,
            deadline,
            limits,
            profile,
            fair_id,
            request,
            entry,
            pid,
            start,
            job_id,
            generation,
            docker_config,
            enrolled,
            entry_ref,
        )
        if duplicate is not None:
            return duplicate
        _wait_for_reservation(
            directory, deadline, limits, profile, job_id, generation, pending
        )
        if pending:
            raise SchedulerCancelled(
                f"reserved request interrupted by signal {pending[0]}"
            )
        if bridge_identity is not None:
            bridge_fd = legacy_bridge.acquire(bridge_identity)
        paths = create_run_scratch(root, "scheduler")
        if paths.resource_dir != directory:
            raise SchedulerError("resource directory changed after admission")
        update("reserved", admitted_scratch=str(paths.run_dir))
        if request["_retire_scratch"]:
            scratch_retirement.mark(paths.run_dir, entry, _atomic)
        if docker_config is not None:
            command = [
                *command[:4],
                "--cidfile",
                str(paths.run_dir / "docker.cid"),
                "--label",
                f"dispatch.scheduler={generation}",
                *command[4:],
            ]
        # Persist this state before spawning. An owner death before on_spawn is
        # deliberately unrecoverable: the child group identity may be unknown.
        update("launching")

        spawn_may_exist = True
        return _supervise_request(
            command,
            request,
            entry,
            paths,
            pending,
            bridge_identity,
            bridge_fd,
            docker_config,
            generation,
            stdout,
            update,
        )
    except BaseException as error:
        entry = entry_ref[0]
        failure = _admission_failure(
            error,
            enrolled[0],
            spawn_may_exist,
            fair_id,
            paths,
            pending,
            directory,
            limits,
            profile,
            job_id,
            generation,
            request,
            entry,
            update,
        )
        if failure is not None:
            return failure
        raise
    finally:
        if bridge_fd is not None:
            os.close(bridge_fd)
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def main() -> None:
    """Read one bounded JSON request; emit one JSON receipt, child output to stderr."""
    try:
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("scheduler request too large")
        value: object = json.loads(raw)
        result = run_request(value, stdout=2)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")), flush=True)
        code = result.get("exit_code")
        if result.get("status") == "passed":
            return
        raise SystemExit(code if type(code) is int and 0 < code < 256 else 1)
    except (
        OSError,
        ValueError,
        SchedulerError,
        TimeoutError,
        subprocess.SubprocessError,
    ) as error:
        print(
            json.dumps(
                {"schema": _RECEIPT_SCHEMA, "status": "error", "error": str(error)},
                sort_keys=True,
                separators=(",", ":"),
            ),
            flush=True,
        )
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
