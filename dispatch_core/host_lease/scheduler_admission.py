# SPDX-License-Identifier: BSD-3-Clause
"""Admission and rollback transactions for the scheduler."""

from __future__ import annotations

import time
from pathlib import Path
from typing import cast

from . import scheduler as owner
from .requeue import boot_identity, create_record
from .requeue import valid as valid_requeue
from .runtime import RuntimePaths
from .scheduler_lock import transaction as _transaction
from .scheduler_storage import atomic as _atomic
from .scheduler_values import integer as _integer
from .scheduler_values import object_fields as _object


def enroll_request(
    directory: Path,
    deadline: float,
    limits: dict[str, object],
    profile: str,
    fair_id: str | None,
    request: dict[str, object],
    entry: dict[str, object],
    pid: int,
    start: str,
    job_id: str,
    generation: str,
    docker_config: dict[str, object] | None,
    enrolled: list[bool],
    entry_ref: list[dict[str, object]],
) -> tuple[dict[str, object], dict[str, object] | None]:
    with _transaction(directory, deadline) as lock_identity:
        state = owner.read_state(directory, limits, lock_identity, profile)
        entries = owner.recover_entries(directory, state)
        same = next(
            (
                item
                for item in entries
                if fair_id is not None and item.get("shard") == fair_id
            ),
            None,
        )
        supplied = request["_resume_token"]
        if same is not None:
            if supplied is None:
                duplicate = owner.reservation_receipt(entry, "duplicate", None)
                duplicate["shard_id"] = fair_id
                return entry, duplicate
            record = _object(same.get("resume"), {"token_hash", "boot", "expires"})
            old_docker = same.get("docker")
            if old_docker is not None:
                old_docker = _object(
                    old_docker, {"context", "engine_id", "cid", "label"}
                )
            docker_matches = (
                old_docker is None
                and docker_config is None
                or isinstance(old_docker, dict)
                and docker_config is not None
                and old_docker.get("cid") is None
                and old_docker.get("context") == docker_config["context"]
                and old_docker.get("engine_id") == docker_config["engine_id"]
            )
            if (
                same["phase"] != "requeue"
                or not valid_requeue(
                    record,
                    cast(str, supplied),
                    now=time.monotonic(),
                    boot=boot_identity(),
                )
                or same["claims"] != entry["claims"]
                or same["resources"] != entry["resources"]
                or not docker_matches
            ):
                raise owner.SchedulerError(
                    "invalid resume token or changed reservation"
                )
            same["pid"], same["start"], same["phase"] = pid, start, "waiting"
            same["job_id"], same["generation"] = job_id, generation
            if old_docker is not None:
                old_docker["label"] = generation
                same["docker"] = old_docker
            entry = same
            entry_ref[0] = same
        else:
            if supplied is not None:
                raise owner.SchedulerError("resume token has no live ticket")
            if len(entries) >= 256:
                raise owner.SchedulerError("scheduler queue is full")
            entry["ticket"] = _integer(state["next_ticket"])
            state["next_ticket"] = _integer(state["next_ticket"]) + 1
            entries.append(entry)
        state["entries"] = entries
        _atomic(directory / "state.json", state)
        enrolled[0] = True

    return entry, None


def _reserve_once(
    directory: Path,
    deadline: float,
    limits: dict[str, object],
    profile: str,
    job_id: str,
    generation: str,
) -> bool:
    with _transaction(directory, deadline) as lock_identity:
        state = owner.read_state(directory, limits, lock_identity, profile)
        entries = owner.recover_entries(directory, state)
        own = next(
            (
                item
                for item in entries
                if item["job_id"] == job_id and item["generation"] == generation
            ),
            None,
        )
        if own is None or own["phase"] != "waiting":
            raise owner.SchedulerError("queued reservation changed")
        waiting = [item for item in entries if item["phase"] == "waiting"]
        active = [
            item for item in entries if item["phase"] not in {"waiting", "requeue"}
        ]
        earlier = tuple(
            item
            for item in waiting
            if _integer(item["ticket"]) < _integer(own["ticket"])
        )
        if owner.fits(own, active, limits, directory, earlier):
            own["phase"] = "reserved"
            state["entries"] = entries
            _atomic(directory / "state.json", state)
            return True
        state["entries"] = entries
        _atomic(directory / "state.json", state)
    return False


def wait_for_reservation(
    directory: Path,
    deadline: float,
    limits: dict[str, object],
    profile: str,
    job_id: str,
    generation: str,
    pending: list[int],
) -> None:
    while True:
        if pending:
            raise owner.SchedulerCancelled(
                f"waiting interrupted by signal {pending[0]}"
            )
        if time.monotonic() >= deadline:
            raise TimeoutError("scheduler admission timed out")
        if _reserve_once(directory, deadline, limits, profile, job_id, generation):
            break
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))


def _requeue_timed_out(
    directory: Path,
    limits: dict[str, object],
    profile: str,
    job_id: str,
    generation: str,
    request: dict[str, object],
    entry: dict[str, object],
) -> dict[str, object]:
    with _transaction(directory, time.monotonic() + 5) as lock_identity:
        state = owner.read_state(directory, limits, lock_identity, profile)
        entries = owner.recover_entries(directory, state)
        own = next(
            (
                item
                for item in entries
                if item["job_id"] == job_id and item["generation"] == generation
            ),
            None,
        )
        if own is None or own["phase"] != "waiting":
            raise owner.SchedulerError("timed-out ticket changed") from None
        token = request["_resume_token"]
        if token is None:
            record, token = create_record(
                now=time.monotonic(),
                boot=boot_identity(),
                duration=cast(float, request["_requeue_seconds"]),
            )
        else:
            record = _object(own.get("resume"), {"token_hash", "boot", "expires"})
            if not valid_requeue(
                record,
                cast(str, token),
                now=time.monotonic(),
                boot=boot_identity(),
            ):
                raise owner.SchedulerError("resume expired before requeue") from None
        own["phase"], own["resume"] = "requeue", record
        result = owner.reservation_receipt(entry, "requeue", None)
        result["resume_token"], result["expires_monotonic"] = (
            token,
            record["expires"],
        )
        _atomic(directory / f"receipt-{job_id}.json", result)
        state["entries"] = entries
        _atomic(directory / "state.json", state)
        return result


def admission_failure(
    error: BaseException,
    enrolled: bool,
    spawn_may_exist: bool,
    fair_id: str | None,
    paths: RuntimePaths | None,
    pending: list[int],
    directory: Path,
    limits: dict[str, object],
    profile: str,
    job_id: str,
    generation: str,
    request: dict[str, object],
    entry: dict[str, object],
    update: owner.ReservationUpdate,
) -> dict[str, object] | None:
    if (
        enrolled
        and not spawn_may_exist
        and fair_id is not None
        and isinstance(error, TimeoutError)
        and paths is None
        and not pending
    ):
        return _requeue_timed_out(
            directory, limits, profile, job_id, generation, request, entry
        )
    if enrolled and not spawn_may_exist:
        status = (
            "interrupted"
            if pending
            else "timeout"
            if isinstance(error, TimeoutError)
            else "error"
        )
        result = owner.reservation_receipt(
            entry, status, 128 + pending[0] if pending else None
        )
        result["error"] = str(error)[:500]
        update("completed", receipt=result, remove=True)
        if isinstance(error, Exception):
            return result
    return None
