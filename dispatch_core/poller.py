# SPDX-License-Identifier: BSD-3-Clause
"""Persistent outbound discovery; unresolved claims remain held for review."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import random
import re
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from . import cli, database, lease_guard, routing, sender, setup
from .fields import fields
from .worker import Worker


@dataclass(frozen=True)
class Settings:
    worker_config: Path
    spool: Path
    lanes: tuple[str, ...]
    max_processes: int
    poll_seconds: float
    max_backoff_seconds: float
    authority_sha256: str


def read_settings(path: Path) -> Settings:
    """Read the private intake authority; transport validates its own fields."""
    data = setup.private_json(path)
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    if data.get("schema") != "dispatch-intake-v1":
        raise ValueError("invalid poller schema")
    spool, worker = data.get("spool"), data.get("worker_config")
    if not isinstance(spool, str) or not isinstance(worker, str):
        raise ValueError("missing local paths")
    spool_path, worker_path = Path(spool), Path(worker)
    if (
        not spool_path.is_absolute()
        or spool_path.resolve(strict=True) != spool_path
        or not worker_path.is_absolute()
        or worker_path.resolve(strict=True) != worker_path
    ):
        raise ValueError("noncanonical local path")
    meta = spool_path.lstat()
    if (
        not stat.S_ISDIR(meta.st_mode)
        or meta.st_uid != os.getuid()
        or meta.st_mode & 0o077
    ):
        raise ValueError("private spool required")
    lanes = routing.lanes(data.get("lanes"))
    count, interval, maximum = (
        data.get("max_processes"),
        data.get("poll_seconds"),
        data.get("max_backoff_seconds"),
    )
    if (
        type(count) is not int
        or not 1 <= count <= 32
        or type(interval) not in (int, float)
        or type(maximum) not in (int, float)
    ):
        raise ValueError("invalid poll limits")
    interval, maximum = float(cast(float, interval)), float(cast(float, maximum))
    if not 0.1 <= interval <= maximum <= 300:
        raise ValueError("invalid poll interval")
    return Settings(
        worker_path,
        spool_path,
        lanes,
        count,
        interval,
        maximum,
        hashlib.sha256(raw).hexdigest(),
    )


def _schema(db: sqlite3.Connection) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS poller_offers(task TEXT PRIMARY KEY, lane TEXT NOT NULL, offer BLOB NOT NULL, done INTEGER NOT NULL DEFAULT 0)"
    )


def pending(path: Path) -> list[routing.Offer]:
    with database.transaction(path) as db:
        _schema(db)
        rows = db.execute(
            "SELECT offer FROM poller_offers WHERE done=0 ORDER BY rowid"
        ).fetchall()
    return [routing.parse_offer(bytes(row[0])) for row in rows]


def remember(path: Path, offer: routing.Offer) -> None:
    raw = routing.encode_offer(offer)
    with database.transaction(path) as db:
        _schema(db)
        row = db.execute(
            "SELECT offer,done FROM poller_offers WHERE task=?", (offer.task,)
        ).fetchone()
        if row is not None:
            if bytes(row[0]) != raw or row[1] != 0:
                raise ValueError("conflicting or completed offer")
        else:
            db.execute(
                "INSERT INTO poller_offers(task,lane,offer) VALUES (?,?,?)",
                (offer.task, offer.lane, raw),
            )


def _done(path: Path, offer: routing.Offer) -> None:
    with database.transaction(path) as db:
        row = db.execute(
            "SELECT offer,done FROM poller_offers WHERE task=?", (offer.task,)
        ).fetchone()
        if row == (routing.encode_offer(offer), 1):
            return
        if row != (routing.encode_offer(offer), 0):
            raise ValueError("offer journal changed")
        if (
            db.execute(
                "UPDATE poller_offers SET done=1 WHERE task=? AND offer=? AND done=0",
                (offer.task, routing.encode_offer(offer)),
            ).rowcount
            != 1
        ):
            raise ValueError("offer journal changed")


def _child(config: Path, task: str, lease_fd: int) -> None:
    guard = lease_guard.Guard(lease_fd)
    guard.check()
    settings = read_settings(config)
    offers = [
        item for item in pending(settings.spool / "poller.sqlite") if item.task == task
    ]
    if len(offers) != 1:
        raise ValueError("child offer not found")
    try:
        state, _ = routing.lease_status(config, offers[0])
    except (OSError, ValueError):
        return
    if state == "active":
        guard.check()
        cli.start_worker(
            settings.worker_config,
            lease_check=guard.check,
            lease_commit_check=guard.current,
        ).run_once(expected_task=task)


@contextmanager
def exclusive(settings: Settings) -> Generator[None]:
    lock_path = settings.spool / "poller.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
        ):
            raise ValueError("unsafe poller lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def require_drained_lane(
    config: Path, lane: str, *, legacy_binding: str | None = None
) -> None:
    """Check the old binding while the operator keeps all worker admissions stopped.

    The poller lock excludes other pollers only. It does not fence standalone
    worker or enqueue processes; the operator must stop and drain those first.
    """
    from . import workloads

    settings = setup.private_json(config)
    targets = settings["targets"]
    if not isinstance(targets, dict):
        raise ValueError("invalid renewal targets")
    local = cast(dict[str, object], targets).get(lane)
    if not isinstance(local, dict):
        raise ValueError("missing renewal lane")
    target = cast(dict[str, object], local)
    binding = target.get("contract_sha256")
    contract_path = target.get("contract")
    if binding is None and legacy_binding is not None:
        if not re.fullmatch("[0-9a-f]{64}", legacy_binding):
            raise ValueError("invalid legacy lane authority")
        from . import legacy_migration

        legacy_migration.inspect(lane, target, legacy_binding)
        binding = legacy_binding
    else:
        if (
            not isinstance(binding, str)
            or not re.fullmatch("[0-9a-f]{64}", binding)
            or not isinstance(contract_path, str)
        ):
            raise ValueError("invalid lane authority")
        contract = setup.private_json(Path(contract_path))
        if contract.get("lane") != lane or workloads.fingerprint(contract) != binding:
            raise ValueError("lane authority changed")
    if not isinstance(settings["root"], str):
        raise ValueError("invalid worker path")
    root = Path(settings["root"])
    info = root.lstat()
    if (
        root.resolve(strict=True) != root
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("invalid worker root")
    journal = root / "dispatch.sqlite"
    if journal.is_symlink():
        raise ValueError("unsafe worker journal")
    if not journal.exists():
        return
    with database.transaction(journal) as db:
        rows = db.execute(
            "SELECT work.phase,worker_jobs.route_phase FROM worker_jobs "
            "LEFT JOIN work ON work.id=worker_jobs.id WHERE worker_jobs.callback=?",
            (binding,),
        ).fetchall()
    if any(
        phase not in ("qualified", "failed", "expired")
        or route not in (None, "released")
        for phase, route in rows
    ):
        raise ValueError("worker lane is not drained")


def _enroll_approved(config: Path, settings: Settings) -> None:
    enrollments = setup.private_json(config).get("portable_enrollments", {})
    if not isinstance(enrollments, dict):
        raise ValueError("invalid portable enrollments")
    if enrollments:
        from . import renewal

        journal = settings.spool / "poller.sqlite"
        for lane, value in cast(dict[str, object], enrollments).items():
            existing = setup.private_json(settings.worker_config).get("targets")
            if not isinstance(existing, dict):
                raise ValueError("invalid worker targets")
            if lane not in settings.lanes or (
                lane not in existing
                and any(item.lane == lane for item in pending(journal))
            ):
                raise ValueError("portable enrollment lane not available")
            entry = fields(value, {"project", "shell"})
            if not all(isinstance(entry[key], str) for key in ("project", "shell")):
                raise ValueError("invalid portable enrollment paths")
            renewal.enroll_portable(
                config, lane, Path(entry["project"]), Path(entry["shell"])
            )


def serve(config: Path) -> None:
    """One foreground discovery PID; child claims remain durably fenced."""
    settings = read_settings(config)
    with exclusive(settings):
        _enroll_approved(config, settings)
        enabled = setup.private_json(config).get("renew_lanes", [])
        if enabled:
            from . import renewal

            journal = settings.spool / "poller.sqlite"
            for lane in routing.lanes(enabled):
                if any(item.lane == lane for item in pending(journal)):
                    raise ValueError("pending offers block capability switch")
                require_drained_lane(settings.worker_config, lane)
                renewal.renew(config, lane)
        _loop(config, settings)


def deliver(
    config: Path, journal: Path, offer: routing.Offer, worker: Worker, phase: str
) -> bool:
    """Retry only transport failures, retaining the exact local terminal receipt."""
    actual_phase, stored = worker.result(offer.task)
    if actual_phase != phase:
        raise ValueError("terminal claim changed")
    output: bytes | None
    if phase == "qualified":
        output = sender.qualified(worker.root, offer.task)
    elif phase == "failed":
        output = stored
    else:
        raise ValueError("task is not terminal")
    if not isinstance(output, bytes) or not 0 < len(output) <= 262144:
        raise ValueError("invalid verified terminal output")
    try:
        packet_hash = routing.finish(config, offer, phase == "qualified", output)
    except OSError:
        return False
    except ValueError as error:
        if str(error) != "truncated receipt":
            raise
        return False
    worker.acknowledge_delivery(offer.task, phase, output, packet_hash)
    _done(journal, offer)
    return True


def _available(
    settings: Settings,
    worker: Worker,
    children: dict[str, subprocess.Popen[bytes]],
    offers: list[routing.Offer],
) -> tuple[int, tuple[int, int, int]]:
    slots, capacity = cli.routed_capacity(settings.worker_config)
    values = list(capacity)
    by_task = {offer.task: offer for offer in offers}
    unclaimed = 0
    for task in children:
        if worker.result(task)[0] == "queued":
            offer = by_task.get(task)
            if offer is None:
                raise ValueError("untracked child")
            charge = cli.routed_limits(settings.worker_config, offer.lane)
            for index, amount in enumerate((charge.cpu, charge.memory, charge.disk)):
                values[index] = max(0, values[index] - amount)
            unclaimed += 1
    active = worker.budget.max_jobs - slots
    free = max(
        0,
        min(
            slots - unclaimed,
            settings.max_processes - active - unclaimed,
            settings.max_processes - len(children),
        ),
    )
    return free, (values[0], values[1], values[2])


def _free_slots(
    settings: Settings, worker: Worker, children: dict[str, subprocess.Popen[bytes]]
) -> int:
    slots, _ = cli.routed_capacity(settings.worker_config)
    unclaimed = sum(worker.result(task)[0] == "queued" for task in children)
    active = worker.budget.max_jobs - slots
    return max(
        0,
        min(
            slots - unclaimed,
            settings.max_processes - active - unclaimed,
            settings.max_processes - len(children),
        ),
    )


def heartbeat_once(
    config: Path,
    settings: Settings,
    journal: Path,
    worker: Worker,
    offer: routing.Offer,
    child: subprocess.Popen[bytes],
    previous_nonce: str | None,
) -> str | None:
    """Send only for this live child, exact pending offer and current local claim.

    Delivery can race child exit; the server must fence the remote generation.
    """
    if offer.claim_gen <= 0 or child.poll() is not None:
        return None
    if read_settings(config) != settings:
        raise ValueError("poller authority changed")
    with database.transaction(journal) as db:
        row = db.execute(
            "SELECT offer,done FROM poller_offers WHERE task=?", (offer.task,)
        ).fetchone()
    if row is None or row[1] != 0 or row[0] != routing.encode_offer(offer):
        return None
    with database.transaction(worker.root / "dispatch.sqlite") as db:
        claim = db.execute(
            "SELECT phase,generation,nonce,pid,epoch,owner_start,owner_boot FROM work JOIN worker_jobs USING(id) WHERE id=?",
            (offer.task,),
        ).fetchone()
    if (
        claim is None
        or claim[0] != "running"
        or not isinstance(claim[1], str)
        or claim[1] != claim[2]
        or re.fullmatch(r"[0-9a-f]{48}", claim[1]) is None
        or type(claim[3]) is not int
        or claim[3] <= 1
        or claim[3] != child.pid
        or type(claim[4]) is not int
        or claim[4] <= 0
        or not isinstance(claim[5], str)
        or not claim[5]
        or not isinstance(claim[6], str)
        or not claim[6]
        or (previous_nonce is not None and claim[1] != previous_nonce)
    ):
        return None
    if child.poll() is not None:
        return None
    try:
        routing.heartbeat(config, offer)
    except OSError:
        pass
    except ValueError as error:
        if str(error) != "truncated receipt":
            raise
    return str(claim[1])


def _heartbeat_step(
    config: Path,
    settings: Settings,
    journal: Path,
    worker: Worker,
    offer: routing.Offer,
    child: subprocess.Popen[bytes],
    nonce: str | None,
    writer: int | None,
) -> tuple[bool, str | None]:
    seen = heartbeat_once(config, settings, journal, worker, offer, child, nonce)
    if seen is None:
        return True, nonce
    if writer is not None:
        state, deadline = lease_guard.request_deadline(config, offer)
        if state != "active":
            return False, seen
        lease_guard.publish(writer, deadline)
    return True, seen


def _authenticated_expiry(config: Path, offer: routing.Offer) -> bool:
    try:
        return lease_guard.request_deadline(config, offer)[0] == "expired"
    except (OSError, ValueError):
        return False


def heartbeat_loop(
    config: Path,
    settings: Settings,
    journal: Path,
    worker: Worker,
    offer: routing.Offer,
    child: subprocess.Popen[bytes],
    stop: threading.Event,
    fatal: threading.Event,
    writer: int | None = None,
) -> None:
    nonce: str | None = None
    try:
        while not stop.wait(5):
            if child.poll() is not None:
                return
            try:
                keep, nonce = _heartbeat_step(
                    config, settings, journal, worker, offer, child, nonce, writer
                )
                if not keep:
                    return
            except OSError:
                continue
            except ValueError as error:
                if str(error) == "truncated receipt":
                    continue
                if writer is not None and _authenticated_expiry(config, offer):
                    return
                fatal.set()
                return
            except Exception:
                fatal.set()
                return
    finally:
        if writer is not None:
            os.close(writer)


def reconcile_expired(
    config: Path,
    journal: Path,
    offer: routing.Offer,
    worker: Worker,
    phase: str,
    ack: bytes,
) -> bool:
    """Close only an authenticated expiry and an independently retired local claim."""
    try:
        routing.verify_expiry(config, offer, ack)
        if phase == "queued":
            worker.retire_queued_expiry(config=config, offer=offer, acknowledgement=ack)
        elif phase == "running":
            claim = worker.held_claim(offer.task)
            if claim is None:
                return False
            worker.retire_broker_expiry(
                claim, config=config, offer=offer, acknowledgement=ack
            )
        elif phase in {"qualified", "failed"}:
            _, output = worker.result(offer.task)
            if output is None:
                return False
            worker.acknowledge_delivery(
                offer.task,
                phase,
                output,
                hashlib.sha256(
                    routing.EXPIRY + routing.encode_offer(offer)
                ).hexdigest(),
            )
        else:
            return False
        _done(journal, offer)
        return True
    except (OSError, ValueError):
        return False


def run_offers(
    config: Path,
    settings: Settings,
    journal: Path,
    worker: Worker,
    offers: list[routing.Offer],
    children: dict[str, subprocess.Popen[bytes]],
    beats: dict[str, tuple[threading.Event, threading.Thread]],
    fatal: threading.Event,
) -> None:
    for offer in offers:
        cli.enqueue_routed(
            settings.worker_config,
            offer.lane,
            offer.binding,
            offer.task,
            offer.parameters,
        )
        phase, _ = worker.result(offer.task)
        if phase in {"qualified", "failed"} and deliver(
            config, journal, offer, worker, phase
        ):
            continue
        if offer.task in children:
            continue
        if phase == "expired":
            _done(journal, offer)
            continue
        if phase not in {"queued", "running", "qualified", "failed"}:
            raise ValueError("held routed task requires review")
        try:
            lease_started = time.monotonic_ns()
            state, ack = routing.lease_status(config, offer)
            deadline = (
                lease_guard.deadline_from_verified(ack, lease_started)
                if state == "active"
                else 0
            )
        except (OSError, ValueError):
            continue
        if state == "expired":
            reconcile_expired(config, journal, offer, worker, phase, ack)
            continue
        if (
            phase == "queued"
            and len(children) < settings.max_processes
            and cli.routed_fits(settings.worker_config, offer.lane)
            and _free_slots(settings, worker, children) > 0
        ):
            reader, writer = os.pipe()
            try:
                os.set_blocking(writer, False)
                lease_guard.publish(writer, deadline)
                children[offer.task] = subprocess.Popen(
                    [
                        sys.executable,
                        "-IBu",
                        "-m",
                        "dispatch_core.poller",
                        "--config",
                        str(config),
                        "--run-one",
                        offer.task,
                        "--lease-fd",
                        str(reader),
                    ],
                    pass_fds=(reader,),
                )
            except BaseException:
                os.close(writer)
                raise
            finally:
                os.close(reader)
            stop = threading.Event()
            thread = threading.Thread(
                target=heartbeat_loop,
                args=(
                    config,
                    settings,
                    journal,
                    worker,
                    offer,
                    children[offer.task],
                    stop,
                    fatal,
                    writer,
                ),
            )
            beats[offer.task] = (stop, thread)
            thread.start()


def discover_once(
    config: Path, available: tuple[str, ...], free: int, capacity: tuple[int, int, int]
) -> routing.Offer | None:
    try:
        discovered = (
            routing.discover(config, available, free_slots=free, capacity=capacity)
            if available and free > 0 and min(capacity) > 0
            else None
        )
    except OSError:
        discovered = None
    except ValueError as error:
        if str(error) != "truncated receipt":
            raise
        discovered = None
    return discovered


def _open_status(config: Path, settings: Settings, journal: Path) -> dict[str, str]:
    status_config = setup.private_json(config)
    status_enabled = status_config.get("peer_status") is True
    bindings: dict[str, str] = {}
    if status_enabled:
        from . import control

        bindings = {
            lane: cli.target_binding(settings.worker_config, lane)
            for lane in settings.lanes
        }
        control.announce(journal, str(status_config["local_pin"]), bindings)
    return bindings


def _exchange_status(config: Path, journal: Path, bindings: dict[str, str]) -> None:
    if not bindings:
        return
    from . import control

    try:
        control.exchange(config, journal)
    except (OSError, ValueError) as error:
        print(f"Peer status delivery held ({type(error).__name__})", file=sys.stderr)
    control.observe(journal, bindings)


def refresh_drained_lanes(
    config: Path,
    settings: Settings,
    bindings: dict[str, str],
    deadline: float,
    children_active: bool,
    offers: list[routing.Offer],
) -> float:
    """A review hint never grants a new capability or starts a job."""
    from . import renewal

    if children_active or time.monotonic() < deadline:
        return deadline
    enabled = setup.private_json(config).get("renew_lanes")
    if not enabled:
        return time.monotonic() + 60
    # Pending offers survive quarantine indefinitely. Fence their lane and any
    # alias of their binding without changing ownership or the capacity ledger.
    held_lanes = {offer.lane for offer in offers}
    held_bindings = {offer.binding for offer in offers}
    for lane in routing.lanes(enabled):
        if (
            lane not in bindings
            or lane in held_lanes
            or bindings[lane] in held_bindings
        ):
            continue
        try:
            require_drained_lane(settings.worker_config, lane)
            renewal.renew(config, lane, refresh=True)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"Review held for {lane} ({type(error).__name__})", file=sys.stderr)
            continue
        fresh = cli.target_binding(settings.worker_config, lane)
        if fresh != bindings[lane]:
            bindings.update(
                _open_status(config, settings, settings.spool / "poller.sqlite")
            )

    return time.monotonic() + 60


def _pull_idle(
    config: Path,
    journal: Path,
    pull: object,
    pull_at: float,
    busy: bool,
    found: bool,
    free: int,
) -> tuple[object, float]:
    if (
        pull is not None
        and not busy
        and not found
        and free > 0
        and time.monotonic() >= pull_at
    ):
        from . import review_pull

        try:
            if not isinstance(pull, str) or not Path(pull).is_absolute():
                raise ValueError("invalid return policy path")
            if review_pull.exchange(config, journal, Path(pull)):
                pull = None
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            sqlite3.Error,
            subprocess.SubprocessError,
        ) as error:
            print(f"Source return held ({type(error).__name__})", file=sys.stderr)
            pull_at = time.monotonic() + 60
    return pull, pull_at


def _loop(config: Path, settings: Settings) -> None:
    journal = settings.spool / "poller.sqlite"
    children: dict[str, subprocess.Popen[bytes]] = {}
    beats: dict[str, tuple[threading.Event, threading.Thread]] = {}
    fatal = threading.Event()
    delay = settings.poll_seconds
    bindings = _open_status(config, settings, journal)
    review_at = 0.0
    pull = setup.private_json(config).get("review_pull")
    pull_at = 0.0
    try:
        while True:
            if fatal.is_set():
                raise ValueError("heartbeat authority failure")
            current = read_settings(config)
            if current != settings:
                raise ValueError("poller authority changed")
            for task, proc in list(children.items()):
                if proc.poll() is not None:
                    stop, thread = beats.pop(task)
                    stop.set()
                    thread.join()
                    del children[task]
            offers = pending(journal)
            review_at = refresh_drained_lanes(
                config, settings, bindings, review_at, bool(children), offers
            )
            worker = cli.start_worker(settings.worker_config)
            run_offers(
                config, settings, journal, worker, offers, children, beats, fatal
            )
            busy = {offer.lane for offer in offers}
            available = tuple(lane for lane in settings.lanes if lane not in busy)
            free, capacity = _available(settings, worker, children, offers)
            discovered = discover_once(config, available, free, capacity)
            if discovered is not None:
                if discovered.lane not in available:
                    raise ValueError("offer outside available lanes")
                remember(journal, discovered)
                delay = settings.poll_seconds
            else:
                delay = min(settings.max_backoff_seconds, delay * 1.5)
            _exchange_status(config, journal, bindings)
            pull, pull_at = _pull_idle(
                config,
                journal,
                pull,
                pull_at,
                bool(children),
                discovered is not None,
                free,
            )
            fatal.wait(random.SystemRandom().uniform(delay * 0.8, delay))
    finally:
        for stop, _ in beats.values():
            stop.set()
        for _, thread in beats.values():
            thread.join()


def reconcile_only(config: Path) -> dict[str, int]:
    """Inspect pending offers without launching work under the normal poller lock."""
    settings = read_settings(config)
    counts = {"closed": 0, "held": 0}
    with exclusive(settings):
        journal = settings.spool / "poller.sqlite"
        worker = cli.configured_worker(settings.worker_config)
        for offer in pending(journal):
            phase, _ = worker.result(offer.task)
            if phase == "expired":
                _done(journal, offer)
                counts["closed"] += 1
                continue
            try:
                state, ack = routing.lease_status(config, offer)
                closed = state == "expired" and reconcile_expired(
                    config, journal, offer, worker, phase, ack
                )
            except (OSError, ValueError):
                closed = False
            counts["closed" if closed else "held"] += 1
    return counts


def migrate_lane(config: Path, lane: str) -> None:
    """Perform only an operator-enabled initial migration while poller is stopped."""
    from . import renewal

    settings = read_settings(config)
    migrations = setup.private_json(config).get("legacy_migrate_lanes", {})
    if not isinstance(migrations, dict) or lane not in settings.lanes:
        raise ValueError("invalid legacy migration lanes")
    binding = cast(dict[str, object], migrations).get(lane)
    if not isinstance(binding, str) or re.fullmatch("[0-9a-f]{64}", binding) is None:
        raise ValueError("legacy migration not approved")
    with exclusive(settings):
        journal = settings.spool / "poller.sqlite"
        if any(item.lane == lane for item in pending(journal)):
            raise ValueError("pending offers block capability switch")
        require_drained_lane(settings.worker_config, lane, legacy_binding=binding)
        renewal.migrate_legacy(config, lane, binding)


def enroll_stage_lane(config: Path, lane: str) -> None:
    """Enroll one explicitly approved stage lane while the poller is stopped."""
    from . import renewal

    settings = read_settings(config)
    enrollments = setup.private_json(config).get("stage_enrollments", {})
    if not isinstance(enrollments, dict) or lane not in settings.lanes:
        raise ValueError("invalid derived enrollment lanes")
    entry = fields(
        cast(dict[str, object], enrollments).get(lane), {"registered_lane", "policy"}
    )
    registered = entry["registered_lane"]
    policy = entry["policy"]
    if not isinstance(registered, str) or not isinstance(policy, str):
        raise ValueError("invalid derived enrollment policy")
    with exclusive(settings):
        journal = settings.spool / "poller.sqlite"
        if any(item.lane in (lane, registered) for item in pending(journal)):
            raise ValueError("pending offers block capability enrollment")
        require_drained_lane(settings.worker_config, registered)
        renewal.enroll_stage(config, lane, registered, Path(policy))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--lease-fd", type=int)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--preview-profile")
    options.add_argument("--run-one")
    options.add_argument("--migrate-lane")
    options.add_argument("--enroll-stage-lane")
    options.add_argument("--reconcile-only", action="store_true")
    args = parser.parse_args()
    if args.lease_fd is not None and args.run_one is None:
        raise ValueError("lease channel requires a single child")
    if args.preview_profile is not None:
        from . import renewal

        print(
            renewal.preview_profile(args.config, args.preview_profile).decode("ascii")
        )
    elif args.enroll_stage_lane is not None:
        enroll_stage_lane(args.config, args.enroll_stage_lane)
    elif args.migrate_lane is not None:
        migrate_lane(args.config, args.migrate_lane)
    elif args.reconcile_only:
        print(json.dumps(reconcile_only(args.config), sort_keys=True))
    elif args.run_one is None:
        serve(args.config)
    else:
        if len(args.run_one) != 64 or any(
            c not in "0123456789abcdef" for c in args.run_one
        ):
            raise ValueError("invalid task identity")
        if args.lease_fd is None:
            raise ValueError("single routed child requires a lease channel")
        _child(args.config, args.run_one, args.lease_fd)


if __name__ == "__main__":
    main()
