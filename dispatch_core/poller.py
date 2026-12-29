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
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from . import cli, database, routing, sender, setup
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
        if (
            db.execute(
                "UPDATE poller_offers SET done=1 WHERE task=? AND offer=? AND done=0",
                (offer.task, routing.encode_offer(offer)),
            ).rowcount
            != 1
        ):
            raise ValueError("offer journal changed")


def _child(config: Path, task: str) -> None:
    settings = read_settings(config)
    cli.start_worker(settings.worker_config).run_once(expected_task=task)


def serve(config: Path) -> None:
    """One foreground discovery PID; child claims remain durably fenced."""
    settings = read_settings(config)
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
        _loop(config, settings)
    finally:
        os.close(fd)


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
        routing.finish(config, offer, phase == "qualified", output)
    except OSError:
        return False
    except ValueError as error:
        if str(error) != "truncated receipt":
            raise
        return False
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


def heartbeat_loop(
    config: Path,
    settings: Settings,
    journal: Path,
    worker: Worker,
    offer: routing.Offer,
    child: subprocess.Popen[bytes],
    stop: threading.Event,
    fatal: threading.Event,
) -> None:
    nonce: str | None = None
    while not stop.wait(5):
        if child.poll() is not None:
            return
        try:
            seen = heartbeat_once(
                config, settings, journal, worker, offer, child, nonce
            )
            if seen is not None:
                nonce = seen
        except OSError:
            continue
        except ValueError as error:
            if str(error) == "truncated receipt":
                continue
            fatal.set()
            return
        except Exception:
            fatal.set()
            return


def _run_offers(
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
        if phase in {"qualified", "failed"}:
            deliver(config, journal, offer, worker, phase)
        elif (
            phase == "queued"
            and offer.task not in children
            and len(children) < settings.max_processes
            and cli.routed_fits(settings.worker_config, offer.lane)
            and _free_slots(settings, worker, children) > 0
        ):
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
                ]
            )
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
                ),
            )
            beats[offer.task] = (stop, thread)
            thread.start()
        elif phase not in {"queued", "running"}:
            raise ValueError("held routed task requires review")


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


def _loop(config: Path, settings: Settings) -> None:
    journal = settings.spool / "poller.sqlite"
    children: dict[str, subprocess.Popen[bytes]] = {}
    beats: dict[str, tuple[threading.Event, threading.Thread]] = {}
    fatal = threading.Event()
    delay = settings.poll_seconds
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
            worker = cli.start_worker(settings.worker_config)
            _run_offers(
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
            fatal.wait(random.SystemRandom().uniform(delay * 0.8, delay))
    finally:
        for stop, _ in beats.values():
            stop.set()
        for _, thread in beats.values():
            thread.join()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--run-one")
    args = parser.parse_args()
    if args.run_one is None:
        serve(args.config)
    else:
        if len(args.run_one) != 64 or any(
            c not in "0123456789abcdef" for c in args.run_one
        ):
            raise ValueError("invalid task identity")
        _child(args.config, args.run_one)


if __name__ == "__main__":
    main()
