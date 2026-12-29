# SPDX-License-Identifier: BSD-3-Clause
"""Stopped worker upgrades retain authenticated, unresolved legacy reservations."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from . import database

if TYPE_CHECKING:
    from .routing import Offer
    from .worker import Worker

Snapshot = tuple[tuple[object, ...], ...]


def running(db: sqlite3.Connection) -> Snapshot:
    return tuple(
        db.execute(
            """SELECT w.id, w.generation, w.evidence, j.nonce, j.epoch, j.pid,
                  j.owner_start, j.owner_boot, j.callback, j.input, j.output,
                  j.resources, j.priority, j.route_phase, j.receipt_key, j.heartbeat
           FROM work w LEFT JOIN worker_jobs j ON j.id=w.id
           WHERE w.phase='running' ORDER BY w.id"""
        )
    )


def _verify(config: Path, worker: Worker, offer: Offer, row: tuple[object, ...]) -> str:
    from . import routing, scratch

    claim = worker.held_claim(offer.task)
    if claim is None:
        raise ValueError("missing legacy owner")
    if row[:11] != (
        offer.task,
        claim.nonce,
        None,
        claim.nonce,
        claim.epoch,
        claim.pid,
        claim.start,
        claim.boot,
        offer.binding,
        routing.worker_input(offer.binding, offer.parameters),
        None,
    ):
        raise ValueError("legacy owner or input changed")
    worker.verify_dead_owner(claim)
    digest = scratch.retired_digest(worker.root, claim)
    if os.path.lexists(worker.root / "scratch-records" / (claim.nonce + ".tree")):
        raise ValueError("use normal expiry reconciliation for proven retirement")
    state, ack = routing.lease_status(config, offer)
    if state != "expired":
        raise ValueError("broker did not confirm expiry")
    routing.verify_expiry(config, offer, ack)
    prefix = "hold-v1:" + digest + ":"
    if row[13] == "quarantined":
        key = row[14]
        if not isinstance(key, str) or not key.startswith(prefix):
            raise ValueError("legacy hold changed")
        routing.verify_expiry(config, offer, bytes.fromhex(key.removeprefix(prefix)))
        return key
    if row[13:15] != (None, None):
        raise ValueError("only a legacy claim may enter quarantine")
    return prefix + ack.hex()


def prepare(config: Path, worker: Worker, offers: list[Offer]) -> Snapshot:
    """Fence all or none. No network or filesystem verification under SQLite write lock."""
    path = worker.root / "dispatch.sqlite"
    with database.transaction(path) as db:
        before = running(db)
    if not before:
        return ()
    by_task = {offer.task: offer for offer in offers}
    if len(by_task) != len(offers):
        raise ValueError("ambiguous pending offers")
    keys: list[tuple[str, str]] = []
    for row in before:
        task = row[0]
        if not isinstance(task, str) or task not in by_task:
            raise ValueError("missing pending offer for active claim")
        keys.append((_verify(config, worker, by_task[task], row), task))
    with database.transaction(path) as db:
        if running(db) != before:
            raise ValueError("worker changed during expiry authentication")
        db.executemany(
            "UPDATE worker_jobs SET route_phase='quarantined', receipt_key=? WHERE id=?",
            keys,
        )
        return running(db)


@contextmanager
def stopped_upgrade(
    config: Path, platform: str, journals: tuple[Path, ...]
) -> Generator[Snapshot]:
    """Use only a stopped Linux poller's own authenticated offer authority."""
    path = config / "poller.json"
    if platform != "linux" or not path.exists():
        yield ()
        return
    from . import cli, poller

    settings = poller.read_settings(path)
    worker_path = config / "worker.json"
    if settings.worker_config != worker_path or journals != (
        cli.worker_journal(worker_path),
    ):
        raise ValueError("worker authority differs from stopped service")
    with poller.exclusive(settings):
        worker = cli.configured_worker(worker_path)
        offers = poller.pending(settings.spool / "poller.sqlite")
        yield prepare(path, worker, offers)


def check_work(connection: sqlite3.Connection, holds: Snapshot) -> None:
    phases = {row[0] for row in connection.execute("SELECT DISTINCT phase FROM work")}
    if holds:
        if (
            any(row[13] != "quarantined" for row in holds)
            or running(connection) != holds
        ):
            raise ValueError("quarantined claims changed before switch")
        phases.discard("running")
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
