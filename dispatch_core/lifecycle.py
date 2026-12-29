# SPDX-License-Identifier: BSD-3-Clause
"""Routed reservations remain charged through authenticated result delivery."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING

from . import database

if TYPE_CHECKING:
    from .worker import Claim

ACTIVE = """SELECT resources FROM work JOIN worker_jobs USING(id)
    WHERE phase='running' OR (route_phase IS NOT NULL AND route_phase NOT IN ('queued','released'))"""


def transition(
    db: sqlite3.Connection, claim: Claim, previous: str, current: str
) -> None:
    changed = db.execute(
        """UPDATE worker_jobs SET route_phase=?
        WHERE id=? AND epoch=? AND nonce=? AND pid=? AND owner_start=? AND owner_boot=?
        AND route_phase=? AND EXISTS(
          SELECT 1 FROM work WHERE id=? AND phase='running' AND generation=?)""",
        (
            current,
            claim.task,
            claim.epoch,
            claim.nonce,
            claim.pid,
            claim.start,
            claim.boot,
            previous,
            claim.task,
            claim.nonce,
        ),
    )
    if changed.rowcount != 1:
        raise ValueError("stale routed lifecycle transition")


def progress(root: Path, claim: Claim, previous: str, current: str) -> None:
    if (previous, current) not in {
        ("admitting", "running"),
        ("running", "killing_tree"),
        ("killing_tree", "cleaning_scratch"),
    }:
        raise ValueError("invalid routed phase order")
    with database.transaction(root / "dispatch.sqlite") as db:
        transition(db, claim, previous, current)


def reporting(db: sqlite3.Connection, claim: Claim, output: bytes) -> None:
    row = db.execute(
        "SELECT route_phase FROM worker_jobs WHERE id=?", (claim.task,)
    ).fetchone()
    if row == (None,):
        return
    transition(db, claim, "cleaning_scratch", "reporting_terminal")
    db.execute(
        "UPDATE worker_jobs SET result_hash=? WHERE id=?",
        (hashlib.sha256(output).hexdigest(), claim.task),
    )


def release(
    db: sqlite3.Connection, task: str, outcome: str, output: bytes, packet_hash: str
) -> None:
    """The caller has just authenticated this packet or replayed its durable ACK."""
    row = db.execute(
        """SELECT route_phase,receipt_key,nonce,generation,phase,result_hash
        FROM worker_jobs JOIN work USING(id) WHERE id=?""",
        (task,),
    ).fetchone()
    if (
        row is None
        or row[2] is None
        or row[2] != row[3]
        or row[4] != outcome
        or outcome not in ("qualified", "failed")
    ):
        raise ValueError("result owner or outcome changed")
    if row[0] is None:
        # A terminal result from before lifecycle tracking has no reservation.
        return
    if row[5] != hashlib.sha256(output).hexdigest():
        raise ValueError("result payload changed")
    if row[:2] == ("released", packet_hash):
        return
    if row[:2] != ("reporting_terminal", None):
        raise ValueError("conflicting delivery or incomplete retirement")
    db.execute(
        "UPDATE worker_jobs SET route_phase='released',receipt_key=? WHERE id=?",
        (packet_hash, task),
    )
