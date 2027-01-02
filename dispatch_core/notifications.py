# SPDX-License-Identifier: BSD-3-Clause
"""Durable, generation-fenced local notifications for qualified work.

An attempted send remains ambiguous after a crash. A caller must obtain
independent consumer evidence before reconciling it as consumed or unsent.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from typing import Literal

from . import notices


@dataclass(frozen=True)
class Notification:
    task: str
    generation: str
    evidence: str
    event: str
    state: str
    attempts: int
    retry_at_ns: int


def create(db: sqlite3.Connection) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS notifications (task TEXT PRIMARY KEY, generation TEXT NOT NULL, evidence TEXT NOT NULL, event TEXT NOT NULL UNIQUE, state TEXT NOT NULL, attempts INTEGER NOT NULL, retry_at_ns INTEGER NOT NULL)"
    )
    for task, generation, evidence in db.execute(
        "SELECT id,generation,evidence FROM work WHERE phase='qualified'"
    ).fetchall():
        if (
            not isinstance(generation, str)
            or not isinstance(evidence, str)
            or len(evidence) != 64
        ):
            raise ValueError("invalid qualified notification source")
        event = hashlib.sha256(
            json.dumps([task, generation, evidence], separators=(",", ":")).encode()
        ).hexdigest()
        db.execute(
            "INSERT OR IGNORE INTO notifications VALUES (?,?,?,?, 'pending',0,0)",
            (task, generation, evidence, event),
        )
        if db.execute(
            "SELECT generation,evidence,event FROM notifications WHERE task=?", (task,)
        ).fetchone() != (generation, evidence, event):
            raise ValueError("qualified notification identity changed")


def all_items(db: sqlite3.Connection) -> tuple[Notification, ...]:
    create(db)
    return tuple(
        Notification(*row)
        for row in db.execute(
            "SELECT task,generation,evidence,event,state,attempts,retry_at_ns FROM notifications ORDER BY rowid"
        )
    )


def current(db: sqlite3.Connection, item: Notification) -> Notification:
    create(db)
    row = db.execute(
        "SELECT task,generation,evidence,event,state,attempts,retry_at_ns FROM notifications WHERE event=?",
        (item.event,),
    ).fetchone()
    if row is None:
        raise ValueError("unknown notification")
    stored = Notification(*row)
    if not db.execute(
        "SELECT 1 FROM work WHERE id=? AND phase IN ('qualified','failed') AND generation=? AND evidence=?",
        (stored.task, stored.generation, stored.evidence),
    ).fetchone():
        raise ValueError("notification source is no longer qualified")
    if (stored.task, stored.generation, stored.evidence) != (
        item.task,
        item.generation,
        item.evidence,
    ):
        raise ValueError("stale notification identity")
    return stored


def attempt(db: sqlite3.Connection, item: Notification) -> Notification:
    stored = current(db, item)
    if (
        item.state != "pending"
        or item.attempts != stored.attempts
        or stored.state != "pending"
        or time.time_ns() < stored.retry_at_ns
    ):
        raise ValueError("notification cannot be sent")
    db.execute(
        "UPDATE notifications SET state='attempted',attempts=attempts+1 WHERE event=?",
        (item.event,),
    )
    return current(db, item)


def acknowledge(db: sqlite3.Connection, item: Notification) -> None:
    stored = current(db, item)
    if item.state != "attempted" or item.attempts != stored.attempts:
        raise ValueError("stale notification attempt")
    if stored.state == "consumed":
        return
    if stored.state != "attempted":
        raise ValueError("notification was not attempted")
    db.execute("UPDATE notifications SET state='consumed' WHERE event=?", (item.event,))
    notices.enqueue(db, "result", item.event)


def refused(db: sqlite3.Connection, item: Notification, delay_seconds: int) -> None:
    stored = current(db, item)
    if (
        item.state != "attempted"
        or item.attempts != stored.attempts
        or stored.state != "attempted"
        or type(delay_seconds) is not int
        or not 1 <= delay_seconds <= 300
    ):
        raise ValueError("invalid active-writer refusal")
    db.execute(
        "UPDATE notifications SET state='pending',retry_at_ns=? WHERE event=?",
        (time.time_ns() + delay_seconds * 1_000_000_000, item.event),
    )


def reconcile(
    db: sqlite3.Connection,
    item: Notification,
    outcome: Literal["consumed", "not_consumed"],
) -> None:
    """Apply caller-authenticated consumer evidence; never infer an outcome."""
    stored = current(db, item)
    if (
        item.state != "attempted"
        or item.attempts != stored.attempts
        or stored.state != "attempted"
        or outcome not in ("consumed", "not_consumed")
    ):
        raise ValueError("invalid reconciliation")
    db.execute(
        "UPDATE notifications SET state=?,retry_at_ns=0 WHERE event=?",
        ("consumed" if outcome == "consumed" else "pending", item.event),
    )
    if outcome == "consumed":
        notices.enqueue(db, "result", item.event)
