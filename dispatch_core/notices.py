# SPDX-License-Identifier: BSD-3-Clause
"""Local data-only delivery. Events cannot select a command or authorize work."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Literal

from . import database

Kind = Literal["review", "status", "result"]


def owner(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", value):
        raise ValueError("invalid local notice owner")
    return value


def _schema(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS owner_notices(
        sequence INTEGER PRIMARY KEY, kind TEXT NOT NULL, identity TEXT NOT NULL,
        owner TEXT, UNIQUE(kind,identity), CHECK(kind IN ('review','status','result')))""")
    db.execute(
        "CREATE INDEX IF NOT EXISTS notices_by_owner ON owner_notices(owner,sequence)"
    )


def enqueue(db: sqlite3.Connection, kind: Kind, identity: str) -> None:
    """Only authenticated local transitions may append their committed row key."""
    if not db.in_transaction or not re.fullmatch("[a-f0-9]{64}", identity):
        raise ValueError("invalid notice transaction or source")
    _schema(db)
    db.execute(
        "INSERT INTO owner_notices(kind,identity) VALUES (?,?) ON CONFLICT(kind,identity) DO NOTHING",
        (kind, identity),
    )


def _details(db: sqlite3.Connection, kind: str, identity: str) -> dict[str, object]:
    if kind == "review":
        row = db.execute(
            "SELECT project,source,generation FROM review_inbox WHERE digest=?",
            (identity,),
        ).fetchone()
        if row:
            return {
                "project": row[0],
                "source": row[1],
                "generation": row[2],
                "action": "awaiting-review",
            }
    if kind == "status":
        row = db.execute(
            """SELECT s.packet,o.disposition FROM peer_status s JOIN peer_observations o ON s.id=o.id
            WHERE s.id=? AND s.state='observed'""",
            (identity,),
        ).fetchone()
        if row:
            from .control import Message

            item = Message(**json.loads(row[0]))
            if item.identity != identity:
                raise ValueError("status identity changed")
            return {
                "lane": item.lane,
                "status": item.kind,
                "reference": item.reference,
                "disposition": row[1],
            }
    if kind == "result":
        row = db.execute(
            """SELECT w.phase,n.evidence FROM notifications n JOIN work w
            ON n.task=w.id AND n.generation=w.generation AND n.evidence=w.evidence
            WHERE n.event=? AND n.state='consumed' AND w.phase IN ('qualified','failed')""",
            (identity,),
        ).fetchone()
        if row:
            return {"phase": row[0], "evidence": row[1]}
    raise ValueError("missing notice source")


def deliver(db: sqlite3.Connection, recipient: str) -> int:
    """Claim a bounded batch for the local mailbox or roll back the whole batch."""
    if not db.in_transaction:
        raise ValueError("notice transaction required")
    name = owner(recipient)
    _schema(db)
    rows = db.execute(
        "SELECT sequence,kind,identity FROM owner_notices WHERE owner IS NULL ORDER BY sequence LIMIT 32"
    ).fetchall()
    for number, kind, identity in rows:
        _details(db, kind, identity)
        if (
            db.execute(
                "UPDATE owner_notices SET owner=? WHERE sequence=? AND owner IS NULL",
                (name, number),
            ).rowcount
            != 1
        ):
            raise ValueError("notice changed")
    return len(rows)


def page(journal: Path, recipient: str, after: int) -> list[dict[str, object]]:
    """Read the next page without claiming, removing or acting on anything."""
    name = owner(recipient)
    if type(after) is not int or not 0 <= after < 2**63:
        raise ValueError("invalid notice cursor")
    with database.transaction(journal) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='owner_notices'"
        ).fetchone():
            return []
        return [
            {
                "sequence": seq,
                "kind": kind,
                "identity": identity,
                **_details(db, kind, identity),
            }
            for seq, kind, identity in db.execute(
                "SELECT sequence,kind,identity FROM owner_notices WHERE owner=? AND sequence>? ORDER BY sequence LIMIT 32",
                (name, after),
            )
        ]
