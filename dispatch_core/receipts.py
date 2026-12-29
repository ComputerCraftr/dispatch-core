# SPDX-License-Identifier: BSD-3-Clause
"""Opaque validated results. Application validators run before admission."""

from __future__ import annotations

import hashlib
import json
import sqlite3

from . import notifications


def require(db: sqlite3.Connection, task: str, gates: tuple[str, ...]) -> None:
    if (
        not db.in_transaction
        or not task
        or not 0 < len(gates) <= 128
        or any(type(g) is not str or not g.strip() or len(g) > 128 for g in gates)
        or len(set(gates)) != len(gates)
    ):
        raise ValueError("missing transaction or ambiguous gates")
    db.execute(
        "CREATE TABLE IF NOT EXISTS required (task TEXT REFERENCES work(id),gate TEXT NOT NULL,PRIMARY KEY(task,gate))"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS receipts(task TEXT,generation TEXT NOT NULL,gate TEXT,digest TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(task,generation,gate),FOREIGN KEY(task,gate) REFERENCES required(task,gate))"
    )
    old = tuple(
        r[0]
        for r in db.execute(
            "SELECT gate FROM required WHERE task=? ORDER BY gate", (task,)
        )
    )
    if not old:
        db.executemany("INSERT INTO required VALUES (?,?)", ((task, g) for g in gates))
    elif tuple(sorted(gates)) != old:
        raise ValueError("required gates changed")


def accept(
    db: sqlite3.Connection, task: str, generation: str, gate: str, payload: bytes
) -> bool:
    """Commit one exact result. Return whether this generation has all gates."""
    if (
        not db.in_transaction
        or not generation
        or type(payload) is not bytes
        or not 0 < len(payload) <= 1048576
    ):
        raise ValueError("missing transaction or invalid receipt")
    row = db.execute(
        "SELECT phase FROM work JOIN required ON id=task WHERE id=? AND generation=? AND gate=?",
        (task, generation, gate),
    ).fetchone()
    if row is None or row[0] not in ("running", "awaiting_remote", "qualified"):
        raise ValueError("unrecognized gate, state or generation")
    identity = (task, generation, gate)
    digest = hashlib.sha256(payload).hexdigest()
    old = db.execute(
        "SELECT digest,payload FROM receipts WHERE task=? AND generation=? AND gate=?",
        identity,
    ).fetchone()
    if old is None and row[0] != "qualified":
        db.execute(
            "INSERT INTO receipts VALUES (?,?,?,?,?)", (*identity, digest, payload)
        )
    elif old != (digest, payload):
        raise ValueError("conflicting receipt")
    rows = db.execute(
        "SELECT g.gate,r.digest FROM required g LEFT JOIN receipts r ON g.task=r.task AND g.gate=r.gate AND r.generation=? WHERE g.task=? ORDER BY g.gate",
        (generation, task),
    ).fetchall()
    if any(r[1] is None for r in rows):
        return False
    evidence = (
        rows[0][1]
        if len(rows) == 1
        else hashlib.sha256(
            json.dumps(rows, separators=(",", ":")).encode()
        ).hexdigest()
    )
    if row[0] != "qualified":
        db.execute(
            "UPDATE work SET phase='qualified',evidence=? WHERE id=?", (evidence, task)
        )
    notifications.create(db)
    return True
