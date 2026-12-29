# SPDX-License-Identifier: BSD-3-Clause
"""Exact output commitments for preapproved remote jobs. No application policy."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path

from . import database, receipts
from .transport import Handler

ACK = b"dispatch-result-v1\0"


def register(journal: Path, task: str, generation: str, expected: str) -> None:
    """Durably preauthorize one exact result before sending a request."""
    if not all(
        re.fullmatch("[a-f0-9]{64}", value) for value in (task, generation, expected)
    ):
        raise ValueError("invalid remote identity")
    with database.transaction(journal) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, phase TEXT NOT NULL, generation TEXT, evidence TEXT)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS remote_requests(task TEXT PRIMARY KEY REFERENCES work(id),generation TEXT NOT NULL,expected TEXT NOT NULL)"
        )
        row = db.execute(
            "SELECT generation,expected FROM remote_requests WHERE task=?", (task,)
        ).fetchone()
        if row is not None:
            if row != (generation, expected):
                raise ValueError("conflicting remote assignment")
            return
        if db.execute("SELECT 1 FROM work WHERE id=?", (task,)).fetchone():
            raise ValueError("task already exists")
        db.execute(
            "INSERT INTO work VALUES (?, 'awaiting_remote', ?,NULL)", (task, generation)
        )
        db.execute(
            "INSERT INTO remote_requests VALUES (?,?,?)", (task, generation, expected)
        )
        receipts.require(db, task, ("result",))


def completion(
    journal: Path, task: str, generation: str, expected: str, key: bytes
) -> Handler:
    """Require authenticated transport and match an independent output commitment."""

    def accept(packet: bytes) -> bytes:
        prefix = (
            json.dumps([task, generation], separators=(",", ":"))[:-1].encode() + b',"'
        )
        if not packet.startswith(prefix) or not packet.endswith(b'"]'):
            raise ValueError("wrong completion ticket")
        body = packet[len(prefix) : -2]
        if not re.fullmatch(b"[a-f0-9]+", body):
            raise ValueError("invalid completion")
        value = bytes.fromhex(body.decode("ascii"))
        if not hmac.compare_digest(hashlib.sha256(value).hexdigest(), expected):
            raise ValueError("unexpected output")
        if not journal.is_file():
            raise ValueError("missing request journal")
        with database.transaction(journal) as db:
            row = db.execute(
                "SELECT generation,expected FROM remote_requests WHERE task=?", (task,)
            ).fetchone()
            if row != (generation, expected) or not receipts.accept(
                db, task, generation, "result", value
            ):
                raise ValueError("result is not approved")
        return hmac.digest(key, ACK + packet, "sha256")

    return accept


PULL_ACK = b"dispatch-pull-v1\0"


def request(target: str, binding: str, ticket: str, expected: str) -> bytes:
    if (
        not target
        or len(target) > 128
        or not all(re.fullmatch("[a-f0-9]{64}", v) for v in (binding, ticket, expected))
    ):
        raise ValueError("invalid target or ticket")
    return json.dumps(
        ["pull-v1", ticket, target, binding, expected], separators=(",", ":")
    ).encode()


def assignment(
    journal: Path, target: str, binding: str, ticket: str, expected: str, key: bytes
) -> Handler:
    """Return only an acknowledgement for the exact queued request."""
    message = request(target, binding, ticket, expected)
    task = hashlib.sha256(message).hexdigest()
    receive = completion(journal, task, ticket, expected, key)

    def respond(packet: bytes) -> bytes:
        if packet != message:
            return receive(packet)
        if not journal.is_file():
            raise ValueError("request not registered")
        with database.transaction(journal) as db:
            row = db.execute(
                "SELECT w.phase FROM work w JOIN remote_requests r ON w.id=r.task AND w.generation=r.generation WHERE w.id=? AND w.generation=? AND r.expected=?",
                (task, ticket, expected),
            ).fetchone()
            if row != ("awaiting_remote",):
                raise ValueError("inactive request")
        return hmac.digest(key, PULL_ACK + message, "sha256")

    return respond
