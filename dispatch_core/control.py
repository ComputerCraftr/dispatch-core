# SPDX-License-Identifier: BSD-3-Clause
"""Data-only peer status in the existing journals and authenticated route session."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path

from . import database, notices, sender, setup, transport
from .fields import fields, pairs

PREFIX = b"dispatch-status-v1:"
AUTHORITY = "authority"
KINDS = (
    "preflight",
    "available",
    "unavailable",
    "isolation-required",
    "cache-required",
    "blocked",
)
_HEX = re.compile("[a-f0-9]{64}")


def _wire(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True)
class Message:
    sender: str
    receiver: str
    kind: str
    lane: str
    reference: str
    nonce: str

    def __post_init__(self) -> None:
        if not all(isinstance(v, str) for v in asdict(self).values()):
            raise ValueError("expected textual status fields")
        if (self.sender == AUTHORITY) == (
            self.receiver == AUTHORITY
        ) or not _HEX.fullmatch(self.peer):
            raise ValueError("invalid route parties")
        if self.kind not in KINDS or not re.fullmatch(
            "[a-z][a-z0-9-]{0,60}-v1", self.lane
        ):
            raise ValueError("unknown status or capability")
        if not _HEX.fullmatch(self.nonce) or not re.fullmatch(
            "[a-f0-9]{40}(?:[a-f0-9]{24})?", self.reference
        ):
            raise ValueError("invalid message identity")

    @property
    def peer(self) -> str:
        return self.receiver if self.sender == AUTHORITY else self.sender

    @property
    def identity(self) -> str:
        return hashlib.sha256(PREFIX + _wire(asdict(self))).hexdigest()


def _schema(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS peer_status(
        id TEXT PRIMARY KEY, peer TEXT NOT NULL, packet BLOB NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','delivered','received','observed')))""")


def _record(db: sqlite3.Connection, item: Message, state: str) -> None:
    encoded = _wire(asdict(item))
    row = db.execute(
        "SELECT packet,state FROM peer_status WHERE id=?", (item.identity,)
    ).fetchone()
    if row is None:
        db.execute(
            "INSERT INTO peer_status VALUES(?,?,?,?)",
            (item.identity, item.peer, encoded, state),
        )
    elif row[0] != encoded or (row[1] in ("pending", "delivered")) != (
        state == "pending"
    ):
        raise ValueError("conflicting peer status")


def publish(path: Path, item: Message) -> str:
    with database.transaction(path) as db:
        _schema(db)
        _record(db, item, "pending")
    return item.identity


def _next(db: sqlite3.Connection, peer: str) -> object:
    row = db.execute(
        "SELECT packet FROM peer_status WHERE peer=? AND state='pending' ORDER BY rowid LIMIT 1",
        (peer,),
    ).fetchone()
    return json.loads(row[0], object_pairs_hook=pairs) if row else None


def _receive(
    db: sqlite3.Connection, raw: object, origin: str, destination: str
) -> str | None:
    if raw is None:
        return None
    item = Message(
        **fields(raw, {"sender", "receiver", "kind", "lane", "reference", "nonce"})
    )
    if (item.sender, item.receiver) != (origin, destination):
        raise ValueError("wrong authenticated status peer")
    _record(db, item, "received")
    return item.identity


def _ack(db: sqlite3.Connection, peer: str, identity: object) -> None:
    if identity is None:
        return
    if (
        not isinstance(identity, str)
        or not _HEX.fullmatch(identity)
        or db.execute(
            "UPDATE peer_status SET state='delivered' WHERE peer=? AND id=? AND state IN ('pending','delivered')",
            (peer, identity),
        ).rowcount
        != 1
    ):
        raise ValueError("no matching outbound status")


def respond(path: Path, peer: str, key: bytes, packet: bytes) -> bytes:
    """The transport authenticated the client certificate before entering this handler."""
    if not packet.startswith(PREFIX) or len(packet) > 2048:
        raise ValueError("invalid status frame")
    request = fields(
        json.loads(packet[len(PREFIX) :], object_pairs_hook=pairs),
        {"nonce", "message", "ack"},
    )
    if not isinstance(request["nonce"], str) or not _HEX.fullmatch(request["nonce"]):
        raise ValueError("missing status challenge")
    with database.transaction(path) as db:
        _schema(db)
        _ack(db, peer, request["ack"])
        ack = _receive(db, request["message"], peer, AUTHORITY)
        body = _wire({"message": _next(db, peer), "ack": ack})
    return transport.Reply(hmac.digest(key, packet + body, "sha256") + body)


def request_packet(path: Path, peer: str) -> bytes:
    with database.transaction(path) as db:
        _schema(db)
        db.execute(
            "CREATE TABLE IF NOT EXISTS status_cursor(peer TEXT PRIMARY KEY, ack TEXT)"
        )
        ack = db.execute(
            "SELECT ack FROM status_cursor WHERE peer=?", (peer,)
        ).fetchone()
        return PREFIX + _wire(
            {
                "message": _next(db, peer),
                "ack": ack[0] if ack else None,
                "nonce": os.urandom(32).hex(),
            }
        )


def accept(path: Path, peer: str, key: bytes, packet: bytes, response: bytes) -> None:
    body = response[32:]
    if len(body) > 2048 or not hmac.compare_digest(
        response[:32], hmac.digest(key, packet + body, "sha256")
    ):
        raise ValueError("unauthenticated status reply")
    data = fields(json.loads(body, object_pairs_hook=pairs), {"message", "ack"})
    original = json.loads(packet[len(PREFIX) :])["message"]
    if data["ack"] != (Message(**original).identity if original is not None else None):
        raise ValueError("status acknowledgement mismatch")
    with database.transaction(path) as db:
        _ack(db, peer, data["ack"])
        ack = _receive(db, data["message"], AUTHORITY, peer)
        db.execute("INSERT OR REPLACE INTO status_cursor VALUES (?,?)", (peer, ack))


def exchange(config: Path, journal: Path) -> None:
    cfg = setup.private_json(config)
    host, port, context, pin, key = sender.connection(config)
    peer = str(cfg["local_pin"])
    packet = request_packet(journal, peer)
    response = transport.transmit(
        (host, port), context, str(cfg["server_name"]), pin, packet, framed=True
    )
    accept(journal, peer, key, packet, response)


def observe(path: Path, bindings: dict[str, str]) -> int:
    """Consume into a durable status view. No status grants execution authority."""
    with database.transaction(path) as db:
        _schema(db)
        db.execute(
            "CREATE TABLE IF NOT EXISTS peer_observations(id TEXT PRIMARY KEY, disposition TEXT NOT NULL)"
        )
        rows = db.execute(
            "SELECT id,packet FROM peer_status WHERE state='received' ORDER BY rowid LIMIT 32"
        ).fetchall()
        for identity, packet in rows:
            item = Message(**json.loads(packet))
            if item.identity != identity:
                raise ValueError("changed status packet")
            match = bindings.get(item.lane) == item.reference
            if (
                item.receiver == AUTHORITY
                and db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='registrations'"
                ).fetchone()
            ):
                match = (
                    db.execute(
                        "SELECT 1 FROM registrations WHERE peer=? AND lane=? AND binding=?",
                        (item.peer, item.lane, item.reference),
                    ).fetchone()
                    is not None
                )
            disposition = "matched" if match else "unverified"
            if item.kind == "preflight":
                disposition = "available" if match else "unavailable"
                reply = Message(
                    item.receiver,
                    item.sender,
                    disposition,
                    item.lane,
                    item.reference,
                    identity,
                )
                _record(db, reply, "pending")
            db.execute(
                "INSERT INTO peer_observations VALUES(?,?)", (identity, disposition)
            )
            db.execute(
                "UPDATE peer_status SET state='observed' WHERE id=?", (identity,)
            )
            notices.enqueue(db, "status", identity)
        return len(rows)


def announce(path: Path, peer: str, bindings: dict[str, str]) -> None:
    """An advisory capability observation cannot change an approved binding."""
    for lane, reference in bindings.items():
        nonce = hashlib.sha256(_wire([peer, lane, reference])).hexdigest()
        publish(path, Message(peer, AUTHORITY, "available", lane, reference, nonce))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("status")
    post = sub.add_parser("post")
    for name in ("sender", "receiver", "kind", "lane", "reference"):
        post.add_argument(name)
    args = parser.parse_args()
    if not args.journal.is_file():
        parser.error("existing private journal required")
    if args.mode == "post":
        print(
            publish(
                args.journal,
                Message(
                    args.sender,
                    args.receiver,
                    args.kind,
                    args.lane,
                    args.reference,
                    os.urandom(32).hex(),
                ),
            )
        )
    else:
        with database.transaction(args.journal) as db:
            _schema(db)
            for identity, packet, state in db.execute(
                "SELECT id,packet,state FROM peer_status ORDER BY rowid DESC LIMIT 64"
            ):
                print(
                    _wire(
                        {"id": identity, "state": state, "message": json.loads(packet)}
                    ).decode()
                )


if __name__ == "__main__":
    main()
