# SPDX-License-Identifier: BSD-3-Clause
"""Authenticated discovery and completion of typed jobs on one pinned peer."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from . import cli, database, receipts, sender, setup, transport
from .fields import fields, pairs, strings

POLL = b"dispatch-discover-v1:"
RESULT = b"dispatch-terminal-v1:"


def encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lanes(value: object) -> tuple[str, ...]:
    names = strings(value)
    if (
        not 1 <= len(names) <= 32
        or len(set(names)) != len(names)
        or not all(re.fullmatch("[a-z][a-z0-9-]{0,60}-v1", n) for n in names)
    ):
        raise ValueError("invalid template identifiers")
    return names


def parameters(raw: bytes) -> bytes:
    ids = {"source", "tree", "pin", "bundle"}
    caps = {"cpu", "memory", "disk", "timeout"}
    data = fields(json.loads(raw, object_pairs_hook=pairs), ids | caps)
    for name in ids:
        width = 64 if name == "bundle" else 40
        if type(data[name]) is not str or not re.fullmatch(
            f"[0-9a-f]{{{width}}}", data[name]
        ):
            raise ValueError("invalid source identity")
    for name in caps:
        if type(data[name]) is not int or not 0 < data[name] < 2**63:
            raise ValueError("invalid resource request")
    return encode(data)


@dataclass(frozen=True)
class Offer:
    lane: str
    ticket: str
    task: str
    binding: str
    parameters: bytes
    claim_gen: int = 0
    worker: str = ""

    def __post_init__(self) -> None:
        lanes([self.lane])
        if (
            type(self.claim_gen) is not int
            or self.claim_gen < 0
            or (self.claim_gen == 0 and self.worker != "")
            or (self.claim_gen > 0 and not re.fullmatch("[a-f0-9]{64}", self.worker))
        ):
            raise ValueError("invalid claim")
        if any(
            re.fullmatch("[a-f0-9]{64}", x) is None for x in (self.binding, self.ticket)
        ):
            raise ValueError("invalid assignment")
        if parameters(self.parameters) != self.parameters or self.task != identity(
            self.lane, self.ticket, self.binding, self.parameters
        ):
            raise ValueError("assignment identity mismatch")


def identity(lane: str, ticket: str, binding: str, raw: bytes) -> str:
    return digest(encode([lane, ticket, binding, digest(raw)]))


def encode_offer(offer: Offer) -> bytes:
    return encode(
        dict(
            lane=offer.lane,
            claim_gen=offer.claim_gen,
            worker=offer.worker,
            ticket=offer.ticket,
            task=offer.task,
            binding=offer.binding,
            parameters=offer.parameters.hex(),
        )
    )


def parse_offer(raw: bytes) -> Offer:
    data = fields(
        json.loads(raw, object_pairs_hook=pairs),
        {"lane", "ticket", "task", "binding", "parameters", "worker", "claim_gen"},
    )
    data["parameters"] = bytes.fromhex(data["parameters"])
    return Offer(**data)


def _schema(db: sqlite3.Connection) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, phase TEXT NOT NULL, generation TEXT, evidence TEXT)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS routes(task TEXT PRIMARY KEY REFERENCES work(id), ticket TEXT UNIQUE, lane TEXT, offer BLOB, policy TEXT, outcome TEXT, worker TEXT, claim_gen INTEGER NOT NULL DEFAULT 0)"
    )


def queue(journal: Path, offer: Offer, policy: str) -> None:
    if offer.claim_gen:
        raise ValueError("cannot submit a claimed job")
    with database.transaction(journal) as db:
        _schema(db)
        row = (offer.task, offer.ticket, offer.lane, encode_offer(offer), policy)
        if (
            db.execute("SELECT 1 FROM work WHERE id=?", (offer.task,)).fetchone()
            is None
        ):
            db.execute(
                "INSERT INTO work VALUES (?, 'waiting', ?,NULL)",
                (offer.task, offer.ticket),
            )
            db.execute(
                "INSERT INTO routes(task,ticket,lane,offer,policy) VALUES (?,?,?,?,?)",
                row,
            )
            receipts.require(db, offer.task, ("result",))
        elif (
            db.execute(
                "SELECT task,ticket,lane,offer,policy FROM routes WHERE task=?",
                (offer.task,),
            ).fetchone()
            != row
        ):
            raise ValueError("assignment conflict")


@dataclass(frozen=True)
class Demand:
    worker: str
    bindings: dict[str, str]
    limits: dict[str, str]
    capacity: tuple[int, ...]
    slots: int

    def fits(self, offer: Offer) -> bool:
        params = json.loads(offer.parameters)
        requested = [params[k] for k in ("cpu", "memory", "disk", "timeout")]
        return (
            self.bindings.get(offer.lane) == offer.binding
            and self.limits.get(offer.lane) == digest(encode(requested))
            and all(
                params[name] <= available
                for name, available in zip(
                    ("cpu", "memory", "disk"), self.capacity, strict=True
                )
            )
        )


def demand(packet: bytes, allowed: tuple[str, ...], peer: str) -> Demand:
    from typing import cast

    data = fields(
        json.loads(packet, object_pairs_hook=pairs),
        {"nonce", "worker", "lanes", "bindings", "limits", "capacity", "slots"},
    )
    names = lanes(data["lanes"])
    bindings = strings(data["bindings"])
    if (
        not set(names) <= set(allowed)
        or data["worker"] != peer
        or not re.fullmatch("[0-9a-f]{64}", data["nonce"])
    ):
        raise ValueError("unauthorized demand")
    cap = data["capacity"]
    if (
        not isinstance(cap, list)
        or len(cast(list[object], cap)) != 3
        or any(type(x) is not int or not 0 < x < 2**63 for x in cast(list[object], cap))
        or type(data["slots"]) is not int
        or not 1 <= data["slots"] <= 32
    ):
        raise ValueError("invalid capacity")
    return Demand(
        peer,
        dict(zip(names, bindings, strict=True)),
        dict(zip(names, strings(data["limits"]), strict=True)),
        tuple(cast(list[int], cap)),
        data["slots"],
    )


def _select(journal: Path, request: Demand) -> bytes:
    with database.transaction(journal) as db:
        _schema(db)
        for raw, phase, owner, generation in db.execute(
            """SELECT offer,phase,worker,claim_gen FROM routes JOIN work ON task=id AND generation=ticket
              WHERE phase IN ('waiting','awaiting_remote') ORDER BY routes.rowid"""
        ):
            offer = parse_offer(raw)
            if not request.fits(offer):
                continue
            if phase == "awaiting_remote":
                if owner == request.worker:
                    return encode_offer(
                        replace(offer, worker=owner, claim_gen=generation)
                    )
                continue
            db.execute(
                "UPDATE routes SET worker=?,claim_gen=claim_gen+1 WHERE task=?",
                (request.worker, offer.task),
            )
            db.execute(
                "UPDATE work SET phase='awaiting_remote' WHERE id=?", (offer.task,)
            )
            return encode_offer(
                replace(offer, worker=request.worker, claim_gen=generation + 1)
            )
    return b""


def reclaim(
    journal: Path, claim: Offer, *, verify_retired: Callable[[Offer], bool]
) -> None:
    """Require separate host retirement evidence, never infer it from elapsed time."""
    with database.transaction(journal) as db:
        row = db.execute(
            """SELECT offer FROM routes JOIN work ON task=id AND ticket=generation
           WHERE task=? AND ticket=? AND claim_gen=? AND worker=? AND phase='awaiting_remote'""",
            (claim.task, claim.ticket, claim.claim_gen, claim.worker),
        ).fetchone()
        if not row or row[0] != encode_offer(replace(claim, claim_gen=0, worker="")):
            raise ValueError("stale retirement")
        if verify_retired(claim) is not True:
            raise ValueError("retirement not proven")
        db.execute("UPDATE routes SET worker=NULL WHERE task=?", (claim.task,))
        db.execute("UPDATE work SET phase='waiting' WHERE id=?", (claim.task,))


def _finish(journal: Path, allowed: tuple[str, ...], body: bytes, peer: str) -> None:
    data = fields(
        json.loads(body, object_pairs_hook=pairs), {"offer", "passed", "output"}
    )
    offer = parse_offer(encode(data["offer"]))
    payload = bytes.fromhex(data["output"])
    if (
        type(data["passed"]) is not bool
        or not 0 < len(payload) <= 262144
        or offer.worker != peer
        or offer.lane not in allowed
    ):
        raise ValueError("invalid terminal payload")
    task, ticket = offer.task, offer.ticket
    with database.transaction(journal) as db:
        row = db.execute(
            """SELECT offer,phase,evidence FROM routes JOIN work ON id=task AND work.generation=ticket
          WHERE task=? AND ticket=? AND worker=? AND claim_gen=?""",
            (task, ticket, peer, offer.claim_gen),
        ).fetchone()
        if not row or row[0] != encode_offer(replace(offer, worker="", claim_gen=0)):
            raise ValueError("unregistered or stale claim")
        phase = "qualified" if data["passed"] else "failed"
        if row[1] == "awaiting_remote":
            receipts.accept(db, task, ticket, "result", body)
            if not data["passed"]:
                db.execute("UPDATE work SET phase='failed' WHERE id=?", (task,))
        elif row[1:] != (phase, digest(body)):
            raise ValueError("conflicting terminal result")


def handler(journal: Path, allowed: object, key: bytes, peer: str) -> transport.Handler:
    permitted = lanes(allowed)

    def serve(packet: bytes) -> bytes:
        if packet.startswith(POLL) and len(packet) <= 8192:
            raw = _select(journal, demand(packet[len(POLL) :], permitted, peer))
            return transport.Reply(hmac.digest(key, packet + raw, "sha256") + raw)
        if not packet.startswith(RESULT):
            raise ValueError("unsupported route")
        try:
            _finish(journal, permitted, packet[len(RESULT) :], peer)
        except sqlite3.Error as exc:
            raise ValueError("rejected result") from exc
        return hmac.digest(key, RESULT + packet, "sha256")

    return serve


def discover(
    config: Path,
    lanes: tuple[str, ...],
    *,
    free_slots: int,
    capacity: tuple[int, int, int],
) -> Offer | None:
    cfg = setup.private_json(config)
    name = str(cfg["server_name"])
    peer, port, context, pin, key = sender.connection(config)
    packet = POLL + encode(
        dict(
            nonce=os.urandom(32).hex(),
            lanes=lanes,
            worker=cfg["local_pin"],
            slots=free_slots,
            capacity=capacity,
            limits=[
                digest(encode(cli.routed_caps(Path(str(cfg["worker_config"])), n)))
                for n in lanes
            ],
            bindings=[
                cli.target_binding(Path(str(cfg["worker_config"])), n) for n in lanes
            ],
        )
    )
    reply = transport.transmit((peer, port), context, name, pin, packet, framed=True)
    raw = reply[32:]
    if not hmac.compare_digest(reply[:32], hmac.digest(key, packet + raw, "sha256")):
        raise ValueError("unauthenticated offer")
    if not raw:
        return None
    offer = parse_offer(raw)
    if offer.lane not in lanes:
        raise ValueError("wrong lane")
    return offer


def finish(config: Path, offer: Offer, passed: bool, output: bytes) -> None:
    cfg = setup.private_json(config)
    packet = RESULT + encode(
        dict(offer=json.loads(encode_offer(offer)), passed=passed, output=output.hex())
    )
    sender.send_packet(
        config, packet, RESULT, Path(str(cfg["spool"])), str(cfg["server_name"])
    )
