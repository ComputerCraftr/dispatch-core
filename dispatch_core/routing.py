# SPDX-License-Identifier: BSD-3-Clause
"""Authenticated discovery and completion of typed jobs on one pinned peer."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import struct
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import cast

from . import cli, database, receipts, sender, setup, transport
from .fields import fields, pairs, strings

EXPIRY = b"dispatch-expiry-v1:"
HEARTBEAT = b"dispatch-heartbeat-v1:"
LEASE_NS = 45_000_000_000
MAX_PARAMETERS = 32_000
MAX_ATTACHMENT = 20 * 1024
MAX_OFFER_PACKET = 66_000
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


def subject(data: Mapping[str, object]) -> str:
    """Only a bounded identifier can enter local checks and notifications."""
    return str(data["subject"] if "request" in data else data["source"])


def opaque(data: object) -> dict[str, str]:
    item = fields(data, {"subject", "request"})
    key, payload = item["subject"], item["request"]
    if (
        not isinstance(key, str)
        or not re.fullmatch("[a-f0-9]{32,128}", key)
        or not isinstance(payload, str)
        or not 0 < len(payload) <= 31000
        or len(payload) % 2
        or not re.fullmatch("[0-9a-f]+", payload)
    ):
        raise ValueError("invalid opaque runner request")
    return {"subject": key, "request": payload}


def parameters(raw: bytes) -> bytes:
    ids = {"source", "tree", "pin", "bundle"}
    caps = {"cpu", "memory", "disk", "timeout"}
    if type(raw) is not bytes or len(raw) > MAX_PARAMETERS:
        raise ValueError("oversized source parameters")
    decoded = json.loads(raw, object_pairs_hook=pairs)
    if isinstance(decoded, dict) and "request" in decoded:
        ids = set[str]()
        names = {"subject", "request"} | caps
    else:
        names = ids | caps
    if ids and isinstance(decoded, dict) and "attachment" in decoded:
        names.add("attachment")
    data = fields(cast(object, decoded), names)
    if not ids:
        opaque({k: data[k] for k in ("subject", "request")})
    for name in ids:
        width = 64 if name == "bundle" else 40
        if type(data[name]) is not str or not re.fullmatch(
            f"[0-9a-f]{{{width}}}", data[name]
        ):
            raise ValueError("invalid source identity")
    for name in caps:
        if type(data[name]) is not int or not 0 < data[name] < 2**63:
            raise ValueError("invalid resource request")
    if "attachment" in data:
        _attachment(data)
    return encode(data)


def _attachment(data: dict[str, object]) -> None:
    text = data["attachment"]
    if not isinstance(text, str) or len(text) > 4 * ((MAX_ATTACHMENT + 2) // 3):
        raise ValueError("invalid attachment")
    try:
        payload = base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("invalid attachment") from error
    if (
        not 0 < len(payload) <= MAX_ATTACHMENT
        or base64.b64encode(payload).decode("ascii") != text
        or digest(payload) != data["bundle"]
    ):
        raise ValueError("attachment identity mismatch")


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


def worker_input(binding: str, parameters: bytes) -> bytes:
    return json.dumps(
        {
            "schema": "dispatch-routed-v1",
            "binding": binding,
            "parameters": base64.b64encode(parameters).decode("ascii"),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def parse_offer(raw: bytes) -> Offer:
    data = fields(
        json.loads(raw, object_pairs_hook=pairs),
        {"lane", "ticket", "task", "binding", "parameters", "worker", "claim_gen"},
    )
    data["parameters"] = bytes.fromhex(data["parameters"])
    return Offer(**data)


def terminal_offer(offer: Offer) -> dict[str, object]:
    """Do not copy an attachment into terminal result receipts."""
    data: dict[str, object] = {
        "lane": offer.lane,
        "ticket": offer.ticket,
        "task": offer.task,
        "binding": offer.binding,
        "worker": offer.worker,
        "claim_gen": offer.claim_gen,
    }
    if "attachment" not in json.loads(offer.parameters):
        data["parameters"] = offer.parameters.hex()
    return data


def terminal_reference(value: object) -> tuple[str, str]:
    """Validate compact or legacy terminal identity without exposing payloads."""
    if not isinstance(value, dict):
        raise TypeError("invalid terminal offer")
    record = cast(dict[str, object], value)
    if "parameters" in record:
        offer = parse_offer(encode(record))
        return offer.task, offer.ticket
    data = fields(record, {"lane", "ticket", "task", "binding", "worker", "claim_gen"})
    lanes([data["lane"]])
    if (
        any(
            not isinstance(data[k], str) or not re.fullmatch("[a-f0-9]{64}", data[k])
            for k in ("ticket", "task", "binding", "worker")
        )
        or type(data["claim_gen"]) is not int
        or data["claim_gen"] <= 0
    ):
        raise ValueError("invalid compact terminal offer")
    return data["task"], data["ticket"]


def ensure_schema(db: sqlite3.Connection) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, phase TEXT NOT NULL, generation TEXT, evidence TEXT)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS routes(task TEXT PRIMARY KEY REFERENCES work(id), ticket TEXT UNIQUE, lane TEXT, offer BLOB, policy TEXT, outcome TEXT, worker TEXT, claim_gen INTEGER NOT NULL DEFAULT 0)"
    )

    db.execute("""CREATE TABLE IF NOT EXISTS route_leases(
        task TEXT PRIMARY KEY REFERENCES routes(task), claim_gen INTEGER NOT NULL,
        worker TEXT NOT NULL, deadline INTEGER NOT NULL, cutoff INTEGER NOT NULL,
        sequence INTEGER NOT NULL DEFAULT 0, expired INTEGER NOT NULL DEFAULT 0)""")


def expire(journal: Path) -> int:
    """Fail expired generations atomically. Never infer process retirement or retry."""
    with database.transaction(journal) as db:
        ensure_schema(db)
        rows = db.execute(
            """SELECT r.offer,r.worker,r.claim_gen FROM routes r
             JOIN work w ON r.task=w.id AND r.ticket=w.generation
             JOIN route_leases l ON l.task=r.task AND l.worker=r.worker AND l.claim_gen=r.claim_gen
             WHERE w.phase='awaiting_remote' AND l.expired=0 AND l.deadline<=?
             ORDER BY l.deadline LIMIT 64""",
            (time.time_ns(),),
        ).fetchall()
        for raw, worker, generation in rows:
            offer = replace(parse_offer(raw), worker=worker, claim_gen=generation)
            output = encode(
                dict(
                    schema="dispatch-failure-v1",
                    category="lease_expired",
                    output_base64="",
                )
            )
            body = encode(
                dict(
                    offer=terminal_offer(offer),
                    passed=False,
                    output=output.hex(),
                )
            )
            if not receipts.accept(db, offer.task, offer.ticket, "result", body):
                raise ValueError("incomplete expiry")
            db.execute("UPDATE work SET phase='failed' WHERE id=?", (offer.task,))
            db.execute("UPDATE route_leases SET expired=1 WHERE task=?", (offer.task,))
        return len(rows)


def _renew(journal: Path, allowed: tuple[str, ...], peer: str, body: bytes) -> None:
    data = fields(json.loads(body, object_pairs_hook=pairs), {"offer", "sequence"})
    offer = parse_offer(encode(data["offer"]))
    seq = data["sequence"]
    if (
        offer.worker != peer
        or offer.lane not in allowed
        or type(seq) is not int
        or not 0 < seq < 2**63
    ):
        raise ValueError("invalid heartbeat")
    with database.transaction(journal) as db:
        now = time.time_ns()
        changed = db.execute(
            """UPDATE route_leases SET deadline=min(cutoff,?),sequence=?
          WHERE task=? AND worker=? AND claim_gen=? AND expired=0 AND deadline>? AND sequence<?
          AND EXISTS(SELECT 1 FROM routes r JOIN work w ON r.task=w.id AND r.ticket=w.generation
          WHERE r.task=route_leases.task AND r.worker=route_leases.worker AND r.claim_gen=route_leases.claim_gen
          AND w.phase='awaiting_remote' AND r.offer=?)""",
            (
                now + LEASE_NS,
                seq,
                offer.task,
                peer,
                offer.claim_gen,
                now,
                seq,
                encode_offer(replace(offer, claim_gen=0, worker="")),
            ),
        )
        if changed.rowcount != 1:
            raise ValueError("stale heartbeat")


def heartbeat(config: Path, offer: Offer) -> None:
    cfg = setup.private_json(config)
    peer, port, context, pin, key = sender.connection(config)
    packet = HEARTBEAT + encode(
        dict(offer=json.loads(encode_offer(offer)), sequence=time.time_ns())
    )
    ack = transport.transmit(
        (peer, port), context, str(cfg["server_name"]), pin, packet
    )
    if not hmac.compare_digest(ack, hmac.digest(key, HEARTBEAT + packet, "sha256")):
        raise ValueError("unauthenticated heartbeat acknowledgement")


def predecessor_ready(db: sqlite3.Connection, after: tuple[str, str, str]) -> bool:
    """Require one exact successful predecessor, consumed receipt and no blocker."""
    task, ticket, policy = after
    tables = db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('notifications','work','routes','receipts')"
    ).fetchall()
    if len(tables) != 4:
        return False
    row = db.execute(
        """SELECT n.event,w.evidence,r.policy,p.payload FROM notifications n
        JOIN work w ON w.id=n.task AND w.generation=n.generation AND w.evidence=n.evidence
        JOIN routes r ON r.task=w.id AND r.ticket=w.generation
        JOIN receipts p ON p.task=w.id AND p.generation=w.generation AND p.digest=w.evidence AND p.gate='result'
        WHERE n.task=? AND n.generation=? AND n.state='consumed'
        AND w.phase='qualified' AND r.outcome='qualified'""",
        (task, ticket),
    ).fetchone()
    if row is None:
        return False
    event, evidence, actual_policy, payload = row
    if (
        actual_policy != policy
        or not isinstance(payload, bytes)
        or digest(payload) != evidence
    ):
        return False
    if event != digest(encode([task, ticket, evidence])):
        return False
    table = db.execute(
        "SELECT type FROM sqlite_master WHERE name='blockers'"
    ).fetchone()
    if table is None:
        return True
    if table != ("table",):
        return False
    return (
        db.execute(
            "SELECT 1 FROM blockers WHERE task=? AND ticket=?", (task, ticket)
        ).fetchone()
        is None
    )


def _bind_continuation(
    db: sqlite3.Connection, offer: Offer, after: tuple[str, str, str]
) -> None:
    if after[0] == offer.task or not predecessor_ready(db, after):
        raise ValueError("predecessor not qualified, consumed and unblocked")
    db.execute("""CREATE TABLE IF NOT EXISTS continuations (
        predecessor TEXT NOT NULL, ticket TEXT NOT NULL, successor TEXT NOT NULL UNIQUE,
        PRIMARY KEY(predecessor,ticket))""")
    row = db.execute(
        "SELECT successor FROM continuations WHERE predecessor=? AND ticket=?",
        after[:2],
    ).fetchone()
    if row is None:
        db.execute(
            "INSERT INTO continuations VALUES (?,?,?)", (after[0], after[1], offer.task)
        )
    elif row != (offer.task,):
        raise ValueError("predecessor already has a successor")


def registered(db: sqlite3.Connection, offer: Offer, peer: object) -> bool:
    if not isinstance(peer, str) or not re.fullmatch("[0-9a-f]{64}", peer):
        raise ValueError("invalid registration peer")
    return bool(
        db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='registrations'"
        ).fetchone()
        and db.execute(
            "SELECT 1 FROM registrations WHERE peer=? AND lane=? AND binding=?",
            (peer, offer.lane, offer.binding),
        ).fetchone()
    )


def queue(
    journal: Path,
    offer: Offer,
    policy: str,
    *,
    after: tuple[str, str, str] | None = None,
    registered_peer: object = None,
) -> None:
    if offer.claim_gen:
        raise ValueError("cannot submit a claimed job")
    with database.transaction(journal) as db:
        ensure_schema(db)
        if registered_peer is not None and not registered(db, offer, registered_peer):
            raise ValueError("registration not active")
        if after is not None:
            _bind_continuation(db, offer, after)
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
    expire(journal)
    with database.transaction(journal) as db:
        ensure_schema(db)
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
            now = time.time_ns()
            cutoff = (
                now
                + int(json.loads(offer.parameters)["timeout"]) * 1_000_000_000
                + LEASE_NS
            )
            db.execute(
                "INSERT INTO route_leases(task,claim_gen,worker,deadline,cutoff) VALUES(?,?,?,?,?)",
                (offer.task, generation + 1, request.worker, now + LEASE_NS, cutoff),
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
        db.execute(
            "DELETE FROM route_leases WHERE task=? AND claim_gen=?",
            (claim.task, claim.claim_gen),
        )
        db.execute("UPDATE routes SET worker=NULL WHERE task=?", (claim.task,))
        db.execute("UPDATE work SET phase='waiting' WHERE id=?", (claim.task,))


def _finish(journal: Path, allowed: tuple[str, ...], body: bytes, peer: str) -> None:
    data = fields(
        json.loads(body, object_pairs_hook=pairs), {"offer", "passed", "output"}
    )
    reference = data["offer"]
    task, ticket = terminal_reference(reference)
    payload = bytes.fromhex(data["output"])
    if type(data["passed"]) is not bool or not 0 < len(payload) <= 262144:
        raise ValueError("invalid terminal payload")
    with database.transaction(journal) as db:
        row = db.execute(
            """SELECT offer,phase,evidence,worker,claim_gen FROM routes JOIN work ON id=task AND work.generation=ticket
          WHERE task=? AND ticket=?""",
            (task, ticket),
        ).fetchone()
        if not row or row[3] != peer or type(row[4]) is not int or row[4] <= 0:
            raise ValueError("unregistered or stale claim")
        offer = replace(parse_offer(row[0]), worker=peer, claim_gen=row[4])
        if offer.lane not in allowed or terminal_offer(offer) != reference:
            raise ValueError("unregistered or stale claim")
        ensure_schema(db)
        lease = db.execute(
            "SELECT deadline,expired FROM route_leases WHERE task=?", (task,)
        ).fetchone()
        if lease and (
            lease[1] or (row[1] == "awaiting_remote" and lease[0] <= time.time_ns())
        ):
            raise ValueError("expired claim")
        phase = "qualified" if data["passed"] else "failed"
        if row[1] == "awaiting_remote":
            receipts.accept(db, task, ticket, "result", body)
            if not data["passed"]:
                db.execute("UPDATE work SET phase='failed' WHERE id=?", (task,))
        elif row[1:3] != (phase, digest(body)):
            raise ValueError("conflicting terminal result")


def _lease_status(
    journal: Path, allowed: tuple[str, ...], peer: str, body: bytes
) -> bytes:
    data = fields(json.loads(body, object_pairs_hook=pairs), {"offer", "nonce"})
    offer = parse_offer(encode(data["offer"]))
    if (
        offer.worker != peer
        or offer.lane not in allowed
        or offer.claim_gen <= 0
        or not isinstance(data["nonce"], str)
        or re.fullmatch(r"[0-9a-f]{64}", data["nonce"]) is None
    ):
        raise ValueError("invalid lease query")
    expire(journal)
    with database.transaction(journal) as db:
        ensure_schema(db)
        row = db.execute(
            """SELECT r.offer,w.phase,w.evidence,l.expired,l.deadline,x.digest,x.payload
               FROM routes r JOIN work w ON w.id=r.task AND w.generation=r.ticket
               JOIN route_leases l ON l.task=r.task AND l.worker=r.worker AND l.claim_gen=r.claim_gen
               LEFT JOIN receipts x ON x.task=r.task AND x.generation=r.ticket AND x.gate='result'
               WHERE r.task=? AND r.ticket=? AND r.worker=? AND r.claim_gen=?""",
            (offer.task, offer.ticket, peer, offer.claim_gen),
        ).fetchone()
        if row is None or row[0] != encode_offer(
            replace(offer, worker="", claim_gen=0)
        ):
            raise ValueError("stale lease query")
        remaining = row[4] - time.time_ns()
        if row[1] == "awaiting_remote" and row[3] == 0 and 0 < remaining <= LEASE_NS:
            return encode({"state": "active", "remaining_ns": remaining})
        failure = encode(
            {
                "schema": "dispatch-failure-v1",
                "category": "lease_expired",
                "output_base64": "",
            }
        )
        expected = encode(
            {
                "offer": terminal_offer(offer),
                "passed": False,
                "output": failure.hex(),
            }
        )
        if (row[1], row[2], row[3], row[5], row[6]) != (
            "failed",
            digest(expected),
            1,
            digest(expected),
            expected,
        ):
            raise ValueError("expiry not established for this claim")
        return encode({"state": "expired", "remaining_ns": 0})


def _status_payload(raw: bytes) -> tuple[str, int]:
    value = fields(json.loads(raw, object_pairs_hook=pairs), {"state", "remaining_ns"})
    state, remaining = value["state"], value["remaining_ns"]
    if (
        state not in ("active", "expired")
        or type(remaining) is not int
        or (state == "expired" and remaining != 0)
        or (state == "active" and not 0 < remaining <= LEASE_NS)
    ):
        raise ValueError("invalid lease status")
    return state, remaining


def lease_status(config: Path, offer: Offer) -> tuple[str, bytes]:
    """Obtain a fresh nonce-bound authenticated lease status."""
    cfg = setup.private_json(config)
    if cfg.get("local_pin") != offer.worker:
        raise ValueError("lease offer belongs to another worker")
    peer, port, context, pin, key = sender.connection(config)
    packet = EXPIRY + encode(
        {"offer": json.loads(encode_offer(offer)), "nonce": os.urandom(32).hex()}
    )
    before = time.monotonic_ns()
    reply = transport.transmit(
        (peer, port), context, str(cfg["server_name"]), pin, packet, framed=True
    )
    elapsed = time.monotonic_ns() - before
    if len(reply) <= 32 or not hmac.compare_digest(
        reply[:32], hmac.digest(key, packet + reply[32:], "sha256")
    ):
        raise ValueError("unauthenticated lease acknowledgement")
    state, remaining = _status_payload(reply[32:])
    if state == "active" and remaining - elapsed <= 1_000_000_000:
        raise ValueError("lease too close to expiry")
    return state, struct.pack("!I", len(packet)) + packet + reply


def verify_expiry(config: Path, offer: Offer, evidence: bytes) -> None:
    """Recheck the original broker request and authentic terminal ACK."""
    if type(evidence) is not bytes or not 37 < len(evidence) <= MAX_OFFER_PACKET + 1024:
        raise ValueError("invalid expiry evidence")
    size = struct.unpack("!I", evidence[:4])[0]
    if not 0 < size <= MAX_OFFER_PACKET or len(evidence) <= 4 + size + 32:
        raise ValueError("invalid expiry evidence")
    packet, reply = evidence[4 : 4 + size], evidence[4 + size :]
    if not packet.startswith(EXPIRY):
        raise ValueError("invalid expiry evidence")
    body = fields(
        json.loads(packet[len(EXPIRY) :], object_pairs_hook=pairs), {"offer", "nonce"}
    )
    if (
        parse_offer(encode(body["offer"])) != offer
        or not isinstance(body["nonce"], str)
        or re.fullmatch(r"[a-f0-9]{64}", body["nonce"]) is None
    ):
        raise ValueError("expiry evidence does not match offer")
    if setup.private_json(config).get("local_pin") != offer.worker:
        raise ValueError("expiry offer belongs to another worker")
    _, _, _, _, key = sender.connection(config)
    if not hmac.compare_digest(
        reply[:32], hmac.digest(key, packet + reply[32:], "sha256")
    ):
        raise ValueError("unauthenticated expiry acknowledgement")
    if _status_payload(reply[32:]) != ("expired", 0):
        raise ValueError("broker did not attest expiry")


def handler(journal: Path, allowed: object, key: bytes, peer: str) -> transport.Handler:
    permitted = lanes(allowed)

    def serve(packet: bytes) -> bytes:
        if packet.startswith(EXPIRY) and len(packet) <= MAX_OFFER_PACKET:
            raw = _lease_status(journal, permitted, peer, packet[len(EXPIRY) :])
            return transport.Reply(hmac.digest(key, packet + raw, "sha256") + raw)
        if packet.startswith(HEARTBEAT) and len(packet) <= MAX_OFFER_PACKET:
            _renew(journal, permitted, peer, packet[len(HEARTBEAT) :])
            return hmac.digest(key, HEARTBEAT + packet, "sha256")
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


def finish(config: Path, offer: Offer, passed: bool, output: bytes) -> str:
    cfg = setup.private_json(config)
    packet = RESULT + encode(
        dict(offer=terminal_offer(offer), passed=passed, output=output.hex())
    )
    sender.send_packet(
        config, packet, RESULT, Path(str(cfg["spool"])), str(cfg["server_name"])
    )
    return digest(packet)
