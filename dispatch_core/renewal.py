# SPDX-License-Identifier: BSD-3-Clause
"""Refresh an existing operator-approved binding over the pinned intake channel."""

from __future__ import annotations

import hmac
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, cast

from . import database, routing, sender, setup, transport, workloads
from .fields import fields, pairs

HELLO = b"dispatch-capability-challenge-v1:"
REGISTER = b"dispatch-capability-register-v1:"


def _publish(path: Path, payload: bytes) -> None:
    setup.publish_file(path, payload, 0o600)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _pin(path: Path, payload: bytes) -> None:
    if path.exists() or path.is_symlink():
        if routing.encode(setup.private_json(path)) != payload:
            raise ValueError("conflicting capability record")
    else:
        _publish(path, payload)


def _activate(target: Path, prior: dict[str, Any], fresh: dict[str, Any]) -> None:
    current = setup.private_json(target)
    if current != prior and current != fresh:
        raise ValueError("producer changed during renewal")
    _publish(target, routing.encode(fresh))


def _materialize(
    local: dict[str, Any], contract: dict[str, Any], *, producer: bool
) -> dict[str, Any]:
    digest = workloads.fingerprint(contract)
    path = Path(local["contract"]).with_name(digest + ".json")
    _pin(path, routing.encode(contract))
    runtime = Path(sys.executable)
    fresh = local | dict(
        contract=str(path),
        contract_sha256=digest,
        runtime=str(runtime),
        executable_sha256=routing.digest(runtime.read_bytes()),
    )
    workloads.resolve(contract["lane"], fresh, producer=producer)
    return fresh


def _record(
    journal: Path, peer: str, contract: dict[str, Any], report: dict[str, Any]
) -> None:
    key = (peer, contract["lane"])
    row = (
        contract["revision"],
        workloads.fingerprint(contract),
        workloads.fingerprint(report),
    )
    with database.transaction(journal) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS registrations(peer TEXT,lane TEXT,revision INTEGER,binding TEXT,measurement TEXT,PRIMARY KEY(peer,lane))"
        )
        old = db.execute(
            "SELECT revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            key,
        ).fetchone()
        if old and old != row and old[0] >= row[0]:
            raise ValueError("stale or conflicting registration")
        if old != row:
            db.execute(
                "INSERT OR REPLACE INTO registrations VALUES(?,?,?,?,?)", (*key, *row)
            )


def handler(
    journal: Path, peer: str, key: bytes, lane: str, authority: Path
) -> transport.Handler:
    """Only one outstanding, single-use challenge per installed peer and lane."""
    routing.lanes([lane])
    trusted = setup.private_json(authority)
    previous = setup.private_json(Path(str(trusted["previous"])))
    policy = fields(
        trusted["policy"],
        {"peer", "previous_package", "package", "release", "templates", "contract"},
    )
    if (
        previous["lane"] != lane
        or peer != policy["peer"]
        or policy["release"] != workloads.installed_digest("dispatch_core")
    ):
        raise ValueError("wrong authority for installed release")
    challenge: tuple[str, float] | None = None

    def serve(packet: bytes) -> bytes:
        nonlocal challenge
        if not packet.startswith((HELLO, REGISTER)) or len(packet) > 4096:
            raise ValueError("invalid enrollment packet")
        prefix = HELLO if packet.startswith(HELLO) else REGISTER
        obj = json.loads(packet[len(prefix) :], object_pairs_hook=pairs)
        data = fields(
            obj, {"lane", "nonce"} if prefix == HELLO else {"lane", "nonce", "report"}
        )
        if data["lane"] != lane or not re.fullmatch("[0-9a-f]{64}", data["nonce"]):
            raise ValueError("unexpected registration")
        if prefix == HELLO:
            challenge = (os.urandom(32).hex(), time.monotonic() + 30)
            raw = routing.encode({"nonce": challenge[0]})
        else:
            pending, challenge = challenge, None
            if (
                pending is None
                or pending[0] != data["nonce"]
                or time.monotonic() >= pending[1]
            ):
                raise ValueError("stale registration")
            report = fields(
                data["report"], {"peer", "release", "project", "runtime", "package"}
            )
            contract = workloads.verify_renewal(previous, policy, report, peer)
            producer = setup.private_json(Path(str(trusted["producer"])))
            if producer["contract_sha256"] != workloads.fingerprint(previous):
                raise ValueError("unbound producer")
            fresh = _materialize(producer, contract, producer=True)
            raw = routing.encode(contract)
            if len(raw) > 8160:
                raise ValueError("oversized registration reply")
            _record(journal, peer, contract, report)
            _pin(authority.with_suffix(".accepted"), routing.encode(fresh))
            _activate(Path(str(trusted["active"])), producer, fresh)
        return transport.Reply(hmac.digest(key, packet + raw, "sha256") + raw)

    return serve


def _exchange(config: Path, lane: str, report: dict[str, Any]) -> dict[str, Any]:
    peer, port, context, pin, key = sender.connection(config)
    name = str(setup.private_json(config)["server_name"])

    def send(prefix: bytes, obj: dict[str, Any]) -> dict[str, Any]:
        packet = prefix + routing.encode(obj)
        reply = transport.transmit(
            (peer, port), context, name, pin, packet, framed=True
        )
        if not hmac.compare_digest(
            reply[:32], hmac.digest(key, packet + reply[32:], "sha256")
        ):
            raise ValueError("unverified enrollment response")
        result: object = json.loads(reply[32:], object_pairs_hook=pairs)
        if not isinstance(result, dict):
            raise ValueError("invalid enrollment reply")
        return cast(dict[str, Any], result)

    hello = send(HELLO, dict(lane=lane, nonce=os.urandom(32).hex()))
    return send(REGISTER, dict(lane=lane, nonce=hello["nonce"], report=report))


def renew(config: Path, lane: str) -> None:
    """Update only an explicitly enabled installed worker target while drained."""
    cfg = setup.private_json(config)
    if lane not in routing.lanes(cfg["lanes"]):
        raise ValueError("unapproved lane")
    worker = Path(str(cfg["worker_config"]))
    data = setup.private_json(worker)
    before = routing.encode(data)
    targets = data["targets"]
    if not isinstance(targets, dict):
        raise ValueError("invalid targets")
    local = fields(
        cast(dict[str, object], targets)[lane],
        {
            "contract",
            "contract_sha256",
            "capability",
            "project",
            "runtime",
            "executable_sha256",
            "argv",
            "validator",
        },
    )
    previous = setup.private_json(Path(str(local["contract"])))
    if (
        workloads.fingerprint(previous) != local["contract_sha256"]
        or previous["lane"] != lane
    ):
        raise ValueError("wrong predecessor")
    if local["runtime"] == sys.executable:
        workloads.resolve(lane, local, producer=False)
        return
    project = Path(local["project"])
    if project.resolve(strict=True) != project or not project.is_dir():
        raise ValueError("invalid project")
    package = local["argv"][3].split(".")[0]
    report = dict(
        peer=cfg["local_pin"],
        release=workloads.installed_digest("dispatch_core"),
        project=routing.digest(str(project).encode()),
        runtime=routing.digest(Path(sys.executable).read_bytes()),
        package=workloads.installed_digest(package),
    )
    contract = _exchange(config, lane, report)
    for key in ("schema", "caps", "lane", "capability", "exclusive", "priority"):
        if previous[key] != contract[key]:
            raise ValueError("changed operating policy")
    old = fields(previous["inputs"], {"origin", "anchor", "selection"})
    new = fields(contract["inputs"], set(old))
    if (
        contract["revision"] != int(str(previous["revision"])) + 1
        or old["origin"] != new["origin"]
        or old["anchor"] != new["anchor"]
    ):
        raise ValueError("wrong renewal authority")
    targets[lane] = _materialize(local, contract, producer=False)
    if routing.encode(setup.private_json(worker)) != before:
        raise ValueError("worker settings changed")
    _publish(worker, routing.encode(data))
