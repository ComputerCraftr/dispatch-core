# SPDX-License-Identifier: BSD-3-Clause
"""Send one locally qualified worker result to an owner-pinned peer."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import ssl
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from . import database, hybrid, outbox, transport
from .fields import pairs
from .receipt_keys import derive
from .receiver import private_address


def authenticated_sender(
    config: Path,
) -> Callable[[bytes, dict[str, Any]], dict[str, Any]]:
    from . import routing, setup

    peer, port, context, pin, key = connection(config)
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

    return send


def qualified(root: Path, task: str) -> bytes:
    """Read only the current qualified result and verify its committed digest."""
    path = root / "dispatch.sqlite"
    if not path.is_file() or path.is_symlink():
        raise ValueError("worker journal unavailable")
    with database.transaction(path) as db:
        rows = db.execute(
            """SELECT r.payload,r.digest,w.evidence FROM work w JOIN receipts r
            ON w.id=r.task AND w.generation=r.generation
            WHERE w.id=? AND w.phase='qualified' AND r.gate='result'""",
            (task,),
        ).fetchall()
    if len(rows) != 1:
        raise ValueError("current qualified result unavailable")
    payload, digest, evidence = rows[0]
    if (
        type(payload) is not bytes
        or not payload
        or not isinstance(digest, str)
        or not isinstance(evidence, str)
    ):
        raise ValueError("invalid result receipt")
    actual = hashlib.sha256(payload).hexdigest()
    if not hmac.compare_digest(actual, digest) or not hmac.compare_digest(
        actual, evidence
    ):
        raise ValueError("result digest mismatch")
    return payload


def connection(config_path: Path) -> tuple[str, int, ssl.SSLContext, str, bytes]:
    info = config_path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
        or info.st_size > 1048576
        or config_path.resolve() != config_path
    ):
        raise ValueError("unsafe intake configuration")
    cfg = json.loads(config_path.read_bytes(), object_pairs_hook=pairs)
    if cfg["schema"] != "dispatch-intake-v1":
        raise ValueError("invalid intake configuration")
    peer = private_address(cfg["peer"])
    port = cfg["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid peer port")
    certificate, private, ca = map(
        Path, (cfg["certificate"], cfg["key"], cfg["peer_certificate"])
    )
    key = derive(
        Path(cfg["openssl"]),
        private,
        certificate,
        ca,
        cfg["local_pin"],
        cfg["peer_pin"],
        domain=bytes.fromhex(cfg.get("domain_hex", b"dispatch-ecdh-v1\0".hex())),
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certificate, private)
    context.load_verify_locations(cafile=ca)
    hybrid.verify(cfg, context, server=False)
    return peer, port, context, str(cfg["peer_pin"]), key


def send_packet(
    config_path: Path, packet: bytes, ack_prefix: bytes, spool: Path, name: str
) -> bool:
    """Send one exact packet using owner-configured authenticated transport."""
    if type(name) is not str or not name or len(name) > 256 or "\0" in name:
        raise ValueError("invalid server name")
    if type(ack_prefix) is not bytes or not ack_prefix or len(ack_prefix) > 256:
        raise ValueError("invalid acknowledgement domain")
    peer, port, context, pin, key = connection(config_path)
    identity = hashlib.sha256(packet).hexdigest()

    def expected(data: bytes) -> bytes:
        return hmac.digest(key, ack_prefix + data, "sha256")

    if outbox.completed(spool, identity, packet, expected):
        return False
    try:
        outbox.stage(spool, identity, packet)
    except ValueError:
        if outbox.completed(spool, identity, packet, expected):
            return False
        raise
    return outbox.push(
        spool,
        identity,
        expected,
        lambda data: transport.transmit((peer, port), context, name, pin, data),
    )


def send(
    config_path: Path, task: str, generation: str, root: Path, spool: Path, name: str
) -> bool:
    if not all(
        type(item) is str and item and len(item) <= 256 and "\0" not in item
        for item in (task, generation)
    ):
        raise ValueError("invalid task or generation")
    payload = qualified(root, task)
    packet = json.dumps(
        [task, generation, payload.hex()], separators=(",", ":")
    ).encode()
    return send_packet(config_path, packet, b"dispatch-result-v1\0", spool, name)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--task", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--spool", required=True, type=Path)
    parser.add_argument("--name", required=True)
    args = parser.parse_args()
    send(
        args.config.absolute(),
        args.task,
        args.generation,
        args.root.absolute(),
        args.spool.absolute(),
        args.name,
    )


if __name__ == "__main__":
    main()
