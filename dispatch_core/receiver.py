# SPDX-License-Identifier: BSD-3-Clause
"""Pinned private intake. Peers can deliver only locally authorized bytes."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import signal
import socket
import sqlite3
import ssl
import stat
import threading
from contextlib import closing
from pathlib import Path
from typing import Any

from . import hybrid
from .cli import enqueue_bound
from .completion import assignment, completion
from .fields import fields, pairs, strings
from .receipt_keys import derive
from .transport import Handler, Intake


def _confirmed(rule: dict[str, Any]) -> None:
    db_path = Path(rule["journal"]).resolve(strict=True)
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute(
            """SELECT w.evidence,n.event FROM work w JOIN notifications n
            ON w.id=n.task AND w.generation=n.generation AND w.evidence=n.evidence
            WHERE w.phase='qualified' AND n.state='consumed' AND w.id=? AND w.generation=?""",
            (rule["task"], rule["generation"]),
        ).fetchall()
    if rows != [(rule["evidence"], rule["event"])]:
        raise ValueError("unconfirmed event")


def handler(rule: dict[str, Any], key: bytes) -> Handler:
    if rule["kind"] == "routes":
        from .routing import handler as routes

        route = routes(Path(rule["journal"]), rule["lanes"], key, rule["peer_pin"])
        if rule.get("peer_status") is not True:
            return route
        from . import control

        def multiplex(packet: bytes) -> bytes:
            if packet.startswith(control.PREFIX):
                journal = Path(rule["journal"])
                reply = control.respond(journal, rule["peer_pin"], key, packet)
                control.observe(journal, {})
                return reply
            return route(packet)

        return multiplex
    if rule["kind"] == "pull":
        return assignment(
            Path(rule["journal"]),
            rule["target"],
            rule["binding"],
            rule["ticket"],
            rule["expected"],
            key,
        )
    if rule["kind"] == "completion":
        return completion(
            Path(rule["journal"]),
            rule["task"],
            rule["generation"],
            rule["expected"],
            key,
        )
    replay = rule["kind"] == "replay"
    if replay:
        _confirmed(rule)
        digest = rule["evidence"]
        prefix = bytes.fromhex(rule["ack_hex"])
    elif rule["kind"] == "enqueue":
        message = json.dumps(
            [rule["ticket"], rule["target"], rule["binding"]], separators=(",", ":")
        ).encode()
        digest = hashlib.sha256(message).hexdigest()
        prefix = b"dispatch-enqueued-v1\0"
    else:
        raise ValueError("unknown capability")

    def accept(packet: bytes) -> bytes:
        if not hmac.compare_digest(hashlib.sha256(packet).hexdigest(), digest):
            raise ValueError("unauthorized packet")
        if replay:
            _confirmed(rule)
        else:
            enqueue_bound(
                Path(rule["config"]), rule["target"], rule["binding"], task_id=digest
            )
        return hmac.digest(key, prefix + packet, "sha256")

    return accept


def private_address(value: object) -> str:
    """Accept only numeric unicast private or loopback transport locators."""
    if not isinstance(value, str) or "%" in value:
        raise ValueError("unscoped address literal required")
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        raise ValueError("IPv4-mapped source is ambiguous")
    if address.is_loopback:
        return str(address)
    if isinstance(address, ipaddress.IPv6Address):
        if address in ipaddress.IPv6Network("fc00::/7"):
            return str(address)
    elif any(
        address in ipaddress.IPv4Network(network)
        for network in (
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        )
    ):
        return str(address)
    raise ValueError("specific private address required")


def listener_policy(cfg: dict[str, Any]) -> tuple[str, frozenset[str]]:
    """Source filtering is local to this listener, independent of TLS identity."""
    local = private_address(cfg["local"])
    if ("peer" in cfg) == ("allowed_sources" in cfg):
        raise ValueError("one explicit source policy required")
    values = (
        strings(cfg["allowed_sources"]) if "allowed_sources" in cfg else (cfg["peer"],)
    )
    sources = frozenset(private_address(v) for v in values)
    if not 1 <= len(sources) <= 32 or len(sources) != len(values):
        raise ValueError("expected distinct source addresses")
    if any((":" in v) != (":" in local) for v in sources):
        raise ValueError("source family differs from listener")
    return local, sources


def route_journals(rules: list[dict[str, Any]]) -> tuple[Path, ...]:
    """Collect only configured route journals, rejecting unsafe path identities."""
    result: set[Path] = set()
    for rule in rules:
        if rule["kind"] != "routes":
            continue
        value = rule["journal"]
        if not isinstance(value, str):
            raise TypeError("invalid route journal")
        path = Path(value)
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError("invalid route journal")
        result.add(path)
    return tuple(sorted(result))


def _sweep(journals: tuple[Path, ...]) -> None:
    if not journals:
        return
    from .routing import expire

    for journal in journals:
        expire(journal)


def run_intake(
    stop: threading.Event, service: Intake, journals: tuple[Path, ...]
) -> None:
    """Sweep once at startup and periodically independently of connection traffic."""
    _sweep(journals)
    service.start()
    try:
        while not stop.wait(2):
            if service.thread is None or not service.thread.is_alive():
                raise RuntimeError("intake stopped")
            _sweep(journals)
    finally:
        service.stop()


def serve(config_path: Path) -> None:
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
    if cfg["schema"] != "dispatch-intake-v1" or not 1 <= len(cfg["rules"]) <= 128:
        raise ValueError("invalid intake configuration")
    journals = route_journals(cfg["rules"])
    local, sources = listener_policy(cfg)
    cert, private, ca = map(
        Path, (cfg["certificate"], cfg["key"], cfg["peer_certificate"])
    )
    key = derive(
        Path(cfg["openssl"]),
        private,
        cert,
        ca,
        cfg["local_pin"],
        cfg["peer_pin"],
        domain=bytes.fromhex(cfg.get("domain_hex", b"dispatch-ecdh-v1\0".hex())),
    )
    handlers = tuple(
        handler(
            dict(rule, peer_pin=cfg["peer_pin"]) if rule["kind"] == "routes" else rule,
            derive(
                Path(cfg["openssl"]),
                private,
                cert,
                ca,
                cfg["local_pin"],
                cfg["peer_pin"],
                domain=bytes.fromhex(rule["domain_hex"]),
            )
            if rule["kind"] == "replay" and "domain_hex" in rule
            else key,
        )
        for rule in cfg["rules"]
    )
    for item in cfg.get("renewals", []):
        from . import renewal

        spec = fields(item, {"journal", "lane", "authority"})
        journal = Path(spec["journal"])
        if journal not in journals or not any(
            rule["kind"] == "routes"
            and rule["journal"] == str(journal)
            and spec["lane"] in rule["lanes"]
            for rule in cfg["rules"]
        ):
            raise ValueError("unapproved renewal lane")
        handlers += (
            renewal.handler(
                journal, cfg["peer_pin"], key, spec["lane"], Path(spec["authority"])
            ),
        )
    if "review_export" in cfg:
        from . import review_pull

        export = fields(cfg["review_export"], {"journal", "authority", "bundle"})
        journal = Path(export["journal"])
        if journal not in journals:
            raise ValueError("unapproved review export journal")
        handlers += (
            review_pull.handler(
                journal,
                cfg["local_pin"],
                cfg["peer_pin"],
                key,
                Path(export["authority"]),
                Path(export["bundle"]),
            ),
        )
    review_prefix = None
    for review in cfg.get("source_reviews", []):
        from .review import PREFIX
        from .review import handler as review_handler

        review_prefix = PREFIX

        spec = fields(review, {"journal", "authority"})
        if Path(spec["journal"]) not in journals:
            raise ValueError("unapproved review journal")
        handlers += (
            review_handler(
                Path(spec["journal"]), cfg["peer_pin"], key, Path(spec["authority"])
            ),
        )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_cert_chain(cert, private)
    tls.load_verify_locations(cafile=ca)
    hybrid.verify(cfg, tls, server=True)

    class PeerOnly(socket.socket):
        def accept(self) -> tuple[socket.socket, Any]:
            client, remote = super().accept()
            if remote[0] not in sources:
                client.close()
                raise TimeoutError
            return client, remote

    stop = threading.Event()

    def finish(_signum: int, _frame: object) -> None:
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, finish)
    family = socket.AF_INET6 if ":" in local else socket.AF_INET
    with PeerOnly(family, socket.SOCK_STREAM) as listener:
        if family == socket.AF_INET6:
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((local, cfg["port"]))
        listener.listen(4)
        service = Intake(
            tls, listener, {cfg["peer_pin"]: handlers}, isolated_prefix=review_prefix
        )
        run_intake(stop, service, journals)
