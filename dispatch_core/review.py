# SPDX-License-Identifier: BSD-3-Clause
"""Review-only source packets. No checkout, execution, ref update or queue credit."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from verified_tooling.git_support.review import LIMIT, read_bundle, verify_review

from . import database, setup, transport
from .fields import fields, pairs, strings

QUERY = b"dispatch-source-scope-v1:"
PREFIX = b"dispatch-source-review-v1:"
ACK = b"dispatch-source-stored-v1:"


@dataclass(frozen=True)
class Policy:
    project: str
    base: str
    source: str
    pin: str
    generation: int
    repository: Path
    paths: tuple[str, ...]

    @classmethod
    def load(cls, path: Path) -> Policy:
        raw = fields(
            setup.private_json(path),
            {"project", "base", "source", "pin", "generation", "repository", "paths"},
        )
        return cls(
            raw["project"],
            raw["base"],
            raw["source"],
            raw["pin"],
            raw["generation"],
            Path(raw["repository"]),
            strings(raw["paths"]),
        )

    def __post_init__(self) -> None:
        if (
            not re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", self.project)
            or not all(
                re.fullmatch("[0-9a-f]{40}", x) and x != "0" * 40
                for x in (self.base, self.source, self.pin)
            )
            or type(self.generation) is not int
            or not 0 < self.generation < 2**63
            or not self.paths
            or self.base == self.source
            or self.repository.resolve(strict=True) != self.repository
        ):
            raise ValueError("invalid source authority")

    def packet(self, tree: str, data: bytes) -> bytes:
        if not 0 < len(data) <= LIMIT or not re.fullmatch("[0-9a-f]{40}", tree):
            raise ValueError("invalid review object")
        header = {
            "project": self.project,
            "base": self.base,
            "source": self.source,
            "tree": tree,
            "pin": self.pin,
            "generation": self.generation,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        return (
            PREFIX
            + json.dumps(header, sort_keys=True, separators=(",", ":")).encode("ascii")
            + b"\n"
            + data
        )

    def unpack(self, packet: bytes) -> tuple[str, bytes]:
        header, sep, data = packet.partition(b"\n")
        if not sep or not header.startswith(PREFIX) or len(header) > 1024:
            raise ValueError("invalid review header")
        item = fields(
            json.loads(header[len(PREFIX) :], object_pairs_hook=pairs),
            {
                "project",
                "base",
                "source",
                "tree",
                "pin",
                "generation",
                "size",
                "sha256",
            },
        )
        tree = item["tree"]
        if not isinstance(tree, str):
            raise TypeError("invalid tree")
        if self.packet(tree, data) != packet:
            raise ValueError("unapproved or corrupted review")
        return tree, data

    def check(self, packet: bytes, area: Path) -> bytes:
        tree, data = self.unpack(packet)
        with tempfile.TemporaryDirectory(dir=area) as root:
            bundle = Path(root) / "source.bundle"
            bundle.write_bytes(data)
            verify_review(
                self.repository, bundle, self.base, self.source, tree, self.paths
            )
        return data


def _stored(db: sqlite3.Connection, peer: str, policy: Policy, digest: str) -> bool:
    db.execute("""CREATE TABLE IF NOT EXISTS review_inbox(
        digest TEXT PRIMARY KEY,peer TEXT NOT NULL,project TEXT NOT NULL,
        source TEXT NOT NULL,generation INTEGER NOT NULL, packet BLOB NOT NULL,
        UNIQUE(peer,project,source,generation))""")
    row = db.execute(
        "SELECT digest,packet FROM review_inbox WHERE peer=? AND project=? AND source=? AND generation=?",
        (peer, policy.project, policy.source, policy.generation),
    ).fetchone()
    if row is None:
        return False
    if row[0] != digest or hashlib.sha256(row[1]).hexdigest() != digest:
        raise ValueError("conflicting review replay")
    return True


def inquiry(project: str) -> bytes:
    return QUERY + os.urandom(32) + project.encode("ascii")


def _limits(policy: Policy, packet: bytes, key: bytes) -> bytes:
    if len(packet) < len(QUERY) + 32 or packet[
        len(QUERY) + 32 :
    ] != policy.project.encode("ascii"):
        raise ValueError("unknown project")
    body = json.dumps(
        {
            "source": policy.source,
            "base": policy.base,
            "pin": policy.pin,
            "paths": policy.paths,
            "generation": policy.generation,
            "limit": LIMIT,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return transport.Reply(hmac.digest(key, packet + body, "sha256") + body)


def authorize(path: Path, packet: bytes, response: bytes, key: bytes) -> Policy:
    local = fields(
        setup.private_json(path), {"repository", "project", "source", "base"}
    )
    body = response[32:]
    if not packet.startswith(QUERY) or not hmac.compare_digest(
        response[:32], hmac.digest(key, packet + body, "sha256")
    ):
        raise ValueError("unauthenticated review scope")
    raw = fields(
        json.loads(body, object_pairs_hook=pairs),
        {"source", "base", "pin", "paths", "generation", "limit"},
    )
    policy = Policy(
        local["project"],
        local["base"],
        local["source"],
        raw["pin"],
        raw["generation"],
        Path(local["repository"]),
        strings(raw["paths"]),
    )
    if _limits(policy, packet, key) != response:
        raise ValueError("unexpected review scope")
    return policy


def discover(path: Path, connection: Path, name: str) -> Policy:
    from . import sender

    host, port, context, pin, key = sender.connection(connection)
    project = setup.private_json(path)["project"]
    if not isinstance(project, str):
        raise ValueError("invalid review project")
    packet = inquiry(project)
    response = transport.transmit((host, port), context, name, pin, packet, framed=True)
    return authorize(path, packet, response, key)


def handler(journal: Path, peer: str, key: bytes, authority: Path) -> transport.Handler:
    """Bind the current local approval, verify outside SQLite and acknowledge after commit."""
    approved = Policy.load(authority)

    def receive(packet: bytes) -> bytes:
        if not packet.startswith((PREFIX, QUERY)) or len(packet) > LIMIT + 1025:
            raise ValueError("unexpected review frame")
        if Policy.load(authority) != approved:
            raise ValueError("review authority changed")
        if packet.startswith(QUERY):
            return _limits(approved, packet, key)
        digest = hashlib.sha256(packet).hexdigest()
        with database.transaction(journal) as db:
            stored = _stored(db, peer, approved, digest)
        if stored:
            approved.unpack(packet)
        else:
            try:
                approved.check(packet, journal.parent)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ValueError("source verification failed") from exc
            if Policy.load(authority) != approved:
                raise ValueError("review authority revoked")
            with database.transaction(journal) as db:
                if not _stored(db, peer, approved, digest):
                    db.execute(
                        "INSERT INTO review_inbox VALUES(?,?,?,?,?,?)",
                        (
                            digest,
                            peer,
                            approved.project,
                            approved.source,
                            approved.generation,
                            packet,
                        ),
                    )
        return hmac.digest(key, ACK + packet, "sha256")

    return receive


def main() -> None:
    from verified_tooling.git_support.checkout import git_bytes

    from . import sender

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("authority", type=Path)
    parser.add_argument("bundle", type=Path)
    sub = parser.add_subparsers(dest="mode", required=True)
    send = sub.add_parser("send")
    send.add_argument("connection", type=Path)
    send.add_argument("spool", type=Path)
    read = sub.add_parser("extract")
    read.add_argument("journal", type=Path)
    args = parser.parse_args()
    path = Path(args.bundle)
    if args.mode == "send":
        permission = setup.private_json(args.authority)
        name = setup.private_json(args.connection)["server_name"]
        if not isinstance(name, str):
            raise ValueError("missing server name")
        policy = discover(args.authority, args.connection, name)
        tree = (
            git_bytes(policy.repository, "rev-parse", policy.source + "^{tree}")
            .decode("ascii")
            .strip()
        )
        packet = policy.packet(tree, read_bundle(path))
        policy.check(packet, args.spool)
        if setup.private_json(args.authority) != permission:
            raise ValueError("review authority changed")
        sender.send_packet(args.connection, packet, ACK, args.spool, name)
    else:
        policy = Policy.load(args.authority)
        with database.transaction(args.journal) as db:
            (row,) = db.execute(
                "SELECT digest,packet FROM review_inbox WHERE project=? AND source=? AND generation=?",
                (policy.project, policy.source, policy.generation),
            ).fetchall()
        digest, packet = row
        if hashlib.sha256(packet).hexdigest() != digest:
            raise ValueError("review bytes changed")
        data = policy.check(packet, args.journal.parent)
        with os.fdopen(
            os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    print(hashlib.sha256(packet).hexdigest())


if __name__ == "__main__":
    main()
