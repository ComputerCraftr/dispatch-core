# SPDX-License-Identifier: BSD-3-Clause
"""One fixed review over the enrolled outbound connection. No job admission."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
from pathlib import Path

from verified_tooling.git_support.checkout import git_bytes
from verified_tooling.git_support.review import read_bundle

from . import database, review, sender, setup, transport

PREFIX = b"dispatch-review-pull-v1:"
MAX_BUNDLE = 65536


def scope_digest(policy: review.Policy, origin: str, recipient: str) -> bytes:
    if (
        policy.standing
        or not policy.source
        or len(policy.paths) != 2
        or len(set(policy.paths)) != 2
        or any(not p.endswith(".py") for p in policy.paths)
    ):
        raise ValueError("requires a fixed two-file Python review")
    values = [
        origin,
        recipient,
        policy.project,
        policy.base,
        policy.source,
        policy.pin,
        policy.paths,
        policy.generation,
    ]
    return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).digest()


def verify_packet(policy: review.Policy, packet: bytes, area: Path) -> None:
    _, bundle = policy.unpack(packet)
    if len(bundle) > MAX_BUNDLE:
        raise ValueError("review exceeds one frame")
    policy.check(packet, area)
    # The normal review policy allows a range and path subsets. Require
    # one direct child and exactly two new regular files for this return.
    common = git_bytes(
        policy.repository, "rev-parse", "--path-format=absolute", "--git-common-dir"
    ).rstrip(b"\n")
    with tempfile.TemporaryDirectory(dir=area) as tmp:
        root = Path(tmp)
        git_bytes(root, "init", "--bare", "-q", "--template=", ".")
        (root / "objects/info/alternates").write_bytes(common + b"/objects\n")
        (root / "source.bundle").write_bytes(bundle)
        git_bytes(root, "bundle", "unbundle", "source.bundle")
        if (
            git_bytes(root, "show", "-s", "--format=%P", policy.source)
            != policy.base.encode() + b"\n"
        ):
            raise ValueError("not a direct child")
        if (
            git_bytes(root, "ls-tree", policy.base, "verified_tooling")
            != f"160000 commit {policy.pin}\tverified_tooling\n".encode()
        ):
            raise ValueError("wrong base gitlink")
        expected = sorted(b"A\0" + path.encode() + b"\0" for path in policy.paths)
        if git_bytes(
            root,
            "diff-tree",
            "--no-renames",
            "--no-commit-id",
            "-r",
            "-z",
            "--name-status",
            policy.base,
            policy.source,
        ) != b"".join(expected):
            raise ValueError("wrong exact file set")
        for path in policy.paths:
            if not git_bytes(root, "ls-tree", policy.source, "--", path).startswith(
                b"100644 blob "
            ):
                raise ValueError("ordinary files only")


def _ack(key: bytes, scope: bytes, packet: bytes) -> bytes:
    return hmac.digest(key, PREFIX + scope + review.ACK + packet, "sha256")


def _schema(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS review_return(
        scope BLOB PRIMARY KEY, digest BLOB NOT NULL, packet BLOB,
        ack BLOB, confirmed INTEGER NOT NULL DEFAULT 0)""")


def handler(
    journal: Path,
    origin: str,
    recipient: str,
    key: bytes,
    authority: Path,
    bundle: Path,
) -> transport.Handler:
    if (
        bundle.resolve(strict=True) != bundle
        or bundle.stat().st_mode & 0o077
        or bundle.stat().st_uid != os.getuid()
    ):
        raise ValueError("expected a private local review bundle")
    policy = review.Policy.load(authority)
    scope = scope_digest(policy, origin, recipient)
    tree = (
        git_bytes(policy.repository, "rev-parse", policy.source + "^{tree}")
        .decode()
        .strip()
    )
    packet = policy.packet(tree, read_bundle(bundle))
    verify_packet(policy, packet, journal.parent)
    digest = hashlib.sha256(packet).digest()
    marker = PREFIX + scope
    with database.transaction(journal) as db:
        _schema(db)
        db.execute(
            "INSERT OR IGNORE INTO review_return(scope,digest) VALUES(?,?)",
            (scope, digest),
        )

    def receive(request: bytes) -> bytes:
        try:
            return respond(request)
        except (sqlite3.Error, OSError) as exc:
            raise ValueError("review store unavailable") from exc

    def respond(request: bytes) -> bytes:
        if not request.startswith(marker) or len(request) not in (
            len(marker) + 32,
            len(marker) + 64,
        ):
            raise ValueError("unknown review intent")
        if (
            review.Policy.load(authority) != policy
            or read_bundle(bundle) != packet.partition(b"\n")[2]
        ):
            raise ValueError("review withdrawn or replaced")
        ack = request[len(marker) + 32 :]
        with database.transaction(journal) as db:
            row = db.execute(
                "SELECT digest,ack FROM review_return WHERE scope=?", (scope,)
            ).fetchone()
            if not row or row[0] != digest:
                raise ValueError("review changed across restart")
            if ack:
                if not hmac.compare_digest(ack, _ack(key, scope, packet)):
                    raise ValueError("wrong review ACK")
                db.execute(
                    "UPDATE review_return SET ack=?,confirmed=1 WHERE scope=?",
                    (ack, scope),
                )
            elif row[1] is not None:
                raise ValueError("intent already consumed")
        body = b"" if ack else packet
        return transport.Reply(hmac.digest(key, request + body, "sha256") + body)

    return receive


def exchange(config: Path, journal: Path, authority: Path) -> bool:
    cfg = setup.private_json(config)
    policy = review.Policy.load(authority)
    origin = cfg["peer_pin"]
    recipient, name = cfg["local_pin"], cfg["server_name"]
    if (
        not isinstance(origin, str)
        or not isinstance(recipient, str)
        or not isinstance(name, str)
    ):
        raise ValueError("missing review peer")
    scope = scope_digest(policy, origin, recipient)
    with database.transaction(journal) as db:
        _schema(db)
        row = db.execute(
            "SELECT digest,packet,confirmed FROM review_return WHERE scope=?", (scope,)
        ).fetchone()
    if row and row[2]:
        return True
    host, port, ctx, pin, key = sender.connection(config)
    if (
        cfg != setup.private_json(config)
        or cfg["peer_pin"] != pin
        or policy != review.Policy.load(authority)
    ):
        raise ValueError("connection changed")
    ack = b""
    if row:
        if not isinstance(row[1], bytes) or hashlib.sha256(row[1]).digest() != row[0]:
            raise ValueError("corrupt staged review")
        ack = _ack(key, scope, row[1])
    request = PREFIX + scope + os.urandom(32) + ack
    response = transport.transmit((host, port), ctx, name, pin, request, framed=True)
    body = response[32:]
    if not hmac.compare_digest(
        response[:32], hmac.digest(key, request + body, "sha256")
    ):
        raise ValueError("unauthenticated review response")
    if not row:
        verify_packet(policy, body, journal.parent)
        if policy != review.Policy.load(authority) or cfg != setup.private_json(config):
            raise ValueError("review revoked")
        with database.transaction(journal) as db:
            db.execute(
                "INSERT INTO review_return(scope,digest,packet) VALUES(?,?,?)",
                (scope, hashlib.sha256(body).digest(), body),
            )
        return False
    if (
        body
        or policy != review.Policy.load(authority)
        or cfg != setup.private_json(config)
    ):
        raise ValueError("invalid confirmation or revoked intent")
    # Never expose staged bytes to the ordinary extract path before confirmation.
    actual = review.handler(journal, pin, key, authority)(row[1])
    if not hmac.compare_digest(actual, hmac.digest(key, review.ACK + row[1], "sha256")):
        raise ValueError("wrong committed review")
    with database.transaction(journal) as db:
        db.execute(
            "UPDATE review_return SET confirmed=1,ack=?,packet=NULL WHERE scope=? AND digest=?",
            (ack, scope, row[0]),
        )
    return True
