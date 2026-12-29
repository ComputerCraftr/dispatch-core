# SPDX-License-Identifier: BSD-3-Clause
"""Review transport binds local approval and never admits execution."""

import hashlib
import hmac
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from test_roundtrip import identity

from dispatch_core import database, review, transport
from verified_tooling.git_support.review import LIMIT


class ReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name).resolve()
        self.journal = self.root / "queue.sqlite"
        self.auth = self.root / "owner.json"
        self.key = os.urandom(32)
        self.peer = "e" * 64
        repo = self.root / "project"
        repo.mkdir()

        def git(*args: str) -> str:
            return subprocess.check_output(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    *args,
                ],
                cwd=repo,
                text=True,
                timeout=10,
            ).strip()

        git("init", "-q")
        git("commit", "-q", "--allow-empty", "-m", "base")
        base = git("rev-parse", "HEAD")
        (repo / "sample.py").write_text("raise RuntimeError('never execute')\n")
        (repo / "deploy").mkdir()
        (repo / "deploy/run").write_text("#!/bin/sh\nexit 99\n")
        git("add", "sample.py", "deploy/run")
        git("update-index", "--chmod=+x", "deploy/run")
        git("commit", "-qm", "candidate")
        source = git("rev-parse", "HEAD")
        self.tree = git("rev-parse", "HEAD^{tree}")
        git(
            "bundle",
            "create",
            "--version=2",
            str(self.root / "input.bundle"),
            "HEAD",
            "^" + base,
        )
        self.data = (self.root / "input.bundle").read_bytes()
        self.auth.write_text(
            json.dumps(
                {
                    "project": "test/project",
                    "repository": str(repo),
                    "source": source,
                    "base": base,
                    "pin": base,
                    "paths": ["sample.py", "deploy/run"],
                    "generation": 1,
                }
            )
        )
        self.auth.chmod(0o600)
        self.policy = review.Policy.load(self.auth)
        self.packet = self.policy.packet(self.tree, self.data)

    def test_rejects_wrong_scope_stale_corrupt_and_revoked(self) -> None:
        handle = review.handler(self.journal, self.peer, self.key, self.auth)
        for packet in (
            replace(self.policy, project="bad/project").packet(self.tree, self.data),
            replace(self.policy, generation=2).packet(self.tree, self.data),
            replace(self.policy, pin="1" * 40).packet(self.tree, self.data),
            self.policy.packet("2" * 40, self.data),
            self.packet[:-1],
            self.packet + b"!",
            self.policy.packet(self.tree, b"not a bundle"),
        ):
            with self.assertRaises(ValueError):
                handle(packet)
        with self.assertRaises(ValueError):
            self.policy.packet(self.tree, b"x" * (LIMIT + 1))
        for paths in (("sample.py",), ("sample.py", "deploy/")):
            with self.assertRaises(ValueError):
                replace(self.policy, paths=paths).check(self.packet, self.root)
        self.auth.write_bytes(
            self.auth.read_bytes().replace(b"test/project", b"x/project")
        )
        with self.assertRaises(ValueError):
            handle(self.packet)

    def test_discovery_binds_local_source_and_fresh_challenge(self) -> None:
        local = self.root / "local.json"
        cfg = json.loads(self.auth.read_bytes())
        local.write_text(
            json.dumps({k: cfg[k] for k in ("repository", "project", "source", "base")})
        )
        local.chmod(0o600)
        handle = review.handler(self.journal, self.peer, self.key, self.auth)
        packet = review.inquiry(self.policy.project)
        response = handle(packet)
        self.assertNotIn(str(self.root).encode(), response)
        self.assertEqual(
            review.authorize(local, packet, response, self.key), self.policy
        )
        with self.assertRaises(ValueError):
            handle(review.inquiry("other/project"))
        with self.assertRaises(ValueError):
            review.authorize(
                local, review.inquiry(self.policy.project), response, self.key
            )
        local.write_bytes(
            local.read_bytes().replace(self.policy.source.encode(), b"a" * 40)
        )
        with self.assertRaises(ValueError):
            review.authorize(local, packet, response, self.key)

    def test_pending_review_does_not_block_other_handlers(self) -> None:
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cert, pin = identity(self.root, "server", server)
        client_cert, peer = identity(self.root, "client", client)
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(cafile=client_cert)
        client.load_verify_locations(cafile=cert)
        started = threading.Event()
        release = threading.Event()

        def gate(data: bytes) -> bytes:
            if data.startswith(review.PREFIX):
                started.set()
                if not release.wait(6):
                    raise ValueError("timed out waiting for normal lane")
            return hashlib.sha256(data).digest()

        with socket.socket() as sock, ThreadPoolExecutor(max_workers=1) as executor:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            with self.assertRaises(ValueError):
                transport.Intake(server, sock, {peer: (gate,) * 129})
            service = transport.Intake(
                server, sock, {peer: (gate,)}, isolated_prefix=review.PREFIX
            )
            service.start()
            try:
                request = executor.submit(
                    transport.transmit,
                    sock.getsockname(),
                    client,
                    "server",
                    pin,
                    self.packet,
                )
                self.assertTrue(started.wait(3))
                response = transport.transmit(
                    sock.getsockname(), client, "server", pin, b"regular", timeout=2
                )
                self.assertEqual(response, hashlib.sha256(b"regular").digest())
                self.assertFalse(request.done())
                release.set()
                self.assertEqual(
                    request.result(timeout=3), hashlib.sha256(self.packet).digest()
                )
            finally:
                release.set()
                service.stop()

    def test_tls_lost_ack_and_restarted_intake_commit_once(self) -> None:
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cert, pin = identity(self.root, "server", server)
        client_cert, peer = identity(self.root, "client", client)
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(cafile=client_cert)
        client.load_verify_locations(cafile=cert)
        for _ in range(2):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                sock.listen()
                handle = review.handler(self.journal, peer, self.key, self.auth)
                service = transport.Intake(
                    server, sock, {peer: (handle,)}, isolated_prefix=review.PREFIX
                )
                service.start()
                try:
                    challenge = review.inquiry(self.policy.project)
                    reply = transport.transmit(
                        sock.getsockname(),
                        client,
                        "server",
                        pin,
                        challenge,
                        framed=True,
                    )
                    self.assertTrue(
                        hmac.compare_digest(
                            reply[:32],
                            hmac.digest(self.key, challenge + reply[32:], "sha256"),
                        )
                    )
                    ack = transport.transmit(
                        sock.getsockname(), client, "server", pin, self.packet
                    )
                    self.assertEqual(
                        ack, hmac.digest(self.key, review.ACK + self.packet, "sha256")
                    )
                finally:
                    service.stop()
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute("SELECT peer,digest,packet FROM review_inbox").fetchall(),
                [(peer, hashlib.sha256(self.packet).hexdigest(), self.packet)],
            )
            self.assertFalse(
                db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name IN ('work','routes','notifications')"
                ).fetchall()
            )

        # A restarted reader can export once, and a different packet for the
        # committed scope can never replace the original.
        handle = review.handler(self.journal, peer, self.key, self.auth)
        with self.assertRaisesRegex(ValueError, "conflicting review"):
            handle(self.packet[:-1] + bytes([self.packet[-1] ^ 1]))
        output = self.root / "received.bundle"
        args = ["review", str(self.auth), str(output), "extract", str(self.journal)]
        with patch.object(sys, "argv", args):
            review.main()
            self.assertEqual(output.read_bytes(), self.data)
            with self.assertRaises(FileExistsError):
                review.main()
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
