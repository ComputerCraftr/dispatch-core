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
        pin = "1" * 40
        git("update-index", "--add", "--cacheinfo", f"160000,{pin},verified_tooling")
        git("commit", "-q", "-m", "base")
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
                    "pin": pin,
                    "paths": ["sample.py", "deploy/run"],
                    "generation": 1,
                }
            )
        )
        self.auth.chmod(0o600)
        self.policy = review.Policy.load(self.auth)
        self.packet = self.policy.packet(self.tree, self.data)

    def test_review_notice_survives_restart_and_replay(self) -> None:
        from wake_fixture import consumer_python

        from dispatch_core import notices, wake

        journal = self.root / "dispatch.sqlite"
        config = self.root / "wake.json"
        config.write_text(
            json.dumps(
                {
                    "schema": "dispatch-wake-v1",
                    "root": str(self.root),
                    "argv": [consumer_python(), "-B", "-c", "raise AssertionError"],
                    "timeout": 5,
                    "retry_seconds": 1,
                    "notice_owner": "review-team",
                }
            )
        )
        config.chmod(0o600)
        handle = review.handler(journal, self.peer, self.key, self.auth)
        with (
            patch.object(notices, "enqueue", side_effect=RuntimeError),
            self.assertRaises(RuntimeError),
        ):
            handle(self.packet)
        with database.transaction(journal) as db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM review_inbox").fetchone(), (0,)
            )
        ack = handle(self.packet)
        self.assertEqual(ack, hmac.digest(self.key, review.ACK + self.packet, "sha256"))
        with self.assertRaises(RuntimeError), database.transaction(journal) as db:
            self.assertEqual(notices.deliver(db, "wrong-owner"), 1)
            raise RuntimeError("rollback")
        self.assertEqual(notices.page(journal, "wrong-owner", 0), [])
        with patch.object(wake, "_execute", side_effect=AssertionError):
            self.assertEqual(wake.consume_once(config), "idle")
            self.assertEqual(
                review.handler(journal, self.peer, self.key, self.auth)(self.packet),
                ack,
            )
            self.assertEqual(wake.consume_once(config), "idle")
        output = subprocess.check_output(
            [
                sys.executable,
                "-B",
                "-m",
                "dispatch_core.wake",
                "--config",
                str(config),
                "--notices-after",
                "0",
            ],
            timeout=10,
        )
        self.assertEqual(
            json.loads(output),
            [
                {
                    "sequence": 1,
                    "kind": "review",
                    "identity": hashlib.sha256(self.packet).hexdigest(),
                    "source": self.policy.source,
                    "generation": 1,
                    "project": "test/project",
                    "action": "awaiting-review",
                }
            ],
        )
        self.assertEqual(notices.page(journal, "review-team", 1), [])
        with self.assertRaises(ValueError):
            notices.page(journal, "unexpected/owner", 0)

    def test_rejects_wrong_scope_stale_corrupt_and_revoked(self) -> None:
        handle = review.handler(self.journal, self.peer, self.key, self.auth)
        for packet in (
            replace(self.policy, project="bad/project").packet(self.tree, self.data),
            replace(self.policy, generation=2).packet(self.tree, self.data),
            replace(self.policy, pin="2" * 40).packet(self.tree, self.data),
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
        config = json.loads(self.auth.read_bytes())
        for source in (None, ["invalid"], 42):
            self.auth.write_text(json.dumps(dict(config, source=source)))
            with self.assertRaises(ValueError):
                review.Policy.load(self.auth)
        self.auth.write_text(json.dumps(config))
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

    def test_standing_scope_accepts_distinct_exact_sources_and_fences_replay(
        self,
    ) -> None:
        config = json.loads(self.auth.read_bytes())
        config.update(mode="standing", source=None, pin_kind="gitlink")
        self.auth.write_text(json.dumps(config))
        standing = review.Policy.load(self.auth)
        local = self.root / "local.json"
        local.write_text(
            json.dumps(
                {
                    "repository": str(standing.repository),
                    "project": standing.project,
                    "source": self.policy.source,
                    "base": standing.base,
                }
            )
        )
        local.chmod(0o600)
        handle = review.handler(self.journal, self.peer, self.key, self.auth)
        challenge = review.inquiry(standing.project)
        selected = review.authorize(local, challenge, handle(challenge), self.key)
        self.assertEqual(selected.source, self.policy.source)
        packet = selected.packet(self.tree, self.data)
        self.assertEqual(
            handle(packet), hmac.digest(self.key, review.ACK + packet, "sha256")
        )
        self.assertEqual(
            handle(packet), hmac.digest(self.key, review.ACK + packet, "sha256")
        )
        with self.assertRaisesRegex(ValueError, "conflicting review"):
            handle(packet[:-1] + bytes([packet[-1] ^ 1]))

        repo = standing.repository
        (repo / "sample.py").write_text("print('next')\n")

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

        git("add", "sample.py")
        git("commit", "-qm", "second")
        second = git("rev-parse", "HEAD")
        tree = git("rev-parse", "HEAD^{tree}")
        path = self.root / "second.bundle"
        git("bundle", "create", "--version=2", str(path), "HEAD", "^" + standing.base)
        selected = replace(standing, source=second)
        packet2 = selected.packet(tree, path.read_bytes())
        self.assertEqual(
            handle(packet2), hmac.digest(self.key, review.ACK + packet2, "sha256")
        )
        with self.assertRaises(ValueError):
            handle(
                replace(selected, paths=("sample.py",)).packet(tree, path.read_bytes())
            )
        with self.assertRaises(ValueError):
            handle(replace(selected, source="a" * 40).packet(tree, path.read_bytes()))
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute("SELECT source FROM review_inbox ORDER BY rowid").fetchall(),
                [(self.policy.source,), (second,)],
            )
        with self.assertRaisesRegex(ValueError, "base tooling pin mismatch"):
            wrong_pin = replace(selected, pin="2" * 40)
            wrong_pin.check(wrong_pin.packet(tree, path.read_bytes()), self.root)
        (repo / "outside.py").write_text("pass\n")
        git("add", "outside.py")
        git("commit", "-qm", "outside")
        outside = git("rev-parse", "HEAD")
        outside_tree = git("rev-parse", "HEAD^{tree}")
        outside_bundle = self.root / "outside.bundle"
        git(
            "bundle",
            "create",
            "--version=2",
            str(outside_bundle),
            "HEAD",
            "^" + standing.base,
        )
        with self.assertRaises(ValueError):
            handle(
                replace(standing, source=outside).packet(
                    outside_tree, outside_bundle.read_bytes()
                )
            )
        config["paths"] = ["sample.py"]
        self.auth.write_text(json.dumps(config))
        with self.assertRaisesRegex(ValueError, "authority changed"):
            handle(packet2)

    def test_standing_self_pin_uses_exact_base_without_gitlink(self) -> None:
        repo = self.root / "tooling"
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
        git("commit", "--allow-empty", "-qm", "base")
        base = git("rev-parse", "HEAD")
        (repo / "module.py").write_text("pass\n")
        git("add", "module.py")
        git("commit", "-qm", "candidate")
        source, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
        bundle = self.root / "self.bundle"
        git("bundle", "create", "--version=2", str(bundle), "HEAD", "^" + base)
        config = {
            "mode": "standing",
            "pin_kind": "self",
            "source": None,
            "base": base,
            "pin": base,
            "generation": 1,
            "project": "test/tooling",
            "repository": str(repo),
            "paths": ["module.py"],
        }
        self.auth.write_text(json.dumps(config))
        standing = review.Policy.load(self.auth)
        packet = replace(standing, source=source).packet(tree, bundle.read_bytes())
        handle = review.handler(self.journal, self.peer, self.key, self.auth)
        self.assertEqual(
            handle(packet), hmac.digest(self.key, review.ACK + packet, "sha256")
        )
        config["pin"] = "a" * 40
        self.auth.write_text(json.dumps(config))
        with self.assertRaises(ValueError):
            review.Policy.load(self.auth)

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
