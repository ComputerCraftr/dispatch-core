# SPDX-License-Identifier: BSD-3-Clause
"""Offline source return fixtures. No live listener, approval or job."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from dispatch_core import database, review, sender, transport
from dispatch_core import review_pull as pull


class ReturnTests(unittest.TestCase):
    def setUp(self) -> None:
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name).resolve()
        self.repo = self.root / "mac"
        self.repo.mkdir()
        self.key = os.urandom(32)
        self.pin = "e" * 64
        self.peer = "b" * 64
        self.host = self.root / "host.sqlite"
        self.local = self.root / "local.sqlite"
        self.policy = self.root / "policy"
        self.client = self.root / "client"
        self.cfg = self.root / "config"
        self.bundle = self.root / "source.bundle"
        self.git("init", "-q")
        pin = "1" * 40
        self.git(
            "update-index", "--add", "--cacheinfo", f"160000,{pin},verified_tooling"
        )
        self.git("commit", "-qm", "base")
        base = self.git("rev-parse", "HEAD")
        self.git("clone", "--no-local", "-q", "--bare", ".", str(self.root / "void"))
        files = ["helper.py", "test_helper.py"]
        for filename in files:
            (self.repo / filename).write_text("raise RuntimeError('never run')\n")
        self.git("add", *files)
        self.git("commit", "-qm", "source")
        source = self.git("rev-parse", "HEAD")
        self.git(
            "bundle", "create", "--version=2", str(self.bundle), "HEAD", "^" + base
        )
        for path, root in [(self.policy, self.repo), (self.client, self.root / "void")]:
            path.write_text(
                json.dumps(
                    dict(
                        project="test/project",
                        base=base,
                        source=source,
                        pin=pin,
                        generation=7,
                        paths=files,
                        repository=str(root),
                    )
                )
            )
            path.chmod(0o600)
        self.cfg.write_text(
            json.dumps(
                dict(local_pin=self.peer, peer_pin=self.pin, server_name="server")
            )
        )
        self.cfg.chmod(0o600)
        self.bundle.chmod(0o600)
        self.handle = self.open_handler()
        self.requests: list[bytes] = []
        self.replies: list[bytes] = []

    def git(self, *args: str) -> str:
        return subprocess.check_output(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            cwd=self.repo,
            text=True,
            timeout=10,
        ).strip()

    def open_handler(self) -> transport.Handler:
        return pull.handler(
            self.host, self.pin, self.peer, self.key, self.policy, self.bundle
        )

    def exchange(self, *, lose: bool = False, replay: bool = False) -> bool:
        def send(
            _addr: object,
            _ctx: object,
            name: str,
            pin: str,
            packet: bytes,
            *,
            framed: bool,
        ) -> bytes:
            self.assertEqual((name, pin, framed), ("server", self.pin, True))
            self.requests.append(packet)
            if replay:
                return self.replies[0]
            out = self.handle(packet)
            self.assertIsInstance(out, transport.Reply)
            self.assertLessEqual(len(out), transport.MAX_FRAMED_REPLY)
            self.replies.append(out)
            if lose:
                raise TimeoutError
            return out

        with (
            patch.object(
                sender,
                "connection",
                return_value=("127.0.0.1", 1, None, self.pin, self.key),
            ),
            patch.object(transport, "transmit", side_effect=send),
        ):
            return pull.exchange(self.cfg, self.local, self.client)

    def test_commit_before_ack_and_confirm_before_extract(self) -> None:
        self.assertFalse(self.exchange())
        with database.transaction(self.local) as db:
            data, confirmed = db.execute(
                "select packet,confirmed from review_return"
            ).fetchone()
            self.assertEqual(confirmed, 0)
            self.assertTrue(data.endswith(self.bundle.read_bytes()))
        with self.assertRaises(TimeoutError):
            self.exchange(lose=True)
        with database.transaction(self.local) as db:
            self.assertFalse(
                db.execute(
                    "select 1 from sqlite_master where name='review_inbox'"
                ).fetchall()
            )
        self.handle = self.open_handler()
        with self.assertRaisesRegex(ValueError, "consumed"):
            self.handle(self.requests[0])
        self.assertTrue(self.exchange())
        self.assertTrue(self.exchange())
        self.assertEqual(len(self.requests), 3)
        with database.transaction(self.local) as db:
            self.assertEqual(
                db.execute("select peer,digest,packet from review_inbox").fetchall(),
                [(self.pin, hashlib.sha256(data).hexdigest(), data)],
            )
            self.assertFalse(
                db.execute(
                    "select name from sqlite_master where name in ('work','routes','notifications')"
                ).fetchall()
            )
            self.assertEqual(
                db.execute("select confirmed,packet from review_return").fetchone(),
                (1, None),
            )
        with database.transaction(self.host) as db:
            self.assertEqual(
                db.execute("select confirmed,ack from review_return").fetchone(),
                (1, self.requests[-1][-32:]),
            )
        out = self.root / "review.bundle"
        with (
            patch.object(
                sys,
                "argv",
                ["review", str(self.client), str(out), "extract", str(self.local)],
            ),
            redirect_stdout(io.StringIO()),
        ):
            review.main()
            with self.assertRaises(FileExistsError):
                review.main()
        self.assertEqual(out.read_bytes(), self.bundle.read_bytes())
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        policy = review.Policy.load(self.client)
        self.assertNotEqual(
            subprocess.run(
                ["git", "cat-file", "-e", policy.source],
                cwd=policy.repository,
                timeout=10,
            ).returncode,
            0,
        )

    def test_idle_poll_only_and_stop_after_confirmation(self) -> None:
        from dispatch_core import cli, poller

        cfg = json.loads(self.cfg.read_text())
        cfg["review_pull"] = str(self.client)
        self.cfg.write_text(json.dumps(cfg))
        settings = poller.Settings(
            self.cfg, self.root, ("ordinary",), 1, 0.001, 0.001, "fixture"
        )
        with (
            patch.object(
                poller, "read_settings", side_effect=[settings] * 5 + [StopIteration]
            ),
            patch.object(poller, "_open_status"),
            patch.object(poller, "pending", return_value=[]),
            patch.object(poller, "refresh_drained_lanes", return_value=0.0),
            patch.object(cli, "start_worker"),
            patch.object(poller, "run_offers"),
            patch.object(
                poller, "_available", side_effect=[(0, {}), (1, {}), (1, {}), (1, {})]
            ),
            patch.object(poller, "discover_once", return_value=None) as discover,
            patch.object(poller, "_exchange_status"),
            patch.object(pull, "exchange", side_effect=[False, True]) as exchange,
            self.assertRaises(StopIteration),
        ):
            poller.serve(self.cfg)
        self.assertEqual(discover.call_count, 4)
        self.assertEqual(exchange.call_count, 2)
        exchange.assert_called_with(self.cfg, self.root / "poller.sqlite", self.client)

    def test_generation_mismatch(self) -> None:
        fields = json.loads(self.client.read_text())
        fields["generation"] += 1
        self.client.write_text(json.dumps(fields))
        with self.assertRaisesRegex(ValueError, "unknown review intent"):
            self.exchange()
        self.assertEqual(self.replies, [])

    def test_wrong_recipient_nonce_and_ack(self) -> None:
        with self.assertRaises(TimeoutError):
            self.exchange(lose=True)
        with self.assertRaisesRegex(ValueError, "unauthenticated"):
            self.exchange(replay=True)
        with self.assertRaisesRegex(ValueError, "ACK"):
            self.handle(self.requests[0] + bytes(32))
        self.peer = "c" * 64
        with self.assertRaises(ValueError):
            self.open_handler()(self.requests[0])
        with self.assertRaises(ValueError):
            self.handle(b"arbitrary command")

    def test_conflicting_content_and_revocation(self) -> None:
        self.assertFalse(self.exchange())
        self.bundle.write_bytes(self.bundle.read_bytes() + b"extra")
        with self.assertRaisesRegex(ValueError, "withdrawn"):
            self.exchange()
        with database.transaction(self.local) as db:
            db.execute("update review_return set packet=x'01'")
        with self.assertRaisesRegex(ValueError, "corrupt"):
            self.exchange()

    def test_withdrawn_bundle_does_not_ack(self) -> None:
        self.assertFalse(self.exchange())
        self.bundle.unlink()
        with self.assertRaisesRegex(ValueError, "unavailable"):
            self.exchange()
        with database.transaction(self.host) as db:
            self.assertEqual(
                db.execute("select ack,confirmed from review_return").fetchone(),
                (None, 0),
            )

    def test_wrong_source_content_is_not_staged(self) -> None:
        with self.assertRaises(TimeoutError):
            self.exchange(lose=True)
        self.handle = self.bad_content
        with self.assertRaisesRegex(ValueError, "corrupted"):
            self.exchange()
        with database.transaction(self.local) as db:
            self.assertEqual(
                db.execute("select count(*) from review_return").fetchone(), (0,)
            )

    def bad_content(self, request: bytes) -> bytes:
        import hmac

        body = self.replies[0][32:] + b"extra"
        return transport.Reply(hmac.digest(self.key, request + body, "sha256") + body)

    def test_fixed_authority_only(self) -> None:
        policy = review.Policy.load(self.client)
        for delta in (
            replace(policy, standing=True, source=""),
            replace(policy, paths=("tests/",)),
            replace(policy, paths=("helper.py", "tests/")),
        ):
            with self.assertRaises(ValueError):
                pull.scope_digest(delta, self.pin, self.peer)
        tree = self.git("rev-parse", "HEAD^{tree}")
        for invalid in (
            replace(policy, pin="a" * 40),
            replace(policy, paths=("helper.py", "other.py")),
        ):
            with self.assertRaises(ValueError):
                pull.verify_packet(
                    invalid, invalid.packet(tree, self.bundle.read_bytes()), self.root
                )
        with self.assertRaises(ValueError):
            pull.verify_packet(
                policy, policy.packet(tree, b"x" * (pull.MAX_BUNDLE + 1)), self.root
            )

    def test_reject_intermediate_commit(self) -> None:
        policy = review.Policy.load(self.policy)
        (self.repo / "helper.py").write_text("# edited\n")
        self.git("add", "helper.py")
        self.git("commit", "-qm", "another")
        policy = replace(policy, source=self.git("rev-parse", "HEAD"))
        self.git(
            "bundle",
            "create",
            "--version=2",
            str(self.bundle),
            "HEAD",
            "^" + policy.base,
        )
        with self.assertRaisesRegex(ValueError, "direct child"):
            pull.verify_packet(
                policy,
                policy.packet(
                    self.git("rev-parse", "HEAD^{tree}"), self.bundle.read_bytes()
                ),
                self.root,
            )
