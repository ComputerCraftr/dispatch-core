# SPDX-License-Identifier: BSD-3-Clause
"""Real routed lifecycle and wake processes with inert provider executables."""

import shutil
import sys
import time
import unittest
from pathlib import Path
from typing import Any

import test_agy_receipt
import test_continuation
import test_opencode_receipt

from dispatch_core import database, notifications, routing, setup, wake
from dispatch_core.agy_receipt import FreshPrint
from dispatch_core.fields import strings
from dispatch_core.opencode_receipt import FreshTurn


class BackendTests(unittest.TestCase):
    def prepare(self, backend: str, passed: bool = True) -> None:
        f = self.fixture = test_continuation.ContinuationTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.finish_first(passed)
        with database.transaction(f.journal) as db:
            self.event = notifications.all_items(db)[0].event
        home = self.home = f.root / "empty-home"
        home.mkdir(mode=0o700)
        folder = f.root / "preflights"
        folder.mkdir(mode=0o700)
        exe = f.root / "inert"
        shutil.copyfile(Path(__file__).with_name("receipt_fixture.py"), exe)
        exe.chmod(0o700)
        self.config: dict[str, object] = {
            "root": str(f.root),
            "backends": {f.lane: backend},
        }
        self.spec: dict[str, Any] = {
            "adapter": backend,
            "executable": str(exe),
            "sha256": routing.digest(exe.read_bytes()),
            "home": str(home),
            "event": self.event,
            "journal": str(f.journal),
            "checked_at": int(time.time()),
        }
        if backend == "agy-hosted":
            test_agy_receipt.approve_fixture(f.root, exe)
            example = test_agy_receipt.PrintTests()
            example.setUp()
            self.spec["preflight"] = {"model": None, "aliases": []}
            raw = example.wire(
                example.rows(FreshPrint(self.event, home / "dispatch-empty"))
            )
        else:
            local = test_opencode_receipt.FreshTests()
            local.setUp()
            local.turn = FreshTurn(self.event, "ses_" + "0" * 26)
            directory = home / ".config" / "opencode"
            directory.mkdir(parents=True)
            path = directory / "opencode.json"
            setup.publish_file(path, routing.encode(local.info), 0o600)
            self.spec["preflight"] = {
                "profile": {
                    "provider": "local",
                    "base_url": local.base,
                    "model": "large",
                },
                "sources": [
                    {"type": "document", "path": str(path), "info": local.info},
                    {"type": "directory", "path": str(directory)},
                ],
                "inventory": {"data": [{"id": "large"}]},
                "config_sha256": routing.digest(path.read_bytes()),
            }
            raw = local.transcript()
        (home.parent / "synthetic").write_bytes(raw)
        cfg = setup.private_json(f.wake)
        python = (
            [sys.executable, "-IB"]
            if sys.flags.isolated
            else [strings(cfg["argv"])[0], "-B"]
        )
        cfg["argv"] = [*python, "-m", "dispatch_core.headless", str(f.config)]
        setup.publish_file(f.wake, routing.encode(cfg), 0o600)

    def check(self, status: str, queued: bool) -> None:
        f = self.fixture
        setup.publish_file(f.config, routing.encode(self.config), 0o600)
        setup.publish_file(
            f.root / "preflights" / (self.event + ".json"),
            routing.encode(self.spec),
            0o600,
        )
        self.assertEqual(wake.consume_once(f.wake), status)
        self.assertEqual(wake.consume_once(f.wake), "idle")
        self.assertEqual(f.queued(), queued)
        with database.transaction(f.journal) as db:
            notice = notifications.all_items(db)[0]
            self.assertEqual(notice.attempts, 1)
            if status == "consumed":
                session, digest = db.execute(
                    "SELECT session,digest FROM fresh_turns WHERE event=?",
                    (self.event,),
                ).fetchone()
                self.assertTrue(session)
                self.assertEqual(len(digest), 64)
                self.assertEqual(notice.state, "consumed")
            else:
                self.assertEqual(notice.state, "attempted")
                self.assertIsNone(
                    db.execute("SELECT outcome FROM routes").fetchone()[0]
                )

    def test_local_success_releases_successor_once(self) -> None:
        self.prepare("opencode-loopback")
        self.check("consumed", True)

    def test_hosted_failure_records_blocker_without_successor(self) -> None:
        self.prepare("agy-hosted", False)
        self.check("consumed", False)

    def test_owner_selected_hosted_alias_is_bound_to_preflight(self) -> None:
        self.prepare("agy-hosted")
        alias = "fixture-alias"
        root = self.fixture.root
        path = root / "agy-receipt-policy.json"
        policy = setup.private_json(path)
        policy["model"] = alias
        setup.publish_file(path, routing.encode(policy), 0o600)
        self.spec["preflight"] = {"model": alias, "aliases": [alias]}
        turn = FreshPrint(self.event, self.home / "dispatch-empty", alias)
        example = test_agy_receipt.PrintTests()
        example.setUp()
        (root / "synthetic").write_bytes(example.wire(example.rows(turn)))
        self.check("consumed", True)

    def test_mismatched_backend_cannot_fall_back(self) -> None:
        self.prepare("agy-hosted")
        self.config["backends"] = {self.fixture.lane: "opencode-loopback"}
        self.check("ambiguous", False)
        self.assertFalse((self.home / "dispatch-empty").exists())

    def test_wrong_journal_never_launches(self) -> None:
        self.prepare("agy-hosted")
        self.spec["journal"] = str(self.home / "another.sqlite")
        self.check("ambiguous", False)
        self.assertFalse((self.home / "dispatch-empty").exists())

    def test_wrong_event_transcript_cannot_advance(self) -> None:
        self.prepare("agy-hosted")
        path = self.home.parent / "synthetic"
        path.write_bytes(path.read_bytes().replace(self.event.encode(), b"0" * 64))
        self.check("ambiguous", False)

    def test_missing_local_policy_cannot_advance(self) -> None:
        self.prepare("agy-hosted")
        (self.fixture.root / "agy-receipt-policy.json").unlink()
        self.check("ambiguous", False)

    def test_unmapped_lane_has_no_default(self) -> None:
        self.prepare("agy-hosted")
        self.config["backends"] = {"other-v1": "agy-hosted"}
        self.check("ambiguous", False)
        self.assertFalse((self.home / "dispatch-empty").exists())
