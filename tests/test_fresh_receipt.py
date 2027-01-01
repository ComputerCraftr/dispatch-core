# SPDX-License-Identifier: BSD-3-Clause
"""Isolated notification through the actual fresh receipt CLI, without a model."""

import hashlib
import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import test_agy_receipt
import test_opencode_receipt
from wake_fixture import copied_consumer

from dispatch_core import database, notifications, wake
from dispatch_core.agy_receipt import FreshPrint
from dispatch_core.opencode_receipt import FreshTurn
from dispatch_core.worker import Worker


def save(path: Path, value: object) -> None:
    path.write_text(json.dumps(value))
    path.chmod(0o600)


class FreshWakeTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.home = self.root / "isolated"
        self.home.mkdir(mode=0o700)
        self.exe = self.root / "fixture"
        shutil.copyfile(Path(__file__).with_name("receipt_fixture.py"), self.exe)
        self.exe.chmod(0o700)
        worker = Worker(self.root, {"synthetic": lambda data, claim: data})
        worker.enqueue("fixture", "synthetic", b"public canary")
        self.assertIsNotNone(worker.run_once())
        self.db = self.root / "dispatch.sqlite"
        with database.transaction(self.db) as db:
            self.event = notifications.all_items(db)[0].event
        self.spec: dict[str, Any] = dict(
            event=self.event,
            home=str(self.home),
            journal=str(self.db),
            executable=str(self.exe),
            sha256=hashlib.sha256(self.exe.read_bytes()).hexdigest(),
            checked_at=int(time.time()),
        )
        self.config = self.root / "wake.json"
        self.profile = self.root / "profile.json"
        python = (
            [sys.executable, "-IB"]
            if sys.flags.isolated
            else [copied_consumer(self.root), "-B"]
        )
        save(
            self.config,
            dict(
                schema="dispatch-wake-v1",
                root=str(self.root),
                argv=[*python, "-m", "dispatch_core.fresh_receipt", str(self.profile)],
                timeout=10,
                retry_seconds=1,
            ),
        )

    def deliver(self, raw: bytes, expected: str = "consumed") -> None:
        (self.home / "synthetic").write_bytes(raw)
        save(self.profile, self.spec)
        self.assertEqual(wake.consume_once(self.config), expected)
        self.assertEqual(wake.consume_once(self.config), "idle")
        with database.transaction(self.db) as db:
            item = notifications.all_items(db)[0]
            self.assertEqual(item.attempts, 1)
            self.assertEqual(
                item.state, "consumed" if expected == "consumed" else "attempted"
            )
            if expected == "consumed":
                session, digest = db.execute(
                    "SELECT session,digest FROM fresh_turns WHERE event=?",
                    (self.event,),
                ).fetchone()
                self.assertTrue(session)
                self.assertEqual(len(digest), 64)

    def agy(self) -> bytes:
        self.spec.update(adapter="agy-hosted", preflight=dict(model=None, aliases=[]))
        example = test_agy_receipt.PrintTests()
        example.setUp()
        return example.wire(
            example.rows(FreshPrint(self.event, self.home / "dispatch-empty"))
        )

    def test_hosted_protocol(self) -> None:
        self.deliver(self.agy())

    def test_other_event_stays_attempted(self) -> None:
        self.deliver(self.agy().replace(self.event.encode(), b"f" * 64), "ambiguous")

    def test_stale_approval_prevents_launch(self) -> None:
        self.spec["checked_at"] -= 301
        self.deliver(self.agy(), "ambiguous")
        self.assertFalse((self.home / "dispatch-empty").exists())

    def test_loopback_protocol(self) -> None:
        example = test_opencode_receipt.FreshTests()
        example.setUp()
        example.turn = FreshTurn(self.event, "ses_" + "0" * 26)
        folder = self.home / ".config" / "opencode"
        folder.mkdir(parents=True)
        config = folder / "opencode.json"
        save(config, example.info)
        metadata = dict(
            profile=dict(provider="local", base_url=example.base, model="large"),
            sources=[
                dict(type="document", path=str(config), info=example.info),
                dict(type="directory", path=str(folder)),
            ],
            inventory=dict(data=[dict(id="large")]),
            config_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
        )
        self.spec.update(adapter="opencode-loopback", preflight=metadata)
        self.deliver(example.transcript())
