# SPDX-License-Identifier: BSD-3-Clause
"""Heartbeat requires the exact live local claim and remote offer."""

from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import Mock, patch

from dispatch_core import database, poller, routing
from dispatch_core.worker import Worker


class PollerHeartbeatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.config = self.root / "intake.json"
        worker_path = self.root / "worker.json"
        worker_path.write_text("{}")
        self.config.write_text(
            json.dumps(
                {
                    "schema": "dispatch-intake-v1",
                    "spool": str(self.root),
                    "worker_config": str(worker_path),
                    "lanes": ["fixture-v1"],
                    "max_processes": 1,
                    "poll_seconds": 1,
                    "max_backoff_seconds": 5,
                }
            )
        )
        self.config.chmod(0o600)
        self.settings = poller.read_settings(self.config)
        self.worker = Worker(self.root, {"fixture": lambda _p, _c: b"ok"})
        raw = routing.parameters(
            json.dumps(
                {
                    "source": "1" * 40,
                    "tree": "2" * 40,
                    "pin": "3" * 40,
                    "bundle": "4" * 64,
                    "cpu": 1,
                    "memory": 1,
                    "disk": 1,
                    "timeout": 10,
                }
            ).encode()
        )
        ticket, binding = "a" * 64, "b" * 64
        self.offer = routing.Offer(
            "fixture-v1",
            ticket,
            routing.identity("fixture-v1", ticket, binding, raw),
            binding,
            raw,
            2,
            "c" * 64,
        )
        self.worker.enqueue(self.offer.task, "fixture", b"x")
        self.journal = self.root / "poller.sqlite"
        poller.remember(self.journal, self.offer)
        self.child = Mock(spec=subprocess.Popen)
        self.child.pid = 22222
        self.child.poll.return_value = None
        with database.transaction(self.root / "dispatch.sqlite") as db:
            db.execute(
                "UPDATE work SET phase='running',generation=? WHERE id=?",
                ("d" * 48, self.offer.task),
            )
            db.execute(
                "UPDATE worker_jobs SET nonce=?,pid=?,epoch=1,owner_start='start',owner_boot='boot' WHERE id=?",
                ("d" * 48, 22222, self.offer.task),
            )

    def call(
        self, offer: routing.Offer | None = None, nonce: str | None = None
    ) -> str | None:
        return poller.heartbeat_once(
            self.config,
            self.settings,
            self.journal,
            self.worker,
            offer or self.offer,
            cast(subprocess.Popen[bytes], self.child),
            nonce,
        )

    def test_exact_live_claim_then_death_stale_generation_and_owner_refuse(
        self,
    ) -> None:
        with patch.object(routing, "heartbeat") as heartbeat:
            self.assertEqual(self.call(), "d" * 48)
            heartbeat.assert_called_once_with(self.config, self.offer)
            heartbeat.reset_mock()
            self.assertIsNone(self.call(replace(self.offer, claim_gen=3)))
            self.assertIsNone(self.call(nonce="other"))
            self.child.poll.return_value = 0
            self.assertIsNone(self.call())
            self.child.poll.return_value = None
            with database.transaction(self.root / "dispatch.sqlite") as db:
                db.execute(
                    "UPDATE worker_jobs SET pid=33333 WHERE id=?", (self.offer.task,)
                )
            self.assertIsNone(self.call())
            heartbeat.assert_not_called()

    def test_ack_loss_keeps_fence_and_terminal_or_removed_offer_never_sends(
        self,
    ) -> None:
        with patch.object(routing, "heartbeat", side_effect=OSError("lost ack")):
            self.assertEqual(self.call(), "d" * 48)
        with database.transaction(self.root / "dispatch.sqlite") as db:
            db.execute(
                "UPDATE work SET phase='qualified' WHERE id=?", (self.offer.task,)
            )
        with patch.object(routing, "heartbeat") as heartbeat:
            self.assertIsNone(self.call(nonce="d" * 48))
            with database.transaction(self.root / "dispatch.sqlite") as db:
                db.execute(
                    "UPDATE work SET phase='running' WHERE id=?", (self.offer.task,)
                )
            with database.transaction(self.journal) as db:
                db.execute(
                    "UPDATE poller_offers SET done=1 WHERE task=?", (self.offer.task,)
                )
            self.assertIsNone(self.call())
            heartbeat.assert_not_called()

    def test_loop_schedules_five_seconds_and_fatal_authentication(self) -> None:
        stop = Mock(spec=threading.Event)
        stop.wait.side_effect = [False, True]
        fatal = threading.Event()
        with patch.object(poller, "heartbeat_once", return_value="d" * 48) as once:
            poller.heartbeat_loop(
                self.config,
                self.settings,
                self.journal,
                self.worker,
                self.offer,
                self.child,
                stop,
                fatal,
            )
            self.assertEqual(stop.wait.call_args_list[0].args, (5,))
            once.assert_called_once()
        self.assertFalse(fatal.is_set())
        stop.wait.side_effect = [False]
        with patch.object(
            poller, "heartbeat_once", side_effect=ValueError("bad authentication")
        ):
            poller.heartbeat_loop(
                self.config,
                self.settings,
                self.journal,
                self.worker,
                self.offer,
                self.child,
                stop,
                fatal,
            )
        self.assertTrue(fatal.is_set())


if __name__ == "__main__":
    unittest.main()
