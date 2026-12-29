# SPDX-License-Identifier: BSD-3-Clause
"""Durable failure blockers are tied to actual authenticated routed receipts."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from dispatch_core import approval, database, notifications, routing, setup


class BlockerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.config = self.root / "headless.json"
        self.journal = self.root / "dispatch.sqlite"
        self.root.joinpath("approved").mkdir()
        self.lane = "unit-v1"
        self.peer = "f" * 64
        self.key = os.urandom(32)
        self.binding = "e" * 64
        setup.publish_file(self.config, routing.encode({"root": str(self.root)}), 0o600)
        setup.publish_file(
            self.root / "receive.json",
            routing.encode(
                {
                    "rules": [
                        {
                            "kind": "routes",
                            "journal": str(self.journal),
                            "lanes": [self.lane],
                        }
                    ]
                }
            ),
            0o600,
        )
        self.handler = routing.handler(self.journal, [self.lane], self.key, self.peer)

    def terminal(
        self, category: str, *, passed: bool = False, invalid: bool = False
    ) -> approval.Approval:
        params = {
            "source": "a" * 40,
            "tree": "b" * 40,
            "pin": "c" * 40,
            "bundle": "d" * 64,
            "cpu": 1,
            "memory": 1024,
            "disk": 4096,
            "timeout": 30,
        }
        ticket = os.urandom(32).hex()
        task = routing.identity(self.lane, ticket, self.binding, routing.encode(params))
        exe = Path("/usr/bin/true").resolve()
        check = {
            "argv": [str(exe)],
            "executable_sha256": routing.digest(exe.read_bytes()),
            "stdout_sha256": routing.digest(b""),
        }
        policy = {
            "schema": "dispatch-approval-v1",
            "lane": self.lane,
            "approved": True,
            "task": task,
            "ticket": ticket,
            "binding": self.binding,
            "parameters": params,
            "checks": [check],
            "project": str(self.root),
            "admit_by": int(time.time()) + 60,
        }
        path = self.root / "approved" / (task + ".json")
        setup.publish_file(path, routing.encode(policy), 0o600)
        approval.approved(self.config, path, submit=True)
        poll = routing.POLL + routing.encode(
            {
                "nonce": os.urandom(32).hex(),
                "worker": self.peer,
                "lanes": [self.lane],
                "bindings": [self.binding],
                "limits": [routing.digest(routing.encode([1, 1024, 4096, 30]))],
                "capacity": [1, 1024, 4096],
                "slots": 1,
            }
        )
        offer = routing.parse_offer(self.handler(poll)[32:])
        failure = (
            routing.encode(
                {
                    "schema": "dispatch-failure-v1",
                    "category": category,
                    "output_base64": base64.b64encode(b"private diagnostics").decode(),
                }
            )
            if not invalid
            else b"not a failure receipt"
        )
        result = routing.RESULT + routing.encode(
            {
                "offer": json.loads(routing.encode_offer(offer)),
                "passed": passed,
                "output": failure.hex(),
            }
        )
        self.handler(result)
        with database.transaction(self.journal) as db:
            (note,) = [n for n in notifications.all_items(db) if n.task == task]
            note = notifications.attempt(db, note)
        return approval.approved(
            self.config, self.root / "approved" / (note.event + ".json"), submit=False
        )

    def test_failure_categories_persist_and_idempotently_replay(self) -> None:
        for category in ("execution_timeout", "target_nonzero", "lease_expired"):
            with self.subTest(category=category):
                item = self.terminal(category)
                approval.advance(self.config, item)
                approval.advance(self.config, item)
                with database.transaction(self.journal) as db:
                    row = db.execute(
                        "SELECT event,task,ticket,receipt,category,failure_sha256 FROM blockers WHERE event=?",
                        (item.event,),
                    ).fetchone()
                    self.assertEqual(
                        row[:5],
                        (item.event, item.task, item.ticket, item.expected, category),
                    )
                    self.assertEqual(len(row[5]), 64)
                    self.assertEqual(
                        db.execute(
                            "SELECT outcome FROM routes WHERE task=?", (item.task,)
                        ).fetchone(),
                        ("failed",),
                    )

    def test_conflicting_existing_blocker_rolls_back_route_outcome(self) -> None:
        item = self.terminal("execution_timeout")
        with database.transaction(self.journal) as db:
            db.execute(
                "CREATE TABLE blockers(event TEXT PRIMARY KEY, task TEXT NOT NULL, ticket TEXT NOT NULL, receipt TEXT NOT NULL, category TEXT NOT NULL, failure_sha256 TEXT NOT NULL, UNIQUE(task,ticket))"
            )
            db.execute(
                "INSERT INTO blockers VALUES (?,?,?,?,?,?)",
                (item.event, item.task, item.ticket, item.expected, "other", "0" * 64),
            )
        with self.assertRaises(ValueError):
            approval.advance(self.config, item)
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute(
                    "SELECT outcome FROM routes WHERE task=?", (item.task,)
                ).fetchone(),
                (None,),
            )

    def test_conflicting_route_outcome_rolls_back_new_blocker(self) -> None:
        item = self.terminal("lease_expired")
        with database.transaction(self.journal) as db:
            db.execute(
                "UPDATE routes SET outcome='qualified' WHERE task=?", (item.task,)
            )
        with self.assertRaises(ValueError):
            approval.advance(self.config, item)
        with database.transaction(self.journal) as db:
            self.assertIsNone(
                db.execute(
                    "SELECT name FROM sqlite_master WHERE name='blockers'"
                ).fetchone()
            )
            self.assertEqual(
                db.execute(
                    "SELECT outcome FROM routes WHERE task=?", (item.task,)
                ).fetchone(),
                ("qualified",),
            )

    def test_malformed_failure_cannot_ack_or_record(self) -> None:
        item = self.terminal("target_nonzero", invalid=True)
        with self.assertRaises(ValueError):
            approval.advance(self.config, item)
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute(
                    "SELECT outcome FROM routes WHERE task=?", (item.task,)
                ).fetchone(),
                (None,),
            )
            self.assertIsNone(
                db.execute(
                    "SELECT name FROM sqlite_master WHERE name='blockers'"
                ).fetchone()
            )

    def test_success_creates_no_blocker(self) -> None:
        item = self.terminal("ignored", passed=True)
        approval.advance(self.config, item)
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute(
                    "SELECT outcome FROM routes WHERE task=?", (item.task,)
                ).fetchone(),
                ("qualified",),
            )
            self.assertIsNone(
                db.execute(
                    "SELECT name FROM sqlite_master WHERE name='blockers'"
                ).fetchone()
            )


if __name__ == "__main__":
    unittest.main()
