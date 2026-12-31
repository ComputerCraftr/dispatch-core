# SPDX-License-Identifier: BSD-3-Clause
"""Two-step owner-approved continuation on the real local journal."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from wake_fixture import copied_consumer

from dispatch_core import approval, database, notifications, routing, setup, wake


class ContinuationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.config = self.root / "headless.json"
        self.journal = self.root / "dispatch.sqlite"
        self.wake = self.root / "wake.json"
        self.root.joinpath("approved").mkdir()
        self.peer = "f" * 64
        self.binding = "e" * 64
        self.lane = "unit-v1"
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
        self.handler = routing.handler(
            self.journal, [self.lane], os.urandom(32), self.peer
        )
        self.first = self.policy()
        self.second = self.policy(after=self.first)
        approval.submit(self.config, str(self.first["task"]))
        program = "import sys; from pathlib import Path; from dispatch_core import approval; e=sys.stdin.readline().strip(); c=Path(sys.argv[1]); i=approval.approved(c,c.parent/'approved'/(e+'.json'),submit=False); approval.advance(c,i); print(e)"
        setup.publish_file(
            self.wake,
            routing.encode(
                {
                    "schema": "dispatch-wake-v1",
                    "root": str(self.root),
                    "argv": [
                        copied_consumer(self.root),
                        "-B",
                        "-c",
                        program,
                        str(self.config),
                    ],
                    "timeout": 10,
                    "retry_seconds": 1,
                    "continuation_config": str(self.config),
                }
            ),
            0o600,
        )

    def policy(self, after: dict[str, object] | None = None) -> dict[str, object]:
        params: dict[str, object] = {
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
        data: dict[str, object] = {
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
            "auto_submit": False,
        }
        if after is not None:
            data.update(after_task=after["task"], after_ticket=after["ticket"])
        setup.publish_file(
            self.root / "approved" / (task + ".json"), routing.encode(data), 0o600
        )
        return data

    def finish_first(self, passed: bool) -> None:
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
        payload = (
            b"pass"
            if passed
            else routing.encode(
                {
                    "schema": "dispatch-failure-v1",
                    "category": "execution_timeout",
                    "output_base64": "",
                }
            )
        )
        self.handler(
            routing.RESULT
            + routing.encode(
                {
                    "offer": json.loads(routing.encode_offer(offer)),
                    "passed": passed,
                    "output": payload.hex(),
                }
            )
        )

    def queued(self) -> bool:
        with database.transaction(self.journal) as db:
            return (
                db.execute(
                    "SELECT 1 FROM routes WHERE task=?", (self.second["task"],)
                ).fetchone()
                is not None
            )

    def test_echo_without_advance_is_held_and_independent_work_runs(self) -> None:
        self.finish_first(True)
        with database.transaction(self.journal) as db:
            (note,) = notifications.all_items(db)
        with patch(
            "dispatch_core.wake._execute",
            return_value=(0, (note.event + "\n").encode()),
        ):
            self.assertEqual(wake.consume_once(self.wake), "ambiguous")
        self.assertFalse(self.queued())
        ready = self.policy()
        ready.update(auto_submit=True, ready_only=True)
        setup.publish_file(
            self.root / "approved" / (str(ready["task"]) + ".json"),
            routing.encode(ready),
            0o600,
        )
        self.assertEqual(wake.consume_once(self.wake), "idle")
        self.finish_first(True)
        self.assertEqual(wake.consume_once(self.wake), "consumed")
        self.assertEqual(wake.consume_once(self.wake), "idle")
        self.assertFalse(self.queued())
        with database.transaction(self.journal) as db:
            self.assertEqual(
                dict(db.execute("SELECT task,state FROM notifications")),
                {note.task: "attempted", ready["task"]: "consumed"},
            )
            self.assertEqual(
                dict(db.execute("SELECT task,outcome FROM routes")),
                {note.task: None, ready["task"]: "qualified"},
            )

    def test_failure_without_exact_blocker_is_held(self) -> None:
        self.finish_first(False)

        def incomplete(
            _argv: object, event: str, _timeout: object
        ) -> tuple[int, bytes]:
            item = approval.approved(
                self.config, self.root / "approved" / (event + ".json"), submit=False
            )
            approval.advance(self.config, item)
            with database.transaction(self.journal) as db:
                db.execute("UPDATE blockers SET receipt=?", ("0" * 64,))
            return 0, (event + "\n").encode()

        with patch("dispatch_core.wake._execute", side_effect=incomplete):
            self.assertEqual(wake.consume_once(self.wake), "ambiguous")
        self.assertFalse(self.queued())
        with database.transaction(self.journal) as db:
            self.assertEqual(notifications.all_items(db)[0].state, "attempted")

    def test_gates_acknowledgement_then_queues_once(self) -> None:
        self.assertEqual(wake.consume_once(self.wake), "idle")
        self.assertFalse(self.queued())
        with self.assertRaises(ValueError):
            approval.submit(self.config, str(self.second["task"]))
        self.finish_first(True)
        self.assertFalse(self.queued())
        self.assertEqual(wake.consume_once(self.wake), "consumed")
        self.assertTrue(self.queued())
        self.assertEqual(wake.consume_once(self.wake), "idle")
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute(
                    "SELECT predecessor,ticket,successor FROM continuations"
                ).fetchall(),
                [(self.first["task"], self.first["ticket"], self.second["task"])],
            )

    def test_approved_chain_requires_each_consumed_success(self) -> None:
        third = self.policy(after=self.second)
        self.finish_first(True)
        self.assertEqual(self.consume_with_local_consumer(), "consumed")
        self.assertTrue(self.queued())
        with database.transaction(self.journal) as db:
            self.assertIsNone(
                db.execute(
                    "SELECT 1 FROM routes WHERE task=?", (third["task"],)
                ).fetchone()
            )
        self.finish_first(True)
        with database.transaction(self.journal) as db:
            self.assertIsNone(
                db.execute(
                    "SELECT 1 FROM routes WHERE task=?", (third["task"],)
                ).fetchone()
            )
        self.assertEqual(self.consume_with_local_consumer(), "consumed")
        self.assertEqual(wake.consume_once(self.wake), "idle")
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM routes WHERE task=?", (third["task"],)
                ).fetchone(),
                (1,),
            )
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM continuations").fetchone(), (2,)
            )

    def test_failed_chained_predecessor_blocks_successor(self) -> None:
        third = self.policy(after=self.second)
        self.finish_first(True)
        self.assertEqual(self.consume_with_local_consumer(), "consumed")
        self.finish_first(False)
        self.assertEqual(self.consume_with_local_consumer(), "consumed")
        with database.transaction(self.journal) as db:
            self.assertIsNone(
                db.execute(
                    "SELECT 1 FROM routes WHERE task=?", (third["task"],)
                ).fetchone()
            )

    def consume_with_local_consumer(self) -> str:
        def accept(_argv: object, event: str, _timeout: object) -> tuple[int, bytes]:
            item = approval.approved(
                self.config, self.root / "approved" / (event + ".json"), submit=False
            )
            approval.advance(self.config, item)
            return 0, (event + "\n").encode()

        with patch("dispatch_core.wake._execute", side_effect=accept):
            return wake.consume_once(self.wake)

    def test_predecessor_cannot_gain_a_second_successor(self) -> None:
        self.finish_first(True)
        self.assertEqual(wake.consume_once(self.wake), "consumed")
        alternative = self.policy(after=self.first)
        with self.assertRaisesRegex(ValueError, "already has a successor"):
            approval.submit(self.config, str(alternative["task"]))
        with database.transaction(self.journal) as db:
            self.assertIsNone(
                db.execute(
                    "SELECT 1 FROM routes WHERE task=?", (alternative["task"],)
                ).fetchone()
            )
            self.assertEqual(
                db.execute("SELECT successor FROM continuations").fetchall(),
                [(self.second["task"],)],
            )

    def test_ineligible_successor_does_not_run_source_checks(self) -> None:
        with (
            patch("dispatch_core.approval.check_inputs") as checked,
            self.assertRaises(ValueError),
        ):
            approval.submit(self.config, str(self.second["task"]))
        checked.assert_not_called()
        self.assertFalse(self.queued())

    def test_expired_successor_cannot_be_queued(self) -> None:
        self.finish_first(True)
        expired = dict(self.second)
        expired["admit_by"] = 1
        setup.publish_file(
            self.root / "approved" / (str(expired["task"]) + ".json"),
            routing.encode(expired),
            0o600,
        )
        self.assertEqual(wake.consume_once(self.wake), "consumed")
        self.assertEqual(wake.consume_once(self.wake), "idle")
        self.assertFalse(self.queued())
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute("SELECT state FROM notifications").fetchone(), ("consumed",)
            )

    def test_failure_never_queues_successor(self) -> None:
        self.finish_first(False)
        self.assertEqual(wake.consume_once(self.wake), "consumed")
        self.assertFalse(self.queued())
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute("SELECT category FROM blockers").fetchall(),
                [("execution_timeout",)],
            )

    def test_restart_after_ack_before_queue_recovers(self) -> None:
        self.finish_first(True)
        with (
            patch("dispatch_core.wake._continue", side_effect=RuntimeError("stopped")),
            self.assertRaises(RuntimeError),
        ):
            wake.consume_once(self.wake)
        self.assertFalse(self.queued())
        self.assertEqual(wake.consume_once(self.wake), "idle")
        self.assertTrue(self.queued())
        self.assertEqual(wake.consume_once(self.wake), "idle")

    def test_restart_after_queue_commit_is_idempotent(self) -> None:
        self.finish_first(True)
        queue = routing.queue

        def queue_then_stop(
            journal: Path,
            offer: routing.Offer,
            policy: str,
            *,
            after: tuple[str, str, str] | None = None,
            registered_peer: object = None,
        ) -> None:
            queue(journal, offer, policy, after=after, registered_peer=registered_peer)
            raise RuntimeError("stopped after commit")

        with (
            patch("dispatch_core.routing.queue", side_effect=queue_then_stop),
            self.assertRaisesRegex(RuntimeError, "stopped after commit"),
        ):
            wake.consume_once(self.wake)
        self.assertTrue(self.queued())
        self.assertEqual(wake.consume_once(self.wake), "idle")
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM continuations").fetchone(), (1,)
            )
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM routes WHERE task=?", (self.second["task"],)
                ).fetchone(),
                (1,),
            )

    def test_kill_after_queue_commit_recovers_without_duplicate(self) -> None:
        self.finish_first(True)
        with patch("dispatch_core.wake._continue"):
            self.assertEqual(wake.consume_once(self.wake), "consumed")
        self.assertFalse(self.queued())
        program = (
            "import os,signal,sys\n"
            "from pathlib import Path\n"
            "from dispatch_core import approval,routing\n"
            "original=routing.queue\n"
            "def stop(*args,**kwargs):\n"
            " original(*args,**kwargs)\n"
            " os.kill(os.getpid(),signal.SIGKILL)\n"
            "routing.queue=stop\n"
            "approval.continue_ready(Path(sys.argv[1]))\n"
        )
        result = subprocess.run(
            [sys.executable, "-B", "-c", program, str(self.config)],
            capture_output=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr)
        self.assertTrue(self.queued())
        self.assertEqual(wake.consume_once(self.wake), "idle")
        with database.transaction(self.journal) as db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM continuations").fetchone(), (1,)
            )
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM routes WHERE task=?", (self.second["task"],)
                ).fetchone(),
                (1,),
            )

    def test_existing_blocker_prevents_successor_even_after_consumption(self) -> None:
        self.finish_first(True)
        with database.transaction(self.journal) as db:
            (note,) = notifications.all_items(db)
            note = notifications.attempt(db, note)
        item = approval.approved(
            self.config, self.root / "approved" / (note.event + ".json"), submit=False
        )
        approval.advance(self.config, item)
        with database.transaction(self.journal) as db:
            notifications.acknowledge(db, note)
            db.execute(
                "CREATE TABLE blockers(task TEXT NOT NULL, ticket TEXT NOT NULL)"
            )
            db.execute(
                "INSERT INTO blockers VALUES (?,?)",
                (self.first["task"], self.first["ticket"]),
            )
        self.assertEqual(wake.consume_once(self.wake), "idle")
        self.assertFalse(self.queued())

    def test_unconsumed_and_uncommitted_outcome_do_not_queue(self) -> None:
        self.finish_first(True)
        with database.transaction(self.journal) as db:
            (note,) = notifications.all_items(db)
            notifications.attempt(db, note)
        approval.continue_ready(self.config)
        self.assertFalse(self.queued())

    def test_changed_predecessor_approval_does_not_queue(self) -> None:
        self.finish_first(True)
        path = self.root / "approved" / (str(self.first["task"]) + ".json")
        changed = dict(self.first)
        changed["admit_by"] = int(time.time()) + 300
        setup.publish_file(path, routing.encode(changed), 0o600)
        approval.continue_ready(self.config)
        self.assertFalse(self.queued())


if __name__ == "__main__":
    unittest.main()
