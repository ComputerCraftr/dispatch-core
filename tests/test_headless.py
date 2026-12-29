# SPDX-License-Identifier: BSD-3-Clause
"""Receipt delivery tests use a real journal and a local executable fixture."""

from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dispatch_core import completion, database, headless, notifications, receipts


class FixtureApproval:
    def __init__(self, root: Path, project: Path, passed: bool) -> None:
        self.journal = root / "dispatch.sqlite"
        self.project = project
        self.source = "a" * 40
        self.task = "b" * 64
        self.ticket = "c" * 64
        self.payload = b"qualified test result"
        self.expected = hashlib.sha256(self.payload).hexdigest()
        self.event = hashlib.sha256(
            json.dumps(
                [self.task, self.ticket, self.expected], separators=(",", ":")
            ).encode()
        ).hexdigest()
        self.passed = passed
        completion.register(self.journal, self.task, self.ticket, self.expected)
        with database.transaction(self.journal) as db:
            receipts.accept(db, self.task, self.ticket, "result", self.payload)
            (item,) = notifications.all_items(db)
            notifications.attempt(db, item)

    def verify(self) -> notifications.Notification:
        with database.transaction(self.journal) as db:
            (item,) = notifications.all_items(db)
            notifications.current(db, item)
            if (item.event, item.state, item.attempts) != (self.event, "attempted", 1):
                raise ValueError("stale event")
            row = db.execute(
                "SELECT payload FROM receipts WHERE task=? AND generation=? AND gate='result'",
                (self.task, self.ticket),
            ).fetchone()
            if row is None or hashlib.sha256(row[0]).hexdigest() != self.expected:
                raise ValueError("receipt changed")
            return item


class HeadlessTests(unittest.TestCase):
    def setUp(self) -> None:
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.project = self.root / "project"
        self.project.mkdir(mode=0o700)
        self.tool = self.root / "codex-fixture"
        self.config = self.root / "headless.json"
        self.item = FixtureApproval(self.root, self.project, True)

    def fixture(
        self, *, passed: bool, valid: bool = True, tool_call: bool = False
    ) -> None:
        verdict = "passed" if passed else "failed"
        text = (
            "#!/usr/bin/python3\nimport json,sys\n"
            "args=sys.argv[1:]\n"
            "assert args[:7] == ['exec','--ephemeral','--sandbox','read-only','--no-subagents','--no-read-memories','--web-search']\n"
            "assert '" + verdict + " its registered remote check' in args[-1]\n"
            "event=args[-1].split('DISPATCH_ACCEPTED ')[-1]\n"
            "ack='DISPATCH_ACCEPTED '+event\n"
            "open(args[args.index('--output-last-message')+1],'w').write(ack+'\\n')\n"
            "print(json.dumps({'type':'thread.started','thread_id':'2e802ab0-2f6a-4f5a-9b26-e8979eae251d'}))\n"
            "print(json.dumps({'type':'turn.started'}))\n"
            "print(json.dumps({'type':'item.completed','item':{'id':'message-1','type':'agent_message','text':ack}}))\n"
        )
        if tool_call:
            text += "print(json.dumps({'type':'item.started','item':{'type':'command_execution'}}))\n"
        if valid:
            text += "print(json.dumps({'type':'turn.completed'}))\n"
        self.tool.write_text(text, encoding="utf-8")
        self.tool.chmod(0o700)
        self.config.write_text(
            json.dumps(
                {
                    "root": str(self.root),
                    "executable": str(self.tool),
                    "executable_sha256": hashlib.sha256(
                        self.tool.read_bytes()
                    ).hexdigest(),
                }
            ),
            encoding="utf-8",
        )
        self.config.chmod(0o600)

    def durable_callback(self, _config: Path, _item: object) -> None:
        with database.transaction(self.item.journal) as db:
            db.execute("CREATE TABLE IF NOT EXISTS callbacks (event TEXT PRIMARY KEY)")
            db.execute("INSERT INTO callbacks VALUES (?)", (self.item.event,))

    def invoke(self) -> str:
        output = io.StringIO()
        stream = io.TextIOWrapper(
            io.BytesIO((self.item.event + "\n").encode()), encoding="ascii"
        )
        with (
            patch.object(headless, "approved", return_value=self.item),
            patch.object(headless, "advance", side_effect=self.durable_callback),
            patch("sys.argv", ["headless", str(self.config)]),
            patch("sys.stdin", stream),
            patch("sys.stdout", output),
        ):
            headless.main()
        return output.getvalue()

    def test_real_journal_and_fixture_turn_before_durable_callback(self) -> None:
        self.fixture(passed=True)
        self.assertEqual(self.invoke(), self.item.event + "\n")
        with database.transaction(self.item.journal) as db:
            self.assertEqual(
                db.execute("SELECT event FROM callbacks").fetchall(),
                [(self.item.event,)],
            )
        evidence = json.loads(
            (self.root / "events" / self.item.event / "headless.json").read_bytes()
        )
        self.assertTrue(evidence["accepted"])
        self.assertEqual(evidence["thread"], "2e802ab0-2f6a-4f5a-9b26-e8979eae251d")

    def test_failed_receipt_is_named_and_still_acknowledged(self) -> None:
        (self.root / "second").mkdir(mode=0o700)
        self.item = FixtureApproval(self.root / "second", self.project, False)
        self.fixture(passed=False)
        self.assertEqual(self.invoke(), self.item.event + "\n")

    def test_callback_failure_does_not_print_ack(self) -> None:
        self.fixture(passed=True)
        output = io.StringIO()
        stream = io.TextIOWrapper(
            io.BytesIO((self.item.event + "\n").encode()), encoding="ascii"
        )
        with (
            patch.object(headless, "approved", return_value=self.item),
            patch.object(
                headless, "advance", side_effect=ValueError("callback failed")
            ),
            patch("sys.argv", ["headless", str(self.config)]),
            patch("sys.stdin", stream),
            patch("sys.stdout", output),
            self.assertRaises(ValueError),
        ):
            headless.main()
        self.assertEqual(output.getvalue(), "")
        evidence = json.loads(
            (self.root / "events" / self.item.event / "headless.json").read_bytes()
        )
        self.assertFalse(evidence["accepted"])
        self.assertEqual(evidence["last_error"], "ValueError")

    def test_tool_action_never_calls_callback(self) -> None:
        self.fixture(passed=True, tool_call=True)
        with self.assertRaises(ValueError):
            self.invoke()
        with database.transaction(self.item.journal) as db:
            self.assertIsNone(
                db.execute(
                    "SELECT name FROM sqlite_master WHERE name='callbacks'"
                ).fetchone()
            )

    def test_stale_receipt_never_launches(self) -> None:
        self.fixture(passed=True)
        with database.transaction(self.item.journal) as db:
            db.execute("UPDATE notifications SET attempts=2")
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse((self.root / "events" / self.item.event).exists())

    def test_incomplete_turn_never_calls_callback(self) -> None:
        self.fixture(passed=True, valid=False)
        with self.assertRaises(ValueError):
            self.invoke()
        with database.transaction(self.item.journal) as db:
            self.assertIsNone(
                db.execute(
                    "SELECT name FROM sqlite_master WHERE name='callbacks'"
                ).fetchone()
            )
        evidence = json.loads(
            (self.root / "events" / self.item.event / "headless.json").read_bytes()
        )
        self.assertFalse(evidence["accepted"])


if __name__ == "__main__":
    unittest.main()
