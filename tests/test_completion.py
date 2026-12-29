# SPDX-License-Identifier: BSD-3-Clause
import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from dispatch_core import completion, database, notifications


class CompletionTests(unittest.TestCase):
    def test_only_predeclared_result_creates_one_pending_notification(self) -> None:
        key = b"x" * 32
        task, gen = "1" * 64, "2" * 64
        expected = hashlib.sha256(b"ok").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp).resolve() / "dispatch.sqlite"
            receive = completion.completion(journal, task, gen, expected, key)
            packet = json.dumps(
                [task, gen, b"ok".hex()], separators=(",", ":")
            ).encode()
            with self.assertRaises(ValueError):
                receive(packet)
            completion.register(journal, task, gen, expected)
            with self.assertRaises(ValueError):
                completion.register(journal, task, "3" * 64, expected)
            for wrong in (
                packet.replace(gen.encode(), b"0" * 64),
                packet.replace(b"6f6b", b"00"),
                packet + b" ",
            ):
                with self.assertRaises(ValueError):
                    receive(wrong)
            with database.transaction(journal) as db:
                self.assertEqual(notifications.all_items(db), ())
            ack = receive(packet)
            self.assertEqual(ack, hmac.digest(key, completion.ACK + packet, "sha256"))
            completion.register(journal, task, gen, expected)
            self.assertEqual(receive(packet), ack)
            with database.transaction(journal) as db:
                (event,) = notifications.all_items(db)
                self.assertEqual(
                    (event.task, event.state, event.evidence),
                    (task, "pending", expected),
                )
                self.assertEqual(
                    db.execute("SELECT payload FROM receipts").fetchall(), [(b"ok",)]
                )
