# SPDX-License-Identifier: BSD-3-Clause
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from dispatch_core import notifications as events


class Journal(unittest.TestCase):
    def test_restart_fences_previous_attempt_and_replays_ack(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "dispatch.sqlite"
            with closing(sqlite3.connect(path)) as db, db:
                db.execute(
                    "CREATE TABLE work(id TEXT PRIMARY KEY, phase TEXT, generation TEXT, evidence TEXT)"
                )
                db.execute(
                    "INSERT INTO work VALUES ('opaque','qualified','one',?)",
                    ("a" * 64,),
                )
                (item,) = events.all_items(db)
                first = events.attempt(db, item)
            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual((first,), events.all_items(db))
                with self.assertRaises(ValueError):
                    events.attempt(db, item)
                events.reconcile(db, first, "not_consumed")
                second = events.attempt(db, events.all_items(db)[0])
                with self.assertRaises(ValueError):
                    events.acknowledge(db, first)
                events.acknowledge(db, second)
                events.acknowledge(db, second)
                self.assertEqual(events.all_items(db)[0].state, "consumed")
