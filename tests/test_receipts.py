# SPDX-License-Identifier: BSD-3-Clause
import tempfile
import unittest
from pathlib import Path

from dispatch_core import database, notifications, receipts


class GateTests(unittest.TestCase):
    def test_required_gates_commit_atomic_and_reject_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "journal"
            with database.transaction(path) as db:
                self.assertIsNone(db.isolation_level)
                self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone(), (1,))
                db.execute(
                    "CREATE TABLE work(id TEXT PRIMARY KEY,phase TEXT,generation TEXT,evidence TEXT)"
                )
                db.execute("INSERT INTO work VALUES ('id','running','new',NULL)")
                receipts.require(db, "id", ("one", "two"))
                self.assertFalse(receipts.accept(db, "id", "new", "one", b"a"))
                self.assertFalse(receipts.accept(db, "id", "new", "one", b"a"))
                for gen, gate, raw in (
                    ("old", "two", b"a"),
                    ("new", "one", b"b"),
                    ("new", "unknown", b"c"),
                    ("new", "two", b""),
                ):
                    with self.assertRaises(ValueError):
                        receipts.accept(db, "id", gen, gate, raw)
                with self.assertRaises(ValueError):
                    receipts.require(db, "id", ("one",))
                self.assertEqual(notifications.all_items(db), ())
            with self.assertRaises(InterruptedError), database.transaction(path) as db:
                self.assertTrue(receipts.accept(db, "id", "new", "two", b"b"))
                self.assertEqual(len(notifications.all_items(db)), 1)
                raise InterruptedError
            with database.transaction(path) as db:
                self.assertEqual(notifications.all_items(db), ())
                self.assertTrue(receipts.accept(db, "id", "new", "two", b"b"))
            with database.transaction(path) as db:
                self.assertEqual(
                    db.execute("SELECT payload FROM receipts ORDER BY gate").fetchall(),
                    [(b"a",), (b"b",)],
                )
                self.assertEqual(len(notifications.all_items(db)), 1)
