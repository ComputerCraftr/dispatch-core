# SPDX-License-Identifier: BSD-3-Clause
"""Real-process FIFO, fail-closed recovery, and callback fencing."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

from dispatch_core.worker import Budget, Claim, Resources, Worker


def gated(payload: bytes, claim: Claim) -> bytes:
    root = Path(os.fsdecode(payload))
    (root / "ready").write_text(claim.task)
    while not (root / "release").exists():
        time.sleep(0.01)
    return claim.task.encode()


def quick(payload: bytes, _claim: Claim) -> bytes:
    return payload


def oversized(_payload: bytes, _claim: Claim) -> bytes:
    return b"x" * (1_048_576 + 1)


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.worker = Worker(self.root, {"gate": gated, "quick": quick})

    def wait(self, path: Path) -> None:
        end = time.monotonic() + 10
        while not path.exists() and time.monotonic() < end:
            time.sleep(0.01)
        self.assertTrue(path.exists())

    def process(
        self, worker: Worker, marker: Path, task: str
    ) -> tuple[subprocess.Popen[bytes], Claim]:
        # A multiprocessing spawn context leaves a process-wide resource tracker
        # alive. Exclusive subreaper controls must also work after these cases.
        proc = subprocess.Popen(
            [
                sys.executable,
                "-B",
                str(Path(__file__).resolve()),
                str(worker.root),
                str(worker.budget.max_jobs),
            ],
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
        )

        def stop() -> None:
            if proc.poll() is None:
                proc.kill()
            proc.wait(10)

        self.addCleanup(stop)
        self.wait(marker / "ready")
        claim = worker.held_claim(task)
        assert claim is not None
        self.assertEqual(claim.pid, proc.pid)
        return proc, claim

    def test_processes_share_priority_fit_and_exclusive_resources(self) -> None:
        root = self.root / "concurrent"
        root.mkdir(mode=0o700)
        budget = Budget(2, 2, 2, 2)
        worker = Worker(root, {"gate": gated, "quick": quick}, budget=budget)
        first, blocked, third = (root / name for name in ("first", "blocked", "third"))
        for path in (first, blocked, third):
            path.mkdir()
        worker.enqueue(
            "blocked",
            "gate",
            os.fsencode(blocked),
            priority=90,
            resources=Resources(exclusive=("same",)),
        )
        worker.enqueue(
            "first",
            "gate",
            os.fsencode(first),
            priority=100,
            resources=Resources(exclusive=("same",)),
        )
        worker.enqueue(
            "third",
            "gate",
            os.fsencode(third),
            priority=80,
            resources=Resources(exclusive=("other",)),
        )
        try:
            first_process, _ = self.process(worker, first, "first")
            second_process, _ = self.process(worker, third, "third")
            self.assertIsNone(worker.start_once())
            (third / "release").touch()
            second_process.wait(10)
            self.assertEqual(second_process.returncode, 0)
            self.assertIsNone(worker.start_once())  # exclusive conflict persists
            (first / "release").touch()
            first_process.wait(10)
            self.assertEqual(first_process.returncode, 0)
            started = worker.start_once()
            assert started is not None
            claim, thread = started
            self.assertEqual(claim.task, "blocked")
            (blocked / "release").touch()
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(worker.result("blocked"), ("qualified", b"blocked"))
            with self.assertRaises(ValueError):
                Worker(root, {"quick": quick}, budget=Budget())
        finally:
            for path in (first, blocked, third):
                (path / "release").touch()

    def test_priority_fifo_and_exact_resource_replay(self) -> None:
        worker = self.worker
        worker.enqueue("low", "quick", b"low", priority=1)
        worker.enqueue("high1", "quick", b"high1", priority=2)
        worker.enqueue("high2", "quick", b"high2", priority=2)
        with self.assertRaises(ValueError):
            worker.enqueue("low", "quick", b"low", priority=2)
        for expected in ("high1", "high2", "low"):
            started = worker.start_once()
            assert started is not None
            claim, thread = started
            self.assertEqual(claim.task, expected)
            thread.join(10)
            self.assertEqual(worker.result(expected), ("qualified", expected.encode()))

    def test_memory_and_disk_fit_are_accounted(self) -> None:
        root = self.root / "resources"
        root.mkdir(mode=0o700)
        gate = root / "gate"
        gate.mkdir()
        worker = Worker(
            root, {"gate": gated, "quick": quick}, budget=Budget(3, 3, 2, 2)
        )
        worker.enqueue(
            "first", "gate", os.fsencode(gate), priority=1, resources=Resources(1, 2, 2)
        )
        worker.enqueue("second", "quick", b"ok", resources=Resources(1, 1, 1))
        started = worker.start_once()
        assert started is not None
        _, thread = started
        self.wait(gate / "ready")
        self.assertIsNone(worker.start_once())
        (gate / "release").touch()
        thread.join(10)
        self.assertFalse(thread.is_alive())
        second = worker.start_once()
        assert second is not None
        _, other = second
        other.join(10)
        self.assertEqual(worker.result("second"), ("qualified", b"ok"))

    def test_legacy_qualified_result_remains_readable(self) -> None:
        root = self.root / "legacy"
        root.mkdir(mode=0o700)
        connection = sqlite3.connect(root / "dispatch.sqlite")
        try:
            connection.execute(
                "CREATE TABLE work (id TEXT PRIMARY KEY, phase TEXT NOT NULL, generation TEXT, evidence TEXT)"
            )
            connection.execute(
                "CREATE TABLE worker_jobs (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, callback TEXT NOT NULL, input BLOB NOT NULL, epoch INTEGER NOT NULL DEFAULT 0, nonce TEXT, pid INTEGER, heartbeat INTEGER, output BLOB)"
            )
            connection.execute(
                "INSERT INTO work VALUES ('old','qualified','old-nonce','digest')"
            )
            connection.execute(
                "INSERT INTO worker_jobs(id,callback,input,output) VALUES ('old','quick',?,?)",
                (b"input", b"old-result"),
            )
            connection.commit()
        finally:
            connection.close()
        worker = Worker(root, {"quick": quick})
        self.assertEqual(worker.result("old"), ("qualified", b"old-result"))

    def test_result_publication_error_rolls_back_and_holds_slot(self) -> None:
        from unittest.mock import patch

        self.worker.enqueue("failure", "quick", b"answer")

        def fail(
            db: sqlite3.Connection,
            task: str,
            generation: str,
            gate: str,
            payload: bytes,
        ) -> bool:
            del generation, gate, payload
            db.execute("UPDATE work SET phase='qualified' WHERE id=?", (task,))
            raise ValueError("simulated publication failure")

        with (
            patch("dispatch_core.worker.receipts.accept", side_effect=fail),
            patch("threading.excepthook"),
        ):
            started = self.worker.start_once()
            assert started is not None
            _, thread = started
            thread.join(10)
        self.assertEqual(self.worker.result("failure"), ("running", None))
        self.assertIsNone(self.worker.start_once())

    def test_oversized_response_retains_slot(self) -> None:
        from unittest.mock import patch

        worker = Worker(self.root, {"large": oversized, "quick": quick})
        worker.enqueue("large", "large", b"")
        worker.enqueue("next", "quick", b"ok")
        with patch("threading.excepthook"):
            started = worker.start_once()
            assert started is not None
            claim, thread = started
            thread.join(10)
        self.assertEqual(worker.result("large"), ("running", None))
        self.assertIsNone(worker.start_once())
        with self.assertRaises(ValueError):
            worker.retry(claim, verify_retired=lambda _: True)

    def test_real_process_fifo_one_physical_slot(self) -> None:
        self.worker.enqueue("first", "gate", os.fsencode(self.root))
        self.worker.enqueue("second", "quick", b"result")
        self.worker.enqueue("second", "quick", b"result")
        with self.assertRaises(ValueError):
            self.worker.enqueue("second", "quick", b"conflict")
        proc, claim = self.process(self.worker, self.root, "first")
        self.assertEqual(claim.task, "first")
        self.assertIsNone(self.worker.start_once())
        (self.root / "release").touch()
        proc.wait(10)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(self.worker.result("first"), ("qualified", b"first"))
        started = self.worker.start_once()
        assert started is not None
        second, thread = started
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(second.task, "second")
        self.assertEqual(self.worker.result("second"), ("qualified", b"result"))
        self.assertIsNone(self.worker.start_once())

    def test_crash_holds_until_verified_retirement_and_fences_stale(self) -> None:
        self.worker.enqueue("first", "gate", os.fsencode(self.root))
        proc, old = self.process(self.worker, self.root, "first")
        restarted = Worker(self.root, {"gate": gated, "quick": quick})
        self.assertIsNone(restarted.start_once())
        with self.assertRaises(ValueError):
            restarted.retry(old, verify_retired=lambda _: True)
        proc.kill()
        proc.wait(10)
        self.assertIsNone(restarted.start_once())
        with self.assertRaises(ValueError):
            restarted.retry(old, verify_retired=lambda _: False)
        from unittest.mock import patch

        with (
            patch("dispatch_core.worker.os.kill", side_effect=PermissionError),
            self.assertRaisesRegex(ValueError, "unknown"),
        ):
            restarted.retry(old, verify_retired=lambda _: True)
        self.assertEqual(restarted.result("first"), ("running", None))

        def verify_without_writer(_: Claim) -> bool:
            return restarted.result("first") == ("running", None)

        restarted.retry(old, verify_retired=verify_without_writer)
        (self.root / "release").touch()
        started = restarted.start_once()
        assert started is not None
        new, thread = started
        self.assertEqual(new.epoch, old.epoch + 1)
        self.assertNotEqual(new.nonce, old.nonce)
        with self.assertRaises(ValueError):
            restarted.heartbeat(replace(new, nonce=old.nonce))
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(restarted.result("first"), ("qualified", b"first"))
        with self.assertRaises(ValueError):
            restarted.retry(old, verify_retired=lambda _: True)


if __name__ == "__main__":
    size = int(sys.argv[2])
    budget = Budget() if size == 1 else Budget(2, 2, 2, 2)
    owner = Worker(Path(sys.argv[1]), {"gate": gated, "quick": quick}, budget=budget)
    if owner.run_once() is None:
        raise SystemExit("expected one admitted task")
