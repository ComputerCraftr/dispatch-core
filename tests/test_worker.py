# SPDX-License-Identifier: BSD-3-Clause
"""Real-process FIFO, fail-closed recovery, and callback fencing."""

from __future__ import annotations

import multiprocessing
import os
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any

from dispatch_core.worker import Claim, Worker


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


def child(root: str, results: Any) -> None:
    worker = Worker(Path(root), {"gate": gated, "quick": quick})
    started = worker.start_once()
    assert started is not None
    claim, thread = started
    results.put(claim)
    thread.join()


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

    def process(self) -> tuple[Any, Any]:
        context = multiprocessing.get_context("spawn")
        results = context.Queue()
        process = context.Process(target=child, args=(str(self.root), results))
        process.start()

        def stop() -> None:
            if process.is_alive():
                process.kill()
                process.join(10)

        self.addCleanup(stop)
        self.addCleanup(results.close)
        return process, results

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
        proc, out = self.process()
        claim = out.get(timeout=10)
        self.wait(self.root / "ready")
        self.assertEqual(claim.task, "first")
        self.assertIsNone(self.worker.start_once())
        (self.root / "release").touch()
        proc.join(10)
        self.assertEqual(proc.exitcode, 0)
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
        proc, out = self.process()
        old = out.get(timeout=10)
        self.wait(self.root / "ready")
        restarted = Worker(self.root, {"gate": gated, "quick": quick})
        self.assertIsNone(restarted.start_once())
        with self.assertRaises(ValueError):
            restarted.retry(old, verify_retired=lambda _: True)
        proc.kill()
        proc.join(10)
        self.assertIsNone(restarted.start_once())
        with self.assertRaises(ValueError):
            restarted.retry(old, verify_retired=lambda _: False)
        restarted.retry(old, verify_retired=lambda _: True)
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
