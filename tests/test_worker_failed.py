# SPDX-License-Identifier: BSD-3-Clause
"""Retired failure is fenced; uncertainty retains the reservation."""

import base64
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from dispatch_core import database
from dispatch_core.worker import MAX_INPUT, Claim, RetiredFailure, Worker


class FailedWorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_verified_failure_is_durable_and_releases_capacity(self) -> None:
        def callback(_payload: bytes, _claim: Claim) -> bytes:
            raise RetiredFailure("target_nonzero", b"diagnostic\x00bytes")

        worker = Worker(self.root, {"fail": callback, "ok": lambda _p, _c: b"ok"})
        worker.enqueue("a", "fail", b"")
        worker.enqueue("b", "ok", b"")
        worker.run_once()
        phase, payload = worker.result("a")
        self.assertEqual(phase, "failed")
        self.assertIsNotNone(payload)
        receipt = json.loads(payload or b"")
        self.assertEqual(receipt["schema"], "dispatch-failure-v1")
        self.assertEqual(receipt["category"], "target_nonzero")
        self.assertEqual(
            base64.b64decode(receipt["output_base64"]), b"diagnostic\x00bytes"
        )
        self.assertEqual(
            Worker(self.root, {"fail": callback, "ok": lambda _p, _c: b"ok"}).result(
                "a"
            ),
            (phase, payload),
        )
        worker.run_once()
        self.assertEqual(worker.result("b"), ("qualified", b"ok"))

    def test_unknown_failure_keeps_claim_and_stale_failure_rejected(self) -> None:
        def callback(_payload: bytes, _claim: Claim) -> bytes:
            raise RuntimeError("unverified")

        worker = Worker(self.root, {"fail": callback})
        worker.enqueue("a", "fail", b"")
        with self.assertRaises(RuntimeError):
            worker.run_once()
        self.assertEqual(worker.result("a"), ("running", None))
        self.assertIsNone(worker.run_once())
        with database.transaction(self.root / "dispatch.sqlite") as db:
            row = db.execute(
                "SELECT epoch,nonce,pid,owner_start,owner_boot FROM worker_jobs WHERE id='a'"
            ).fetchone()
        claim = Claim("a", *row)
        with self.assertRaisesRegex(ValueError, "stale claim"):
            worker.fail_retired(
                replace(claim, nonce="stale"), RetiredFailure("target_nonzero", b"")
            )
        self.assertEqual(worker.result("a"), ("running", None))

    def test_failure_evidence_bounds(self) -> None:
        for category, output in (("Invalid", b""), ("x", b"x" * (MAX_INPUT + 1))):
            with self.assertRaises(ValueError):
                RetiredFailure(category, output)
