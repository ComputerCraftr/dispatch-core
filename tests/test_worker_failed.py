# SPDX-License-Identifier: BSD-3-Clause
"""Retired failure is fenced; uncertainty retains the reservation."""

import base64
import json
import multiprocessing
import tempfile
import unittest
from dataclasses import asdict, replace
from pathlib import Path

from dispatch_core import database, scratch
from dispatch_core.worker import MAX_INPUT, Claim, RetiredFailure, Worker


def retired_owner(root: Path) -> None:
    def interrupted(_payload: bytes, claim: Claim) -> bytes:
        directory, record = scratch.create(root, claim, Path.cwd())
        scratch.retire(root, claim, directory, record)
        (root / "claim").write_text(json.dumps(asdict(claim)))
        raise TimeoutError

    try:
        Worker(root, {"old": interrupted}).run_once()
    except TimeoutError:
        return
    raise AssertionError("expected interrupted callback")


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

    def test_dead_timeout_requires_generation_retirement_and_external_proof(
        self,
    ) -> None:
        worker = Worker(self.root, {"old": lambda p, _c: p})
        worker.enqueue("first", "old", b"first")
        worker.enqueue("second", "old", b"second")
        owner = multiprocessing.get_context("spawn").Process(
            target=retired_owner, args=(self.root,)
        )
        owner.start()
        owner.join(15)
        self.assertEqual(owner.exitcode, 0)
        claim = Claim(**json.loads((self.root / "claim").read_bytes()))
        receipt = self.root / "scratch-records" / (claim.nonce + ".retired")
        digest = receipt.read_text().strip()
        for candidate, proof, verified in (
            (replace(claim, epoch=claim.epoch + 1), digest, True),
            (claim, "0" * 64, True),
            (claim, digest, False),
        ):
            with self.assertRaises(ValueError):
                worker.reconcile_timeout(
                    candidate,
                    retirement_digest=proof,
                    verify_timeout=(lambda _: True) if verified else (lambda _: False),
                )
            self.assertIsNone(worker.run_once())
        worker.reconcile_timeout(
            claim,
            retirement_digest=digest,
            verify_timeout=lambda actual: actual == claim,
        )
        phase, payload = worker.result("first")
        self.assertEqual(phase, "failed")
        self.assertEqual(json.loads(payload or b"")["category"], "execution_timeout")
        with self.assertRaisesRegex(ValueError, "stale"):
            worker.reconcile_timeout(
                claim, retirement_digest=digest, verify_timeout=lambda _: True
            )
        worker.run_once()
        self.assertEqual(worker.result("second"), ("qualified", b"second"))
