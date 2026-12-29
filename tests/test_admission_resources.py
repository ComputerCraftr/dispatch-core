# SPDX-License-Identifier: BSD-3-Clause
"""Generic admission resource and lock identity controls."""

import tempfile
import time
import unittest
from pathlib import Path

from dispatch_core.host_lease import resources, scheduler_lock, scheduler_values


class AdmissionTests(unittest.TestCase):
    def test_first_transaction_rejects_replaced_lock_before_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(
                scheduler_lock.SchedulerError, "identity changed"
            ):
                with scheduler_lock.transaction(root, time.monotonic() + 1):
                    (root / "admission.lock").rename(root / "old.lock")
                    with self.assertRaisesRegex(
                        scheduler_lock.SchedulerError, "identity changed"
                    ):
                        with scheduler_lock.transaction(root, time.monotonic() + 1):
                            self.fail("replacement lock was admitted")

    def test_nested_resource_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            first = resources.resources([f"target:{root / 'build'}"])
            second = resources.resources([f"cache:{root / 'build' / 'sub'}"])
            self.assertTrue(resources.resources_conflict(first, second))
            self.assertFalse(resources.resources_conflict(first, ["daemon:worker"]))
            self.assertTrue(
                resources.resources_conflict(["daemon:worker"], ["daemon:worker"])
            )
            with self.assertRaises(ValueError):
                resources.resources(["target:relative"])
            with self.assertRaises(scheduler_lock.SchedulerError):
                resources.stored_resources(["target:relative"])

    def test_scalar_validation(self) -> None:
        self.assertEqual(scheduler_values.integer(4), 4)
        with self.assertRaises(ValueError):
            scheduler_values.integer(True)
        with self.assertRaises(ValueError):
            scheduler_values.duration(float("nan"), maximum=1)
