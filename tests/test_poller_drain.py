# SPDX-License-Identifier: BSD-3-Clause
"""Defensive lane checks under operator-enforced admission shutdown."""

import tempfile
import unittest
from pathlib import Path

from dispatch_core import database, poller, routing, setup, workloads
from dispatch_core.worker import Worker


class PollerDrainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.contract = self.root / "contract.json"
        contract = {"lane": "unit-v1", "revision": 1}
        setup.publish_file(self.contract, routing.encode(contract), 0o600)
        self.binding = workloads.fingerprint(contract)
        self.other = "a" * 64
        self.config = self.root / "worker.json"
        setup.publish_file(
            self.config,
            routing.encode(
                {
                    "schema": "dispatch-config-v1",
                    "root": str(self.root),
                    "budget": {"max_jobs": 1, "cpu": 1, "memory": 1, "disk": 1},
                    "targets": {
                        "unit-v1": {
                            "contract": str(self.contract),
                            "contract_sha256": self.binding,
                        }
                    },
                }
            ),
            0o600,
        )
        self.worker = Worker(
            self.root,
            {
                self.binding: lambda _payload, _claim: b"ok",
                self.other: lambda _payload, _claim: b"ok",
            },
        )

    def test_only_selected_lane_blocks_queued_and_running(self) -> None:
        self.worker.enqueue("other", self.other, b"x")
        poller.require_drained_lane(self.config, "unit-v1")
        self.worker.enqueue("selected", self.binding, b"x")
        with self.assertRaisesRegex(ValueError, "not drained"):
            poller.require_drained_lane(self.config, "unit-v1")
        with database.transaction(self.root / "dispatch.sqlite") as db:
            db.execute("UPDATE work SET phase='running' WHERE id='selected'")
        with self.assertRaisesRegex(ValueError, "not drained"):
            poller.require_drained_lane(self.config, "unit-v1")

    def test_unreleased_terminal_stays_blocked_and_released_passes(self) -> None:
        self.worker.enqueue("selected", self.binding, b"x", routed=True)
        with database.transaction(self.root / "dispatch.sqlite") as db:
            db.execute("UPDATE work SET phase='qualified' WHERE id='selected'")
            db.execute(
                "UPDATE worker_jobs SET route_phase='reporting_terminal' WHERE id='selected'"
            )
        with self.assertRaisesRegex(ValueError, "not drained"):
            poller.require_drained_lane(self.config, "unit-v1")
        with database.transaction(self.root / "dispatch.sqlite") as db:
            db.execute(
                "UPDATE worker_jobs SET route_phase='released' WHERE id='selected'"
            )
        poller.require_drained_lane(self.config, "unit-v1")

    def test_changed_authority_refused(self) -> None:
        setup.publish_file(
            self.contract, routing.encode({"lane": "unit-v1", "revision": 2}), 0o600
        )
        with self.assertRaisesRegex(ValueError, "authority changed"):
            poller.require_drained_lane(self.config, "unit-v1")
