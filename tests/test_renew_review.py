# SPDX-License-Identifier: BSD-3-Clause
"""Same-install review challenge and immutable worker scope."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dispatch_core import ceiling, database, renewal, routing, setup, workloads


class ReviewedPinTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.authority = root / "lane.json"
        self.lane = "suite-v1"
        self.peer = "1" * 64
        self.policy = dict(
            peer=self.peer,
            release="2" * 64,
            package="3" * 64,
            previous_package="4" * 64,
            templates={},
            contract={"lane": self.lane},
        )
        self.old = dict(
            lane=self.lane,
            capability="portable-check-v1",
            revision=4,
            executor="a" * 64,
            priority=0,
            caps={"cpu": 1},
            exclusive=[],
            schema="dispatch-workload-v1",
            inputs={
                "origin": "origin",
                "anchor": "anchor",
                "selection": json.dumps(
                    dict(
                        driver="unittest",
                        inventory_mode="source-v2",
                        approved_pin="b" * 40,
                    )
                ),
            },
        )
        previous = root / "old.json"
        producer = root / "producer.json"
        binding = workloads.fingerprint(self.old)
        self.review = root / (binding + ".review")
        self.record = dict(reviewed_pin="c" * 40, producer=str(producer))
        active = root / "active.json"
        for path, data in (
            (self.authority, dict(policy=self.policy, active=str(active))),
            (active, dict(contract=str(previous), contract_sha256=binding)),
            (previous, self.old),
            (producer, dict(contract=str(previous), contract_sha256=binding)),
        ):
            setup.publish_file(path, routing.encode(data), 0o600)
        with patch.object(
            workloads, "installed_digest", return_value=self.policy["release"]
        ):
            self.serve = renewal.handler(
                root / "db", self.peer, b"key", self.lane, self.authority
            )
        self.hello = renewal.HELLO + routing.encode(
            dict(lane=self.lane, nonce="8" * 64, binding=binding)
        )

    def register(self) -> bytes:
        nonce = json.loads(self.serve(self.hello)[32:])["nonce"]
        return renewal.REGISTER + routing.encode(
            dict(lane=self.lane, nonce=nonce, report={})
        )

    def test_missing_changed_and_replayed_review(self) -> None:
        self.assertIsNone(json.loads(self.serve(self.hello)[32:])["review"])
        setup.publish_file(self.review, routing.encode(self.record), 0o600)
        packet = self.register()
        setup.publish_file(
            self.review, routing.encode(self.record | {"reviewed_pin": "d" * 40}), 0o600
        )
        with self.assertRaisesRegex(ValueError, "withdrawn"):
            self.serve(packet)
        with self.assertRaisesRegex(ValueError, "stale"):
            self.serve(packet)

    def test_response_cannot_change_executor_or_skip_generation(self) -> None:
        self.assertTrue(ceiling.eligible(self.old))
        self.assertFalse(ceiling.changed(self.old, {}))
        new = workloads.release_contract(self.old, self.record)
        self.assertTrue(ceiling.changed(self.old, new))
        for edit in ({"revision": 6}, {"executor": "7" * 64}, {"caps": {"cpu": 8}}):
            with self.assertRaises(ValueError):
                ceiling.changed(self.old, new | edit)

    def test_no_runtime_upgrade_required_for_signed_review_probe(self) -> None:
        import sys

        root = self.authority.parent
        config = root / "intake.json"
        worker = root / "worker.json"
        producer = setup.private_json(root / "producer.json")
        target = producer | dict(
            runtime=sys.executable,
            project=str(root),
            argv=["{runtime}", "-IB", "-m", "example.run"],
            validator=[],
            executable_sha256="e" * 64,
            capability="portable-check-v1",
        )
        data = {"targets": {self.lane: target}}
        setup.publish_file(worker, routing.encode(data), 0o600)
        setup.publish_file(
            config,
            routing.encode(
                dict(
                    server_name="localhost",
                    worker_config=str(worker),
                    lanes=[self.lane],
                    local_pin=self.peer,
                )
            ),
            0o600,
        )

        def transmit(*args: object, framed: bool) -> bytes:
            packet = args[4]
            assert isinstance(packet, bytes) and framed
            return self.serve(packet)

        with (
            patch.object(workloads, "installed_digest", return_value="2" * 64),
            patch(
                "dispatch_core.sender.connection",
                return_value=("localhost", 1, None, "pin", b"key"),
            ),
            patch(
                "dispatch_core.transport.transmit",
                side_effect=transmit,
            ),
        ):
            renewal.renew(config, self.lane, refresh=True)
            self.assertEqual(setup.private_json(worker), data)

            setup.publish_file(self.review, routing.encode(self.record), 0o600)
            accepted = workloads.release_contract(self.old, self.record)
            with (
                patch.object(
                    workloads,
                    "verify_renewal",
                    return_value=accepted,
                ) as check,
                patch.object(workloads, "resolve"),
            ):
                with self.assertRaisesRegex(ValueError, "predecessor measurement"):
                    renewal.renew(config, self.lane, refresh=True)
                self.assertEqual(
                    check.call_args.args[1]["previous_release"], self.policy["release"]
                )
            self.assertEqual(setup.private_json(worker), data)

            measurement = workloads.fingerprint(check.call_args.args[2])
            with database.transaction(root / "db") as db:
                db.execute(
                    "CREATE TABLE registrations(peer TEXT,lane TEXT,revision INTEGER,binding TEXT,measurement TEXT,PRIMARY KEY(peer,lane))"
                )
                db.execute(
                    "INSERT INTO registrations VALUES(?,?,?,?,?)",
                    (
                        self.peer,
                        self.lane,
                        4,
                        workloads.fingerprint(self.old),
                        measurement,
                    ),
                )
            with (
                patch.object(workloads, "verify_renewal", return_value=accepted),
                patch.object(workloads, "portable_scope"),
                patch.object(workloads, "resolve"),
            ):
                renewal.renew(config, self.lane, refresh=True)
                updated = setup.private_json(worker)
                self.assertNotEqual(updated, data)
                renewal.renew(config, self.lane, refresh=True)
                self.assertEqual(updated, setup.private_json(worker))
            with database.transaction(root / "db") as db:
                self.assertEqual(
                    db.execute("SELECT revision,binding FROM registrations").fetchall(),
                    [(5, workloads.fingerprint(accepted))],
                )
