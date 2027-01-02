# SPDX-License-Identifier: BSD-3-Clause
"""Stage predecessor recovery never advances the registration."""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from dispatch_core import (
    database,
    derived_enrollment,
    renewal,
    routing,
    sender,
    setup,
    stage_recovery,
    transport,
    workloads,
)


class RecoveryTests(unittest.TestCase):
    def save(self, name: str, data: object) -> Path:
        path = self.root / name
        setup.publish_file(path, routing.encode(data), 0o600)
        return path

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.db = self.root / "journal"
        self.peer = "a" * 64
        self.key = bytes(32)
        self.lane = "example-stage-v1"
        self.config = self.save(
            "config", dict(local_pin=self.peer, server_name="example")
        )
        self.report = dict(
            peer=self.peer,
            release="b" * 64,
            runtime="c" * 64,
            project="d" * 64,
            package="e" * 64,
        )
        caps = dict(cpu=1, disk=512, memory=1024, timeout=60)
        selection = routing.encode(dict(role="stage", paths=["proofs"], caps=caps))
        self.old: dict[str, Any] = dict(
            schema="dispatch-workload-v1",
            lane=self.lane,
            revision=1,
            capability="candidate-stage-v1",
            attachment="sha256-bytes-v1",
            inputs=dict(
                origin="example", anchor="a" * 40, selection=selection.decode()
            ),
            caps=caps,
            priority=5,
            exclusive=[],
            producer="1" * 64,
            executor="2" * 64,
        )
        _, templates = derived_enrollment.stage_templates("DISPATCH_PARAMETERS_FILE")
        self.contract = self.old | dict(
            revision=2,
            producer="3" * 64,
            executor=workloads.capability_fingerprint(
                templates,
                self.report["project"],
                self.report["runtime"],
                {"argv": "e" * 64, "validator": "e" * 64},
            ),
        )
        self.retained = self.save(
            "retained",
            dict(
                previous=str(self.save("first", self.old)),
                binding=workloads.fingerprint(self.old),
                report=self.report,
            ),
        )
        self.binding = workloads.fingerprint(self.contract)
        previous = self.save("previous", self.contract)
        producer = dict(contract=str(previous), contract_sha256=self.binding)
        self.active = self.save("active", producer)
        upcoming = self.contract | dict(revision=3)
        del upcoming["executor"]
        policy = dict(
            peer=self.peer,
            previous_package=self.report["package"],
            package="4" * 64,
            release="5" * 64,
            contract=upcoming,
            templates={},
        )
        authority = self.save(
            "authority",
            dict(
                policy=policy,
                previous=str(previous),
                producer=str(self.save("producer", producer)),
                active=str(self.active),
            ),
        )
        renewal_record = (
            self.peer,
            self.lane,
            2,
            self.binding,
            workloads.fingerprint(self.report),
        )
        with database.transaction(self.db) as db:
            db.execute(
                "CREATE TABLE registrations(peer,lane,revision,binding,measurement)"
            )
            db.execute("INSERT INTO registrations VALUES (?,?,?,?,?)", renewal_record)
        with patch.object(
            workloads, "installed_digest", return_value=policy["release"]
        ):
            self.handler = renewal.handler(
                self.db, self.peer, self.key, self.lane, authority
            )

        mock_connection = patch.object(
            sender,
            "connection",
            return_value=("local", 1, None, "test", self.key),
        )
        mock_connection.start()
        self.addCleanup(mock_connection.stop)

    def recover(self) -> dict[str, Any]:
        return stage_recovery.recover(self.config, self.retained)

    def transmit(self, *args: Any, **kwargs: Any) -> bytes:
        return self.handler(args[4])

    def test_exact_snapshot_and_nonce_replay(self) -> None:

        with patch.object(transport, "transmit", side_effect=self.transmit) as send:
            self.assertEqual(self.recover(), self.contract)
            prior = self.handler(send.call_args.args[4])
            self.assertEqual(set(json.loads(prior[32:])), {"producer", "binding"})
        with (
            patch.object(transport, "transmit", return_value=prior),
            self.assertRaisesRegex(ValueError, "unverified"),
        ):
            self.recover()
        with database.transaction(self.db) as db:
            self.assertEqual(
                db.execute("SELECT revision,binding FROM registrations").fetchall(),
                [(2, self.binding)],
            )

    def test_command_only_outputs_preserved_contract(self) -> None:
        buf = io.BytesIO()
        output = io.TextIOWrapper(buf)
        before = {
            f.name: f.read_bytes() for f in self.root.iterdir() if f.name != "journal"
        }
        argv = [
            "stage_recovery",
            "--config",
            str(self.config),
            "--retained",
            str(self.retained),
        ]
        with (
            patch.object(sys, "argv", argv),
            patch.object(sys, "stdout", output),
            patch.object(transport, "transmit", side_effect=self.transmit),
        ):
            stage_recovery.main()
        self.assertEqual(buf.getvalue(), routing.encode(self.contract) + b"\n")
        self.assertEqual(
            before,
            {
                f.name: f.read_bytes()
                for f in self.root.iterdir()
                if f.name != "journal"
            },
        )

    def test_missing_registration_and_wrong_binding(self) -> None:
        with patch.object(transport, "transmit", side_effect=self.transmit):
            self.save(
                "retained", setup.private_json(self.retained) | dict(binding="f" * 64)
            )
            with self.assertRaisesRegex(ValueError, "retained"):
                self.recover()
            self.save(
                "retained",
                setup.private_json(self.retained)
                | dict(binding=workloads.fingerprint(self.old)),
            )
            with database.transaction(self.db) as db:
                db.execute("DELETE FROM registrations")
            with self.assertRaisesRegex(ValueError, "stale"):
                self.recover()

    def test_measurement_and_peer_mismatch(self) -> None:
        for key in self.report:
            with (
                self.subTest(key=key),
                patch.object(
                    transport,
                    "transmit",
                    side_effect=self.transmit,
                ),
            ):
                data = setup.private_json(self.retained)
                self.save("retained", data | dict(report=self.report | {key: "0" * 64}))
                with self.assertRaises(ValueError):
                    self.recover()

    def test_changed_scope_and_skipped_revision(self) -> None:
        for change in (
            dict(priority=6),
            dict(revision=2),
            dict(lane="different-v1"),
            dict(capability="portable-check-v1"),
            dict(attachment="other"),
        ):
            with (
                self.subTest(change=change),
                patch.object(
                    transport,
                    "transmit",
                    side_effect=self.transmit,
                ),
            ):
                altered = self.old | change
                self.save("first", altered)
                self.save(
                    "retained",
                    setup.private_json(self.retained)
                    | dict(binding=workloads.fingerprint(altered)),
                )
                with self.assertRaises(ValueError):
                    self.recover()

    def test_stale_registration_and_changed_producer(self) -> None:
        with patch.object(
            transport,
            "transmit",
            side_effect=self.transmit,
        ):
            with database.transaction(self.db) as db:
                db.execute("UPDATE registrations SET revision=3")
            with self.assertRaisesRegex(ValueError, "stale"):
                self.recover()
            self.save("active", {})
            with self.assertRaisesRegex(ValueError, "authority"):
                self.recover()
