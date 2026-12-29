# SPDX-License-Identifier: BSD-3-Clause
"""Derived stage authority is limited to an already enrolled installation."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

from dispatch_core import (
    database,
    derived_enrollment,
    renewal,
    routing,
    setup,
    workloads,
)
from verified_tooling.git_support.checkout import git_bytes


class DerivedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = {
            k: v * 64
            for k, v in zip(
                ("peer", "release", "project", "runtime", "package"),
                "abcde",
                strict=True,
            )
        }
        self.old: dict[str, Any] = {
            "schema": "dispatch-workload-v1",
            "lane": "nc-unit-v1",
            "revision": 3,
            "capability": "python-unit-v1",
            "inputs": {
                "origin": "https://github.com/test/nc.git",
                "anchor": "a" * 40,
                "selection": "prior",
            },
            "caps": {"cpu": 2, "memory": 1024, "disk": 2048, "timeout": 180},
            "priority": 5,
            "exclusive": [],
            "producer": "f" * 64,
            "executor": "1" * 64,
        }
        self.row = (
            self.report["peer"],
            self.old["lane"],
            3,
            workloads.fingerprint(self.old),
            workloads.fingerprint(self.report),
        )
        caps = {"cpu": 1, "memory": 512, "disk": 1024, "timeout": 90}
        selection = json.dumps(
            {"role": "stage", "paths": ["proofs"], "caps": caps},
            sort_keys=True,
            separators=(",", ":"),
        )
        self.shell: dict[str, Any] = {
            "schema": "dispatch-workload-v1",
            "lane": "nc-stage-v1",
            "revision": 1,
            "capability": "candidate-stage-v1",
            "inputs": {
                "origin": self.old["inputs"]["origin"],
                "anchor": self.old["inputs"]["anchor"],
                "selection": selection,
            },
            "caps": caps,
            "priority": 5,
            "exclusive": [],
            "attachment": "sha256-bytes-v1",
        }

    def run_derive(
        self,
        old: dict[str, Any] | None = None,
        shell: dict[str, Any] | None = None,
        report: dict[str, Any] | None = None,
        row: tuple[object, ...] | None = None,
    ) -> dict[str, Any]:
        return derived_enrollment.derive(
            old or self.old,
            shell or self.shell,
            report or self.report,
            self.row if row is None else row,
            self.report["peer"],
            "2" * 64,
        )

    def test_approved_stage_and_exact_templates(self) -> None:
        result = self.run_derive()
        self.assertEqual(result["lane"], "nc-stage-v1")
        self.assertEqual(result["producer"], "2" * 64)
        self.assertEqual(
            derived_enrollment.stage_templates("DISPATCH_PARAMETERS_FILE")[1]["argv"][
                -1
            ],
            "run",
        )
        self.assertEqual(
            derived_enrollment.stage_templates("DISPATCH_PARAMETERS_FILE")[1][
                "validator"
            ][-2:],
            ["validate", "{output}"],
        )

    def test_broker_pins_new_lane_and_preserves_old_registration(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            journal = root / "journal.sqlite"
            producer = root / "producer.json"
            authority = root / "authority.json"
            active = root / "stage.json"
            original = {
                "contract_sha256": workloads.fingerprint(self.old),
                "contract": str(root / "old.json"),
                "runtime": "/runtime",
                "project": "/project",
            }
            setup.publish_file(producer, routing.encode(original), 0o600)
            stage_project = root / "private-candidate"
            stage_project.mkdir()
            git_bytes(stage_project, "init", "-q")
            git_bytes(
                stage_project, "remote", "add", "origin", self.old["inputs"]["origin"]
            )
            trusted = {
                "producer": str(producer),
                "previous": str(root / "old.json"),
                "active": str(active),
                "stage_project": str(root / "private-candidate"),
            }
            rule = {
                "schema": "dispatch-derived-stage-v1",
                "registered_lane": self.old["lane"],
                "registered_revision": self.old["revision"],
                "release": self.report["release"],
                "shell": self.shell,
            }
            with database.transaction(journal) as db:
                db.execute(
                    "CREATE TABLE registrations(peer TEXT,lane TEXT,revision INTEGER,binding TEXT,measurement TEXT,PRIMARY KEY(peer,lane))"
                )
                db.execute("INSERT INTO registrations VALUES(?,?,?,?,?)", self.row)
            fresh = {"test": "pinned"}
            with (
                patch.object(workloads, "resolve"),
                patch.object(workloads, "capability_digest", return_value="2" * 64),
                patch.object(renewal, "_materialize", return_value=fresh),
            ):
                for _ in range(2):
                    raw = renewal._accept_stage(
                        journal,
                        self.report["peer"],
                        self.shell["lane"],
                        authority,
                        trusted,
                        self.old,
                        rule,
                        self.report,
                    )
                    self.assertEqual(json.loads(raw)["lane"], self.shell["lane"])
                self.assertEqual(setup.private_json(producer), original)
                self.assertEqual(setup.private_json(active), fresh)
                git_bytes(
                    stage_project,
                    "remote",
                    "set-url",
                    "origin",
                    "https://github.com/test/wrong.git",
                )
                with self.assertRaisesRegex(ValueError, "unexpected source repository"):
                    renewal._accept_stage(
                        journal,
                        self.report["peer"],
                        self.shell["lane"],
                        authority,
                        trusted,
                        self.old,
                        rule,
                        self.report,
                    )
                with database.transaction(journal) as db:
                    rows = db.execute(
                        "SELECT peer,lane,revision,binding,measurement FROM registrations ORDER BY lane"
                    ).fetchall()
                self.assertEqual(len(rows), 2)
                self.assertIn(self.row, rows)
                git_bytes(
                    stage_project,
                    "remote",
                    "set-url",
                    "origin",
                    self.old["inputs"]["origin"],
                )
                bad = self.report | {"runtime": "0" * 64}
                with self.assertRaisesRegex(ValueError, "registration mismatch"):
                    renewal._accept_stage(
                        journal,
                        self.report["peer"],
                        self.shell["lane"],
                        authority,
                        trusted,
                        self.old,
                        rule,
                        bad,
                    )

    def test_existing_nonce_exchange_derives_new_lane(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            journal = root / "journal.sqlite"
            previous = root / "previous.json"
            producer = root / "producer.json"
            authority = root / "authority.json"
            active = root / "stage.json"
            original = {
                "contract_sha256": workloads.fingerprint(self.old),
                "contract": str(previous),
                "runtime": "/runtime",
                "project": "/project",
            }
            rule = {
                "schema": "dispatch-derived-stage-v1",
                "registered_lane": self.old["lane"],
                "registered_revision": self.old["revision"],
                "release": self.report["release"],
                "shell": self.shell,
            }
            for path, payload in (
                (producer, original),
                (
                    authority,
                    {
                        "producer": str(producer),
                        "active": str(active),
                        "stage_project": str(root / "private-candidate"),
                        "policy": rule,
                    },
                ),
            ):
                setup.publish_file(path, routing.encode(payload), 0o600)
            with database.transaction(journal) as db:
                db.execute(
                    "CREATE TABLE registrations(peer TEXT,lane TEXT,revision INTEGER,binding TEXT,measurement TEXT,PRIMARY KEY(peer,lane))"
                )
                db.execute("INSERT INTO registrations VALUES(?,?,?,?,?)", self.row)
            with (
                patch.object(
                    workloads, "installed_digest", return_value=self.report["release"]
                ),
                patch.object(workloads, "resolve"),
                patch("verified_tooling.git_support.source_revision.Repository"),
                patch.object(workloads, "capability_digest", return_value="2" * 64),
                patch.object(renewal, "_materialize", return_value={"stage": "pinned"}),
            ):
                serve = renewal.handler(
                    journal,
                    self.report["peer"],
                    b"test-key",
                    self.shell["lane"],
                    authority,
                )
                hello = renewal.HELLO + routing.encode(
                    {"lane": self.shell["lane"], "nonce": "9" * 64}
                )
                challenge = json.loads(serve(hello)[32:])["nonce"]
                setup.publish_file(previous, routing.encode(self.old), 0o600)
                packet = renewal.REGISTER + routing.encode(
                    {
                        "lane": self.shell["lane"],
                        "nonce": challenge,
                        "report": self.report,
                    }
                )
                reply = serve(packet)
                self.assertEqual(json.loads(reply[32:])["lane"], self.shell["lane"])
                with self.assertRaisesRegex(ValueError, "stale registration"):
                    serve(packet)
                self.assertEqual(setup.private_json(producer), original)
                self.assertEqual(setup.private_json(active), {"stage": "pinned"})

    def test_worker_checks_local_policy_and_preserves_other_targets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            contract_file = root / "old.json"
            worker_file = root / "worker.json"
            config_file = root / "config.json"
            shell_file = root / "shell.json"
            original = {
                "contract": str(contract_file),
                "runtime": sys.executable,
                "project": str(root),
                "contract_sha256": workloads.fingerprint(self.old),
            }
            data = {"targets": {self.old["lane"]: original, "life-v1": {"keep": True}}}
            cfg = {
                "lanes": [self.old["lane"], self.shell["lane"]],
                "worker_config": str(worker_file),
                "local_pin": self.report["peer"],
            }
            for path, payload in (
                (contract_file, self.old),
                (worker_file, data),
                (config_file, cfg),
                (shell_file, self.shell),
            ):
                setup.publish_file(path, routing.encode(payload), 0o600)
            report = {
                "peer": self.report["peer"],
                "release": "b" * 64,
                "project": routing.digest(str(root).encode()),
                "runtime": routing.digest(Path(sys.executable).read_bytes()),
                "package": "e" * 64,
            }
            row = (
                report["peer"],
                self.old["lane"],
                self.old["revision"],
                workloads.fingerprint(self.old),
                workloads.fingerprint(report),
            )
            contract = derived_enrollment.derive(
                self.old, self.shell, report, row, report["peer"], "2" * 64
            )
            with (
                patch.object(workloads, "resolve"),
                patch.object(
                    workloads,
                    "installed_digest",
                    side_effect=lambda name: (
                        "b" * 64 if name == "dispatch_core" else "e" * 64
                    ),
                ),
                patch.object(renewal, "_exchange", return_value=contract),
                patch.object(
                    renewal, "_materialize", return_value={"stage": "verified"}
                ),
            ):
                renewal.enroll_stage(
                    config_file, self.shell["lane"], self.old["lane"], shell_file
                )
            saved = cast(dict[str, Any], setup.private_json(worker_file)["targets"])
            self.assertEqual(saved[self.old["lane"]], original)
            self.assertEqual(saved["life-v1"], {"keep": True})
            self.assertEqual(saved[self.shell["lane"]], {"stage": "verified"})
            setup.publish_file(worker_file, routing.encode(data), 0o600)
            bad = copy.deepcopy(contract)
            bad["inputs"]["anchor"] = "b" * 40
            with (
                patch.object(workloads, "resolve"),
                patch.object(
                    workloads,
                    "installed_digest",
                    side_effect=lambda name: (
                        "b" * 64 if name == "dispatch_core" else "e" * 64
                    ),
                ),
                patch.object(renewal, "_exchange", return_value=bad),
                self.assertRaisesRegex(ValueError, "local approval"),
            ):
                renewal.enroll_stage(
                    config_file, self.shell["lane"], self.old["lane"], shell_file
                )
            self.assertEqual(setup.private_json(worker_file), data)

    def test_approved_base_can_differ_but_caps_cannot_increase(self) -> None:
        shell = copy.deepcopy(self.shell)
        shell["inputs"]["anchor"] = "b" * 40
        self.assertEqual(self.run_derive(shell=shell)["inputs"]["anchor"], "b" * 40)
        caps = {"cpu": 3, "memory": 512, "disk": 1024, "timeout": 90}
        shell["caps"] = caps
        shell["inputs"]["selection"] = json.dumps(
            {"role": "stage", "paths": ["proofs"], "caps": caps},
            sort_keys=True,
            separators=(",", ":"),
        )
        with self.assertRaisesRegex(ValueError, "caps exceed"):
            self.run_derive(shell=shell)

    def test_changed_registration_measurement_and_policy_refused(self) -> None:
        for index in range(5):
            row = list(self.row)
            row[index] = "0" * 64
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.run_derive(row=tuple(row))
        for field, value in (
            ("lane", self.old["lane"]),
            ("revision", 2),
            ("capability", "proof-v1"),
            ("attachment", "other"),
        ):
            shell = copy.deepcopy(self.shell)
            shell[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.run_derive(shell=shell)
        shell = copy.deepcopy(self.shell)
        shell["inputs"]["anchor"] = "not-an-oid"
        with self.assertRaises(ValueError):
            self.run_derive(shell=shell)
        shell = copy.deepcopy(self.shell)
        shell["caps"]["cpu"] = 2
        with self.assertRaises(ValueError):
            self.run_derive(shell=shell)


if __name__ == "__main__":
    unittest.main()
