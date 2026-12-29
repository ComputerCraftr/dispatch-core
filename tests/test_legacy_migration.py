# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed controls for optional initial legacy connectivity migration."""

import copy
import hashlib
import hmac
import json
import tempfile
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from typing import Any, cast

from dispatch_core.worker import Worker

from dispatch_core import (
    database,
    legacy_migration,
    poller,
    renewal,
    routing,
    setup,
    workloads,
)


class LegacyMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lane = "source-audit-v1"
        self.peer = "a" * 64
        self.project = "/tmp/example-source"
        prefix = [
            "/old/bin/python",
            "-IB",
            "-m",
            legacy_migration.MODULE,
            "--repo",
            self.project,
            "--origin",
            "https://example.org/p.git",
            "--anchor",
            "a" * 40,
            "--input-env",
            legacy_migration.ENVIRONMENT,
        ]
        self.raw: dict[str, Any] = {
            "argv": [*prefix, "audit"],
            "validator": [*prefix, "validate", "{output}"],
            "cwd": self.project,
            "timeout": 40,
            "priority": 7,
            "resources": {"cpu": 1, "memory": 128, "disk": 256, "exclusive": []},
        }
        self.binding = workloads.fingerprint([self.lane, self.raw])
        self.report: dict[str, Any] = {
            "peer": self.peer,
            "release": "b" * 64,
            "package": "c" * 64,
            "runtime": "d" * 64,
            "project": hashlib.sha256(self.project.encode()).hexdigest(),
            "legacy": self.raw,
            "registered_lane": "prior-v1",
            "registered_binding": "e" * 64,
            "registered_project": "9" * 64,
        }
        _, inputs, templates = legacy_migration.inspect(
            self.lane, self.raw, self.binding
        )
        executor = workloads.capability_fingerprint(
            templates,
            self.report["project"],
            self.report["runtime"],
            {k: self.report["package"] for k in templates},
        )
        self.contract: dict[str, Any] = {
            "schema": "dispatch-workload-v1",
            "lane": self.lane,
            "revision": 1,
            "capability": "source-audit-v1",
            "inputs": inputs,
            "caps": {"cpu": 1, "memory": 128, "disk": 256, "timeout": 40},
            "priority": 7,
            "exclusive": [],
            "producer": "f" * 64,
            "executor": executor,
        }
        self.policy: dict[str, Any] = {
            "schema": "dispatch-legacy-source-migration-v1",
            "peer": self.peer,
            "old_binding": self.binding,
            "registered_lane": "prior-v1",
            "registered_revision": 3,
            "release": self.report["release"],
            "package": self.report["package"],
            "old_producer_sha256": "8" * 64,
            "contract": {
                k: v
                for k, v in self.contract.items()
                if k not in ("priority", "exclusive", "executor")
            },
        }
        previous = {
            k: self.report[k] for k in ("peer", "release", "runtime", "package")
        }
        previous["project"] = self.report["registered_project"]
        self.row = (self.peer, "prior-v1", 3, "e" * 64, workloads.fingerprint(previous))

    def test_exact_binding_and_registration(self) -> None:
        self.assertEqual(
            legacy_migration.verify(
                self.lane, self.raw, self.report, self.policy, self.row, self.peer
            ),
            self.contract,
        )
        for i in (0, 1, 2, 3, 4):
            bad = list(self.row)
            bad[i] = "0" * 64
            with self.subTest(i=i), self.assertRaises(ValueError):
                legacy_migration.verify(
                    self.lane, self.raw, self.report, self.policy, tuple(bad), self.peer
                )
        for field in ("peer", "release", "package", "runtime", "project"):
            report = self.report | {field: "0" * 64}
            with self.subTest(field=field), self.assertRaises(ValueError):
                legacy_migration.verify(
                    self.lane, self.raw, report, self.policy, self.row, self.peer
                )

    def test_command_and_policy_changes_are_rejected_even_if_rebound(self) -> None:
        for field, value in (
            ("argv", ["/bin/sh", "-c", "true"]),
            ("validator", ["/bin/sh"]),
            ("cwd", "/different"),
            ("timeout", 41),
        ):
            raw = copy.deepcopy(self.raw)
            raw[field] = value
            policy = self.policy | {
                "old_binding": workloads.fingerprint([self.lane, raw])
            }
            report = self.report | {"legacy": raw}
            with self.subTest(field=field), self.assertRaises(ValueError):
                legacy_migration.verify(
                    self.lane, raw, report, policy, self.row, self.peer
                )
        changed = copy.deepcopy(self.raw)
        changed["argv"][7] = "https://different.example/p.git"
        changed["validator"][7] = "https://different.example/p.git"
        with self.assertRaisesRegex(ValueError, "operating policy"):
            legacy_migration.verify(
                self.lane,
                changed,
                self.report | {"legacy": changed},
                self.policy
                | {"old_binding": workloads.fingerprint([self.lane, changed])},
                self.row,
                self.peer,
            )
        with self.assertRaises(ValueError):
            legacy_migration.verify(
                self.lane,
                self.raw,
                self.report | {"registered_project": "0" * 64},
                self.policy,
                self.row,
                self.peer,
            )
        for field, value in (
            ("source_mode", "verified-history"),
            ("attachment", "sha256-bytes-v1"),
            ("revision", 2),
        ):
            contract = self.policy["contract"] | {field: value}
            with self.subTest(field=field), self.assertRaises(ValueError):
                legacy_migration.verify(
                    self.lane,
                    self.raw,
                    self.report,
                    self.policy | {"contract": contract},
                    self.row,
                    self.peer,
                )

    def test_challenge_requires_registered_installation_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            journal = root / "journal.sqlite"
            authority, previous, producer, active = (
                root / n
                for n in (
                    "authority.json",
                    "previous.json",
                    "producer.json",
                    "active.json",
                )
            )
            old = {
                "schema": "dispatch-kind-v1",
                "lane": self.lane,
                "binding": self.binding,
                "caps": self.contract["caps"],
                "executable_sha256": "f" * 64,
                "project": "/source",
                "source_argv": [
                    "/python",
                    "-IB",
                    "-m",
                    legacy_migration.MODULE,
                    "--repo",
                    "/source",
                    "--origin",
                    self.contract["inputs"]["origin"],
                    "--anchor",
                    self.contract["inputs"]["anchor"],
                ],
            }
            changed = copy.deepcopy(old)
            changed["source_argv"][7] = "https://different.example/p.git"
            with self.assertRaisesRegex(ValueError, "unsupported legacy producer"):
                legacy_migration.inspect_producer(
                    changed,
                    self.lane,
                    self.binding,
                    workloads.fingerprint(changed),
                    self.policy["contract"],
                )
            policy = self.policy | {"old_producer_sha256": workloads.fingerprint(old)}
            fresh = {"contract_sha256": workloads.fingerprint(self.contract)}
            for path, payload in (
                (previous, old),
                (producer, {"contract": str(root / "placeholder.json")}),
                (active, old),
                (
                    authority,
                    {
                        "previous": str(previous),
                        "producer": str(producer),
                        "active": str(active),
                        "policy": policy,
                    },
                ),
            ):
                setup.publish_file(path, routing.encode(payload), 0o600)
            with database.transaction(journal) as db:
                db.execute(
                    "CREATE TABLE registrations(peer TEXT,lane TEXT,revision INTEGER,binding TEXT,measurement TEXT,PRIMARY KEY(peer,lane))"
                )
                db.execute("INSERT INTO registrations VALUES(?,?,?,?,?)", self.row)
            with patch.object(
                workloads, "installed_digest", return_value=self.report["release"]
            ):
                handler = renewal.handler(
                    journal, self.peer, b"key", self.lane, authority
                )

            def packet() -> bytes:
                hello = renewal.HELLO + routing.encode(
                    {"lane": self.lane, "nonce": "1" * 64}
                )
                response = handler(hello)
                self.assertEqual(
                    response[:32], hmac.digest(b"key", hello + response[32:], "sha256")
                )
                nonce = json.loads(response[32:])["nonce"]
                return renewal.REGISTER + routing.encode(
                    {"lane": self.lane, "nonce": nonce, "report": self.report}
                )

            with patch.object(renewal, "_materialize", return_value=fresh):
                first = packet()
                handler(first)
                with self.assertRaises(ValueError):
                    handler(first)
                handler(packet())
                self.assertEqual(setup.private_json(active), fresh)
                setup.publish_file(active, routing.encode({"changed": True}), 0o600)
                with self.assertRaisesRegex(ValueError, "producer changed"):
                    handler(packet())
                self.assertEqual(setup.private_json(active), {"changed": True})
                with database.transaction(journal) as db:
                    db.execute("DELETE FROM registrations WHERE lane=?", ("prior-v1",))
                with self.assertRaisesRegex(ValueError, "prior installation"):
                    handler(packet())

    def test_ordinary_renewal_keeps_original_report_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            old = {"lane": self.lane, "revision": 1}
            contract = root / "old.json"
            worker = root / "worker.json"
            config = root / "config.json"
            setup.publish_file(contract, routing.encode(old), 0o600)
            local = {
                "contract": str(contract),
                "contract_sha256": workloads.fingerprint(old),
                "capability": "source-audit-v1",
                "project": str(root),
                "runtime": "/old/python",
                "executable_sha256": "f" * 64,
                "argv": ["{runtime}", "-IB", "-m", "verified_tooling.example"],
                "validator": [],
            }
            setup.publish_file(
                worker, routing.encode({"targets": {self.lane: local}}), 0o600
            )
            setup.publish_file(
                config,
                routing.encode(
                    {
                        "lanes": [self.lane],
                        "local_pin": self.peer,
                        "worker_config": str(worker),
                    }
                ),
                0o600,
            )
            with (
                patch.object(workloads, "installed_digest", return_value="f" * 64),
                patch.object(
                    renewal, "_exchange", side_effect=RuntimeError("stop")
                ) as exchange,
                self.assertRaisesRegex(RuntimeError, "stop"),
            ):
                renewal.renew(config, self.lane)
            self.assertEqual(
                set(exchange.call_args.args[2]),
                {"peer", "release", "project", "runtime", "package"},
            )

    def test_worker_activation_and_retry_without_legacy_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            project = root / "project"
            project.mkdir()
            contract_dir = root / "contracts"
            contract_dir.mkdir(mode=0o700)
            raw = copy.deepcopy(self.raw)
            raw["cwd"] = str(project)
            raw["argv"][5] = str(project)
            raw["validator"][5] = str(project)
            binding = workloads.fingerprint([self.lane, raw])
            registered = {
                "contract_sha256": "e" * 64,
                "runtime": sys.executable,
                "project": str(project),
                "argv": ["{runtime}", "-IB", "-m", "verified_tooling.example"],
                "validator": ["{runtime}", "-IB", "-m", "verified_tooling.example"],
            }
            worker = root / "worker.json"
            config = root / "config.json"
            setup.publish_file(
                worker,
                routing.encode({"targets": {self.lane: raw, "prior-v1": registered}}),
                0o600,
            )
            setup.publish_file(
                config,
                routing.encode(
                    {
                        "lanes": [self.lane],
                        "local_pin": self.peer,
                        "worker_config": str(worker),
                        "legacy_contract_dir": str(contract_dir),
                        "legacy_registration_lanes": {self.lane: "prior-v1"},
                    }
                ),
                0o600,
            )

            def exchange(
                _config: Path, _lane: str, report: dict[str, Any]
            ) -> dict[str, Any]:
                self.assertEqual(report["registered_lane"], "prior-v1")
                self.assertEqual(
                    report["registered_project"],
                    hashlib.sha256(str(project).encode()).hexdigest(),
                )
                return legacy_migration.derive_contract(
                    self.lane, raw, binding, report, self.policy["contract"]
                )

            def installed(name: str) -> str:
                return ("b" if name == "dispatch_core" else "c") * 64

            with (
                patch.object(workloads, "resolve"),
                patch.object(workloads, "installed_digest", side_effect=installed),
                patch.object(renewal, "_exchange", side_effect=exchange) as send,
            ):
                renewal.migrate_legacy(config, self.lane, binding)
                updated = cast(
                    dict[str, dict[str, Any]], setup.private_json(worker)["targets"]
                )[self.lane]
                self.assertIn("contract_sha256", updated)
                self.assertEqual(
                    setup.private_json(Path(updated["contract"]))["lane"], self.lane
                )
                renewal.migrate_legacy(config, self.lane, binding)
                self.assertEqual(send.call_count, 1)

    def test_legacy_drain_blocks_pending_and_other_lane_remains_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / "worker.json"
            setup.publish_file(
                config,
                routing.encode({"root": str(root), "targets": {self.lane: self.raw}}),
                0o600,
            )
            other = "1" * 64
            worker = Worker(
                root, {self.binding: lambda _p, _c: b"ok", other: lambda _p, _c: b"ok"}
            )
            worker.enqueue("other", other, b"x")
            poller.require_drained_lane(config, self.lane, legacy_binding=self.binding)
            with self.assertRaises(ValueError):
                poller.require_drained_lane(config, self.lane)
            worker.enqueue("selected", self.binding, b"x")
            with self.assertRaisesRegex(ValueError, "not drained"):
                poller.require_drained_lane(
                    config, self.lane, legacy_binding=self.binding
                )

    def test_manual_entrypoint_requires_operator_approval_and_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            settings = poller.Settings(
                root / "worker.json", root, (self.lane,), 1, 1.0, 1.0, "0" * 64
            )
            cfg = root / "poller.json"
            setup.publish_file(
                cfg,
                routing.encode({"legacy_migrate_lanes": {self.lane: self.binding}}),
                0o600,
            )
            with (
                patch.object(poller, "read_settings", return_value=settings),
                patch.object(poller, "pending", return_value=[]),
                patch.object(poller, "require_drained_lane") as drained,
                patch.object(renewal, "migrate_legacy") as migrate,
            ):
                poller.migrate_lane(cfg, self.lane)
                drained.assert_called_once_with(
                    settings.worker_config, self.lane, legacy_binding=self.binding
                )
                migrate.assert_called_once_with(cfg, self.lane, self.binding)
