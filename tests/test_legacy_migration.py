# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed controls for optional initial legacy connectivity migration."""

import copy
import hashlib
import hmac
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
import venv
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

from dispatch_core import (
    database,
    legacy_migration,
    poller,
    renewal,
    routing,
    setup,
    workloads,
)
from dispatch_core.worker import Worker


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

    def test_legacy_separate_path_renewal_preserves_exact_template(self) -> None:
        raw = dict(self.raw, cwd="/tmp/other-working-directory")
        binding = workloads.fingerprint([self.lane, raw])
        _, _, templates = legacy_migration.inspect(self.lane, raw, binding)
        old = dict(self.contract)
        old["executor"] = workloads.capability_fingerprint(
            templates,
            self.report["project"],
            self.report["runtime"],
            {k: self.report["package"] for k in templates},
        )
        fresh = dict(old)
        fresh.pop("executor")
        fresh["revision"] = 2
        policy: dict[str, Any] = {
            "peer": self.peer,
            "previous_package": self.report["package"],
            "package": "1" * 64,
            "release": self.report["release"],
            "templates": templates,
            "contract": fresh,
        }
        report = {k: self.report[k] for k in ("peer", "release", "project", "runtime")}
        report["package"] = policy["package"]
        renewed = workloads.verify_renewal(old, policy, report, self.peer)
        self.assertEqual(renewed["lane"], self.lane)
        self.assertEqual(renewed["inputs"], self.contract["inputs"])
        for field, value in (("--repo", "/other"), ("--anchor", "tampered")):
            altered = copy.deepcopy(policy)
            index = altered["templates"]["argv"].index(field) + 1
            altered["templates"]["argv"][index] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                workloads.verify_renewal(old, altered, report, self.peer)

    def test_nonce_renewal_uses_only_fingerprint_bound_legacy_path(self) -> None:
        raw = dict(self.raw, cwd="/tmp/other-working-directory")
        binding = workloads.fingerprint([self.lane, raw])
        _, _, templates = legacy_migration.inspect(self.lane, raw, binding)
        old = dict(self.contract)
        old["executor"] = workloads.capability_fingerprint(
            templates,
            self.report["project"],
            self.report["runtime"],
            {k: self.report["package"] for k in templates},
        )
        fresh = dict(old)
        fresh.pop("executor")
        fresh["revision"] = 2
        policy = {
            "peer": self.peer,
            "previous_package": self.report["package"],
            "package": "1" * 64,
            "release": self.report["release"],
            "templates": "authenticated-legacy-v1",
            "contract": fresh,
        }
        report: dict[str, Any] = {
            k: self.report[k] for k in ("peer", "release", "project", "runtime")
        }
        report["package"] = policy["package"]
        report["templates"] = templates
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            previous, producer, active, authority = (
                root / n
                for n in ("old.json", "producer.json", "active.json", "authority.json")
            )
            source = {"contract_sha256": workloads.fingerprint(old)}
            for path, value in (
                (previous, old),
                (producer, source),
                (active, source),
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
                setup.publish_file(path, routing.encode(value), 0o600)
            with (
                patch.object(
                    workloads, "installed_digest", return_value=policy["release"]
                ),
                patch.object(
                    renewal, "_materialize", return_value={"stage": "renewed"}
                ),
            ):
                serve = renewal.handler(
                    root / "journal.sqlite", self.peer, b"key", self.lane, authority
                )

                def packet(value: dict[str, Any]) -> bytes:
                    challenge = json.loads(
                        serve(
                            renewal.HELLO
                            + routing.encode({"lane": self.lane, "nonce": "9" * 64})
                        )[32:]
                    )["nonce"]
                    return renewal.REGISTER + routing.encode(
                        {"lane": self.lane, "nonce": challenge, "report": value}
                    )

                bad = copy.deepcopy(report)
                bad["templates"]["argv"][5] = "/different"
                with self.assertRaises(ValueError):
                    serve(packet(bad))
                accepted = json.loads(serve(packet(report))[32:])
                self.assertEqual(accepted["revision"], 2)
                self.assertEqual(setup.private_json(active), {"stage": "renewed"})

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
            old: dict[str, Any] = {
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

            def changed_registration(
                *_args: object, **_kwargs: object
            ) -> dict[str, str]:
                with database.transaction(journal) as db:
                    db.execute(
                        "UPDATE registrations SET revision=4 WHERE lane=?",
                        ("prior-v1",),
                    )
                return fresh

            with patch.object(
                renewal, "_materialize", side_effect=changed_registration
            ):
                with self.assertRaisesRegex(ValueError, "registration changed"):
                    handler(packet())
            with database.transaction(journal) as db:
                self.assertIsNone(
                    db.execute(
                        "SELECT * FROM registrations WHERE lane=?", (self.lane,)
                    ).fetchone()
                )
                db.execute(
                    "UPDATE registrations SET revision=3 WHERE lane=?", ("prior-v1",)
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
            old = {
                "lane": self.lane,
                "revision": 1,
                "inputs": {
                    "origin": "origin",
                    "anchor": "anchor",
                    "selection": "selection",
                },
            }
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
            repository = root / "repository"
            repository.mkdir()
            contract_dir = root / "contracts"
            contract_dir.mkdir(mode=0o700)
            raw = copy.deepcopy(self.raw)
            raw["cwd"] = str(project)
            raw["argv"][5] = str(repository)
            raw["validator"][5] = str(repository)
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
                self.assertEqual(updated["project"], str(project))
                self.assertEqual(updated["argv"][5], str(repository))
                self.assertEqual(updated["validator"][5], str(repository))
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

    def _run_isolated_migration(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            environment = root / "venv"
            venv.EnvBuilder(with_pip=False).create(environment)
            python = environment / "bin/python"
            site = Path(
                subprocess.check_output(
                    [
                        str(python),
                        "-IB",
                        "-c",
                        "import sysconfig; print(sysconfig.get_path('purelib'))",
                    ],
                    text=True,
                ).strip()
            )
            source = Path(__file__).resolve().parents[1]
            for package in ("dispatch_core", "verified_tooling"):
                files = (
                    subprocess.check_output(
                        ["git", "ls-files", "-z", "--", "*.py"],
                        cwd=source / package,
                        timeout=10,
                    )
                    .decode()
                    .split("\0")
                )
                for name in files[:-1]:
                    staged_module = site / package / name
                    staged_module.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source / package / name, staged_module)
            for name in ("test_legacy_migration.py", "test_roundtrip.py"):
                shutil.copyfile(source / "tests" / name, site / name)
            env = {
                "PATH": os.environ["PATH"],
                "HOME": str(root),
                "DISPATCH_TEST_INSTALLED_MIGRATION": "1",
            }
            process = subprocess.run(
                [
                    str(python),
                    "-IB",
                    "-m",
                    "unittest",
                    "test_legacy_migration.LegacyMigrationTests.test_installed_mtls_source_migration_and_retry",
                ],
                env=env,
                text=True,
                capture_output=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(process.returncode, 0, process.stdout + process.stderr)

    def test_installed_mtls_source_migration_and_retry(self) -> None:
        if os.environ.get("DISPATCH_TEST_INSTALLED_MIGRATION") != "1":
            self._run_isolated_migration()
            return
        from test_roundtrip import identity

        from dispatch_core import transport

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            project, repository, producer_project, contract_dir = (
                root / name
                for name in (
                    "worker-project",
                    "repository",
                    "producer-project",
                    "contracts",
                )
            )
            for directory in (project, repository, producer_project, contract_dir):
                directory.mkdir(mode=0o700)
            server, client = (
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
            )
            server_cert, server_pin = identity(root, "server", server)
            client_cert, peer = identity(root, "client", client)
            server.verify_mode = ssl.CERT_REQUIRED
            server.load_verify_locations(cafile=client_cert)
            client.load_verify_locations(cafile=server_cert)
            key = os.urandom(32)
            old = copy.deepcopy(self.raw)
            old["cwd"] = str(project)
            old["argv"][5] = old["validator"][5] = str(repository)
            binding = workloads.fingerprint([self.lane, old])
            _, inputs, templates = legacy_migration.inspect(self.lane, old, binding)
            source_template = [
                "{runtime}",
                "-IB",
                "-m",
                legacy_migration.MODULE,
                "--repo",
                "{project}",
                "--origin",
                "{origin}",
                "--anchor",
                "{anchor}",
            ]
            producer_digest = workloads.capability_digest(
                {"source_argv": source_template}, Path(sys.executable), producer_project
            )
            shell = self.policy["contract"] | {
                "inputs": inputs,
                "producer": producer_digest,
            }
            executor = workloads.capability_digest(
                templates, Path(sys.executable), project
            )
            nc_contract = self.contract | {
                "lane": "prior-v1",
                "revision": 3,
                "inputs": inputs,
                "executor": executor,
            }
            nc_path = contract_dir / "nc.json"
            setup.publish_file(nc_path, routing.encode(nc_contract), 0o600)
            runtime_hash = hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
            nc_target = {
                "contract": str(nc_path),
                "contract_sha256": workloads.fingerprint(nc_contract),
                "capability": nc_contract["capability"],
                "project": str(project),
                "runtime": sys.executable,
                "executable_sha256": runtime_hash,
                **templates,
            }
            workloads.resolve("prior-v1", nc_target, producer=False)
            worker, cfg = root / "worker.json", root / "intake.json"
            setup.publish_file(
                worker,
                routing.encode({"targets": {self.lane: old, "prior-v1": nc_target}}),
                0o600,
            )
            setup.publish_file(
                cfg,
                routing.encode(
                    {
                        "lanes": [self.lane],
                        "local_pin": peer,
                        "worker_config": str(worker),
                        "legacy_contract_dir": str(contract_dir),
                        "legacy_registration_lanes": {self.lane: "prior-v1"},
                        "server_name": "server",
                    }
                ),
                0o600,
            )
            legacy_kind = {
                "schema": "dispatch-kind-v1",
                "lane": self.lane,
                "binding": binding,
                "caps": shell["caps"],
                "executable_sha256": runtime_hash,
                "project": str(producer_project),
                "source_argv": [
                    sys.executable,
                    "-IB",
                    "-m",
                    legacy_migration.MODULE,
                    "--repo",
                    str(producer_project),
                    "--origin",
                    inputs["origin"],
                    "--anchor",
                    inputs["anchor"],
                ],
            }
            producer = {
                "contract": str(contract_dir / "producer-placeholder"),
                "contract_sha256": "0" * 64,
                "capability": shell["capability"],
                "project": str(producer_project),
                "runtime": sys.executable,
                "executable_sha256": runtime_hash,
                "source_argv": source_template,
            }
            release, package = (
                workloads.installed_digest("dispatch_core"),
                workloads.installed_digest("verified_tooling"),
            )
            policy = {
                "schema": "dispatch-legacy-source-migration-v1",
                "peer": peer,
                "old_binding": binding,
                "registered_lane": "prior-v1",
                "registered_revision": 3,
                "release": release,
                "package": package,
                "old_producer_sha256": workloads.fingerprint(legacy_kind),
                "contract": shell,
            }
            previous, producer_file, active, authority, journal = (
                root / name
                for name in (
                    "old.json",
                    "producer.json",
                    "active.json",
                    "authority.json",
                    "journal.sqlite",
                )
            )
            for path, data in (
                (previous, legacy_kind),
                (producer_file, producer),
                (active, legacy_kind),
                (
                    authority,
                    {
                        "previous": str(previous),
                        "producer": str(producer_file),
                        "active": str(active),
                        "policy": policy,
                    },
                ),
            ):
                setup.publish_file(path, routing.encode(data), 0o600)
            measurement = {
                "peer": peer,
                "release": release,
                "package": package,
                "runtime": runtime_hash,
                "project": hashlib.sha256(str(project).encode()).hexdigest(),
            }
            with database.transaction(journal) as db:
                db.execute(
                    "CREATE TABLE registrations(peer TEXT,lane TEXT,revision INTEGER,binding TEXT,measurement TEXT,PRIMARY KEY(peer,lane))"
                )
                db.execute(
                    "INSERT INTO registrations VALUES(?,?,?,?,?)",
                    (
                        peer,
                        "prior-v1",
                        3,
                        nc_target["contract_sha256"],
                        workloads.fingerprint(measurement),
                    ),
                )
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                service = transport.Intake(
                    server,
                    listener,
                    {
                        peer: (
                            renewal.handler(journal, peer, key, self.lane, authority),
                        )
                    },
                )
                service.start()
                try:
                    address, port = listener.getsockname()
                    with patch(
                        "dispatch_core.sender.connection",
                        return_value=(address, port, client, server_pin, key),
                    ):
                        renewal.migrate_legacy(cfg, self.lane, binding)
                        renewal.migrate_legacy(cfg, self.lane, binding)
                finally:
                    service.stop()
            target = cast(
                dict[str, dict[str, Any]], setup.private_json(worker)["targets"]
            )[self.lane]
            self.assertEqual(
                target["contract_sha256"], setup.private_json(active)["contract_sha256"]
            )
            resolved = workloads.resolve(self.lane, target, producer=False)
            self.assertEqual(resolved["cwd"], str(project))
            self.assertEqual(resolved["argv"][5], str(repository))
            self.assertEqual(resolved["validator"][5], str(repository))
            workloads.resolve(self.lane, setup.private_json(active), producer=True)
            for field in ("cwd", "repo"):
                changed = copy.deepcopy(old)
                if field == "cwd":
                    changed["cwd"] = str(repository)
                else:
                    changed["argv"][5] = changed["validator"][5] = str(project)
                with (
                    self.subTest(field=field),
                    self.assertRaisesRegex(
                        ValueError, "legacy target binding mismatch"
                    ),
                ):
                    legacy_migration.inspect(self.lane, changed, binding)
            changed_target = copy.deepcopy(target)
            changed_target["argv"][5] = str(project)
            changed_target["validator"][5] = str(project)
            with self.assertRaisesRegex(ValueError, "wrong local capability"):
                workloads.resolve(self.lane, changed_target, producer=False)
            moved = root / "moved-repository"
            repository.rename(moved)
            repository.symlink_to(moved, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "separate source repository"):
                workloads.resolve(self.lane, target, producer=False)
            repository.unlink()
            moved.rename(repository)
            moved_project = root / "moved-project"
            project.rename(moved_project)
            project.symlink_to(moved_project, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "noncanonical project"):
                workloads.resolve(self.lane, target, producer=False)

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
