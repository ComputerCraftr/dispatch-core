# SPDX-License-Identifier: BSD-3-Clause
"""Pure renewal authority and measurement controls."""

import copy
import hashlib
import json
import unittest
from typing import Any

from dispatch_core.workloads import contract_inputs, verify_renewal


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class RenewalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.templates: dict[str, list[str]] = {
            "argv": [
                "{runtime}",
                "-IB",
                "-m",
                "example.source",
                "{project}",
                "{origin}",
                "{anchor}",
                "{selection}",
            ],
            "validator": [
                "{runtime}",
                "-IB",
                "-m",
                "example.source",
                "{project}",
                "{origin}",
                "{anchor}",
                "{selection}",
                "{output}",
            ],
        }
        self.report: dict[str, Any] = {
            "peer": "a" * 64,
            "release": "b" * 64,
            "project": "c" * 64,
            "runtime": "d" * 64,
            "package": "e" * 64,
        }
        self.old_package = "f" * 64
        self.old: dict[str, Any] = {
            "schema": "dispatch-workload-v1",
            "lane": "unit",
            "revision": 2,
            "capability": "unit-v1",
            "inputs": {"origin": "origin", "anchor": "anchor", "selection": "old"},
            "caps": {"cpu": 1, "memory": 42, "disk": 42, "timeout": 10},
            "priority": 1,
            "exclusive": [],
            "producer": "1" * 64,
            "executor": self.executor(self.old_package),
        }
        new = copy.deepcopy(self.old)
        del new["executor"]
        new["revision"] = 3
        new["inputs"]["selection"] = "new"
        new["source_mode"] = "verified-history"
        self.policy: dict[str, Any] = {
            "peer": "a" * 64,
            "previous_package": self.old_package,
            "package": "e" * 64,
            "release": "b" * 64,
            "templates": self.templates,
            "contract": new,
        }

    def executor(self, package: str) -> str:
        return digest(
            {
                "commands": self.templates,
                "project": self.report["project"],
                "runtime": self.report["runtime"],
                "implementations": {key: package for key in self.templates},
            }
        )

    def test_public_history_requires_explicit_unchanged_release_scope(self) -> None:
        from dispatch_core import routing, workloads
        from verified_tooling.git_support.portable_check import templates

        _, worker = templates("DISPATCH_PARAMETERS_FILE")
        self.templates = dict(worker)
        self.old.update(
            capability="portable-check-v1",
            executor=self.executor(self.report["package"]),
        )
        self.old["inputs"]["selection"] = routing.encode(
            dict(
                driver="cargo",
                caps=self.old["caps"],
                rust="1.90.0",
                features=[],
                lock_sha256="a" * 64,
                selectors={"lib": ["case"]},
                lib_prefix="module::",
                inventory_mode="source-v2",
                pin="1" * 40,
                approved_pin="2" * 40,
                tooling_origin="https://github.com/example/tooling.git",
            )
        ).decode()
        expected = workloads.release_contract(self.old, {"reviewed_history": True})
        contract = {key: value for key, value in expected.items() if key != "executor"}
        rules = self.policy | dict(
            previous_release="c" * 64,
            previous_package=self.report["package"],
            templates=self.templates,
            reviewed_history=True,
            contract=contract,
        )
        peer = self.report["peer"]
        self.assertEqual(verify_renewal(self.old, rules, self.report, peer), expected)
        del rules["reviewed_history"]
        with self.assertRaises(ValueError):
            verify_renewal(self.old, rules, self.report, peer)

    def test_bounded_selection_inventory(self) -> None:
        exact = {"selection": "a" * 4096}
        self.assertEqual(contract_inputs(exact), exact)
        for field, text in (
            ("selection", "a" * 4097),
            ("selection", "é" * 2049),
            ("origin", "a" * 1025),
            ("selection", "-unexpected"),
            ("selection", "bad\ninput"),
        ):
            with self.assertRaises(ValueError):
                contract_inputs({field: text})

    def test_positive_and_explicit_history_rollout(self) -> None:
        result = verify_renewal(self.old, self.policy, self.report, "a" * 64)
        self.assertEqual(result["executor"], self.executor("e" * 64))
        self.assertEqual(result["inputs"]["selection"], "new")
        self.assertEqual(result["source_mode"], "verified-history")
        self.assertNotIn("executor", self.policy["contract"])

    def test_identity_and_authority_refusals(self) -> None:
        for field in ("peer", "release", "project", "runtime", "package"):
            report = dict(self.report, **{field: "9" * 64})
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_renewal(self.old, self.policy, report, "a" * 64)
        for field, value in (
            ("previous_package", "e" * 64),
            ("peer", "bad"),
            ("release", "B" * 64),
        ):
            policy = dict(self.policy, **{field: value})
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_renewal(self.old, policy, self.report, "a" * 64)

    def test_broker_only_upgrade_preserves_the_entire_contract(self) -> None:
        contract = {k: v for k, v in self.old.items() if k != "executor"}
        contract["revision"] += 1
        policy = self.policy | dict(
            previous_release="8" * 64, package=self.old_package, contract=contract
        )
        report = self.report | dict(package=self.old_package)
        peer = report["peer"]
        self.assertEqual(
            verify_renewal(self.old, policy, report, peer), self.old | {"revision": 3}
        )
        for field, value in (
            ("previous_release", report["release"]),
            ("previous_release", "invalid"),
            ("contract", self.policy["contract"]),
            ("contract", contract | {"producer": "8" * 64}),
            ("contract", contract | {"revision": 4}),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_renewal(self.old, policy | {field: value}, report, peer)
        with self.assertRaises(ValueError):
            verify_renewal(self.old, policy, report | {"runtime": "1" * 64}, peer)

    def test_only_reviewed_descendant_can_raise_inventory_ceiling(self) -> None:
        from pathlib import Path
        from unittest.mock import patch

        from dispatch_core import routing

        project = Path.cwd()
        selection = dict(
            modules=["checks.test_source"],
            driver="unittest",
            python="3.14",
            dependency="Example==1.0",
            ids_sha256="a" * 64,
            pin="b" * 40,
            expected_count=1,
            caps=self.old["caps"],
            inventory_mode="source-v2",
            approved_pin="c" * 40,
            tooling_origin="https://github.com/example/tools.git",
        )
        pin = "d" * 40
        inputs = dict(origin="https://github.com/example/source.git", anchor="a" * 40)
        old = self.old | dict(
            capability="portable-check-v1",
            inputs=inputs | dict(selection=routing.encode(selection).decode()),
        )
        contract = {k: v for k, v in old.items() if k != "executor"}
        contract.update(
            revision=3,
            inputs=inputs
            | dict(
                selection=routing.encode(selection | dict(approved_pin=pin)).decode()
            ),
        )
        policy = self.policy | dict(
            previous_release="8" * 64, package=self.old_package, contract=contract
        )
        report = self.report | dict(package=self.old_package)
        peer = report["peer"]
        for bad in (policy, policy | dict(reviewed_pin="a" * 40)):
            with self.assertRaises(ValueError):
                verify_renewal(old, bad, report, peer, project=project)
        policy["reviewed_pin"] = pin
        with (
            patch("verified_tooling.git_support.source_revision.Repository"),
            patch(
                "verified_tooling.git_support.portable_check.verify_tooling_pin"
            ) as check,
        ):
            result = verify_renewal(old, policy, report, peer, project=project)
            self.assertEqual(result["inputs"], contract["inputs"])
            self.assertEqual(check.call_args.args[2], selection["approved_pin"])
            self.assertEqual(check.call_args.args[1]["approved_pin"], pin)
            same = policy | {"previous_release": report["release"]}
            self.assertEqual(
                verify_renewal(old, same, report, peer, project=project), result
            )
            for changed in (
                {"reviewed_pin": selection["approved_pin"]},
                {"reviewed_pin": "0" * 40},
            ):
                with self.assertRaises(ValueError):
                    verify_renewal(old, same | changed, report, peer, project=project)
            check.side_effect = ValueError("unpublished or stale")
            with self.assertRaisesRegex(ValueError, "unpublished"):
                verify_renewal(old, policy, report, peer, project=project)
            with self.assertRaises(ValueError):
                verify_renewal(old, policy, report, peer)

    def test_contract_and_template_refusals(self) -> None:
        for field, value in (
            ("lane", "other"),
            ("revision", 4),
            ("priority", 2),
            ("exclusive", ["other"]),
            ("caps", {"cpu": 2, "memory": 42, "disk": 42, "timeout": 10}),
            ("capability", "other-v1"),
            ("inputs", {"origin": "other", "anchor": "anchor", "selection": "new"}),
        ):
            policy = copy.deepcopy(self.policy)
            policy["contract"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_renewal(self.old, policy, self.report, "a" * 64)
        policy = copy.deepcopy(self.policy)
        policy["templates"]["argv"][3] = "other.source"
        with self.assertRaises(ValueError):
            verify_renewal(self.old, policy, self.report, "a" * 64)
        old = copy.deepcopy(self.old)
        old["source_mode"] = "verified-history"
        policy = copy.deepcopy(self.policy)
        del policy["contract"]["source_mode"]
        with self.assertRaises(ValueError):
            verify_renewal(old, policy, self.report, "a" * 64)

    def test_attachment_mode_is_opt_in_and_cannot_downgrade(self) -> None:
        policy = copy.deepcopy(self.policy)
        policy["contract"]["attachment"] = "sha256-bytes-v1"
        renewed = verify_renewal(self.old, policy, self.report, "a" * 64)
        self.assertEqual(renewed["attachment"], "sha256-bytes-v1")
        old = copy.deepcopy(self.old)
        old["attachment"] = "sha256-bytes-v1"
        del policy["contract"]["attachment"]
        with self.assertRaisesRegex(ValueError, "downgrade"):
            verify_renewal(old, policy, self.report, "a" * 64)


class InstalledDigestTests(unittest.TestCase):
    def test_package_identity_and_symlink_refusal(self) -> None:
        import sys
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch

        from dispatch_core.workloads import installed_digest

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            package = root / "example"
            package.mkdir()
            (package / "__init__.py").write_text("value = 1\n")
            flags = {
                name: getattr(sys.flags, name)
                for name in dir(sys.flags)
                if not name.startswith("_")
            }
            flags["isolated"] = 1
            with (
                patch("dispatch_core.workloads.sys.flags", SimpleNamespace(**flags)),
                patch("dispatch_core.workloads.sys.prefix", "venv"),
                patch("dispatch_core.workloads.sys.base_prefix", "base"),
                patch(
                    "dispatch_core.workloads.sysconfig.get_path", return_value=str(root)
                ),
            ):
                self.assertEqual(
                    installed_digest("example"),
                    digest({"__init__.py": hashlib.sha256(b"value = 1\n").hexdigest()}),
                )
                outside = root / "outside.py"
                outside.write_text("outside\n")
                (package / "link.py").symlink_to(outside)
                with self.assertRaises(ValueError):
                    installed_digest("example")


class PortableRenewalTests(unittest.TestCase):
    def test_source_inventory_preserves_exact_approved_module_scope(self) -> None:
        from dispatch_core import routing, workloads

        caps = dict(cpu=1, memory=512, disk=512, timeout=30)
        old = dict(
            modules=["checks.test_source"],
            driver="unittest",
            python="3.14",
            dependency="Example==1.0",
            ids_sha256="a" * 64,
            pin="b" * 40,
            expected_count=1,
            caps=caps,
        )
        declared = old | dict(
            inventory_mode="source-v2",
            approved_pin="c" * 40,
            tooling_origin="https://github.com/example/tools.git",
        )

        def contract(options: object) -> dict[str, object]:
            return dict(
                capability="portable-check-v1",
                lane="check-v1",
                caps=caps,
                priority=1,
                exclusive=[],
                inputs=dict(
                    selection=routing.encode(options).decode(),
                    origin="https://github.com/example/source.git",
                    anchor="d" * 40,
                ),
            )

        first, second = contract(old), contract(declared)
        workloads.portable_scope(first, second)
        workloads.portable_scope(second, second)
        for change in (
            dict(modules=["checks.other"]),
            dict(pin="f" * 40),
            dict(ids_sha256="e" * 64),
            dict(expected_count=2),
            dict(dependency="Example==2.0"),
            dict(python="3.13"),
        ):
            with self.assertRaises(ValueError):
                workloads.portable_scope(first, contract(declared | change))
        with self.assertRaises(ValueError):
            workloads.portable_scope(second, first)
        with self.assertRaises(ValueError):
            workloads.portable_scope(first, second | {"attachment": "sha256-bytes-v1"})

    def test_published_cargo_reviews_cannot_rewrite_recipe(self) -> None:
        from dispatch_core import ceiling, routing, workloads

        caps = dict(cpu=1, memory=512, disk=512, timeout=30)
        selection: dict[str, object] = dict(
            driver="cargo",
            rust="1.90.0",
            features=["reviewed"],
            selectors={"lib": ["case"]},
            lib_prefix="module::",
            lock_sha256="1" * 64,
            caps=caps,
            pin="a" * 40,
        )

        def contract(options: dict[str, object]) -> dict[str, object]:
            return dict(
                capability="portable-check-v1",
                lane="check-v1",
                caps=caps,
                priority=1,
                exclusive=[],
                inputs=dict(
                    selection=routing.encode(options).decode(),
                    origin="https://github.com/example/source.git",
                    anchor="d" * 40,
                ),
            )

        declared = selection | dict(
            inventory_mode="source-v2",
            approved_pin="b" * 40,
            tooling_origin="https://github.com/example/tools.git",
        )
        first, second = contract(selection), contract(declared)
        workloads.portable_scope(first, second)
        self.assertTrue(ceiling.eligible(second))
        reviewed = second | {"revision": 1}
        history = workloads.release_contract(reviewed, {"reviewed_history": True})
        with self.assertRaises(ValueError):
            workloads.portable_scope(reviewed, history)
        workloads.portable_scope(reviewed, history, allow_history=True)
        for refused in (first, history, reviewed | {"attachment": "sha256-bytes-v1"}):
            with self.assertRaises(ValueError):
                workloads.release_contract(
                    refused | {"revision": 1}, {"reviewed_history": True}
                )
        with self.assertRaises(ValueError):
            workloads.release_contract(
                reviewed, {"reviewed_history": True, "reviewed_pin": "e" * 40}
            )
        with self.assertRaises(ValueError):
            workloads.portable_scope(
                reviewed, history | {"inputs": first["inputs"]}, allow_history=True
            )

        self.assertFalse(ceiling.eligible(second | {"attachment": "sha256-bytes-v1"}))
        edits: tuple[dict[str, object], ...] = (
            dict(features=[]),
            dict(selectors={"lib": ["other"]}),
            dict(rust="1.91.0"),
            dict(lock_sha256="2" * 64),
            dict(pin="c" * 40),
            dict(lib_prefix="other::"),
        )
        for edit in edits:
            with self.assertRaises(ValueError):
                workloads.portable_scope(first, contract(declared | edit))
        for delta in ({"caps": caps | {"cpu": 4}}, {"capability": "other-v1"}):
            with self.assertRaises(ValueError):
                workloads.portable_scope(first, second | delta)
