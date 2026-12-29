# SPDX-License-Identifier: BSD-3-Clause
"""Derived stage authority is limited to an already enrolled installation."""

import copy
import json
import unittest
from typing import Any

from dispatch_core import derived_enrollment, workloads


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
                "origin": "https://example.org/nc",
                "anchor": "a" * 40,
                "selection": "prior",
            },
            "caps": {"cpu": 1, "memory": 512, "disk": 1024, "timeout": 90},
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
        self.assertEqual(derived_enrollment.stage_templates()[1]["argv"][-1], "run")
        self.assertEqual(
            derived_enrollment.stage_templates()[1]["validator"][-2:],
            ["validate", "{output}"],
        )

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
        shell["inputs"]["anchor"] = "b" * 40
        with self.assertRaises(ValueError):
            self.run_derive(shell=shell)
        shell = copy.deepcopy(self.shell)
        shell["caps"]["cpu"] = 2
        with self.assertRaises(ValueError):
            self.run_derive(shell=shell)


if __name__ == "__main__":
    unittest.main()
