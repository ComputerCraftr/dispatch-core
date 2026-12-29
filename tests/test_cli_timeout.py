# SPDX-License-Identifier: BSD-3-Clause
"""Real timed children only fail work after verified ownership retirement."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from lease_fixture import monitored_worker

from dispatch_core import cli, routing
from dispatch_core.worker import Worker


class TimeoutTests(unittest.TestCase):
    def make_worker(self, root: Path, code: str | None = None) -> Worker:
        if code is None:
            code = (
                "import subprocess,sys,time; "
                "child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']); "
                "print('timeout-fixture',child.pid,flush=True); time.sleep(60)"
            )
        policy = {
            "argv": (sys.executable, "-B", "-c", code),
            "validator": (
                sys.executable,
                "-B",
                "-c",
                "print('unexpected')",
                "{output}",
            ),
            "cwd": str(root),
            "timeout": 1,
            "priority": 0,
            "resources": {"cpu": 1, "memory": 1, "disk": 1, "exclusive": list[str]()},
        }
        config = root / "worker.json"
        config.write_bytes(
            routing.encode(
                {
                    "schema": "dispatch-config-v1",
                    "root": str(root),
                    "budget": {"max_jobs": 1, "cpu": 1, "memory": 1, "disk": 1},
                    "targets": {"timeout-v1": policy},
                }
            )
        )
        config.chmod(0o600)
        binding = cli.target_binding(config, "timeout-v1")
        params = routing.encode(
            {
                "source": "a" * 40,
                "tree": "b" * 40,
                "pin": "c" * 40,
                "bundle": "d" * 64,
                "cpu": 1,
                "memory": 1,
                "disk": 1,
                "timeout": 1,
            }
        )
        cli.enqueue_routed(config, "timeout-v1", binding, "a" * 64, params)
        return monitored_worker(self, config)

    @unittest.skipUnless(sys.platform == "linux", "exclusive Linux tree retirement")
    def test_real_timeout_reaps_tree_and_records_retired_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            worker = self.make_worker(root)
            claim = worker.run_once()
            assert claim is not None
            phase, raw = worker.result("a" * 64)
            self.assertEqual(phase, "failed")
            assert raw is not None
            failure = json.loads(raw)
            self.assertEqual(failure["category"], "execution_timeout")
            output = base64.b64decode(failure["output_base64"])
            self.assertTrue(output.startswith(b"timeout-fixture "))
            child = int(output.split()[1])
            with self.assertRaises(ProcessLookupError):
                os.kill(child, 0)
            records = root / "scratch-records"
            self.assertTrue((records / (claim.nonce + ".retired")).is_file())
            self.assertFalse((records / (claim.nonce + ".json")).exists())
            self.assertFalse((records / (claim.nonce + ".intent")).exists())

    @unittest.skipUnless(sys.platform == "linux", "exclusive Linux tree retirement")
    def test_deadline_after_target_before_validator_is_retired_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            worker = self.make_worker(root, "print('target complete')")
            original = cli.check_parameters
            calls = 0

            def slow_check(
                path: Path, expected: bytes, identity: tuple[int, int]
            ) -> None:
                nonlocal calls
                original(path, expected, identity)
                calls += 1
                if calls == 1:
                    time.sleep(1.15)

            with patch.object(cli, "check_parameters", side_effect=slow_check):
                claim = worker.run_once()
            assert claim is not None
            phase, raw = worker.result("a" * 64)
            self.assertEqual(phase, "failed")
            assert raw is not None
            self.assertEqual(json.loads(raw)["category"], "execution_timeout")
            self.assertTrue(
                (root / "scratch-records" / (claim.nonce + ".retired")).is_file()
            )

    def test_unverified_timeout_keeps_claim(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            worker = self.make_worker(root, "import time; time.sleep(60)")
            with (
                patch.object(cli, "_scratch_capable", return_value=False),
                self.assertRaisesRegex(Exception, "supervised routed command failed"),
            ):
                worker.run_once()
            self.assertEqual(worker.result("a" * 64), ("running", None))
