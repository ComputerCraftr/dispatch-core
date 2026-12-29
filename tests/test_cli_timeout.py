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

from dispatch_core import cli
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
            "timeout": 0.5,
        }
        worker = Worker(root, {"fixture": cli._callback(policy, root, b"binding")})
        envelope = json.dumps(
            {
                "schema": "dispatch-routed-v1",
                "binding": "binding",
                "parameters": base64.b64encode(b"{}").decode(),
            }
        ).encode()
        worker.enqueue("timeout", "fixture", envelope)
        return worker

    @unittest.skipUnless(sys.platform == "linux", "exclusive Linux tree retirement")
    def test_real_timeout_reaps_tree_and_records_retired_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            worker = self.make_worker(root)
            self.assertTrue(cli._scratch_capable())
            claim = worker.run_once()
            assert claim is not None
            phase, raw = worker.result("timeout")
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
                    time.sleep(0.65)

            with patch.object(cli, "check_parameters", side_effect=slow_check):
                claim = worker.run_once()
            assert claim is not None
            phase, raw = worker.result("timeout")
            self.assertEqual(phase, "failed")
            assert raw is not None
            self.assertEqual(json.loads(raw)["category"], "execution_timeout")
            self.assertTrue(
                (root / "scratch-records" / (claim.nonce + ".retired")).is_file()
            )

    def test_unverified_timeout_keeps_claim(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            worker = self.make_worker(root)
            with (
                patch.object(cli, "_scratch_capable", return_value=False),
                self.assertRaises(cli._RoutedFailure),
            ):
                worker.run_once()
            self.assertEqual(worker.result("timeout"), ("running", None))
