# SPDX-License-Identifier: BSD-3-Clause
"""Exact target admission and real supervised validator controls."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dispatch_core import cli


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        python = str(Path(sys.executable).resolve())
        self.command = [python, "-B", "-c", "print('actual output')"]
        self.validator = [
            python,
            "-B",
            "-c",
            "import pathlib,sys; data=pathlib.Path(sys.argv[1]).read_bytes(); assert data == b'actual output\\n'; print('validated')",
            "{output}",
        ]
        self.target: dict[str, object] = {
            "argv": self.command,
            "validator": self.validator,
            "cwd": str(self.root),
            "timeout": 10,
            "priority": 3,
            "resources": {"cpu": 1, "memory": 1, "disk": 1, "exclusive": []},
        }
        self.data: dict[str, object] = {
            "schema": "dispatch-config-v1",
            "root": str(self.root),
            "budget": {"max_jobs": 1, "cpu": 1, "memory": 100, "disk": 100},
            "targets": {"approved": self.target},
        }
        self.config = self.root / "config.json"
        self.write_config()

    def write_config(self) -> None:
        self.config.write_text(json.dumps(self.data))
        self.config.chmod(0o600)

    def test_exact_submit_worker_and_status(self) -> None:
        with self.assertRaises(ValueError):
            cli.enqueue_target(
                self.config, "approved", tuple(self.command + ["injected"])
            )
        with self.assertRaises(ValueError):
            cli.enqueue_bound(self.config, "approved", "0" * 64)
        binding = cli.target_binding(self.config, "approved")
        task = cli.enqueue_bound(self.config, "approved", binding, task_id="fixed")
        self.assertEqual(
            cli.enqueue_bound(self.config, "approved", binding, task_id="fixed"), task
        )
        worker = cli.configured_worker(self.config)
        self.assertEqual(worker.result(task), ("queued", None))
        claim = worker.run_once()
        assert claim is not None
        self.assertEqual(claim.task, task)
        self.assertEqual(worker.result(task), ("qualified", b"validated\n"))
        capture = io.StringIO()
        with (
            patch.object(
                sys, "argv", ["dispatch", "--config", str(self.config), "status", task]
            ),
            contextlib.redirect_stdout(capture),
        ):
            cli.main()
        self.assertEqual(json.loads(capture.getvalue())["phase"], "qualified")

    def test_real_cli_submit_worker_and_status(self) -> None:
        import subprocess

        base = [
            sys.executable,
            "-B",
            "-m",
            "dispatch_core.cli",
            "--config",
            str(self.config),
        ]
        submitted = subprocess.run(
            [*base, "submit", "--target", "approved", "--", *self.command],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        task = json.loads(submitted.stdout)["task"]
        executed = subprocess.run(
            [*base, "worker", "--once"],
            check=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(json.loads(executed.stdout)["task"], task)
        status = subprocess.run(
            [*base, "status", task],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(json.loads(status.stdout)["phase"], "qualified")

    def test_changed_policy_and_unsafe_config_fail_closed(self) -> None:
        task = cli.enqueue_target(self.config, "approved", tuple(self.command))
        self.target["priority"] = 4
        self.write_config()
        worker = cli.configured_worker(self.config)
        with self.assertRaisesRegex(ValueError, "not registered"):
            worker.run_once()
        self.assertEqual(worker.result(task), ("queued", None))
        self.config.chmod(0o644)
        with self.assertRaises(ValueError):
            cli.configured_worker(self.config)

    def test_validator_refusal_keeps_ownership(self) -> None:
        self.target["validator"] = [
            self.command[0],
            "-B",
            "-c",
            "import sys; sys.exit(7)",
            "{output}",
        ]
        self.write_config()
        task = cli.enqueue_target(self.config, "approved", tuple(self.command))
        worker = cli.configured_worker(self.config)
        with self.assertRaisesRegex(ValueError, "failed: 7"):
            worker.run_once()
        self.assertEqual(worker.result(task), ("running", None))
        self.assertIsNone(worker.run_once())

    def test_validator_stderr_is_not_a_receipt(self) -> None:
        self.target["validator"] = [
            self.command[0],
            "-B",
            "-c",
            "import sys; print('warning',file=sys.stderr)",
            "{output}",
        ]
        self.write_config()
        task = cli.enqueue_target(self.config, "approved", tuple(self.command))
        worker = cli.configured_worker(self.config)
        with self.assertRaises(ValueError):
            worker.run_once()
        self.assertEqual(worker.result(task), ("running", None))

    def test_empty_validator_receipt_is_not_success(self) -> None:
        self.target["validator"] = [self.command[0], "-B", "-c", "pass", "{output}"]
        self.write_config()
        task = cli.enqueue_target(self.config, "approved", tuple(self.command))
        worker = cli.configured_worker(self.config)
        with self.assertRaises(ValueError):
            worker.run_once()
        self.assertEqual(worker.result(task), ("running", None))
