# SPDX-License-Identifier: BSD-3-Clause
"""Fake local consumer and real worker shutdown controls."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from wake_fixture import consumer_python

from dispatch_core import database, notifications, wake
from dispatch_core.cli import enqueue_target
from dispatch_core.worker import Claim, Worker


def approved(payload: bytes, _claim: Claim) -> bytes:
    return payload


class WakeTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.python = str(Path(sys.executable).resolve())
        self.worker = Worker(self.root, {"trusted": approved})
        self.worker.enqueue("first", "trusted", b"actual-receipt")
        self.assertIsNotNone(self.worker.run_once())
        self.config = self.root / "wake.json"

    def configure(self, code: str) -> None:
        self.config.write_text(
            json.dumps(
                {
                    "schema": "dispatch-wake-v1",
                    "root": str(self.root),
                    "argv": [consumer_python(), "-B", "-c", code],
                    "timeout": 5,
                    "retry_seconds": 1,
                }
            )
        )
        self.config.chmod(0o600)

    def test_local_result_view(self) -> None:
        from dispatch_core import notices

        self.configure('import sys; print(sys.stdin.readline(),end="")')
        policy = json.loads(self.config.read_text())
        policy["notice_owner"] = "operator"
        self.config.write_text(json.dumps(policy))
        self.assertEqual(wake.consume_once(self.config), "consumed")
        self.assertEqual(wake.consume_once(self.config), "idle")
        item = self.state()
        self.assertEqual(
            notices.page(self.root / "dispatch.sqlite", "operator", 0),
            [
                {
                    "sequence": 1,
                    "kind": "result",
                    "identity": item.event,
                    "phase": "qualified",
                    "evidence": item.evidence,
                }
            ],
        )

    def state(self) -> notifications.Notification:
        with database.transaction(self.root / "dispatch.sqlite") as db:
            items = notifications.all_items(db)
        self.assertEqual(len(items), 1)
        return items[0]

    def test_exact_ack_and_restart_do_not_repeat(self) -> None:
        self.configure(
            'import re,sys; data=sys.stdin.buffer.read(); assert re.fullmatch(b"[0-9a-f]{64}\\n",data); sys.stdout.buffer.write(data)'
        )
        self.assertEqual(wake.consume_once(self.config), "consumed")
        self.assertEqual(self.state().state, "consumed")
        self.assertEqual(wake.consume_once(self.config), "idle")

    def test_active_writer_refusal_is_bounded_and_retryable(self) -> None:
        self.configure("import sys; sys.stdin.readline(); sys.exit(75)")
        with patch("dispatch_core.notifications.time.time_ns", return_value=100):
            self.assertEqual(wake.consume_once(self.config), "refused")
            self.assertEqual(self.state().state, "pending")
            self.assertEqual(wake.consume_once(self.config), "idle")
        self.configure('import sys; print(sys.stdin.readline(),end="")')
        with patch(
            "dispatch_core.notifications.time.time_ns", return_value=1_000_000_100
        ):
            self.assertEqual(wake.consume_once(self.config), "consumed")
        self.assertEqual(self.state().attempts, 2)

    def test_bad_ack_and_consumer_failure_remain_ambiguous(self) -> None:
        self.configure('import sys; sys.stdin.readline(); print("wrong")')
        self.assertEqual(wake.consume_once(self.config), "ambiguous")
        first = self.state()
        self.assertEqual(first.state, "attempted")
        self.assertEqual(wake.consume_once(self.config), "idle")
        self.assertEqual(self.state(), first)

    def test_unverified_child_aborts_without_consumption(self) -> None:
        from verified_tooling.process.process_group import GroupUnverified

        self.configure("pass")
        with patch(
            "dispatch_core.wake._execute", side_effect=GroupUnverified("unknown child")
        ):
            with self.assertRaises(GroupUnverified):
                wake.consume_once(self.config)
        self.assertEqual(self.state().state, "attempted")
        self.assertEqual(self.state().attempts, 1)

    def test_untrusted_config_does_not_attempt(self) -> None:
        self.configure("pass")
        self.config.chmod(0o644)
        with self.assertRaises(ValueError):
            wake.consume_once(self.config)
        self.assertEqual(self.state().state, "pending")

    def test_writable_executable_never_claims_event(self) -> None:
        unsafe = self.root / "consumer"
        unsafe.write_bytes(b"not executable code")
        unsafe.chmod(0o775)
        self.configure("pass")
        data = json.loads(self.config.read_bytes())
        data["argv"][0] = str(unsafe)
        self.config.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "consumer executable is not trusted"):
            wake.consume_once(self.config)
        self.assertEqual(self.state().state, "pending")

    def check_startup(self, process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            assert process.stderr
            self.fail(
                f"wake exited {process.returncode}: {process.stderr.read(2048)!r}"
            )
        time.sleep(0.02)

    def test_wake_service_consumes_then_stops_idle(self) -> None:
        self.configure('import sys; print(sys.stdin.readline(),end="")')
        process = subprocess.Popen(
            [
                self.python,
                "-B",
                "-m",
                "dispatch_core.wake",
                "--config",
                str(self.config),
                "--serve",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            end = time.monotonic() + 10
            while self.state().state != "consumed" and time.monotonic() < end:
                self.check_startup(process)
            self.assertEqual(self.state().state, "consumed")
            process.send_signal(signal.SIGTERM)
            self.assertEqual(process.wait(timeout=10), 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if process.stderr:
                process.stderr.close()

    def test_wake_service_holds_ambiguous_without_retry(self) -> None:
        self.configure('import sys; sys.stdin.readline(); print("wrong")')
        process = subprocess.Popen(
            [
                self.python,
                "-B",
                "-m",
                "dispatch_core.wake",
                "--config",
                str(self.config),
                "--serve",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            end = time.monotonic() + 10
            while self.state().state != "attempted" and time.monotonic() < end:
                self.check_startup(process)
            self.assertEqual(self.state().state, "attempted")
            time.sleep(1.2)
            self.assertEqual(self.state().attempts, 1)
            process.send_signal(signal.SIGTERM)
            self.assertEqual(process.wait(timeout=10), 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if process.stderr:
                process.stderr.close()

    def test_wake_service_stops_active_child_and_holds_attempt(self) -> None:
        marker = self.root / "wake-child"
        code = "import pathlib,sys,time,os; sys.stdin.readline(); pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)"
        self.configure(code)
        item = json.loads(self.config.read_text())
        item["argv"].append(str(marker))
        self.config.write_text(json.dumps(item))
        process = subprocess.Popen(
            [
                self.python,
                "-B",
                "-m",
                "dispatch_core.wake",
                "--config",
                str(self.config),
                "--serve",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            end = time.monotonic() + 10
            while not marker.exists() and time.monotonic() < end:
                self.check_startup(process)
            self.assertTrue(marker.exists())
            pid = int(marker.read_text())
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=15)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
            self.assertEqual(self.state().state, "attempted")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if process.stderr:
                process.stderr.close()

    def test_worker_service_stops_idle_and_active_without_release(self) -> None:
        root = self.root / "service"
        root.mkdir(mode=0o700)
        marker = root / "started"
        python = self.python
        command = [
            python,
            "-B",
            "-c",
            'import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text(str(__import__("os").getpid())); time.sleep(30)',
            str(marker),
        ]
        policy: dict[str, object] = {
            "schema": "dispatch-config-v1",
            "root": str(root),
            "budget": {"max_jobs": 1, "cpu": 1, "memory": 10, "disk": 10},
            "targets": {
                "job": {
                    "argv": command,
                    "validator": [python, "-B", "-c", 'print("receipt")', "{output}"],
                    "cwd": str(root),
                    "timeout": 60,
                    "priority": 0,
                    "resources": {"cpu": 1, "memory": 1, "disk": 1, "exclusive": []},
                }
            },
        }
        config = root / "config.json"
        config.write_text(json.dumps(policy))
        config.chmod(0o600)
        base = [
            self.python,
            "-B",
            "-m",
            "dispatch_core.cli",
            "--config",
            str(config),
            "worker",
            "--serve",
        ]
        idle = subprocess.Popen(base, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            time.sleep(0.4)
            idle.send_signal(signal.SIGTERM)
            self.assertEqual(idle.wait(timeout=10), 0)
        finally:
            if idle.poll() is None:
                idle.kill()
                idle.wait(timeout=5)
            if idle.stderr:
                idle.stderr.close()
        task = enqueue_target(config, "job", tuple(command))
        active = subprocess.Popen(
            base, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
        )
        try:
            end = time.monotonic() + 10
            while not marker.exists() and time.monotonic() < end:
                time.sleep(0.02)
            self.assertTrue(marker.exists())
            pid = int(marker.read_text())
            active.send_signal(signal.SIGTERM)
            active.wait(timeout=15)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
            from dispatch_core.cli import configured_worker

            self.assertEqual(configured_worker(config).result(task), ("running", None))
        finally:
            if active.poll() is None:
                active.kill()
                active.wait(timeout=5)
            if active.stderr:
                active.stderr.close()
