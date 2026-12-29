# SPDX-License-Identifier: BSD-3-Clause
"""Lease loss cancels only the owned group and cannot publish a late result."""

from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from dispatch_core import cli, lease_guard, poller, routing
from dispatch_core.worker import Worker
from verified_tooling.process.process_group import run_group


class LeaseGuardTests(unittest.TestCase):
    def pipe(self) -> tuple[int, int, lease_guard.Guard]:
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        return reader, writer, lease_guard.Guard(reader)

    def test_renewal_and_monotonic_expiry(self) -> None:
        _, writer, guard = self.pipe()
        with patch(
            "dispatch_core.lease_guard.time.monotonic_ns", return_value=10_000_000_000
        ):
            lease_guard.publish(writer, 20_000_000_000)
            guard.check()
            lease_guard.publish(writer, 25_000_000_000)
            guard.check()
        with (
            patch(
                "dispatch_core.lease_guard.time.monotonic_ns",
                return_value=25_000_000_000,
            ),
            self.assertRaises(lease_guard.LeaseLost),
        ):
            guard.check()

    def test_explicit_cancellation_and_pipe_loss_fail_closed(self) -> None:
        _, writer, guard = self.pipe()
        lease_guard.publish(writer, time.monotonic_ns() + 3_000_000_000)
        guard.check()
        lease_guard.publish(writer, 0)
        with self.assertRaises(lease_guard.LeaseLost):
            guard.check()
        reader, writer2 = os.pipe()
        self.addCleanup(os.close, reader)
        other = lease_guard.Guard(reader)
        lease_guard.publish(writer2, time.monotonic_ns() + 3_000_000_000)
        os.close(writer2)
        with self.assertRaises(lease_guard.LeaseLost):
            other.check()

    def test_hard_cap_and_round_trip_are_not_extended(self) -> None:
        start = 10_000_000_000
        remaining = 4_000_000_000
        packet = b"request"
        evidence = (
            struct.pack("!I", len(packet))
            + packet
            + b"x" * 32
            + json.dumps({"state": "active", "remaining_ns": remaining}).encode()
        )
        with patch(
            "dispatch_core.lease_guard.time.monotonic_ns", return_value=11_000_000_000
        ):
            self.assertEqual(
                lease_guard.deadline_from_verified(evidence, start), 13_000_000_000
            )
        with (
            patch(
                "dispatch_core.lease_guard.time.monotonic_ns",
                return_value=13_000_000_000,
            ),
            self.assertRaises(ValueError),
        ):
            lease_guard.deadline_from_verified(evidence, start)
        bad = (
            struct.pack("!I", len(packet))
            + packet
            + b"x" * 32
            + json.dumps(
                {"state": "active", "remaining_ns": routing.LEASE_NS + 1}
            ).encode()
        )
        with self.assertRaises(ValueError):
            lease_guard.deadline_from_verified(bad, start)

    def test_verified_status_binds_generation_and_rejects_forged_ack(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            journal = root / "dispatch.sqlite"
            config = root / "intake.json"
            peer, binding, lane, ticket = "f" * 64, "e" * 64, "unit-v1", "a" * 64
            key = os.urandom(32)
            params = routing.parameters(
                routing.encode(
                    {
                        "source": "a" * 40,
                        "tree": "b" * 40,
                        "pin": "c" * 40,
                        "bundle": "d" * 64,
                        "cpu": 1,
                        "memory": 1,
                        "disk": 1,
                        "timeout": 30,
                    }
                )
            )
            task = routing.identity(lane, ticket, binding, params)
            offer = routing.Offer(lane, ticket, task, binding, params)
            routing.queue(journal, offer, "policy")
            handler = routing.handler(journal, [lane], key, peer)
            config.write_text(
                json.dumps({"local_pin": peer, "server_name": "fixture"}),
                encoding="utf-8",
            )
            config.chmod(0o600)
            start = 1_700_000_000_000_000_000
            poll = routing.POLL + routing.encode(
                {
                    "nonce": "1" * 64,
                    "worker": peer,
                    "lanes": [lane],
                    "bindings": [binding],
                    "limits": [routing.digest(routing.encode([1, 1, 1, 30]))],
                    "capacity": [1, 1, 1],
                    "slots": 1,
                }
            )
            with patch("dispatch_core.routing.time.time_ns", return_value=start):
                claimed = routing.parse_offer(handler(poll)[32:])

            def send(
                _address: object,
                _context: object,
                _name: object,
                _pin: object,
                packet: bytes,
                **_kwargs: object,
            ) -> bytes:
                return handler(packet)

            connection = ("127.0.0.1", 1, None, "a" * 64, key)
            with (
                patch(
                    "dispatch_core.routing.sender.connection", return_value=connection
                ),
                patch("dispatch_core.routing.transport.transmit", side_effect=send),
                patch(
                    "dispatch_core.routing.time.time_ns",
                    return_value=start + 1_000_000_000,
                ),
            ):
                state, deadline = lease_guard.request_deadline(config, claimed)
                self.assertEqual(state, "active")
                self.assertGreater(deadline, time.monotonic_ns())
                with self.assertRaises(ValueError):
                    lease_guard.request_deadline(
                        config, replace(claimed, claim_gen=claimed.claim_gen + 1)
                    )
            with (
                patch(
                    "dispatch_core.routing.sender.connection", return_value=connection
                ),
                patch(
                    "dispatch_core.routing.transport.transmit", return_value=b"x" * 40
                ),
                self.assertRaises(ValueError),
            ):
                lease_guard.request_deadline(config, claimed)
            with (
                patch(
                    "dispatch_core.routing.sender.connection", return_value=connection
                ),
                patch("dispatch_core.routing.transport.transmit", side_effect=send),
                patch(
                    "dispatch_core.routing.time.time_ns",
                    return_value=start + 46_000_000_000,
                ),
            ):
                self.assertEqual(
                    lease_guard.request_deadline(config, claimed), ("expired", 0)
                )

    def test_expiry_stops_supervised_parent_and_descendant(self) -> None:
        _, writer, guard = self.pipe()
        lease_guard.publish(writer, time.monotonic_ns() + 4_000_000_000)
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "should-not-appear"
            code = (
                "import subprocess,sys,time\n"
                "subprocess.Popen([sys.executable,'-c',"
                "'import pathlib,sys,time;time.sleep(1.2);pathlib.Path(sys.argv[1]).write_text(\\\"bad\\\")',sys.argv[1]])\n"
                "time.sleep(20)\n"
            )

            def cancel() -> None:
                time.sleep(0.3)
                lease_guard.publish(writer, 0)

            thread = threading.Thread(target=cancel)
            thread.start()
            try:
                with self.assertRaises(lease_guard.LeaseLost):
                    run_group(
                        [sys.executable, "-B", "-c", code, str(marker)],
                        timeout=5,
                        check=guard.check,
                    )
            finally:
                thread.join()
            time.sleep(1.3)
            self.assertFalse(marker.exists())

    def test_authenticated_expiry_closes_only_that_claim_channel(self) -> None:
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        guard = lease_guard.Guard(reader)
        lease_guard.publish(writer, time.monotonic_ns() + 3_000_000_000)
        stop = Mock(spec=threading.Event)
        stop.wait.return_value = False
        fatal = threading.Event()
        child = MagicMock()
        child.poll.return_value = None
        with (
            patch.object(poller, "heartbeat_once", return_value="a" * 48),
            patch.object(lease_guard, "request_deadline", return_value=("expired", 0)),
        ):
            poller.heartbeat_loop(
                Path("/not-used"),
                MagicMock(),
                Path("/not-used"),
                MagicMock(),
                MagicMock(),
                child,
                stop,
                fatal,
                writer,
            )
        self.assertFalse(fatal.is_set())
        with self.assertRaises(lease_guard.LeaseLost):
            guard.check()

    def test_authenticated_active_heartbeat_emits_fresh_deadline(self) -> None:
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        stop = Mock(spec=threading.Event)
        stop.wait.side_effect = [False, True]
        fatal = threading.Event()
        child = MagicMock()
        child.poll.return_value = None
        deadline = time.monotonic_ns() + 3_000_000_000
        with (
            patch.object(poller, "heartbeat_once", return_value="a" * 48) as heartbeat,
            patch.object(
                lease_guard, "request_deadline", return_value=("active", deadline)
            ) as status,
        ):
            poller.heartbeat_loop(
                Path("/not-used"),
                MagicMock(),
                Path("/not-used"),
                MagicMock(),
                MagicMock(),
                child,
                stop,
                fatal,
                writer,
            )
        heartbeat.assert_called_once()
        status.assert_called_once()
        self.assertFalse(fatal.is_set())
        self.assertEqual(os.read(reader, 8), struct.pack("!Q", deadline))
        self.assertEqual(os.read(reader, 8), b"")

    def test_unauthenticated_renewal_closes_channel_and_marks_fatal(self) -> None:
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        stop = Mock(spec=threading.Event)
        stop.wait.return_value = False
        fatal = threading.Event()
        child = MagicMock()
        child.poll.return_value = None
        with (
            patch.object(poller, "heartbeat_once", return_value="a" * 48),
            patch.object(
                lease_guard, "request_deadline", side_effect=ValueError("invalid MAC")
            ),
        ):
            poller.heartbeat_loop(
                Path("/not-used"),
                MagicMock(),
                Path("/not-used"),
                MagicMock(),
                MagicMock(),
                child,
                stop,
                fatal,
                writer,
            )
        self.assertTrue(fatal.is_set())
        self.assertEqual(os.read(reader, 8), b"")

    def test_public_worker_uses_group_check_for_expired_lease(self) -> None:
        _, writer, guard = self.pipe()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            python = str(Path(sys.executable).resolve())
            command = [python, "-B", "-c", "import time; time.sleep(20)"]
            target: dict[str, object] = {
                "argv": command,
                "validator": [python, "-B", "-c", "print('valid')", "{output}"],
                "cwd": str(root),
                "timeout": 5,
                "priority": 1,
                "resources": {"cpu": 1, "memory": 1, "disk": 1, "exclusive": []},
            }
            config = root / "worker.json"
            config.write_text(
                json.dumps(
                    {
                        "schema": "dispatch-config-v1",
                        "root": str(root),
                        "budget": {"max_jobs": 1, "cpu": 1, "memory": 100, "disk": 100},
                        "targets": {"guarded": target},
                    }
                ),
                encoding="utf-8",
            )
            config.chmod(0o600)
            task = cli.enqueue_target(config, "guarded", tuple(command))
            worker = cli.start_worker(
                config, lease_check=guard.check, lease_commit_check=guard.current
            )

            # Keep the pipe open but send no renewal: the monotonic deadline stops work.
            lease_guard.publish(writer, time.monotonic_ns() + 500_000_000)
            with (
                patch.object(cli, "run_group", run_group),
                self.assertRaises(lease_guard.LeaseLost),
            ):
                worker.run_once(expected_task=task)
            self.assertEqual(worker.result(task)[0], "running")

    def test_direct_routed_worker_without_lease_does_not_launch(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            marker = root / "launched"
            python = str(Path(sys.executable).resolve())
            command = [
                python,
                "-B",
                "-c",
                "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text('bad')",
                str(marker),
            ]
            target: dict[str, object] = {
                "argv": command,
                "validator": [python, "-B", "-c", "print('valid')", "{output}"],
                "cwd": str(root),
                "timeout": 5,
                "priority": 1,
                "resources": {"cpu": 1, "memory": 1, "disk": 1, "exclusive": []},
            }
            config = root / "worker.json"
            config.write_text(
                json.dumps(
                    {
                        "schema": "dispatch-config-v1",
                        "root": str(root),
                        "budget": {"max_jobs": 1, "cpu": 1, "memory": 100, "disk": 100},
                        "targets": {"guarded": target},
                    }
                ),
                encoding="utf-8",
            )
            config.chmod(0o600)
            task = "a" * 64
            parameters = routing.encode(
                {
                    "source": "a" * 40,
                    "tree": "b" * 40,
                    "pin": "c" * 40,
                    "bundle": "d" * 64,
                    "cpu": 1,
                    "memory": 1,
                    "disk": 1,
                    "timeout": 5,
                }
            )
            cli.enqueue_routed(
                config,
                "guarded",
                cli.target_binding(config, "guarded"),
                task,
                parameters,
            )
            worker = cli.start_worker(config)
            with self.assertRaisesRegex(
                ValueError, "routed work requires a monitored lease"
            ):
                worker.run_once(expected_task=task)
            self.assertFalse(marker.exists())
            self.assertEqual(worker.result(task)[0], "queued")

    def test_worker_finish_does_not_publish_after_guard_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()

            def lost() -> None:
                raise lease_guard.LeaseLost("expired")

            worker = Worker(
                root,
                {"ok": lambda payload, _claim: payload},
                lease_check=lambda: None,
                lease_commit_check=lost,
            )
            worker.enqueue("task", "ok", b"output")
            with self.assertRaises(lease_guard.LeaseLost):
                worker.run_once()
            self.assertEqual(worker.result("task")[0], "running")


if __name__ == "__main__":
    unittest.main()
