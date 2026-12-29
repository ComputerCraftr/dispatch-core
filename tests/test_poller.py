# SPDX-License-Identifier: BSD-3-Clause
"""Durable routed offers, local policy and retry controls."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from lease_fixture import monitored_worker

from dispatch_core import cli, poller, routing, sender
from dispatch_core.worker import Worker


class PollerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.worker_config = self.root / "worker.json"
        executable = str(Path(sys.executable).resolve())
        self.worker_config.write_text(
            json.dumps(
                {
                    "schema": "dispatch-config-v1",
                    "root": str(self.root),
                    "budget": {"max_jobs": 2, "cpu": 2, "memory": 20, "disk": 20},
                    "targets": {
                        "fixture-v1": {
                            "argv": [executable, "-c", "pass"],
                            "validator": [executable, "-c", "print(42)", "{output}"],
                            "cwd": str(self.root),
                            "timeout": 10,
                            "priority": 0,
                            "resources": {
                                "cpu": 1,
                                "memory": 10,
                                "disk": 10,
                                "exclusive": [],
                            },
                        }
                    },
                }
            )
        )
        self.worker_config.chmod(0o600)
        self.binding = cli.target_binding(self.worker_config, "fixture-v1")
        self.parameters = routing.parameters(
            json.dumps(
                {
                    "source": "1" * 40,
                    "tree": "2" * 40,
                    "pin": "3" * 40,
                    "bundle": "4" * 64,
                    "cpu": 1,
                    "memory": 10,
                    "disk": 10,
                    "timeout": 10,
                }
            ).encode()
        )
        self.offer = routing.Offer(
            "fixture-v1",
            "a" * 64,
            routing.identity("fixture-v1", "a" * 64, self.binding, self.parameters),
            self.binding,
            self.parameters,
            1,
            "b" * 64,
        )
        self.journal = self.root / "poller.sqlite"

    def test_offer_replay_and_ack_loss_do_not_requalify(self) -> None:
        poller.remember(self.journal, self.offer)
        poller.remember(self.journal, self.offer)
        self.assertEqual(poller.pending(self.journal), [self.offer])
        worker = Mock(spec=Worker)
        worker.root = self.root
        worker.result.return_value = ("qualified", b"verified")
        with (
            patch.object(sender, "qualified", return_value=b"verified"),
            patch.object(
                routing, "finish", side_effect=[OSError("lost ack"), None]
            ) as finish,
        ):
            self.assertFalse(
                poller.deliver(
                    self.worker_config, self.journal, self.offer, worker, "qualified"
                )
            )
            self.assertEqual(poller.pending(self.journal), [self.offer])
            self.assertTrue(
                poller.deliver(
                    self.worker_config, self.journal, self.offer, worker, "qualified"
                )
            )
            self.assertEqual(finish.call_count, 2)
        self.assertEqual(poller.pending(self.journal), [])
        with self.assertRaises(ValueError):
            poller.remember(self.journal, self.offer)

    @unittest.skipUnless(
        sys.platform == "linux", "routed jobs require whole-tree proof"
    )
    def test_capacity_held_until_verified_ack_and_recovered_after_commit(self) -> None:
        import hmac
        import os

        from dispatch_core import database

        offer = self.offer
        worker = monitored_worker(self, self.worker_config)
        spool = self.root / "spool"
        spool.mkdir(mode=0o700)
        cfg = self.root / "sender.json"
        cfg.write_bytes(routing.encode({"server_name": "fixture", "spool": str(spool)}))
        cfg.chmod(0o600)
        key = os.urandom(32)
        poller.remember(self.journal, offer)
        cli.enqueue_routed(
            self.worker_config, offer.lane, offer.binding, offer.task, offer.parameters
        )
        claim = worker.run_once(expected_task=offer.task)
        assert claim is not None
        self.assertEqual(worker.result(offer.task)[0], "qualified")
        self.assertEqual(cli.routed_capacity(self.worker_config), (1, (1, 10, 10)))
        with database.transaction(self.root / "dispatch.sqlite") as db:
            self.assertEqual(
                db.execute(
                    "SELECT route_phase,receipt_key FROM worker_jobs"
                ).fetchone(),
                ("reporting_terminal", None),
            )

        def ack(
            _peer: object, _context: object, _name: str, _pin: str, packet: bytes
        ) -> bytes:
            self.assertEqual(
                json.loads(packet[len(routing.RESULT) :])["offer"],
                json.loads(routing.encode_offer(offer)),
            )
            return hmac.digest(key, routing.RESULT + packet, "sha256")

        with (
            patch(
                "dispatch_core.sender.connection",
                return_value=("127.0.0.1", 1, None, "f" * 64, key),
            ),
            patch(
                "dispatch_core.sender.transport.transmit",
                side_effect=OSError("offline"),
            ) as send,
        ):
            self.assertFalse(
                poller.deliver(cfg, self.journal, offer, worker, "qualified")
            )
            self.assertEqual(cli.routed_capacity(self.worker_config), (1, (1, 10, 10)))
            send.side_effect = ack
            with (
                patch("dispatch_core.poller._done", side_effect=InterruptedError),
                self.assertRaises(InterruptedError),
            ):
                poller.deliver(cfg, self.journal, offer, worker, "qualified")
            self.assertEqual(cli.routed_capacity(self.worker_config), (2, (2, 20, 20)))
            worker = cli.configured_worker(self.worker_config)
            self.assertTrue(
                poller.deliver(cfg, self.journal, offer, worker, "qualified")
            )
            self.assertEqual(send.call_count, 2)
            self.assertEqual(poller.pending(self.journal), [])
            self.assertIsNone(worker.run_once())
            self.assertEqual(cli.routed_capacity(self.worker_config), (2, (2, 20, 20)))

    def test_exact_local_charge_and_conflicting_replay(self) -> None:
        self.assertEqual(
            cli.routed_caps(self.worker_config, "fixture-v1"), (1, 10, 10, 10)
        )
        self.assertEqual(
            cli.enqueue_routed(
                self.worker_config,
                self.offer.lane,
                self.binding,
                self.offer.task,
                self.parameters,
            ),
            self.offer.task,
        )
        cli.enqueue_routed(
            self.worker_config,
            self.offer.lane,
            self.binding,
            self.offer.task,
            self.parameters,
        )
        changed = json.loads(self.parameters)
        changed["memory"] = 9
        with self.assertRaises(ValueError):
            cli.enqueue_routed(
                self.worker_config,
                self.offer.lane,
                self.binding,
                self.offer.task,
                routing.parameters(json.dumps(changed).encode()),
            )
        with self.assertRaises(ValueError):
            cli.enqueue_routed(
                self.worker_config,
                self.offer.lane,
                "f" * 64,
                self.offer.task,
                self.parameters,
            )
        self.assertEqual(cli.routed_capacity(self.worker_config), (2, (2, 20, 20)))

    def testdiscover_oncey_needs_positive_capacity_and_retries_truncation(self) -> None:
        with patch.object(
            routing, "discover", side_effect=ValueError("truncated receipt")
        ) as discover:
            self.assertIsNone(
                poller.discover_once(self.worker_config, ("fixture-v1",), 1, (1, 0, 1))
            )
            discover.assert_not_called()
            self.assertIsNone(
                poller.discover_once(self.worker_config, ("fixture-v1",), 1, (1, 1, 1))
            )
        with patch.object(
            routing, "discover", side_effect=ValueError("unauthenticated offer")
        ):
            with self.assertRaises(ValueError):
                poller.discover_once(self.worker_config, ("fixture-v1",), 1, (1, 1, 1))

    def test_parameter_file_replacement_is_rejected(self) -> None:
        path = self.root / "parameter"
        path.write_bytes(self.parameters)
        path.chmod(0o600)
        identity = (path.stat().st_dev, path.stat().st_ino)
        check = cli.check_parameters
        check(path, self.parameters, identity)
        path.unlink()
        path.symlink_to(self.worker_config)
        with self.assertRaises(ValueError):
            check(path, self.parameters, identity)

    def test_verified_failure_only_and_authentication_errors(self) -> None:
        poller.remember(self.journal, self.offer)
        worker = Mock(spec=Worker)
        worker.root = self.root
        worker.result.return_value = ("running", None)
        with self.assertRaises(ValueError):
            poller.deliver(
                self.worker_config, self.journal, self.offer, worker, "failed"
            )
        worker.result.return_value = ("failed", b"verified failure")
        with patch.object(
            routing, "finish", side_effect=ValueError("unauthenticated offer")
        ):
            with self.assertRaises(ValueError):
                poller.deliver(
                    self.worker_config, self.journal, self.offer, worker, "failed"
                )
        self.assertEqual(poller.pending(self.journal), [self.offer])
        with patch.object(routing, "finish") as finish:
            self.assertTrue(
                poller.deliver(
                    self.worker_config, self.journal, self.offer, worker, "failed"
                )
            )
            finish.assert_called_once_with(
                self.worker_config, self.offer, False, b"verified failure"
            )


if __name__ == "__main__":
    unittest.main()
