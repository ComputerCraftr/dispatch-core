# SPDX-License-Identifier: BSD-3-Clause
"""Offline mTLS claim-next, fenced receipts and owner-approved continuation."""

import os
import socket
import ssl
import unittest
from unittest.mock import Mock, patch

import test_continuation
from test_roundtrip import identity

from dispatch_core import (
    approval,
    cli,
    database,
    notifications,
    poller,
    routing,
    sender,
    setup,
    transport,
    wake,
)
from dispatch_core.worker import Worker


class PollerContinuationTests(unittest.TestCase):
    def test_two_independent_jobs_and_qualified_successor(self) -> None:
        fixture = test_continuation.ContinuationTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        independent = fixture.policy()
        approval.submit(fixture.config, str(independent["task"]))
        spool = fixture.root / "spool"
        spool.mkdir(mode=0o700)
        poller_journal = spool / "poller.sqlite"
        sender_config = fixture.root / "sender.json"
        setup.publish_file(
            sender_config,
            routing.encode(
                {
                    "local_pin": "placeholder",
                    "worker_config": str(fixture.root / "worker.json"),
                    "server_name": "server",
                    "spool": str(spool),
                }
            ),
            0o600,
        )
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        server_cert, server_pin = identity(fixture.root, "server", server)
        client_cert, client_pin = identity(fixture.root, "client", client)
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(cafile=client_cert)
        client.load_verify_locations(cafile=server_cert)
        data = setup.private_json(sender_config)
        data["local_pin"] = client_pin
        setup.publish_file(sender_config, routing.encode(data), 0o600)
        key = os.urandom(32)
        handler = routing.handler(fixture.journal, [fixture.lane], key, client_pin)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        intake = transport.Intake(server, listener, {client_pin: (handler,)})
        worker = Mock(spec=Worker)
        worker.root = fixture.root
        worker.result.return_value = ("qualified", b"fixture-validated")

        def accept(_argv: object, event: str, _timeout: object) -> tuple[int, bytes]:
            item = approval.approved(
                fixture.config,
                fixture.root / "approved" / (event + ".json"),
                submit=False,
            )
            approval.advance(fixture.config, item)
            return 0, (event + "\n").encode()

        intake.start()
        try:
            with (
                patch.object(
                    sender,
                    "connection",
                    return_value=("127.0.0.1", port, client, server_pin, key),
                ),
                patch.object(cli, "target_binding", return_value=fixture.binding),
                patch.object(cli, "routed_caps", return_value=(1, 1024, 4096, 30)),
                patch.object(sender, "qualified", return_value=b"fixture-validated"),
                patch.object(wake, "_execute", side_effect=accept),
            ):
                for expected in (fixture.first["task"], independent["task"]):
                    offer = poller.discover_once(
                        sender_config, (fixture.lane,), 1, (1, 1024, 4096)
                    )
                    self.assertIsNotNone(offer)
                    if offer is None:
                        self.fail("blind discovery returned no offer")
                    self.assertEqual(
                        (offer.task, offer.worker, offer.claim_gen),
                        (expected, client_pin, 1),
                    )
                    poller.remember(poller_journal, offer)
                    self.assertTrue(
                        poller.deliver(
                            sender_config, poller_journal, offer, worker, "qualified"
                        )
                    )
                    self.assertEqual(wake.consume_once(fixture.wake), "consumed")
                successor = poller.discover_once(
                    sender_config, (fixture.lane,), 1, (1, 1024, 4096)
                )
                self.assertIsNotNone(successor)
                if successor is None:
                    self.fail("successor was not discovered")
                self.assertEqual(successor.task, fixture.second["task"])
                poller.remember(poller_journal, successor)
        finally:
            intake.stop()
        with database.transaction(fixture.journal) as db:
            notices = notifications.all_items(db)
            self.assertEqual(
                [(n.task, n.state, n.attempts) for n in notices],
                [
                    (fixture.first["task"], "consumed", 1),
                    (independent["task"], "consumed", 1),
                ],
            )
            self.assertEqual(
                db.execute(
                    "SELECT predecessor,successor FROM continuations"
                ).fetchall(),
                [
                    (fixture.first["task"], fixture.second["task"]),
                ],
            )
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM receipts WHERE gate='result'"
                ).fetchone(),
                (2,),
            )
        self.assertEqual(poller.pending(poller_journal), [successor])
        self.assertEqual(worker.acknowledge_delivery.call_count, 2)
