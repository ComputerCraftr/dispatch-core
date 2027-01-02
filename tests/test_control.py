# SPDX-License-Identifier: BSD-3-Clause
"""Authenticated status transport under lost ACK, restart and concurrent producers."""

import os
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from test_roundtrip import identity

from dispatch_core import control, database, notices, receiver, transport


class StatusTests(unittest.TestCase):
    def setUp(self) -> None:
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name).resolve()
        self.server = self.root / "authority.sqlite"
        self.worker = self.root / "poller.sqlite"
        self.key = os.urandom(32)

    def test_mtls_bidirectional_lost_ack_and_restart(self) -> None:
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cert, pin = identity(self.root, "server", server)
        client_cert, peer = identity(self.root, "client", client)
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(cafile=client_cert)
        client.load_verify_locations(cafile=cert)
        rule = {
            "kind": "routes",
            "journal": str(self.server),
            "peer_pin": peer,
            "lanes": ["unit-v1"],
            "peer_status": True,
        }

        with database.transaction(self.server):
            pass

        def post(n: int) -> str:
            return subprocess.check_output(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "dispatch_core.control",
                    str(self.server),
                    "post",
                    "authority",
                    peer,
                    "preflight",
                    "unit-v1",
                    str(n) * 64,
                ],
                env={"PATH": os.environ["PATH"]},
                cwd=Path(__file__).resolve().parents[1],
                timeout=15,
                text=True,
            ).strip()

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(len(set(pool.map(post, (1, 2)))), 2)
        control.publish(
            self.worker,
            control.Message(
                peer,
                "authority",
                "isolation-required",
                "proof-v1",
                "a" * 40,
                os.urandom(32).hex(),
            ),
        )
        for epoch in range(2):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                sock.listen()
                service = transport.Intake(
                    server, sock, {peer: (receiver.handler(rule, self.key),)}
                )
                service.start()
                try:
                    for _ in range(1 if epoch == 0 else 6):
                        packet = control.request_packet(self.worker, peer)
                        reply = transport.transmit(
                            sock.getsockname(),
                            client,
                            "server",
                            pin,
                            packet,
                            framed=True,
                        )
                        if not epoch:
                            continue
                        control.accept(self.worker, peer, self.key, packet, reply)
                        control.observe(self.worker, {"unit-v1": "1" * 64})
                finally:
                    service.stop()
        for journal, counts in (
            (self.worker, {"observed": 2, "delivered": 3}),
            (self.server, {"observed": 3, "delivered": 2}),
        ):
            with database.transaction(journal) as db:
                self.assertEqual(notices.deliver(db, "operator"), counts["observed"])
                self.assertEqual(notices.deliver(db, "operator"), 0)
            self.assertEqual(
                len(notices.page(journal, "operator", 0)), counts["observed"]
            )
            with database.transaction(journal) as db:
                self.assertEqual(
                    dict(
                        db.execute(
                            "SELECT state,count(*) FROM peer_status GROUP BY state"
                        )
                    ),
                    counts,
                )
                self.assertEqual(
                    db.execute("SELECT count(*) FROM peer_observations").fetchone(),
                    (counts["observed"],),
                )
        with database.transaction(self.worker) as db:
            self.assertEqual(
                set(db.execute("SELECT disposition FROM peer_observations")),
                {("available",), ("unavailable",)},
            )

    def test_no_impersonation_or_command_fields(self) -> None:
        peer = "a" * 64
        with self.assertRaises(ValueError):
            control.Message("authority", peer, "exec", "unit-v1", "b" * 40, "1" * 64)
        item = control.Message(
            peer, "authority", "blocked", "unit-v1", "b" * 40, "1" * 64
        )
        control.publish(self.worker, item)
        packet = control.request_packet(self.worker, peer)
        with self.assertRaises(ValueError):
            control.respond(self.server, "b" * 64, self.key, packet)
        reply = control.respond(self.server, peer, self.key, packet)
        with self.assertRaises(ValueError):
            control.accept(
                self.worker,
                peer,
                self.key,
                control.request_packet(self.worker, peer),
                reply,
            )
        with self.assertRaises(ValueError):
            control.respond(self.server, peer, self.key, packet + b"x" * 2048)
