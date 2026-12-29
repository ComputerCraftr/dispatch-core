# SPDX-License-Identifier: BSD-3-Clause
"""Local mTLS sender and durable result admission controls."""

import hashlib
import hmac
import json
import shutil
import socket
import sqlite3
import ssl
import tempfile
import unittest
from pathlib import Path

from test_roundtrip import identity

from dispatch_core import sender, transport
from dispatch_core.receipt_keys import derive
from dispatch_core.worker import Worker


class SenderTests(unittest.TestCase):
    def test_qualified_result_and_authenticated_local_delivery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            spool = root / "spool"
            spool.mkdir(mode=0o700)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            server_cert, server_pin = identity(root, "server", server)
            client_cert, client_pin = identity(root, "client", client)
            for key_path in root.glob("*.key"):
                key_path.chmod(0o600)
            server.verify_mode = ssl.CERT_REQUIRED
            server.load_verify_locations(cafile=client_cert)
            openssl = Path(shutil.which("openssl") or "").resolve()
            key = derive(
                openssl,
                root / "server.key",
                server_cert,
                client_cert,
                server_pin,
                client_pin,
            )
            worker = Worker(root, {"test": lambda payload, _claim: payload + b"!"})
            worker.enqueue("task", "test", b"hello")
            with self.assertRaisesRegex(ValueError, "qualified"):
                sender.qualified(root, "task")
            self.assertIsNotNone(worker.run_once())
            self.assertEqual(sender.qualified(root, "task"), b"hello!")
            received: list[bytes] = []

            def accept(packet: bytes) -> bytes:
                received.append(packet)
                return hmac.digest(key, b"dispatch-result-v1\0" + packet, "sha256")

            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            port = listener.getsockname()[1]
            service = transport.Intake(server, listener, {client_pin: (accept,)})
            service.start()
            self.addCleanup(service.stop)
            config = root / "intake.json"
            config.write_text(
                json.dumps(
                    dict(
                        schema="dispatch-intake-v1",
                        peer="127.0.0.1",
                        port=port,
                        openssl=str(openssl),
                        certificate=str(client_cert),
                        key=str(root / "client.key"),
                        peer_certificate=str(server_cert),
                        local_pin=client_pin,
                        peer_pin=server_pin,
                    )
                )
            )
            config.chmod(0o600)
            self.assertTrue(
                sender.send(config, "task", "remote-generation", root, spool, "server")
            )
            expected = json.dumps(
                ["task", "remote-generation", b"hello!".hex()], separators=(",", ":")
            ).encode()
            self.assertEqual(received, [expected])
            self.assertFalse(
                sender.send(config, "task", "remote-generation", root, spool, "server")
            )
            self.assertEqual(received, [expected])
            self.assertTrue(
                (spool / (hashlib.sha256(expected).hexdigest() + ".ack")).is_file()
            )
            marker = spool / (hashlib.sha256(expected).hexdigest() + ".ack")
            pending = spool / (hashlib.sha256(expected).hexdigest() + ".json")
            pending.write_bytes(expected)
            self.assertFalse(
                sender.send(config, "task", "remote-generation", root, spool, "server")
            )
            self.assertFalse(pending.exists())
            self.assertEqual(received, [expected])
            marker.write_bytes(b"x" * 64)
            with self.assertRaisesRegex(ValueError, "conflicting ACK"):
                sender.send(config, "task", "remote-generation", root, spool, "server")
            self.assertEqual(received, [expected])
            with sqlite3.connect(root / "dispatch.sqlite") as db:
                db.execute(
                    "UPDATE receipts SET digest=? WHERE task=?", ("0" * 64, "task")
                )
            with self.assertRaisesRegex(ValueError, "digest"):
                sender.qualified(root, "task")

    def test_rejects_unqualified_and_unsafe_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            worker = Worker(root, {"test": lambda payload, _claim: payload})
            worker.enqueue("pending", "test", b"data")
            with self.assertRaises(ValueError):
                sender.qualified(root, "pending")
            config = root / "config"
            config.write_text("{}")
            config.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "unsafe"):
                sender.send_packet(config, b"data", b"domain", root, "server")
