# SPDX-License-Identifier: BSD-3-Clause
"""Ephemeral mutual TLS, one real callback, ACK and notification recovery."""

import hashlib
import hmac
import os
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from dispatch_core import notifications, outbox, transport
from dispatch_core.worker import Claim, Worker


def identity(root: Path, name: str, ctx: ssl.SSLContext) -> tuple[Path, str]:
    key = root / (name + ".key")
    cert = root / (name + ".pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-subj",
            "/CN=" + name,
            "-addext",
            "subjectAltName=DNS:" + name,
            "-days",
            "1",
        ],
        timeout=15,
        check=True,
        capture_output=True,
    )
    ctx.load_cert_chain(cert, key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return cert, hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()


class Roundtrip(unittest.TestCase):
    def test_restart_after_ack_before_notification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            sc, sp = identity(root, "server", server)
            cc, cp = identity(root, "client", client)
            server.verify_mode = ssl.CERT_REQUIRED
            server.load_verify_locations(cafile=cc)
            client.load_verify_locations(cafile=sc)
            key = os.urandom(32)

            def expected(data: bytes) -> bytes:
                return hmac.digest(key, data, "sha256")

            def run(payload: bytes, claim: Claim) -> bytes:
                return expected(payload + claim.nonce.encode())

            worker = Worker(root, {"test": run})
            worker.enqueue("opaque", "test", b"payload")
            started = worker.start_once()
            assert started is not None
            claim, thread = started
            thread.join(3)
            phase, body = worker.result("opaque")
            self.assertEqual(phase, "qualified")
            assert body is not None
            ident = hashlib.sha256(claim.nonce.encode()).hexdigest()
            outbox.stage(root, ident, body)

            def accept(packet: bytes) -> bytes:
                if packet != run(b"payload", claim):
                    raise ValueError("mismatch")
                with closing(sqlite3.connect(root / "inbox")) as db, db:
                    db.execute(
                        "CREATE TABLE IF NOT EXISTS work(id TEXT PRIMARY KEY,phase TEXT,generation TEXT,evidence TEXT)"
                    )
                    db.execute(
                        "INSERT OR IGNORE INTO work VALUES (?, 'qualified', ?, ?)",
                        (ident, claim.nonce, hashlib.sha256(packet).hexdigest()),
                    )
                    notifications.create(db)
                return expected(packet)

            listener = socket.socket()
            listener.bind(("localhost", 0))
            listener.listen(2)
            service = transport.Intake(server, listener, {cp: (accept,)})

            def send(packet: bytes) -> bytes:
                return transport.transmit(
                    listener.getsockname(), client, "server", sp, packet
                )

            service.start()
            try:
                self.assertTrue(outbox.push(root, ident, expected, send))
                self.assertTrue(service.wake.wait(2))
            finally:
                service.stop()
            self.assertFalse(outbox.push(root, ident, expected, send))
            self.assertIsNone(Worker(root, {"test": run}).start_once())
            with closing(sqlite3.connect(root / "inbox")) as db, db:
                (event,) = notifications.all_items(db)
                self.assertEqual(event.generation, claim.nonce)
                self.assertEqual(event.evidence, hashlib.sha256(body).hexdigest())
                notifications.acknowledge(db, notifications.attempt(db, event))
                self.assertEqual(notifications.all_items(db)[0].state, "consumed")
