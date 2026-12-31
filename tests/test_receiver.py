# SPDX-License-Identifier: BSD-3-Clause
"""Real private listener and local validation with a lost acknowledgement."""

import hashlib
import hmac
import json
import shutil
import socket
import ssl
import subprocess
import sys
import time
import unittest
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

import test_cli
from test_roundtrip import identity

from dispatch_core import cli, receiver, transport
from dispatch_core.receipt_keys import derive


class Listener(unittest.TestCase):
    def test_one_task_across_replays(self) -> None:
        fixture = test_cli.CliTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root = fixture.root
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cert, pin = identity(root, "server", ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        peer, peer_pin = identity(root, "client", client)
        client.load_verify_locations(cafile=cert)
        openssl = Path(shutil.which("openssl") or "").resolve()
        for k in root.glob("*.key"):
            k.chmod(0o600)
        key = derive(openssl, root / "client.key", peer, cert, peer_pin, pin)
        binding = cli.target_binding(fixture.config, "approved")
        packet = json.dumps(
            ["first", "approved", binding], separators=(",", ":")
        ).encode()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            address = probe.getsockname()
        cfg = root / "receiver.json"
        cfg.write_text(
            json.dumps(
                dict(
                    schema="dispatch-intake-v1",
                    openssl=str(openssl),
                    local=address[0],
                    peer=address[0],
                    port=address[1],
                    certificate=str(cert),
                    key=str(root / "server.key"),
                    peer_certificate=str(peer),
                    local_pin=pin,
                    peer_pin=peer_pin,
                    rules=[
                        dict(
                            kind="enqueue",
                            ticket="first",
                            target="approved",
                            binding=binding,
                            config=str(fixture.config),
                        )
                    ],
                )
            )
        )
        cfg.chmod(0o600)

        other = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        identity(root, "unapproved", other)
        other.load_verify_locations(cafile=cert)

        @contextmanager
        def listening() -> Generator[bytes, None, None]:
            def send(data: bytes) -> bytes:
                return transport.transmit(address, client, "server", pin, data)

            with subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "dispatch_core.cli",
                    "--config",
                    str(cfg),
                    "receive",
                ]
            ) as p:
                try:
                    for _ in range(150):
                        try:
                            ack = send(packet)
                            break
                        except ConnectionRefusedError:
                            self.assertIsNone(p.poll())
                            time.sleep(0.02)
                    else:
                        self.fail("listener did not start")
                    self.assertEqual(
                        ack,
                        hmac.digest(key, b"dispatch-enqueued-v1\0" + packet, "sha256"),
                    )
                    self.assertEqual(send(packet), ack)
                    with self.assertRaises((ValueError, OSError)):
                        send(packet + b" ")
                    with self.assertRaises((ValueError, OSError)):
                        transport.transmit(address, other, "server", pin, packet)
                    with self.assertRaisesRegex(ValueError, "pin mismatch"):
                        transport.transmit(address, client, "server", "0" * 64, packet)
                    yield ack
                finally:
                    p.terminate()
                    p.wait(timeout=6)
            self.assertEqual(p.returncode, 0)

        worker = cli.configured_worker(fixture.config)
        with listening() as first:
            self.assertEqual(
                worker.result(hashlib.sha256(packet).hexdigest()), ("queued", None)
            )
            self.assertIsNotNone(worker.run_once())

        with socket.socket(socket.AF_INET6) as probe6:
            probe6.bind(("::1", 0))
            address = ("::1", probe6.getsockname()[1])
        updated = json.loads(cfg.read_bytes())
        del updated["peer"]
        updated.update(local="::1", port=address[1], allowed_sources=["::1"])
        cfg.write_text(json.dumps(updated))
        with listening() as second:
            self.assertEqual(first, second)
            self.assertIsNone(worker.run_once())

    def test_refuses_wildcard(self) -> None:
        for bad in (
            "0.0.0.0",
            "::",
            "ff02::1",
            "::ffff:127.0.0.1",
            "8.8.8.8",
            "2606:4700::1",
            "fe80::1%en0",
            1,
        ):
            with self.assertRaises(ValueError):
                receiver.private_address(bad)
        self.assertEqual(receiver.private_address("fd00:0::1"), "fd00::1")
        for sources in ([], ["::1", "0::1"], ["127.0.0.1"], ["::/0"]):
            with self.assertRaises(ValueError):
                receiver.listener_policy(dict(local="::1", allowed_sources=sources))
        with self.assertRaises(ValueError):
            receiver.listener_policy(
                dict(local="::1", peer="::1", allowed_sources=["::1"])
            )
