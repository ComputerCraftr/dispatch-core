# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the managed OpenSSL configuration in a fresh interpreter."""

import os
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_roundtrip import identity

from dispatch_core import hybrid, installed, transport

POLICY: dict[str, object] = {"required_tls_group": "X25519MLKEM768"}


class TestHybrid(unittest.TestCase):
    def test_policy(self) -> None:
        self.assertFalse(hybrid.required({}))
        for v in [None, "", False, "prime256v1", "auto"]:
            with self.assertRaises(ValueError):
                hybrid.required({"required_tls_group": v})

    def test_render(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "poller.json").touch()
            for platform in ("linux", "darwin"):
                files = installed.service_files(
                    root,
                    platform,
                    root,
                    root,
                    root,
                    root,
                    root / "bin/python",
                    root,
                    lambda _: POLICY,
                )
                self.assertEqual(
                    files.pop(root / "dispatch-openssl.cnf"), hybrid.PROFILE
                )
                self.assertIn(b"OPENSSL_CONF=", b"".join(files.values()))

    @unittest.skipUnless(ssl.OPENSSL_VERSION_INFO >= (3, 5), "requires OpenSSL 3.5")
    def test_transport(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            profile = root / "strict.cnf"
            profile.write_bytes(hybrid.PROFILE)
            profile.chmod(0o600)
            for mode in ["strict", "missing", "late"]:
                env = {"PATH": os.environ["PATH"], "HOME": str(root)}
                if mode == "strict":
                    env["OPENSSL_CONF"] = str(profile)
                subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        (
                            "import sys; sys.path.insert(0, 'tests'); "
                            "from test_hybrid import TestHybrid; TestHybrid().child()"
                        ),
                    ],
                    cwd=Path(__file__).resolve().parents[1],
                    env=env | {"TEST_POLICY_CHILD": mode},
                    timeout=20,
                    check=True,
                )

    def child(self) -> None:
        root = Path(os.environ["HOME"])
        mode = os.environ["TEST_POLICY_CHILD"]
        with tempfile.TemporaryDirectory() as tmp:
            self.exchange(Path(tmp), mode, root)

    def exchange(self, root: Path, mode: str, home: Path) -> None:
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sc, sp = identity(root, "server", server)
        cc, cp = identity(root, "client", client)
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(cafile=cc)
        client.load_verify_locations(cafile=sc)
        cfg = POLICY | {"certificate": str(cc), "key": str(root / "client.key")}
        if mode == "late":
            os.environ["OPENSSL_CONF"] = str(home / "strict.cnf")
            client.maximum_version = server.maximum_version = ssl.TLSVersion.TLSv1_3
        if mode != "strict":
            for ctx in [client, server]:
                with self.assertRaises(ValueError):
                    hybrid.verify(cfg, ctx, server=ctx is server)
            return
        hybrid.verify(cfg, client, server=False)
        hybrid.verify(cfg, server, server=True)
        for side in ("normal", "wrong-pin", "client", "server"):
            seen: list[bytes] = []

            def accept(data: bytes, received: list[bytes] = seen) -> bytes:
                received.append(data)
                return b"x" * 32

            c, s = client, server
            if side == "client":
                c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                c.load_cert_chain(cc, root / "client.key")
                c.load_verify_locations(cafile=sc)
                c.set_ecdh_curve("prime256v1")
            if side == "server":
                s = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                s.verify_mode = ssl.CERT_REQUIRED
                s.load_cert_chain(sc, root / "server.key")
                s.load_verify_locations(cafile=cc)
                s.set_ecdh_curve("prime256v1")
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                service = transport.Intake(s, listener, {cp: (accept,)})
                service.start()
                try:
                    if side == "normal":
                        self.assertEqual(
                            transport.transmit(
                                listener.getsockname(), c, "server", sp, b"frame"
                            ),
                            b"x" * 32,
                        )
                        self.assertEqual(seen, [b"frame"])
                    else:
                        with self.assertRaises((ValueError, OSError)):
                            transport.transmit(
                                listener.getsockname(),
                                c,
                                "server",
                                cp if side == "wrong-pin" else sp,
                                b"frame",
                            )
                        self.assertFalse(seen)
                finally:
                    service.stop()
