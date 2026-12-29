# SPDX-License-Identifier: BSD-3-Clause
import hashlib
import hmac
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from dispatch_core import outbox, runit


class Delivery(unittest.TestCase):
    def test_lost_ack_then_restart_after_durable_ack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            key = os.urandom(32)

            def expected(packet: bytes) -> bytes:
                return hmac.digest(key, packet, "sha256")

            name = hashlib.sha256(b"task").hexdigest()
            path = outbox.stage(root, name, b"one")
            send = Mock(side_effect=[TimeoutError(), b"0" * 32, expected(b"one")])
            with self.assertRaises(TimeoutError):
                outbox.push(root, name, expected, send)
            with self.assertRaises(ValueError):
                outbox.push(root, name, expected, send)
            self.assertEqual(path.read_bytes(), b"one")
            original = Path.unlink

            def interrupt(p: Path, *, missing_ok: bool = False) -> None:
                if p == path:
                    raise InterruptedError
                original(p, missing_ok=missing_ok)

            with (
                patch.object(Path, "unlink", interrupt),
                self.assertRaises(InterruptedError),
            ):
                outbox.push(root, name, expected, send)
            self.assertFalse(outbox.push(root, name, expected, send))
            self.assertEqual(send.call_count, 3)
            self.assertFalse(path.exists())
            with self.assertRaises(ValueError):
                outbox.stage(root, name, b"two")

    def test_local_driver_uses_isolated_python_and_exact_argument(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            program = root / "run"
            driver = root / "local driver.py"
            config = root / "config with spaces"
            driver.write_text(
                "import sys\nprint(sys.flags.isolated,sys.dont_write_bytecode,sys.argv[1])\n"
            )
            program.write_bytes(runit.template(Path(sys.executable), driver, config))
            program.chmod(0o700)
            result = subprocess.check_output([program], timeout=5, text=True)
            self.assertEqual(result.strip(), f"1 True {config}")
