# SPDX-License-Identifier: BSD-3-Clause
"""Authenticated challenge, stale reply and lost confirmation controls."""

import hmac
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dispatch_core import database, renewal, routing, setup, workloads


class RegistrationTests(unittest.TestCase):
    def test_single_use_challenge_and_duplicate_delivery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            authority = root / "authority.json"
            previous = root / "old.json"
            producer = root / "producer.json"
            journal = root / "state.sqlite"
            old = dict(lane="sample-v1", revision=1)
            source = dict(contract_sha256=workloads.fingerprint(old))
            key = b"test"
            peer = "1" * 64
            policy = dict(
                peer=peer,
                release="2" * 64,
                package="3" * 64,
                previous_package="4" * 64,
                templates={},
                contract={},
            )
            report = dict(
                peer=peer,
                release="2" * 64,
                package="3" * 64,
                project="5" * 64,
                runtime="6" * 64,
            )
            for path, payload in (
                (
                    authority,
                    dict(previous=str(previous), producer=str(producer), policy=policy),
                ),
                (previous, old),
                (producer, source),
            ):
                setup.publish_file(path, routing.encode(payload), 0o600)
            with patch.object(
                workloads, "installed_digest", return_value=policy["release"]
            ):
                serve = renewal.handler(journal, peer, key, "sample-v1", authority)
            hello = renewal.HELLO + routing.encode(
                dict(lane="sample-v1", nonce="9" * 64)
            )

            def response() -> bytes:
                reply = serve(hello)
                self.assertEqual(
                    reply[:32], hmac.digest(key, hello + reply[32:], "sha256")
                )
                return renewal.REGISTER + routing.encode(
                    dict(
                        lane="sample-v1",
                        nonce=json.loads(reply[32:])["nonce"],
                        report=report,
                    )
                )

            expired = response()
            with (
                patch("time.monotonic", return_value=1e15),
                self.assertRaises(ValueError),
            ):
                serve(expired)
            with (
                patch.object(
                    workloads,
                    "verify_renewal",
                    return_value=dict(lane="sample-v1", revision=2),
                ),
                patch.object(renewal, "_materialize", return_value=source),
            ):
                for _ in range(2):
                    packet = response()
                    result = serve(packet)
                    self.assertEqual(
                        result[:32], hmac.digest(key, packet + result[32:], "sha256")
                    )
                    with self.assertRaises(ValueError):
                        serve(packet)
            with database.transaction(journal) as db:
                self.assertEqual(
                    db.execute("SELECT revision FROM registrations").fetchall(), [(2,)]
                )
            self.assertEqual(
                setup.private_json(authority.with_suffix(".accepted")), source
            )
