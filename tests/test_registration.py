# SPDX-License-Identifier: BSD-3-Clause
"""Authenticated challenge, stale reply and lost confirmation controls."""

import hmac
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dispatch_core import database, renewal, routing, setup, workloads


class RegistrationTests(unittest.TestCase):
    def test_single_use_challenge_and_duplicate_delivery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            authority = root / "authority.json"
            previous = root / "old.json"
            producer = root / "producer.json"
            active = root / "sample-v1.json"
            fresh = dict(contract_sha256="7" * 64)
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
                    dict(
                        active=str(active),
                        previous=str(previous),
                        producer=str(producer),
                        policy=policy,
                    ),
                ),
                (previous, old),
                (producer, source),
                (active, source),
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
                patch.object(renewal, "_materialize", return_value=fresh),
            ):
                for _ in range(2):
                    packet = response()
                    result = serve(packet)
                    self.assertEqual(
                        result[:32], hmac.digest(key, packet + result[32:], "sha256")
                    )
                    with self.assertRaises(ValueError):
                        serve(packet)
                self.assertEqual(setup.private_json(active), fresh)
                setup.publish_file(active, b'{"unexpected":true}', 0o600)
                with self.assertRaisesRegex(ValueError, "producer changed"):
                    serve(response())
                self.assertEqual(setup.private_json(active), {"unexpected": True})
            with database.transaction(journal) as db:
                self.assertEqual(
                    db.execute("SELECT revision FROM registrations").fetchall(), [(2,)]
                )
            self.assertEqual(
                setup.private_json(authority.with_suffix(".accepted")), fresh
            )

            # The same peer now upgrades only the broker. Exercise the real
            # challenge and journal, isolating the contract compiler above.
            current = dict(lane="sample-v1", revision=2)
            saved = dict(contract_sha256=workloads.fingerprint(current))
            for path, data in ((active, saved), (previous, current), (producer, saved)):
                setup.publish_file(path, routing.encode(data), 0o600)
            update = root / "update.json"
            new_release = "8" * 64
            report["release"] = new_release

            def upgrade(prior: str) -> None:
                nonlocal serve
                rule = policy | dict(
                    previous_release=prior,
                    release=new_release,
                    previous_package=policy["package"],
                )
                setup.publish_file(
                    update,
                    routing.encode(
                        dict(
                            active=str(active),
                            previous=str(previous),
                            producer=str(producer),
                            policy=rule,
                        )
                    ),
                    0o600,
                )
                with patch.object(
                    workloads, "installed_digest", return_value=new_release
                ):
                    serve = renewal.handler(journal, peer, key, "sample-v1", update)
                serve(response())

            with (
                patch.object(
                    workloads, "verify_renewal", return_value=current | {"revision": 3}
                ),
                patch.object(renewal, "_materialize", return_value=fresh),
            ):
                with self.assertRaisesRegex(ValueError, "predecessor measurement"):
                    upgrade("0" * 64)
                self.assertEqual(setup.private_json(active), saved)
                upgrade(str(policy["release"]))
                upgrade(str(policy["release"]))
            with database.transaction(journal) as db:
                self.assertEqual(
                    db.execute("SELECT revision FROM registrations").fetchall(), [(3,)]
                )
