# SPDX-License-Identifier: BSD-3-Clause
"""Installed portable enrollment through its authenticated handler."""

import copy
import hmac
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dispatch_core import database, renewal, routing, setup, workloads
from verified_tooling.git_support.portable_check import templates


class PortableEnrollmentTests(unittest.TestCase):
    def test_enrollment_authority_and_lost_response(self) -> None:
        # This is an installed-runtime test, not a substituted package identity.
        self.assertTrue(sys.flags.isolated and sys.prefix != sys.base_prefix)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            project = root / "source"
            project.mkdir()
            subprocess.run(["git", "init", "-q", str(project)], check=True)
            origin = "https://github.com/example/project.git"
            subprocess.run(
                ["git", "-C", str(project), "remote", "add", "origin", origin],
                check=True,
            )
            peer, key = "a" * 64, b"test-local-authentication-key"
            release = workloads.installed_digest("dispatch_core")
            package = workloads.installed_digest("verified_tooling")
            limits = dict(cpu=1, memory=1024, disk=1024, timeout=30)
            selection = routing.encode(
                dict(
                    driver="unittest",
                    caps=limits,
                    pin="b" * 40,
                    modules=["tests.test_unit"],
                    python="3.14",
                    dependency="PyYAML==6.0.3",
                    expected_count=1,
                    ids_sha256="1" * 64,
                    inventory_mode="source-v2",
                    approved_pin="c" * 40,
                    tooling_origin="https://github.com/example/tools.git",
                )
            ).decode()
            shell = dict(
                schema="dispatch-workload-v1",
                lane="portable-v1",
                revision=1,
                capability="portable-check-v1",
                inputs=dict(origin=origin, anchor="b" * 40, selection=selection),
                caps=limits,
                priority=1,
                exclusive=[],
            )
            report: dict[str, str | bool] = dict(
                peer=peer,
                release=release,
                package=package,
                project="c" * 64,
                runtime="d" * 64,
                shell=workloads.fingerprint(shell),
            )
            policy = dict(
                schema="dispatch-portable-enrollment-v1",
                peer=peer,
                release=release,
                package=package,
                shell=shell,
            )
            authority, journal = root / "authority.json", root / "journal.sqlite"
            setup.publish_file(
                authority,
                routing.encode(
                    dict(
                        project=str(project),
                        contract=str(root / "seed.json"),
                        active=str(root / "producer.json"),
                        policy=policy,
                    )
                ),
                0o600,
            )
            handler = renewal.handler(journal, peer, key, "portable-v1", authority)

            def register(value: dict[str, str | bool]) -> bytes:
                hello = renewal.HELLO + routing.encode(
                    dict(lane="portable-v1", nonce="e" * 64)
                )
                challenge = handler(hello)
                self.assertEqual(
                    challenge[:32], hmac.digest(key, hello + challenge[32:], "sha256")
                )
                if "shell" in value:
                    self.assertEqual(json.loads(challenge[32:])["profile"], shell)
                packet = renewal.REGISTER + routing.encode(
                    dict(
                        lane="portable-v1",
                        nonce=json.loads(challenge[32:])["nonce"],
                        report=value,
                    )
                )
                result = handler(packet)
                self.assertEqual(
                    result[:32], hmac.digest(key, packet + result[32:], "sha256")
                )
                with self.assertRaises(ValueError):
                    handler(packet)
                return result[32:]

            for name in ("peer", "release", "package", "shell"):
                wrong = copy.copy(report)
                wrong[name] = "f" * 64
                with self.subTest(name=name), self.assertRaises(ValueError):
                    register(wrong)
            # Dropping the first reply and retrying performs one durable enrollment.
            first = register(report)
            self.assertEqual(first, register(report))
            with database.transaction(journal) as db:
                self.assertEqual(
                    db.execute("SELECT count(*) FROM registrations").fetchone(), (1,)
                )
            self.assertEqual(
                setup.private_json(root / "producer.json"),
                setup.private_json(authority.with_suffix(".accepted")),
            )

            active = root / "producer.json"
            prior = setup.private_json(active)
            old = json.loads(first)
            next_release = "9" * 64
            updated = workloads.release_contract(old, {"reviewed_history": True})
            del updated["executor"]
            incoming = report.copy()
            incoming.update(release=next_release, reviewed_history=True)
            del incoming["shell"]
            for previous in ("8" * 64, release):
                rule = dict(
                    peer=peer,
                    release=next_release,
                    previous_release=previous,
                    package=package,
                    previous_package=package,
                    reviewed_history=True,
                    templates=templates("DISPATCH_PARAMETERS_FILE")[1],
                    contract=updated,
                )
                target = root / (previous + ".json")
                setup.publish_file(
                    target,
                    routing.encode(
                        dict(
                            previous=prior["contract"],
                            producer=str(authority.with_suffix(".accepted")),
                            active=str(active),
                            policy=rule,
                        )
                    ),
                    0o600,
                )
                with patch.object(
                    workloads, "installed_digest", return_value=next_release
                ):
                    handler = renewal.handler(journal, peer, key, "portable-v1", target)
                if previous != release:
                    with self.assertRaisesRegex(ValueError, "predecessor measurement"):
                        register(incoming)
                    self.assertEqual(setup.private_json(active), prior)
            with self.assertRaises(ValueError):
                register(incoming | {"reviewed_history": False})
            second = register(incoming)
            self.assertEqual(
                json.loads(second), updated | {"executor": old["executor"]}
            )
            self.assertEqual(register(incoming), second)


if __name__ == "__main__":
    unittest.main()
