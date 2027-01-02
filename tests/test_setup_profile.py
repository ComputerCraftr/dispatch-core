# SPDX-License-Identifier: BSD-3-Clause
"""Profile preflight precedes setup mutation and never runs the selected agent."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dispatch_core.agent_profile import load_profile
from dispatch_core.setup import install
from verified_tooling.process.role_accounts import SHELL, parse


class SetupProfileTests(unittest.TestCase):
    def test_profiles_validate_without_launching(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            tool = root / "operator-river" / "local agents" / "custom-client"
            tool.parent.mkdir(parents=True)
            marker = root / "launched"
            tool.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
            tool.chmod(0o700)
            path = root / "profile.json"
            for adapter, conversation in (
                ("codex-exec", "2e802ab0-2f6a-4f5a-9b26-e8979eae251d"),
                ("agy-print", "conversation-1"),
                ("opencode-run", "session-2"),
            ):
                identity = (
                    {"executable_sha256": hashlib.sha256(tool.read_bytes()).hexdigest()}
                    if adapter == "opencode-run"
                    else {}
                )
                path.write_text(
                    json.dumps(
                        {
                            **identity,
                            "schema": "dispatch-agent-profile-v1",
                            "adapter": adapter,
                            "executable": str(tool),
                            "project": str(root),
                            "project_id": "project-1",
                            "conversation": conversation,
                            "capabilities": ["explicit-conversation"],
                            "timeout": 10,
                        }
                    ),
                    encoding="utf-8",
                )
                path.chmod(0o600)
                profile = load_profile(path)
                self.assertEqual(profile.adapter, adapter)
                self.assertEqual(profile.executable, tool)
            self.assertFalse(marker.exists())

    def test_alternate_operator_and_distinct_local_role_ids(self) -> None:
        policy = {
            "controller": 2451,
            "agy-receipt": 610,
            "nc-proof": 620,
            "nc-verifier": 630,
        }
        roles = parse(json.dumps(policy).encode())
        self.assertEqual({item.uid for item in roles}, {610, 620, 630})
        for item in roles:
            name = item.role.value
            user = SimpleNamespace(
                pw_name=name,
                pw_uid=item.uid,
                pw_gid=item.gid,
                pw_shell=SHELL,
                pw_dir=item.role.home,
            )
            group = SimpleNamespace(gr_name=name, gr_gid=item.gid, gr_mem=[])
            with (
                patch("pwd.getpwuid", return_value=user),
                patch("pwd.getpwnam", return_value=user),
                patch("pwd.getpwall", return_value=[user]),
                patch("grp.getgrgid", return_value=group),
                patch("grp.getgrnam", return_value=group),
                patch("os.getgrouplist", return_value=[item.gid]) as membership,
            ):
                item.verify()
                membership.return_value = [item.gid, 2451]
                with self.assertRaises(ValueError):
                    item.verify()
        with self.assertRaises(ValueError):
            parse(json.dumps(policy | {"controller": 620}).encode())

    def test_invalid_profile_fails_before_setup_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            missing = home / "missing.json"
            with self.assertRaises(FileNotFoundError):
                install(
                    home,
                    "linux",
                    home / "missing.whl",
                    "0" * 64,
                    "a" * 40,
                    bootstrap=Path(sys.executable),
                    tooling_wheel=home / "missing-tooling.whl",
                    tooling_digest="0" * 64,
                    agent_profile=missing,
                )
            self.assertEqual(list(home.iterdir()), [])
