# SPDX-License-Identifier: BSD-3-Clause
"""Refuse OpenCode execution when session non-creation cannot be established."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from dispatch_core.agent_profile import deliver, load_profile


class OpenCodeProfileTests(unittest.TestCase):
    def test_pinned_executable_never_launches_without_atomic_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            marker = root / "launched"
            tool = root / "opencode"
            tool.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
            tool.chmod(0o700)
            profile = root / "profile.json"
            value = {
                "schema": "dispatch-agent-profile-v1",
                "adapter": "opencode-run",
                "executable": str(tool),
                "executable_sha256": hashlib.sha256(tool.read_bytes()).hexdigest(),
                "project": str(root),
                "project_id": "project-1",
                "conversation": "session-1",
                "capabilities": ["explicit-conversation"],
                "timeout": 10,
            }
            profile.write_text(json.dumps(value), encoding="utf-8")
            profile.chmod(0o600)
            self.assertEqual(deliver(load_profile(profile), "a" * 64), "unknown")
            self.assertFalse(marker.exists())
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "dispatch_core.agent_profile",
                    "--config",
                    str(profile),
                ],
                input=("a" * 64 + "\n").encode(),
                capture_output=True,
                check=False,
                timeout=10,
            )
            self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertFalse(marker.exists())
            value["executable_sha256"] = "0" * 64
            profile.write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                load_profile(profile)
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
