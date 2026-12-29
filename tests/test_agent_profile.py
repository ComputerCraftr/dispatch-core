# SPDX-License-Identifier: BSD-3-Clause
"""Local fixtures exercise target selection and fail-closed notification handling."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from dispatch_core.agent_profile import consumer_argv, load_profile

_EVENT = "a" * 64
_THREAD = "2e802ab0-2f6a-4f5a-9b26-e8979eae251d"


class AgentProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.tool = self.root / "adapter"
        self.config = self.root / "profile.json"
        self.project = self.root / "project"
        self.project.mkdir()
        self.profile: dict[str, object] = {
            "schema": "dispatch-agent-profile-v1",
            "adapter": "codex-exec",
            "executable": str(self.tool),
            "project": str(self.project),
            "project_id": "project-1",
            "conversation": _THREAD,
            "capabilities": ["explicit-conversation"],
            "timeout": 10,
        }

    def fixture(self, body: str) -> None:
        self.tool.write_text(
            "#!/usr/bin/python3\nimport json, sys\n" + body, encoding="utf-8"
        )
        self.tool.chmod(0o700)
        self.config.write_text(json.dumps(self.profile), encoding="utf-8")
        self.config.chmod(0o600)

    def invoke(self) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "dispatch_core.agent_profile",
                "--config",
                str(self.config),
            ],
            input=(_EVENT + "\n").encode(),
            capture_output=True,
            check=False,
            timeout=15,
        )

    def test_codex_verified_event_and_thread(self) -> None:
        self.fixture(
            "event = sys.stdin.read().strip()\n"
            "assert sys.argv[1:4] == ['exec','resume','--json']\n"
            "assert sys.argv[6] == '" + _THREAD + "'\n"
            "open(sys.argv[5], 'w').write('DISPATCH_ACCEPTED ' + event + '\\n')\n"
            "print(json.dumps({'type':'thread.started','thread_id':sys.argv[6]}))\n"
            "print(json.dumps({'type':'turn.started'}))\n"
            "print(json.dumps({'type':'turn.completed'}))\n"
        )
        result = self.invoke()
        self.assertEqual(
            (result.returncode, result.stdout), (0, (_EVENT + "\n").encode())
        )

    def test_wrong_thread_is_not_acknowledged(self) -> None:
        self.fixture(
            "event = sys.stdin.read().strip()\n"
            "open(sys.argv[5], 'w').write('DISPATCH_ACCEPTED ' + event + '\\n')\n"
            "print(json.dumps({'type':'thread.started','thread_id':'wrong'}))\n"
            "print(json.dumps({'type':'turn.started'}))\n"
            "print(json.dumps({'type':'turn.completed'}))\n"
        )
        result = self.invoke()
        self.assertEqual((result.returncode, result.stdout), (1, b""))

    def test_busy_requires_exact_diagnostic_and_no_output(self) -> None:
        self.fixture(
            "sys.stderr.write('Error: thread/resume: thread/resume failed: thread "
            + _THREAD
            + " already has an active writer (code -32600)\\n')\nsys.exit(1)\n"
        )
        result = self.invoke()
        self.assertEqual((result.returncode, result.stdout), (75, b""))
        self.fixture(
            "print('turn.started')\nsys.stderr.write('active writer\\n')\nsys.exit(75)\n"
        )
        result = self.invoke()
        self.assertEqual((result.returncode, result.stdout), (1, b""))

    def test_fixed_verified_receipt_and_wrong_event(self) -> None:
        self.profile["adapter"] = "fixed-v1"
        self.profile["capabilities"] = ["explicit-conversation", "receipt-v1"]
        self.fixture(
            "event = sys.stdin.read().strip()\n"
            "assert sys.argv[1:] == ['--project','project-1','--conversation','"
            + _THREAD
            + "']\n"
            "print(json.dumps({'schema':'dispatch-agent-receipt-v1','project':'project-1',"
            "'conversation':'" + _THREAD + "','event':event,'status':'accepted'}))\n"
        )
        self.assertEqual(self.invoke().returncode, 0)
        self.fixture(
            "print(json.dumps({'schema':'dispatch-agent-receipt-v1','project':'project-1',"
            "'conversation':'" + _THREAD + "','event':'wrong','status':'accepted'}))\n"
        )
        self.assertEqual(self.invoke().returncode, 1)

    def test_agy_success_is_unverified_and_never_acknowledged(self) -> None:
        self.profile["adapter"] = "agy-print"
        self.fixture("print('{}')\n")
        args = consumer_argv(load_profile(self.config), _EVENT, self.root / "last")
        self.assertEqual(
            args[1:7],
            [
                "--conversation",
                _THREAD,
                "--project",
                "project-1",
                "--output-format",
                "json",
            ],
        )
        self.assertEqual(self.invoke().returncode, 1)

    def test_fixed_busy_requires_matching_receipt(self) -> None:
        self.profile["adapter"] = "fixed-v1"
        self.profile["capabilities"] = ["explicit-conversation", "receipt-v1"]
        self.fixture(
            "event = sys.stdin.read().strip()\n"
            "print(json.dumps({'schema':'dispatch-agent-receipt-v1','project':'project-1',"
            "'conversation':'" + _THREAD + "','event':event,'status':'busy'}))\n"
            "sys.exit(75)\n"
        )
        self.assertEqual(self.invoke().returncode, 75)
        self.fixture("sys.exit(75)\n")
        self.assertEqual(self.invoke().returncode, 1)

    def test_completed_turn_and_exact_response_are_both_required(self) -> None:
        self.fixture(
            "event = sys.stdin.read().strip()\n"
            "open(sys.argv[5], 'w').write('DISPATCH_ACCEPTED ' + event + '\\n')\n"
            "print(json.dumps({'type':'thread.started','thread_id':sys.argv[6]}))\n"
            "print(json.dumps({'type':'turn.started'}))\n"
        )
        self.assertEqual(self.invoke().returncode, 1)
        self.fixture(
            "event = sys.stdin.read().strip()\n"
            "open(sys.argv[5], 'w').write('DISPATCH_ACCEPTED ' + 'b' * 64 + '\\n')\n"
            "print(json.dumps({'type':'thread.started','thread_id':sys.argv[6]}))\n"
            "print(json.dumps({'type':'turn.started'}))\n"
            "print(json.dumps({'type':'turn.completed'}))\n"
        )
        self.assertEqual(self.invoke().returncode, 1)

    def test_profile_rejects_insecure_or_implicit_targets(self) -> None:
        self.fixture("pass\n")
        self.config.chmod(0o644)
        with self.assertRaises(ValueError):
            load_profile(self.config)
        self.config.chmod(0o600)
        self.profile["conversation"] = "--latest"
        self.fixture("pass\n")
        with self.assertRaises(ValueError):
            load_profile(self.config)
        self.profile["conversation"] = _THREAD
        self.fixture("pass\n")
        self.tool.chmod(0o777)
        with self.assertRaises(ValueError):
            load_profile(self.config)


if __name__ == "__main__":
    unittest.main()
