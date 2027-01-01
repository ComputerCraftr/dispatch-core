# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic documented AGY frames, never a model invocation."""

import hashlib
import json
import unittest
from pathlib import Path
from typing import Any
from uuid import uuid4

from dispatch_core.agy_receipt import RECEIPT_SETTINGS, FreshPrint


def approve_fixture(root: Path, exe: Path) -> Path:
    policy = root / "agy-receipt-policy.json"
    policy.write_text(
        json.dumps(
            {
                "schema": "agy-receipt-deny-v1",
                "executable": str(exe),
                "sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
                "model": None,
                "settings_sha256": hashlib.sha256(
                    RECEIPT_SETTINGS.encode()
                ).hexdigest(),
            }
        )
    )
    policy.chmod(0o600)
    return policy


class PrintTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sid = str(uuid4())
        self.turn = FreshPrint("b" * 64, Path("/isolated"))
        self.exe = Path("/trusted/agy")

    def rows(self, turn: FreshPrint) -> list[dict[str, Any]]:
        init: dict[str, Any] = dict(
            cwd=str(turn.cwd), tools=[], permission_mode="request-review"
        )
        if turn.model:
            init["model"] = turn.model

        def step(kind: str, n: int, **extra: object) -> dict[str, Any]:
            return dict(
                event="step_update",
                step_update=dict(
                    conversation_id=self.sid, step_index=n, step_type=kind, **extra
                ),
            )

        text = "DISPATCH_ACCEPTED " + turn.event
        return [
            dict(event="init", conversation_id=self.sid, init=init),
            step("user_input", 0, state="DONE"),
            step("agent_response", 3, state="ACTIVE", text_delta=text[:9]),
            step("agent_response", 3, state="DONE", text_delta=text[9:]),
            step("checkpoint", 4, state="DONE", duration_seconds=1, usage={}),
            dict(
                event="result",
                result=dict(
                    conversation_id=self.sid,
                    status="SUCCESS",
                    response=text,
                    num_turns=1,
                    duration_seconds=1,
                    usage={},
                ),
            ),
        ]

    @staticmethod
    def wire(rows: list[dict[str, Any]]) -> bytes:
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def test_default_and_explicit(self) -> None:
        for setting in ({}, {"model": "fixture-alias"}):
            turn = FreshPrint(self.turn.event, self.turn.cwd, **setting)
            argv = turn.argv(self.exe, ("fixture-alias",))
            self.assertFalse(
                {
                    "--continue",
                    "--conversation",
                    "--resume",
                    "--remote-agent",
                    "--dangerously-skip-permissions",
                }
                & set(argv)
            )
            self.assertIn("--sandbox", argv)
            self.assertNotIn("--mode", argv)
            self.assertEqual(argv.count("--settings"), 1)
            self.assertEqual(
                json.loads(argv[argv.index("--settings") + 1]),
                {
                    "agentMode": "",
                    "toolPermission": "request-review",
                    "permissions": {
                        "deny": [
                            "command(*)",
                            "unsandboxed(*)",
                            "read_file(*)",
                            "write_file(*)",
                            "read_url(*)",
                            "execute_url(*)",
                            "download_url(*)",
                            "mcp(*)",
                        ]
                    },
                },
            )
            if setting:
                self.assertEqual(argv[argv.index("--model") + 1], setting["model"])
            else:
                self.assertNotIn("--model", argv)
            self.assertEqual(turn.verify(0, self.wire(self.rows(turn))), self.sid)

    def test_only_empty_tool_inventory_is_accepted(self) -> None:
        invalid: tuple[object, ...] = (
            None,
            False,
            0,
            "",
            "[]",
            {},
            [None],
            [dict[str, object]()],
            [""],
            ["run_command"],
            ["write_to_file", "read_url"],
            ["mcp"],
        )
        for model in (None, "fixture-alias"):
            turn = FreshPrint(self.turn.event, self.turn.cwd, model)
            rows = self.rows(turn)
            self.assertEqual(turn.verify(0, self.wire(rows)), self.sid)
            for tools in invalid:
                with self.subTest(model=model, tools=tools):
                    rows[0]["init"]["tools"] = tools
                    with self.assertRaises(ValueError):
                        turn.verify(0, self.wire(rows))
            del rows[0]["init"]["tools"]
            with self.assertRaises(ValueError):
                turn.verify(0, self.wire(rows))

    def test_done_metrics_and_single_matching_line_ending(self) -> None:
        rows = self.rows(self.turn)
        del rows[-2]
        step = rows[-2]["step_update"]
        step.update(duration_seconds=2, usage={})
        step["text_delta"] += "\n"
        with self.assertRaises(ValueError):
            self.turn.verify(0, self.wire(rows))
        rows[-1]["result"]["response"] += "\n"
        self.assertEqual(self.turn.verify(0, self.wire(rows)), self.sid)
        for suffix in ("\n", " ", "extra"):
            edited = self.wire(rows).replace(
                b'\\n"', b"\\n" + json.dumps(suffix)[1:-1].encode() + b'"'
            )
            with self.assertRaises(ValueError):
                self.turn.verify(0, edited)

    def test_alias_must_match_inventory(self) -> None:
        for alias in ("--continue", "", "bad alias", "absent", "duplicate"):
            with self.assertRaises(ValueError):
                FreshPrint(self.turn.event, self.turn.cwd, alias).argv(
                    self.exe, ("duplicate", "duplicate")
                )

    def test_reject_wrong_turn_model_action_or_terminal(self) -> None:
        changes: list[tuple[int, str, str, object]] = [
            (0, "init", "model", "unrequested"),
            (0, "init", "permission_mode", "always-proceed"),
            (0, "init", "cwd", "/other"),
            (2, "step_update", "conversation_id", str(uuid4())),
            (2, "step_update", "step_type", "tool"),
            (3, "step_update", "tool_info", {}),
            (3, "step_update", "text_delta", "other"),
            (3, "step_update", "state", "ACTIVE"),
            (-1, "result", "error", "failed"),
            (-1, "result", "status", "ERROR"),
            (-1, "result", "conversation_id", str(uuid4())),
            (-1, "result", "response", "wrong"),
            (-1, "result", "num_turns", 2),
            (-1, "result", "num_turns", True),
        ]
        for index, field, name, value in changes:
            rows = self.rows(self.turn)
            rows[index][field][name] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.turn.verify(0, self.wire(rows))

    def test_incomplete_replayed_or_failed(self) -> None:
        rows = self.rows(self.turn)
        raw = self.wire(rows)
        for code, data in [
            (1, raw),
            (0, raw + raw),
            (0, self.wire(rows[:-1])),
            (0, raw.replace(b'"status":', b'"status":"ERROR","status":')),
            (0, raw[:-1]),
        ]:
            with self.assertRaises(ValueError):
                self.turn.verify(code, data)
