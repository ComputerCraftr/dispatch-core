# SPDX-License-Identifier: BSD-3-Clause
"""AGY headless receipt parsing only. Model names never establish routing.

No launch or acknowledgement here. The caller must independently qualify the
endpoint and effective model, isolate the fresh workspace, enforce time/output
bounds and durably fence duplicate events and conversation IDs.
See https://antigravity.google/docs/cli/headless/ for the event format.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast
from uuid import UUID

from .fields import fields, pairs

# Only for the synthetic receipt role. Never read the interactive agent settings.
# https://antigravity.google/docs/permissions/?tab=cli
RECEIPT_SETTINGS = json.dumps(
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
    sort_keys=True,
    separators=(",", ":"),
)


@dataclass(frozen=True)
class FreshPrint:
    event: str
    cwd: Path
    model: str | None = None

    def __post_init__(self) -> None:
        if not re.fullmatch("[0-9a-f]{64}", self.event) or not self.cwd.is_absolute():
            raise ValueError("invalid event or directory")
        if self.model is not None and (
            type(self.model) is not str
            or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", self.model)
        ):
            raise ValueError("invalid model alias")

    def argv(self, executable: Path, aliases: tuple[str, ...]) -> list[str]:
        """Build inert argv from an owner profile and trusted local CLI inventory."""
        if not executable.is_absolute() or (
            self.model is not None and aliases.count(self.model) != 1
        ):
            raise ValueError("invalid executable or unavailable model")
        return [
            str(executable),
            "--no-server",
            "--sandbox",
            "--disable-slash-commands",
            "--settings",
            RECEIPT_SETTINGS,
            "--output-format",
            "stream-json",
            "--print-timeout",
            "90s",
            *(["--model", self.model] if self.model else []),
            "--print",
            f"Reply with exactly DISPATCH_ACCEPTED {self.event} and nothing else. Do not use tools.",
        ]

    def verify(self, code: int, raw: bytes) -> str:
        if (
            type(code) is not int
            or code != 0
            or not 0 < len(raw) <= 65536
            or not raw.endswith(b"\n")
        ):
            raise ValueError("incomplete AGY receipt")
        lines = raw.decode("utf-8").splitlines()
        if not 4 <= len(lines) <= 128:
            raise ValueError("unexpected event count")
        rows = [json.loads(line, object_pairs_hook=pairs) for line in lines]
        first = fields(rows[0], {"event", "conversation_id", "init"})
        sid = first["conversation_id"]
        if (
            first["event"] != "init"
            or not isinstance(sid, str)
            or str(UUID(sid)) != sid
            or UUID(sid).int == 0
        ):
            raise ValueError("invalid fresh conversation")
        keys = {"cwd", "tools", "permission_mode"}
        init = fields(first["init"], keys | {"model"} if self.model else keys)
        if (
            init["cwd"] != str(self.cwd)
            or init["tools"] != []
            or init["permission_mode"] != "request-review"
            or init.get("model") != self.model
        ):
            raise ValueError("wrong session settings")
        expected = f"DISPATCH_ACCEPTED {self.event}"
        text = _steps(rows[1:-1], sid)
        final = fields(rows[-1], {"event", "result"})
        result = fields(
            final["result"],
            {
                "conversation_id",
                "status",
                "response",
                "num_turns",
                "duration_seconds",
                "usage",
            },
        )
        if (
            text not in (expected, expected + "\n")
            or final["event"] != "result"
            or result["conversation_id"] != sid
            or result["status"] != "SUCCESS"
            or type(result["num_turns"]) is not int
            or result["num_turns"] != 1
            or result["response"] != text
        ):
            raise ValueError("unverified terminal receipt")
        return sid


def _response_index(
    step: dict[str, object], common: set[str], n: int, index: int | None
) -> int:
    allowed = common | {"text_delta"}
    if step.get("state") == "DONE":
        allowed.update(("duration_seconds", "usage"))
    if (
        set(step) - allowed
        or step.get("step_type") != "agent_response"
        or step.get("state") not in ("ACTIVE", "DONE")
        or n == 0
        or index not in (None, n)
    ):
        raise ValueError("unexpected action")
    return n


def _steps(rows: list[Any], sid: str) -> str:
    text = ""
    index = None
    done = False
    checkpoint = False
    for position, row in enumerate(rows):
        item = fields(row, {"event", "step_update"})
        raw_step = item["step_update"]
        if item["event"] != "step_update" or not isinstance(raw_step, dict):
            raise ValueError("unexpected event")
        step = cast(dict[str, object], raw_step)
        common = {"conversation_id", "step_index", "state", "step_type"}
        n = step.get("step_index")
        if step.get("conversation_id") != sid or type(n) is not int or n < 0:
            raise ValueError("wrong conversation or step")
        if position == 0:
            if (
                fields(step, common)["step_type"] != "user_input"
                or n != 0
                or step["state"] != "DONE"
            ):
                raise ValueError("missing first user turn")
        elif done:
            if (
                checkpoint
                or fields(step, common | {"duration_seconds", "usage"})["step_type"]
                != "checkpoint"
                or step["state"] != "DONE"
                or index is None
                or n <= index
            ):
                raise ValueError("unexpected trailing action")
            checkpoint = True
        else:
            index = _response_index(step, common, n, index)
            delta = step.get("text_delta", "")
            if not isinstance(delta, str):
                raise ValueError("invalid response fragment")
            text += delta
            done = step["state"] == "DONE"
    if not done:
        raise ValueError("incomplete response")
    return text
