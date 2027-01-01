# SPDX-License-Identifier: BSD-3-Clause
"""Strict OpenCode 2.7 fresh-turn evidence. Does not launch or acknowledge work.

Caller must allocate an empty private HOME and cwd per turn, verify a pinned
executable and local-only provider with all tools denied, and enforce timeout
and output bounds. Never use this for an existing-session profile.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .fields import fields, pairs


def _name(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value
    ):
        raise ValueError("invalid provider or alias")
    return value


def _obj(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected JSON object")
    return cast(dict[str, object], value)


def _array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise ValueError("expected JSON array")
    return cast(list[object], value)


def _configuration(
    sources: bytes, provider: str, url: object
) -> tuple[dict[str, object], dict[str, object]]:
    documents = _array(json.loads(sources, object_pairs_hook=pairs))
    if len(documents) != 2:
        raise ValueError("expected one isolated configuration")
    doc = fields(documents[0], {"type", "path", "info"})
    folder = fields(documents[1], {"type", "path"})
    if (
        doc["type"] != "document"
        or folder["type"] != "directory"
        or doc["path"] != str(folder["path"]) + "/opencode.json"
    ):
        raise ValueError("unexpected config source")
    info = fields(
        doc["info"],
        {"model", "providers", "policies", "permissions", "update", "share", "agents"},
    )
    default = fields(info["model"], {"providerID", "model"})
    route = fields(
        fields(info["providers"], {provider})[provider],
        {"package", "settings", "models"},
    )
    agents = fields(info["agents"], {"title", "summary", "compaction"})
    if (
        default["providerID"] != provider
        or route["package"] != "aisdk:@ai-sdk/openai-compatible"
        or fields(route["settings"], {"baseURL", "timeout"})["baseURL"] != url
        or info["policies"]
        != [
            dict(action="provider.use", resource="*", effect="deny"),
            dict(action="provider.use", resource=provider, effect="allow"),
        ]
        or info["permissions"] != [dict(action="*", resource="*", effect="deny")]
        or info["update"] != "disable"
        or info["share"] != "disabled"
        or any(_obj(v).get("disabled") is not True for v in agents.values())
    ):
        raise ValueError("unverified local profile")
    return default, route


def _selection(profile: object, sources: bytes, inventory: bytes) -> list[str]:
    """Owner JSON {provider, base_url, model?}. Never take these from an event.

    Supply fresh standalone debug config and /v1/models from the same
    loopback endpoint without redirects, under the isolated launch profile.
    """
    spec = fields(
        profile,
        {"provider", "base_url", "model"}
        if isinstance(profile, dict) and "model" in profile
        else {"provider", "base_url"},
    )
    provider = _name(spec["provider"])
    url = spec["base_url"]
    match = (
        re.fullmatch(r"http://127[.]0[.]0[.]1:([1-9][0-9]{0,4})/v1", url)
        if isinstance(url, str)
        else None
    )
    if not match or int(match[1]) > 65535:
        raise ValueError("literal loopback endpoint required")
    if not 0 < len(sources) <= 65536 or not 0 < len(inventory) <= 1048576:
        raise ValueError("invalid metadata size")
    default, route = _configuration(sources, provider, url)
    default_alias = _name(default["model"])
    configured = _obj(route["models"])
    if default_alias not in configured:
        raise ValueError("missing local default")
    model = spec.get("model")
    alias = (
        default_alias
        if model is None
        else _name(
            model.removeprefix(provider + "/") if isinstance(model, str) else model
        )
    )
    data = _array(_obj(json.loads(inventory, object_pairs_hook=pairs)).get("data"))
    ids = [_obj(x).get("id") for x in data]
    if any(not isinstance(i, str) for i in ids) or ids.count(alias) != 1:
        raise ValueError("missing or ambiguous local alias")
    settings = _obj(configured.get(alias))
    if (
        set(settings) - {"name", "settings", "body", "limit"}
        or settings.get("settings", {}) != {}
    ):
        raise ValueError("unknown model or route override")
    if set(_obj(settings.get("body", {}))) - {"chat_template_kwargs", "temperature"}:
        raise ValueError("unexpected model override")
    return [] if model is None else ["--model", provider + "/" + alias]


@dataclass(frozen=True)
class FreshTurn:
    event: str
    session: str

    @classmethod
    def new(cls, event: str) -> FreshTurn:
        return cls(event, "ses_" + secrets.token_hex(13))

    def __post_init__(self) -> None:
        if not re.fullmatch("[0-9a-f]{64}", self.event) or not re.fullmatch(
            "ses_[0-9a-f]{26}", self.session
        ):
            raise ValueError("invalid event or fresh session")

    def argv(
        self, executable: Path, *, profile: object, sources: bytes, inventory: bytes
    ) -> list[str]:
        if not executable.is_absolute():
            raise ValueError("invalid executable")
        selection = _selection(profile, sources, inventory)
        return [
            str(executable),
            "--standalone",
            "run",
            "--session",
            self.session,
            "--archived",
            "--title",
            "Local receipt",
            "--format",
            "json",
            *selection,
            f"Reply with exactly DISPATCH_ACCEPTED {self.event} and nothing else. Do not use tools.",
        ]

    def verify(self, code: int, raw: bytes) -> tuple[str, str]:
        if (
            type(code) is not int
            or code != 0
            or not 0 < len(raw) <= 65536
            or not raw.endswith(b"\n")
        ):
            raise ValueError("incomplete local turn")
        lines = raw.decode("utf-8").splitlines()
        expected = (
            ("step_start", "step-start", set[str]()),
            ("text", "text", {"text", "time"}),
            ("step_finish", "step-finish", {"reason", "cost", "tokens"}),
        )
        message = ""
        seen: set[str] = set()
        for line, (kind, part_type, extra) in zip(lines, expected, strict=True):
            row = fields(
                json.loads(line, object_pairs_hook=pairs),
                {"type", "timestamp", "sessionID", "part"},
            )
            part = fields(row["part"], {"type", "id", "sessionID", "messageID"} | extra)
            if (
                row["type"] != kind
                or part["type"] != part_type
                or row["sessionID"] != self.session
                or part["sessionID"] != self.session
            ):
                raise ValueError("wrong turn or unexpected action")
            identifier = part["id"]
            if (
                not isinstance(identifier, str)
                or not re.fullmatch("prt_[a-zA-Z0-9]+", identifier)
                or identifier in seen
            ):
                raise ValueError("invalid part identity")
            seen.add(identifier)
            if kind == "step_start":
                message = part["messageID"]
                if not isinstance(message, str) or not re.fullmatch(
                    "msg_[a-zA-Z0-9]+", message
                ):
                    raise ValueError("invalid message identity")
            if message != part["messageID"]:
                raise ValueError("mixed messages")
            if kind == "text" and part["text"] != f"DISPATCH_ACCEPTED {self.event}":
                raise ValueError("wrong receipt")
            if kind == "step_finish" and part["reason"] != "stop":
                raise ValueError("turn did not finish")
        return self.session, message
