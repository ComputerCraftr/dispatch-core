# SPDX-License-Identifier: BSD-3-Clause
"""Bind locally trusted capabilities to a single path-free operator contract."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, cast

from . import setup
from .fields import arguments, fields, strings


def fingerprint(value: object) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def _inputs(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError("expected named inputs")
    result: dict[str, str] = {}
    for name, item in cast(dict[str, object], value).items():
        if (
            not re.fullmatch("[a-z][a-z0-9_]{0,31}", name)
            or name in {"runtime", "project", "output"}
            or not isinstance(item, str)
            or not item.isprintable()
            or item.startswith(("-", "/"))
            or not 1 <= len(item) <= 1024
        ):
            raise ValueError("invalid contract input")
        result[name] = item
    return result


def _contract(lane: str, local: dict[str, Any]) -> dict[str, Any]:
    data = fields(
        setup.private_json(Path(local["contract"])),
        {
            "schema",
            "lane",
            "revision",
            "capability",
            "inputs",
            "caps",
            "priority",
            "exclusive",
            "producer",
            "executor",
        },
    )
    if (
        data["schema"] != "dispatch-workload-v1"
        or data["lane"] != lane
        or type(data["revision"]) is not int
        or data["revision"] < 1
        or not re.fullmatch("[a-z][a-z0-9-]{0,60}-v[0-9]+", data["capability"])
        or data["capability"] != local["capability"]
        or any(
            not re.fullmatch("[a-f0-9]{64}", data[k]) for k in ("producer", "executor")
        )
        or fingerprint(data) != local["contract_sha256"]
    ):
        raise ValueError("workload authority mismatch")
    caps = fields(data["caps"], {"cpu", "memory", "disk", "timeout"})
    if (
        any(type(x) is not int or not 0 < x < 2**63 for x in caps.values())
        or caps["timeout"] > 86400
        or type(data["priority"]) is not int
        or not 0 <= data["priority"] <= 1000
    ):
        raise ValueError("invalid workload limits")
    strings(data["exclusive"])
    return data


def _expand(template: object, values: dict[str, str]) -> list[str]:
    parts = strings(template)
    if not parts or parts[0] != "{runtime}" or "{project}" not in parts:
        raise ValueError("missing capability paths")
    if any(parts.count("{" + k + "}") != 1 for k in values):
        raise ValueError("missing or duplicate workload input")
    expanded = ["{" + k + "}" for k in values]
    replacements = dict(zip(expanded, values.values(), strict=True))
    return list(arguments([replacements.get(p, p) for p in parts]))


def resolve(lane: str, value: object, *, producer: bool) -> dict[str, Any]:
    """The manifest contains no command. Local argv templates are digest-checked."""
    role = "producer" if producer else "executor"
    names = {"source_argv"} if producer else {"argv", "validator"}
    local = fields(
        value,
        {
            "contract",
            "contract_sha256",
            "capability",
            "project",
            "runtime",
            "executable_sha256",
        }
        | names,
    )
    contract = _contract(lane, local)
    if fingerprint({n: local[n] for n in names}) != contract[role]:
        raise ValueError("wrong local capability implementation")
    values = _inputs(contract["inputs"])
    for key in ("runtime", "project"):
        path = Path(local[key])
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("invalid local capability path")
        values[key] = str(path)
    commands = {n: _expand(local[n], values) for n in names}
    caps = contract["caps"]
    if producer:
        return dict(
            **commands,
            binding=fingerprint(contract),
            caps=caps,
            project=local["project"],
            executable_sha256=local["executable_sha256"],
        )
    executable = Path(local["runtime"])
    if (
        not executable.is_file()
        or hashlib.sha256(executable.read_bytes()).hexdigest()
        != local["executable_sha256"]
    ):
        raise ValueError("worker runtime changed")
    return dict(
        **commands,
        cwd=local["project"],
        priority=contract["priority"],
        timeout=caps["timeout"],
        resources=dict(
            cpu=caps["cpu"],
            memory=caps["memory"],
            disk=caps["disk"],
            exclusive=contract["exclusive"],
        ),
    )
