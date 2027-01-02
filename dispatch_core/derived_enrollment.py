# SPDX-License-Identifier: BSD-3-Clause
"""Bind an approved stage-only lane to an existing measured registration."""

import json
import re
from typing import Any, cast

from verified_tooling.git_support.candidate import validate_paths
from verified_tooling.git_support.candidate_stage import templates as stage_templates

__all__ = ["derive", "stage_templates"]

from . import routing, workloads
from .fields import fields, pairs


def validate_selection(raw: str, caps: object) -> None:
    selection = json.loads(raw, object_pairs_hook=pairs)
    selection = fields(selection, {"role", "paths", "caps"})
    if routing.encode(selection).decode() != raw or selection["caps"] != caps:
        raise ValueError("noncanonical stage selection or caps")
    if not isinstance(selection["role"], str) or not re.fullmatch(
        r"[a-z][a-z0-9-]{1,63}", selection["role"]
    ):
        raise ValueError("invalid stage role")
    paths = selection["paths"]
    if not isinstance(paths, list):
        raise ValueError("invalid stage path selection")
    values = cast(list[object], paths)
    if any(not isinstance(p, str) for p in values):
        raise ValueError("invalid stage path selection")
    selected_paths = cast(list[str], values)
    validate_paths(tuple(selected_paths))
    if len(set(selected_paths)) != len(selected_paths) or any(
        path == "verified_tooling" or path.startswith("verified_tooling/")
        for path in selected_paths
    ):
        raise ValueError("invalid stage path selection")


def derive(
    previous: dict[str, Any],
    shell: dict[str, Any],
    report: dict[str, Any],
    row: tuple[object, ...] | None,
    peer: str,
    producer: str,
) -> dict[str, Any]:
    """Rebind a new approved capability only to the same enrolled installation.

    The caller obtains ``producer`` from its installed source capability and
    supplies the row read under the registration transaction; neither comes
    from the transported report or the operator's selection.
    """
    old = workloads.renewal_contract(previous, executor=True)
    measured = fields(report, {"peer", "release", "project", "runtime", "package"})
    if any(
        not isinstance(v, str) or re.fullmatch(r"[a-f0-9]{64}", v) is None
        for v in [peer, producer, *measured.values()]
    ):
        raise ValueError("invalid registration measurement")
    if measured["peer"] != peer or row != (
        peer,
        old["lane"],
        old["revision"],
        workloads.fingerprint(old),
        workloads.fingerprint(measured),
    ):
        raise ValueError("prior installation registration mismatch")
    fields(
        shell,
        {
            "schema",
            "lane",
            "revision",
            "capability",
            "inputs",
            "caps",
            "priority",
            "exclusive",
            "attachment",
        },
    )
    new = workloads.renewal_contract({**shell, "producer": producer}, executor=False)
    if (
        new["lane"] == old["lane"]
        or new["revision"] != 1
        or new["capability"] != "candidate-stage-v1"
        or new.get("attachment") != "sha256-bytes-v1"
    ):
        raise ValueError("invalid stage capability")
    old_inputs = workloads.contract_inputs(old["inputs"])
    inputs = workloads.contract_inputs(new["inputs"])
    if (
        set(inputs) != {"origin", "anchor", "selection"}
        or inputs["origin"] != old_inputs.get("origin")
        or re.fullmatch(r"[a-f0-9]{40}", inputs["anchor"]) is None
    ):
        raise ValueError("stage source authority changed")
    if any(
        new["caps"][key] > old["caps"][key]
        for key in ("cpu", "memory", "disk", "timeout")
    ):
        raise ValueError("stage caps exceed prior registration")
    validate_selection(inputs["selection"], new["caps"])
    _, templates = stage_templates("DISPATCH_PARAMETERS_FILE")
    executor = workloads.capability_fingerprint(
        templates,
        measured["project"],
        measured["runtime"],
        {key: measured["package"] for key in templates},
    )
    return {**new, "executor": executor}
