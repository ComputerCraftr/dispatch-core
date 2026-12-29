# SPDX-License-Identifier: BSD-3-Clause
"""Bind an approved stage-only lane to an existing measured registration."""

import json
import re
from typing import Any

from . import routing, workloads
from .fields import fields, pairs


def stage_templates() -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    base = [
        "{runtime}",
        "-IB",
        "-m",
        "verified_tooling.git_support.candidate_stage",
        "--repo",
        "{project}",
        "--origin",
        "{origin}",
        "--anchor",
        "{anchor}",
        "--selection",
        "{selection}",
    ]
    worker = [*base, "--input-env", "DISPATCH_PARAMETERS_FILE"]
    return {"source_argv": base}, {
        "argv": [*worker, "run"],
        "validator": [*worker, "validate", "{output}"],
    }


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
    if set(inputs) != {"origin", "anchor", "selection"} or any(
        inputs[k] != old_inputs.get(k) for k in ("origin", "anchor")
    ):
        raise ValueError("stage source authority changed")
    selection = json.loads(inputs["selection"], object_pairs_hook=pairs)
    selection = fields(selection, {"role", "paths", "caps"})
    if (
        routing.encode(selection).decode() != inputs["selection"]
        or selection["caps"] != new["caps"]
    ):
        raise ValueError("noncanonical stage selection or caps")
    if not isinstance(selection["role"], str) or not re.fullmatch(
        r"[a-z][a-z0-9-]{0,60}", selection["role"]
    ):
        raise ValueError("invalid stage role")
    paths = selection["paths"]
    if (
        not isinstance(paths, list)
        or not paths
        or any(
            not isinstance(p, str) or not p or p.startswith("/") or ".." in p.split("/")
            for p in paths
        )
        or len(set(paths)) != len(paths)
    ):
        raise ValueError("invalid stage path selection")
    _, templates = stage_templates()
    executor = workloads.capability_fingerprint(
        templates,
        measured["project"],
        measured["runtime"],
        {key: measured["package"] for key in templates},
    )
    return {**new, "executor": executor}
