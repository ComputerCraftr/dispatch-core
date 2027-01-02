# SPDX-License-Identifier: BSD-3-Clause
"""Read-only recovery of one missing stage contract, never an enrollment."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Any

from . import database, derived_enrollment, routing, setup, workloads
from .fields import fields

PREFIX = b"dispatch-stage-predecessor-v1:"


def _scope(contract: dict[str, Any]) -> dict[str, Any]:
    value = workloads.renewal_contract(contract, executor=True).copy()
    if (
        value["capability"] != "candidate-stage-v1"
        or value.get("attachment") != "sha256-bytes-v1"
        or "source_mode" in value
    ):
        raise ValueError("only stage contracts may be recovered")
    inputs = fields(value["inputs"], {"origin", "anchor", "selection"})
    if not re.fullmatch("[a-f0-9]{40}", inputs["anchor"]):
        raise ValueError("invalid stage anchor")
    derived_enrollment.validate_selection(inputs["selection"], value["caps"])
    del value["producer"], value["executor"]
    return value


def _identity(report: dict[str, Any]) -> str:
    fields(report, {"peer", "runtime", "project", "release", "package"})
    if any(
        not isinstance(x, str) or not re.fullmatch("[a-f0-9]{64}", x)
        for x in report.values()
    ):
        raise ValueError("invalid retained measurement")
    _, templates = derived_enrollment.stage_templates("DISPATCH_PARAMETERS_FILE")
    return workloads.capability_fingerprint(
        templates,
        report["project"],
        report["runtime"],
        {name: report["package"] for name in templates},
    )


def snapshot(
    journal: Path, peer: str, lane: str, trusted: dict[str, Any], request: object
) -> bytes:
    """Disclose only identity hashes for the current authenticated predecessor."""
    item = fields(request, {"lane", "nonce", "scope", "measurement"})
    if (
        item["lane"] != lane
        or not isinstance(item["nonce"], str)
        or not re.fullmatch("[a-f0-9]{64}", item["nonce"])
    ):
        raise ValueError("invalid recovery challenge")
    policy = workloads.renewal_fields(trusted["policy"])
    previous = setup.private_json(Path(trusted["previous"]))
    active = setup.private_json(Path(trusted["active"]))
    binding = workloads.fingerprint(previous)
    if (
        policy["peer"] != peer
        or previous["lane"] != lane
        or active != setup.private_json(Path(trusted["producer"]))
        or active["contract"] != trusted["previous"]
        or active["contract_sha256"] != binding
        or workloads.fingerprint(_scope(previous)) != item["scope"]
    ):
        raise ValueError("unmatched recovery authority")
    with database.transaction(journal) as db:
        row = db.execute(
            "SELECT revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            (peer, lane),
        ).fetchone()
    if row != (previous["revision"], binding, item["measurement"]):
        raise ValueError("stale or mismatched registration")
    return routing.encode({"producer": previous["producer"], "binding": binding})


def recover(config: Path, retained: Path) -> dict[str, Any]:
    """Reconstruct locally from the approved prior scope and historical measurements."""
    from .sender import authenticated_sender

    local = fields(setup.private_json(retained), {"previous", "binding", "report"})
    old = setup.private_json(Path(local["previous"]))
    if workloads.fingerprint(old) != local["binding"]:
        raise ValueError("wrong retained contract")
    scope = _scope(old)
    scope["revision"] += 1
    report = fields(
        local["report"], {"peer", "runtime", "project", "release", "package"}
    )
    executor = _identity(report)
    if report["peer"] != setup.private_json(config)["local_pin"]:
        raise ValueError("wrong local peer")
    request = dict(
        lane=scope["lane"],
        nonce=os.urandom(32).hex(),
        scope=workloads.fingerprint(scope),
        measurement=workloads.fingerprint(report),
    )
    reply = fields(
        authenticated_sender(config)(PREFIX, request), {"producer", "binding"}
    )
    contract = workloads.renewal_contract(
        scope | dict(producer=reply["producer"], executor=executor), executor=True
    )
    if workloads.fingerprint(contract) != reply["binding"]:
        raise ValueError("recovered contract does not match the broker")
    return contract


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--retained", required=True, type=Path)
    args = parser.parse_args()
    sys.stdout.buffer.write(routing.encode(recover(args.config, args.retained)) + b"\n")


if __name__ == "__main__":
    main()
