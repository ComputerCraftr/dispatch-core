# SPDX-License-Identifier: BSD-3-Clause
"""Compile an operator-owned lane policy into a source-bound route."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import cast

from . import approval, outbox, routing, setup, workloads
from .fields import arguments, fields, pairs


def submit(config: Path, lane: str, source_id: str | None = None) -> str:
    """Resolve a source through the fixed operator verifier, with history opt-in."""
    routing.lanes([lane])
    template = config.parent / "kinds" / (lane + ".json")
    raw = setup.private_json(template)
    policy = workloads.resolve(lane, raw, producer=True)
    caps = fields(policy["caps"], {"cpu", "memory", "disk", "timeout"})
    argv = list(arguments(policy["source_argv"]))
    digest = policy["executable_sha256"]
    identity = setup.run_tool([*argv, "current"], home=Path.home())
    observed = json.loads(identity, object_pairs_hook=pairs)
    names = {"source", "tree", "pin", "bundle"}
    if isinstance(observed, dict) and "attachment" in observed:
        if policy.get("attachment") != "sha256-bytes-v1":
            raise ValueError("attachment not authorized for producer lane")
        names.add("attachment")
    ids = fields(cast(object, observed), names)
    if source_id is not None:
        if policy["source_mode"] != "verified-history" or not re.fullmatch(
            "[0-9a-f]{40}", source_id
        ):
            raise ValueError("source selection not authorized")
        identity = setup.run_tool([*argv, "verify", source_id], home=Path.home())
        previous = fields(json.loads(identity, object_pairs_hook=pairs), set(ids))
        if previous["source"] != source_id or previous["pin"] != ids["pin"]:
            raise ValueError("unverified source or incompatible pin")
        ids = previous
    parameters = {**ids, **caps}
    encoded = routing.parameters(routing.encode(parameters))
    ticket = os.urandom(32).hex()
    binding = policy["binding"]
    task = routing.identity(lane, ticket, binding, encoded)
    routing.Offer(lane, ticket, task, binding, encoded)
    # The receipt verifier reopens immutable objects, even after HEAD advances.
    check = dict(
        argv=[*argv, "verify", ids["source"]],
        executable_sha256=digest,
        stdout_sha256=approval.sha(identity),
    )
    record = dict(
        schema="dispatch-approval-v1",
        approved=True,
        lane=lane,
        task=task,
        ticket=ticket,
        binding=binding,
        project=policy["project"],
        parameters=parameters,
        checks=[check],
        auto_submit=False,
        admit_by=int(time.time()) + 120,
        kind_sha256=approval.sha(routing.encode(raw)),
    )
    approval.require(setup.private_json(template) == raw)
    approval.require(workloads.resolve(lane, raw, producer=True) == policy)
    packet = routing.encode(record)
    destination = outbox.stage(config.parent / "approved", task, packet)
    return approval.approved(
        config, destination, submit=True, expected_policy=approval.sha(packet)
    ).task
