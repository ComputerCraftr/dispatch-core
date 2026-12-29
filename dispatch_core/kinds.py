# SPDX-License-Identifier: BSD-3-Clause
"""Compile an operator-owned lane policy into a source-bound route."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from . import approval, outbox, routing, setup
from .fields import arguments, fields, pairs


def submit(config: Path, lane: str) -> str:
    """The producer supplies only a lane name. No command, path, cap or source override."""
    routing.lanes([lane])
    template = config.parent / "kinds" / (lane + ".json")
    raw = setup.private_json(template)
    policy = fields(
        raw,
        {
            "schema",
            "lane",
            "project",
            "binding",
            "caps",
            "source_argv",
            "executable_sha256",
        },
    )
    approval.require(policy["schema"] == "dispatch-kind-v1" and policy["lane"] == lane)
    caps = fields(policy["caps"], {"cpu", "memory", "disk", "timeout"})
    argv = list(arguments(policy["source_argv"]))
    digest = policy["executable_sha256"]
    approval.checked_input_tool(argv, digest)
    identity = setup.run_tool([*argv, "current"], home=Path.home())
    ids = fields(
        json.loads(identity, object_pairs_hook=pairs),
        {"source", "tree", "pin", "bundle"},
    )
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
    packet = routing.encode(record)
    destination = outbox.stage(config.parent / "approved", task, packet)
    return approval.approved(
        config, destination, submit=True, expected_policy=approval.sha(packet)
    ).task
