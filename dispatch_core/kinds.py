# SPDX-License-Identifier: BSD-3-Clause
"""Compile an operator-owned lane policy into a source-bound route."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import cast

from . import approval, database, outbox, routing, setup, workloads
from .fields import arguments, fields, pairs


def _arm(config: Path, record: dict[str, object], parent_id: str) -> str:
    """Stage one local successor. Only the existing wake sweep can admit it."""
    approval.require(re.fullmatch("[0-9a-f]{64}", parent_id))
    directory = config.parent / "approved"
    parent = setup.private_json(directory / (parent_id + ".json"))
    previous = routing.parameters(routing.encode(parent["parameters"]))
    params = json.loads(previous)
    approval.require(parent.get("project") == record["project"])
    approval.require(
        parent["lane"] != record["lane"]
        or routing.subject(params)
        != routing.subject(cast(dict[str, object], record["parameters"]))
    )
    task = str(record["task"])
    record.update(after_task=parent_id, after_ticket=parent["ticket"])
    after = approval.continuation(record, config)
    if after is None:
        raise ValueError("missing predecessor")
    journal = Path(str(setup.private_json(config)["root"])) / "dispatch.sqlite"
    with database.transaction(journal) as db:
        approval.require(
            db.execute(
                "SELECT 1 FROM routes WHERE task=? AND ticket=? AND policy=? AND (outcome IS NULL OR outcome='qualified')",
                after,
            ).fetchone()
        )
    if "registered_peer" not in record:
        record["admit_by"] = int(time.time()) + int(params["timeout"]) + 120

    def unclaimed() -> None:
        for path in directory.glob("*.json"):
            approval.require(setup.private_json(path).get("after_task") != parent_id)

    outbox.stage(directory, task, routing.encode(record), before_create=unclaimed)
    return task


def _identities(
    observed: object, policy: dict[str, object], local: dict[str, object]
) -> dict[str, str]:
    if not isinstance(observed, dict):
        raise ValueError("invalid runner identity")
    if "request" in observed:
        if policy.get("attachment") or not workloads.accepts_request(
            local, producer=True
        ):
            raise ValueError("opaque request outside local scope")
        return routing.opaque(cast(object, observed))
    if local.get("capability") == "opaque-runner-v1":
        raise ValueError("missing opaque request")
    names = {"source", "tree", "pin", "bundle"}
    if "attachment" in observed:
        if policy.get("attachment") != "sha256-bytes-v1":
            raise ValueError("attachment not authorized for producer lane")
        names.add("attachment")
    return fields(cast(object, observed), names)


def submit(
    config: Path,
    lane: str,
    source_id: str | None = None,
    *,
    after_task: str | None = None,
    ready_only: bool = False,
    on_renewal: bool = False,
) -> str:
    """Resolve a source through the fixed operator verifier, with history opt-in."""
    if type(ready_only) is not bool or (ready_only and after_task is not None):
        raise ValueError("ready-only and successor are mutually exclusive")
    routing.lanes([lane])
    template = config.parent / "kinds" / (lane + ".json")
    current = setup.private_json(template)
    raw = current
    peer = None
    if on_renewal:
        from .renewal import staged_producer

        approval.require(ready_only or after_task is not None)
        raw, peer = staged_producer(config, lane, current)
    policy = workloads.resolve(lane, raw, producer=True)
    caps = fields(policy["caps"], {"cpu", "memory", "disk", "timeout"})
    argv = list(arguments(policy["source_argv"]))
    digest = policy["executable_sha256"]
    identity = setup.run_tool([*argv, "current"], home=Path.home())
    observed = json.loads(identity, object_pairs_hook=pairs)
    ids = _identities(observed, policy, raw)
    if source_id is not None:
        pattern = "[0-9a-f]{32,128}" if "request" in ids else "[0-9a-f]{40}"
        if policy["source_mode"] != "verified-history" or not re.fullmatch(
            pattern, source_id
        ):
            raise ValueError("source selection not authorized")
        identity = setup.run_tool([*argv, "verify", source_id], home=Path.home())
        previous = _identities(
            json.loads(identity, object_pairs_hook=pairs), policy, raw
        )
        if (
            previous.keys() != ids.keys()
            or routing.subject(previous) != source_id
            or previous.get("pin") != ids.get("pin")
        ):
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
        argv=[*argv, "verify", routing.subject(ids)],
        executable_sha256=digest,
        stdout_sha256=approval.sha(identity),
    )
    record: dict[str, object] = dict(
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
    if peer is not None:
        record.update(registered_peer=peer, admit_by=int(time.time()) + 1800)
    approval.require(setup.private_json(template) in (current, raw))
    approval.require(workloads.resolve(lane, raw, producer=True) == policy)
    if after_task is not None:
        return _arm(config, record, after_task)
    if ready_only:
        record.update(auto_submit=True, ready_only=True)
        outbox.stage(config.parent / "approved", task, routing.encode(record))
        return task
    packet = routing.encode(record)
    destination = outbox.stage(config.parent / "approved", task, packet)
    return approval.approved(
        config, destination, submit=True, expected_policy=approval.sha(packet)
    ).task
