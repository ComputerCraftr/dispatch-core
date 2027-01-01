# SPDX-License-Identifier: BSD-3-Clause
"""Refresh an existing operator-approved binding over the pinned intake channel."""

from __future__ import annotations

import hmac
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, cast

from . import (
    ceiling,
    database,
    derived_enrollment,
    legacy_migration,
    routing,
    sender,
    setup,
    transport,
    workloads,
)
from .fields import fields, pairs

HELLO = b"dispatch-capability-challenge-v1:"
REGISTER = b"dispatch-capability-register-v1:"


def _portable_contract(
    shell: dict[str, Any], report: dict[str, Any], producer: str
) -> dict[str, Any]:
    from verified_tooling.git_support.portable_check import templates, verify_selection

    expected = {
        "schema",
        "lane",
        "revision",
        "capability",
        "inputs",
        "caps",
        "priority",
        "exclusive",
    }
    if "attachment" in shell:
        expected.add("attachment")
    fields(shell, expected)
    contract = workloads.renewal_contract(
        shell | {"producer": producer}, executor=False
    )
    inputs = workloads.contract_inputs(contract["inputs"])
    if (
        contract["revision"] != 1
        or contract["capability"] != "portable-check-v1"
        or set(inputs) != {"origin", "anchor", "selection"}
        or re.fullmatch(r"[a-f0-9]{40}", inputs["anchor"]) is None
    ):
        raise ValueError("invalid portable enrollment scope")
    verify_selection(inputs["selection"], contract["caps"], "attachment" in contract)
    if report["shell"] != workloads.fingerprint(shell):
        raise ValueError("portable shell mismatch")
    _, worker = templates("DISPATCH_PARAMETERS_FILE")
    executor = workloads.capability_fingerprint(
        worker,
        report["project"],
        report["runtime"],
        {name: report["package"] for name in worker},
    )
    return contract | {"executor": executor}


def _accept_portable(
    journal: Path,
    peer: str,
    lane: str,
    authority: Path,
    trusted: dict[str, Any],
    policy: dict[str, Any],
    value: object,
) -> bytes:
    from verified_tooling.git_support.portable_check import templates
    from verified_tooling.git_support.source_revision import Repository

    rule = fields(policy, {"schema", "peer", "release", "package", "shell"})
    report = fields(
        value, {"peer", "release", "project", "runtime", "package", "shell"}
    )
    if (
        report["peer"] != peer
        or peer != rule["peer"]
        or report["release"] != rule["release"]
        or report["package"] != rule["package"]
        or workloads.installed_digest("verified_tooling") != rule["package"]
        or any(
            not isinstance(v, str) or re.fullmatch(r"[a-f0-9]{64}", v) is None
            for v in report.values()
        )
    ):
        raise ValueError("unapproved portable measurement")
    shell = cast(dict[str, Any], rule["shell"])
    project = Path(str(trusted["project"]))
    inputs = workloads.contract_inputs(shell["inputs"])
    Repository(project, inputs["origin"], inputs["anchor"])
    source, _ = templates("DISPATCH_PARAMETERS_FILE")
    producer = workloads.capability_digest(source, Path(sys.executable), project)
    contract = _portable_contract(shell, report, producer)
    if contract["lane"] != lane:
        raise ValueError("wrong portable lane")
    local = {
        "contract": str(trusted["contract"]),
        "contract_sha256": "0" * 64,
        "capability": contract["capability"],
        "project": str(project),
        "runtime": sys.executable,
        "executable_sha256": report["runtime"],
        **source,
    }
    fresh = _materialize(local, contract, producer=True)
    raw = routing.encode(contract)
    if len(raw) > 8160:
        raise ValueError("oversized registration reply")
    with database.transaction(journal) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS registrations(peer TEXT,lane TEXT,revision INTEGER,binding TEXT,measurement TEXT,PRIMARY KEY(peer,lane))"
        )
        old = db.execute(
            "SELECT revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            (peer, lane),
        ).fetchone()
        desired = (1, workloads.fingerprint(contract), workloads.fingerprint(report))
        if old is not None and old != desired:
            raise ValueError("conflicting portable registration")
        if old is None:
            db.execute(
                "INSERT INTO registrations VALUES(?,?,?,?,?)", (peer, lane, *desired)
            )
    _pin(authority.with_suffix(".accepted"), routing.encode(fresh))
    _pin(Path(str(trusted["active"])), routing.encode(fresh))
    return raw


def _publish(path: Path, payload: bytes) -> None:
    setup.publish_file(path, payload, 0o600)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _pin(path: Path, payload: bytes) -> None:
    if path.exists() or path.is_symlink():
        if routing.encode(setup.private_json(path)) != payload:
            raise ValueError("conflicting capability record")
    else:
        _publish(path, payload)


def _activate(target: Path, prior: dict[str, Any], fresh: dict[str, Any]) -> None:
    current = setup.private_json(target)
    if current != prior and current != fresh:
        raise ValueError("producer changed during renewal")
    _publish(target, routing.encode(fresh))


def _materialize(
    local: dict[str, Any], contract: dict[str, Any], *, producer: bool
) -> dict[str, Any]:
    digest = workloads.fingerprint(contract)
    path = Path(local["contract"]).with_name(digest + ".json")
    _pin(path, routing.encode(contract))
    runtime = Path(sys.executable)
    fresh = local | dict(
        contract=str(path),
        contract_sha256=digest,
        runtime=str(runtime),
        executable_sha256=routing.digest(runtime.read_bytes()),
    )
    workloads.resolve(contract["lane"], fresh, producer=producer)
    return fresh


def staged_producer(
    config: Path, lane: str, current: dict[str, object]
) -> tuple[dict[str, Any], str]:
    """Preview one pinned broker upgrade without recording or activating a peer."""
    receive = setup.private_json(config.parent / "receive.json")
    entries = receive.get("renewals")
    if not isinstance(entries, list):
        raise ValueError("no local renewal")
    (entry,) = (
        item for item in cast(list[dict[str, Any]], entries) if item["lane"] == lane
    )
    trusted = setup.private_json(Path(entry["authority"]))
    rules = workloads.renewal_fields(cast(dict[str, Any], trusted["policy"]))
    active = config.parent / "kinds" / (lane + ".json")
    scope = ceiling.reviewed_scope(
        Path(entry["authority"]), str(current["contract_sha256"]), trusted, rules
    )
    if scope is not None:
        _, trusted, rules = scope
    if (
        trusted["active"] != str(active)
        or rules["peer"] != receive["peer_pin"]
        or "previous_release" not in rules
        or rules["release"] != workloads.installed_digest("dispatch_core")
        or rules["package"] != rules["previous_package"]
        or (
            rules["release"] == rules["previous_release"]
            and "reviewed_pin" not in rules
        )
    ):
        raise ValueError("unapproved pending renewal")
    prior = setup.private_json(Path(str(trusted["producer"])))
    old = workloads.renewal_contract(
        setup.private_json(Path(str(trusted["previous"]))), executor=True
    )
    expected = workloads.release_contract(old, rules)
    if (
        old["lane"] != lane
        or prior["contract_sha256"] != workloads.fingerprint(old)
        or workloads.fingerprint(dict(rules["contract"], executor=old["executor"]))
        != workloads.fingerprint(expected)
    ):
        raise ValueError("wrong pending workload")
    workloads.portable_scope(
        old,
        expected,
        project=Path(str(prior["project"])),
        allow_history=rules.get("reviewed_history") is True,
    )
    fresh = _materialize(prior, expected, producer=True)
    if current != prior and current != fresh:
        raise ValueError("producer changed before staging")
    return fresh, str(rules["peer"])


def _record(
    journal: Path,
    peer: str,
    contract: dict[str, Any],
    report: dict[str, Any],
    predecessor: tuple[int, str, str] | None,
) -> None:
    key = (peer, contract["lane"])
    row = (
        contract["revision"],
        workloads.fingerprint(contract),
        workloads.fingerprint(report),
    )
    with database.transaction(journal) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS registrations(peer TEXT,lane TEXT,revision INTEGER,binding TEXT,measurement TEXT,PRIMARY KEY(peer,lane))"
        )
        old = db.execute(
            "SELECT revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            key,
        ).fetchone()
        if predecessor is not None and old != row and old != predecessor:
            raise ValueError("release predecessor measurement mismatch")
        if old and old != row and old[0] >= row[0]:
            raise ValueError("stale or conflicting registration")
        if (
            predecessor
            and old != row
            and db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='routes' AND type='table'"
            ).fetchone()
            and db.execute(
                "SELECT 1 FROM routes JOIN work ON routes.task=work.id WHERE lane=? AND work.phase IN ('waiting','running','awaiting_remote') LIMIT 1",
                (contract["lane"],),
            ).fetchone()
        ):
            raise ValueError("active routes block renewal")
        if old != row:
            db.execute(
                "INSERT OR REPLACE INTO registrations VALUES(?,?,?,?,?)", (*key, *row)
            )


def _accept_legacy(
    journal: Path,
    peer: str,
    lane: str,
    authority: Path,
    trusted: dict[str, Any],
    previous: dict[str, Any],
    policy: dict[str, Any],
    value: object,
) -> bytes:
    report = fields(
        value,
        {
            "peer",
            "release",
            "project",
            "runtime",
            "package",
            "legacy",
            "registered_project",
            "registered_lane",
            "registered_binding",
        },
    )
    legacy_migration.inspect_producer(
        previous,
        lane,
        policy["old_binding"],
        policy["old_producer_sha256"],
        policy["contract"],
    )
    producer = setup.private_json(Path(str(trusted["producer"])))
    with database.transaction(journal) as db:
        row = db.execute(
            "SELECT peer,lane,revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            (peer, policy["registered_lane"]),
        ).fetchone()
    contract = legacy_migration.verify(
        lane, report["legacy"], report, policy, row, peer
    )
    fresh = _materialize(producer, contract, producer=True)
    raw = routing.encode(contract)
    if len(raw) > 8160:
        raise ValueError("oversized registration reply")
    with database.transaction(journal) as db:
        current = db.execute(
            "SELECT peer,lane,revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            (peer, policy["registered_lane"]),
        ).fetchone()
        if current != row:
            raise ValueError("prior installation registration changed")
        target_row = db.execute(
            "SELECT revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            (peer, lane),
        ).fetchone()
        desired = (
            contract["revision"],
            workloads.fingerprint(contract),
            workloads.fingerprint(report),
        )
        if target_row and target_row != desired and target_row[0] >= desired[0]:
            raise ValueError("stale or conflicting registration")
        if target_row != desired:
            db.execute(
                "INSERT OR REPLACE INTO registrations VALUES(?,?,?,?,?)",
                (peer, lane, *desired),
            )
    _pin(authority.with_suffix(".accepted"), routing.encode(fresh))
    _activate(Path(str(trusted["active"])), previous, fresh)
    return raw


def accept_stage(
    journal: Path,
    peer: str,
    lane: str,
    authority: Path,
    trusted: dict[str, Any],
    previous: dict[str, Any],
    policy: dict[str, Any],
    value: object,
) -> bytes:
    """Register one owner-approved stage lane from a live prior registration."""
    rule = fields(
        policy, {"schema", "release", "shell", "registered_lane", "registered_revision"}
    )
    if (
        rule["schema"] != "dispatch-derived-stage-v1"
        or previous["lane"] != rule["registered_lane"]
        or type(rule["registered_revision"]) is not int
        or previous["revision"] != rule["registered_revision"]
    ):
        raise ValueError("invalid derived stage policy")
    report = fields(value, {"peer", "release", "project", "runtime", "package"})
    if report["release"] != rule["release"]:
        raise ValueError("derived stage release changed")
    original = setup.private_json(Path(str(trusted["producer"])))
    if original["contract_sha256"] != workloads.fingerprint(previous):
        raise ValueError("wrong registered producer")
    workloads.resolve(previous["lane"], original, producer=True)
    from verified_tooling.git_support.source_revision import Repository

    source_template, _ = derived_enrollment.stage_templates("DISPATCH_PARAMETERS_FILE")
    source_project = Path(str(trusted["stage_project"]))
    inputs = workloads.contract_inputs(rule["shell"]["inputs"])
    Repository(source_project, inputs["origin"], inputs["anchor"])
    source = original | {
        "capability": "candidate-stage-v1",
        "project": str(source_project),
        **source_template,
    }
    producer = workloads.capability_digest(
        source_template, Path(str(original["runtime"])), source_project
    )
    with database.transaction(journal) as db:
        row = db.execute(
            "SELECT peer,lane,revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            (peer, previous["lane"]),
        ).fetchone()
    contract = derived_enrollment.derive(
        previous, rule["shell"], report, row, peer, producer
    )
    if contract["lane"] != lane:
        raise ValueError("wrong derived lane")
    fresh = _materialize(source, contract, producer=True)
    raw = routing.encode(contract)
    if len(raw) > 8160:
        raise ValueError("oversized registration reply")
    active = Path(str(trusted["active"]))
    if active in (Path(str(trusted["producer"])), Path(str(original["contract"]))):
        raise ValueError("derived lane cannot replace existing producer")
    with database.transaction(journal) as db:
        current = db.execute(
            "SELECT peer,lane,revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            (peer, previous["lane"]),
        ).fetchone()
        if current != row:
            raise ValueError("prior installation registration changed")
        old = db.execute(
            "SELECT revision,binding,measurement FROM registrations WHERE peer=? AND lane=?",
            (peer, lane),
        ).fetchone()
        desired = (
            contract["revision"],
            workloads.fingerprint(contract),
            workloads.fingerprint(report),
        )
        if old and old != desired:
            raise ValueError("conflicting derived registration")
        if old is None:
            db.execute(
                "INSERT INTO registrations VALUES(?,?,?,?,?)", (peer, lane, *desired)
            )
    _pin(authority.with_suffix(".accepted"), routing.encode(fresh))
    _pin(active, routing.encode(fresh))
    return raw


def _local_project(producer: dict[str, object]) -> Path | None:
    path = producer.get("project")
    return Path(path) if isinstance(path, str) else None


def _renewal_report(
    value: object, policy: dict[str, Any], previous: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    report_fields = {"peer", "release", "project", "runtime", "package"}
    if policy.get("reviewed_history") is True:
        report_fields.add("reviewed_history")
    legacy_templates = policy["templates"] == "authenticated-legacy-v1"
    report = fields(
        value,
        report_fields | ({"templates"} if legacy_templates else set()),
    )
    if (
        policy.get("reviewed_history") is True
        and report.pop("reviewed_history") is not True
    ):
        raise ValueError("worker did not approve public history")
    checked_policy = policy
    if legacy_templates:
        templates = fields(report.pop("templates"), {"argv", "validator"})
        if not workloads.separate_repo(
            templates,
            workloads.contract_inputs(previous["inputs"]),
            local=False,
        ):
            raise ValueError("invalid authenticated legacy templates")
        checked_policy = policy | {"templates": templates}
    return report, checked_policy


def _registered_response(
    journal: Path,
    peer: str,
    lane: str,
    authority: Path,
    trusted: dict[str, Any],
    policy: dict[str, Any],
    value: object,
) -> bytes:
    if policy.get("schema") == "dispatch-portable-enrollment-v1":
        return _accept_portable(journal, peer, lane, authority, trusted, policy, value)
    derived = policy.get("schema") == "dispatch-derived-stage-v1"
    legacy = policy.get("schema") == "dispatch-legacy-source-migration-v1"
    if derived:
        registered_producer = setup.private_json(Path(str(trusted["producer"])))
        previous = setup.private_json(Path(str(registered_producer["contract"])))
    else:
        previous = setup.private_json(Path(str(trusted["previous"])))
    if not derived and previous["lane"] != lane:
        raise ValueError("wrong predecessor lane")
    if derived:
        raw = accept_stage(
            journal,
            peer,
            lane,
            authority,
            trusted,
            previous,
            policy,
            value,
        )
    elif legacy:
        raw = _accept_legacy(
            journal,
            peer,
            lane,
            authority,
            trusted,
            previous,
            policy,
            value,
        )
    else:
        report, checked_policy = _renewal_report(value, policy, previous)
        producer = setup.private_json(Path(str(trusted["producer"])))
        if producer["contract_sha256"] != workloads.fingerprint(previous):
            raise ValueError("unbound producer")
        contract = workloads.verify_renewal(
            previous,
            checked_policy,
            report,
            peer,
            project=_local_project(producer),
        )
        fresh = _materialize(producer, contract, producer=True)
        raw = routing.encode(contract)
        if len(raw) > 8160:
            raise ValueError("oversized registration reply")
        predecessor = None
        if "previous_release" in policy:
            revision = previous["revision"]
            if type(revision) is not int:
                raise ValueError("invalid predecessor revision")
            prior = report | {"release": policy["previous_release"]}
            if revision == 1 and previous["capability"] == "portable-check-v1":
                # Initial enrollment authenticates the shell before binding either endpoint.
                shell = previous.copy()
                del shell["producer"], shell["executor"]
                prior["shell"] = workloads.fingerprint(shell)
            predecessor = (
                revision,
                workloads.fingerprint(previous),
                workloads.fingerprint(prior),
            )
        _record(journal, peer, contract, report, predecessor)
        _pin(authority.with_suffix(".accepted"), routing.encode(fresh))
        _activate(Path(str(trusted["active"])), producer, fresh)
    return raw


def handler(
    journal: Path, peer: str, key: bytes, lane: str, authority: Path
) -> transport.Handler:
    """Only one outstanding, single-use challenge per installed peer and lane."""
    routing.lanes([lane])
    trusted = setup.private_json(authority)
    policy = trusted["policy"]
    if not isinstance(policy, dict):
        raise ValueError("invalid renewal policy")
    policy = cast(dict[str, Any], policy)
    legacy = policy.get("schema") == "dispatch-legacy-source-migration-v1"
    derived = policy.get("schema") == "dispatch-derived-stage-v1"
    portable = policy.get("schema") == "dispatch-portable-enrollment-v1"
    if not legacy and not derived and not portable:
        policy = workloads.renewal_fields(policy)
    if (not derived and peer != policy["peer"]) or policy[
        "release"
    ] != workloads.installed_digest("dispatch_core"):
        raise ValueError("wrong authority for installed release")
    challenge: tuple[str, float, str, str] | None = None

    def serve(packet: bytes) -> bytes:
        nonlocal challenge
        if not packet.startswith((HELLO, REGISTER)) or len(packet) > 4096:
            raise ValueError("invalid enrollment packet")
        prefix = HELLO if packet.startswith(HELLO) else REGISTER
        obj = json.loads(packet[len(prefix) :], object_pairs_hook=pairs)
        data, refresh = ceiling.packet(obj, prefix == HELLO)
        if data["lane"] != lane or not re.fullmatch("[0-9a-f]{64}", data["nonce"]):
            raise ValueError("unexpected registration")
        if prefix == HELLO:
            binding = str(data["binding"]) if refresh else ""
            challenge = None
            nonce = os.urandom(32).hex()
            reply: dict[str, object] = {"nonce": nonce}
            digest = ""
            if refresh:
                digest = ceiling.hint(authority, binding, trusted, policy)
                reply["review"] = digest or None
            elif portable:
                reply["profile"] = policy["shell"]
            challenge = (
                (nonce, time.monotonic() + 30, binding, digest)
                if not refresh or digest
                else None
            )
            raw = routing.encode(reply)
        else:
            pending, challenge = challenge, None
            if (
                pending is None
                or pending[0] != data["nonce"]
                or time.monotonic() >= pending[1]
            ):
                raise ValueError("stale registration")
            scope = ceiling.confirm(authority, trusted, policy, pending[2], pending[3])
            raw = _registered_response(journal, peer, lane, *scope, data["report"])
        return transport.Reply(hmac.digest(key, packet + raw, "sha256") + raw)

    return serve


def _exchange(
    config: Path, lane: str, report: dict[str, Any] | None, binding: str = ""
) -> dict[str, Any]:
    peer, port, context, pin, key = sender.connection(config)
    name = str(setup.private_json(config)["server_name"])

    def send(prefix: bytes, obj: dict[str, Any]) -> dict[str, Any]:
        packet = prefix + routing.encode(obj)
        reply = transport.transmit(
            (peer, port), context, name, pin, packet, framed=True
        )
        if not hmac.compare_digest(
            reply[:32], hmac.digest(key, packet + reply[32:], "sha256")
        ):
            raise ValueError("unverified enrollment response")
        result: object = json.loads(reply[32:], object_pairs_hook=pairs)
        if not isinstance(result, dict):
            raise ValueError("invalid enrollment reply")
        return cast(dict[str, Any], result)

    request = dict(lane=lane, nonce=os.urandom(32).hex())
    if binding:
        request["binding"] = binding
    hello = send(HELLO, request)
    if binding and not fields(hello, {"nonce", "review"})["review"]:
        return {}
    if report is None:
        preview = fields(hello, {"nonce", "profile"})["profile"]
        if not isinstance(preview, dict):
            raise ValueError("invalid portable profile")
        return cast(dict[str, Any], preview)
    return send(REGISTER, dict(lane=lane, nonce=hello["nonce"], report=report))


def preview_profile(config: Path, lane: str) -> bytes:
    """Display signed data for local operator review without enabling or running it."""
    routing.lanes([lane])
    profile = _exchange(config, lane, None)
    if profile.get("lane") != lane or profile.get("capability") != "portable-check-v1":
        raise ValueError("unexpected portable profile")
    return routing.encode(profile)


def _history_permission(
    cfg: dict[str, object],
    lane: str,
    previous: dict[str, Any],
    refresh: bool,
    report: dict[str, Any],
) -> bool:
    history = cfg.get("verified_history_lanes", [])
    permit = (
        not refresh
        and "source_mode" not in previous
        and history != []
        and lane in routing.lanes(history)
    )
    if permit:
        if not workloads.reviewed_history(previous):
            raise ValueError("unapproved portable history")
        report["reviewed_history"] = True
    return permit


def renew(config: Path, lane: str, *, refresh: bool = False) -> None:
    """Update only an explicitly enabled installed worker target while drained."""
    cfg = setup.private_json(config)
    if lane not in routing.lanes(cfg["lanes"]):
        raise ValueError("unapproved lane")
    worker = Path(str(cfg["worker_config"]))
    data = setup.private_json(worker)
    before = routing.encode(data)
    targets = data["targets"]
    if not isinstance(targets, dict):
        raise ValueError("invalid targets")
    local = fields(
        cast(dict[str, object], targets)[lane],
        {
            "contract",
            "contract_sha256",
            "capability",
            "project",
            "runtime",
            "executable_sha256",
            "argv",
            "validator",
        },
    )
    previous = setup.private_json(Path(str(local["contract"])))
    if (
        workloads.fingerprint(previous) != local["contract_sha256"]
        or previous["lane"] != lane
    ):
        raise ValueError("wrong predecessor")
    if local["runtime"] == sys.executable:
        if not refresh:
            workloads.resolve(lane, local, producer=False)
            return
        if not ceiling.eligible(previous):
            return
    elif refresh:
        raise ValueError("runtime upgrade required")
    project = Path(local["project"])
    if project.resolve(strict=True) != project or not project.is_dir():
        raise ValueError("invalid project")
    package = local["argv"][3].split(".")[0]
    report: dict[str, Any] = dict(
        peer=cfg["local_pin"],
        release=workloads.installed_digest("dispatch_core"),
        project=routing.digest(str(project).encode()),
        runtime=routing.digest(Path(sys.executable).read_bytes()),
        package=workloads.installed_digest(package),
    )
    templates = {"argv": local["argv"], "validator": local["validator"]}
    if workloads.separate_repo(
        templates, workloads.contract_inputs(previous["inputs"])
    ):
        report["templates"] = templates
    permit = _history_permission(cfg, lane, previous, refresh, report)
    contract = (
        _exchange(config, lane, report, local["contract_sha256"])
        if refresh
        else _exchange(config, lane, report)
    )
    if refresh and not ceiling.changed(previous, contract):
        return
    for key in ("schema", "caps", "lane", "capability", "exclusive", "priority"):
        if previous[key] != contract[key]:
            raise ValueError("changed operating policy")
    keys = set(workloads.contract_inputs(previous["inputs"]))
    if keys not in ({"origin", "anchor"}, {"origin", "anchor", "selection"}):
        raise ValueError("invalid renewal inputs")
    old = fields(previous["inputs"], keys)
    new = fields(contract["inputs"], keys)
    if (
        contract["revision"] != int(str(previous["revision"])) + 1
        or old["origin"] != new["origin"]
        or old["anchor"] != new["anchor"]
    ):
        raise ValueError("wrong renewal authority")
    workloads.portable_scope(previous, contract, project=project, allow_history=permit)
    targets[lane] = _materialize(local, contract, producer=False)
    if routing.encode(setup.private_json(worker)) != before:
        raise ValueError("worker settings changed")
    _publish(worker, routing.encode(data))


def enroll_portable(config: Path, lane: str, project: Path, shell_path: Path) -> None:
    """Enroll only a locally approved fixed portable capability."""
    from verified_tooling.git_support.portable_check import templates

    cfg = setup.private_json(config)
    if lane not in routing.lanes(cfg["lanes"]):
        raise ValueError("unapproved portable lane")
    if (
        not project.is_absolute()
        or project.resolve(strict=True) != project
        or not project.is_dir()
    ):
        raise ValueError("invalid portable project")
    worker = Path(str(cfg["worker_config"]))
    data = setup.private_json(worker)
    before = routing.encode(data)
    targets = data["targets"]
    if not isinstance(targets, dict):
        raise ValueError("invalid targets")
    targets = cast(dict[str, Any], targets)
    shell = setup.private_json(shell_path)
    report = dict(
        peer=cfg["local_pin"],
        release=workloads.installed_digest("dispatch_core"),
        project=routing.digest(str(project).encode()),
        runtime=routing.digest(Path(sys.executable).read_bytes()),
        package=workloads.installed_digest("verified_tooling"),
        shell=workloads.fingerprint(shell),
    )
    if lane in targets:
        local = cast(dict[str, Any], targets[lane])
        workloads.resolve(lane, local, producer=False)
        current = setup.private_json(Path(str(local["contract"])))
        producer = current["producer"]
        if not isinstance(producer, str) or current != _portable_contract(
            shell, report, producer
        ):
            raise ValueError("existing portable target differs from approval")
        return
    contract = _exchange(config, lane, report)
    if (
        contract != _portable_contract(shell, report, contract["producer"])
        or contract["lane"] != lane
    ):
        raise ValueError("portable contract differs from local approval")
    _, worker_templates = templates("DISPATCH_PARAMETERS_FILE")
    local = dict(
        contract=str(shell_path),
        contract_sha256="0" * 64,
        capability=contract["capability"],
        project=str(project),
        runtime=sys.executable,
        executable_sha256=report["runtime"],
        **worker_templates,
    )
    targets[lane] = _materialize(local, contract, producer=False)
    if routing.encode(setup.private_json(worker)) != before:
        raise ValueError("worker settings changed")
    _publish(worker, routing.encode(data))


def enroll_stage(
    config: Path, lane: str, registered_lane: str, shell_path: Path
) -> None:
    """Enroll an approved stage lane without replacing existing worker targets."""
    cfg = setup.private_json(config)
    if lane not in routing.lanes(cfg["lanes"]) or lane == registered_lane:
        raise ValueError("unapproved derived lane")
    worker = Path(str(cfg["worker_config"]))
    data = setup.private_json(worker)
    before = routing.encode(data)
    targets = data["targets"]
    if not isinstance(targets, dict):
        raise ValueError("invalid targets")
    targets = cast(dict[str, Any], targets)
    if lane in targets or registered_lane not in targets:
        raise ValueError("derived lane already present or prior lane missing")
    original = cast(dict[str, Any], targets[registered_lane])
    workloads.resolve(registered_lane, original, producer=False)
    previous = setup.private_json(Path(str(original["contract"])))
    if original["runtime"] != sys.executable:
        raise ValueError("registered lane belongs to another installation")
    shell = setup.private_json(shell_path)
    project = Path(str(original["project"]))
    if project.resolve(strict=True) != project or not project.is_dir():
        raise ValueError("invalid registered project")
    report = dict(
        peer=cfg["local_pin"],
        release=workloads.installed_digest("dispatch_core"),
        project=routing.digest(str(project).encode()),
        runtime=routing.digest(Path(sys.executable).read_bytes()),
        package=workloads.installed_digest("verified_tooling"),
    )
    contract = _exchange(config, lane, report)
    row = (
        report["peer"],
        registered_lane,
        previous["revision"],
        workloads.fingerprint(previous),
        workloads.fingerprint(report),
    )
    expected = derived_enrollment.derive(
        previous, shell, report, row, str(report["peer"]), contract["producer"]
    )
    if contract != expected or contract["lane"] != lane:
        raise ValueError("derived contract differs from local approval")
    _, templates = derived_enrollment.stage_templates("DISPATCH_PARAMETERS_FILE")
    local = original | {"capability": "candidate-stage-v1", **templates}
    targets[lane] = _materialize(local, contract, producer=False)
    if routing.encode(setup.private_json(worker)) != before:
        raise ValueError("worker settings changed")
    _publish(worker, routing.encode(data))


def _legacy_project(old: dict[str, Any]) -> Path:
    project = Path(old["cwd"])
    repository = Path(old["argv"][5])
    if (
        str(project) != old["cwd"]
        or str(repository) != old["argv"][5]
        or any(
            not path.is_absolute()
            or path.resolve(strict=True) != path
            or not path.is_dir()
            for path in (project, repository)
        )
    ):
        raise ValueError("noncanonical migration project or repository")
    return project


def migrate_legacy(config: Path, lane: str, binding: str) -> None:
    """Provision one explicitly approved legacy connectivity lane while drained."""
    cfg = setup.private_json(config)
    if lane not in routing.lanes(cfg["lanes"]):
        raise ValueError("unapproved migration lane")
    worker = Path(str(cfg["worker_config"]))
    data = setup.private_json(worker)
    before = routing.encode(data)
    targets = data["targets"]
    if not isinstance(targets, dict) or lane not in targets:
        raise ValueError("missing migration target")
    local = cast(dict[str, object], targets)[lane]
    if not isinstance(local, dict):
        raise ValueError("invalid migration target")
    target = cast(dict[str, object], local)
    if "contract" in target:
        workloads.resolve(lane, target, producer=False)
        return
    old, _, templates = legacy_migration.inspect(lane, target, binding)
    project = _legacy_project(old)
    directory_value = cfg.get("legacy_contract_dir")
    if not isinstance(directory_value, str):
        raise ValueError("missing private migration contract directory")
    directory = Path(directory_value)
    info = directory.lstat()
    if (
        not directory.is_absolute()
        or directory.resolve(strict=True) != directory
        or not directory.is_dir()
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("invalid migration contract directory")
    registrations = cfg.get("legacy_registration_lanes")
    if not isinstance(registrations, dict):
        raise ValueError("missing existing installation lane")
    registered_lane = cast(dict[str, object], registrations).get(lane)
    if not isinstance(registered_lane, str):
        raise ValueError("missing existing installation lane")
    if registered_lane == lane or registered_lane not in targets:
        raise ValueError("invalid existing installation lane")
    registered = cast(dict[str, object], targets)[registered_lane]
    if not isinstance(registered, dict):
        raise ValueError("missing existing installed target")
    registered = cast(dict[str, Any], registered)
    workloads.resolve(registered_lane, registered, producer=False)
    for field in ("argv", "validator"):
        command: object = registered.get(field)
        if (
            not isinstance(command, list)
            or len(cast(list[object], command)) < 4
            or cast(list[object], command)[1:3] != ["-IB", "-m"]
            or not isinstance(cast(list[object], command)[3], str)
            or not cast(str, cast(list[object], command)[3]).startswith(
                "verified_tooling."
            )
        ):
            raise ValueError("existing lane uses a different package")
    if registered.get("runtime") != sys.executable or not isinstance(
        registered.get("project"), str
    ):
        raise ValueError("existing lane uses a different installation")
    registered_project = cast(str, registered["project"])
    report = dict(
        peer=cfg["local_pin"],
        release=workloads.installed_digest("dispatch_core"),
        registered_lane=registered_lane,
        registered_binding=registered["contract_sha256"],
        registered_project=routing.digest(registered_project.encode()),
        project=routing.digest(str(project).encode()),
        runtime=routing.digest(Path(sys.executable).read_bytes()),
        package=workloads.installed_digest("verified_tooling"),
        legacy=old,
    )
    contract = _exchange(config, lane, report)
    # The authenticated broker checked the actual registration in its journal.
    # Independently recheck the returned contract against the local old target.
    shell = {
        key: contract[key]
        for key in (
            "schema",
            "lane",
            "revision",
            "capability",
            "inputs",
            "caps",
            "producer",
        )
    }
    if legacy_migration.derive_contract(lane, old, binding, report, shell) != contract:
        raise ValueError("broker changed migration contract")
    new = dict(
        contract=str(directory / "migration.json"),
        contract_sha256="0" * 64,
        capability=contract["capability"],
        project=str(project),
        runtime=sys.executable,
        executable_sha256=report["runtime"],
        **templates,
    )
    targets[lane] = _materialize(new, contract, producer=False)
    if routing.encode(setup.private_json(worker)) != before:
        raise ValueError("worker settings changed")
    _publish(worker, routing.encode(data))
