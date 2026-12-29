# SPDX-License-Identifier: BSD-3-Clause
"""Narrow source-connectivity legacy-to-versioned authority checks."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from . import workloads
from .fields import fields, strings
from .worker import Resources

MODULE = "verified_tooling.git_support.source_revision"
ENVIRONMENT = "DISPATCH_PARAMETERS_FILE"


def inspect(
    lane: str, value: object, expected_binding: str
) -> tuple[dict[str, Any], dict[str, str], dict[str, list[str]]]:
    """Authenticate the exact old raw target and project no untrusted path into I/O."""
    old = fields(
        value, {"argv", "validator", "cwd", "timeout", "priority", "resources"}
    )
    if workloads.fingerprint([lane, old]) != expected_binding:
        raise ValueError("legacy target binding mismatch")
    argv = strings(old["argv"])
    validator = strings(old["validator"])
    if len(argv) != 13 or len(validator) != 14:
        raise ValueError("unsupported legacy command length")
    runtime, repository, origin, anchor = argv[0], argv[5], argv[7], argv[9]
    cwd = old["cwd"]
    prefix = (
        runtime,
        "-IB",
        "-m",
        MODULE,
        "--repo",
        repository,
        "--origin",
        origin,
        "--anchor",
        anchor,
        "--input-env",
        ENVIRONMENT,
    )
    if (
        not runtime.startswith("/")
        or not isinstance(cwd, str)
        or not cwd.startswith("/")
        or not repository.startswith("/")
        or ".." in cwd.split("/")
        or ".." in repository.split("/")
        or argv != (*prefix, "audit")
        or validator != (*prefix, "validate", "{output}")
    ):
        raise ValueError("unsupported legacy source command")
    inputs = workloads.contract_inputs({"origin": origin, "anchor": anchor})
    resources = fields(old["resources"], {"cpu", "memory", "disk", "exclusive"})
    timeout, priority = old["timeout"], old["priority"]
    if (
        type(timeout) is not int
        or not 1 <= timeout <= 86400
        or type(priority) is not int
        or not 0 <= priority <= 1000
    ):
        raise ValueError("invalid legacy limits")
    Resources(
        resources["cpu"],
        resources["memory"],
        resources["disk"],
        strings(resources["exclusive"]),
    )
    base = [
        "{runtime}",
        "-IB",
        "-m",
        MODULE,
        "--repo",
        "{project}" if repository == cwd else repository,
        "--origin",
        "{origin}",
        "--anchor",
        "{anchor}",
        "--input-env",
        ENVIRONMENT,
    ]
    return (
        old,
        inputs,
        {"argv": [*base, "audit"], "validator": [*base, "validate", "{output}"]},
    )


def inspect_producer(
    value: object, lane: str, binding: str, digest: str, contract: dict[str, Any]
) -> None:
    """Check the owner-pinned old producer is the matching fixed source tool."""
    old = fields(
        value,
        {
            "schema",
            "lane",
            "binding",
            "caps",
            "executable_sha256",
            "project",
            "source_argv",
        },
    )
    if (
        workloads.fingerprint(old) != digest
        or old["schema"] != "dispatch-kind-v1"
        or old["lane"] != lane
        or old["binding"] != binding
        or old["caps"] != contract["caps"]
    ):
        raise ValueError("unapproved legacy producer")
    argv = strings(old["source_argv"])
    inputs = fields(contract["inputs"], {"origin", "anchor"})
    if (
        len(argv) != 10
        or not argv[0].startswith("/")
        or not isinstance(old["project"], str)
        or not old["project"].startswith("/")
        or argv
        != (
            argv[0],
            "-IB",
            "-m",
            MODULE,
            "--repo",
            old["project"],
            "--origin",
            inputs["origin"],
            "--anchor",
            inputs["anchor"],
        )
        or not isinstance(old["executable_sha256"], str)
        or re.fullmatch(r"[a-f0-9]{64}", old["executable_sha256"]) is None
    ):
        raise ValueError("unsupported legacy producer command")


def verify(
    lane: str,
    raw: object,
    report: object,
    policy: object,
    row: tuple[object, ...] | None,
    peer: str,
) -> dict[str, Any]:
    """Bind the old policy and a previously registered current installation."""
    rule = fields(
        policy,
        {
            "schema",
            "peer",
            "old_binding",
            "registered_lane",
            "registered_revision",
            "release",
            "package",
            "contract",
            "old_producer_sha256",
        },
    )
    measurement = fields(
        report,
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
    digests = [
        peer,
        *(
            rule[k]
            for k in (
                "peer",
                "old_binding",
                "old_producer_sha256",
                "release",
                "package",
            )
        ),
        *(
            measurement[k]
            for k in (
                "peer",
                "release",
                "project",
                "runtime",
                "package",
                "registered_project",
                "registered_binding",
            )
        ),
    ]
    if rule["schema"] != "dispatch-legacy-source-migration-v1" or any(
        not isinstance(v, str) or re.fullmatch(r"[a-f0-9]{64}", v) is None
        for v in digests
    ):
        raise ValueError("invalid migration authority")
    if peer != rule["peer"] or any(
        measurement[k] != rule[k] for k in ("peer", "release", "package")
    ):
        raise ValueError("migration installation mismatch")
    if raw != measurement["legacy"]:
        raise ValueError("legacy report mismatch")
    old, _, _ = inspect(lane, raw, rule["old_binding"])
    project = hashlib.sha256(old["cwd"].encode()).hexdigest()
    if measurement["project"] != project:
        raise ValueError("migration project mismatch")
    previous = {k: measurement[k] for k in ("peer", "release", "runtime", "package")}
    previous["project"] = measurement["registered_project"]
    if (
        type(rule["registered_revision"]) is not int
        or rule["registered_revision"] < 1
        or not isinstance(rule["registered_lane"], str)
        or rule["registered_lane"] == lane
        or measurement["registered_lane"] != rule["registered_lane"]
        or row is None
        or len(row) != 5
        or row[0] != peer
        or row[1] != rule["registered_lane"]
        or row[2] != rule["registered_revision"]
        or not isinstance(row[3], str)
        or re.fullmatch(r"[a-f0-9]{64}", row[3]) is None
        or row[3] != measurement["registered_binding"]
        or row[4] != workloads.fingerprint(previous)
    ):
        raise ValueError("prior installation registration mismatch")
    return derive_contract(
        lane, old, rule["old_binding"], measurement, rule["contract"]
    )


def derive_contract(
    lane: str,
    raw: object,
    binding: str,
    measurement: dict[str, Any],
    shell_value: object,
) -> dict[str, Any]:
    """Project legacy operating limits and measured executor into a contract."""
    old, inputs, templates = inspect(lane, raw, binding)
    project = hashlib.sha256(old["cwd"].encode()).hexdigest()
    if measurement["project"] != project:
        raise ValueError("migration project mismatch")
    shell = fields(
        shell_value,
        {"schema", "lane", "revision", "capability", "inputs", "caps", "producer"},
    )
    resources = old["resources"]
    caps = {k: resources[k] for k in ("cpu", "memory", "disk")} | {
        "timeout": old["timeout"]
    }
    if (
        shell["lane"] != lane
        or shell["revision"] != 1
        or shell["inputs"] != inputs
        or shell["caps"] != caps
    ):
        raise ValueError("migration changed operating policy")
    actual = workloads.capability_fingerprint(
        templates,
        project,
        measurement["runtime"],
        {key: measurement["package"] for key in templates},
    )
    contract = workloads.renewal_contract(
        shell
        | {
            "priority": old["priority"],
            "exclusive": resources["exclusive"],
            "executor": actual,
        },
        executor=True,
    )
    return contract
