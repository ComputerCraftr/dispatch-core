# SPDX-License-Identifier: BSD-3-Clause
"""Narrow reviewed tooling updates for an unchanged authenticated installation."""

import json
import re
from pathlib import Path
from typing import Any

from . import setup, workloads
from .fields import fields


def reviewed_scope(
    authority: Path, binding: str, trusted: dict[str, object], policy: dict[str, Any]
) -> tuple[Path, dict[str, Any], dict[str, Any]] | None:
    """Only the local owner may publish a review for this exact predecessor."""
    if not re.fullmatch("[a-f0-9]{64}", binding):
        raise ValueError("invalid predecessor")
    path = authority.with_name(binding + ".review")
    if not path.exists():
        return None
    review = fields(setup.private_json(path), {"reviewed_pin", "producer"})
    producer = setup.private_json(Path(review["producer"]))
    previous = setup.private_json(Path(str(producer["contract"])))
    if (
        producer["contract_sha256"] != binding
        or workloads.fingerprint(previous) != binding
        or previous["lane"] != policy["contract"]["lane"]
        or policy["templates"] == "authenticated-legacy-v1"
    ):
        raise ValueError("wrong reviewed predecessor")
    contract = workloads.release_contract(previous, review)
    del contract["executor"]
    rules = policy | dict(
        reviewed_pin=review["reviewed_pin"],
        previous_release=policy["release"],
        previous_package=policy["package"],
        contract=contract,
    )
    return (
        path,
        trusted | dict(previous=producer["contract"], producer=review["producer"]),
        rules,
    )


def _binding_present(obj: object) -> bool:
    return isinstance(obj, dict) and "binding" in obj


def packet(obj: object, hello: bool) -> tuple[dict[str, Any], bool]:
    refresh = hello and _binding_present(obj)
    keys = {"lane", "nonce"}
    if refresh:
        keys.add("binding")
    elif not hello:
        keys.add("report")
    return fields(obj, keys), refresh


def hint(
    authority: Path, binding: str, trusted: dict[str, object], policy: dict[str, Any]
) -> str:
    if "schema" in policy:
        raise ValueError("unsupported refresh")
    review = reviewed_scope(authority, binding, trusted, policy)
    return workloads.fingerprint(review[2]) if review else ""


def eligible(previous: dict[str, Any]) -> bool:
    if previous["capability"] != "portable-check-v1":
        return False
    inputs = workloads.contract_inputs(previous["inputs"])
    selection: dict[str, object] = json.loads(inputs["selection"])
    return (
        selection.get("inventory_mode") == "source-v2"
        and selection.get("driver") in ("unittest", "cargo")
        and "role" not in selection
        and "attachment" not in previous
    )


def changed(previous: dict[str, Any], contract: dict[str, Any]) -> bool:
    if not contract:
        return False
    expected = workloads.release_contract(
        previous,
        {"reviewed_pin": json.loads(contract["inputs"]["selection"])["approved_pin"]},
    )
    if workloads.fingerprint(contract) != workloads.fingerprint(expected):
        raise ValueError("invalid review response")
    return True


def confirm(
    authority: Path,
    trusted: dict[str, object],
    policy: dict[str, Any],
    binding: str,
    digest: str,
) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    if not binding:
        return authority, trusted, policy
    scope = reviewed_scope(authority, binding, trusted, policy)
    if scope is None or workloads.fingerprint(scope[2]) != digest:
        raise ValueError("withdrawn review")
    return scope
