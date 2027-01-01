# SPDX-License-Identifier: BSD-3-Clause
"""Bind locally trusted capabilities to a single path-free operator contract."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import sysconfig
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from . import setup
from .fields import arguments, fields, strings
from .trusted import checked_input_tool
from .worker import Resources


def fingerprint(value: object) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def contract_inputs(value: object) -> dict[str, str]:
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
            or not 1
            <= len(item.encode("utf-8"))
            <= (4096 if name == "selection" else 1024)
        ):
            raise ValueError("invalid contract input")
        result[name] = item
    return result


def _contract(lane: str, local: dict[str, Any]) -> dict[str, Any]:
    manifest = setup.private_json(Path(local["contract"]))
    extra: set[str] = set()
    if manifest.get("source_mode") == "verified-history":
        extra.add("source_mode")
    if manifest.get("attachment") == "sha256-bytes-v1":
        extra.add("attachment")
    data = fields(
        manifest,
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
        }
        | extra,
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
    Resources(caps["cpu"], caps["memory"], caps["disk"], strings(data["exclusive"]))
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


def _binary_digest(executable: Path) -> str:
    if not executable.is_file():
        raise ValueError("invalid executable")
    with executable.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def installed_digest(package: str) -> str:
    """Fingerprint a canonical package in this isolated installed runtime."""
    if (
        not package.isidentifier()
        or not sys.flags.isolated
        or sys.prefix == sys.base_prefix
    ):
        raise ValueError("package measurement requires an isolated installed runtime")
    root = Path(sysconfig.get_path("purelib")) / package
    if root.resolve(strict=True) != root or not (root / "__init__.py").is_file():
        raise ValueError("installed capability package required")
    files = list(root.rglob("*.py"))
    if any(p.resolve(strict=True) != p or not p.is_file() for p in files):
        raise ValueError("noncanonical installed package source")
    sources = {p.relative_to(root).as_posix(): _binary_digest(p) for p in files}
    return fingerprint(sources)


def _implementation(runtime: Path, template: tuple[str, ...]) -> str:
    if template[1:3] != ("-IB", "-m"):
        return "direct"
    if len(template) < 4 or runtime != Path(sys.executable):
        raise ValueError("module capabilities require this installed isolated runtime")
    return installed_digest(template[3].split(".")[0])


def capability_digest(
    templates: Mapping[str, object], runtime: Path, project: Path
) -> str:
    """Bind command shapes, workspace identity and actual installed implementations."""
    if project.resolve(strict=True) != project or not project.is_dir():
        raise ValueError("noncanonical project path")
    return capability_fingerprint(
        templates,
        hashlib.sha256(str(project).encode()).hexdigest(),
        _binary_digest(runtime),
        {k: _implementation(runtime, strings(v)) for k, v in templates.items()},
    )


def capability_fingerprint(
    templates: Mapping[str, object],
    project: str,
    runtime: str,
    implementations: Mapping[str, str],
) -> str:
    return fingerprint(
        {
            "commands": dict(templates),
            "project": project,
            "runtime": runtime,
            "implementations": dict(implementations),
        }
    )


def _has_field(value: object, key: str) -> bool:
    return isinstance(value, dict) and key in value


def renewal_contract(value: object, *, executor: bool) -> dict[str, Any]:
    keys = {
        "schema",
        "lane",
        "revision",
        "capability",
        "inputs",
        "caps",
        "priority",
        "exclusive",
        "producer",
    }
    if executor:
        keys.add("executor")
    if _has_field(value, "attachment"):
        keys.add("attachment")
    if _has_field(value, "source_mode"):
        keys.add("source_mode")
    data = fields(value, keys)
    if (
        data["schema"] != "dispatch-workload-v1"
        or not isinstance(data["lane"], str)
        or not re.fullmatch("[a-z][a-z0-9-]{0,60}", data["lane"])
        or type(data["revision"]) is not int
        or data["revision"] < 1
        or not isinstance(data["capability"], str)
        or not re.fullmatch("[a-z][a-z0-9-]{0,60}-v[0-9]+", data["capability"])
        or data.get("attachment", "sha256-bytes-v1") != "sha256-bytes-v1"
        or data.get("source_mode", "current") not in ("current", "verified-history")
        or ("source_mode" in data and data["source_mode"] != "verified-history")
        or type(data["priority"]) is not int
        or not 0 <= data["priority"] <= 1000
        or any(
            not isinstance(data[k], str) or not re.fullmatch("[a-f0-9]{64}", data[k])
            for k in ({"producer", "executor"} if executor else {"producer"})
        )
    ):
        raise ValueError("invalid renewal contract")
    contract_inputs(data["inputs"])
    caps = fields(data["caps"], {"cpu", "memory", "disk", "timeout"})
    if (
        any(type(v) is not int or not 0 < v < 2**63 for v in caps.values())
        or caps["timeout"] > 86400
    ):
        raise ValueError("invalid renewal caps")
    Resources(caps["cpu"], caps["memory"], caps["disk"], strings(data["exclusive"]))
    return data


def _check_templates(
    templates: dict[str, Any],
    old_inputs: dict[str, str],
    new_inputs: dict[str, str],
) -> None:
    packages: set[str] = set()
    for template in templates.values():
        parts = strings(template)
        if (
            len(parts) < 4
            or parts[:3] != ("{runtime}", "-IB", "-m")
            or any(not part.isidentifier() for part in parts[3].split("."))
            or "." not in parts[3]
        ):
            raise ValueError("unbound renewal implementation")
        packages.add(parts[3].split(".")[0])
        for inputs in (old_inputs, new_inputs):
            _expand(
                template,
                {
                    **inputs,
                    "runtime": "/trusted/runtime",
                    "project": "/trusted/project",
                },
            )

    if len(packages) != 1:
        raise ValueError("executor packages differ")


def reviewed_history(previous: dict[str, Any]) -> bool:
    """Limit cross-pin history to the installed public test adapter."""
    if previous["capability"] != "portable-check-v1" or "attachment" in previous:
        return False
    from verified_tooling.git_support.portable_check import verify_selection

    declaration = contract_inputs(previous["inputs"])["selection"]
    verify_selection(declaration, previous["caps"], False)
    selection = json.loads(declaration)
    return selection.get("inventory_mode") == "source-v2" and selection["driver"] in (
        "cargo",
        "unittest",
    )


def portable_scope(
    previous: dict[str, Any],
    successor: dict[str, Any],
    *,
    project: Path | None = None,
    allow_history: bool = False,
) -> None:
    """An inventory renewal cannot add modules, alter budgets or replace a driver."""
    if previous["capability"] != "portable-check-v1":
        return
    if allow_history and "source_mode" not in previous:
        if not reviewed_history(previous) or previous["inputs"] != successor["inputs"]:
            raise ValueError("unapproved history transition")
        previous = previous | {"source_mode": "verified-history"}
    for key in (
        "capability",
        "lane",
        "priority",
        "exclusive",
        "caps",
        "source_mode",
        "attachment",
    ):
        if previous.get(key) != successor.get(key):
            raise ValueError("portable scope changed")
    old = contract_inputs(previous["inputs"])
    new = contract_inputs(successor["inputs"])
    if old == new:
        return
    if (
        previous.get("attachment") is not None
        or old | {"selection": new["selection"]} != new
    ):
        raise ValueError("portable source policy changed")
    from verified_tooling.git_support.portable_check import verify_selection

    verify_selection(old["selection"], previous["caps"], False)
    verify_selection(new["selection"], previous["caps"], False)
    before = json.loads(old["selection"])
    after = json.loads(new["selection"])
    if before.get("inventory_mode") == "source-v2":
        _verify_ceiling(before, after, old, project)
        return
    if (
        before["driver"] not in ("unittest", "cargo")
        or "inventory_mode" in before
        or after.get("inventory_mode") != "source-v2"
        or before
        != {
            k: v
            for k, v in after.items()
            if k not in {"inventory_mode", "approved_pin", "tooling_origin"}
        }
    ):
        raise ValueError("portable module or anchor scope changed")


def _verify_ceiling(
    before: dict[str, Any],
    after: dict[str, Any],
    inputs: dict[str, str],
    project: Path | None,
) -> None:
    from verified_tooling.git_support.portable_check import verify_tooling_pin
    from verified_tooling.git_support.source_revision import Repository

    if (
        project is None
        or before["driver"] not in ("unittest", "cargo")
        or before["approved_pin"] == after.get("approved_pin")
        or fingerprint(before | {"approved_pin": after.get("approved_pin")})
        != fingerprint(after)
    ):
        raise ValueError("portable ceiling scope changed")
    # Treat the prior ceiling as the lower bound for this transition. The
    # shared verifier checks floor <= prior <= successor <= published main.
    try:
        verify_tooling_pin(
            Repository(project, inputs["origin"], inputs["anchor"]),
            after,
            before["approved_pin"],
        )
    except subprocess.SubprocessError as exc:
        raise ValueError("unverified tooling history") from exc


def release_contract(old: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    expected = old | {"revision": old["revision"] + 1}
    if "reviewed_history" in rules:
        if (
            rules["reviewed_history"] is not True
            or "reviewed_pin" in rules
            or "source_mode" in old
            or not reviewed_history(old)
        ):
            raise ValueError("invalid history predecessor")
        return expected | {"source_mode": "verified-history"}
    if "reviewed_pin" not in rules:
        return expected
    pin = rules["reviewed_pin"]
    if (
        old["capability"] != "portable-check-v1"
        or not isinstance(pin, str)
        or not re.fullmatch("[0-9a-f]{40}", pin)
    ):
        raise ValueError("invalid reviewed ceiling")
    inputs = contract_inputs(old["inputs"])
    selection = json.loads(inputs["selection"])
    if (
        selection.get("inventory_mode") != "source-v2"
        or selection["approved_pin"] == pin
    ):
        raise ValueError("invalid ceiling predecessor")
    updated = json.dumps(
        selection | {"approved_pin": pin}, sort_keys=True, separators=(",", ":")
    )
    return expected | {"inputs": inputs | {"selection": updated}}


def renewal_fields(policy: dict[str, Any]) -> dict[str, Any]:
    keys = {"peer", "previous_package", "package", "release", "templates", "contract"}
    if "previous_release" in policy:
        keys.add("previous_release")
        if "reviewed_history" in policy:
            keys.add("reviewed_history")
        elif "reviewed_pin" in policy:
            keys.add("reviewed_pin")
    return fields(policy, keys)


def _verify_peer(
    old: dict[str, Any],
    new: dict[str, Any],
    rules: dict[str, Any],
    measured: dict[str, Any],
    peer: str,
) -> None:
    release_only = "previous_release" in rules
    hashes = [
        peer,
        rules["peer"],
        rules["previous_package"],
        rules["package"],
        rules["release"],
        *measured.values(),
    ]
    if any(
        not isinstance(v, str) or not re.fullmatch("[a-f0-9]{64}", v) for v in hashes
    ):
        raise ValueError("invalid renewal measurement")
    if (
        peer != rules["peer"]
        or peer != measured["peer"]
        or rules["release"] != measured["release"]
        or rules["package"] != measured["package"]
        or release_only != (rules["package"] == rules["previous_package"])
    ):
        raise ValueError("renewal identity mismatch")
    if release_only:
        prior = rules["previous_release"]
        if (
            not isinstance(prior, str)
            or not re.fullmatch("[0-9a-f]{64}", prior)
            or (prior == rules["release"] and "reviewed_pin" not in rules)
            or fingerprint(new | {"executor": old["executor"]})
            != fingerprint(release_contract(old, rules))
        ):
            raise ValueError("release-only renewal changed workload")


def verify_renewal(
    previous: dict[str, Any],
    policy: dict[str, Any],
    report: dict[str, Any],
    peer: str,
    *,
    project: Path | None = None,
) -> dict[str, Any]:
    """Verify a trusted fresh report against an explicitly preapproved renewal."""
    old = renewal_contract(previous, executor=True)
    rules = renewal_fields(policy)
    measured = fields(report, {"peer", "release", "project", "runtime", "package"})
    new = renewal_contract(rules["contract"], executor=False)
    _verify_peer(old, new, rules, measured, peer)
    if (
        any(
            old.get(k) != new.get(k)
            for k in (
                "schema",
                "lane",
                "capability",
                "caps",
                "priority",
                "exclusive",
            )
        )
        or new["revision"] != old["revision"] + 1
    ):
        raise ValueError("renewal contract changed")
    if (old.get("source_mode"), new.get("source_mode")) not in (
        (None, None),
        (None, "verified-history"),
        ("verified-history", "verified-history"),
    ):
        raise ValueError("renewal source mode changed")
    if old.get("attachment") is not None and old.get("attachment") != new.get(
        "attachment"
    ):
        raise ValueError("renewal attachment downgrade")
    old_inputs, new_inputs = (
        contract_inputs(old["inputs"]),
        contract_inputs(new["inputs"]),
    )
    templates = fields(rules["templates"], {"argv", "validator"})
    legacy = set(old_inputs) == {"origin", "anchor"} and separate_repo(
        templates, old_inputs, local=False
    )
    if (
        (not legacy and not {"origin", "anchor", "selection"} <= old_inputs.keys())
        or old_inputs.keys() != new_inputs.keys()
        or any(old_inputs[k] != new_inputs[k] for k in old_inputs if k != "selection")
    ):
        raise ValueError("renewal inputs changed")
    if not legacy:
        _check_templates(templates, old_inputs, new_inputs)

    def identity(package: str) -> str:
        return capability_fingerprint(
            templates,
            measured["project"],
            measured["runtime"],
            {k: package for k in templates},
        )

    if identity(rules["previous_package"]) != old["executor"]:
        raise ValueError("previous executor mismatch")
    portable_scope(
        old, new, project=project, allow_history=rules.get("reviewed_history") is True
    )
    return {**new, "executor": identity(rules["package"])}


def separate_repo(
    templates: dict[str, object], inputs: dict[str, str], *, local: bool = True
) -> bool:
    """Admit only fixed source-audit templates with a literal canonical repo."""
    if set(inputs) != {"origin", "anchor"}:
        return False
    argv = strings(templates["argv"])
    validator = strings(templates["validator"])
    if "{project}" in argv and "{project}" in validator:
        return False
    if len(argv) != 13 or len(validator) != 14:
        raise ValueError("invalid separate source repository")
    repo = Path(argv[5])
    prefix = (
        "{runtime}",
        "-IB",
        "-m",
        "verified_tooling.git_support.source_revision",
        "--repo",
        str(repo),
        "--origin",
        "{origin}",
        "--anchor",
        "{anchor}",
        "--input-env",
        "DISPATCH_PARAMETERS_FILE",
    )
    if (
        not repo.is_absolute()
        or ".." in repo.parts
        or str(repo) != argv[5]
        or (local and (repo.resolve(strict=True) != repo or not repo.is_dir()))
        or argv != (*prefix, "audit")
        or validator != (*prefix, "validate", "{output}")
    ):
        raise ValueError("invalid separate source repository")
    return True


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
    templates = {n: local[n] for n in names}
    if (
        capability_digest(templates, Path(local["runtime"]), Path(local["project"]))
        != contract[role]
    ):
        raise ValueError("wrong local capability implementation")
    values = contract_inputs(contract["inputs"])
    for key in ("runtime", "project"):
        path = Path(local[key])
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("invalid local capability path")
        values[key] = str(path)
    uses_separate_repo = not producer and separate_repo(
        templates, contract_inputs(contract["inputs"])
    )
    if uses_separate_repo:
        replacement = {
            "{runtime}": values["runtime"],
            "{origin}": values["origin"],
            "{anchor}": values["anchor"],
        }
        commands = {
            n: list(
                arguments([replacement.get(part, part) for part in strings(local[n])])
            )
            for n in names
        }
    else:
        commands = {n: _expand(local[n], values) for n in names}
    for argv in commands.values():
        checked_input_tool(argv, local["executable_sha256"])
    caps = contract["caps"]
    if producer:
        return dict(
            **commands,
            binding=fingerprint(contract),
            source_mode=contract.get("source_mode", "current"),
            **(
                {"attachment": contract["attachment"]}
                if "attachment" in contract
                else {}
            ),
            caps=caps,
            project=local["project"],
            executable_sha256=local["executable_sha256"],
        )
    return dict(
        **commands,
        **({"attachment": contract["attachment"]} if "attachment" in contract else {}),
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
