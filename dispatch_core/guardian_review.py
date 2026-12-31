# SPDX-License-Identifier: BSD-3-Clause
"""Publish independent root-protected guardian observations, never job claims."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path
from typing import cast

from verified_tooling.git_support import guardian_observer as observer
from verified_tooling.git_support.source_revision import wire
from verified_tooling.process import guardian_service as service

SCOPE = Path("/etc/dispatch-guardian/scopes")
DOCUMENT_LIMIT = 1 << 20
CAPTURE_LIMIT = 64 << 20


def _read(path: Path, limit: int) -> bytes:
    service.trusted(path, False)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 0
            or before.st_nlink != 1
            or before.st_mode & 0o022
            or not 0 < before.st_size <= limit
        ):
            raise ValueError("untrusted observation file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(fd)
        if len(raw) != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("observation changed")
        return raw
    finally:
        os.close(fd)


def _document(path: Path) -> dict[str, object]:
    raw = _read(path, DOCUMENT_LIMIT)
    value: object = json.loads(raw)
    if not isinstance(value, dict) or wire(cast(dict[str, object], value)) != raw:
        raise ValueError("noncanonical protected document")
    return cast(dict[str, object], value)


def _keys(value: dict[str, object], names: set[str]) -> None:
    if set(value) != names:
        raise ValueError("unexpected protected fields")


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(
        type(x) is not str for x in cast(list[object], value)
    ):
        raise ValueError("invalid protected names")
    return tuple(cast(list[str], value))


def _capture(raw: object) -> tuple[observer.SessionObservation, ...]:
    if not isinstance(raw, list):
        raise TypeError("invalid observed sessions")
    sessions: list[observer.SessionObservation] = []
    for item in cast(list[object], raw):
        if not isinstance(item, dict):
            raise TypeError("invalid session observation")
        d = cast(dict[str, object], item)
        _keys(
            d,
            {
                "name",
                "kernel_theories",
                "afp_theories",
                "kernel_exit",
                "afp_exit",
                "afp_findings",
                "kernel_capture_sha256",
                "afp_capture_sha256",
            },
        )
        sessions.append(
            observer.SessionObservation(
                cast(str, d["name"]),
                _strings(d["kernel_theories"]),
                _strings(d["afp_theories"]),
                cast(int, d["kernel_exit"]),
                cast(int, d["afp_exit"]),
                cast(int, d["afp_findings"]),
                cast(str, d["kernel_capture_sha256"]),
                cast(str, d["afp_capture_sha256"]),
            )
        )
    return tuple(sessions)


def _stage(folder: Path, name: str, raw: bytes, group: int) -> None:
    fd = os.open(
        folder / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fchown(fd, 0, group)
            os.fchmod(fd, 0o640)
            os.fsync(fd)
    finally:
        os.close(fd)


def _scope(
    request: bytes,
) -> tuple[str, tuple[observer.SessionScope, ...]]:
    if not 0 < len(request) <= DOCUMENT_LIMIT:
        raise ValueError("invalid guardian request size")
    identity: object = json.loads(request)
    if (
        not isinstance(identity, dict)
        or wire(cast(dict[str, object], identity)) != request
    ):
        raise ValueError("noncanonical guardian request")
    identity = cast(dict[str, object], identity)
    _keys(
        identity,
        {
            "source",
            "tree",
            "base",
            "pin",
            "root",
            "scratch",
            "sessions",
            "threads",
            "session_timeout",
            "timeout",
        },
    )
    if any(
        type(identity[k]) is not str
        or not re.fullmatch("[a-f0-9]{40}", cast(str, identity[k]))
        or identity[k] == "0" * 40
        for k in ("source", "tree", "base", "pin")
    ):
        raise ValueError("invalid source identity")
    if any(
        type(identity[k]) is not str or not cast(str, identity[k]).startswith("/")
        for k in ("root", "scratch")
    ) or any(
        type(identity[k]) is not int or identity[k] != v
        for k, v in (("threads", 4), ("session_timeout", 300), ("timeout", 680))
    ):
        raise ValueError("invalid guardian policy")
    scope = _document(SCOPE / cast(str, identity["source"]))
    _keys(scope, {"source", "tree", "base", "pin", "dependencies_sha256", "sessions"})
    if any(scope[k] != identity[k] for k in ("source", "tree", "base", "pin")):
        raise ValueError("unapproved source identity")
    dependency = scope["dependencies_sha256"]
    if (
        type(dependency) is not str
        or not re.fullmatch("[a-f0-9]{64}", dependency)
        or dependency == "0" * 64
    ):
        raise ValueError("invalid dependency authority")
    return dependency, _sessions(scope["sessions"], identity["sessions"])


def _sessions(
    sessions_raw: object, expected: object
) -> tuple[observer.SessionScope, ...]:
    if (
        not isinstance(sessions_raw, list)
        or not 0 < len(cast(list[object], sessions_raw)) <= 64
    ):
        raise TypeError("invalid session scope")
    sessions: list[observer.SessionScope] = []
    for item in cast(list[object], sessions_raw):
        if not isinstance(item, dict):
            raise TypeError("invalid session scope")
        row = cast(dict[str, object], item)
        _keys(row, {"name", "theories"})
        name, theories = row["name"], _strings(row["theories"])
        if (
            type(name) is not str
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.']*", name)
            or not theories
            or len(theories) != len(set(theories))
            or any(
                len(t) > 256 or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.']*", t)
                for t in theories
            )
        ):
            raise ValueError("invalid theory inventory")
        sessions.append(observer.SessionScope(name, theories))
    names = [session.name for session in sessions]
    if (
        expected != names
        or len(set(names)) != len(names)
        or sum(len(s.theories) for s in sessions) > 8192
    ):
        raise ValueError("session scope mismatch")
    return tuple(sessions)


def require_scope(request: bytes) -> None:
    """Preflight independently enrolled source and ordered theory scope."""
    _scope(request)


def authority_for(permit: service.Permit) -> observer.Scope:
    if os.geteuid() != 0:
        raise PermissionError("protected observation authority required")
    permit.check(
        permit.owner,
        permit.ticks,
        permit.request.encode(),
        service.BOOT.read_text().strip(),
    )
    if not re.fullmatch("[a-f0-9]{64}", permit.request) or service.permit() != permit:
        raise ValueError("current guardian permit required")
    request = _read(service.SLOT / "input/request", DOCUMENT_LIMIT)
    if hashlib.sha256(request).hexdigest() != permit.request:
        raise ValueError("request digest mismatch")
    dependency, sessions = _scope(request)
    return observer.Scope(
        request,
        permit.task,
        permit.generation,
        permit.runtime,
        permit.snapshot,
        dependency,
        sessions,
    )


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish_native(
    permit: service.Permit,
    observed: observer.Observation,
    dependencies: bytes,
    sessions: Iterator[tuple[bytes, bytes]],
) -> None:
    """Trusted host observer only. Never read job paths or accept remote reports."""
    authority = authority_for(permit)
    observer.observe(authority, observed)
    document = wire(asdict(observed))
    if len(document) > DOCUMENT_LIMIT:
        raise ValueError("oversized observation")
    parent = service.STATE / "observations"
    service.trusted(parent)
    folder = parent / permit.request
    folder.mkdir(mode=0o700)
    _sync_directory(parent)

    def persist(name: str, data: bytes, expected: str) -> None:
        if (
            type(data) is not bytes
            or not 0 < len(data) <= CAPTURE_LIMIT
            or hashlib.sha256(data).hexdigest() != expected
        ):
            raise ValueError("invalid native capture")
        service.record(folder / name, data)

    persist("dependencies", dependencies, authority.dependencies_sha256)
    for i, (row, pair) in enumerate(zip(observed.sessions, sessions, strict=True)):
        kernel, afp = pair
        persist(f"{i}.kernel", kernel, row.kernel_capture_sha256)
        persist(f"{i}.afp", afp, row.afp_capture_sha256)
    if authority_for(permit) != authority:
        raise ValueError("changed native authority")
    service.record(folder / "observation.json", document)


def review(permit: service.Permit, group: int) -> None:
    """Consume independently captured, root-only records for this exact permit."""
    if type(group) is not int or group <= 0:
        raise PermissionError("protected review authority required")
    authority = authority_for(permit)
    folder = service.STATE / "observations" / permit.request
    service.trusted(folder)
    raw = _document(folder / "observation.json")
    _keys(
        raw,
        {
            "request_sha256",
            "task",
            "generation",
            "runtime_sha256",
            "snapshot_sha256",
            "dependencies_sha256",
            "dependency_exit",
            "sessions",
        },
    )
    observations = _capture(raw["sessions"])
    captured = observer.Observation(
        cast(str, raw["request_sha256"]),
        cast(str, raw["task"]),
        cast(int, raw["generation"]),
        cast(str, raw["runtime_sha256"]),
        cast(str, raw["snapshot_sha256"]),
        cast(str, raw["dependencies_sha256"]),
        cast(int, raw["dependency_exit"]),
        observations,
    )
    if (
        hashlib.sha256(_read(folder / "dependencies", CAPTURE_LIMIT)).hexdigest()
        != authority.dependencies_sha256
    ):
        raise ValueError("dependency capture mismatch")
    for i, row in enumerate(observations):
        for kind, digest in (
            ("kernel", row.kernel_capture_sha256),
            ("afp", row.afp_capture_sha256),
        ):
            if (
                hashlib.sha256(_read(folder / f"{i}.{kind}", CAPTURE_LIMIT)).hexdigest()
                != digest
            ):
                raise ValueError("proof capture mismatch")
    records = observer.observe(authority, captured)
    results = service.STATE / "results"
    service.trusted(results)
    target = results / permit.request
    target.mkdir(mode=0o700)
    _sync_directory(results)
    os.chown(target, 0, group)
    os.chmod(target, 0o750)
    _stage(target, "audit", records.audit, group)
    for i, (kernel, afp) in enumerate(records.sessions):
        _stage(target, f"{i}.kernel", kernel, group)
        _stage(target, f"{i}.afp", afp, group)
    _stage(target, "report", records.report, group)
    _sync_directory(target)
    service.accept_review(
        permit, report_sha256=hashlib.sha256(records.report).hexdigest(), group=group
    )
