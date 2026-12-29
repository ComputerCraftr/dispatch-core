# SPDX-License-Identifier: BSD-3-Clause
"""Owner-configured local notification adapter for wake's event/ACK protocol."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import re
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast
from uuid import UUID

from verified_tooling.process.process_group import (
    GroupInterrupted,
    GroupUnverified,
    run_group,
)

from .fields import fields, pairs

_LIMIT = 65536
_EVENT = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


@dataclass(frozen=True)
class AgentProfile:
    """Validated local executable, target, protocol and bounded runtime."""

    adapter: Literal["codex-exec", "agy-print", "fixed-v1", "opencode-run"]
    executable: Path
    project: Path
    project_id: str
    conversation: str
    capabilities: tuple[str, ...]
    timeout: int
    executable_sha256: str | None = None


def _identity(path: Path) -> tuple[int, int, int, int, int]:
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _canonical(path: Path) -> None:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("absolute canonical path required")


def _is_opencode(value: object) -> bool:
    return (
        isinstance(value, dict)
        and cast(dict[str, object], value).get("adapter") == "opencode-run"
    )


def _opencode_digest(
    item: dict[str, object], executable: Path, adapter: object
) -> str | None:
    if adapter != "opencode-run":
        return None
    digest = item["executable_sha256"]
    if not isinstance(digest, str) or not _EVENT.fullmatch(digest):
        raise ValueError("OpenCode executable digest required")
    before_tool = _identity(executable)
    with executable.open("rb") as binary:
        actual = hashlib.file_digest(binary, "sha256").hexdigest()
    if actual != digest or before_tool != _identity(executable):
        raise ValueError("OpenCode executable identity mismatch")
    return digest


def load_profile(path: Path) -> AgentProfile:
    """Validate an owner-private profile without launching or contacting an agent."""
    _canonical(path)
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
        or info.st_size > _LIMIT
    ):
        raise ValueError("owner-private profile required")
    before = _identity(path)
    with path.open("rb") as source:
        raw = source.read(_LIMIT + 1)
    if len(raw) > _LIMIT or before != _identity(path) or len(raw) != info.st_size:
        raise ValueError("profile changed or too large")
    data: object = json.loads(raw, object_pairs_hook=pairs)
    keys = {
        "schema",
        "adapter",
        "executable",
        "project",
        "project_id",
        "conversation",
        "capabilities",
        "timeout",
    }
    if _is_opencode(data):
        keys.add("executable_sha256")
    item = fields(data, keys)
    if item["schema"] != "dispatch-agent-profile-v1":
        raise ValueError("invalid profile schema")
    adapter = item["adapter"]
    if adapter not in ("codex-exec", "agy-print", "fixed-v1", "opencode-run"):
        raise ValueError("unknown adapter")
    if not all(
        isinstance(item[k], str)
        for k in ("executable", "project", "project_id", "conversation")
    ):
        raise ValueError("invalid target")
    executable = Path(item["executable"])
    project = Path(item["project"])
    _canonical(executable)
    _canonical(project)
    tool = executable.stat()
    if (
        not stat.S_ISREG(tool.st_mode)
        or tool.st_uid not in (0, os.getuid())
        or tool.st_mode & 0o022
        or not os.access(executable, os.X_OK)
    ):
        raise ValueError("untrusted executable")
    digest = _opencode_digest(item, executable, adapter)
    if not project.is_dir():
        raise ValueError("project must be a directory")
    conversation = cast(str, item["conversation"])
    project_id = cast(str, item["project_id"])
    if not _NAME.fullmatch(conversation) or not _NAME.fullmatch(project_id):
        raise ValueError("explicit conversation and project ID required")
    if adapter == "codex-exec":
        try:
            if str(UUID(conversation)) != conversation:
                raise ValueError("canonical UUID required")
        except ValueError as error:
            raise ValueError("canonical Codex UUID required") from error
    capabilities = item["capabilities"]
    required = (
        ["explicit-conversation", "receipt-v1"]
        if adapter == "fixed-v1"
        else ["explicit-conversation"]
    )
    if capabilities != required:
        raise ValueError("adapter capabilities do not match")
    timeout = item["timeout"]
    if type(timeout) is not int or not 1 <= timeout <= 300:
        raise ValueError("invalid timeout")
    return AgentProfile(
        adapter,
        executable,
        project,
        project_id,
        conversation,
        tuple(required),
        timeout,
        digest,
    )


def consumer_argv(profile: AgentProfile, event: str, last: Path) -> list[str]:
    prompt = f"Dispatch notification {event}. Respond with exactly DISPATCH_ACCEPTED {event}."
    if profile.adapter == "codex-exec":
        return [
            str(profile.executable),
            "exec",
            "resume",
            "--json",
            "--output-last-message",
            str(last),
            profile.conversation,
            prompt,
        ]
    if profile.adapter == "agy-print":
        return [
            str(profile.executable),
            "--conversation",
            profile.conversation,
            "--project",
            profile.project_id,
            "--output-format",
            "json",
            "--print",
            prompt,
        ]
    if profile.adapter == "opencode-run":
        raise ValueError("OpenCode existing session cannot be verified safely")
    return [
        str(profile.executable),
        "--project",
        profile.project_id,
        "--conversation",
        profile.conversation,
    ]


def read_last(path: Path) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError:
        return b""
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or before.st_nlink != 1
            or before.st_size > _LIMIT
        ):
            return b""
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(_LIMIT + 1)
        after = os.fstat(fd)
        if (
            before.st_ino,
            before.st_dev,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_ino,
            after.st_dev,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            return b""
        return data
    finally:
        os.close(fd)


def _codex_result(
    profile: AgentProfile,
    event: str,
    code: int,
    output: bytes,
    errors: bytes,
    last: Path,
) -> str:
    busy = (
        f"Error: thread/resume: thread/resume failed: thread {profile.conversation} "
        "already has an active writer (code -32600)\n"
    ).encode()
    if code != 0 and not output and not os.path.lexists(last) and errors == busy:
        return "busy"
    if (
        code != 0
        or errors
        or read_last(last)
        not in (
            f"DISPATCH_ACCEPTED {event}".encode(),
            f"DISPATCH_ACCEPTED {event}\n".encode(),
        )
    ):
        return "unknown"
    try:
        rows: list[object] = [
            json.loads(line, object_pairs_hook=pairs) for line in output.splitlines()
        ]
    except (ValueError, UnicodeError):
        return "unknown"
    if any(not isinstance(item, dict) for item in rows):
        return "unknown"
    records = cast(list[dict[str, object]], rows)
    started = [row for row in records if row.get("type") == "thread.started"]
    turn_start = [row for row in records if row.get("type") == "turn.started"]
    completed = [row for row in records if row.get("type") == "turn.completed"]
    if (
        len(started) != 1
        or started[0].get("thread_id") != profile.conversation
        or len(turn_start) != 1
        or len(completed) != 1
        or rows.index(started[0]) >= rows.index(turn_start[0])
        or rows.index(turn_start[0]) >= rows.index(completed[0])
        or rows[-1] != completed[0]
        or any(row.get("type") in (None, "error", "turn.failed") for row in records)
    ):
        return "unknown"
    return "accepted"


def _fixed_result(
    profile: AgentProfile, event: str, code: int, output: bytes, errors: bytes
) -> str:
    if errors:
        return "unknown"
    try:
        receipt = fields(
            json.loads(output, object_pairs_hook=pairs),
            {"schema", "project", "conversation", "event", "status"},
        )
    except (ValueError, UnicodeError):
        return "unknown"
    if (
        receipt["schema"] != "dispatch-agent-receipt-v1"
        or receipt["project"] != profile.project_id
        or receipt["conversation"] != profile.conversation
        or receipt["event"] != event
    ):
        return "unknown"
    if code == 0 and receipt["status"] == "accepted":
        return "accepted"
    if code == 75 and receipt["status"] == "busy":
        return "busy"
    return "unknown"


def deliver(profile: AgentProfile, event: str) -> str:
    """Invoke one trusted adapter; return accepted, busy, or unknown."""
    if not _EVENT.fullmatch(event):
        raise ValueError("invalid event")
    if profile.adapter == "opencode-run":
        return "unknown"
    before_tool, before_project = (
        _identity(profile.executable),
        _identity(profile.project),
    )
    with tempfile.TemporaryDirectory(prefix="dispatch-agent-") as temp:
        last = Path(temp) / "last-message"
        with (
            tempfile.TemporaryFile() as source,
            tempfile.TemporaryFile() as output,
            tempfile.TemporaryFile() as errors,
        ):
            source.write(event.encode("ascii") + b"\n")
            source.seek(0)
            saved, inherited = os.dup(0), os.get_inheritable(0)
            try:
                os.dup2(source.fileno(), 0)

                def check() -> None:
                    if (
                        os.fstat(output.fileno()).st_size > _LIMIT
                        or os.fstat(errors.fileno()).st_size > _LIMIT
                    ):
                        raise ValueError("adapter output exceeds limit")
                    if last.exists() and (
                        last.is_symlink() or last.stat().st_size > _LIMIT
                    ):
                        raise ValueError("invalid last message")

                code = run_group(
                    consumer_argv(profile, event, last),
                    cwd=profile.project,
                    timeout=profile.timeout,
                    env={
                        "HOME": pwd.getpwuid(os.getuid()).pw_dir,
                        "PATH": "/usr/bin:/bin",
                        "LC_ALL": "C",
                        "LANG": "C",
                    },
                    check=check,
                    stdout=output.fileno(),
                    stderr=errors.fileno(),
                )
                check()
            finally:
                os.dup2(saved, 0, inheritable=inherited)
                os.close(saved)
            if before_tool != _identity(
                profile.executable
            ) or before_project != _identity(profile.project):
                return "unknown"
            output.seek(0)
            errors.seek(0)
            out, err = output.read(_LIMIT + 1), errors.read(_LIMIT + 1)
            if profile.adapter == "codex-exec":
                return _codex_result(profile, event, code, out, err, last)
            if profile.adapter == "fixed-v1":
                return _fixed_result(profile, event, code, out, err)
            return "unknown"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(66)
        if len(raw) != 65 or not raw.endswith(b"\n"):
            raise ValueError("exact event and newline required")
        event = raw[:-1].decode("ascii")
        result = deliver(load_profile(args.config), event)
        if result == "accepted":
            print(event, flush=True)
            return
        if result == "busy":
            raise SystemExit(75)
    except (
        OSError,
        ValueError,
        TimeoutError,
        RuntimeError,
        GroupInterrupted,
        GroupUnverified,
    ):
        pass
    raise SystemExit(1)


if __name__ == "__main__":
    main()
