# SPDX-License-Identifier: BSD-3-Clause
"""Deliver an approved receipt to an owner-selected headless backend."""

from __future__ import annotations

import json
import os
import pwd
import re
import sys
import time
from pathlib import Path
from typing import cast
from uuid import UUID

from verified_tooling.process.process_group import run_group

from . import agent_profile, database, fresh_receipt, routing, setup
from .approval import Approval, advance, approved, require, sha
from .fields import fields, pairs
from .host_lease.runtime import private_directory_identity
from .trusted import checked_tool


def _private_dir(path: Path) -> None:
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    require(path.resolve(strict=True) == path)
    private_directory_identity(path)


def _proof(raw: bytes, ack: bytes, event: str) -> tuple[str, str]:
    expected = f"DISPATCH_ACCEPTED {event}"
    require(ack in (expected.encode(), (expected + "\n").encode()))
    values: list[object] = [
        json.loads(line, object_pairs_hook=pairs) for line in raw.splitlines()
    ]
    rows: list[dict[str, object]] = []
    for value in values:
        require(isinstance(value, dict))
        rows.append(cast(dict[str, object], value))
    kinds = [row.get("type") for row in rows]
    require(
        kinds.count("thread.started")
        == kinds.count("turn.started")
        == kinds.count("turn.completed")
        == 1
    )
    require(kinds[0] == "thread.started" and kinds[-1] == "turn.completed")
    require(
        kinds.index("thread.started")
        < kinds.index("turn.started")
        < kinds.index("turn.completed")
    )
    require(not {"error", "turn.failed"}.intersection(kinds))
    thread_value = rows[0].get("thread_id")
    require(isinstance(thread_value, str))
    thread = str(UUID(cast(str, thread_value)))
    messages: list[dict[str, object]] = []
    for row in rows:
        if "item" not in row:
            continue
        item = row["item"]
        require(isinstance(item, dict))
        item = cast(dict[str, object], item)
        require(item.get("type") in ("agent_message", "reasoning"))
        if row.get("type") == "item.completed" and item.get("type") == "agent_message":
            messages.append(item)
    require(
        len(messages) == 1 and messages[0].get("text") in (expected, expected + "\n")
    )
    message_id = messages[0].get("id")
    require(isinstance(message_id, str) and bool(message_id))
    return thread, cast(str, message_id)


def _command(
    exe: Path,
    project: Path,
    last: Path,
    event: str,
    source: str,
    digest: str,
    passed: bool,
) -> list[str]:
    verdict = "passed" if passed else "failed"
    prompt = (
        f"One authorized headless receipt-only acknowledgement. Approved revision {source} "
        f"{verdict} its registered remote check, receipt SHA256 {digest}. Do not use tools, "
        f"modify files, send messages, or push. Respond with exactly this one line and nothing else: DISPATCH_ACCEPTED {event}"
    )
    return [
        str(exe),
        "exec",
        "--ephemeral",
        "--sandbox",
        "read-only",
        "--no-subagents",
        "--no-read-memories",
        "--web-search",
        "disabled",
        "--cd",
        str(project),
        "--json",
        "--output-last-message",
        str(last),
        prompt,
    ]


def _execute(
    args: list[str], project: Path, directory: Path
) -> tuple[int, bytes, bytes, bytes]:
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    env = {
        "HOME": str(home),
        "CODEX_HOME": str(home / ".codex"),
        "USER": home.name,
        "LANG": "en_US.UTF-8",
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
    }
    last = directory / "headless-ack.txt"
    with (
        (directory / "events.jsonl").open("xb") as out,
        (directory / "stderr.private").open("xb") as err,
    ):

        def check() -> None:
            require(
                os.fstat(out.fileno()).st_size < 262144
                and os.fstat(err.fileno()).st_size < 65536
            )

        code = run_group(
            args,
            cwd=project,
            timeout=150,
            env=env,
            stdout=out.fileno(),
            stderr=err.fileno(),
            check=check,
        )
        check()
        out.flush()
        err.flush()
        os.fsync(out.fileno())
        os.fsync(err.fileno())
    return (
        code,
        (directory / "events.jsonl").read_bytes(),
        (directory / "stderr.private").read_bytes(),
        agent_profile.read_last(last),
    )


def _validate(settings: dict[str, object]) -> None:
    require(isinstance(settings.get("root"), str))
    if "backends" not in settings:
        fields(settings, {"root", "executable", "executable_sha256"})
        return
    choices = settings["backends"]
    require(isinstance(choices, dict))
    mapping = cast(dict[str, object], choices)
    routing.lanes(list(mapping))
    require(
        all(
            v in ("codex-exec", "agy-hosted", "opencode-loopback")
            for v in mapping.values()
        )
    )
    keys = {"root", "backends"}
    if "codex-exec" in mapping.values():
        keys.update(("executable", "executable_sha256"))
    fields(settings, keys)


def _backend(settings: dict[str, object], item: Approval) -> str:
    if "backends" not in settings:
        return "codex-exec"
    mapping = cast(dict[str, object], settings["backends"])
    with database.transaction(item.journal) as db:
        (lane,) = db.execute(
            "SELECT lane FROM routes WHERE task=? AND ticket=?",
            (item.task, item.ticket),
        ).fetchone()
    selected = mapping.get(lane)
    require(isinstance(selected, str))
    return cast(str, selected)


def consume(config: Path, event: str) -> None:
    """Verify one attempted receipt, run the constrained turn, and commit its callback."""
    require(re.fullmatch(r"[0-9a-f]{64}", event) is not None)
    settings = setup.private_json(config)
    _validate(settings)
    if "executable" in settings:
        require(
            isinstance(settings["executable"], str)
            and isinstance(settings["executable_sha256"], str)
        )
        checked_tool(
            Path(str(settings["executable"])), str(settings["executable_sha256"])
        )
    root = Path(str(settings["root"]))
    require(root.resolve(strict=True) == root)
    private_directory_identity(root)
    item = approved(config, config.parent / "approved" / f"{event}.json", submit=False)
    require(item.event == event and type(item.passed) is bool)
    initial = item.verify()
    selected = _backend(settings, item)
    if selected != "codex-exec":
        folder = config.parent / "preflights"
        private_directory_identity(folder)
        profile = folder / f"{event}.json"
        require(item.journal == root / "dispatch.sqlite")
        fresh_receipt.consume(profile, event, route=(selected, item.journal))
        require(setup.private_json(config) == settings and item.verify() == initial)
        require(_backend(settings, item) == selected)
        advance(config, item)
        return
    exe = Path(str(settings["executable"]))
    checked_tool(exe, str(settings["executable_sha256"]))
    _private_dir(root / "events")
    directory = root / "events" / event
    directory.mkdir(mode=0o700)
    private_directory_identity(directory)
    evidence = directory / "headless.json"
    data: dict[str, object] = {
        "event": event,
        "task": item.task,
        "generation": item.ticket,
        "receipt": item.expected,
        "revision": item.source,
        "started": time.time_ns(),
        "owner_pid": os.getpid(),
        "wake_pid": os.getppid(),
        "accepted": False,
    }

    def persist() -> None:
        setup.publish_file(evidence, json.dumps(data, sort_keys=True).encode(), 0o600)

    persist()
    try:
        args = _command(
            exe,
            item.project,
            directory / "headless-ack.txt",
            event,
            item.source,
            item.expected,
            item.passed,
        )
        code, raw, errors, ack = _execute(args, item.project, directory)
        data.update(
            exit=code,
            stdout_bytes=len(raw),
            stderr_bytes=len(errors),
            stderr_sha256=sha(errors),
            ack_size=len(ack),
            ack_sha256=sha(ack),
            events_sha256=sha(raw),
        )
        require(code == 0)
        thread, message = _proof(raw, ack, event)
        data.update(thread=thread, message_id=message, turn_completed=True)
        persist()
        checked_tool(exe, str(settings["executable_sha256"]))
        require(
            setup.private_json(config) == settings
            and _backend(settings, item) == selected
        )
        require(item.verify() == initial)
        advance(config, item)
        data["accepted"] = True
    except Exception as error:
        data["last_error"] = type(error).__name__
        raise
    finally:
        data["finished"] = time.time_ns()
        persist()


def main() -> None:
    """Consume exact wake input and acknowledge only after durable callback."""
    os.umask(0o077)
    require(len(sys.argv) == 2)
    raw = sys.stdin.buffer.read(66)
    require(len(raw) == 65 and raw.endswith(b"\n"))
    event = raw[:-1].decode("ascii")
    consume(Path(sys.argv[1]), event)
    print(event, flush=True)


if __name__ == "__main__":
    main()
