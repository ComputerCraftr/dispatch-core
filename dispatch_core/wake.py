# SPDX-License-Identifier: BSD-3-Clause
"""Deliver one opaque local notification to an owner-configured consumer.

The consumer receives only the event ID and newline on stdin. Exit 0 plus the
same ID and newline on stdout acknowledges it. Exit 75 is a definite active
writer refusal. Every other outcome is ambiguous and remains held.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, cast

from verified_tooling.process.process_group import (
    GroupInterrupted,
    GroupUnverified,
    run_group,
)

from . import database, notices, notifications
from .fields import arguments, fields, pairs

MAX_CONFIG = 65_536
MAX_ACK = 256
_stop = threading.Event()


def _has_field(value: object, key: str) -> bool:
    return isinstance(value, dict) and key in cast(dict[str, object], value)


def _config(path: Path) -> dict[str, Any]:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("absolute unlinked configuration required")
    before = path.lstat()
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_mode & 0o077
        or before.st_nlink != 1
        or before.st_size > MAX_CONFIG
    ):
        raise ValueError("private owner configuration required")
    with path.open("rb") as stream:
        raw = stream.read(MAX_CONFIG + 1)
    after = path.lstat()
    if (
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
    ) or len(raw) != before.st_size:
        raise ValueError("configuration changed")
    parsed: object = json.loads(raw, object_pairs_hook=pairs)
    keys = {"schema", "root", "argv", "timeout", "retry_seconds"}
    if _has_field(parsed, "continuation_config"):
        keys.add("continuation_config")
    if _has_field(parsed, "notice_owner"):
        keys.add("notice_owner")
        notices.owner(cast(dict[str, object], parsed)["notice_owner"])
    item = fields(parsed, keys)
    if item["schema"] != "dispatch-wake-v1":
        raise ValueError("invalid wake config")
    argv = arguments(item["argv"])
    root, timeout, retry = item["root"], item["timeout"], item["retry_seconds"]
    if (
        not isinstance(root, str)
        or not Path(root).is_absolute()
        or Path(root).resolve(strict=True) != Path(root)
        or type(timeout) is not int
        or not 1 <= timeout <= 300
        or type(retry) is not int
        or not 1 <= retry <= 300
    ):
        raise ValueError("invalid wake policy")
    if "continuation_config" in item:
        from . import setup

        continuation = item["continuation_config"]
        if not isinstance(continuation, str):
            raise ValueError("invalid continuation configuration")
        path = Path(continuation)
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError("invalid continuation configuration")
        if setup.private_json(path).get("root") != root:
            raise ValueError("continuation journal differs from wake journal")
    executable = Path(argv[0])
    info = executable.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.getuid())
        or info.st_mode & 0o022
        or executable.resolve(strict=True) != executable
        or not os.access(executable, os.X_OK)
    ):
        raise ValueError("consumer executable is not trusted")
    return item


def _next(root: Path) -> notifications.Notification | None:
    with database.transaction(root / "dispatch.sqlite") as db:
        for item in notifications.all_items(db):
            if item.state == "pending" and item.retry_at_ns <= time.time_ns():
                return notifications.attempt(db, item)
    return None


def _execute(argv: list[str], event: str, timeout: int) -> tuple[int, bytes]:
    if (
        threading.current_thread() is not threading.main_thread()
        or threading.active_count() != 1
    ):
        raise RuntimeError("local consumer requires an exclusive main thread")
    if re.fullmatch(r"[0-9a-f]{64}", event) is None:
        raise ValueError("invalid event ID")
    with (
        tempfile.TemporaryFile() as source,
        tempfile.TemporaryFile() as output,
        tempfile.TemporaryFile() as errors,
    ):
        source.write(event.encode("ascii") + b"\n")
        source.seek(0)
        inheritable = os.get_inheritable(0)
        saved = os.dup(0)
        try:
            os.dup2(source.fileno(), 0)

            def check() -> None:
                if _stop.is_set():
                    raise InterruptedError("wake stop requested")
                if (
                    os.fstat(output.fileno()).st_size > MAX_ACK
                    or os.fstat(errors.fileno()).st_size > 65_536
                ):
                    raise ValueError("consumer output exceeds limit")

            code = run_group(
                argv,
                timeout=timeout,
                check=check,
                stdout=output.fileno(),
                stderr=errors.fileno(),
                env={
                    "PATH": "/usr/bin:/bin",
                    "LC_ALL": "C",
                    "LANG": "C",
                    "PYTHONDONTWRITEBYTECODE": "1",
                },
            )
            check()
            output.seek(0)
            return code, output.read(MAX_ACK + 1)
        finally:
            os.dup2(saved, 0, inheritable=inheritable)
            os.close(saved)


def _continue(policy: dict[str, Any]) -> None:
    if "continuation_config" in policy:
        from . import approval

        approval.continue_ready(Path(policy["continuation_config"]))


def consume_once(config_path: Path) -> str:
    """Deliver one pending notification; ambiguous attempts are never resent."""
    policy = _config(config_path)
    root = Path(policy["root"])
    if "notice_owner" in policy:
        with database.transaction(root / "dispatch.sqlite") as db:
            notices.deliver(db, policy["notice_owner"])
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='work'"
            ).fetchone():
                return "idle"
    item = _next(root)
    if item is None:
        _continue(policy)
        return "idle"
    try:
        code, ack = _execute(policy["argv"], item.event, policy["timeout"])
    except (GroupInterrupted, GroupUnverified):
        raise
    except (OSError, ValueError, RuntimeError, TimeoutError):
        return "ambiguous"
    with database.transaction(root / "dispatch.sqlite") as db:
        if code == 0 and ack == item.event.encode("ascii") + b"\n":
            if "continuation_config" in policy:
                from . import approval

                if not approval.advanced(db, item):
                    return "ambiguous"
            notifications.acknowledge(db, item)
            result = "consumed"
        elif code == 75:
            notifications.refused(db, item, policy["retry_seconds"])
            result = "refused"
        else:
            return "ambiguous"
    if result == "consumed":
        _continue(policy)
    return result


def serve(config_path: Path, *, idle_seconds: float = 1.0) -> None:
    """Wait for eligible notifications without retrying ambiguous attempts."""
    if not 0 < idle_seconds <= 5:
        raise ValueError("invalid idle interval")
    _stop.clear()
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}

    def stop(_signum: int, _frame: object) -> None:
        _stop.set()

    try:
        for sig in previous:
            signal.signal(sig, stop)
        while not _stop.is_set():
            result = consume_once(config_path)
            if result != "consumed":
                _stop.wait(idle_seconds)
    except GroupInterrupted:
        _stop.set()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        _stop.clear()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--serve", action="store_true")
    action.add_argument("--notices-after", type=int, metavar="SEQUENCE")
    args = parser.parse_args()
    if args.notices_after is not None:
        config = _config(args.config)
        recipient = notices.owner(config.get("notice_owner"))
        print(
            json.dumps(
                notices.page(
                    Path(config["root"]) / "dispatch.sqlite",
                    recipient,
                    args.notices_after,
                ),
                sort_keys=True,
            )
        )
        return
    if args.serve:
        serve(args.config)
        return
    result = consume_once(args.config)
    print(json.dumps({"status": result}))
    if result == "ambiguous":
        sys.exit(1)


if __name__ == "__main__":
    main()
