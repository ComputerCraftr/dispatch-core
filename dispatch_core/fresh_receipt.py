# SPDX-License-Identifier: BSD-3-Clause
"""Opt-in receipt-only wake consumer for a preflighted fresh turn."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from verified_tooling.process.process_group import run_group

from . import database, setup
from .agy_receipt import RECEIPT_SETTINGS, FreshPrint
from .fields import fields, strings
from .host_lease.runtime import private_directory_identity
from .opencode_receipt import FreshTurn
from .trusted import checked_tool, require


def _run(argv: list[str], cwd: Path, home: Path) -> bytes:
    env = {
        "HOME": str(home),
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "XDG_CONFIG_HOME": str(home / ".config"),
    }
    read_end, write_end = os.pipe()
    os.close(write_end)
    with (
        os.fdopen(read_end, "rb") as empty,
        tempfile.TemporaryFile() as out,
        tempfile.TemporaryFile() as err,
    ):

        def check() -> None:
            require(max(os.fstat(f.fileno()).st_size for f in (out, err)) <= 65536)

        status = run_group(
            argv,
            cwd=cwd,
            env=env,
            timeout=100,
            check=check,
            stdout=out.fileno(),
            stderr=err.fileno(),
            stdin=empty.fileno(),
        )
        check()
        require(status == 0)
        out.seek(0)
        return out.read(65536)


def _check_agy_policy(spec: dict[str, Any], turn: FreshPrint, argv: list[str]) -> None:
    """Pin the local operator decision separately from the event and transcript."""
    folder = Path(spec["journal"]).parent
    private_directory_identity(folder)
    profile = setup.private_json(folder / "agy-receipt-policy.json")
    require(
        profile
        == {
            "schema": "agy-receipt-deny-v1",
            "executable": spec["executable"],
            "sha256": spec["sha256"],
            "model": turn.model,
            "settings_sha256": hashlib.sha256(RECEIPT_SETTINGS.encode()).hexdigest(),
        }
        and argv[0] == spec["executable"]
        and argv.count("--settings") == 1
        and argv[argv.index("--settings") + 1] == RECEIPT_SETTINGS
    )


def _launch(
    spec: dict[str, Any], exe: Path, cwd: Path, home: Path, event: str
) -> tuple[str, bytes]:
    if spec["adapter"] == "agy-hosted":
        metadata = fields(spec["preflight"], {"aliases", "model"})
        turn = FreshPrint(event, cwd, metadata["model"])
        argv = turn.argv(exe, strings(metadata["aliases"]))
        require(list(home.iterdir()) == [cwd] and not any(cwd.iterdir()))
        _check_agy_policy(spec, turn, argv)
        raw = _run(argv, cwd, home)
        _check_agy_policy(spec, turn, argv)
        require(not any(cwd.iterdir()))
        return turn.verify(0, raw), raw
    require(spec["adapter"] == "opencode-loopback")
    metadata = fields(
        spec["preflight"], {"profile", "sources", "inventory", "config_sha256"}
    )
    local = FreshTurn.new(event)
    command = local.argv(
        exe,
        profile=metadata["profile"],
        sources=json.dumps(metadata["sources"]).encode(),
        inventory=json.dumps(metadata["inventory"]).encode(),
    )
    folder = home / ".config" / "opencode"
    config = folder / "opencode.json"
    require(metadata["sources"][1]["path"] == str(folder))
    require(config.resolve(strict=True) == config)
    require(list(folder.iterdir()) == [config])
    require(setup.private_json(config) == metadata["sources"][0]["info"])
    require(
        hashlib.sha256(config.read_bytes()).hexdigest() == metadata["config_sha256"]
    )
    raw = _run(command, cwd, home)
    require(
        hashlib.sha256(config.read_bytes()).hexdigest() == metadata["config_sha256"]
    )
    return local.verify(0, raw)[0], raw


def _pending(journal: Path, event: str) -> None:
    with database.transaction(journal) as db:
        require(
            db.execute(
                "SELECT 1 FROM notifications WHERE event=? AND state='attempted'",
                (event,),
            ).fetchone()
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS fresh_turns(event TEXT PRIMARY KEY, session TEXT UNIQUE, digest TEXT)"
        )
        db.execute("INSERT INTO fresh_turns(event) VALUES(?)", (event,))


def consume(path: Path, event: str, *, route: tuple[str, Path] | None = None) -> None:
    """Bind an owner-preflighted session to its attempted event and optional route."""
    spec = fields(
        setup.private_json(path),
        {
            "adapter",
            "executable",
            "sha256",
            "home",
            "journal",
            "event",
            "checked_at",
            "preflight",
        },
    )
    require(re.fullmatch("[0-9a-f]{64}", event) and event == spec["event"])
    require(spec["adapter"] in ("agy-hosted", "opencode-loopback"))
    require(
        type(spec["checked_at"]) is int and 0 <= time.time() - spec["checked_at"] <= 300
    )
    exe, home, journal = map(Path, (spec["executable"], spec["home"], spec["journal"]))
    require(
        home.resolve(strict=True) == home
        and home != Path.home()
        and journal.is_absolute()
    )
    if route is not None:
        require((spec["adapter"], journal) == route)
    identity = private_directory_identity(home)
    checked_tool(exe, spec["sha256"])
    _pending(journal, event)
    cwd = home / "dispatch-empty"
    cwd.mkdir(mode=0o700)
    session, raw = _launch(spec, exe, cwd, home, event)
    checked_tool(exe, spec["sha256"])
    require(
        private_directory_identity(home) == identity
        and setup.private_json(path) == spec
    )
    with database.transaction(journal) as db:
        require(
            db.execute(
                "UPDATE fresh_turns SET session=?,digest=? WHERE event=? AND session IS NULL AND EXISTS (SELECT 1 FROM notifications WHERE event=? AND state='attempted')",
                (session, hashlib.sha256(raw).hexdigest(), event, event),
            ).rowcount
            == 1
        )


def main() -> None:
    os.umask(0o077)
    raw = sys.stdin.buffer.read(66)
    require(len(sys.argv) == 2 and len(raw) == 65 and raw.endswith(b"\n"))
    event = raw[:-1].decode("ascii")
    consume(Path(sys.argv[1]), event)
    print(event, flush=True)


if __name__ == "__main__":
    main()
