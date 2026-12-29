# SPDX-License-Identifier: BSD-3-Clause
"""Durable single-slot callback worker; no automatic recovery of uncertain work.

Callbacks are registered locally by trusted code. They must retire their own
children before returning; a dead claimant alone is not proof those children
are gone. Explicit retry requires independent retirement verification.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import stat
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

MAX_INPUT = 65_536
MAX_OUTPUT = 1_048_576


@dataclass(frozen=True)
class Claim:
    task: str
    epoch: int
    nonce: str
    pid: int


Callback = Callable[[bytes, Claim], bytes]


class Worker:
    """A bounded FIFO in a caller-owned private directory, with one active slot."""

    def __init__(self, root: Path, callbacks: dict[str, Callback]):
        self.root = root.absolute()
        info = self.root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_mode & 0o077
            or info.st_uid != os.getuid()
            or self.root.resolve() != self.root
        ):
            raise ValueError("worker directory must be private and unlinked")
        if not callbacks or any(
            not name or len(name) > 128 or not callable(cb)
            for name, cb in callbacks.items()
        ):
            raise ValueError("invalid callback registry")
        self.callbacks = dict(callbacks)
        self.identity = (info.st_dev, info.st_ino)
        with self._db() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, phase TEXT NOT NULL, generation TEXT, evidence TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS worker_jobs (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, callback TEXT NOT NULL, input BLOB NOT NULL, epoch INTEGER NOT NULL DEFAULT 0, nonce TEXT, pid INTEGER, heartbeat INTEGER, output BLOB)"
            )

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        info = self.root.lstat()
        if (
            (info.st_dev, info.st_ino) != self.identity
            or not stat.S_ISDIR(info.st_mode)
            or info.st_mode & 0o077
        ):
            raise ValueError("worker directory changed")
        path = self.root / "dispatch.sqlite"
        if path.is_symlink():
            raise ValueError("unsafe database")
        if path.exists():
            meta = path.lstat()
            if (
                not stat.S_ISREG(meta.st_mode)
                or meta.st_uid != os.getuid()
                or meta.st_nlink != 1
            ):
                raise ValueError("unsafe database")
        db = sqlite3.connect(path, timeout=5)
        try:
            if db.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
                raise ValueError("WAL unavailable")
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA synchronous").fetchone() != (2,):
                raise ValueError("FULL durability unavailable")
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def enqueue(self, task: str, callback: str, payload: bytes) -> None:
        """Add an allowlisted task once; repeated submissions must be identical."""
        if (
            not isinstance(task, str)
            or not task
            or len(task) > 128
            or "\x00" in task
            or callback not in self.callbacks
            or type(payload) is not bytes
            or len(payload) > MAX_INPUT
        ):
            raise ValueError("invalid task")
        with self._db() as db:
            row = db.execute(
                "SELECT callback,input FROM worker_jobs WHERE id=?", (task,)
            ).fetchone()
            if row is not None:
                if row != (callback, payload):
                    raise ValueError("conflicting task")
                return
            db.execute("INSERT INTO work VALUES (?, 'queued', NULL, NULL)", (task,))
            db.execute(
                "INSERT INTO worker_jobs(id,callback,input) VALUES (?,?,?)",
                (task, callback, payload),
            )

    def _claim(self) -> tuple[Claim, str, bytes] | None:
        with self._db() as db:
            if db.execute(
                "SELECT 1 FROM work JOIN worker_jobs USING(id) WHERE phase='running' LIMIT 1"
            ).fetchone():
                return None
            row = db.execute(
                "SELECT work.id,callback,input,epoch FROM work JOIN worker_jobs USING(id) WHERE phase='queued' ORDER BY seq LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            task, callback, payload, epoch = row
            if callback not in self.callbacks:
                raise ValueError("queued callback is not registered")
            claim = Claim(task, epoch + 1, secrets.token_hex(24), os.getpid())
            changed = db.execute(
                "UPDATE work SET phase='running',generation=? WHERE id=? AND phase='queued'",
                (claim.nonce, task),
            ).rowcount
            if changed != 1:
                raise ValueError("claim changed")
            db.execute(
                "UPDATE worker_jobs SET epoch=?,nonce=?,pid=?,heartbeat=? WHERE id=?",
                (claim.epoch, claim.nonce, claim.pid, time.time_ns(), task),
            )
            return claim, callback, payload

    def _fenced(self, db: sqlite3.Connection, claim: Claim) -> None:
        row = db.execute(
            "SELECT phase,generation,epoch,nonce,pid FROM work JOIN worker_jobs USING(id) WHERE id=?",
            (claim.task,),
        ).fetchone()
        if row != ("running", claim.nonce, claim.epoch, claim.nonce, claim.pid):
            raise ValueError("stale claim")

    def heartbeat(self, claim: Claim) -> None:
        if claim.pid != os.getpid():
            raise ValueError("claim belongs to another process")
        with self._db() as db:
            self._fenced(db, claim)
            db.execute(
                "UPDATE worker_jobs SET heartbeat=? WHERE id=?",
                (time.time_ns(), claim.task),
            )

    def _finish(self, claim: Claim, output: bytes) -> None:
        if claim.pid != os.getpid():
            raise ValueError("claim belongs to another process")
        if type(output) is not bytes or len(output) > MAX_OUTPUT:
            raise ValueError("invalid response")
        with self._db() as db:
            self._fenced(db, claim)
            digest = hashlib.sha256(output).hexdigest()
            db.execute(
                "UPDATE worker_jobs SET output=? WHERE id=?", (output, claim.task)
            )
            db.execute(
                "UPDATE work SET phase='qualified',evidence=? WHERE id=?",
                (digest, claim.task),
            )

    def start_once(self) -> tuple[Claim, threading.Thread] | None:
        """Start a callback; failures retain its slot until verified recovery."""
        claimed = self._claim()
        if claimed is None:
            return None
        claim, name, payload = claimed

        def execute() -> None:
            result = self.callbacks[name](payload, claim)
            if type(result) is not bytes or len(result) > MAX_OUTPUT:
                raise ValueError("invalid response; claim remains held")
            self._finish(claim, result)

        thread = threading.Thread(target=execute, name="dispatch-worker", daemon=False)
        thread.start()
        return claim, thread

    def retry(self, claim: Claim, *, verify_retired: Callable[[Claim], bool]) -> None:
        """Requeue only a dead owner's matching claim with independently verified retirement."""
        if verify_retired(claim) is not True:
            raise ValueError("retirement not verified")
        with self._db() as db:
            self._fenced(db, claim)
            try:
                os.kill(claim.pid, 0)
            except ProcessLookupError:
                pass
            except PermissionError as error:
                raise ValueError("owner state unknown") from error
            else:
                raise ValueError("owner remains live or identity is uncertain")
            db.execute(
                "UPDATE work SET phase='queued',generation=NULL,evidence=NULL WHERE id=?",
                (claim.task,),
            )
            db.execute(
                "UPDATE worker_jobs SET nonce=NULL,pid=NULL,heartbeat=NULL,output=NULL WHERE id=?",
                (claim.task,),
            )

    def result(self, task: str) -> tuple[str, bytes | None]:
        with self._db() as db:
            row = db.execute(
                "SELECT phase,output FROM work JOIN worker_jobs USING(id) WHERE id=?",
                (task,),
            ).fetchone()
            if row is None:
                raise ValueError("unknown task")
            return row[0], row[1]
