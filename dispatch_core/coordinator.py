# SPDX-License-Identifier: BSD-3-Clause
"""Ordered, durable coordinator plans with injected owner and admission checks."""

from __future__ import annotations

import hashlib
import re
import sqlite3
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from . import database, receipts
from . import notifications as notice


class Authority(Protocol):
    @property
    def ClaimBusy(self) -> type[Exception]: ...
    def acquire(
        self, directory: Path, item: str, owner: str, generation: str, *, ttl: float
    ) -> object: ...
    def renew(
        self, directory: Path, item: str, owner: str, generation: str, *, ttl: float
    ) -> None: ...
    def finish_receipt(
        self,
        directory: Path,
        item: str,
        owner: str,
        generation: str,
        parent_pid: int | None,
        *,
        committed: bool,
    ) -> None: ...


class Keyed(Protocol):
    @property
    def key(self) -> str: ...


@dataclass(frozen=True)
class Ticket[T: Keyed]:
    task: T
    owner: str
    generation: str
    claim_gen: int


class Coordinator[T: Keyed]:
    def __init__(
        self,
        root: Path,
        tasks: tuple[T, ...],
        authority: Authority,
        platform: Callable[[T], tuple[str, str]],
    ):
        self.root = root.resolve(strict=True)
        if root.absolute() != self.root:
            raise ValueError("linked dispatch directory")
        self.directory = self.root.stat()
        self.authority = authority
        self.platform = platform
        if (
            not tasks
            or len({t.key for t in tasks}) != len(tasks)
            or any(not re.fullmatch("[0-9a-f]{64}", t.key) for t in tasks)
        ):
            raise ValueError("invalid task identities")
        self.tasks = {x.key: x for x in tasks}
        self.plan = hashlib.sha256("".join(self.tasks).encode()).hexdigest()
        with self._transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, phase TEXT NOT NULL, generation TEXT, evidence TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS owners (generation TEXT PRIMARY KEY, owner TEXT NOT NULL, launched INTEGER DEFAULT 0)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS resume (id TEXT PRIMARY KEY, boot TEXT, token TEXT, deadline REAL)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS ready (plan TEXT PRIMARY KEY)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS attempts (generation TEXT PRIMARY KEY, id TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS batch (plan TEXT PRIMARY KEY, landed TEXT)"
            )
            existing = db.execute("SELECT plan FROM batch").fetchall()
            if existing and existing != [(self.plan,)]:
                raise ValueError("finish current plan before changing scope")
            db.execute("INSERT OR IGNORE INTO batch VALUES (?, NULL)", (self.plan,))
            db.executemany(
                "INSERT OR IGNORE INTO work VALUES (?, 'waiting', NULL, NULL)",
                [(key,) for key in self.tasks],
            )

            for key in self.tasks:
                receipts.require(db, key, ("result",))

    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Connection, None, None]:
        if (
            not self.root.lstat().st_ino == self.directory.st_ino
            or self.root.lstat().st_dev != self.directory.st_dev
        ):
            raise ValueError("dispatch root changed")
        with database.transaction(self.root / "dispatch.sqlite") as db:
            yield db

    def take(
        self,
        owner: str,
        generation: str,
        *,
        capabilities: frozenset[tuple[str, str]],
        ttl: float,
        retired: frozenset[str] = frozenset(),
    ) -> Ticket[T] | None:
        """Retired generations require independent scheduler/child retirement evidence."""
        with self._transaction() as db:
            previous = db.execute(
                "SELECT id FROM attempts WHERE generation=?", (generation,)
            ).fetchone()
            for key, task in self.tasks.items():
                if previous and previous[0] != key:
                    continue
                identity = self.platform(task)
                if identity not in capabilities:
                    continue
                phase, old = db.execute(
                    "SELECT phase,generation FROM work WHERE id=?", (key,)
                ).fetchone()
                if previous and (old != generation or phase != "running"):
                    raise self.authority.ClaimBusy("generation already consumed")
                if (
                    phase in {"running", "awaiting_remote"}
                    and old != generation
                    and old not in retired
                ):
                    continue
                if phase not in {"waiting", "running", "awaiting_remote"}:
                    continue
                try:
                    self.authority.acquire(self.root, key, owner, generation, ttl=ttl)
                except self.authority.ClaimBusy:
                    continue
                db.execute(
                    "INSERT OR IGNORE INTO attempts VALUES (?,?)", (generation, key)
                )
                db.execute(
                    "UPDATE work SET phase='running',generation=? WHERE id=?",
                    (generation, key),
                )
                db.execute(
                    "INSERT OR IGNORE INTO owners(generation,owner) VALUES (?,?)",
                    (generation, owner),
                )
                number = db.execute(
                    "SELECT COUNT(*) FROM attempts WHERE id=?", (key,)
                ).fetchone()[0]
                return Ticket(task, owner, generation, number)
        return None

    def _check(self, db: sqlite3.Connection, ticket: Ticket[T]) -> None:
        key = ticket.task.key
        row = db.execute(
            "SELECT w.generation,o.owner,(SELECT COUNT(*) FROM attempts WHERE id=w.id) FROM work w JOIN owners o ON w.generation=o.generation WHERE w.id=?",
            (key,),
        ).fetchone()
        if row != (ticket.generation, ticket.owner, ticket.claim_gen):
            raise self.authority.ClaimBusy("stale owner or generation")

    def heartbeat(self, ticket: Ticket[T], ttl: float) -> None:
        with self._transaction() as db:
            self._check(db, ticket)
            self.authority.renew(
                self.root, ticket.task.key, ticket.owner, ticket.generation, ttl=ttl
            )

    def reserve_launch(self, ticket: Ticket[T], boot: str) -> object:
        task = ticket.task
        with self._transaction() as db:
            self._check(db, ticket)
            if db.execute(
                "SELECT phase FROM work WHERE id=?", (task.key,)
            ).fetchone() != ("running",):
                raise self.authority.ClaimBusy("task is not running")
            if not db.execute(
                "UPDATE owners SET launched=1 WHERE generation=? AND launched=0",
                (ticket.generation,),
            ).rowcount:
                raise self.authority.ClaimBusy("already launched")
        with self._transaction() as db:
            resume = db.execute(
                "SELECT boot,token,deadline FROM resume WHERE id=?", (task.key,)
            ).fetchone()
            if resume and resume[0] == boot and time.monotonic() < resume[2]:
                return resume[1]
        return None

    def requeue(
        self, ticket: Ticket[T], boot: str, token: object, deadline: object
    ) -> None:
        with self._transaction() as db:
            self._check(db, ticket)
            db.execute(
                "INSERT OR REPLACE INTO resume VALUES (?,?,?,?)",
                (ticket.task.key, boot, token, deadline),
            )
        self._record(ticket, "waiting", None, admission_timeout=True)

    def awaiting_remote(self, ticket: Ticket[T], *, ttl: float = 60) -> None:
        """Persist a remote receipt wait without reserving a local scheduler slot."""
        with self._transaction() as db:
            self._check(db, ticket)
            self.authority.renew(
                self.root, ticket.task.key, ticket.owner, ticket.generation, ttl=ttl
            )
            current = db.execute(
                "SELECT phase FROM work WHERE id=?", (ticket.task.key,)
            ).fetchone()
            launched = db.execute(
                "SELECT launched FROM owners WHERE generation=?", (ticket.generation,)
            ).fetchone()
            if launched != (0,):
                raise self.authority.ClaimBusy("scheduler launch already committed")
            if current == ("awaiting_remote",):
                return
            if current != ("running",):
                raise ValueError("cannot await from this state")
            db.execute(
                "UPDATE work SET phase='awaiting_remote' WHERE id=?", (ticket.task.key,)
            )

    def defer(self, ticket: Ticket[T]) -> None:
        """Admission deadline elapsed before launch. Keep original plan order."""
        self._record(ticket, "waiting", None)

    def _record(
        self,
        ticket: Ticket[T],
        phase: Literal["waiting", "qualified", "failed"],
        payload: bytes | None,
        admission_timeout: bool = False,
        claimant_parent: int | None = None,
    ) -> None:
        digest = hashlib.sha256(payload).hexdigest() if payload is not None else None
        key = ticket.task.key
        if key not in self.tasks:
            raise ValueError("unknown task")
        with self._transaction() as db:
            self._check(db, ticket)
            current, gen, old = db.execute(
                "SELECT phase,generation,evidence FROM work WHERE id=?", (key,)
            ).fetchone()
            if gen != ticket.generation:
                raise self.authority.ClaimBusy("stale generation")
            if (current, old) == (phase, digest):
                return
            if current not in ("running", "awaiting_remote") or (
                current == "awaiting_remote" and phase == "waiting"
            ):
                raise ValueError("conflicting terminal receipt")
            if (
                phase == "waiting"
                and not admission_timeout
                and db.execute(
                    "SELECT launched FROM owners WHERE generation=?", (gen,)
                ).fetchone()[0]
            ):
                raise self.authority.ClaimBusy("scheduler launch already committed")
            if phase != "waiting":
                db.execute("DELETE FROM resume WHERE id=?", (key,))
            if claimant_parent is not None and phase == "waiting":
                raise self.authority.ClaimBusy("receipt receiver cannot defer")
            self.authority.finish_receipt(
                self.root,
                key,
                ticket.owner,
                ticket.generation,
                claimant_parent,
                committed=False,
            )
            if phase == "qualified":
                if payload is None or not receipts.accept(
                    db, key, gen, "result", payload
                ):
                    raise ValueError("missing result")
            else:
                db.execute(
                    "UPDATE work SET phase=?,evidence=? WHERE id=?",
                    (phase, digest, key),
                )

        # A rolled-back transaction must retain its owner and permit retry.
        self.authority.finish_receipt(
            self.root,
            key,
            ticket.owner,
            ticket.generation,
            claimant_parent,
            committed=True,
        )

    def notifications(self) -> tuple[notice.Notification, ...]:
        """Recover qualified notifications, including rows predating this journal."""
        with self._transaction() as db:
            return notice.all_items(db)

    def notification_attempt(self, item: notice.Notification) -> notice.Notification:
        with self._transaction() as db:
            return notice.attempt(db, item)

    def notification_acknowledge(self, item: notice.Notification) -> None:
        with self._transaction() as db:
            notice.acknowledge(db, item)

    def notification_refused(
        self, item: notice.Notification, delay_seconds: int
    ) -> None:
        with self._transaction() as db:
            notice.refused(db, item, delay_seconds)

    def notification_reconcile(
        self,
        item: notice.Notification,
        outcome: Literal["consumed", "not_consumed"],
    ) -> None:
        with self._transaction() as db:
            notice.reconcile(db, item, outcome)

    def ready(self, authorize: Callable[[str], bool]) -> str | None:
        """Emit once after fresh parent, exact CI and required-check assessment."""
        with self._transaction() as db:
            statuses = dict(db.execute("SELECT id,phase FROM work"))
            if not all(statuses[k] == "qualified" for k in self.tasks):
                return None
            if db.execute("SELECT 1 FROM ready WHERE plan=?", (self.plan,)).fetchone():
                return None
        if authorize(self.plan) is not True:
            return None
        with self._transaction() as db:
            if db.execute(
                "INSERT OR IGNORE INTO ready VALUES (?)", (self.plan,)
            ).rowcount:
                return self.plan
        return None

    def pending_landing(self, authorize: Callable[[str], bool]) -> str | None:
        """Poll the same durable key until main is confirmed, including after a lost return."""
        with self._transaction() as db:
            row = db.execute(
                "SELECT 1 FROM ready JOIN batch USING(plan) WHERE plan=? AND landed IS NULL",
                (self.plan,),
            ).fetchone()
            if not row or dict(
                db.execute("SELECT id,phase FROM work")
            ) != dict.fromkeys(self.tasks, "qualified"):
                return None
        if authorize(self.plan) is not True:
            return None
        with self._transaction() as db:
            if db.execute(
                "SELECT landed FROM batch WHERE plan=?", (self.plan,)
            ).fetchone() == (None,):
                return self.plan
        return None

    def _confirm(self, main_revision: str) -> None:
        with self._transaction() as db:
            if not db.execute(
                "SELECT 1 FROM ready WHERE plan=?", (self.plan,)
            ).fetchone():
                raise ValueError("plan has no landing assessment")
            db.execute(
                "UPDATE batch SET landed=? WHERE plan=? AND landed IS NULL",
                (main_revision, self.plan),
            )

    def snapshot(self) -> dict[str, str]:
        with self._transaction() as db:
            return dict(db.execute("SELECT id,phase FROM work ORDER BY rowid"))
