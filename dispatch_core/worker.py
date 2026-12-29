# SPDX-License-Identifier: BSD-3-Clause
"""Priority FIFO, resource-fit callback admission with conservative recovery.

Callbacks are local trusted code. They must independently retire descendants
before returning. An uncertain or failed owner retains its reservation until
an independently verified retirement; queued work does not expire.
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from . import database, lifecycle, receipts
from .fields import fields, strings

MAX_INPUT = 65_536
MAX_OUTPUT = 1_048_576


def _positive(value: int) -> bool:
    return type(value) is int and 0 < value <= 2**60


@dataclass(frozen=True)
class Budget:
    max_jobs: int = 1
    cpu: int = 1
    memory: int = 2**60
    disk: int = 2**60

    def __post_init__(self) -> None:
        if not all(
            _positive(x) for x in (self.max_jobs, self.cpu, self.memory, self.disk)
        ):
            raise ValueError("invalid immutable resource budget")


@dataclass(frozen=True)
class Resources:
    """Typed charges and exact, caller-defined mutually exclusive resource IDs."""

    cpu: int = 1
    memory: int = 1
    disk: int = 1
    exclusive: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            not all(_positive(x) for x in (self.cpu, self.memory, self.disk))
            or type(self.exclusive) is not tuple
            or len(self.exclusive) > 128
            or tuple(sorted(set(self.exclusive))) != self.exclusive
            or any(
                type(x) is not str or not x or len(x) > 256 or "\0" in x
                for x in self.exclusive
            )
        ):
            raise ValueError("invalid resource request")


@dataclass(frozen=True)
class Claim:
    task: str
    epoch: int
    nonce: str
    pid: int
    start: str
    boot: str


class RetiredFailure(Exception):
    """Trusted callback signal, only after verified descendant and scratch retirement.

    Ordinary exceptions, interruptions and uncertain cleanup must not use this.
    """

    def __init__(self, category: str, output: bytes):
        if (
            type(category) is not str
            or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", category) is None
            or type(output) is not bytes
            or len(output) > MAX_INPUT
        ):
            raise ValueError("invalid retired failure evidence")
        super().__init__(category)
        self.category = category
        self.output = output

    def receipt(self) -> bytes:
        return _encode(
            {
                "schema": "dispatch-failure-v1",
                "category": self.category,
                "output_base64": base64.b64encode(self.output).decode("ascii"),
            }
        ).encode()


Callback = Callable[[bytes, Claim], bytes]


def _start(pid: int) -> str:
    if type(pid) is not int or pid <= 0:
        raise ValueError("invalid owner PID")
    result = subprocess.run(
        ["ps", "-p", str(pid), "-o", "lstart="],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
        env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
    )
    value = " ".join(result.stdout.split())
    if not value:
        raise ValueError("unknown process start identity")
    return value


def _identity() -> tuple[int, str, str]:
    pid = os.getpid()
    return pid, _start(pid), _start(1)


def _encode(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class Worker:
    """One private durable queue sharing an immutable budget across processes."""

    def __init__(
        self,
        root: Path,
        callbacks: dict[str, Callback],
        *,
        budget: Budget = Budget(),
        lease_check: Callable[[], None] | None = None,
        lease_commit_check: Callable[[], None] | None = None,
    ):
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
        self.lease_check = lease_check
        self.lease_commit_check = lease_commit_check
        self.identity = (info.st_dev, info.st_ino)
        self.budget = budget
        with self._db() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, phase TEXT NOT NULL, generation TEXT, evidence TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS worker_jobs (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE REFERENCES work(id), callback TEXT NOT NULL, input BLOB NOT NULL, epoch INTEGER NOT NULL DEFAULT 0, nonce TEXT, pid INTEGER, heartbeat INTEGER, output BLOB, priority INTEGER NOT NULL DEFAULT 0, resources TEXT NOT NULL DEFAULT '', owner_start TEXT, owner_boot TEXT)"
            )
            existing = {row[1] for row in db.execute("PRAGMA table_info(worker_jobs)")}
            for name, spec in (
                ("priority", "INTEGER NOT NULL DEFAULT 0"),
                ("resources", "TEXT NOT NULL DEFAULT ''"),
                ("owner_start", "TEXT"),
                ("owner_boot", "TEXT"),
                ("route_phase", "TEXT"),
                ("receipt_key", "TEXT"),
                ("result_hash", "TEXT"),
            ):
                if name not in existing:
                    db.execute(f"ALTER TABLE worker_jobs ADD COLUMN {name} {spec}")
            db.execute(
                "CREATE TABLE IF NOT EXISTS worker_budget (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)"
            )
            value = _encode(asdict(budget))
            db.execute("INSERT OR IGNORE INTO worker_budget VALUES (1,?)", (value,))
            if db.execute("SELECT value FROM worker_budget WHERE id=1").fetchone() != (
                value,
            ):
                raise ValueError("worker budget differs from existing queue")
        self._ready = True

    @contextmanager
    def _db(self) -> Generator[sqlite3.Connection]:
        info = self.root.lstat()
        if (
            (info.st_dev, info.st_ino) != self.identity
            or not stat.S_ISDIR(info.st_mode)
            or info.st_mode & 0o077
            or info.st_uid != os.getuid()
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
        with database.transaction(path) as db:
            if getattr(self, "_ready", False) and db.execute(
                "SELECT value FROM worker_budget WHERE id=1"
            ).fetchone() != (_encode(asdict(self.budget)),):
                raise ValueError("worker budget changed")
            yield db

    def enqueue(
        self,
        task: str,
        callback: str,
        payload: bytes,
        *,
        priority: int = 0,
        resources: Resources = Resources(),
        routed: bool = False,
    ) -> None:
        if (
            type(task) is not str
            or not task
            or len(task) > 128
            or "\0" in task
            or callback not in self.callbacks
            or type(payload) is not bytes
            or len(payload) > MAX_INPUT
            or type(priority) is not int
            or not 0 <= priority <= 1000
            or not _valid_resources(resources)
            or resources.cpu > self.budget.cpu
            or resources.memory > self.budget.memory
            or resources.disk > self.budget.disk
        ):
            raise ValueError("invalid task")
        resource_data = _encode(asdict(resources))
        with self._db() as db:
            row = db.execute(
                "SELECT callback,input,priority,resources FROM worker_jobs WHERE id=?",
                (task,),
            ).fetchone()
            if row is not None:
                if row != (callback, payload, priority, resource_data):
                    raise ValueError("conflicting task")
                return
            db.execute("INSERT INTO work VALUES (?, 'queued', NULL, NULL)", (task,))
            receipts.require(db, task, ("result",))
            db.execute(
                "INSERT INTO worker_jobs(id,callback,input,priority,resources,route_phase) VALUES (?,?,?,?,?,?)",
                (
                    task,
                    callback,
                    payload,
                    priority,
                    resource_data,
                    "queued" if routed else None,
                ),
            )

    def _claim(
        self, expected_task: str | None = None
    ) -> tuple[Claim, str, bytes] | None:
        pid, start, boot = _identity()
        with self._db() as db:
            active = db.execute(lifecycle.ACTIVE).fetchall()
            if len(active) >= self.budget.max_jobs:
                return None
            used = [_decode_resources(row[0]) for row in active]
            rows = db.execute(
                "SELECT work.id,callback,input,epoch,resources,route_phase FROM work JOIN worker_jobs USING(id) WHERE phase='queued' ORDER BY priority DESC,seq ASC"
            ).fetchall()
            for task, callback, payload, epoch, raw, route_phase in rows:
                needed = _decode_resources(raw)
                if not _fits(self.budget, used, needed):
                    continue
                if expected_task is not None and task != expected_task:
                    return None
                if route_phase is not None and (
                    self.lease_check is None or self.lease_commit_check is None
                ):
                    raise ValueError("routed work requires a monitored lease")
                if callback not in self.callbacks:
                    raise ValueError("queued callback is not registered")
                claim = Claim(task, epoch + 1, secrets.token_hex(24), pid, start, boot)
                if (
                    db.execute(
                        "UPDATE work SET phase='running',generation=? WHERE id=? AND phase='queued'",
                        (claim.nonce, task),
                    ).rowcount
                    != 1
                ):
                    raise ValueError("claim changed")
                db.execute(
                    "UPDATE worker_jobs SET epoch=?,nonce=?,pid=?,heartbeat=?,owner_start=?,owner_boot=?,route_phase=CASE WHEN route_phase='queued' THEN 'admitting' ELSE route_phase END WHERE id=?",
                    (claim.epoch, claim.nonce, pid, time.time_ns(), start, boot, task),
                )
                return claim, callback, payload
            return None

    def _fenced(self, db: sqlite3.Connection, claim: Claim) -> None:
        row = db.execute(
            "SELECT phase,generation,epoch,nonce,pid,owner_start,owner_boot FROM work JOIN worker_jobs USING(id) WHERE id=?",
            (claim.task,),
        ).fetchone()
        if row != (
            "running",
            claim.nonce,
            claim.epoch,
            claim.nonce,
            claim.pid,
            claim.start,
            claim.boot,
        ):
            raise ValueError("stale claim")

    def heartbeat(self, claim: Claim) -> None:
        if _identity() != (claim.pid, claim.start, claim.boot):
            raise ValueError("claim belongs to another process")
        with self._db() as db:
            self._fenced(db, claim)
            db.execute(
                "UPDATE worker_jobs SET heartbeat=? WHERE id=?",
                (time.time_ns(), claim.task),
            )

    def acknowledge_delivery(
        self, task: str, phase: str, output: bytes, packet_hash: str
    ) -> None:
        with self._db() as db:
            lifecycle.release(db, task, phase, output, packet_hash)

    def _finish(self, claim: Claim, output: bytes) -> None:
        if _identity() != (claim.pid, claim.start, claim.boot):
            raise ValueError("claim belongs to another process")
        if type(output) is not bytes or not 0 < len(output) <= MAX_OUTPUT:
            raise ValueError("invalid response")
        if self.lease_check is not None:
            self.lease_check()
        with self._db() as db:
            self._fenced(db, claim)
            lifecycle.reporting(db, claim, output)
            if self.lease_commit_check is not None:
                self.lease_commit_check()
            if not receipts.accept(db, claim.task, claim.nonce, "result", output):
                raise ValueError("required result gate is incomplete")

    def fail_retired(self, claim: Claim, failure: RetiredFailure) -> None:
        """Commit only an exact live claim after trusted verified-retirement signal."""
        if _identity() != (claim.pid, claim.start, claim.boot):
            raise ValueError("claim belongs to another process")
        with self._db() as db:
            self._fenced(db, claim)
            self._store_failure(db, claim, failure)

    @staticmethod
    def _store_failure(
        db: sqlite3.Connection, claim: Claim, failure: RetiredFailure
    ) -> None:
        evidence = failure.receipt()
        if not 0 < len(evidence) <= MAX_OUTPUT:
            raise ValueError("invalid failure receipt")
        lifecycle.reporting(db, claim, evidence)
        db.execute("UPDATE worker_jobs SET output=? WHERE id=?", (evidence, claim.task))
        db.execute(
            "UPDATE work SET phase='failed',evidence=? WHERE id=?",
            ("verified-retired-failure-v1", claim.task),
        )

    def reconcile_timeout(
        self,
        claim: Claim,
        *,
        retirement_digest: str,
        verify_timeout: Callable[[Claim], bool],
    ) -> None:
        """Fence an independently attested dead-owner timeout without re-execution."""
        if not re.fullmatch(r"[a-f0-9]{48}", claim.nonce) or not re.fullmatch(
            r"[a-f0-9]{64}", retirement_digest
        ):
            raise ValueError("invalid retirement identity")
        with self.retirement_guard(claim):
            records = self.root / "scratch-records"
            receipt = records / (claim.nonce + ".retired")
            info = receipt.lstat()
            if (
                records.resolve(strict=True) != records
                or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_nlink != 1
                or info.st_size != 65
                or receipt.read_bytes() != (retirement_digest + "\n").encode()
                or os.path.lexists(receipt.with_suffix(".json"))
                or os.path.lexists(receipt.with_suffix(".intent"))
                or verify_timeout(claim) is not True
            ):
                raise ValueError("timeout retirement not verified")
            with self.retirement_fence(claim) as db:
                self._store_failure(
                    db,
                    claim,
                    RetiredFailure("execution_timeout", retirement_digest.encode()),
                )

    def held_claim(self, task: str) -> Claim | None:
        """Return an exact still-running generation without changing it."""
        with self._db() as db:
            row = db.execute(
                "SELECT phase,epoch,nonce,pid,owner_start,owner_boot FROM work JOIN worker_jobs USING(id) WHERE id=?",
                (task,),
            ).fetchone()
        if row is None or row[0] != "running":
            return None
        _, epoch, nonce, pid, start, boot = row
        if (
            type(epoch) is not int
            or type(pid) is not int
            or not isinstance(nonce, str)
            or not isinstance(start, str)
            or not isinstance(boot, str)
        ):
            raise ValueError("invalid running claim")
        return Claim(task, epoch, nonce, pid, start, boot)

    def retire_broker_expiry(
        self, claim: Claim, *, config: Path, offer: object, acknowledgement: bytes
    ) -> None:
        """Retire one exact dead local claim on authentic broker expiry and tree proof.

        Existing legacy scratch receipts do not satisfy this operation. This
        records the actual broker exchange, never a fabricated result receipt.
        """
        from . import routing, scratch

        if not isinstance(offer, routing.Offer) or claim.task != offer.task:
            raise ValueError("expiry claim does not match offer")
        routing.verify_expiry(config, offer, acknowledgement)
        evidence = "broker-expiry-v1:" + acknowledgement.hex()
        expected_payload = json.dumps(
            {
                "schema": "dispatch-routed-v1",
                "binding": offer.binding,
                "parameters": base64.b64encode(offer.parameters).decode("ascii"),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        with self._db() as db:
            row = db.execute(
                "SELECT phase,generation,evidence,epoch,nonce,pid,owner_start,owner_boot,callback,input "
                "FROM work JOIN worker_jobs USING(id) WHERE id=?",
                (claim.task,),
            ).fetchone()
        exact = (
            claim.nonce,
            claim.epoch,
            claim.nonce,
            claim.pid,
            claim.start,
            claim.boot,
            offer.binding,
            expected_payload,
        )
        if row == ("expired", claim.nonce, evidence, *exact[1:]):
            return
        if row is None or (row[1], *row[3:]) != exact:
            raise ValueError("expiry claim or routed payload changed")
        with self.retirement_guard(claim):
            scratch.verify_tree_retired(self.root, claim)
            with self.retirement_fence(claim) as db:
                row = db.execute(
                    "SELECT callback,input FROM worker_jobs WHERE id=?", (claim.task,)
                ).fetchone()
                if row != (offer.binding, expected_payload):
                    raise ValueError("routed payload changed")
                db.execute(
                    "UPDATE work SET phase='expired',evidence=? WHERE id=?",
                    (evidence, claim.task),
                )
                db.execute(
                    "UPDATE worker_jobs SET route_phase='released',receipt_key=? WHERE id=?",
                    (evidence, claim.task),
                )

    def retire_queued_expiry(
        self, *, config: Path, offer: object, acknowledgement: bytes
    ) -> None:
        """Atomically close an unclaimed offer; never launch expired queued work."""
        from . import routing

        if not isinstance(offer, routing.Offer):
            raise ValueError("invalid expiry offer")
        routing.verify_expiry(config, offer, acknowledgement)
        evidence = "broker-expiry-v1:" + acknowledgement.hex()
        payload = json.dumps(
            {
                "schema": "dispatch-routed-v1",
                "binding": offer.binding,
                "parameters": base64.b64encode(offer.parameters).decode("ascii"),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        with self._db() as db:
            row = db.execute(
                "SELECT phase,evidence,generation,callback,input FROM work JOIN worker_jobs USING(id) WHERE id=?",
                (offer.task,),
            ).fetchone()
            if row == ("expired", evidence, None, offer.binding, payload):
                return
            if row != ("queued", None, None, offer.binding, payload):
                raise ValueError("queued offer changed")
            if (
                db.execute(
                    "UPDATE work SET phase='expired',evidence=? WHERE id=? AND phase='queued' AND generation IS NULL",
                    (evidence, offer.task),
                ).rowcount
                != 1
            ):
                raise ValueError("queued offer changed")
            db.execute(
                "UPDATE worker_jobs SET route_phase='released',receipt_key=? WHERE id=?",
                (evidence, offer.task),
            )

    def _execute(self, claim: Claim, name: str, payload: bytes) -> None:
        try:
            result = self.callbacks[name](payload, claim)
        except RetiredFailure as failure:
            self.fail_retired(claim, failure)
            return
        if type(result) is not bytes or not 0 < len(result) <= MAX_OUTPUT:
            raise ValueError("invalid response; claim remains held")
        self._finish(claim, result)

    def run_once(self, *, expected_task: str | None = None) -> Claim | None:
        """Execute one callback on this thread for main-thread supervisors."""
        claimed = self._claim(expected_task)
        if claimed is None:
            return None
        claim, name, payload = claimed
        self._execute(claim, name, payload)
        return claim

    def start_once(self) -> tuple[Claim, threading.Thread] | None:
        claimed = self._claim()
        if claimed is None:
            return None
        claim, name, payload = claimed

        thread = threading.Thread(
            target=self._execute,
            args=(claim, name, payload),
            name="dispatch-worker",
            daemon=False,
        )
        thread.start()
        return claim, thread

    @contextmanager
    def retirement_guard(self, claim: Claim) -> Generator[bool]:
        """Serialize recovery only. Never hold a SQLite writer during cleanup."""
        fd = os.open(
            self.root / "retirement.lock",
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise ValueError("unsafe retirement lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.retirement_fence(claim) as db:
                row = db.execute(
                    "SELECT route_phase FROM worker_jobs WHERE id=?", (claim.task,)
                ).fetchone()
            yield row != (None,)
        finally:
            os.close(fd)

    @contextmanager
    def retirement_fence(self, claim: Claim) -> Generator[sqlite3.Connection]:
        """Keep the exact dead-owner generation stable during retirement."""
        self.verify_dead_owner(claim)
        with self._db() as db:
            self._fenced(db, claim)
            yield db

    @staticmethod
    def verify_dead_owner(claim: Claim) -> None:
        """Verify disappearance outside the transaction and fence the immutable claim inside."""
        if type(claim.pid) is not int or claim.pid <= 1 or _start(1) != claim.boot:
            raise ValueError("invalid or changed owner boot identity")
        try:
            os.kill(claim.pid, 0)
        except ProcessLookupError:
            return
        except PermissionError as error:
            raise ValueError("owner state unknown") from error
        raise ValueError("owner remains live or identity is uncertain")

    def retry(self, claim: Claim, *, verify_retired: Callable[[Claim], bool]) -> None:
        """Check the dead generation before and after external verification."""
        with self.retirement_guard(claim) as routed:
            if routed:
                raise ValueError("a routed generation must not be retried")
            if verify_retired(claim) is not True:
                raise ValueError("retirement not verified")
            with self.retirement_fence(claim) as db:
                db.execute(
                    "UPDATE work SET phase='queued',generation=NULL,evidence=NULL WHERE id=?",
                    (claim.task,),
                )
                db.execute(
                    "UPDATE worker_jobs SET nonce=NULL,pid=NULL,heartbeat=NULL,owner_start=NULL,owner_boot=NULL,output=NULL WHERE id=?",
                    (claim.task,),
                )

    def result(self, task: str) -> tuple[str, bytes | None]:
        """Read the current accepted receipt, including legacy qualified output."""
        with self._db() as db:
            row = db.execute(
                "SELECT phase,generation,output FROM work JOIN worker_jobs USING(id) WHERE id=?",
                (task,),
            ).fetchone()
            if row is None:
                raise ValueError("unknown task")
            phase, generation, legacy = row
            if phase != "qualified" or legacy is not None:
                return phase, legacy
            table = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='receipts'"
            ).fetchone()
            if table is None:
                raise ValueError("qualified task has no receipt")
            accepted = db.execute(
                "SELECT payload FROM receipts WHERE task=? AND generation=? AND gate='result'",
                (task, generation),
            ).fetchone()
            if accepted is None:
                raise ValueError("qualified task has no result receipt")
            return phase, accepted[0]


def _decode_resources(data: str) -> Resources:
    if not data:
        # Pre-upgrade jobs have unknown resource claims and must hold the budget.
        raise ValueError("legacy resource accounting is unknown")
    item = fields(json.loads(data), {"cpu", "memory", "disk", "exclusive"})
    return Resources(
        item["cpu"], item["memory"], item["disk"], strings(item["exclusive"])
    )


def _valid_resources(value: object) -> bool:
    return isinstance(value, Resources)


def _fits(budget: Budget, active: list[Resources], wanted: Resources) -> bool:
    return (
        sum(x.cpu for x in active) + wanted.cpu <= budget.cpu
        and sum(x.memory for x in active) + wanted.memory <= budget.memory
        and sum(x.disk for x in active) + wanted.disk <= budget.disk
        and not any(set(x.exclusive) & set(wanted.exclusive) for x in active)
    )
