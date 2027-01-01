# SPDX-License-Identifier: BSD-3-Clause
"""Short-lived serialized writes for an owner-only local journal."""

from __future__ import annotations

import fcntl
import os
import sqlite3
import stat
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path


def _check_record(entry: Path, *, sidecar: bool) -> None:
    # SQLite unlinks sidecars on last close. A racing lstat can still
    # report the retired inode with zero links. Recheck the name once.
    for attempt in range(2):
        try:
            record = entry.lstat()
        except FileNotFoundError:
            return
        if record.st_uid != os.getuid() or not stat.S_ISREG(record.st_mode):
            raise ValueError("unsafe journal record")
        if record.st_nlink == 1:
            return
        if not sidecar or record.st_nlink != 0 or attempt:
            raise ValueError("unsafe journal record")


@contextmanager
def transaction(path: Path) -> Generator[sqlite3.Connection]:
    parent = path.parent
    meta = parent.lstat()
    if (
        parent.absolute() != parent.resolve(strict=True)
        or meta.st_uid != os.getuid()
        or meta.st_mode & 0o077
    ):
        raise ValueError("private journal directory required")
    for suffix in ("", "-wal", "-shm", "-journal"):
        _check_record(path.with_name(path.name + suffix), sidecar=bool(suffix))
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not os.path.samestat(meta, os.fstat(directory)):
            raise ValueError("journal root changed")
        db = sqlite3.connect(path, isolation_level=None, timeout=5)
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA foreign_keys=ON")
            # Serialize only first-open WAL setup across processes.
            fcntl.flock(directory, fcntl.LOCK_EX)
            try:
                if db.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
                    raise ValueError("WAL unavailable")
            finally:
                fcntl.flock(directory, fcntl.LOCK_UN)
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA synchronous").fetchone() != (2,) or db.execute(
                "PRAGMA foreign_keys"
            ).fetchone() != (1,):
                raise ValueError("journal durability unavailable")
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise
        finally:
            db.close()
    finally:
        os.close(directory)
