# SPDX-License-Identifier: BSD-3-Clause
"""One exclusive database copy from an authenticated verifier before retirement."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from verified_tooling.process import guardian_service as service


@dataclass(frozen=True)
class Database:
    path: Path
    session: str
    identity: os.stat_result
    uuid: str

    def read_uuid(self, path: Path, session: str) -> str:
        """Return the native Store observation only for the unchanged protected inode."""
        if path != self.path or session != self.session:
            raise ValueError("different database selector")
        service.trusted(path, False)
        current = path.lstat()
        if (
            current != self.identity
            or current.st_ctime_ns != self.identity.st_ctime_ns
            or current.st_nlink != 1
            or stat.S_IMODE(current.st_mode) != 0o400
        ):
            raise ValueError("changed sealed database")
        return self.uuid


def seal(
    path: Path,
    session: str,
    source: int,
    expected: str,
    uid: int,
    check: Callable[[], None],
    read_uuid: Callable[[int, str], str],
) -> Database:
    """Borrow a closed-store export FD. Never follow a sender-selected path."""
    check()
    service.trusted(path.parent)
    before = os.fstat(source)
    if (
        uid <= 0
        or before.st_uid != uid
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_dev != service.SLOT.stat().st_dev
        or before.st_dev != path.parent.stat().st_dev
        or not 0 < before.st_size <= service.LIMIT
    ):
        raise ValueError("untrusted native database")
    digest = hashlib.sha256()
    size = 0
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as stream:
        while size < before.st_size:
            check()
            data = os.pread(source, min(1 << 20, before.st_size - size), size)
            if not data:
                raise ValueError("short native database")
            stream.write(data)
            digest.update(data)
            size += len(data)
        stream.flush()
        os.fsync(fd)
        identity = os.fstat(fd)
    after = os.fstat(source)
    if (
        before != after
        or before.st_ctime_ns != after.st_ctime_ns
        or digest.hexdigest() != expected
        or identity.st_size != size
    ):
        raise ValueError("changed native database")
    check()
    service.trusted(path, False)
    with path.open("rb") as protected:
        if not os.path.samestat(identity, os.fstat(protected.fileno())):
            raise ValueError("database substitution")
        uuid = read_uuid(protected.fileno(), session)
    check()
    return Database(path, session, identity, uuid)
