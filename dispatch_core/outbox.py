# SPDX-License-Identifier: BSD-3-Clause
"""One POSIX outbox per sender. Commit ACK evidence before retiring the packet."""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import os
import re
import stat
import tempfile
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path

LIMIT = 1 << 20


@contextmanager
def _locked(root: Path) -> Generator[int]:
    if root.resolve(strict=True) != root.absolute():
        raise ValueError("linked sender root")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("private sender directory required")
        fcntl.flock(fd, fcntl.LOCK_EX)
        if not os.path.samestat(info, root.lstat()):
            raise ValueError("sender directory changed")
        yield fd
    finally:
        os.close(fd)


def _read(path: Path) -> bytes | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or not 0 < info.st_size <= LIMIT
    ):
        raise ValueError("invalid spool record")
    return path.read_bytes()


def _publish(directory: int, path: Path, data: bytes) -> None:
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        os.fsync(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def _paths(root: Path, identity: str) -> tuple[Path, Path]:
    if not re.fullmatch("[a-f0-9]{64}", identity):
        raise ValueError("invalid message ID")
    return root / (identity + ".json"), root / (identity + ".ack")


def stage(
    root: Path,
    identity: str,
    packet: bytes,
    *,
    before_create: Callable[[], None] | None = None,
) -> Path:
    if type(packet) is not bytes or not 0 < len(packet) <= LIMIT:
        raise ValueError("invalid packet length")
    path, marker = _paths(root, identity)
    with _locked(root) as directory:
        if _read(marker) is not None:
            raise ValueError("already acknowledged")
        existing = _read(path)
        if existing is None:
            if before_create is not None:
                before_create()
            _publish(directory, path, packet)
        elif existing != packet:
            raise ValueError("conflicting packet")
    return path


def acknowledge(
    root: Path, identity: str, expected: Callable[[bytes], bytes], ack: bytes
) -> None:
    path, marker = _paths(root, identity)
    if type(ack) is not bytes or len(ack) != 32:
        raise ValueError("invalid ACK")
    with _locked(root) as directory:
        packet, record = _read(path), _read(marker)
        digest = hashlib.sha256(ack).digest()
        if packet is None:
            if (
                record is None
                or len(record) != 64
                or not hmac.compare_digest(record[32:], digest)
            ):
                raise ValueError("unknown ACK")
            return
        if not hmac.compare_digest(expected(packet), ack):
            raise ValueError("unverified ACK")
        proof = hashlib.sha256(packet).digest() + digest
        if record is None:
            _publish(directory, marker, proof)
        elif record != proof:
            raise ValueError("conflicting ACK")
        path.unlink()
        os.fsync(directory)


def completed(
    root: Path, identity: str, packet: bytes, expected: Callable[[bytes], bytes]
) -> bool:
    """Verify a committed ACK belongs to this exact packet before resuming."""
    path, marker = _paths(root, identity)
    if hashlib.sha256(packet).hexdigest() != identity:
        raise ValueError("packet identity mismatch")
    with _locked(root):
        pending, record = _read(path), _read(marker)
        if record is None:
            return False
        proof = (
            hashlib.sha256(packet).digest() + hashlib.sha256(expected(packet)).digest()
        )
        if not hmac.compare_digest(record, proof) or (
            pending is not None and pending != packet
        ):
            raise ValueError("conflicting ACK evidence")
    if pending is not None:
        acknowledge(root, identity, expected, expected(packet))
    return True


def push(
    root: Path,
    identity: str,
    expected: Callable[[bytes], bytes],
    send: Callable[[bytes], bytes],
) -> bool:
    """Retry transport only. A committed ACK can complete cleanup without resending."""
    path, marker = _paths(root, identity)
    with _locked(root):
        packet, record = _read(path), _read(marker)
    if packet is None:
        if record is None or len(record) != 64:
            raise ValueError("missing message")
        return False
    ack = send(packet) if record is None else expected(packet)
    acknowledge(root, identity, expected, ack)
    return record is None
