# SPDX-License-Identifier: BSD-3-Clause
"""Private per-claim scratch; orphan cleanup requires external retirement proof."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import cast

from .worker import Claim, Worker


def _private(path: Path) -> None:
    meta = path.lstat()
    if (
        not stat.S_ISDIR(meta.st_mode)
        or meta.st_uid != os.getuid()
        or meta.st_mode & 0o077
        or path.resolve(strict=True) != path
    ):
        raise ValueError("unsafe scratch directory")


def _records(root: Path) -> Path:
    directory = root / "scratch-records"
    directory.mkdir(mode=0o700, exist_ok=True)
    _private(directory)
    return directory


def create(root: Path, claim: Claim, cwd: Path) -> tuple[Path, Path]:
    """Create a unique directory outside the approved command working tree."""
    if re.fullmatch(r"[0-9a-f]{48}", claim.nonce) is None:
        raise ValueError("invalid claim nonce")
    records = _records(root)
    directory = Path(
        tempfile.mkdtemp(prefix="dispatch-task-", dir=tempfile.gettempdir())
    ).resolve(strict=True)
    record = records / (claim.nonce + ".json")
    created = False
    try:
        _private(directory)
        if directory.is_relative_to(cwd.resolve(strict=True)):
            raise ValueError("scratch inside command working tree")
        data = (
            json.dumps(
                {
                    "schema": "dispatch-scratch-v1",
                    "claim": asdict(claim),
                    "path": str(directory),
                    "device": directory.stat().st_dev,
                    "inode": directory.stat().st_ino,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            + b"\n"
        )
        fd = os.open(
            record, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        created = True
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(fd)
        _sync_directory(records)
    except BaseException:
        if created:
            record.unlink(missing_ok=True)
        directory.rmdir()
        raise
    return directory, record


def _validate_tree(directory: Path) -> None:
    _private(directory)
    device = directory.stat().st_dev
    for current, dirs, files in os.walk(directory, followlinks=False):
        for name in (*dirs, *files):
            item = Path(current) / name
            info = item.lstat()
            if (
                info.st_dev != device
                or info.st_uid != os.getuid()
                or stat.S_ISLNK(info.st_mode)
                or not (
                    stat.S_ISDIR(info.st_mode)
                    or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                )
            ):
                raise ValueError("unknown scratch entry")


def _check_identity(
    directory: Path, metadata: os.stat_result, payload: dict[str, object]
) -> None:
    if (metadata.st_dev, metadata.st_ino) != (payload["device"], payload["inode"]):
        raise ValueError("scratch directory identity changed")
    _validate_tree(directory)


def _ensure_intent(intent: Path, receipt: Path, digest: bytes) -> None:
    try:
        fd = os.open(
            intent, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
    except FileExistsError:
        info = intent.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or (
                info.st_nlink != 1
                and not (
                    info.st_nlink == 2
                    and receipt.exists()
                    and os.path.samefile(intent, receipt)
                )
            )
            or info.st_mode & 0o077
            or intent.read_bytes() != digest
        ):
            raise ValueError("scratch retirement receipt mismatch") from None
    else:
        try:
            os.write(fd, digest)
            os.fsync(fd)
        finally:
            os.close(fd)


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def retire(root: Path, claim: Claim, directory: Path, record: Path) -> None:
    """Remove only the exact claim directory, after caller proves retirement."""
    _private(_records(root))
    info = record.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or info.st_mode & 0o077
        or info.st_size > 8192
    ):
        raise ValueError("unsafe scratch journal")
    raw = record.read_bytes()
    if re.fullmatch(r"[0-9a-f]{48}", claim.nonce) is None:
        raise ValueError("invalid claim nonce")
    if directory.parent != Path(tempfile.gettempdir()).resolve(
        strict=True
    ) or not directory.name.startswith("dispatch-task-"):
        raise ValueError("scratch outside allocated area")
    metadata = (
        directory.lstat() if directory.exists() or directory.is_symlink() else None
    )
    value: object = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("invalid scratch journal identity")
    payload = cast(dict[str, object], value)
    if type(payload.get("device")) is not int or type(payload.get("inode")) is not int:
        raise ValueError("invalid scratch journal identity")
    expected = {
        "schema": "dispatch-scratch-v1",
        "claim": asdict(claim),
        "path": str(directory),
        "device": payload["device"],
        "inode": payload["inode"],
    }
    if (
        record != _records(root) / (claim.nonce + ".json")
        or raw
        != json.dumps(expected, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    ):
        raise ValueError("scratch journal mismatch")
    if metadata is not None:
        _check_identity(directory, metadata, payload)
    receipt = record.with_suffix(".retired")
    intent = record.with_suffix(".intent")
    if metadata is None and not intent.exists() and not receipt.exists():
        raise ValueError("missing scratch without retirement intent")
    digest = (hashlib.sha256(raw).hexdigest() + "\n").encode()
    _ensure_intent(intent, receipt, digest)
    _sync_directory(record.parent)
    if metadata is not None:
        shutil.rmtree(directory)
        if directory.exists() or directory.is_symlink():
            raise ValueError("scratch removal not verified")
        _sync_directory(directory.parent)
    try:
        os.link(intent, receipt)
    except FileExistsError:
        if (
            receipt.is_symlink()
            or not receipt.is_file()
            or receipt.read_bytes() != digest
        ):
            raise ValueError("scratch receipt mismatch") from None
    _sync_directory(record.parent)
    record.unlink()
    intent.unlink()
    _sync_directory(record.parent)


def retry_retired(
    worker: Worker,
    claim: Claim,
    directory: Path,
    record: Path,
    verify: Callable[[Claim], bool],
) -> None:
    """Fence the dead claim and require an independent whole-tree verifier."""

    def checked(current: Claim) -> bool:
        if verify(current) is not True:
            raise ValueError("independent retirement not established")
        retire(worker.root, current, directory, record)
        return True

    worker.retry(claim, verify_retired=checked)


def _resume(worker: Worker, claim: Claim, directory: Path, record: Path) -> None:
    """Require the prior supervisor's durable retirement decision before cleanup."""
    intent = record.with_suffix(".intent")
    info = intent.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size != 65:
        raise ValueError("no durable retirement decision")
    if (
        intent.read_bytes()
        != hashlib.sha256(record.read_bytes()).hexdigest().encode() + b"\n"
    ):
        raise ValueError("retirement decision mismatch")
    retire(worker.root, claim, directory, record)


def sweep_verified(
    worker: Worker, verify: Callable[[Claim], bool] | None = None
) -> tuple[int, int]:
    """Finish interrupted retirements. Only an external verifier can authorize retry.

    Unknown, stale, live and malformed journals remain held. A caller must
    authenticate its verifier and synchronize other same-UID scratch writers.
    """
    records = _records(worker.root)
    entries = sorted(
        path
        for path in records.iterdir()
        if path.suffix not in {".retired", ".intent", ".tree"}
    )
    if len(entries) > 4096:
        raise ValueError("too many scratch records")
    retired = held = 0
    for record in entries:
        try:
            info = record.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or info.st_mode & 0o077
                or info.st_size > 8192
            ):
                raise ValueError("unsafe scratch journal")
            value: object = json.loads(record.read_bytes())
            if not isinstance(value, dict):
                raise ValueError("invalid scratch journal")
            payload = cast(dict[str, object], value)
            raw_claim, path = payload.get("claim"), payload.get("path")
            if not isinstance(raw_claim, dict) or not isinstance(path, str):
                raise ValueError("invalid scratch journal")
            fields = cast(dict[str, object], raw_claim)
            if (
                set(fields) != {"task", "epoch", "nonce", "pid", "start", "boot"}
                or type(fields["epoch"]) is not int
                or type(fields["pid"]) is not int
                or any(
                    not isinstance(fields[key], str)
                    for key in ("task", "nonce", "start", "boot")
                )
            ):
                raise ValueError("invalid claim fields")
            claim = Claim(
                cast(str, fields["task"]),
                fields["epoch"],
                cast(str, fields["nonce"]),
                fields["pid"],
                cast(str, fields["start"]),
                cast(str, fields["boot"]),
            )
            if verify is None:
                with worker.retirement_guard(claim):
                    _resume(worker, claim, Path(path), record)
            else:
                retry_retired(worker, claim, Path(path), record, verify)
            retired += 1
        except (OSError, ValueError, TypeError, KeyError):
            held += 1
    return retired, held


def retired_digest(root: Path, claim: Claim) -> str:
    if not re.fullmatch(r"[a-f0-9]{48}", claim.nonce):
        raise ValueError("invalid scratch identity")
    records = _records(root)
    receipt = records / (claim.nonce + ".retired")
    info = receipt.lstat()
    raw = (
        receipt.read_bytes()
        if stat.S_ISREG(info.st_mode) and info.st_size == 65
        else b""
    )
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
        or info.st_size != 65
        or not re.fullmatch(rb"[a-f0-9]{64}\n", raw)
        or os.path.lexists(receipt.with_suffix(".json"))
        or os.path.lexists(receipt.with_suffix(".intent"))
    ):
        raise ValueError("scratch retirement not established")
    return raw.decode("ascii").strip()


def record_tree_retired(root: Path, claim: Claim, count: int) -> None:
    """Persist Linux supervisor's completed-callback evidence after scratch retirement.

    Only the trusted callback owner invokes this after every started group has
    positively reported exclusive-subreaper retirement. This is not a verifier
    for old scratch receipts or a substitute for the dead-owner fence.
    """
    if type(count) is not int or not 1 <= count <= 2:
        raise ValueError("invalid supervised group count")
    digest = retired_digest(root, claim)
    records = _records(root)
    payload = (
        json.dumps(
            {
                "schema": "dispatch-tree-retired-v1",
                "claim": asdict(claim),
                "scratch_sha256": digest,
                "groups": count,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    path = records / (claim.nonce + ".tree")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
    finally:
        os.close(fd)
    _sync_directory(records)


def verify_tree_retired(root: Path, claim: Claim) -> None:
    """Check the exact durable future-supervisor evidence; never accept old receipts alone."""
    records = _records(root)
    path = records / (claim.nonce + ".tree")
    info = path.lstat()
    if (
        not re.fullmatch(r"[a-f0-9]{48}", claim.nonce)
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
        or info.st_size > 8192
    ):
        raise ValueError("invalid tree retirement evidence")
    raw = path.read_bytes()
    from .fields import fields, pairs

    value = fields(
        json.loads(raw, object_pairs_hook=pairs),
        {"schema", "claim", "scratch_sha256", "groups"},
    )
    if (
        type(value["groups"]) is not int
        or value["schema"] != "dispatch-tree-retired-v1"
        or value["claim"] != asdict(claim)
        or not 1 <= value["groups"] <= 2
        or not isinstance(value["scratch_sha256"], str)
        or re.fullmatch(r"[a-f0-9]{64}", value["scratch_sha256"]) is None
        or raw
        != json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    ):
        raise ValueError("invalid tree retirement evidence")
    receipt = records / (claim.nonce + ".retired")
    meta = receipt.lstat()
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid != os.getuid()
        or meta.st_mode & 0o077
        or meta.st_nlink != 1
        or meta.st_size != 65
        or receipt.read_bytes() != (value["scratch_sha256"] + "\n").encode()
        or os.path.lexists(receipt.with_suffix(".json"))
        or os.path.lexists(receipt.with_suffix(".intent"))
    ):
        raise ValueError("scratch retirement mismatch")
