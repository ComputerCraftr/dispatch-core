# SPDX-License-Identifier: BSD-3-Clause
"""Validate the two exact distributions before any installation."""

import hashlib
import os
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath


def verify_wheel(path: Path, expected_sha256: str, *, tooling: bool = False) -> str:
    """Authenticate one bounded, independently pinned runtime wheel."""
    if re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None:
        raise ValueError("expected full SHA-256")
    info = path.lstat()
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.getuid())
        or info.st_mode & 0o022
        or info.st_nlink != 1
        or not 0 < info.st_size <= 32 * 1024 * 1024
    ):
        raise ValueError("unsafe wheel")
    data = path.read_bytes()
    after = path.lstat()
    if (
        (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        or len(data) != info.st_size
        or hashlib.sha256(data).hexdigest() != expected_sha256
    ):
        raise ValueError("wheel changed or digest mismatch")
    _verify_contents(data, tooling=tooling)
    return expected_sha256


def wheel_requirements(*, tooling: bool) -> list[str]:
    if not tooling:
        return ["verified-tooling==0.1.0"]
    return [
        'ruff==0.17.8; extra == "quality"',
        'mypy==2.5.0; extra == "quality"',
        'pyright==1.1.414; extra == "quality"',
        'PyYAML==6.0.3; extra == "yaml"',
    ]


def _verify_contents(data: bytes, *, tooling: bool = False) -> None:
    import io

    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        members = wheel.infolist()
        names = [member.filename for member in members]
        package = "verified_tooling" if tooling else "dispatch_core"
        dist = (
            "verified_tooling-0.1.0.dist-info/"
            if tooling
            else "dispatch_core-0.1.0.dist-info/"
        )
        required = (
            (
                "verified_tooling/__init__.py",
                "verified_tooling/process/process_group.py",
                "verified_tooling/process/linux_reaper.py",
                "verified_tooling/process/python_process.py",
            )
            if tooling
            else ("dispatch_core/cli.py", "dispatch_core/setup.py")
        )
        if (
            len(names) > 10000
            or sum(member.file_size for member in members) > 64 * 1024 * 1024
            or any(
                member.file_size > 16 * 1024 * 1024
                or stat.S_ISLNK(member.external_attr >> 16)
                for member in members
            )
            or len(names) != len(set(names))
            or any(item not in names for item in required)
            or any(
                not name.startswith((package + "/", dist))
                or name.endswith((".pyc", ".pyo"))
                or "\\" in name
                or ".." in PurePosixPath(name).parts
                for name in names
            )
        ):
            raise ValueError("wheel content mismatch")
        metadata = [name for name in names if name.endswith(".dist-info/METADATA")]
        if metadata != [dist + "METADATA"]:
            raise ValueError("wheel metadata mismatch")
        from email.parser import BytesParser

        details = BytesParser().parsebytes(wheel.read(metadata[0]))
        name = "verified-tooling" if tooling else "dispatch-core"
        expected = wheel_requirements(tooling=tooling)
        if (
            details.get("Name") != name
            or details.get("Version") != "0.1.0"
            or (details.get_all("Requires-Dist") or []) != expected
        ):
            raise ValueError("wheel dependency metadata mismatch")
