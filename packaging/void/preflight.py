# SPDX-License-Identifier: BSD-3-Clause
"""Check a local vendor archive before a separately operated Void build."""

import argparse
import hashlib
import os
import platform
import stat
from pathlib import Path

ARCHIVE_SHA256 = "da10d109ae9f9165a531b15fa616bd29ec8677fcc72f277e0db76c68f2ccfa93"


def check_host() -> None:
    """Require native x86_64 Linux and the glibc runtime, never infer musl."""
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("requires native x86_64 Linux")
    try:
        libc = os.confstr("CS_GNU_LIBC_VERSION")
    except (AttributeError, OSError, ValueError):
        libc = None
    if not libc or not libc.startswith("glibc "):
        raise ValueError("requires a glibc runtime")


def check_archive(path: Path) -> None:
    """Hash a regular local file through a no-follow descriptor."""
    if not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("no-follow file opening is unavailable")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("archive must be a regular file")
        digest = hashlib.sha256()
        while block := os.read(fd, 1024 * 1024):
            digest.update(block)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("archive changed during verification")
        if digest.hexdigest() != ARCHIVE_SHA256:
            raise ValueError("archive checksum does not match the recipe")
    finally:
        os.close(fd)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="already acquired local archive")
    args = parser.parse_args()
    check_host()
    check_archive(args.archive)
    print("native host and local archive checks passed")


if __name__ == "__main__":
    main()
