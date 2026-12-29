# SPDX-License-Identifier: BSD-3-Clause
"""Validate locally provisioned commands before use."""

import hashlib
import os
import sys
from pathlib import Path


def require(value: object) -> None:
    if not value:
        raise ValueError("approval or receipt identity mismatch")


def checked_tool(path: Path, digest: str) -> None:
    st = path.lstat()
    require(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and path.is_file()
        and st.st_uid in (0, os.getuid())
        and not st.st_mode & 0o022
        and os.access(path, os.X_OK)
    )
    with path.open("rb") as stream:
        require(
            hashlib.file_digest(stream, "sha256").hexdigest() == digest
            and os.path.samestat(st, path.stat())
        )


def checked_input_tool(argv: list[str], digest: str) -> None:
    """The running isolated venv can have a symlinked Python binary."""
    path = Path(argv[0])
    if (
        sys.flags.isolated
        and sys.prefix != sys.base_prefix
        and path == Path(sys.executable)
        and argv[1:3] == ["-IB", "-m"]
        and path.parent.resolve(strict=True) == path.parent
    ):
        checked_tool(path.resolve(strict=True), digest)
    else:
        checked_tool(path, digest)
