# SPDX-License-Identifier: BSD-3-Clause
"""Supported POSIX admission hosts."""


def supported(name: str) -> bool:
    return name in {"darwin", "linux", "freebsd"} or (
        name.startswith("freebsd") and name.removeprefix("freebsd").isdecimal()
    )
