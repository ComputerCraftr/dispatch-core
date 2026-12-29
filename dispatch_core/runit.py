# SPDX-License-Identifier: BSD-3-Clause
"""Render an executable Python run file for a locally installed, fixed driver."""

from pathlib import Path


def template(python: Path, driver: Path, config: Path) -> bytes:
    for path in (python, driver, config):
        if (
            not path.is_absolute()
            or ".." in path.parts
            or any(ord(c) < 32 for c in str(path))
        ):
            raise ValueError("absolute paths required")
    if any(c.isspace() for c in str(python)) or len(bytes(python)) > 118:
        raise ValueError("invalid interpreter path")
    return (
        f"#!{python} -IB\nimport os\nos.umask(0o077)\n"
        f"os.chdir({str(driver.parent)!r})\n"
        f"os.execv({str(python)!r}, [{str(python)!r}, '-IBu', {str(driver)!r}, {str(config)!r}])\n"
    ).encode()
