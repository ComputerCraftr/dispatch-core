#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Inert provider. Substitute only the locally generated OpenCode session."""

import sys
from pathlib import Path

if __name__ == "__main__":
    raw = (Path.home().parent / "synthetic").read_bytes()
    if "--session" in sys.argv:
        session = sys.argv[sys.argv.index("--session") + 1]
        raw = raw.replace(b"ses_" + b"0" * 26, session.encode("ascii"))
    sys.stdout.buffer.write(raw)
