"""Choose a non-writable-by-others interpreter for the fixture consumer only."""

import os
import sys
from pathlib import Path


def consumer_python() -> str:
    for path in (Path(sys.executable), Path("/usr/bin/python3")):
        binary = path.resolve()
        if not binary.is_file():
            continue
        info = binary.stat()
        if (
            info.st_uid in (0, os.getuid())
            and not info.st_mode & 0o022
            and os.access(binary, os.X_OK)
        ):
            return str(binary)
    raise RuntimeError("no trusted interpreter available for the fixture consumer")
