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


def copied_consumer(root: Path) -> str:
    """Use the selected runtime for consumers importing Dispatch, even on hosted macOS."""
    import venv

    directory = root / "consumer"
    venv.EnvBuilder(symlinks=False, with_pip=False).create(directory)
    binary = directory / "bin" / "python"
    if binary.is_symlink() or binary.stat().st_uid != os.getuid():
        raise ValueError("expected a private copy of the active interpreter")
    binary.chmod(0o700)
    return str(binary)
