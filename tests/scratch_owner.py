"""Isolated owner fixture for the Linux adoption test."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

from dispatch_core import scratch
from dispatch_core.worker import Claim, Worker


def hold(_payload: bytes, claim: Claim) -> bytes:
    directory, _record = scratch.create(Path(sys.argv[1]), claim, Path.cwd())
    if _payload == b"interrupt-retirement":
        remove = shutil.rmtree

        def interrupted(path: Path) -> None:
            remove(path)
            print(_record, flush=True)
            time.sleep(45)
            raise RuntimeError("fixture was not killed")

        with patch("dispatch_core.scratch.shutil.rmtree", side_effect=interrupted):
            scratch.retire(Path(sys.argv[1]), claim, directory, _record)
        raise RuntimeError("unexpected retirement")
    with subprocess.Popen(
        [sys.executable, "-B", "-c", "import time; time.sleep(45)"],
        cwd=directory,
        start_new_session=True,
        stdout=subprocess.DEVNULL,
    ) as child:
        print(json.dumps([child.pid, str(directory), os.getpid()]), flush=True)
        time.sleep(45)
    raise RuntimeError("owner fixture was not interrupted")


if __name__ == "__main__":
    Worker(Path(sys.argv[1]), {"hold": hold}).run_once()
