"""Isolated owner fixture for the Linux adoption test."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from dispatch_core import scratch
from dispatch_core.worker import Claim, Worker


def hold(_payload: bytes, claim: Claim) -> bytes:
    directory, _record = scratch.create(Path(sys.argv[1]), claim, Path.cwd())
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
