# SPDX-License-Identifier: BSD-3-Clause
"""Give a bounded pipe lease to direct worker integration controls."""

import os
import time
import unittest
from pathlib import Path

from dispatch_core import cli, lease_guard
from dispatch_core.worker import Worker


def monitored_worker(case: unittest.TestCase, config: Path) -> Worker:
    reader, writer = os.pipe()
    case.addCleanup(os.close, reader)
    case.addCleanup(os.close, writer)
    guard = lease_guard.Guard(reader)
    lease_guard.publish(writer, time.monotonic_ns() + 15_000_000_000)
    guard.check()
    return cli.start_worker(
        config, lease_check=guard.check, lease_commit_check=guard.current
    )
