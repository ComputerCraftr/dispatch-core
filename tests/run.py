"""Fail if native test discovery is empty or all tests skip."""

import re
import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover(str(root / "tests"))
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    for case, _ in result.errors + result.failures:
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", case.id())[:256]
        print(f"::error::Native control failed in {name}", flush=True)
    if (
        not result.wasSuccessful()
        or result.testsRun != expected
        or result.testsRun <= len(result.skipped)
    ):
        raise SystemExit(1)
