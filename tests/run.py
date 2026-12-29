"""Verify each discovered test against the committed source inventory."""

import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))


def main() -> None:
    from verified_tooling.process import reporting, test_inventory
    from verified_tooling.quality.entry import verify_generation
    from verified_tooling.source_ast.git_inventory import snapshot_git

    snapshot = snapshot_git(
        root,
        "HEAD",
        suffixes=(".py",),
        excluded_gitlinks=frozenset({"verified_tooling"}),
    )
    verify_generation(root, snapshot)
    inventory = test_inventory.inventory(
        {
            f.entry.path: f.data
            for f in snapshot.files
            if Path(f.entry.path).parent == Path("tests")
            and Path(f.entry.path).match("test*.py")
        }
    )
    expected = {
        name for group in inventory["files"].values() for name in group["cases"]
    }
    suite = unittest.defaultTestLoader.discover(str(root / "tests"))
    result = unittest.TextTestRunner(
        verbosity=2, resultclass=test_inventory.RecordingResult
    ).run(suite)
    for case, _ in result.errors + result.failures:
        reporting.error("Native control failed", case.id())
    if (
        not isinstance(result, test_inventory.RecordingResult)
        or not result.wasSuccessful()
        or result.testsRun <= len(result.skipped)
    ):
        raise SystemExit(1)
    result.verify(expected)
    verify_generation(root, snapshot)


if __name__ == "__main__":
    main()
