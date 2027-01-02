# SPDX-License-Identifier: BSD-3-Clause
"""Verify the installed Void environment and exact offline backend controls."""

import json
import os
import platform
import sys
import unittest
from pathlib import Path

import dispatch_core
from verified_tooling.host_lease.platforms import current_host
from verified_tooling.process import test_inventory

MODULES = (
    "test_setup_profile",
    "test_agy_receipt",
    "test_opencode_receipt",
    "test_opencode_profile",
    "test_void_package",
    "test_void_recipe",
)


def main() -> None:
    root = Path(__file__).resolve().parent
    host = current_host()
    if (
        not sys.flags.isolated
        or os.getuid() != 45123
        or os.getgid() != 45124
        or host.os != "linux"
        or host.arch != "x86_64"
        or platform.freedesktop_os_release().get("ID") != "void"
        or not (os.confstr("CS_GNU_LIBC_VERSION") or "").startswith("glibc ")
        or Path("/var/run/docker.sock").exists()
    ):
        raise RuntimeError("unexpected Void runtime")
    for module in (dispatch_core, test_inventory):
        if not module.__file__ or not Path(module.__file__).resolve().is_relative_to(
            Path(sys.prefix)
        ):
            raise RuntimeError("imports must come from the installed pair")
    files = {f"tests/{name}.py": (root / f"{name}.py").read_bytes() for name in MODULES}
    inventory = test_inventory.inventory(files)["files"]
    if any(not entry["cases"] for entry in inventory.values()):
        raise RuntimeError("empty backend control module")
    expected = {case for entry in inventory.values() for case in entry["cases"]}
    sys.path.append(str(root))
    suite = unittest.defaultTestLoader.loadTestsFromNames(list(MODULES))
    result = unittest.TextTestRunner(
        verbosity=2, resultclass=test_inventory.RecordingResult
    ).run(suite)
    if (
        not isinstance(result, test_inventory.RecordingResult)
        or not result.wasSuccessful()
        or result.skipped
    ):
        raise RuntimeError("incomplete Void profile controls")
    result.verify(expected)
    print(
        json.dumps({"platform": "void-glibc", "inventory": inventory}, sort_keys=True)
    )


if __name__ == "__main__":
    main()
