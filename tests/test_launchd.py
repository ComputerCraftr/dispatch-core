# SPDX-License-Identifier: BSD-3-Clause
import plistlib
import unittest
from pathlib import Path

from dispatch_core.launchd import template


class Launch(unittest.TestCase):
    def test_no_extra_argument_for_spaces_in_path(self) -> None:
        root = Path("/opt/test driver")
        paths = [root / part for part in ("python", "driver", "config", "log")]
        plan = plistlib.loads(template("test", *paths))
        self.assertEqual(plan["ProgramArguments"][2:], list(map(str, paths[1:3])))
        self.assertNotIn("EnvironmentVariables", plan)
