# SPDX-License-Identifier: BSD-3-Clause
"""Offline controls for the optional source-only Void recipe."""

import hashlib
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PATH = Path(__file__).resolve().parents[1] / "packaging/void/preflight.py"
_SPEC = importlib.util.spec_from_file_location("void_preflight", _PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("cannot load Void preflight")
preflight = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(preflight)


class VoidPreflightTests(unittest.TestCase):
    def test_host_rejects_wrong_platform_and_libc(self) -> None:
        with (
            patch.object(preflight.platform, "system", return_value="Linux"),
            patch.object(preflight.platform, "machine", return_value="x86_64"),
            patch.object(preflight.os, "confstr", return_value="glibc 2.40"),
        ):
            preflight.check_host()
            with (
                patch.object(preflight.os, "confstr", return_value=None),
                self.assertRaises(ValueError),
            ):
                preflight.check_host()
            with (
                patch.object(preflight.platform, "machine", return_value="aarch64"),
                self.assertRaises(ValueError),
            ):
                preflight.check_host()
        with (
            patch.object(preflight.platform, "system", return_value="Darwin"),
            self.assertRaises(ValueError),
        ):
            preflight.check_host()

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "requires no-follow file opening")
    def test_archive_digest_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "archive"
            archive.write_bytes(b"synthetic archive")
            expected = hashlib.sha256(b"synthetic archive").hexdigest()
            with patch.object(preflight, "ARCHIVE_SHA256", expected):
                preflight.check_archive(archive)
                archive.write_bytes(b"altered")
                with self.assertRaises(ValueError):
                    preflight.check_archive(archive)
                link = root / "link"
                link.symlink_to(archive)
                with self.assertRaises(OSError):
                    preflight.check_archive(link)
                with self.assertRaises(ValueError):
                    preflight.check_archive(root)

    def test_recipe_is_restricted_and_pinned(self) -> None:
        recipe = (_PATH.parent / "srcpkgs/chatgpt-bin/template").read_text()
        self.assertIn('archs="x86_64"', recipe)
        self.assertIn("restricted=yes", recipe)
        self.assertIn("repository=nonfree", recipe)
        self.assertIn("checksum=" + preflight.ARCHIVE_SHA256, recipe)
