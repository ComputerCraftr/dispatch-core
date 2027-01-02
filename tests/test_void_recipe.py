# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the optional updater with inert dependencies and temporary files."""

import importlib.util
import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

RECIPE = Path(__file__).resolve().parents[1] / "packaging/void/srcpkgs/chatgpt-bin"


class RecipeTests(unittest.TestCase):
    def setUp(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "void_recipe", RECIPE / "update.py"
        )
        assert spec is not None and spec.loader is not None
        self.app = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {spec.name: self.app}):
            spec.loader.exec_module(self.app)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "xbps-src").touch()
        (root / "etc").mkdir()
        self.stage = root
        self.release = self.app.Release((1, 2), 1)
        template = root / "template"
        template.write_text("version=1.2\nrevision=1\nchecksum=test\n")

        def index(stage: Path) -> tuple[object, str]:
            return self.release, "test"

        self.app.__dict__.update(
            ROOT=root,
            HOST=root / "hostdir",
            REPO=root,
            TEMPLATE=template,
            query=lambda: "",
            local_package=lambda: "",
            verified_index_original=self.app.verified_index,
            verified_index=index,
        )

    def test_default_stops_at_discovery(self) -> None:
        with (
            patch.object(sys, "argv", ["update.py"]),
            patch.object(self.app.os, "geteuid", return_value=1000),
            patch.object(self.app, "cache_archive") as cache,
            patch.object(self.app, "build") as build,
            patch.object(self.app.subprocess, "run", side_effect=AssertionError),
        ):
            self.app.main()
            cache.assert_not_called()
            build.assert_not_called()

    def test_verify_unchanged_and_reject_stale_output(self) -> None:
        with (
            patch.object(self.app, "cache_archive") as cache,
            patch.object(self.app, "write_template") as write,
            patch.object(self.app, "build") as build,
        ):
            self.app.update(self.stage, "verify-only")
            cache.assert_called_once_with(self.stage, self.release, "test")
            (self.stage / "chatgpt-bin-1.2_1.x86_64.xbps").touch()
            with self.assertRaisesRegex(ValueError, "clean builder"):
                self.app.update(self.stage, "build-only")
            write.assert_not_called()
            build.assert_not_called()

    def test_no_implicit_update_or_install(self) -> None:
        self.release = self.app.Release((1, 3), 1)
        with patch.object(self.app, "cache_archive") as cache:
            for mode in ("install", "build-only", "prune"):
                with self.assertRaises(ValueError):
                    self.app.update(self.stage, mode)
            cache.assert_not_called()

    def test_checksum_then_signature_before_caching(self) -> None:
        source = self.stage / self.release.archive
        source.write_bytes(b"fixture")
        with (
            patch.object(self.app, "download"),
            patch.object(
                self.app, "verify", side_effect=ValueError("signature")
            ) as verify,
        ):
            with self.assertRaisesRegex(ValueError, "checksum"):
                self.app.cache_archive(self.stage, self.release, "wrong")
            verify.assert_not_called()
            with self.assertRaisesRegex(ValueError, "signature"):
                self.app.cache_archive(
                    self.stage, self.release, self.app.sha256(source)
                )
            self.assertFalse(self.app.HOST.exists())

    def test_wrong_signing_identity_stops_before_import(self) -> None:
        with (
            patch.object(self.app, "download") as download,
            patch.object(
                self.app.subprocess,
                "check_output",
                return_value="pub:::::::::\nfpr:::::::::WRONG",
            ),
            patch.object(self.app.subprocess, "run") as run,
        ):
            with self.assertRaisesRegex(ValueError, "signing key"):
                self.app.verified_index_original(self.stage)
            download.assert_called_once()
            run.assert_not_called()

    def test_build_only_never_installs(self) -> None:
        package = self.stage / "chatgpt-bin-1.2_1.x86_64.xbps"

        def fake_build(stage: Path) -> None:
            self.assertEqual(stage, self.stage)
            package.write_bytes(b"fixture")

        with (
            patch.object(self.app, "cache_archive") as cache,
            patch.object(self.app, "build", side_effect=fake_build),
            patch.object(
                self.app, "local_package", side_effect=["", "chatgpt-bin-1.2_1"]
            ),
            patch.object(self.app.subprocess, "run", side_effect=AssertionError),
        ):
            self.app.update(self.stage, "build-only")
            cache.assert_called_once()

    def test_authenticated_index_requires_one_complete_release(self) -> None:
        checksum = "0" * 64
        metadata = (
            f"%VERSION%\n1.2-1\n%FILENAME%\n{self.release.archive}\n"
            f"%SHA256SUM%\n{checksum}\n"
        )
        for rows in (
            [metadata],
            [],
            [metadata, metadata],
            [metadata.replace(checksum, "bad")],
            [metadata.split("%FILENAME%")[0]],
        ):
            with self.subTest(rows=rows):
                with tarfile.open(self.stage / "repository.db", "w") as index:
                    for row in rows:
                        item = tarfile.TarInfo("chatgpt-bin-1.2-1/desc")
                        item.size = len(row.encode())
                        index.addfile(item, io.BytesIO(row.encode()))
                with (
                    patch.object(self.app, "download"),
                    patch.object(
                        self.app.subprocess,
                        "check_output",
                        return_value=f"pub:::::::::\nfpr:::::::::{self.app.KEY}",
                    ),
                    patch.object(self.app.subprocess, "run") as run,
                ):
                    if rows == [metadata]:
                        self.assertEqual(
                            self.app.verified_index_original(self.stage),
                            (self.release, checksum),
                        )
                    else:
                        with self.assertRaises(ValueError):
                            self.app.verified_index_original(self.stage)
                    self.assertIn("--verify", run.call_args.args[0])
                    self.assertTrue(run.call_args.kwargs["check"])

    def test_cached_archive_still_requires_signature(self) -> None:
        cached = self.stage / "hostdir/sources/chatgpt-bin-1.2" / self.release.archive
        cached.parent.mkdir(parents=True)
        cached.write_bytes(b"fixture")
        with (
            patch.object(self.app, "download", side_effect=AssertionError),
            patch.object(
                self.app, "verify", side_effect=ValueError("signature")
            ) as verify,
        ):
            with self.assertRaisesRegex(ValueError, "signature"):
                self.app.cache_archive(
                    self.stage, self.release, self.app.sha256(cached)
                )
            verify.assert_called_once_with(
                self.stage, f"1.2/x86_64/{self.release.archive}", cached
            )
