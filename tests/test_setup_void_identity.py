# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic alternate operator; no real user service or wheel installation."""

import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from typing import cast
from unittest.mock import patch

from dispatch_core import setup


class VoidIdentityTests(unittest.TestCase):
    def test_nondefault_user_xdg_runit_install_upgrade_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            home = root / "operator-mira"
            home.mkdir(mode=0o700)
            xdg = {
                key: str(home / name)
                for key, name in (
                    ("XDG_DATA_HOME", "data-box"),
                    ("XDG_CONFIG_HOME", "config-box"),
                    ("XDG_STATE_HOME", "state-box"),
                )
            }
            for path in xdg.values():
                Path(path).mkdir(mode=0o700)
            paths = setup.layout(home, "linux", xdg=xdg)
            paths.config.mkdir(mode=0o700)
            paths.service.mkdir(mode=0o700, parents=True)
            paths.state.chmod(0o700)
            (home / "service").mkdir(mode=0o700)
            (home / "service/dispatch-core").symlink_to(paths.service)
            queue = home / "queue-fixture"
            queue.mkdir(mode=0o700)
            journal = queue / "dispatch.sqlite"
            with sqlite3.connect(journal) as db:
                db.execute("CREATE TABLE work (phase TEXT)")
                db.execute("INSERT INTO work VALUES ('qualified')")
                db.execute("CREATE TABLE notifications (state TEXT)")
                db.execute("INSERT INTO notifications VALUES ('consumed')")
            config = paths.config / "worker.json"
            config.write_text(
                json.dumps(
                    {
                        "schema": "dispatch-config-v1",
                        "root": str(queue),
                        "budget": {"max_jobs": 1, "cpu": 1, "memory": 100, "disk": 200},
                        "targets": {
                            "fixture": {
                                "argv": ["/usr/bin/true"],
                                "validator": ["/usr/bin/true", "{output}"],
                                "cwd": str(queue),
                                "timeout": 10,
                                "priority": 0,
                                "resources": {
                                    "cpu": 1,
                                    "memory": 100,
                                    "disk": 200,
                                    "exclusive": [],
                                },
                            }
                        },
                    }
                )
            )
            config.chmod(0o600)
            wheel = home / "synthetic.whl"
            tooling = home / "synthetic-tooling.whl"
            wheel.write_bytes(b"synthetic dispatch wheel v1")
            tooling.write_bytes(b"synthetic tooling wheel")
            tooling_digest = hashlib.sha256(tooling.read_bytes()).hexdigest()
            real_uid, real_gid = os.getuid(), os.getgid()
            synthetic_uid, synthetic_gid = 45123, 45124
            original_stat, original_lstat, original_fstat = os.stat, os.lstat, os.fstat

            def identity(info: os.stat_result) -> os.stat_result:
                fields = list(info)
                if info.st_uid == real_uid:
                    fields[4] = synthetic_uid
                if info.st_gid == real_gid:
                    fields[5] = synthetic_gid
                return os.stat_result(fields)

            def fake_stat(
                path: object, *args: object, **kwargs: object
            ) -> os.stat_result:
                return identity(original_stat(path, *args, **kwargs))  # type: ignore[arg-type]

            def fake_fstat(fd: int) -> os.stat_result:
                return identity(original_fstat(fd))

            def fake_lstat(
                path: object, *args: object, **kwargs: object
            ) -> os.stat_result:
                return identity(original_lstat(path, *args, **kwargs))  # type: ignore[arg-type]

            def stage(
                selected: setup.Layout,
                source: Path,
                digest: str,
                revision: str,
                bootstrap: Path,
                dependency: Path,
                dep_digest: str,
            ) -> Path:
                self.assertEqual(
                    (os.getuid(), os.getgid()), (synthetic_uid, synthetic_gid)
                )
                self.assertEqual(source, wheel)
                self.assertEqual(dependency, tooling)
                self.assertEqual(
                    hashlib.sha256(source.read_bytes()).hexdigest(), digest
                )
                self.assertEqual(dep_digest, tooling_digest)
                final = selected.data / "versions" / digest
                (final / "bin").mkdir(parents=True, mode=0o700, exist_ok=True)
                (final / "bin/python").write_text("synthetic interpreter; never run\n")
                marker = final / "install.json"
                marker.write_text(
                    json.dumps(
                        {
                            "schema": "dispatch-install-v2",
                            "revision": revision,
                            "wheel_sha256": digest,
                            "tooling_sha256": dep_digest,
                        }
                    )
                )
                marker.chmod(0o600)
                return final

            def invoke(arguments: list[str]) -> object:
                output = io.StringIO()
                with (
                    patch.object(sys, "argv", ["dispatch-setup", *arguments]),
                    redirect_stdout(output),
                ):
                    setup.main()
                return json.loads(output.getvalue())

            def install_args(revision: str) -> list[str]:
                return [
                    "install",
                    "--wheel",
                    str(wheel),
                    "--sha256",
                    hashlib.sha256(wheel.read_bytes()).hexdigest(),
                    "--tooling-wheel",
                    str(tooling),
                    "--tooling-sha256",
                    tooling_digest,
                    "--revision",
                    revision,
                ]

            env = {"HOME": str(home), "USER": "mira-ci", "LOGNAME": "mira-ci", **xdg}
            with ExitStack() as stack:
                stack.enter_context(patch.dict(os.environ, env, clear=True))
                stack.enter_context(patch.object(sys, "platform", "linux"))
                uid = stack.enter_context(
                    patch.object(os, "getuid", return_value=synthetic_uid)
                )
                stack.enter_context(
                    patch.object(os, "getgid", return_value=synthetic_gid)
                )
                stack.enter_context(patch.object(os, "stat", side_effect=fake_stat))
                stack.enter_context(patch.object(os, "lstat", side_effect=fake_lstat))
                stack.enter_context(patch.object(os, "fstat", side_effect=fake_fstat))
                staged = stack.enter_context(
                    patch.object(setup, "stage_environment", side_effect=stage)
                )
                supervisor = stack.enter_context(
                    patch.object(
                        setup, "_supervise", return_value=(0, b"down: fixture")
                    )
                )
                self.assertEqual(invoke(install_args("a" * 40)), "installed")
                self.assertEqual(
                    cast(dict[str, object], invoke(["status"]))["status"], "configured"
                )
                uid.return_value = synthetic_uid + 1
                with self.assertRaises(ValueError):
                    invoke(["status"])
                uid.return_value = synthetic_uid
                service = (paths.service / "run").read_text()
                self.assertIn(f"HOME={home}", service)
                self.assertIn(str(paths.config / "worker.json"), service)
                self.assertIn(str(paths.data / "versions"), service)
                self.assertFalse(
                    (paths.config.parent / "autostart/dispatch-core.desktop").exists()
                )
                wheel.write_bytes(b"synthetic dispatch wheel v2")
                self.assertEqual(invoke(install_args("b" * 40)), "installed")
                self.assertEqual(
                    cast(dict[str, object], invoke(["status"]))["revision"], "b" * 40
                )
                self.assertEqual(invoke(["uninstall"]), "uninstalled")
                self.assertEqual(
                    cast(dict[str, object], invoke(["status"]))["status"], "absent"
                )
                self.assertEqual(staged.call_count, 2)
                self.assertTrue(supervisor.called)
                self.assertTrue(
                    all(
                        call.args[0][:2] == ["/usr/bin/sv", "status"]
                        for call in supervisor.call_args_list
                    )
                )
            with sqlite3.connect(journal) as db:
                self.assertEqual(
                    db.execute("SELECT phase FROM work").fetchall(), [("qualified",)]
                )
                self.assertEqual(
                    db.execute("SELECT state FROM notifications").fetchall(),
                    [("consumed",)],
                )
            self.assertTrue(config.exists())
