# SPDX-License-Identifier: BSD-3-Clause
"""Local-only checks of owner paths and pinned wheel policy."""

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from dispatch_core.setup import (
    held_journals,
    install,
    journal_paths,
    layout,
    private_directory,
    status,
    uninstall,
    verify_wheel,
)


class SetupTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()

    def test_firewall_preflight_is_read_only_and_requires_an_exact_answer(self) -> None:
        from unittest.mock import patch

        from dispatch_core.setup import firewall_status

        tool = self.home / "receiver/bin/python"
        expected = f"Incoming connection to {tool} is permitted.".encode()
        with patch(
            "dispatch_core.setup._supervise", return_value=(0, expected)
        ) as check:
            self.assertEqual(firewall_status(self.home, tool), "permitted")
            check.assert_called_once_with(
                [
                    "/usr/libexec/ApplicationFirewall/socketfilterfw",
                    "--getappblocked",
                    str(tool),
                ],
                home=self.home,
            )
        for response in [
            (0, b"Incoming connection to something else is permitted."),
            (0, b"blocked"),
            (1, expected),
        ]:
            with patch("dispatch_core.setup._supervise", return_value=response):
                self.assertIn("approval", firewall_status(self.home, tool))
        with patch("dispatch_core.setup._supervise", side_effect=FileNotFoundError):
            self.assertIn("unknown", firewall_status(self.home, tool))

    def test_documented_paths_and_private_creation(self) -> None:
        linux = layout(self.home, "linux")
        self.assertEqual(linux.data, self.home / ".local/share/dispatch-core")
        self.assertEqual(linux.config, self.home / ".config/dispatch-core")
        self.assertEqual(
            linux.service, self.home / ".local/state/dispatch-core/service"
        )
        mac = layout(self.home, "darwin")
        self.assertEqual(
            mac.data, self.home / "Library/Application Support/dispatch-core"
        )
        for path in (linux.data, linux.config, linux.service, mac.data):
            private_directory(path, self.home)
            private_directory(path, self.home)
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        with self.assertRaises(ValueError):
            layout(self.home, "unknown")

    def test_safe_absolute_xdg_overrides(self) -> None:
        base = self.home / "xdg"
        base.mkdir(mode=0o700)
        chosen = layout(
            self.home,
            "linux",
            xdg={
                "XDG_DATA_HOME": str(base),
                "XDG_CONFIG_HOME": str(base),
                "XDG_STATE_HOME": str(base),
            },
        )
        self.assertEqual(chosen.data, base / "dispatch-core")
        self.assertEqual(chosen.service, base / "dispatch-core/service")
        with self.assertRaises((ValueError, FileNotFoundError)):
            layout(self.home, "linux", xdg={"XDG_DATA_HOME": "relative"})
        base.chmod(0o777)
        with self.assertRaises(ValueError):
            layout(self.home, "linux", xdg={"XDG_DATA_HOME": str(base)})

    def test_symlink_and_untrusted_directory_rejected(self) -> None:
        (self.home / "link").symlink_to(self.home)
        with self.assertRaises(ValueError):
            private_directory(self.home / "link/new", self.home)
        shared = self.home / "shared"
        shared.mkdir(mode=0o700)
        shared.chmod(0o777)
        with self.assertRaises(ValueError):
            private_directory(shared / "new", self.home)

    def test_all_role_journals_are_locked_and_uncertain_work_refused(self) -> None:
        config = self.home / "config"
        config.mkdir(mode=0o700)
        queue = self.home / "queue"
        queue.mkdir(mode=0o700)
        journal = queue / "dispatch.sqlite"
        db = sqlite3.connect(journal)
        db.execute("CREATE TABLE work (phase TEXT)")
        db.execute("CREATE TABLE notifications (state TEXT)")
        db.execute("INSERT INTO work VALUES ('qualified')")
        db.commit()
        db.close()
        worker = config / "worker.json"
        worker.write_text(
            json.dumps(
                {
                    "schema": "dispatch-config-v1",
                    "root": str(queue),
                    "budget": {"max_jobs": 1, "cpu": 1, "memory": 1, "disk": 1},
                    "targets": {
                        "fixture": {
                            "argv": ["/usr/bin/true"],
                            "validator": ["/usr/bin/true", "{output}"],
                            "cwd": str(queue),
                            "timeout": 10,
                            "priority": 0,
                            "resources": {
                                "cpu": 1,
                                "memory": 1,
                                "disk": 1,
                                "exclusive": [],
                            },
                        }
                    },
                }
            )
        )
        worker.chmod(0o600)
        receiver = config / "receive.json"
        receiver.write_text(
            json.dumps(
                {
                    "schema": "dispatch-intake-v1",
                    "rules": [
                        {"kind": "completion", "journal": str(journal)},
                        {"kind": "enqueue", "config": str(worker)},
                    ],
                }
            )
        )
        receiver.chmod(0o600)
        paths = journal_paths(config)
        self.assertEqual(paths, (journal,))
        with held_journals(paths):
            other = sqlite3.connect(journal, timeout=0, isolation_level=None)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    other.execute("BEGIN IMMEDIATE")
            finally:
                other.close()
        db = sqlite3.connect(journal)
        db.execute("INSERT INTO notifications VALUES ('attempted')")
        db.commit()
        db.close()
        with self.assertRaises(ValueError), held_journals(paths):
            self.fail("uncertain notification admitted")
        receiver.write_text(
            json.dumps({"schema": "dispatch-intake-v1", "rules": [{"kind": "replay"}]})
        )
        with self.assertRaises((TypeError, ValueError)):
            journal_paths(config)

    def test_expired_lease_alone_does_not_allow_a_switch(self) -> None:
        journal = self.home / "dispatch.sqlite"
        with sqlite3.connect(journal) as db:
            db.execute("CREATE TABLE work(id,phase,generation,evidence)")
            db.execute("CREATE TABLE worker_jobs(id,nonce,output)")
            db.execute("INSERT INTO work VALUES ('job','expired','held',NULL)")
            db.execute("INSERT INTO worker_jobs VALUES ('job','held',NULL)")
        db.close()
        with (
            self.assertRaisesRegex(ValueError, "missing broker expiry"),
            held_journals((journal,)),
        ):
            self.fail("bare lease expiry admitted")

    def test_real_offline_install_idempotence_and_preserved_journal(self) -> None:
        import base64
        import csv
        import io
        import sys
        from unittest.mock import patch

        interpreter = Path(sys.executable)
        if interpreter.stat().st_mode & 0o022:
            import importlib.metadata
            import venv

            local = self.home / "bootstrap"
            venv.EnvBuilder(
                with_pip=False, symlinks=False, system_site_packages=False
            ).create(local)
            # Nested venv resolves its base using the invoking executable name.
            interpreter = local / "bin" / Path(sys.executable).name
            self.assertFalse(interpreter.is_symlink())
            interpreter.chmod(0o700)
            # Expose only the invoking installer package to this private copy.
            pip_package = Path(
                str(importlib.metadata.distribution("pip").locate_file("pip"))
            ).resolve(strict=True)
            (site,) = (local / "lib").glob("python*/site-packages")
            (site / "pip").symlink_to(pip_package, target_is_directory=True)
        source = Path(__file__).resolve().parents[1]
        wheel = self.home / "dispatch_core-0.1.0-py3-none-any.whl"
        records: list[tuple[str, str, str]] = []
        with zipfile.ZipFile(wheel, "w") as archive:

            def add(name: str, data: bytes) -> None:
                archive.writestr(name, data)
                digest = (
                    base64.urlsafe_b64encode(hashlib.sha256(data).digest())
                    .rstrip(b"=")
                    .decode()
                )
                records.append((name, "sha256=" + digest, str(len(data))))

            for path in sorted((source / "dispatch_core").rglob("*.py")):
                if path.name != "headless.py":
                    add(path.relative_to(source).as_posix(), path.read_bytes())
            add("dispatch_core/headless.py", b"import sys\nprint(repr(sys.argv[1:]))\n")
            add(
                "dispatch_core-0.1.0.dist-info/METADATA",
                b"Metadata-Version: 2.1\nName: dispatch-core\nVersion: 0.1.0\nRequires-Dist: verified-tooling==0.1.0\n",
            )
            add(
                "dispatch_core-0.1.0.dist-info/WHEEL",
                b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            )
            records.append(("dispatch_core-0.1.0.dist-info/RECORD", "", ""))
            text = io.StringIO(newline="")
            csv.writer(text, lineterminator="\n").writerows(records)
            archive.writestr("dispatch_core-0.1.0.dist-info/RECORD", text.getvalue())
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        tooling = self.home / "verified_tooling-0.1.0-py3-none-any.whl"
        tooling_records: list[tuple[str, str, str]] = []
        with zipfile.ZipFile(tooling, "w") as archive:

            def add_tooling(name: str, data: bytes) -> None:
                archive.writestr(name, data)
                value = (
                    base64.urlsafe_b64encode(hashlib.sha256(data).digest())
                    .rstrip(b"=")
                    .decode()
                )
                tooling_records.append((name, "sha256=" + value, str(len(data))))

            base = source / "verified_tooling"
            for module in [
                base / "__init__.py",
                *sorted((base / "process").glob("*.py")),
            ]:
                add_tooling(module.relative_to(source).as_posix(), module.read_bytes())
            add_tooling(
                "verified_tooling-0.1.0.dist-info/METADATA",
                b'Metadata-Version: 2.1\nName: verified-tooling\nVersion: 0.1.0\nRequires-Dist: ruff==0.17.8; extra == "quality"\nRequires-Dist: mypy==2.5.0; extra == "quality"\nRequires-Dist: pyright==1.1.414; extra == "quality"\nRequires-Dist: PyYAML==6.0.3; extra == "yaml"\n',
            )
            add_tooling(
                "verified_tooling-0.1.0.dist-info/WHEEL",
                b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            )
            tooling_records.append(("verified_tooling-0.1.0.dist-info/RECORD", "", ""))
            text = io.StringIO(newline="")
            csv.writer(text, lineterminator="\n").writerows(tooling_records)
            archive.writestr("verified_tooling-0.1.0.dist-info/RECORD", text.getvalue())
        tooling_digest = hashlib.sha256(tooling.read_bytes()).hexdigest()
        paths = layout(self.home, "linux")
        private_directory(paths.config, self.home)
        queue = self.home / "queue"
        queue.mkdir(mode=0o700)
        journal = queue / "dispatch.sqlite"
        db = sqlite3.connect(journal)
        db.execute("CREATE TABLE work (phase TEXT)")
        db.execute("INSERT INTO work VALUES ('qualified')")
        db.commit()
        db.close()
        config = paths.config / "worker.json"
        config.write_text(
            json.dumps(
                {
                    "schema": "dispatch-config-v1",
                    "root": str(queue),
                    "budget": {"max_jobs": 1, "cpu": 1, "memory": 1, "disk": 1},
                    "targets": {
                        "fixture": {
                            "argv": ["/usr/bin/true"],
                            "validator": ["/usr/bin/true", "{output}"],
                            "cwd": str(queue),
                            "timeout": 10,
                            "priority": 0,
                            "resources": {
                                "cpu": 1,
                                "memory": 1,
                                "disk": 1,
                                "exclusive": [],
                            },
                        }
                    },
                }
            )
        )
        config.chmod(0o600)
        with patch("dispatch_core.setup._service_down"):
            self.assertEqual(
                install(
                    self.home,
                    "linux",
                    wheel,
                    digest,
                    "a" * 40,
                    bootstrap=interpreter,
                    tooling_wheel=tooling,
                    tooling_digest=tooling_digest,
                ),
                "installed",
            )
            self.assertEqual(status(self.home, "linux")["status"], "configured")
            self.assertEqual(
                install(
                    self.home,
                    "linux",
                    wheel,
                    digest,
                    "a" * 40,
                    bootstrap=interpreter,
                    tooling_wheel=tooling,
                    tooling_digest=tooling_digest,
                ),
                "unchanged",
            )
            from dispatch_core.setup import run_tool

            headless_entry = paths.data / "venv/bin/dispatch-headless"
            self.assertTrue(headless_entry.is_file())
            self.assertNotIn(b".stage-", headless_entry.read_bytes())
            self.assertIn(b"dispatch_core.headless", headless_entry.read_bytes())
            self.assertEqual(
                run_tool([str(headless_entry), "fixture path"], home=self.home).strip(),
                b"['fixture path']",
            )
            entry = paths.data / "venv/bin/dispatch"
            self.assertNotIn(b".stage-", entry.read_bytes())
            self.assertIn(b"usage:", run_tool([str(entry), "--help"], home=self.home))
            # A 310cc153 installation has a v1 marker. Exercise its retained
            # manifest and rollback before upgrading to the two-wheel stage.
            legacy_marker = paths.data / "versions" / digest / "install.json"
            legacy_marker.write_text(
                json.dumps(
                    {
                        "schema": "dispatch-install-v1",
                        "revision": "a" * 40,
                        "wheel_sha256": digest,
                    }
                )
            )
            legacy_marker.chmod(0o600)
            self.assertEqual(status(self.home, "linux")["status"], "configured")
            old_link = os.readlink(paths.data / "venv")
            old_marker = (paths.state / "installation.json").read_bytes()
            second_dir = self.home / "second"
            second_dir.mkdir()
            second_wheel = second_dir / wheel.name
            second_wheel.write_bytes(wheel.read_bytes())
            with zipfile.ZipFile(second_wheel, "a") as archive:
                archive.comment = b"distinct pinned version"
            second_digest = hashlib.sha256(second_wheel.read_bytes()).hexdigest()
            with sqlite3.connect(journal) as connection:
                connection.execute("INSERT INTO work VALUES ('running')")
            with self.assertRaises(ValueError):
                install(
                    self.home,
                    "linux",
                    second_wheel,
                    second_digest,
                    "b" * 40,
                    bootstrap=interpreter,
                    tooling_wheel=tooling,
                    tooling_digest=tooling_digest,
                )
            self.assertEqual(os.readlink(paths.data / "venv"), old_link)
            self.assertEqual(
                (paths.state / "installation.json").read_bytes(), old_marker
            )
            with sqlite3.connect(journal) as connection:
                connection.execute("DELETE FROM work WHERE phase = 'running'")
            import dispatch_core.setup as setup_module

            original_atomic = setup_module.publish_file
            failed = False

            def fail_once(path: Path, data: bytes, mode: int) -> None:
                nonlocal failed
                if path.name == "installation.json" and not failed:
                    failed = True
                    raise OSError("injected failure")
                original_atomic(path, data, mode)

            with (
                patch("dispatch_core.setup.publish_file", side_effect=fail_once),
                self.assertRaises(OSError),
            ):
                install(
                    self.home,
                    "linux",
                    second_wheel,
                    second_digest,
                    "b" * 40,
                    bootstrap=interpreter,
                    tooling_wheel=tooling,
                    tooling_digest=tooling_digest,
                )
            self.assertEqual(os.readlink(paths.data / "venv"), old_link)
            self.assertEqual(
                (paths.state / "installation.json").read_bytes(), old_marker
            )
            self.assertEqual(status(self.home, "linux")["status"], "configured")
            self.assertEqual(uninstall(self.home, "linux"), "uninstalled")
            self.assertEqual(uninstall(self.home, "linux"), "absent")
        self.assertTrue(journal.is_file())
        self.assertTrue(config.is_file())
        self.assertTrue((paths.data / "versions" / digest).is_dir())

    def test_optional_macos_files_and_safe_legacy_upgrade(self) -> None:
        import plistlib

        from dispatch_core.setup import check_managed, managed_files

        paths = layout(self.home, "darwin")
        for directory in (paths.config, paths.state, paths.service, paths.data):
            private_directory(directory, self.home)
        receive = paths.config / "receive.json"
        receive.write_text("{}")
        receive.chmod(0o600)
        final = paths.data / "versions" / ("a" * 64)
        python = paths.data / "venv/bin/python"
        original = managed_files(self.home, "darwin", paths, python, final)
        old = {}
        for path, data in original.items():
            path.write_bytes(data)
            path.chmod(0o600)
            old[str(path)] = hashlib.sha256(data).hexdigest()
        previous: dict[str, object] = {"files": old}
        root = self.home / "queue"
        root.mkdir(mode=0o700)
        headless = paths.config / "headless.json"
        headless.write_text(json.dumps({"root": str(root)}))
        headless.chmod(0o600)
        files = managed_files(self.home, "darwin", paths, python, final)
        self.assertEqual(len(files), 4)
        receiver = plistlib.loads(
            files[paths.service / "org.dispatch-core.service.plist"]
        )
        self.assertIn(str(final / "bin/python"), receiver["ProgramArguments"])
        self.assertNotIn(str(python), receiver["ProgramArguments"])
        check_managed(files, previous, allow_additions=True)
        with self.assertRaises(ValueError):
            check_managed(files, previous)
        wake = json.loads(files[paths.config / "armed-wake.json"])
        self.assertEqual(wake["notice_owner"], "local")
        self.assertEqual(wake["continuation_config"], str(headless))
        self.assertEqual(
            wake["argv"], [str(final / "bin/dispatch-headless"), str(headless)]
        )
        self.assertEqual(
            (wake["root"], wake["timeout"], wake["retry_seconds"]), (str(root), 180, 15)
        )
        label = "org.dispatch-core.headless-wake"
        plist = plistlib.loads(files[paths.service / (label + ".plist")])
        self.assertEqual(
            plist["ProgramArguments"][-7:],
            [
                str(final / "bin/python"),
                "-IBu",
                "-m",
                "dispatch_core.wake",
                "--serve",
                "--config",
                str(paths.config / "armed-wake.json"),
            ],
        )
        approval = plistlib.loads(
            files[paths.service / "org.dispatch-core.approved-targets.plist"]
        )
        self.assertEqual(
            approval["WatchPaths"],
            [str(paths.config / "approved"), str(paths.data / "intake")],
        )
        self.assertEqual(
            approval["ProgramArguments"][-5:],
            [
                str(final / "bin/python"),
                "-IBu",
                "-m",
                "dispatch_core.approval",
                str(headless),
            ],
        )
        unmanaged = paths.config / "armed-wake.json"
        unmanaged.write_text("{}")
        unmanaged.chmod(0o600)
        with self.assertRaises(ValueError):
            check_managed(files, previous, allow_additions=True)

    def test_linux_poller_selected_only_by_private_config(self) -> None:
        from dispatch_core.setup import managed_files

        paths = layout(self.home, "linux")
        for directory in (paths.config, paths.state, paths.service, paths.data):
            private_directory(directory, self.home)
        worker = paths.config / "worker.json"
        worker.write_text("{}")
        worker.chmod(0o600)
        final = paths.data / "versions" / ("b" * 64)
        run = paths.service / "run"
        python = paths.data / "venv/bin/python"
        baseline = managed_files(self.home, "linux", paths, python, final)[run]
        self.assertIn(b"worker --serve", baseline)
        self.assertIn(bytes(final / "bin/python"), baseline)
        self.assertNotIn(bytes(python), baseline)
        poller = paths.config / "poller.json"
        poller.write_text("{}")
        poller.chmod(0o600)
        selected = managed_files(self.home, "linux", paths, python, final)[run]
        self.assertIn(b"-m dispatch_core.poller --config", selected)
        self.assertNotIn(b"worker --serve", selected)
        self.assertIn(bytes(final / "bin/python"), selected)
        self.assertNotIn(bytes(python), selected)
        with self.assertRaisesRegex(ValueError, "outside the selected environment"):
            managed_files(self.home, "linux", paths, Path("/other/bin/python"), final)
        poller.chmod(0o644)
        with self.assertRaises(ValueError):
            managed_files(self.home, "linux", paths, python, final)

    def test_installer_lock_excludes_second_owner(self) -> None:
        from dispatch_core.setup import installation_lock

        paths = layout(self.home, "linux")
        private_directory(paths.state, self.home)
        with (
            installation_lock(paths.state),
            self.assertRaises(BlockingIOError),
            installation_lock(paths.state),
        ):
            self.fail("second installer acquired lock")
        with installation_lock(paths.state):
            pass

    def test_install_cli_passes_both_wheel_pins(self) -> None:
        import sys
        from unittest.mock import patch

        from dispatch_core.setup import main

        arguments = [
            "dispatch-setup",
            "install",
            "--wheel",
            "/tmp/dispatch.whl",
            "--sha256",
            "a" * 64,
            "--tooling-wheel",
            "/tmp/tooling.whl",
            "--tooling-sha256",
            "b" * 64,
            "--revision",
            "c" * 40,
        ]
        with (
            patch.object(sys, "argv", arguments),
            patch("dispatch_core.setup.install", return_value="installed") as execute,
            patch("builtins.print"),
        ):
            main()
        self.assertEqual(
            execute.call_args.kwargs["tooling_wheel"], Path("/tmp/tooling.whl")
        )
        self.assertEqual(execute.call_args.kwargs["tooling_digest"], "b" * 64)

    def test_wheel_rejects_link_and_traversal(self) -> None:
        for name in ("dispatch_core/../escape", "dispatch_core/link"):
            path = self.home / "malformed.whl"
            with zipfile.ZipFile(path, "w") as wheel:
                wheel.writestr("dispatch_core/cli.py", "")
                wheel.writestr("dispatch_core/setup.py", "")
                wheel.writestr(
                    "dispatch_core-0.1.0.dist-info/METADATA",
                    "Name: dispatch-core\nVersion: 0.1.0\nRequires-Dist: verified-tooling==0.1.0\n",
                )
                info = zipfile.ZipInfo(name)
                if name.endswith("link"):
                    info.external_attr = 0o120777 << 16
                wheel.writestr(info, "payload")
            with self.assertRaises(ValueError):
                verify_wheel(path, hashlib.sha256(path.read_bytes()).hexdigest())

    def test_exact_wheel_pin_and_runtime_dependency_guard(self) -> None:
        path = self.home / "sample.whl"
        with zipfile.ZipFile(path, "w") as wheel:
            wheel.writestr("dispatch_core/cli.py", "")
            wheel.writestr("dispatch_core/setup.py", "")
            wheel.writestr(
                "dispatch_core-0.1.0.dist-info/METADATA",
                "Name: dispatch-core\nVersion: 0.1.0\nRequires-Dist: verified-tooling==0.1.0\n",
            )
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(verify_wheel(path, digest), digest)
        with self.assertRaises(ValueError):
            verify_wheel(path, "f" * 64)
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            verify_wheel(path, digest)
        path.chmod(0o600)
        with zipfile.ZipFile(path, "a") as wheel:
            wheel.writestr("dispatch_core-0.1.0.dist-info/other.pyc", b"bad")
        with self.assertRaises(ValueError):
            verify_wheel(path, hashlib.sha256(path.read_bytes()).hexdigest())
