# SPDX-License-Identifier: BSD-3-Clause
"""Expiry runs during idle intake and remains confined to configured journals."""

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, call, patch

from dispatch_core import receiver, routing


class ReceiverExpiryTests(unittest.TestCase):
    def test_startup_and_idle_periods_sweep_only_unique_routes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            one, two = root / "one.sqlite", root / "two.sqlite"
            one.touch()
            two.touch()
            paths = receiver.route_journals(
                [
                    {"kind": "routes", "journal": str(two)},
                    {"kind": "pull", "journal": str(root / "unrelated")},
                    {"kind": "routes", "journal": str(one)},
                    {"kind": "routes", "journal": str(one)},
                ]
            )
            stop = MagicMock()
            stop.wait.side_effect = [False, False, True]
            intake = MagicMock()
            intake.thread.is_alive.return_value = True
            with patch.object(routing, "expire", create=True) as expire:
                receiver.run_intake(stop, intake, paths)
            self.assertEqual(expire.call_args_list, [call(one), call(two)] * 3)
            intake.start.assert_called_once()
            intake.stop.assert_called_once()
            self.assertEqual(stop.wait.call_args_list, [call(2)] * 3)

    def test_failure_stops_loop_and_invalid_path_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve() / "journal"
            path.touch()
            stop = MagicMock()
            intake = MagicMock()
            with (
                patch.object(
                    routing, "expire", side_effect=RuntimeError("bad"), create=True
                ),
                self.assertRaisesRegex(RuntimeError, "bad"),
            ):
                receiver.run_intake(stop, intake, (path,))
            stop.wait.assert_not_called()
            intake.start.assert_not_called()
            with self.assertRaises(ValueError):
                receiver.route_journals([{"kind": "routes", "journal": "relative"}])

    def test_dead_intake_does_not_continue_sweeping(self) -> None:
        stop = MagicMock()
        stop.wait.return_value = False
        intake = MagicMock()
        intake.thread.is_alive.return_value = False
        with self.assertRaisesRegex(RuntimeError, "intake stopped"):
            receiver.run_intake(stop, intake, ())


class JournalRetirementTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.journal = root / "dispatch.sqlite"
        self.sidecar = root / "dispatch.sqlite-shm"
        self.assertEqual(routing.expire(self.journal), 0)
        with self.sidecar.open("xb") as handle:
            self.sidecar.unlink()
            self.retired = os.fstat(handle.fileno())
        self.assertEqual(self.retired.st_nlink, 0)

    def test_idle_sweep_rechecks_retired_sidecar_then_continues(self) -> None:
        observations = 0

        def metadata(path: Path) -> os.stat_result:
            nonlocal observations
            if path == self.sidecar:
                observations += 1
                if observations == 2:
                    return self.retired
            return path.stat(follow_symlinks=False)

        stop = MagicMock()
        stop.wait.side_effect = [False, False, True]
        intake = MagicMock()
        intake.thread.is_alive.return_value = True
        with patch.object(Path, "lstat", metadata):
            receiver.run_intake(stop, intake, (self.journal,))
        self.assertEqual(observations, 4)
        intake.start.assert_called_once()
        intake.stop.assert_called_once()

    def assert_rejected(self, target: Path, *records: os.stat_result) -> None:
        pending = list(records)

        def metadata(path: Path) -> os.stat_result:
            if path == target and pending:
                return pending.pop(0)
            return path.stat(follow_symlinks=False)

        with (
            patch.object(Path, "lstat", metadata),
            self.assertRaisesRegex(ValueError, "unsafe journal record"),
        ):
            routing.expire(self.journal)
        self.assertFalse(pending)

    def test_recheck_rejects_linked_replacements(self) -> None:
        other = self.journal.parent / "other"
        other.touch()
        for link in (self.sidecar.symlink_to, self.sidecar.hardlink_to):
            with self.subTest(link=link.__name__):
                link(other)
                self.assert_rejected(self.sidecar, self.retired)
                self.sidecar.unlink()
                self.assertEqual(routing.expire(self.journal), 0)

    def test_zero_links_never_excuse_unsafe_metadata_or_main_file(self) -> None:
        foreign = list(self.retired)
        foreign[stat.ST_UID] += 1
        self.assert_rejected(self.journal, self.retired)
        self.assert_rejected(self.sidecar, os.stat_result(foreign))
        self.assert_rejected(self.sidecar, self.retired, self.retired)
