# SPDX-License-Identifier: BSD-3-Clause
"""Expiry runs during idle intake and remains confined to configured journals."""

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
