# SPDX-License-Identifier: BSD-3-Clause
"""No privileges or proof invocation required for the controller boundary."""

from __future__ import annotations

import json
import os
import socket
import sys
import time
import unittest
from typing import TYPE_CHECKING
from unittest.mock import Mock, patch

if TYPE_CHECKING or sys.platform == "linux":
    from dispatch_core import guardian_entry as entry
    from dispatch_core import guardian_review, lease_guard, routing
    from verified_tooling.process import guardian_service as service


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "unprivileged Linux")
class EntryTests(unittest.TestCase):
    def test_installed_authority_refuses_unprivileged_user(self) -> None:
        with self.assertRaises(PermissionError):
            entry.main()

    def test_request_rejects_wrong_generation_origin_or_deadline(self) -> None:
        raw = routing.encode(
            dict(
                source="1" * 40,
                tree="2" * 40,
                pin="3" * 40,
                bundle=routing.digest(b"x"),
                attachment="eA==",
                cpu=4,
                disk=12 << 30,
                memory=6 << 30,
                timeout=680,
            )
        )
        task = routing.identity("proof-v1", "a" * 64, "b" * 64, raw)
        offer = routing.Offer("proof-v1", "a" * 64, task, "b" * 64, raw, 5, "c" * 64)
        scratch = service.STATE / "clients" / (task + "-5")
        start = time.monotonic_ns()
        packet = dict(
            offer=json.loads(routing.encode_offer(offer)),
            scratch=str(scratch),
            boot=service.BOOT.read_text().strip(),
            snapshot="d" * 64,
            started_ns=start,
        )
        self.assertEqual(
            entry.parse_admission(routing.encode(packet)),
            (offer, scratch, start, "d" * 64),
        )
        for change in (
            dict(scratch=str(scratch.parent / (task + "-4"))),
            dict(boot="other"),
            dict(started_ns=start - 681_000_000_000),
            dict(command="/bin/false"),
            dict(snapshot="invalid"),
        ):
            with self.assertRaises(ValueError):
                entry.parse_admission(routing.encode(packet | change))

    def test_lost_lease_blocks_review_even_on_clean_child_exit(self) -> None:
        admission = Mock(started_ns=time.monotonic_ns(), control_uid=os.getuid())
        lost = lease_guard.LeaseLost("revoked")
        with (
            socket.socket() as channel,
            patch.object(
                entry, "host_policy", return_value=(os.getuid(), 222, 222, 64)
            ),
            patch.object(entry, "Capture"),
            patch.object(entry, "run_group", return_value=0),
            patch.object(guardian_review, "review") as review,
        ):
            with self.assertRaises(lease_guard.LeaseLost):
                entry.supervise_isolated(
                    channel, admission, Mock(side_effect=[Mock(), lost])
                )
            review.assert_not_called()

    def test_nonzero_supervisor_never_signs(self) -> None:
        admission = Mock(started_ns=time.monotonic_ns(), control_uid=os.getuid())
        with (
            socket.socket() as channel,
            patch.object(
                entry, "host_policy", return_value=(os.getuid(), 222, 222, 64)
            ),
            patch.object(entry, "Capture"),
            patch.object(entry, "run_group", return_value=1),
            patch.object(guardian_review, "review") as review,
        ):
            with self.assertRaises(RuntimeError):
                entry.supervise_isolated(channel, admission, Mock())
            review.assert_not_called()

    def test_gate_cannot_partially_release(self) -> None:
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        os.set_blocking(read, False)
        with self.assertRaises(ValueError):
            entry.release_request(
                write, b"x" * (os.fpathconf(write, "PC_PIPE_BUF") + 1)
            )
        with self.assertRaises(BlockingIOError):
            os.read(read, 1)
        entry.release_request(write, b"request")
        self.assertEqual(os.read(read, 64), b"request")
