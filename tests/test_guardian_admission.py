# SPDX-License-Identifier: BSD-3-Clause
"""Disposable authority boundary checks. No real permit or service."""

from __future__ import annotations

import os
import socket
import tempfile
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest.mock import Mock, patch

from dispatch_core import guardian_admission as admission
from dispatch_core import guardian_binding, guardian_review, lease_guard, routing, setup
from dispatch_core import guardian_entry as entry
from verified_tooling.process import guardian_seal
from verified_tooling.process import guardian_service as service


class AdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.start = time.monotonic_ns()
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
        lane = "sample-proof-v1"
        task = routing.identity(lane, "4" * 64, "5" * 64, raw)
        self.offer = routing.Offer(lane, "4" * 64, task, "5" * 64, raw, 7, "6" * 64)
        self.policy = guardian_binding.Approval(
            lane,
            "sample",
            self.offer.binding,
            "7" * 40,
            "3" * 40,
            ("Demo",),
            "8" * 64,
            "9" * 64,
            "a" * 64,
            "b" * 64,
            "1" * 40,
            "2" * 40,
        )
        self.scratch = root / "clients" / (task + "-7")
        self.folder = root / "input"
        self.fences = root / "fences"
        for path in (
            self.scratch,
            self.fences,
            self.folder / "checkout",
            root / "exports",
        ):
            path.mkdir(mode=0o700, parents=True)
        (root / "boot").write_text("boot\n")
        (self.folder / "checkout" / "ROOT").write_bytes(b"source")
        self.enterContext(
            patch.multiple(service, STATE=root, SLOT=root, BOOT=root / "boot")
        )
        self.enterContext(patch.object(entry, "ETC", root))
        self.enterContext(
            patch.object(entry, "host_policy", return_value=(os.getuid(), 2, 2, 32))
        )
        self.enterContext(
            patch.object(entry, "source_policy", return_value=self.policy)
        )
        self.enterContext(patch.object(service, "trusted"))
        self.enterContext(patch.object(service, "check_slot"))
        self.enterContext(patch.object(entry, "verify_client"))
        self.enterContext(patch.object(guardian_review, "require_scope"))
        self.enterContext(
            patch("verified_tooling.process.guardian_seal._owned", return_value=True)
        )
        self.lease = self.enterContext(
            patch.object(
                lease_guard,
                "request_deadline",
                return_value=("active", self.start + 10**10),
            )
        )
        setup.publish_file(
            root / "transport.json",
            routing.encode({"local_pin": self.offer.worker}),
            0o600,
        )
        manifest = dict(
            source=self.policy.source,
            tree=self.policy.tree,
            base=self.policy.base,
            pin=self.policy.pin,
            bundle=routing.digest(b"x"),
            checkout_sha256=guardian_seal.measure(self.folder / "checkout"),
        )
        setup.publish_file(
            root / "exports" / self.policy.source, routing.encode(manifest), 0o600
        )

    def test_fixed_bound_command_supplies_exact_frame_once(self) -> None:
        def capture(
            argv: list[str],
            *,
            stdin: int,
            on_spawn: Callable[[int], None],
            **kwargs: object,
        ) -> int:
            self.assertEqual(
                argv,
                [
                    str(entry.PYTHON),
                    "-I",
                    "-B",
                    "-m",
                    "dispatch_core.guardian_entry",
                    "bound",
                ],
            )
            with os.fdopen(os.dup(stdin), "rb") as received:
                on_spawn(os.getpid())
                packet = received.read()
            offer, scratch, started, snapshot = entry.parse_admission(packet)
            self.assertEqual(
                (offer, scratch, started), (self.offer, self.scratch, self.start)
            )
            self.assertEqual(snapshot, guardian_seal.measure(self.folder))
            self.assertEqual(
                (self.folder / "request").read_bytes(),
                self.policy.request(offer, scratch),
            )
            return 0

        with patch.object(admission, "run_group", side_effect=capture) as run:
            admission.admit(self.offer, started_ns=self.start)
            with self.assertRaisesRegex(ValueError, "populated checkout"):
                admission.admit(self.offer, started_ns=self.start)
            run.assert_called_once()

    def test_untrusted_source_lost_lease_and_held_slot(self) -> None:
        with patch.object(admission, "run_group") as run:
            marker = self.fences / "active"
            marker.touch()
            with self.assertRaisesRegex(ValueError, "unsettled"):
                admission.admit(self.offer, started_ns=self.start)
            marker.unlink()
            (self.folder / "checkout" / "ROOT").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "checkout digest"):
                admission.admit(self.offer, started_ns=self.start)
            self.lease.return_value = ("expired", 0)
            with self.assertRaises(lease_guard.LeaseLost):
                admission.admit(self.offer, started_ns=self.start)
            self.assertFalse((self.folder / "request").exists())
            run.assert_not_called()

    def test_reserve_counts_staging_and_refuses_expired_pipe(self) -> None:
        with (
            patch.object(
                time, "monotonic_ns", return_value=self.start + 650_000_000_000
            ),
            self.assertRaises(TimeoutError),
        ):
            admission.seal_input(self.offer, self.start)
        read, write = os.pipe()
        with os.fdopen(read, "rb") as source, os.fdopen(write, "wb") as sink:
            with self.assertRaises(TimeoutError):
                admission.write_packet(sink.fileno(), b"held", self.start)
            sink.close()
            self.assertEqual(source.read(), b"")

    def test_loss_after_sealing_blocks_spawn(self) -> None:
        self.lease.side_effect = [("active", self.start + 10**10), ("expired", 0)]
        with patch.object(admission, "run_group") as run:
            with self.assertRaises(lease_guard.LeaseLost):
                admission.admit(self.offer, started_ns=self.start)
            run.assert_not_called()
        self.assertTrue((self.folder / "request").is_file())

    def test_reserve_revokes_only_the_live_permit(self) -> None:
        permit = Mock(deadline_ns=self.start + guardian_binding.TOTAL_NS)

        def supervise(
            _argv: list[str], *, check: Callable[[], None], **kwargs: object
        ) -> int:
            check()
            with patch.object(
                time, "monotonic_ns", return_value=self.start + 650_000_000_000
            ):
                check()
                check()
            return 0

        with (
            socket.socket() as conn,
            patch.object(
                entry, "host_policy", return_value=(os.getuid(), 222, 222, 64)
            ),
            patch.object(entry, "Capture"),
            patch.object(entry, "run_group", side_effect=supervise),
            patch.object(service, "revoke_authorized") as revoke,
            patch.object(guardian_review, "review") as review,
        ):
            with self.assertRaisesRegex(TimeoutError, "review reserve"):
                entry.supervise_isolated(
                    conn,
                    Mock(started_ns=self.start, control_uid=os.getuid()),
                    Mock(return_value=permit),
                )
            revoke.assert_called_once_with(permit)
            review.assert_not_called()

    def test_no_verifier_no_execution(self) -> None:
        with socket.socket() as channel, patch.object(entry, "run_group") as run:
            with self.assertRaisesRegex(PermissionError, "verifier unavailable"):
                entry.supervise_isolated(
                    channel, Mock(started_ns=self.start, verifier=None), Mock()
                )
            run.assert_not_called()

    def test_lease_loss_after_publication_blocks_credit(self) -> None:
        permit = Mock(deadline_ns=self.start + guardian_binding.TOTAL_NS)
        refresh = Mock(side_effect=[permit, permit, lease_guard.LeaseLost("expired")])
        with (
            socket.socket() as channel,
            patch.object(
                entry, "host_policy", return_value=(os.getuid(), 222, 222, 64)
            ),
            patch.object(entry, "Capture") as capture,
            patch.object(entry, "run_group", return_value=0),
            patch.object(guardian_review, "review") as review,
        ):
            with self.assertRaises(lease_guard.LeaseLost):
                entry.supervise_isolated(
                    channel,
                    Mock(started_ns=self.start, control_uid=os.getuid()),
                    refresh,
                )
            capture.return_value.publish.assert_called_once_with(permit)
            refresh.assert_called_with(retired=True)
            review.assert_not_called()

    def test_bad_native_packet_revokes_before_review(self) -> None:
        permit = Mock(deadline_ns=self.start + guardian_binding.EXECUTION_NS)
        peer = Mock(uid=1234)
        peer.verifier.poll.side_effect = PermissionError("unbound native packet")
        current = Mock(started_ns=self.start, control_uid=os.getuid(), verifier=peer)

        def supervise(
            _argv: list[str], *, check: Callable[[], None], **kwargs: object
        ) -> int:
            check()
            check()
            return 0

        with (
            socket.socket() as channel,
            patch.object(
                entry, "host_policy", return_value=(os.getuid(), 222, 222, 64)
            ),
            patch.object(entry, "Capture") as capture,
            patch.object(entry, "run_group", side_effect=supervise),
            patch.object(service, "revoke_authorized") as revoke,
            patch.object(guardian_review, "review") as review,
        ):
            with self.assertRaisesRegex(PermissionError, "unbound native packet"):
                entry.supervise_isolated(channel, current, Mock(return_value=permit))
            revoke.assert_called_once_with(permit)
            peer.verifier.poll.assert_called_once_with(permit)
            capture.return_value.publish.assert_not_called()
            review.assert_not_called()
