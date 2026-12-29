# SPDX-License-Identifier: BSD-3-Clause
"""Real Linux socket identities. No service, remote claim or proof process."""

from __future__ import annotations

import json
import os
import platform
import socket
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, nullcontext
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import patch

if TYPE_CHECKING or sys.platform == "linux":
    from dispatch_core import guardian_binding as bridge
    from dispatch_core import lease_guard, routing
    from verified_tooling.process import guardian_seal
    from verified_tooling.process import guardian_service as service
    from verified_tooling.process.process_group import run_group

Y1 = (
    "Double_Reverse_Quadratic_Y1_Certificate",
    "Double_Reverse_Quadratic_Y1_CF_Height_Exclusion",
)
COMMA = ("Comma_Round_Witness_Check", "Comma_Source_Cycle_Closure")


@unittest.skipUnless(
    sys.platform == "linux" and platform.machine() == "x86_64" and os.getuid() != 0,
    "unprivileged Linux x86_64",
)
class BindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.now = time.monotonic_ns()
        self.offer = self.fixture("nc-y1")
        self.owner = self.enterContext(bridge.pin_launcher(os.getpid(), self.offer))
        self.server, self.client = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        self.addCleanup(self.server.close)
        self.addCleanup(self.client.close)
        self.publish = self.enterContext(patch.object(service, "publish_authorized"))
        self.enterContext(patch.object(service, "verify_input"))
        self.enterContext(patch.object(service, "verify_seal"))
        self.check_image = bridge.verify_launch_image
        self.image = self.enterContext(patch.object(bridge, "verify_launch_image"))
        self.lease = self.enterContext(
            patch.object(
                lease_guard,
                "request_deadline",
                return_value=("active", self.now + 10**10),
            )
        )

    def fixture(self, role: str) -> routing.Offer:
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
        lane = role + "-proof-v1"
        return routing.Offer(
            lane,
            "4" * 64,
            routing.identity(lane, "4" * 64, "5" * 64, raw),
            "5" * 64,
            raw,
            7,
            "6" * 64,
        )

    def admission(self, role: str = "nc-y1") -> bridge.Admission:
        offer = self.fixture(role)
        owner = (
            self.owner
            if offer == self.offer
            else self.enterContext(bridge.pin_launcher(os.getpid(), offer))
        )
        policy = bridge.Approval(
            offer.lane,
            role,
            offer.binding,
            "7" * 40,
            "3" * 40,
            Y1 if role == "nc-y1" else COMMA,
            "8" * 64,
            "9" * 64,
            "a" * 64,
            "c" * 64,
        )
        return bridge.Admission(
            self.root / "never-used",
            offer,
            policy,
            owner,
            os.getuid(),
            self.root,
            "b" * 64,
            self.now,
        )

    def send(self, a: bridge.Admission) -> bytes:
        packet = routing.digest(a.policy.request(a.offer, self.root)).encode()
        self.client.sendall(packet)
        return packet

    def test_renewal_keeps_peer_and_generation(self) -> None:
        a = self.admission()
        packet = self.send(a)
        with a.bind(self.server) as renew:
            first = self.publish.call_args.args[0]
            self.publish.assert_called_once_with(first, renew=False)
            self.assertEqual(
                (first.task, first.generation, first.owner, first.ticks),
                (a.offer.task, 7, os.getpid(), self.owner.ticks),
            )
            self.assertEqual(self.server.recv(65), packet)
            self.lease.return_value = ("active", self.now + 20 * 10**9)
            second = renew()
            self.assertEqual(second, replace(first, deadline_ns=self.now + 20 * 10**9))
            self.publish.assert_called_with(second, renew=True)
        with self.assertRaises(lease_guard.LeaseLost):
            renew()

    def test_wrong_launcher_or_stale_claim(self) -> None:
        a = self.admission()
        self.send(a)
        for owner in (
            replace(self.owner, pid=os.getpid() + 1),
            replace(self.owner, ticks=1),
            replace(self.owner, boot="other"),
            replace(self.owner, generation=6),
            replace(self.owner, worker="0" * 64),
        ):
            with (
                self.assertRaises((ValueError, PermissionError)),
                replace(a, launcher=owner).bind(self.server),
            ):
                self.fail()
        self.publish.assert_not_called()

    def test_loss_is_terminal(self) -> None:
        a = self.admission()
        self.send(a)
        with a.bind(self.server) as renew:
            self.lease.return_value = ("expired", 0)
            with self.assertRaises(lease_guard.LeaseLost):
                renew()
            self.lease.return_value = ("active", self.now + 20 * 10**9)
            with self.assertRaises(lease_guard.LeaseLost):
                renew()
        self.publish.assert_called_once()

    def test_expired_before_first_write(self) -> None:
        a = self.admission()
        self.send(a)
        self.lease.return_value = ("active", self.now - 1)
        with self.assertRaises(ValueError), a.bind(self.server):
            self.fail()
        self.publish.assert_not_called()

    def test_both_role_inventories_are_ordered_and_exact(self) -> None:
        for role, names in (("nc-y1", Y1), ("nc-comma", COMMA)):
            a = self.admission(role)
            request = json.loads(a.policy.request(a.offer, self.root))
            self.assertEqual(request["sessions"], list(names))
            for other in (
                names[:-1],
                names[::-1],
                names + ("Other",),
                COMMA if names == Y1 else Y1,
            ):
                self.send(replace(a, policy=replace(a.policy, sessions=other)))
                with (
                    self.assertRaisesRegex(ValueError, "wrong proof request"),
                    a.bind(self.server),
                ):
                    self.fail()
                self.server.recv(65)
            self.send(a)
            with a.bind(self.server):
                self.server.recv(65)
        self.assertEqual(self.publish.call_count, 2)

    def test_supervisor_retains_dead_launcher_identity(self) -> None:
        captured: list[bridge.Launcher] = []
        with ExitStack() as lifetime:
            callback = bridge.capture_spawn(lifetime, self.offer, captured.append)
            self.assertEqual(
                run_group(
                    [sys.executable, "-IB", "-c", "pass"], timeout=5, on_spawn=callback
                ),
                0,
            )
            (owner,) = captured
            with self.assertRaises(PermissionError):
                owner.check(owner.pid, owner.fd)
            with self.assertRaises(PermissionError):
                callback(os.getpid())

    def test_stage_authority_cannot_launch(self) -> None:
        a = self.admission()
        for role in ("nc-y1", "nc-comma"):
            lane = role + "-stage-v1"
            o = replace(
                a.offer,
                lane=lane,
                task=routing.identity(
                    lane, a.offer.ticket, a.offer.binding, a.offer.parameters
                ),
            )
            with self.assertRaises(ValueError):
                replace(a.policy, role=role, lane=lane).request(o, self.root)
        self.publish.assert_not_called()

    def test_changed_image_on_renewal(self) -> None:
        a = self.admission()
        self.send(a)
        with a.bind(self.server) as renew:
            self.image.side_effect = PermissionError
            self.lease.return_value = ("active", self.now + 20 * 10**9)
            with self.assertRaises(PermissionError):
                renew()
            with self.assertRaises(lease_guard.LeaseLost):
                renew()
        self.publish.assert_called_once()

    def test_lost_transport_or_overlong_lease(self) -> None:
        a = self.admission()
        self.send(a)
        self.lease.return_value = ("active", self.now + 900 * 10**9)
        with a.bind(self.server) as renew:
            self.assertEqual(
                self.publish.call_args.args[0].deadline_ns, self.now + 680 * 10**9
            )
            self.lease.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                renew()
            with self.assertRaises(lease_guard.LeaseLost):
                renew()
        self.publish.assert_called_once()

    def test_correct_executable_with_wrong_argv_denied(self) -> None:
        exe = Path(sys.executable).resolve()
        adapter = Path(__file__)
        policy = replace(
            self.admission().policy,
            interpreter=routing.digest(exe.read_bytes()),
            adapter=routing.digest(adapter.read_bytes()),
        )
        with (
            patch.object(service, "trusted"),
            patch.object(bridge, "_PYTHON", exe),
            patch.object(bridge, "_LAUNCH", adapter),
            self.assertRaisesRegex(PermissionError, "unapproved launcher"),
        ):
            self.check_image(os.getpid(), policy)

    def test_wrong_worker_or_caps_never_publishes(self) -> None:
        a = self.admission()
        self.send(a)
        for k, v in (
            ("cpu", 5),
            ("timeout", 681),
            ("disk", 13 << 30),
            ("memory", 7 << 30),
            ("pin", "f" * 40),
        ):
            raw = routing.encode({**json.loads(a.offer.parameters), k: v})
            task = routing.identity(a.offer.lane, a.offer.ticket, a.offer.binding, raw)
            changed = replace(a.offer, parameters=raw, task=task)
            with self.assertRaises(ValueError):
                a.policy.request(changed, self.root)
        with (
            self.assertRaises(ValueError),
            replace(a, policy=replace(a.policy, binding="e" * 64)).bind(self.server),
        ):
            self.fail()
        self.publish.assert_not_called()

    def test_verified_socket_reaches_shared_supervisor(self) -> None:
        a = self.admission()
        packet = self.send(a)
        with patch.object(service, "serve", return_value=11) as serve:
            result = a.serve_bound(self.server, 222, 222, 64, lambda _: nullcontext())
        self.assertEqual(result, 11)
        self.assertEqual(self.server.recv(65), packet)
        serve.assert_called_once_with(self.server, os.getuid(), 222, 222, 64)

    def test_stale_before_seal_never_serves(self) -> None:
        a = self.admission()
        self.send(a)
        self.lease.return_value = ("expired", 0)
        with (
            patch.object(service, "serve") as serve,
            patch.object(service, "verify_seal") as seal,
        ):
            with self.assertRaises(lease_guard.LeaseLost):
                a.serve_bound(self.server, 222, 222, 64, lambda _: nullcontext())
        seal.assert_not_called()
        serve.assert_not_called()
        self.publish.assert_not_called()

    def test_lease_lost_after_seal_never_publishes(self) -> None:
        a = self.admission()
        self.send(a)
        self.lease.side_effect = [("active", self.now + 10**10), ("expired", 0)]
        with self.assertRaises(lease_guard.LeaseLost), a.bind(self.server):
            self.fail()
        self.publish.assert_not_called()

    def test_modified_site_or_startup_rejected(self) -> None:
        module = self.root / "module.py"
        startup = self.root / "site.pth"
        with (
            patch.object(service, "trusted"),
            patch.object(guardian_seal, "runtime_mount"),
            patch.object(guardian_seal, "_owned", return_value=True),
        ):
            for path in (module, startup):
                path.write_text("original")
                path.chmod(0o600)
            original = guardian_seal.measure(self.root)
            bridge.verify_environment(self.root, original)
            for path in (module, startup):
                path.write_text("changed")
                with self.assertRaises(PermissionError):
                    bridge.verify_environment(self.root, original)
                path.write_text("original")
