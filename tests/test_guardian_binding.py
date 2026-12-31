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
from collections.abc import Callable
from contextlib import ExitStack, nullcontext
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import Mock, patch

if TYPE_CHECKING or sys.platform == "linux":
    from dispatch_core import guardian_binding as bridge
    from dispatch_core import guardian_isolation, lease_guard, routing, workloads
    from verified_tooling.git_support.source_revision import Repository
    from verified_tooling.process import guardian_seal
    from verified_tooling.process import guardian_service as service
    from verified_tooling.process.process_group import run_group


def no_renewal(_: object) -> nullcontext[None]:
    return nullcontext()


def ready_only(handler: object, *, ready: Callable[[int], None]) -> None:
    ready(os.getuid())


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
        self.revoke = self.enterContext(patch.object(service, "revoke_authorized"))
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

    def test_verifier_requires_independent_pinned_identity(self) -> None:
        self.enterContext(patch.object(guardian_isolation, "require_leaf"))
        self.enterContext(patch.object(guardian_isolation, "require_process"))
        peer = bridge.VerifierPeer(Mock(channel=self.server), self.owner, os.getuid())
        control, proof = os.getuid() + 1, os.getuid() + 2
        peer.authenticate(self.offer, control, proof, 64)
        for bad in (
            replace(peer, uid=0),
            replace(peer, uid=proof),
            replace(peer, uid=control),
            replace(peer, uid=proof + 1),
            replace(peer, owner=replace(self.owner, ticks=0)),
        ):
            with self.assertRaises(PermissionError):
                bad.authenticate(self.offer, control, proof, 64)
        with self.assertRaises(PermissionError):
            peer.authenticate(
                replace(self.offer, claim_gen=self.offer.claim_gen + 1),
                control,
                proof,
                64,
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
            "1" * 40,
            "2" * 40,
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
                self.publish.call_args.args[0].deadline_ns, self.now + 650 * 10**9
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
            result = a.serve_bound(self.server, 222, 222, 64, no_renewal)
        self.assertEqual(result, 11)
        self.revoke.assert_called_once_with(self.publish.call_args.args[0])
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
                a.serve_bound(self.server, 222, 222, 64, no_renewal)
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

    def _accept_socket(self, uid: int) -> Callable[..., int]:
        def accept(
            handler: Callable[[socket.socket, int, int, int, int], int],
            *,
            ready: object,
        ) -> int:
            return handler(self.server, uid, 222, 222, 64)

        return accept

    def test_controller_routes_only_the_enrolled_socket(self) -> None:
        a = self.admission()
        self.send(a)
        with (
            patch.object(
                service,
                "service",
                side_effect=self._accept_socket(os.getuid() + 1),
            ),
            self.assertRaises(PermissionError),
        ):
            bridge.serve_controller(a, Mock(), no_renewal)
        self.publish.assert_not_called()
        with (
            patch.object(
                service,
                "service",
                side_effect=self._accept_socket(os.getuid()),
            ),
            patch.object(service, "serve", return_value=0) as serve,
        ):
            bridge.serve_controller(a, Mock(), no_renewal)
        serve.assert_called_once_with(self.server, os.getuid(), 222, 222, 64)
        self.revoke.assert_not_called()

    def test_failed_supervision_revokes(self) -> None:
        a = self.admission()
        self.send(a)
        with (
            patch.object(service, "serve", side_effect=TimeoutError),
            self.assertRaises(TimeoutError),
        ):
            a.serve_bound(self.server, 222, 222, 64, no_renewal)
        self.revoke.assert_called_once_with(self.publish.call_args.args[0])

    def test_lost_lease_revokes_before_return(self) -> None:
        a = self.admission()
        self.send(a)
        with a.bind(self.server) as refresh:
            self.lease.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                refresh()
            self.revoke.assert_called_once_with(self.publish.call_args.args[0])
            with self.assertRaises(lease_guard.LeaseLost):
                refresh()

    def test_initial_scan_is_lease_bounded(self) -> None:
        a = self.admission()
        self.send(a)
        with (
            patch.object(service, "verify_seal", side_effect=TimeoutError) as seal,
            self.assertRaises(TimeoutError),
            a.bind(self.server),
        ):
            self.fail()
        self.assertEqual(seal.call_args.args[0].deadline_ns, self.now + 10**10)
        self.publish.assert_not_called()
        self.revoke.assert_not_called()

    def test_prelaunch_gate_requires_live_identity_and_lease(self) -> None:
        a = self.admission()
        release = Mock()

        with patch.object(service, "service", side_effect=ready_only):
            with self.assertRaises(PermissionError):
                bridge.serve_controller(
                    replace(a, launcher=replace(a.launcher, generation=6)),
                    release,
                    no_renewal,
                )
            self.lease.return_value = ("expired", 0)
            with self.assertRaises(lease_guard.LeaseLost):
                bridge.serve_controller(a, release, no_renewal)
            release.assert_not_called()
            self.lease.return_value = ("active", self.now + 10**10)
            bridge.serve_controller(a, release, no_renewal)
            release.assert_called_once_with()
        self.publish.assert_not_called()

    def test_gate_holds_changed_image_source_or_lease(self) -> None:
        a = self.admission()
        release = Mock()

        with patch.object(service, "service", side_effect=ready_only):
            for policy in (
                replace(a.policy, source="8" * 40),
                replace(a.policy, tree="8" * 40),
            ):
                with self.assertRaises(ValueError):
                    bridge.serve_controller(
                        replace(a, policy=policy), release, no_renewal
                    )
            self.image.side_effect = PermissionError("unapproved launcher")
            with self.assertRaises(PermissionError):
                bridge.serve_controller(a, release, no_renewal)
            self.image.side_effect = None
            self.lease.side_effect = [("active", self.now + 10**10), ("expired", 0)]
            with self.assertRaises(lease_guard.LeaseLost):
                bridge.serve_controller(a, release, no_renewal)
        release.assert_not_called()
        self.publish.assert_not_called()

    def test_local_policy_requires_exact_objects_and_exclusive_proof_profile(
        self,
    ) -> None:
        from unittest.mock import create_autospec

        repo = create_autospec(Repository, instance=True)
        repo.origin = "https://github.com/example/sample.git"
        repo.root = self.root
        repo.anchor = "1" * 40
        repo.git.return_value = "3" * 40
        caps = dict(cpu=4, memory=6 << 30, disk=12 << 30, timeout=680)
        sessions = ["First", "Second"]
        selection = dict(
            role="sample-literal",
            paths=["proofs/Source.thy"],
            sessions=sessions,
            caps=caps,
            session_timeout=300,
            adapter="d" * 64,
        )
        spec: dict[str, object] = dict(
            schema="dispatch-workload-v1",
            lane="sample-literal-proof-v1",
            capability="guarded-proof-v1",
            revision=1,
            inputs=dict(
                origin=repo.origin,
                anchor=repo.anchor,
                selection=routing.encode(selection).decode(),
            ),
            producer="a" * 64,
            executor="b" * 64,
            caps=caps,
            priority=0,
            exclusive=["proof"],
            attachment="sha256-bytes-v1",
        )
        identity: dict[str, object] = dict(
            source="2" * 40,
            tree="4" * 40,
            pin="3" * 40,
            base=repo.anchor,
            sessions=sessions,
            devtools="3" * 40,
        )
        seals = dict(
            interpreter="1" * 64, launcher_environment="2" * 64, runtime="3" * 64
        )

        def read(
            contract: dict[str, object], local: dict[str, object]
        ) -> bridge.Approval:
            return bridge.Approval.from_profile(
                repo,
                contract,
                approved_binding=workloads.fingerprint(contract),
                identity=local,
                seals=seals,
            )

        with patch.object(bridge, "approved_history", return_value=("4" * 40, ())):
            self.assertEqual(read(spec, identity).sessions, tuple(sessions))
            for change in (
                dict(tree="5" * 40),
                dict(pin="6" * 40),
                dict(devtools="7" * 40),
                dict(sessions=sessions[::-1]),
            ):
                with self.assertRaises(ValueError):
                    read(spec, identity | change)
            for amendment in (
                dict(lane="sample-literal-stage-v1"),
                dict(exclusive=list[str]()),
                dict(caps=caps | {"cpu": 8}),
            ):
                with self.assertRaises(ValueError):
                    read(spec | amendment, identity)

    def test_execution_cannot_spend_the_retirement_reserve(self) -> None:
        a = self.admission()
        self.send(a)
        self.lease.return_value = ("active", self.now + 900 * 10**9)
        with a.bind(self.server) as refresh:
            self.assertEqual(refresh().deadline_ns, self.now + 650 * 10**9)
            self.assertEqual(refresh(retired=True).deadline_ns, self.now + 680 * 10**9)
