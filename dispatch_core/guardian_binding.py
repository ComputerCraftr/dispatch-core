# SPDX-License-Identifier: BSD-3-Clause
"""Local authority bridge for one supervised Linux proof launcher. No CLI."""

from __future__ import annotations

import json
import os
import re
import select
import socket
import time
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from verified_tooling.git_support.candidate import approved_history
from verified_tooling.git_support.proof_job import Policy
from verified_tooling.git_support.source_revision import Repository, oid
from verified_tooling.process import guardian_seal, linux_guardian
from verified_tooling.process import guardian_service as service

from . import guardian_isolation, lease_guard, routing, workloads
from .fields import fields
from .guardian_capture import Verifier

TOTAL_NS = 680_000_000_000
EXECUTION_NS = TOTAL_NS - 30_000_000_000


class Renewal(Protocol):
    def __call__(self, *, retired: bool = False) -> service.Permit: ...


_PYTHON = Path("/opt/dispatch-guardian/venv/bin/python")
_LAUNCH = service.STATE / "nc/proof/launch"
_ARGS = (
    str(_PYTHON),
    "-I",
    "-B",
    "-m",
    "verified_tooling.git_support.guardian_receipt",
    "run",
)


@dataclass(frozen=True)
class Approval:
    """Independent local policy. Never construct from the incoming envelope."""

    lane: str
    role: str
    binding: str
    base: str
    pin: str
    sessions: tuple[str, ...]
    adapter: str
    interpreter: str
    runtime: str
    launcher_environment: str
    source: str
    tree: str

    @classmethod
    def from_profile(
        cls,
        repo: Repository,
        contract: object,
        *,
        approved_binding: str,
        identity: object,
        seals: object,
    ) -> Approval:
        """Join a registered profile with separately authorized source and image identities."""
        spec = workloads.renewal_contract(contract, executor=True)
        inputs = fields(spec["inputs"], {"origin", "anchor", "selection"})
        local = fields(
            identity, {"source", "tree", "pin", "base", "sessions", "devtools"}
        )
        images = fields(seals, {"interpreter", "runtime", "launcher_environment"})
        if (
            workloads.fingerprint(spec) != approved_binding
            or spec["capability"] != "guarded-proof-v1"
            or spec.get("attachment") != "sha256-bytes-v1"
            or "source_mode" in spec
            or spec["exclusive"] != ["proof"]
            or inputs["origin"] != repo.origin
            or inputs["anchor"] != repo.anchor
            or local["base"] != repo.anchor
            or any(
                not isinstance(v, str) or not re.fullmatch("[a-f0-9]{64}", v)
                for v in images.values()
            )
        ):
            raise ValueError("unapproved proof profile")
        policy = Policy.parse(repo, inputs["selection"])
        role = policy.candidate.role
        if (
            spec["lane"] != role + "-proof-v1"
            or spec["caps"] != policy.caps
            or policy.caps != dict(cpu=4, memory=6 << 30, disk=12 << 30, timeout=680)
            or policy.session_timeout != 300
            or list(policy.sessions) != local["sessions"]
        ):
            raise ValueError("proof profile mismatch")
        if os.geteuid() == 0:
            raise PermissionError(
                "inspect staged Git objects outside the privileged service"
            )
        source = oid(local["source"])
        actual, _ = approved_history(
            repo.root, repo.anchor, source, policy.candidate.paths
        )
        if (
            actual != oid(local["tree"])
            or repo.git("rev-parse", source + ":devtools") != oid(local["devtools"])
            or any(
                repo.git("rev-parse", commit + ":verified_tooling") != oid(local["pin"])
                for commit in (source, repo.anchor)
            )
        ):
            raise ValueError("unapproved staged proof objects")
        return cls(
            spec["lane"],
            role,
            approved_binding,
            repo.anchor,
            oid(local["pin"]),
            policy.sessions,
            policy.adapter,
            images["interpreter"],
            images["runtime"],
            images["launcher_environment"],
            oid(local["source"]),
            oid(local["tree"]),
        )

    def request(self, offer: routing.Offer, scratch: Path) -> bytes:
        data = json.loads(offer.parameters)
        if (
            not re.fullmatch("[a-z][a-z0-9-]{1,49}", self.role)
            or data["source"] != self.source
            or data["tree"] != self.tree
            or self.lane != self.role + "-proof-v1"
            or offer.lane != self.lane
            or offer.binding != self.binding
            or offer.claim_gen <= 0
            or not re.fullmatch("[0-9a-f]{40}", self.base)
            or data["pin"] != self.pin
            or "attachment" not in data
            or (data["cpu"], data["memory"], data["disk"], data["timeout"])
            != (4, 6 << 30, 12 << 30, 680)
            or type(self.sessions) is not tuple
            or not 1 <= len(self.sessions) <= 64
            or len(set(self.sessions)) != len(self.sessions)
            or any(
                not re.fullmatch("[A-Za-z][A-Za-z0-9_.']*", name)
                for name in self.sessions
            )
            or not scratch.is_absolute()
            or scratch.resolve(strict=True) != scratch
            or not scratch.is_dir()
            or scratch.stat().st_mode & 0o077
        ):
            raise ValueError("unexpected proof authority or limits")
        return (
            routing.encode(
                dict(
                    source=data["source"],
                    tree=data["tree"],
                    pin=self.pin,
                    root=str(scratch / "checkout"),
                    base=self.base,
                    sessions=list(self.sessions),
                    scratch=str(scratch / "proof"),
                    timeout=680,
                    session_timeout=300,
                    threads=4,
                )
            )
            + b"\n"
        )


def _ticks(pid: int) -> int:
    return int(Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()[19])


@dataclass(frozen=True)
class Launcher:
    """Borrow the pidfd retained by the trusted supervisor until retirement."""

    pid: int
    fd: int
    boot: str
    ticks: int
    task: str
    generation: int
    worker: str

    def check(self, peer: int, peer_fd: int) -> None:
        poll = select.poll()
        for fd in (self.fd, peer_fd):
            poll.register(fd, select.POLLIN)
        if (
            peer != self.pid
            or peer <= 1
            or poll.poll(0)
            or not os.path.samestat(os.fstat(self.fd), os.fstat(peer_fd))
            or service.BOOT.read_text().strip() != self.boot
            or _ticks(peer) != self.ticks
        ):
            raise PermissionError("wrong or retired launcher")


@contextmanager
def pin_launcher(pid: int, offer: routing.Offer) -> Generator[Launcher]:
    """Enter from the shared run_group on_spawn callback, before child reaping."""
    fd = linux_guardian.open_pidfd(pid)
    try:
        item = Launcher(
            pid,
            fd,
            service.BOOT.read_text().strip(),
            _ticks(pid),
            offer.task,
            offer.claim_gen,
            offer.worker,
        )
        item.check(pid, fd)
        yield item
    finally:
        os.close(fd)


def capture_spawn(
    lifetime: ExitStack, offer: routing.Offer, register: Callable[[Launcher], None]
) -> Callable[[int], None]:
    """Supply as VT run_group(on_spawn=...) with a trusted per-claim lifetime."""
    used = False

    def capture(pid: int) -> None:
        nonlocal used
        if used:
            raise PermissionError("launcher already pinned")
        used = True
        register(lifetime.enter_context(pin_launcher(pid, offer)))

    return capture


def verify_launch_image(
    pid: int, policy: Approval, *, deadline_ns: int | None = None
) -> None:
    """Check the live executable, fixed command and operator-approved adapter."""
    exe = Path(f"/proc/{pid}/exe")
    service.trusted(_PYTHON.parent)
    target = _PYTHON.resolve(strict=True)
    service.trusted(target, False)
    service.trusted(_LAUNCH, False)
    if (
        not os.path.samefile(exe, target)
        or routing.digest(target.read_bytes()) != policy.interpreter
        or routing.digest(_LAUNCH.read_bytes()) != policy.adapter
        or Path(f"/proc/{pid}/cmdline").read_bytes()
        != b"\0".join(map(os.fsencode, _ARGS)) + b"\0"
    ):
        raise PermissionError("unapproved launcher image")
    verify_environment(
        _PYTHON.parent.parent, policy.launcher_environment, deadline_ns=deadline_ns
    )


def verify_environment(
    root: Path, expected: str, *, deadline_ns: int | None = None
) -> None:
    """Require a sealed launcher environment, including site and startup files."""
    service.trusted(root)
    guardian_seal.runtime_mount(root, Path("/proc/self/mountinfo").read_text())
    if (
        not re.fullmatch("[a-f0-9]{64}", expected)
        or guardian_seal.measure(root, deadline_ns=deadline_ns) != expected
    ):
        raise PermissionError("unapproved launcher environment")


@dataclass(frozen=True)
class VerifierPeer:
    """Borrow the separately spawned verifier identity for one admission."""

    verifier: Verifier
    owner: Launcher
    uid: int

    def authenticate(
        self, offer: routing.Offer, control: int, proof: int, pids: int
    ) -> int:
        channel = self.verifier.channel
        if (
            self.uid <= 0
            or self.uid in (control, proof)
            or channel.family != socket.AF_UNIX
            or channel.type != socket.SOCK_SEQPACKET
            or (self.owner.task, self.owner.generation, self.owner.worker)
            != (offer.task, offer.claim_gen, offer.worker)
        ):
            raise PermissionError("unbound native verifier")
        pid, fd = service.peer_fd(channel, self.uid)
        try:
            self.owner.check(pid, fd)
            proc = Path(f"/proc/{pid}")
            claim = linux_guardian.Claim(
                offer.task, offer.claim_gen, 4, 6 << 30, pids, 680
            )
            guardian_isolation.require_leaf(proc, control, claim)
            guardian_isolation.require_process(proc, self.uid, service.RUNTIME)
            self.owner.check(pid, fd)
            return self.uid
        finally:
            os.close(fd)


@dataclass(frozen=True)
class Admission:
    """Trusted lease and sealed snapshot inputs, never path or argv from the peer."""

    config: Path
    offer: routing.Offer
    policy: Approval
    launcher: Launcher
    control_uid: int
    scratch: Path
    snapshot: str
    started_ns: int
    verifier: VerifierPeer | None = None

    @contextmanager
    def bind(self, conn: socket.socket) -> Generator[Renewal]:
        """Before VT serve, peek the request and publish. Refresh outside the reaper."""
        request = self.policy.request(self.offer, self.scratch)
        digest = routing.digest(request)
        if (
            (self.launcher.task, self.launcher.generation, self.launcher.worker)
            != (self.offer.task, self.offer.claim_gen, self.offer.worker)
            or self.control_uid <= 0
            or self.scratch.stat().st_uid != self.control_uid
            or conn.type != socket.SOCK_SEQPACKET
            or conn.family != socket.AF_UNIX
            or not 0 < self.started_ns <= time.monotonic_ns()
        ):
            raise ValueError("invalid admission")
        pid, fd = service.peer_fd(conn, self.control_uid)
        try:
            self.launcher.check(pid, fd)
            packet = conn.recv(65, socket.MSG_PEEK | socket.MSG_DONTWAIT)
            if packet != digest.encode():
                raise ValueError("wrong proof request")
            service.verify_input(service.SLOT / "input/request", packet)
            item = service.Permit(
                self.offer.task,
                self.offer.claim_gen,
                self.launcher.boot,
                pid,
                self.launcher.ticks,
                digest,
                0,
                self.policy.runtime,
                self.snapshot,
            )
            state, initial = lease_guard.request_deadline(self.config, self.offer)
            if state != "active":
                raise lease_guard.LeaseLost("inactive initial guardian lease")
            initial = min(initial, self.started_ns + EXECUTION_NS)
            provisional = replace(item, deadline_ns=initial)
            provisional.check(pid, self.launcher.ticks, packet, self.launcher.boot)
            service.verify_seal(provisional)
            if time.monotonic_ns() >= initial:
                raise lease_guard.LeaseLost("guardian lease elapsed during seal check")
            stopped = False

            def advance(retired: bool) -> service.Permit:
                nonlocal item, stopped
                stopped = True
                state, deadline = lease_guard.request_deadline(self.config, self.offer)
                budget = TOTAL_NS if retired else EXECUTION_NS
                deadline = min(deadline, self.started_ns + budget)
                if state != "active" or (
                    item.deadline_ns and time.monotonic_ns() >= item.deadline_ns
                ):
                    raise lease_guard.LeaseLost("inactive guardian lease")
                previous = item.deadline_ns or initial
                verify_launch_image(
                    pid, self.policy, deadline_ns=min(previous, deadline)
                )
                self.launcher.check(pid, fd)
                current = replace(item, deadline_ns=deadline)
                current.check(pid, self.launcher.ticks, packet, self.launcher.boot)
                if item.deadline_ns and time.monotonic_ns() >= previous:
                    raise lease_guard.LeaseLost("expired during launcher scan")
                if not item.deadline_ns and time.monotonic_ns() >= initial:
                    raise lease_guard.LeaseLost("initial guardian lease elapsed")
                if deadline > item.deadline_ns:
                    service.publish_authorized(current, renew=bool(item.deadline_ns))
                    item = current
                elif deadline < item.deadline_ns:
                    raise lease_guard.LeaseLost("regressed guardian deadline")
                stopped = False
                return item

            def invalidate() -> None:
                nonlocal stopped
                stopped = True
                if item.deadline_ns:
                    service.revoke_authorized(item)

            def refresh(*, retired: bool = False) -> service.Permit:
                if stopped:
                    raise lease_guard.LeaseLost("closed admission")
                try:
                    return advance(retired)
                except BaseException:
                    invalidate()
                    raise

            refresh()
            try:
                yield refresh
            except BaseException:
                if not stopped:
                    invalidate()
                raise
        finally:
            stopped = True
            os.close(fd)

    def serve_bound(
        self,
        conn: socket.socket,
        uid: int,
        gid: int,
        pids: int,
        renewals: Callable[[Callable[[], service.Permit]], AbstractContextManager[None]]
        | None,
    ) -> int:
        """Run VT on the same authenticated socket under the controller's lease loop."""

        class FailedExit(Exception):
            pass

        status = -1
        try:
            with self.bind(conn) as refresh:
                if renewals is None:
                    from .guardian_entry import supervise_isolated

                    return supervise_isolated(conn, self, refresh)
                with renewals(refresh):
                    status = service.serve(conn, self.control_uid, uid, gid, pids)
                if status != 0:
                    raise FailedExit
                # A renewal loop may have observed loss as the child exited.
                refresh()
                return status
        except FailedExit:
            return status


def serve_controller(
    admission: Admission,
    release_launcher: Callable[[], None],
    renewals: Callable[[Callable[[], service.Permit]], AbstractContextManager[None]]
    | None = None,
) -> None:
    """One trusted, pre-pinned claim. VT owns preflight, socket and supervision."""

    def bound(conn: socket.socket, control: int, uid: int, gid: int, pids: int) -> int:
        if control != admission.control_uid:
            raise PermissionError("different enrolled controller")
        ready, _, _ = select.select([conn], [], [], 3)
        if not ready:
            raise TimeoutError("missing launcher request")
        return admission.serve_bound(conn, uid, gid, pids, renewals)

    def ready(control: int) -> None:
        launcher = admission.launcher
        offer = admission.offer
        if control != admission.control_uid or (
            launcher.task,
            launcher.generation,
            launcher.worker,
        ) != (offer.task, offer.claim_gen, offer.worker):
            raise PermissionError("unmatched launcher authority")
        admission.policy.request(offer, admission.scratch)
        state, until = lease_guard.request_deadline(admission.config, offer)
        now = time.monotonic_ns()
        if state != "active" or not 0 < admission.started_ns <= now < min(
            until, admission.started_ns + EXECUTION_NS
        ):
            raise lease_guard.LeaseLost("expired before launcher release")
        launcher.check(launcher.pid, launcher.fd)
        limit = min(until, admission.started_ns + EXECUTION_NS)
        verify_launch_image(launcher.pid, admission.policy, deadline_ns=limit)
        launcher.check(launcher.pid, launcher.fd)
        state, renewed = lease_guard.request_deadline(admission.config, offer)
        if state != "active" or time.monotonic_ns() >= min(renewed, limit):
            raise lease_guard.LeaseLost("lease lost during prelaunch verification")
        release_launcher()

    service.service(bound, ready=ready)
