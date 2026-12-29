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

from verified_tooling.process import guardian_seal, linux_guardian
from verified_tooling.process import guardian_service as service

from . import lease_guard, routing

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

    def request(self, offer: routing.Offer, scratch: Path) -> bytes:
        data = json.loads(offer.parameters)
        if (
            self.role not in ("nc-y1", "nc-comma")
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


def verify_launch_image(pid: int, policy: Approval) -> None:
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
    verify_environment(_PYTHON.parent.parent, policy.launcher_environment)


def verify_environment(root: Path, expected: str) -> None:
    """Require a sealed launcher environment, including site and startup files."""
    service.trusted(root)
    guardian_seal.runtime_mount(root, Path("/proc/self/mountinfo").read_text())
    if (
        not re.fullmatch("[a-f0-9]{64}", expected)
        or guardian_seal.measure(root) != expected
    ):
        raise PermissionError("unapproved launcher environment")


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

    @contextmanager
    def bind(self, conn: socket.socket) -> Generator[Callable[[], service.Permit]]:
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
            initial = min(initial, self.started_ns + 680_000_000_000)
            replace(item, deadline_ns=initial).check(
                pid, self.launcher.ticks, packet, self.launcher.boot
            )
            service.verify_seal(item)
            if time.monotonic_ns() >= initial:
                raise lease_guard.LeaseLost("guardian lease elapsed during seal check")
            stopped = False

            def refresh() -> service.Permit:
                nonlocal item, stopped
                if stopped:
                    raise lease_guard.LeaseLost("closed admission")
                stopped = True
                state, deadline = lease_guard.request_deadline(self.config, self.offer)
                deadline = min(deadline, self.started_ns + 680_000_000_000)
                if state != "active" or (
                    item.deadline_ns and time.monotonic_ns() >= item.deadline_ns
                ):
                    raise lease_guard.LeaseLost("inactive guardian lease")
                verify_launch_image(pid, self.policy)
                self.launcher.check(pid, fd)
                current = replace(item, deadline_ns=deadline)
                current.check(pid, self.launcher.ticks, packet, self.launcher.boot)
                if not item.deadline_ns and time.monotonic_ns() >= initial:
                    raise lease_guard.LeaseLost("initial guardian lease elapsed")
                if deadline > item.deadline_ns:
                    service.publish_authorized(current, renew=bool(item.deadline_ns))
                    item = current
                elif deadline < item.deadline_ns:
                    raise lease_guard.LeaseLost("regressed guardian deadline")
                stopped = False
                return item

            refresh()
            yield refresh
        finally:
            stopped = True
            os.close(fd)

    def serve_bound(
        self,
        conn: socket.socket,
        uid: int,
        gid: int,
        pids: int,
        renewals: Callable[
            [Callable[[], service.Permit]], AbstractContextManager[None]
        ],
    ) -> int:
        """Run VT on the same authenticated socket under the controller's lease loop."""
        with self.bind(conn) as refresh, renewals(refresh):
            return service.serve(conn, self.control_uid, uid, gid, pids)
