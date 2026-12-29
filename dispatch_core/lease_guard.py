# SPDX-License-Identifier: BSD-3-Clause
"""Per-child monotonic lease guard delivered by a private inherited pipe."""

from __future__ import annotations

import fcntl
import json
import os
import stat
import struct
import time
from pathlib import Path

from . import routing
from .fields import fields, pairs

_MARGIN = 1_000_000_000


class LeaseLost(RuntimeError):
    """The exact claim can no longer be safely allowed to run."""


def deadline_from_verified(evidence: bytes, started: int) -> int:
    """Compute a conservative deadline only for a verified lease_status response."""
    if len(evidence) <= 36:
        raise ValueError("invalid lease evidence")
    packet_size = struct.unpack("!I", evidence[:4])[0]
    if (
        not 0 < packet_size <= routing.MAX_OFFER_PACKET
        or len(evidence) <= 4 + packet_size + 32
    ):
        raise ValueError("invalid lease evidence")
    body = evidence[4 + packet_size + 32 :]
    value = fields(json.loads(body, object_pairs_hook=pairs), {"state", "remaining_ns"})
    remaining = value["remaining_ns"]
    if (
        value["state"] != "active"
        or type(remaining) is not int
        or not 0 < remaining <= routing.LEASE_NS
    ):
        raise ValueError("lease not active")
    deadline = started + remaining - _MARGIN
    if deadline <= time.monotonic_ns():
        raise ValueError("lease too close to expiry")
    return deadline


def request_deadline(config: Path, offer: routing.Offer) -> tuple[str, int]:
    """Obtain status from the authenticated transport, subtracting round-trip time."""
    started = time.monotonic_ns()
    state, evidence = routing.lease_status(config, offer)
    return (
        state,
        deadline_from_verified(evidence, started) if state == "active" else 0,
    )


def publish(fd: int, deadline: int) -> None:
    """Write one small atomic frame; a full pipe fails closed."""
    if not 0 <= deadline < 2**64 or os.write(fd, struct.pack("!Q", deadline)) != 8:
        raise LeaseLost("lease channel failed")


class Guard:
    """Read authenticated supervisor deadlines without a child heartbeat thread."""

    def __init__(self, fd: int) -> None:
        info = os.fstat(fd)
        if (
            not stat.S_ISFIFO(info.st_mode)
            or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
        ):
            raise ValueError("lease channel must be a readable pipe")
        os.set_blocking(fd, False)
        self.fd = fd
        self.deadline = 0

    def current(self) -> None:
        """Pure monotonic guard, suitable inside the worker finish transaction."""
        if not self.deadline or time.monotonic_ns() >= self.deadline:
            raise LeaseLost("lease deadline elapsed")

    def check(self) -> None:
        """Drain frames and fail closed on expiry, bad data or writer loss."""
        if self.deadline:
            self.current()
        while True:
            try:
                raw = os.read(self.fd, 8)
            except BlockingIOError:
                break
            if len(raw) != 8:
                raise LeaseLost("lease channel closed or invalid")
            value = struct.unpack("!Q", raw)[0]
            now = time.monotonic_ns()
            if value <= now or value > now + routing.LEASE_NS:
                raise LeaseLost("lease was cancelled or expired")
            self.deadline = value
        self.current()
