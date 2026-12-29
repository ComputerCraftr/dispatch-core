# SPDX-License-Identifier: BSD-3-Clause
"""Bind caller-validated opaque execution evidence to one immutable ticket."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from . import claim, coordinator


@dataclass(frozen=True)
class Task:
    job: str
    platform: str
    arch: str
    memory: int
    spec: bytes = b""

    cpu: int = 1
    disk: int = 1
    timeout: int = 30

    def request(
        self, *, wait_seconds: int, resources: tuple[str, ...]
    ) -> dict[str, object]:
        if (
            not resources
            or not all(resources)
            or any(
                type(n) is not int or n <= 0
                for n in (wait_seconds, self.cpu, self.memory, self.disk, self.timeout)
            )
        ):
            raise ValueError("invalid bounds")
        return {
            "cpu_units": self.cpu,
            "memory_bytes": self.memory,
            "disk_bytes": self.disk,
            "timeout_seconds": self.timeout,
            "wait_seconds": wait_seconds,
            "resources": list(resources),
        }

    @property
    def key(self) -> str:
        if (
            not all(v.strip() for v in (self.job, self.platform, self.arch))
            or type(self.memory) is not int
            or self.memory <= 0
            or len(self.spec) > 65536
        ):
            raise ValueError("invalid task")
        return hashlib.sha256(
            json.dumps(
                asdict(self) | {"spec": self.spec.hex()}, sort_keys=True
            ).encode()
        ).hexdigest()


@dataclass(frozen=True)
class Execution:
    task: str
    generation: str
    digest: str
    success: bool


Ticket = coordinator.Ticket[Task]


class Queue(coordinator.Coordinator[Task]):
    def __init__(self, root: Path, tasks: tuple[Task, ...]):
        super().__init__(root, tasks, claim, lambda task: (task.platform, task.arch))

    def ingest(
        self,
        ticket: Ticket,
        packet: bytes,
        *,
        authenticate: Callable[[Task, str, bytes], Execution],
        claimant_parent: int | None = None,
    ) -> None:
        if type(packet) is not bytes or not 0 < len(packet) <= 1048576:
            raise ValueError("invalid payload")
        result = authenticate(ticket.task, ticket.generation, packet)
        if (
            result.task != ticket.task.key
            or result.generation != ticket.generation
            or result.digest != hashlib.sha256(packet).hexdigest()
            or type(result.success) is not bool
        ):
            raise ValueError("mismatched execution")
        self._record(
            ticket,
            "qualified" if result.success else "failed",
            packet,
            claimant_parent=claimant_parent,
        )
