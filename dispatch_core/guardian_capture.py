# SPDX-License-Identifier: BSD-3-Clause
"""In-process authority boundary for the separately isolated native verifier."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from socket import socket
from typing import Protocol

from verified_tooling.git_support import guardian_native
from verified_tooling.process import guardian_service as service
from verified_tooling.process.guardian_build import Target

from . import guardian_review

# Reviewed Isabelle2026 096842708b28 preflight, never selected by the job.
MANDATORY = (
    "bad_style_command",
    "counter_example_finder",
    "global_attribute_on_unnamed_lemma",
    "proof_finder",
    "simplifier_isar_initial_method",
    "smt_oracle",
    "unfinished_proof",
)


@dataclass(frozen=True)
class NativeResult:
    graph: bytes
    dependency_exit: int
    targets: tuple[tuple[str, bytes], ...]


class Verifier(Protocol):
    """Trusted controller object only. No deserialization or job-facing endpoint."""

    @property
    def channel(self) -> socket: ...
    def arm(self, log: Path, setup: Callable[[str], None]) -> None: ...
    def result(self) -> NativeResult: ...
    def read_build_uuid(self, database: Path, name: str) -> str: ...


class Capture:
    def __init__(
        self,
        permit: service.Permit,
        verifier: Verifier,
        authenticate: Callable[[], None],
    ):
        self.permit = permit
        self.scope = guardian_review.authority_for(permit)
        self.verifier = verifier
        self.authenticate = authenticate
        self.authenticate()
        parent = service.STATE / "native"
        service.trusted(parent)
        log = parent / f"{permit.task}-{permit.generation}"
        log.mkdir(mode=0o700)
        self.targets = {
            row.name: Target(permit, row.name, log) for row in self.scope.sessions
        }
        self.closed = False
        verifier.arm(log, self.session_setup)

    def session_setup(self, name: str) -> None:
        if self.closed or name not in self.targets:
            self.closed = True
            raise ValueError("unexpected native setup")
        try:
            self.authenticate()
            self.targets[name].session_setup(name)
        except BaseException:
            self.closed = True
            raise

    def publish(self, permit: service.Permit) -> None:
        if self.closed:
            raise ValueError("native capture already closed")
        self.closed = True
        if (
            replace(self.permit, deadline_ns=permit.deadline_ns) != permit
            or permit.deadline_ns < self.permit.deadline_ns
            or guardian_review.authority_for(permit) != self.scope
        ):
            raise ValueError("changed capture authority")
        retirement = service.retired_execution(permit)
        self.authenticate()
        result = self.verifier.result()
        frames = tuple(
            target.finish(
                build_uuid=uuid,
                read_build_uuid=self.verifier.read_build_uuid,
                kernel_capture=packet,
            )
            for target, (uuid, packet) in zip(
                self.targets.values(), result.targets, strict=True
            )
        )
        capture = guardian_native.collect(
            self.scope,
            graph=result.graph,
            dependency_exit=result.dependency_exit,
            retirement=retirement,
            mandatory=MANDATORY,
            frames=frames,
        )
        self.authenticate()
        if service.retired_execution(permit) != retirement:
            raise ValueError("changed native retirement")
        guardian_review.publish_native(
            permit, capture.observation, capture.dependencies, iter(capture.sessions)
        )
