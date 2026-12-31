# SPDX-License-Identifier: BSD-3-Clause
"""In-process authority boundary for the separately isolated native verifier."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from socket import socket
from typing import Protocol

from verified_tooling.git_support import guardian_native
from verified_tooling.process import guardian_service as service
from verified_tooling.process.guardian_build import Target

from . import guardian_database, guardian_isolation, guardian_review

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
    def arm(
        self,
        command: tuple[str, ...],
        setup: Callable[[str], None],
        seal: Callable[[], None],
    ) -> None: ...
    def database(self, name: str) -> tuple[int, str]: ...
    def result(self) -> NativeResult: ...
    def read_build_uuid(self, database: int, name: str) -> str: ...


class Capture:
    def __init__(
        self,
        permit: service.Permit,
        verifier: Verifier,
        authenticate: Callable[[], int],
        verifier_uid: int,
    ):
        self.permit = permit
        self.scope = guardian_review.authority_for(permit)
        self.verifier = verifier
        self.authenticate = authenticate
        parent = service.SLOT / "native"
        service.trusted(parent)
        log = parent / f"{permit.task}-{permit.generation}"
        log.mkdir(mode=0o700)
        self.targets = {
            row.name: Target(permit, row.name, log) for row in self.scope.sessions
        }
        self.log = log
        self.closed = False
        self.started: set[str] = set()
        self.sealed: (
            tuple[bytes, NativeResult, dict[str, guardian_database.Database]] | None
        ) = None
        self.uid = verifier_uid
        verifier.arm(
            guardian_isolation.verifier_command(verifier_uid),
            self.session_setup,
            self.seal,
        )

    def live(self) -> service.Permit:
        current = service.permit()
        if (
            replace(self.permit, deadline_ns=current.deadline_ns) != current
            or current.deadline_ns < self.permit.deadline_ns
        ):
            raise ValueError("changed live generation")
        current.check(
            current.owner, current.ticks, current.request.encode(), self.permit.boot
        )
        return current

    def session_setup(self, name: str) -> None:
        if self.closed or name not in self.targets:
            self.closed = True
            self.sealed = None
            raise ValueError("unexpected native setup")
        try:
            if self.authenticate() != self.uid:
                raise PermissionError("changed setup identity")
            self.targets[name].session_setup(name)
            self.started.add(name)
        except BaseException:
            self.closed = True
            raise

    def seal(self) -> None:
        """Latch one authenticated result while the verifier is still in the leaf."""
        if self.closed or self.started != self.targets.keys():
            self.closed = True
            self.sealed = None
            raise ValueError("missing fresh setup or duplicate handoff")
        self.closed = True
        uid = self.authenticate()
        if uid != self.uid:
            raise PermissionError("changed verifier identity")
        fence = service.running_execution(self.live())
        result = self.verifier.result()
        databases: dict[str, guardian_database.Database] = {}

        def check() -> None:
            self.live()

        for name in self.targets:
            fd, digest = self.verifier.database(name)
            databases[name] = guardian_database.seal(
                self.log / (name + ".db"),
                name,
                fd,
                digest,
                uid,
                check,
                self.verifier.read_build_uuid,
            )
        if (
            self.authenticate() != uid
            or service.running_execution(self.live()) != fence
        ):
            raise ValueError("changed verifier execution")
        self.sealed = fence, result, databases

    def publish(self, permit: service.Permit) -> None:
        sealed, self.sealed = self.sealed, None
        self.closed = True
        if sealed is None:
            raise ValueError("missing sealed native capture")
        fence, result, databases = sealed
        if (
            replace(self.permit, deadline_ns=permit.deadline_ns) != permit
            or permit.deadline_ns < self.permit.deadline_ns
            or guardian_review.authority_for(permit) != self.scope
        ):
            raise ValueError("changed capture authority")
        retirement = service.retired_execution(permit)
        if retirement != fence:
            raise ValueError("different execution retired")
        frames = tuple(
            target.finish(
                build_uuid=uuid,
                read_build_uuid=databases[name].read_uuid,
                kernel_capture=packet,
            )
            for (name, target), (uuid, packet) in zip(
                self.targets.items(), result.targets, strict=True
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
        if service.retired_execution(permit) != retirement:
            raise ValueError("changed native retirement")
        guardian_review.publish_native(
            permit, capture.observation, capture.dependencies, iter(capture.sessions)
        )
