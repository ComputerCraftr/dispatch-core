# SPDX-License-Identifier: BSD-3-Clause
"""Single-use controller endpoint for the in-leaf verifier. No listener or launcher."""

from __future__ import annotations

import array
import json
import os
import re
import select
import socket
import struct
import sys
import time
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, replace

from verified_tooling.process import guardian_service as service

from .fields import fields, pairs
from .routing import digest, encode

_LIMIT = 128 << 10


@dataclass(frozen=True)
class NativeResult:
    graph: bytes
    dependency_exit: int
    targets: tuple[tuple[str, bytes], ...]


def _option(name: str) -> int:
    value: object = getattr(socket, name, None)
    if not isinstance(value, int) or sys.platform != "linux":
        raise PermissionError("Linux credential socket required")
    return value


def _receive(
    conn: socket.socket, cleanup: ExitStack, count: int
) -> tuple[bytes, list[int]]:
    # Reserve room for credentials and one descriptor. Even truncated
    # ancillary data can install descriptors in the receiving process.
    room = socket.CMSG_SPACE(12) + socket.CMSG_SPACE(4)
    credentials_kind = _option("SCM_CREDENTIALS")
    raw, records, flags, _ = conn.recvmsg(_LIMIT, room, _option("MSG_CMSG_CLOEXEC"))
    descriptors: list[int] = []
    credentials: list[bytes] = []
    for level, kind, data in records:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            fds = array.array("i")
            fds.frombytes(data[: len(data) - len(data) % fds.itemsize])
            for fd in fds:
                cleanup.callback(os.close, fd)
                descriptors.append(fd)
        elif level == socket.SOL_SOCKET and kind == credentials_kind:
            credentials.append(data)
    if (
        not raw
        or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        or len(descriptors) != count
        or len(records) != 1 + count
        or credentials != [struct.pack("3i", *service.peer_credentials(conn))]
    ):
        raise PermissionError("invalid native sender or ancillary data")
    return raw, descriptors


class Verifier:
    """Drive callbacks synchronously from the controller's renewal loop."""

    def __init__(
        self,
        register: Callable[[tuple[str, ...]], None],
        connected: Callable[[], socket.socket | None],
    ) -> None:
        self.register = register
        self.connected = connected
        self._channel: socket.socket | None = None
        self._setup: Callable[[str], None] | None = None
        self._seal: Callable[[], None] | None = None
        self._binding = ""
        self._result: NativeResult | None = None
        self._databases: dict[str, tuple[int, str]] = {}
        self._names: tuple[str, ...] = ()
        self._started: set[str] = set()
        self._done = False
        self._permit: service.Permit | None = None
        self._check: Callable[[], int] | None = None

    @property
    def channel(self) -> socket.socket:
        if self._channel is None:
            raise PermissionError("missing native connection")
        return self._channel

    def arm(
        self,
        command: tuple[str, ...],
        setup: Callable[[str], None],
        seal: Callable[[], None],
        names: tuple[str, ...],
        authenticate: Callable[[], int],
    ) -> None:
        if (
            self._setup is not None
            or not names
            or len(names) > 64
            or len(set(names)) != len(names)
        ):
            raise ValueError("invalid native enrollment")
        self._setup, self._seal, self._names, self._check = (
            setup,
            seal,
            names,
            authenticate,
        )
        self.register(command)

    def _current(self) -> service.Permit:
        if self._check is None or self._permit is None:
            raise PermissionError("unarmed verifier")
        self._check()
        item = service.permit()
        if item != self._permit:
            raise PermissionError("lost native authority")
        left = item.deadline_ns - time.monotonic_ns()
        if left <= 0:
            raise TimeoutError("native lease elapsed")
        self.channel.settimeout(left / 1e9)
        return item

    def _send(self, kind: str, value: object, fd: int | None = None) -> None:
        self._current()
        raw = encode([self._binding, kind, value])
        rights = (
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))]
            if fd is not None
            else []
        )
        if self.channel.sendmsg([raw], rights) != len(raw):
            raise OSError("short native response")

    def _read(
        self, kind: str, stack: ExitStack, *, database: bool = False
    ) -> tuple[dict[str, object], list[int]]:
        self._current()
        raw, descriptors = _receive(self.channel, stack, int(database))
        item = fields(
            json.loads(raw, object_pairs_hook=pairs), {"binding", "kind", "body"}
        )
        if (
            item["binding"] != self._binding
            or item["kind"] != kind
            or encode(item) != raw
        ):
            raise ValueError("unexpected native generation or phase")
        self._current()
        return item, descriptors

    def poll(self, permit: service.Permit) -> None:
        if self._done:
            return
        try:
            self._advance(permit)
        except BaseException:
            self._done = True
            raise

    def _advance(self, permit: service.Permit) -> None:
        if self._permit is not None and (
            replace(self._permit, deadline_ns=permit.deadline_ns) != permit
            or permit.deadline_ns < self._permit.deadline_ns
        ):
            raise PermissionError("changed native admission")
        self._permit = permit
        if self._channel is None:
            self._channel = self.connected()
            if self._channel is None:
                return
            self._current()
            self.channel.setsockopt(socket.SOL_SOCKET, _option("SO_PASSCRED"), 1)
            self._binding = digest(service.running_execution(permit) + os.urandom(32))
            self._send("begin", permit.request)
            return
        if not select.select([self.channel], [], [], 0)[0]:
            return
        with ExitStack() as stack:
            if len(self._started) < len(self._names):
                item, _ = self._read("setup", stack)
                name = item["body"]
                if (
                    not isinstance(name, str)
                    or name not in self._names
                    or name in self._started
                    or self._setup is None
                ):
                    raise ValueError("unexpected setup")
                self._setup(name)
                self._started.add(name)
                self._send("started", name)
                return
            self._finish(stack)

    def _finish(self, stack: ExitStack) -> None:
        item, _ = self._read("graph", stack)
        graph_row = fields(item["body"], {"graph", "exit"})
        graph = graph_row["graph"]
        status = graph_row["exit"]
        if type(status) is not int or status != 0:
            raise ValueError("failed native dependency inspection")
        if not isinstance(graph, str) or not graph or self._seal is None:
            raise ValueError("missing native graph")
        targets: list[tuple[str, bytes]] = []
        for name in self._names:
            item, fds = self._read("target", stack, database=True)
            row = fields(item["body"], {"name", "uuid", "packet", "sha256"})
            if (
                row["name"] != name
                or not isinstance(row["packet"], str)
                or not isinstance(row["uuid"], str)
                or not isinstance(row["sha256"], str)
                or not re.fullmatch("[a-f0-9]{64}", row["sha256"])
            ):
                raise ValueError("unbound native target")
            self._databases[name] = fds[0], row["sha256"]
            stack.callback(self._databases.clear)
            targets.append((row["uuid"], row["packet"].encode()))
        self._result = NativeResult(graph.encode(), status, tuple(targets))
        try:
            self._seal()
            self._send("sealed", "")
        finally:
            self._databases.clear()
            self._result = None
        self._done = True

    def database(self, name: str) -> tuple[int, str]:
        return self._databases[name]

    def result(self) -> NativeResult:
        if self._result is None:
            raise ValueError("no live verifier result")
        return self._result

    def read_build_uuid(self, database: int, name: str) -> str:
        if name not in self._databases:
            raise ValueError("unexpected database")
        challenge = os.urandom(32).hex()
        self._send("read", [name, challenge], database)
        with ExitStack() as stack:
            item, _ = self._read("uuid", stack)
            row = fields(item["body"], {"name", "uuid", "challenge"})
            if (
                row["name"] != name
                or row["challenge"] != challenge
                or not isinstance(row["uuid"], str)
            ):
                raise ValueError("unexpected UUID reply")
            return row["uuid"]
