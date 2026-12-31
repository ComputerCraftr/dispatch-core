# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the local Linux verifier channel with no JVM, proof, or service."""

from __future__ import annotations

import json
import os
import socket
import struct
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from dispatch_core import guardian_channel, routing
from verified_tooling.process import guardian_service as service


@unittest.skipUnless(sys.platform == "linux", "Linux ancillary credentials")
class ChannelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.peer = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        self.addCleanup(self.server.close)
        self.addCleanup(self.peer.close)
        self.peer.settimeout(3)
        self.permit = service.Permit(
            "a" * 64,
            1,
            "boot",
            123,
            456,
            "b" * 64,
            time.monotonic_ns() + 5_000_000_000,
            "c" * 64,
            "d" * 64,
        )
        self.enterContext(patch.object(service, "permit", return_value=self.permit))
        self.enterContext(
            patch.object(
                service, "running_execution", return_value=b"fenced-generation"
            )
        )
        self.register = Mock()
        self.setup_event = Mock()
        self.seal = Mock()
        self.verifier = guardian_channel.Verifier(self.register, lambda: self.server)
        self.verifier.arm(("fixed",), self.setup_event, self.seal, ("One",), os.getuid)
        self.verifier.poll(self.permit)
        self.binding, kind, request = json.loads(self.peer.recv(4096))
        self.assertEqual((kind, request), ("begin", self.permit.request))

    def send(self, kind: str, body: object, *fds: int) -> None:
        data = routing.encode(dict(kind=kind, body=body, binding=self.binding))
        ancillary = (
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack(f"{len(fds)}i", *fds))]
            if fds
            else []
        )
        self.assertEqual(self.peer.sendmsg([data], ancillary), len(data))

    def started(self) -> None:
        self.send("setup", "One")
        self.verifier.poll(self.permit)
        self.setup_event.assert_called_once_with("One")
        self.assertEqual(
            json.loads(self.peer.recv(4096)), [self.binding, "started", "One"]
        )

    def test_stale_binding_and_generation(self) -> None:
        self.binding = "0" * 64
        self.send("setup", "One")
        with self.assertRaises(ValueError):
            self.verifier.poll(self.permit)
        self.setup_event.assert_not_called()

    def test_changed_permit(self) -> None:
        with self.assertRaises(PermissionError):
            self.verifier.poll(replace(self.permit, generation=2))

    def test_extra_rights_are_closed_on_rejection(self) -> None:
        with tempfile.TemporaryFile() as db:
            before = len(os.listdir("/proc/self/fd"))
            self.send("setup", "One", db.fileno(), db.fileno())
            with self.assertRaises(PermissionError):
                self.verifier.poll(self.permit)
            self.assertEqual(before, len(os.listdir("/proc/self/fd")))

    def test_wrong_sender_never_triggers_setup(self) -> None:
        self.send("setup", "One")
        with (
            patch.object(service, "peer_credentials", return_value=(1, 0, 0)),
            self.assertRaises(PermissionError),
        ):
            self.verifier.poll(self.permit)
        self.setup_event.assert_not_called()

    def test_bad_dependency_exit(self) -> None:
        self.started()
        self.send("graph", {"graph": "[]", "exit": 1})
        with self.assertRaises(ValueError):
            self.verifier.poll(self.permit)
        self.seal.assert_not_called()

    def test_protected_copy_challenge_and_descriptor_lifetime(self) -> None:
        self.started()
        with (
            tempfile.TemporaryDirectory() as folder,
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            path = Path(folder) / "copy.db"
            path.write_bytes(b"database")
            with path.open("rb") as db:
                self.send("graph", {"graph": "[]", "exit": 0})
                self.send(
                    "target",
                    dict(
                        name="One",
                        uuid="id",
                        packet="[]",
                        sha256=routing.digest(b"database"),
                    ),
                    db.fileno(),
                )
                borrowed: list[int] = []

                def seal() -> None:
                    fd, sha = self.verifier.database("One")
                    borrowed.append(fd)
                    self.assertFalse(os.get_inheritable(fd))
                    self.assertEqual(routing.digest(os.pread(fd, 16, 0)), sha)
                    self.assertEqual(self.verifier.result().targets, (("id", b"[]"),))
                    self.assertEqual(
                        self.verifier.read_build_uuid(db.fileno(), "One"), "id"
                    )

                self.seal.side_effect = seal
                task = pool.submit(self.verifier.poll, self.permit)
                raw, rights, _, _ = self.peer.recvmsg(4096, socket.CMSG_SPACE(4))
                fd = struct.unpack("i", rights[0][2])[0]
                with os.fdopen(fd, "rb") as received:
                    self.assertEqual(received.read(), b"database")
                binding, kind, (name, challenge) = json.loads(raw)
                self.assertEqual((binding, kind, name), (self.binding, "read", "One"))
                self.send("uuid", dict(name=name, uuid="id", challenge=challenge))
                task.result(timeout=4)
                self.assertEqual(
                    json.loads(self.peer.recv(4096)), [self.binding, "sealed", ""]
                )
                with self.assertRaises(OSError):
                    os.fstat(borrowed[0])

    def test_prequeued_uuid_cannot_authorize_private_copy(self) -> None:
        self.started()
        with tempfile.TemporaryFile() as db:
            self.send("graph", {"graph": "[]", "exit": 0})
            self.send(
                "target",
                dict(name="One", uuid="id", packet="[]", sha256="a" * 64),
                db.fileno(),
            )
            self.send("uuid", dict(name="One", uuid="id", challenge="stale"))
            self.seal.side_effect = lambda: self.verifier.read_build_uuid(
                db.fileno(), "One"
            )
            with self.assertRaisesRegex(ValueError, "unexpected UUID reply"):
                self.verifier.poll(self.permit)
            with self.assertRaises(KeyError):
                self.verifier.database("One")
