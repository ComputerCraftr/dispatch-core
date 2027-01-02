# SPDX-License-Identifier: BSD-3-Clause
"""Disposable verifier checks without launching a JVM or writing a real cgroup."""

import json
import os
import stat
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from dispatch_core import guardian_isolation as isolation
from verified_tooling.process import guardian_service as service
from verified_tooling.process.linux_guardian import Claim
from verified_tooling.process.role_accounts import Account, Role


class IsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(service, "trusted"))
        self.enterContext(patch.object(service, "STATE", self.root))
        self.enterContext(patch.object(service, "SLOT", self.root))
        self.enterContext(patch.object(service, "RUNTIME", self.root / "image"))
        self.enterContext(patch.object(service, "BOOT", self.root / "boot"))
        service.BOOT.write_text("boot")

    def test_fixed_verifier_mounts_exclude_proof_work_and_broker(self) -> None:
        workspace = self.root / "verifier"
        workspace.mkdir(mode=0o700)
        endpoint = self.root / "observer"
        self.enterContext(patch.object(service, "SOCKET", self.root / "request"))

        def metadata(path: Path) -> os.stat_result:
            original = path.stat(follow_symlinks=False)
            if path != endpoint:
                return original
            fields = list(original)
            fields[stat.ST_MODE] = stat.S_IFSOCK | 0o660
            fields[stat.ST_UID] = 0
            fields[stat.ST_GID] = os.getuid()
            return os.stat_result(fields)

        endpoint.touch()
        self.enterContext(patch.object(Path, "lstat", metadata))
        verify = self.enterContext(patch.object(Account, "verify", autospec=True))
        args = isolation.verifier_command(os.getuid())
        verify.assert_called_once_with(Account(Role.VERIFIER, os.getuid(), os.getuid()))
        verify.side_effect = ValueError("wrong identity")
        with self.assertRaisesRegex(ValueError, "wrong identity"):
            isolation.verifier_command(os.getuid())
        verify.side_effect = None
        self.assertEqual(
            args[-5:], ("--ro-bind", str(endpoint), "/observer", "--", "/bin/verifier")
        )
        self.assertEqual(args[args.index("--bind") + 1], str(workspace))
        self.assertNotIn(str(self.root / "work"), args)
        self.assertNotIn(str(service.SOCKET), args)
        self.assertIn("--clearenv", args)
        self.assertIn("--unshare-net", args)
        (workspace / "old").touch()
        with self.assertRaises(PermissionError):
            isolation.verifier_command(os.getuid())

    def test_credentials_and_environment_must_be_minimal(self) -> None:
        proc = self.root
        status = "Uid: 17 17 17 17\nGid: 17 17 17 17\nGroups:\nNoNewPrivs: 1\nCapEff: 0\nCapPrm: 0\nCapInh: 0\nCapAmb: 0\n"
        env = b"TMPDIR=/work\0HOME=/nonexistent\0PATH=/usr/bin:/bin\0"
        (proc / "status").write_text(status)
        (proc / "environ").write_bytes(env)
        with patch.object(
            os.path, "samefile", side_effect=[True, True, False, False, False, False]
        ):
            isolation.require_process(proc, 17, service.RUNTIME)
        (proc / "status").write_text(status.replace("Gid: 17", "Gid: 0"))
        with self.assertRaises(PermissionError):
            isolation.require_process(proc, 17, service.RUNTIME)
        (proc / "status").write_text(status)
        (proc / "environ").write_bytes(env + b"BROKER_KEY=canary\0")
        with self.assertRaises(PermissionError):
            isolation.require_process(proc, 17, service.RUNTIME)
        (proc / "environ").write_bytes(env)
        (proc / "status").write_text(status.replace("Groups:", "Groups: 17"))
        with self.assertRaises(PermissionError):
            isolation.require_process(proc, 17, service.RUNTIME)

    def test_resource_leaf_and_generation_must_match(self) -> None:
        claim = Claim("a" * 64, 3, 4, 6 << 30, 64, 680)
        leaf = self.root / "leaf"
        leaf.mkdir()
        (self.root / "fences").mkdir()
        fence = self.root / "fences" / (claim.name() + ".fence")
        info = leaf.stat()
        data = dict(
            device=info.st_dev, inode=info.st_ino, boot="boot", claim=asdict(claim)
        )
        fence.write_text(json.dumps(data))
        (self.root / "cgroup").write_text(f"0::/dispatch-10/jobs/{claim.name()}\n")
        caps = {
            "cpu.max": "400000 100000",
            "memory.max": str(6 << 30),
            "memory.swap.max": "0",
            "pids.max": "64",
        }
        for name, value in caps.items():
            (leaf / name).write_text(value)
        with patch.object(isolation, "Path", return_value=leaf):
            isolation.require_leaf(self.root, 10, claim)
            for name, value in caps.items():
                (leaf / name).write_text("1")
                with self.assertRaises(PermissionError):
                    isolation.require_leaf(self.root, 10, claim)
                (leaf / name).write_text(value)
            data["inode"] = 0
            fence.write_text(json.dumps(data))
            with self.assertRaises(PermissionError):
                isolation.require_leaf(self.root, 10, claim)
