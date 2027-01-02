# SPDX-License-Identifier: BSD-3-Clause
"""Check the kernel view of a pinned verifier inside the existing VT leaf."""

import json
import os
import stat
from pathlib import Path

from verified_tooling.process import guardian_service as service
from verified_tooling.process.linux_guardian import Claim
from verified_tooling.process.role_accounts import Account, Role


def verifier_command(uid: int) -> tuple[str, ...]:
    """Fixed second sandbox for the pinned in-leaf launcher, never a second job."""
    work = service.SLOT / "verifier"
    endpoint = service.SOCKET.with_name("observer")
    service.trusted(service.SLOT)
    service.trusted(endpoint.parent)
    service.trusted(service.RUNTIME / "bin/verifier", False)
    service.trusted(service.RUNTIME / "bin/java", False)
    directory = work.lstat()
    peer = endpoint.lstat()
    if (
        uid <= 0
        or not stat.S_ISDIR(directory.st_mode)
        or stat.S_IMODE(directory.st_mode) != 0o700
        or directory.st_uid != uid
        or directory.st_dev != service.SLOT.stat().st_dev
        or any(work.iterdir())
        or not stat.S_ISSOCK(peer.st_mode)
        or peer.st_uid != 0
        or peer.st_gid != uid
        or stat.S_IMODE(peer.st_mode) != 0o660
    ):
        raise PermissionError("unapproved verifier workspace or channel")
    Account(Role.VERIFIER, uid, uid).verify()
    args = service.sandbox()
    writable = str(service.SLOT / "work")
    if (
        args.count(writable) != 1
        or args[-2:] != ["--", "/bin/entry"]
        or args.count("--bind") != 1
        or args.count("--clearenv") != 1
    ):
        raise ValueError("unexpected VT sandbox policy")
    args[args.index(writable)] = str(work)
    args[args.index("HOME") + 1] = "/nonexistent"
    args[-2:] = ["--ro-bind", str(endpoint), "/observer", "--", "/bin/verifier"]
    return tuple(args)


def require_process(proc: Path, uid: int, runtime: Path) -> None:
    status = dict(
        row.split(":", 1) for row in (proc / "status").read_text().splitlines()
    )
    if (
        uid <= 0
        or status["Uid"].split() != [str(uid)] * 4
        or status.get("Gid", "").split() != [str(uid)] * 4
        or status["Groups"].strip()
        or status["NoNewPrivs"].strip() != "1"
        or any(int(status[key], 16) for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"))
    ):
        raise PermissionError("unsafe verifier credentials")
    expected = [b"HOME=/nonexistent", b"PATH=/usr/bin:/bin", b"TMPDIR=/work"]
    if (
        sorted((proc / "environ").read_bytes().split(b"\0")) != [b"", *expected]
        or not os.path.samefile(proc / "exe", runtime / "bin/java")
        or not os.path.samefile(proc / "root", runtime)
        or any(
            os.path.samefile(proc / "ns" / name, Path("/proc/self/ns") / name)
            for name in ("mnt", "pid", "net", "ipc")
        )
    ):
        raise PermissionError("unisolated verifier image or environment")


def require_leaf(proc: Path, control: int, claim: Claim) -> None:
    name = claim.name()
    expected = f"/dispatch-{control}/jobs/{name}"
    leaf = Path("/sys/fs/cgroup" + expected)
    service.trusted(leaf)
    path = service.STATE / "fences" / (name + ".fence")
    service.trusted(path, False)
    fence = json.loads(path.read_bytes())
    info = leaf.stat()
    if (
        (proc / "cgroup").read_text() != f"0::{expected}\n"
        or (info.st_dev, info.st_ino) != (fence["device"], fence["inode"])
        or fence["boot"] != service.BOOT.read_text().strip()
        or Claim(**fence["claim"]) != claim
        or (leaf / "cpu.max").read_text().split() != ["400000", "100000"]
        or int((leaf / "memory.max").read_text()) != 6 << 30
        or int((leaf / "memory.swap.max").read_text()) != 0
        or int((leaf / "pids.max").read_text()) != claim.pids
    ):
        raise PermissionError("verifier outside the fenced resource envelope")
