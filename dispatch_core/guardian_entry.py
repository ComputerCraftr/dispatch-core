# SPDX-License-Identifier: BSD-3-Clause
"""One local Linux authority invocation. No network listener or remote commands."""

from __future__ import annotations

import json
import os
import platform
import pwd
import re
import socket
import stat
import sys
import time
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import fields as attributes
from pathlib import Path

from verified_tooling.process import guardian_service as service
from verified_tooling.process.process_group import run_group

from . import guardian_binding as bridge
from . import lease_guard, routing, setup
from .fields import fields, pairs, strings

ETC = Path("/etc/dispatch-guardian")
PYTHON = Path("/opt/dispatch-guardian/venv/bin/python")
CLIENT = service.STATE / "nc/proof/launch"
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}
SET_PRIV = Path("/usr/bin/setpriv")


def _host() -> tuple[int, int, int, int]:
    if (
        sys.platform != "linux"
        or platform.machine() != "x86_64"
        or os.getresuid() != (0, 0, 0)
    ):
        raise PermissionError("requires the isolated Linux system authority")
    path = ETC / "policy"
    service.trusted(path, False)
    control, uid, gid, pids = map(int, path.read_text().split())
    if min(control, uid, gid, pids) <= 0 or control == uid or pids > 65535:
        raise PermissionError("invalid account policy")
    return control, uid, gid, pids


def _authority(source: str) -> bridge.Approval:
    if not re.fullmatch("[a-f0-9]{40}", source):
        raise ValueError("bad approval selector")
    path = ETC / "approvals" / (source + ".json")
    service.trusted(path, False)
    values = fields(
        setup.private_json(path), {a.name for a in attributes(bridge.Approval)}
    )
    values["sessions"] = strings(values["sessions"])
    policy = bridge.Approval(**values)
    if policy.source != source or any(
        not re.fullmatch("[a-f0-9]{64}", v) or v == "0" * 64
        for v in (
            policy.interpreter,
            policy.runtime,
            policy.launcher_environment,
            policy.adapter,
            policy.binding,
        )
    ):
        raise PermissionError("unapproved image or source")
    return policy


def parse_admission(raw: bytes) -> tuple[routing.Offer, Path, int, str]:
    if not 0 < len(raw) <= routing.MAX_OFFER_PACKET + 4096:
        raise ValueError("invalid admission size")
    data = fields(
        json.loads(raw, object_pairs_hook=pairs),
        {"offer", "scratch", "started_ns", "snapshot", "boot"},
    )
    if routing.encode(data) != raw or data["boot"] != service.BOOT.read_text().strip():
        raise ValueError("noncanonical or stale authority input")
    offer = routing.parse_offer(routing.encode(data["offer"]))
    scratch = Path(data["scratch"])
    start = data["started_ns"]
    if (
        offer.claim_gen <= 0
        or not re.fullmatch("[a-f0-9]{64}", data["snapshot"])
        or type(start) is not int
        or not 0 < start <= time.monotonic_ns() < start + 680_000_000_000
        or scratch != service.STATE / "clients" / f"{offer.task}-{offer.claim_gen}"
    ):
        raise ValueError("unbound or expired admission")
    return offer, scratch, start, data["snapshot"]


def _serve(fd: int) -> int:
    """Run the VT subreaper with no other children or renewal threads."""
    control, uid, gid, pids = _host()
    if fd < 3:
        raise PermissionError("missing inherited guardian socket")
    with socket.socket(fileno=fd) as conn:
        if (
            conn.family != socket.AF_UNIX
            or conn.type != socket.SOCK_SEQPACKET
            or conn.getsockname() != str(service.SOCKET)
        ):
            raise ValueError("unexpected service endpoint")
        return service.serve(conn, control, uid, gid, pids)


def supervise_isolated(
    conn: socket.socket,
    admission: bridge.Admission,
    refresh: Callable[[], service.Permit],
) -> int:
    from .guardian_review import review

    next_check = time.monotonic_ns() + 10_000_000_000
    failure: Exception | None = None

    def tick() -> None:
        nonlocal next_check, failure
        now = time.monotonic_ns()
        if failure is None and now >= next_check:
            try:
                item = refresh()
                next_check = min(now + 10_000_000_000, (now + item.deadline_ns) // 2)
            except Exception as error:
                # refresh fences the generation. Allow the separate supervisor
                # to observe revocation and retire its own forest before failing.
                failure = error

    fd = conn.fileno()
    end = admission.started_ns + 680_000_000_000
    remaining = (end - time.monotonic_ns()) / 1e9
    if remaining <= 0:
        raise lease_guard.LeaseLost("no remaining supervision budget")
    status = run_group(
        [
            str(PYTHON),
            "-I",
            "-B",
            "-m",
            "dispatch_core.guardian_entry",
            "supervise",
            str(fd),
        ],
        pass_fds=(fd,),
        env=ENV,
        cwd=Path("/"),
        timeout=remaining + 4,
        check=tick,
    )
    if failure is not None:
        raise failure
    if status:
        raise RuntimeError("isolated supervisor did not retire successfully")
    permit = refresh()
    review(permit, pwd.getpwuid(admission.control_uid).pw_gid)
    return 0


def release_request(fd: int, request: bytes) -> None:
    if not 0 < len(request) <= os.fpathconf(fd, "PC_PIPE_BUF"):
        raise ValueError("request exceeds atomic pipe capacity")
    os.set_blocking(fd, False)
    if os.write(fd, request) != len(request):
        raise OSError("incomplete launcher request")


def _await_image(launcher: bridge.Launcher, limit: int) -> None:
    until = min(limit, time.monotonic_ns() + 3_000_000_000)
    while time.monotonic_ns() < until:
        launcher.check(launcher.pid, launcher.fd)
        if os.path.samefile(Path(f"/proc/{launcher.pid}/exe"), PYTHON):
            return
        time.sleep(0.01)
    raise TimeoutError("fixed launcher did not enter Python")


def run(raw: bytes) -> int:
    control, _, _, _ = _host()
    offer, scratch, start, snapshot = parse_admission(raw)
    from .guardian_review import require_scope

    source = json.loads(offer.parameters)["source"]
    policy = _authority(source)
    config = ETC / "transport.json"
    service.trusted(config, False)
    service.trusted(scratch.parent)
    request = policy.request(offer, scratch)
    service.verify_input(
        service.SLOT / "input/request", routing.digest(request).encode()
    )
    require_scope(request)
    state, until = lease_guard.request_deadline(config, offer)
    if state != "active":
        raise lease_guard.LeaseLost("inactive launcher")
    limit = min(until, start + 680_000_000_000)
    _verify_client(policy, limit)
    gid = pwd.getpwuid(control).pw_gid
    if gid <= 0 or scratch.stat().st_uid != control:
        raise PermissionError("unsafe controller identity")
    command = [
        str(SET_PRIV),
        f"--reuid={control}",
        f"--regid={gid}",
        "--clear-groups",
        "--no-new-privs",
        "--",
        str(CLIENT),
        "run",
    ]
    with ExitStack() as stack:
        reader, writer = os.pipe()
        stack.callback(os.close, reader)
        out = stack.enter_context(os.fdopen(writer, "wb", buffering=0))

        def register(launcher: bridge.Launcher) -> None:
            _await_image(launcher, limit)
            admission = bridge.Admission(
                config,
                offer,
                policy,
                launcher,
                control,
                scratch,
                snapshot,
                start,
            )

            def release() -> None:
                release_request(out.fileno(), request)
                out.close()

            bridge.serve_controller(admission, release)

        return run_group(
            command,
            env=ENV,
            cwd=Path("/"),
            stdin=reader,
            on_spawn=bridge.capture_spawn(stack, offer, register),
            timeout=(start + 680_000_000_000 - time.monotonic_ns()) / 1e9,
        )


def _verify_client(policy: bridge.Approval, limit: int) -> None:
    for path, digest in ((CLIENT, policy.adapter), (PYTHON, policy.interpreter)):
        service.trusted(path, False)
        if routing.digest(path.read_bytes()) != digest:
            raise PermissionError("changed launcher files")
    service.trusted(SET_PRIV, False)
    bridge.verify_environment(
        PYTHON.parent.parent, policy.launcher_environment, deadline_ns=limit
    )
    if time.monotonic_ns() >= limit:
        raise lease_guard.LeaseLost("expired while verifying launcher")


def main() -> int:
    _host()
    if (
        not sys.flags.isolated
        or not sys.dont_write_bytecode
        or sys.executable != str(PYTHON)
    ):
        raise PermissionError("requires installed isolated controller")
    if len(sys.argv) == 3 and sys.argv[1] == "supervise":
        return _serve(int(sys.argv[2]))
    if sys.argv[1:] != ["bound"]:
        raise ValueError("expected bound authority mode")
    info = os.fstat(0)
    if not stat.S_ISFIFO(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise PermissionError("private authority pipe required")
    return run(sys.stdin.buffer.read(routing.MAX_OFFER_PACKET + 4097))


if __name__ == "__main__":
    raise SystemExit(main())
