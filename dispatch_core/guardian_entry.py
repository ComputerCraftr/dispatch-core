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
from contextlib import ExitStack
from dataclasses import fields as attributes
from pathlib import Path

from verified_tooling.process import guardian_service as service
from verified_tooling.process.process_group import run_group

from . import guardian_binding as bridge
from . import lease_guard, routing, setup
from .fields import fields, pairs, strings
from .guardian_capture import Capture

ETC = Path("/etc/dispatch-guardian")
PYTHON = Path("/opt/dispatch-guardian/venv/bin/python")
CLIENT = service.STATE / "nc/proof/launch"
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}
SET_PRIV = Path("/usr/bin/setpriv")


def execution_until(started_ns: int) -> int:
    """Stage and execute within the original budget, reserving retirement and review."""
    now = time.monotonic_ns()
    cutoff = started_ns + bridge.EXECUTION_NS
    if type(started_ns) is not int or not 0 < started_ns <= now < cutoff:
        raise TimeoutError("guardian review reserve reached")
    return cutoff


def host_policy() -> tuple[int, int, int, int]:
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


def source_policy(source: str) -> bridge.Approval:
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
        or not 0 < start <= time.monotonic_ns() < start + bridge.EXECUTION_NS
        or scratch != service.STATE / "clients" / f"{offer.task}-{offer.claim_gen}"
    ):
        raise ValueError("unbound or expired admission")
    return offer, scratch, start, data["snapshot"]


def _serve(fd: int) -> int:
    """Run the VT subreaper with no other children or renewal threads."""
    control, uid, gid, pids = host_policy()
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
    refresh: bridge.Renewal,
) -> int:
    from .guardian_review import review

    next_check = 0
    last: service.Permit | None = None
    failure: Exception | None = None

    def tick() -> None:
        nonlocal next_check, failure, last
        now = time.monotonic_ns()
        if failure is None and now >= end:
            if last is None:
                raise TimeoutError("no remaining execution budget")
            service.revoke_authorized(last)
            failure = TimeoutError("guardian review reserve reached")
            return
        if failure is None and now >= next_check:
            try:
                item = refresh()
                last = item
                next_check = min(now + 10_000_000_000, (now + item.deadline_ns) // 2)
            except Exception as error:
                # refresh fences the generation. Allow the separate supervisor
                # to observe revocation and retire its own forest before failing.
                failure = error
        if failure is None and last is not None:
            try:
                peer.verifier.poll(last)
            except Exception as error:
                service.revoke_authorized(last)
                failure = error

    fd = conn.fileno()
    end = execution_until(admission.started_ns)
    if admission.verifier is None:
        raise PermissionError("isolated native verifier unavailable")
    peer = admission.verifier
    control, proof, _, pids = host_policy()
    if control != admission.control_uid or peer.uid in (control, proof):
        raise PermissionError("changed controller account")
    capture = Capture(
        refresh(),
        peer.verifier,
        lambda: peer.authenticate(admission.offer, control, proof, pids),
        peer.uid,
    )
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
    execution_until(admission.started_ns)
    permit = refresh(retired=True)
    capture.publish(permit)
    permit = refresh(retired=True)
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
    control, _, _, _ = host_policy()
    offer, scratch, start, snapshot = parse_admission(raw)
    from .guardian_review import require_scope

    source = json.loads(offer.parameters)["source"]
    policy = source_policy(source)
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
    limit = min(until, execution_until(start))
    verify_client(policy, limit)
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
            timeout=(start + bridge.TOTAL_NS - time.monotonic_ns()) / 1e9,
        )


def verify_client(policy: bridge.Approval, limit: int) -> None:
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
    host_policy()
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
