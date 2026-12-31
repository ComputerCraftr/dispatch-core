# SPDX-License-Identifier: BSD-3-Clause
"""One reserved generation, called only by the trusted Linux admission owner."""

from __future__ import annotations

import fcntl
import json
import os
import select
import time
from pathlib import Path

from verified_tooling.process import guardian_seal
from verified_tooling.process import guardian_service as service
from verified_tooling.process.process_group import run_group

from . import guardian_entry as entry
from . import guardian_review, lease_guard, routing, setup
from .fields import fields
from .guardian_binding import TOTAL_NS


def _lease(offer: routing.Offer, started_ns: int) -> int:
    config = entry.ETC / "transport.json"
    service.trusted(config, False)
    limit = entry.execution_until(started_ns)
    if setup.private_json(config)["local_pin"] != offer.worker:
        raise PermissionError("different proof worker")
    state, until = lease_guard.request_deadline(config, offer)
    if state != "active" or time.monotonic_ns() >= min(limit, until):
        raise lease_guard.LeaseLost("no live proof reservation")
    return min(limit, until)


def seal_input(offer: routing.Offer, started_ns: int) -> bytes:
    """Bind the independently exported root-owned checkout to this exact request."""
    control, uid, gid, _ = entry.host_policy()
    if offer.claim_gen <= 0:
        raise ValueError("unclaimed proof")
    limit = _lease(offer, started_ns)
    data = json.loads(offer.parameters)
    policy = entry.source_policy(data["source"])
    manifest = entry.ETC / "exports" / policy.source
    service.trusted(manifest, False)
    expected = fields(
        setup.private_json(manifest),
        {"source", "tree", "pin", "base", "bundle", "checkout_sha256"},
    )
    if (
        any(expected[k] != data[k] for k in ("source", "tree", "pin", "bundle"))
        or expected["base"] != policy.base
    ):
        raise ValueError("unreviewed source export")
    scratch = service.STATE / "clients" / f"{offer.task}-{offer.claim_gen}"
    service.trusted(scratch.parent)
    request = policy.request(offer, scratch)
    if scratch.lstat().st_uid != control or any(scratch.iterdir()):
        raise PermissionError("fresh controller directory required")
    guardian_review.require_scope(request)
    service.check_slot(uid, gid)
    folder = service.SLOT / "input"
    checkout = folder / "checkout"
    service.trusted(checkout)
    if set(folder.iterdir()) != {checkout} or not any(checkout.iterdir()):
        raise ValueError("expected only a populated checkout")
    if (
        guardian_seal.measure(checkout, deadline_ns=limit)
        != expected["checkout_sha256"]
    ):
        raise ValueError("unapproved checkout digest")
    entry.verify_client(policy, limit)
    service.record(folder / "request", request)
    (folder / "request").chmod(0o444)
    snapshot = guardian_seal.measure(folder, deadline_ns=limit)
    raw = routing.encode(
        dict(
            offer=json.loads(routing.encode_offer(offer)),
            scratch=str(scratch),
            started_ns=started_ns,
            snapshot=snapshot,
            boot=service.BOOT.read_text().strip(),
        )
    )
    if entry.parse_admission(raw) != (offer, scratch, started_ns, snapshot):
        raise ValueError("changed admission")
    return raw


def write_packet(fd: int, raw: bytes, deadline: int) -> None:
    """An attached bundle can exceed PIPE_BUF. EOF delimits one complete packet."""
    if not 0 < len(raw) <= routing.MAX_OFFER_PACKET + 4096:
        raise ValueError("invalid frame size")
    os.set_blocking(fd, False)
    view = memoryview(raw)
    while view:
        remaining = (deadline - time.monotonic_ns()) / 1e9
        if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
            raise TimeoutError("authority pipe blocked")
        written = os.write(fd, view)
        if not written:
            raise OSError("authority pipe closed")
        view = view[written:]


def admit(offer: routing.Offer, *, started_ns: int) -> None:
    """Invoke once under the existing protected reservation. Never settle or retry."""
    entry.host_policy()
    if routing.parse_offer(routing.encode_offer(offer)) != offer:
        raise ValueError("noncanonical offer")
    store = service.STATE / "fences"
    service.trusted(store)
    with (store / "admission.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        name = f"{offer.task}-{offer.claim_gen}"
        if any(os.path.lexists(store / k) for k in ("active", "permit", name)):
            raise ValueError("unsettled or replayed proof")
        raw = seal_input(offer, started_ns)
        deadline = _lease(offer, started_ns)
        reader, writer = os.pipe()
        with (
            os.fdopen(reader, "rb", buffering=0) as source,
            os.fdopen(writer, "wb", buffering=0) as sink,
        ):

            def deliver(_pid: int) -> None:
                source.close()
                write_packet(sink.fileno(), raw, deadline)
                sink.close()

            status = run_group(
                [
                    str(entry.PYTHON),
                    "-I",
                    "-B",
                    "-m",
                    "dispatch_core.guardian_entry",
                    "bound",
                ],
                stdin=source.fileno(),
                on_spawn=deliver,
                env=entry.ENV,
                cwd=Path("/"),
                timeout=(started_ns + TOTAL_NS - time.monotonic_ns()) / 1e9,
            )
            if status != 0:
                raise RuntimeError("bound controller did not complete")
