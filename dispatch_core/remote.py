# SPDX-License-Identifier: BSD-3-Clause
"""Single approved remote request, serviced through outbound mutual TLS."""

import argparse
import hashlib
import json
from pathlib import Path

from . import cli, completion, sender


def pull(
    config: Path,
    worker: Path,
    spool: Path,
    name: str,
    target: str,
    ticket: str,
    expected: str,
) -> str:
    binding = cli.target_binding(worker, target)
    packet = completion.request(target, binding, ticket, expected)
    task = hashlib.sha256(packet).hexdigest()
    sender.send_packet(config, packet, completion.PULL_ACK, spool, name)
    cli.enqueue_bound(worker, target, binding, task_id=task)
    service = cli.configured_worker(worker)
    phase, _ = service.result(task)
    if phase == "queued":
        service.run_once(expected_task=task)
    phase, output = service.result(task)
    if (
        phase != "qualified"
        or output is None
        or hashlib.sha256(output).hexdigest() != expected
    ):
        raise ValueError("remote result unavailable or unexpected")
    sender.send(config, task, ticket, service.root, spool, name)
    return task


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    register = actions.add_parser("submit")
    register.add_argument("--journal", type=Path, required=True)
    register.add_argument("--binding", required=True)
    client = actions.add_parser("pull")
    for arg in ("config", "worker", "spool"):
        client.add_argument("--" + arg, type=Path, required=True)
    client.add_argument("--name", required=True)
    for sub in (register, client):
        for arg in ("target", "ticket", "expected"):
            sub.add_argument("--" + arg, required=True)
    args = parser.parse_args()
    if args.action == "submit":
        packet = completion.request(
            args.target, args.binding, args.ticket, args.expected
        )
        task = hashlib.sha256(packet).hexdigest()
        completion.register(args.journal, task, args.ticket, args.expected)
    else:
        task = pull(
            args.config,
            args.worker,
            args.spool,
            args.name,
            args.target,
            args.ticket,
            args.expected,
        )
    print(json.dumps(dict(action=args.action, task=task)))


if __name__ == "__main__":
    main()
