# Dispatch core

A local Python package for handing bounded work to trusted callbacks and
delivering authenticated results. It includes a worker, a client, a receiver
and a recoverable notification journal. Start with [user installation](docs/setup.md)
or the [CLI guide](docs/cli.md). For optional notifications see the
[agent profile contract](docs/agent-profile.md).

## Run the controls

Use Python 3.12 or newer on POSIX with OpenSSL on PATH. The service uses the Verified Tooling base wheel for process supervision.
That wheel requires only the Python standard library. For development run `git submodule update --init`,
then `python3 -B tests/run.py`. The same pinned submodule provides
test inventory, diagnostics and strict quality checks. From an isolated
environment with the pinned dependencies in `verified_tooling/requirements-quality.txt`
and Node 26.15.1 run `python3 -B -m verified_tooling.quality --gitlink verified_tooling`.
The round-trip test creates
temporary certificates and a loopback listener. It needs no external service.

## Worker and sender

1. Create a private, owner-only directory on a local filesystem. Construct
   `Worker(root, callbacks)` with an explicit local allowlist. Call
   `enqueue(task, name, payload)` with an opaque ID and immutable bytes.
   Submitting the same ID with different bytes fails.
2. Drive `start_once()` from the local supervisor. Several processes can
   contend for the configured slots per journal. A callback must bound
   its work, maintain its heartbeat and retire all children before it returns.
   A failed or uncertain execution holds the slot. Explicit retry requires
   proof that the previous process and its descendants have retired.
3. Read `result(task)`. The qualified state means the registered callback
   returned its response. The application must verify the response itself.
   Supply a sealed packet to `outbox.stage` and a per-attempt ID derived from
   the immutable request and claim. Call `outbox.push` with the application
   ACK verifier and a sender using `transport.transmit`. Retransmit the same
   bytes after a lost ACK. Never recompute a task to recover delivery.
4. A matching ACK leaves a compact digest record. Retire the sender directory
   only when replay protection for that batch is no longer required.

## Receiver and notification

Use a mutually authenticated TLS context, a pre-bound private listening
socket and exact peer certificate fingerprints. Each peer maps to a bounded
list of trusted handlers. A handler verifies the packet and generation,
commits the effect idempotently and returns a 32-byte ACK. No packet may
select a command or configure the receiver. See [the round trip](tests/test_roundtrip.py).

Use the SQLite work table defined by the worker. The worker calls `notifications.create`
in the result transaction and enumerate events again on restart. Serialize
state changes with BEGIN IMMEDIATE. Persist an attempt before sending a
notification. Only an authenticated acknowledgement from the intended
consumer is sufficient to record consumption. A definite refusal may be
deferred. Reconcile ambiguous results before resending.

## Supervision

The launchd and runit templates select a fixed local driver and config.
The package installs neither automatically. On macOS use the user's GUI
domain and stop with `launchctl bootout gui/<uid> <plist>`. For runit,
install the generated executable as the private service's run file,
set its working directory permissions to owner-only and use `sv down`
before retirement. Configure certificate rotation and secrets outside
the source tree. Keep the journal when restarting.

## Provenance

BSD-3-Clause. The initial notification, transport and launchd modules derive
from ComputerCraftr/verified-tooling at da7923f9d58fb6a3d7f59fe4dd5491c8f42b3987.
The worker and sender adapt the paired private POSIX deployment to opaque
tasks. Source selection, execution validation, policy, process management
and agent authorization belong in consuming adapters.

### Persistent authenticated work discovery

Install the paired pinned wheels using `python -IB -m dispatch_core.setup install` with
the wheel, digest and revision options. Stop existing services only after
checking their journals. The installed `bin/dispatch` starts the final version's
isolated interpreter. A private `poller.json` selects outbound polling instead
of the ordinary Linux worker. It adds `server_name`, `spool`, `worker_config`,
`lanes`, `max_processes`, `poll_seconds` and `max_backoff_seconds` to the
sender settings. Keep the local worker's fixed command and validator in
`worker.json`. They receive the approved parameters in a private file named by
`DISPATCH_PARAMETERS_FILE` and must authenticate their actual source and
enforce resource limits. Only the validated result may qualify.

On the receiver, add an intake rule with kind `routes`, an absolute journal
and versioned lane names ending in `-v1`. A private `headless.json` with
`root` (the journal directory), `executable` and `executable_sha256` opts into
the installed receipt consumer. Use a dedicated private root and provision
the fixed executable before enabling wake. The owner submits with
`dispatch --config /absolute/path/headless.json route --task <task-sha256>`.
The private `approved/<task-sha256>.json` must match the
[submission contract](tests/test_routing.py). Only explicit `auto_submit: true`
enables submission by the directory watcher. Use a fresh random ticket for
each new submission and retain the policy unchanged through acceptance.

The worker advertises capacity, identity and local bindings over pinned
mutual TLS without a ticket. The journal assigns a fitting job in FIFO order.
A lost response redelivers the same claim. Only independently verified
retirement permits reassignment. A failed result stays failed after its
notification. The owner ledger records the receipt before acknowledging the
event. Neither status authorizes a repository change.

### Reuse a source-aware lane

An operator can provision one private `kinds/<lane>.json` next to
`headless.json` for a versioned lane already approved in the receiver.
Run `dispatch --config /absolute/path/headless.json route --kind audit-v1`.
Only the lane name is accepted. The producer supplies no command, path, cap
or revision. Use these exact fields in the operator file.

| Field | Meaning |
| --- | --- |
| schema | `dispatch-kind-v1` |
| lane | Same identifier as the file stem |
| project | Canonical absolute owner checkout |
| binding | Worker target digest including its fixed argv and validator |
| caps | Exact integer cpu, memory, disk and timeout values matching the worker |
| source_argv | Fixed local argument list starting with an absolute executable |
| executable_sha256 | SHA-256 of that executable |

The operator's source tool must reject dirty or unauthorized revisions.
With `current` appended it emits a JSON object containing source, tree, pin
and bundle identifiers. With `verify COMMIT` appended it reproduces the
same bytes from immutable objects, so a later checkout can advance safely.
A fresh private approval and ticket bind these facts to the configured
worker and resource request. The original route and notification paths
handle delivery. A generated approval cannot be resubmitted via `--task`.

The worker must independently authenticate all four identifiers and reject
mismatches before executing the approved action. One read-only example is
the paired tooling wheel's `git_support.source_revision` connectivity audit.
It accepts published history above a configured anchor and runs no checked-out
code. Configure both endpoints once. Changes to the command, authority,
interpreter or budget require operator review.
