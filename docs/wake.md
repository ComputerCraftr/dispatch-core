# Local worker and notification delivery

`dispatch --config /absolute/private/config.json worker --serve` runs the
configured worker on its main thread, polling the durable queue while idle.
Stop it with `SIGTERM` or `SIGINT` and wait for it to exit. The supervisor
attempts to retire the active process group. Interrupted or uncertain work
remains held until independently verified recovery; stopping does not mark a
job as successful. `worker --once` remains available for a single claim.

The notification consumer is separate and has no persistent listener. It
starts only a locally configured trusted executable; it does not select or
invoke an agent. Prepare an owner-only configuration file such as:

```json
{
  "schema": "dispatch-wake-v1",
  "root": "/absolute/private/queue",
  "argv": ["/absolute/path/to/trusted-consumer"],
  "timeout": 20,
  "retry_seconds": 5
}
```

The configuration must be a regular owner-owned file with no group or other
permissions. Its executable must resolve without symlinks, be owned by root or
the current user, and not be group- or world-writable. The queue directory must
be private. Run one delivery with:

```sh
python3 -B -m dispatch_core.wake --config /absolute/private/wake.json
```

For a long-running local poller, add `--serve`. It waits one second when idle,
handles `SIGTERM` and `SIGINT`, and leaves interrupted deliveries attempted.
Stop it by sending a signal and waiting for the process to exit; no listener is
created. It does not retry an ambiguous delivery after restart.

The consumer receives only the exact event ID followed by a newline on stdin.
Exit 0 with exactly the same bytes on stdout acknowledges that event. Exit 75
means a definite active-writer refusal and schedules a retry after the
configured 1–300 second delay. Any other exit, missing or incorrect ACK,
timeout, interruption, or uncertain completion leaves the durable attempt
held. A later attempt requires reconciliation against independent consumer
evidence; a restart does not resend an ambiguous event. Output is checked while
running and bounded when read, but an external filesystem quota is needed for
a hard transient disk cap.

`python3 -B -m unittest tests.test_wake` exercises only fake consumers and
real local child processes. It does not invoke a model or agent.

## Routed timeouts and continuation

A routed command that exhausts its deadline produces a failed result only
after the worker verifies process-tree and scratch retirement. The poller
delivers that result through the same authenticated path as a success and
can claim the next eligible job. An uncertain retirement holds the claim.

For a worker that died after cleanup but before publishing its timeout, the
trusted operator can use `Worker.reconcile_timeout` on the worker host.
Supply the original claim, the digest in its private `.retired` marker and
an independent verifier of that exact timeout and retirement. The verifier
runs under the dead-owner generation fence and must not reenter the journal.
A marker by itself establishes neither timeout nor process retirement.
A stale or repeated reconciliation is refused. Leave the pending offer
intact so the poller can deliver the failed result without re-executing it.

A headless acknowledgement records a receipt in the owner ledger. It does
not resume a Desktop conversation. The poller continues taking approved
work independently. Retrying a failed proof requires a fresh authorization.

## Worker liveness

A new assignment gets a 45-second receiver lease. The poller attempts a
heartbeat every five seconds while its child and worker journal still match
the assigned generation. The receiver checks the peer certificate, exact
offer, generation and increasing sequence. It never extends the lease beyond
the command budget plus 45 seconds. Queued jobs have no expiry. Pre-upgrade
claims without a lease remain held for explicit reconciliation.

The receiver checks leases on startup, during discovery and every two
seconds. Expiry records a failed receipt and pending notification atomically.
Late results and heartbeats are rejected. Expiry does not prove retirement
or authorize a replacement execution. The owner records the exact failure
category, task, event and evidence digest in the blocker ledger before ACK.

## One preapproved continuation

The macOS installer sets `continuation_config` to the private headless configuration for the same journal. For a custom wake policy, supply that same absolute path. Each successor requires explicit owner approval. In the successor's owner-private approval set `auto_submit` to `false` and provide `after_task` and `after_ticket`, the first task's exact 64-character identities. Both approvals may exist before the first task runs. The first approval must not itself be a continuation.

The wake service checks these approvals after consuming an event and again whenever it is idle, including after restart. The successor is queued only if the predecessor's exact receipt is qualified, its route outcome is qualified, its notification is consumed, and no blocker exists. Its approval and source checks are verified. The final predecessor recheck, single-successor binding and queue insertion occur in one journal transaction. Repeated checks do not enqueue another copy. A failed or expired predecessor, ambiguous notification, changed approval, expired successor or conflicting binding does not queue the successor. Keep `auto_submit` false on the successor because ordinary automatic approval does not express a dependency.
