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

## Independent work and approved chains

Use [the route command](cli.md#staging-independent-work) with `--ready-only`
to stage a verified source for the next idle sweep. This needs no predecessor.
Use `--after-task` when a job depends on an earlier successful check in the
same project. Each edge needs explicit approval. Each task may have at most
one successor and may itself be a successor.

With `continuation_config` enabled, the wake service checks the routed outcome
and receipt digest in the acknowledgement transaction. A failure also needs
the matching blocker. Echoing the event without committing that action leaves
the attempt held. Independent ready work remains eligible on the next sweep.

The service checks for work after consumption and on idle sweeps, including
after restart. It verifies the approval and source before admission. A
successor needs a qualified, consumed predecessor and no blocker. The final
predecessor check, successor binding and queue insertion share one transaction.
A restart cannot admit a second copy. The service never infers permission to
run a new revision from a checkout change, an availability notice or a receipt.

## Fresh receipt qualification

Use a dedicated disposable notification journal and a synthetic event for
this opt-in check. Keep production continuation and existing conversation
profiles separate. The wake consumer argv is the absolute installed Python
executable (a private non-symlink copy), followed by
`-IB -m dispatch_core.fresh_receipt /absolute/owner/profile.json`.
Allow 120 seconds for wake. The child has a 100-second deadline and 64 KiB
per output stream. The only prompt content is a fixed instruction and the
event ID. Run no project tasks through this consumer.

The operator supplies a mode 0600 JSON object with these exact fields.

* `adapter` selects `agy-hosted` or `opencode-loopback`. Hosted access needs
  explicit independent approval. Neither provider is selected automatically.
* `executable` and `sha256` pin the canonical installed CLI and its bytes.
* `event` and `journal` bind the exact synthetic notification and its
  absolute dispatch.sqlite. Wake must have marked it attempted.
* `home` is a dedicated, canonical, mode 0700 preflight home with no project
  data. Each launch creates a new empty `dispatch-empty` within that home.
  Never reuse it or supply a personal home.
* `checked_at` is the operator's integer Unix timestamp for the provider
  preflight. It expires after five minutes.
* `preflight` records evidence from the trusted host, outside the job.
  For AGY, supply `aliases` from the local CLI and `model` (null for default).
  Independently verify the effective endpoint and model before approving.
  For OpenCode, use `profile` with `provider`, literal loopback `base_url`
  and optional `model`, plus `sources` from the isolated standalone debug
  config, `inventory` from that endpoint's /v1/models without redirects,
  and `config_sha256` for the private .config/opencode/opencode.json.
  The file must match the single effective config document. Never supply
  inventory from an event or substitute an external fallback.

The consumer reserves the event before launch, verifies the transcript and
commits the unique conversation and transcript digest to `fresh_turns`
before printing the ACK. A stale approval, ambiguous exit, changed config,
tool action or reused session leaves the notification unconsumed. Inspect
the journal before any operator reconciliation. This check never credits
a production task or advances the continuation ledger.

## Approved continuation routing

On the receiving host, keep the wake consumer set to
`dispatch_core.headless` and use the same private configuration path for
`continuation_config`. The legacy Codex configuration is unchanged. To
select by approved lane, add a `backends` object mapping lane names to
`codex-exec`, `opencode-loopback` or `agy-hosted`. Include the two Codex
executable fields only when selecting Codex. Unmapped lanes are held.
Only the recorded task and generation select the lane.

A fresh backend additionally requires the owner-approved receipt profile
above at `preflights/<event>.json` beside the configuration in a private
0700 directory. Bind the exact event, adapter and journal. Keep the
five-minute preflight, dedicated home and separate hosted consent. No model
or command comes from a job. The fresh provider receives only the synthetic
acknowledgement instruction and opaque event ID. It never chooses a successor.

The callback verifies the current approval and receipt, commits the fresh
session and transcript digest, rechecks the route and records the outcome
before returning the ACK. Only consumed qualifying outcomes can release an
approved successor. Reconcile interrupted attempts separately. Never replay
a provider transcript to acknowledge a different notification.

## Local owner inbox

The managed macOS wake configuration selects the mailbox `local`. For an
independent consumer, set `"notice_owner": "local"` in its private wake
configuration. Choose a stable label beginning with a lowercase ASCII letter
and containing up to 48 lowercase letters, digits or hyphens. Use one owner
per journal. Filesystem permissions protect the journal. A label only routes
notices and does not provide access control.

Each wake sweep assigns up to 32 pending notices to that mailbox. Read a
page with the installed interpreter and the same configuration.

```sh
python3 -IB -m dispatch_core.wake --config /absolute/private/wake.json --notices-after 0
```

Save the last processed sequence locally and pass it on the next read.
Repeated reads return the same entries. Only new verified review arrivals,
observed peer statuses and consumed terminal callbacks create notices.
Review intake and notice insertion commit together before the peer receives
its acknowledgement. The review notice identifies the project, source,
approval generation and packet digest. It leaves the source awaiting human
review. Neither review nor status notices invoke the callback, import code,
post to a chat or authorize execution. Only a separately approved work
continuation can enqueue a successor.
