# Local dispatch CLI

The CLI accepts commands only from an owner-only configuration file. `submit`
compares every supplied argument with the selected target. It does not run the
command. `worker --once` claims one fitting task and runs it on the main thread
under the process-group supervisor. A trusted validator reads the captured
output and must exit successfully and emit a nonempty receipt on stdout.

The configuration file and queue directory must be private to the current user.
Each target defines an absolute working directory, exact argv, an exact
validator argv with one `{output}` argument, a timeout in seconds, a priority
from 0 through 1000, and resource charges. Exclusive resource identifiers are
exact strings. Charges govern admission. They do not impose operating-system
CPU, memory, or disk limits. The timeout covers both command and validation.
Output checks bound accepted stdout and stderr, but a file can grow between
checks. Use an external filesystem quota when a hard disk cap is required.

This creates a private smoke configuration with one target. It uses the current
Python interpreter as both command and validator. Replace it with locally
reviewed executables for actual work.

```sh
DS_ROOT="$(mktemp -d)"
export DS_ROOT="$(python3 -c 'import pathlib,sys
print(pathlib.Path(sys.argv[1]).resolve())' "$DS_ROOT")"
chmod 700 "$DS_ROOT"
python3 - <<'PY'
import json, os, sys
from pathlib import Path
root = Path(os.environ['DS_ROOT']).resolve()
python = str(Path(sys.executable).resolve())
config = {
    'schema': 'dispatch-config-v1',
    'root': str(root),
    'budget': {'max_jobs': 1, 'cpu': 1, 'memory': 1024, 'disk': 1024},
    'targets': {
        'smoke': {
            'argv': [python, '-B', '-c', "print('smoke')"],
            'validator': [python, '-B', '-c',
                "import pathlib,sys\nassert pathlib.Path(sys.argv[1]).read_bytes() == b'smoke\\n'\nprint('verified')",
                '{output}'],
            'cwd': str(root), 'timeout': 20, 'priority': 1,
            'resources': {'cpu': 1, 'memory': 1, 'disk': 1, 'exclusive': []},
        }
    },
}
path = root / 'config.json'
path.write_text(json.dumps(config), encoding='utf-8')
path.chmod(0o600)
PY
PYTHON="$(python3 -c 'import pathlib,sys
print(pathlib.Path(sys.executable).resolve())')"
dispatch --config "$DS_ROOT/config.json" submit --target smoke -- "$PYTHON" -B -c "print('smoke')"
```

Set `TASK` to the returned `task` value, then run:

```sh
dispatch --config "$DS_ROOT/config.json" worker --once
dispatch --config "$DS_ROOT/config.json" status "$TASK"
```

A successful status has phase `qualified` and a receipt SHA-256. The receipt is
stored in the queue database. Configuration changes change the target binding.
A previously queued task cannot run under the changed target policy.

`worker --once` exits when its single task finishes or when no task fits. To
stop an active foreground worker, send it `SIGTERM` and wait for it to exit.
The supervisor attempts to retire its process group. Interrupted or uncertain
work remains held and is not automatically retried. If a user-installed
launchd job owns a worker, remove the job with `launchctl bootout` and verify
its process tree has retired before deciding how to recover the claim.

### Task scratch and recovery

An exclusive Linux worker with child adoption available gives each claim a
private temporary directory outside the command tree. Both the command and
validator receive it through `TMPDIR`, `TMP` and `TEMP`. Other platforms keep
the output-only policy. A process group alone cannot establish whether a
detached child still has a file open.

After verified tree retirement the worker records a durable cleanup intent.
At startup it can finish an interrupted deletion for the same dead owner and
claim generation. Cleanup never authorizes another execution. Without a
matching intent, retain the directory and claim until an independent supervisor
can verify retirement. Only use `scratch.sweep_verified(worker, verifier)`
when that supervisor also authorizes retry. The verifier runs under a write
transaction and must not reenter the journal.

## Private receipt and task intake

Use `python3 -B -m dispatch_core.cli --config /absolute/private/intake.json receive`.
Stop the listener with SIGTERM. The private JSON object uses schema
`dispatch-intake-v1` with `local`, `port`, absolute `openssl`, `certificate`,
`key`, `peer_certificate` paths, SHA-256 DER `local_pin` and `peer_pin`,
a nonempty `rules` list and an explicit source address policy.

Bind one numeric IPv4 private, link-local or loopback address, or an IPv6
unique-local or loopback address. IPv6 listeners are IPv6-only. Specify
`allowed_sources` as 1–32 distinct addresses in the listener family.
The original single-address `peer` setting remains valid instead of
`allowed_sources`. Supplying both is an error. Wildcards, public addresses,
IPv4-mapped IPv6 addresses, zone identifiers and network ranges are rejected.

For a loopback tunnel, use `"local": "::1", "allowed_sources": ["::1"]`
on an IPv6 listener or the corresponding IPv4 loopback addresses. The sender's
`peer` and `port` identify the tunnel endpoint. Keep `server_name` bound to
the server certificate's SAN. Mutual TLS 1.3 still checks the pinned pair.
Changing the socket addresses or ports with the same pair and journal
preserves task identity and replay protection.

An `enqueue` rule has `kind`, unique `ticket`, `target`, `binding` from
`cli.target_binding`, and absolute worker `config`. Send exactly the compact
ASCII JSON array of ticket, target and binding via `transport.transmit`.
Its SHA-256 is the task ID. Verify the 32-byte HMAC-SHA256 of
`b"dispatch-enqueued-v1\0" + packet` with the key from `receipt_keys.derive`.
The acknowledgement records admission only. Replaying the packet cannot
restart the work. A worker must independently service the queue.

A `replay` rule uses `journal`, `task`, `generation`, `event`, `evidence`
and `ack_hex` to re-acknowledge a previously consumed packet. It cannot
authorize a new job. The optional `domain_hex` selects the original key
derivation domain for dedicated replay listeners. Keep all host settings and
credentials outside the checkout.

## Blind discovery of routed work

The owner configures a `routes` rule in the private receiver configuration with
an absolute journal and approved versioned lanes. The worker has a private
`worker.json` defining the corresponding locally approved targets and a
`poller.json` naming that worker configuration, the private spool, allowed
lanes, peer and TLS identity, and polling limits. The worker connects outbound.
It does not need a listening socket or a ticket supplied on its command line.

```sh
python3 -IBu -m dispatch_core.poller --config /absolute/private/poller.json
```

The poller advertises its pinned worker identity, lane bindings and available
capacity. The receiver selects a fitting approved offer. A lost response may
return the same claim. Source identifiers and resource requests are checked by
the worker's configured command and validator. Only an authenticated terminal
receipt records the result. Missing or uncertain ownership remains held. See
[expiry reconciliation](expiry-reconciliation.md).

The owner can submit an approved source-aware lane using `dispatch --config
/absolute/private/headless.json route --kind audit-v1`. Configure and review the
same versioned workload contract on both hosts first, as described below. A
reviewed contract or source commit does not prove that it is deployed or active.

## Legacy single-request pull

The separate `dispatch_core.remote` interface remains available for a single
preauthorized ticket whose expected validator digest is known. It is not the
blind-discovery poller and does not configure routed lanes.


This mode supports a bounded job whose validated output digest is known
in advance. Give each assignment a fresh 64-character random lowercase hex
ticket. Keep the local journal, spool and worker queue on private durable
storage. A task ID binds the ticket, target, exact target policy digest
and expected SHA-256 of the validator output including any final newline.

Configure an intake rule with `kind` set to `pull`, `journal` set to the
absolute owner journal path, and `target`, `binding`, `ticket`, `expected`
as above. Start the receiver, then register the request on the owner.

```sh
python3 -B -m dispatch_core.remote submit --journal "$OWNER/dispatch.sqlite" \
  --binding "$BINDING" --target "$TARGET" --ticket "$TICKET" --expected "$EXPECTED"
```

The peer uses its own private TLS client configuration, trusted target
manifest and dedicated spool. It needs no listening socket.

```sh
python3 -B -m dispatch_core.remote pull --worker "$WORKER_CONFIG" \
  --config "$CLIENT_CONFIG" --name "$SERVER_NAME" --spool "$SPOOL" \
  --target "$TARGET" --ticket "$TICKET" --expected "$EXPECTED"
```

The signed pull acknowledgement allows the exact worker task. It is not
completion evidence. The [sender](sender.md) delivers the validated result,
and the owner commits the matching receipt and pending event together before
returning a different acknowledgement. Reuse the same durable worker root and
spool for retries. If either is lost, stop and reconcile before retrying.
The [consumer](wake.md) must separately acknowledge the exact event.

## Reuse a source-aware lane

An operator can provision one private `kinds/<lane>.json` next to
`headless.json` for a versioned lane already approved in the receiver.

### Arming one follow-up

Use `dispatch --config /absolute/path/headless.json route --kind audit-v1 --after-task "$parent"`
to stage a locally approved follow-up for an existing task in the same project.
The command prints `armed` with the successor ID. It does not start the job.
The wake service must have `continuation_config` pointing at the same headless
configuration. It rechecks the source and policy before admitting the successor,
and requires a qualified predecessor with a consumed receipt and no blocker.
Each predecessor can have one successor. A routed successor can itself
become a predecessor. Every edge needs independent approval and a consumed,
successful receipt. The same lane cannot rerun its immediate parent's source.
Admission closes after the parent's configured timeout plus 120 seconds from
staging.

### Staging independent work

Use `dispatch --config /absolute/path/headless.json route --kind audit-v1 --ready-only`
to stage a source-bound item without a predecessor. The wake service checks
the immutable approval, current lane and source and can admit it within
120 seconds. Once admitted the task follows normal queue rules. Waiting
for a slot does not expire the task. This option cannot be combined with
`--after-task`. Previously recorded approvals do not become ready items.
The command returns an armed identity. Check the journal for admission,
execution and the resulting notification separately.

### Staging during a broker upgrade

Add `--on-renewal` to `--after-task` or `--ready-only` to record the exact
source and expected replacement binding before the worker reconnects.
This requires a locally approved broker release with the same executor package.
The admission window is 30 minutes from staging. No waiting process is needed.
The wake service rechecks the active producer and the authenticated peer's
exact lane registration. A status notice alone cannot grant admission.
A changed source, different binding or missed deadline leaves the request
unadmitted. Check the approved record and journal before issuing another request.

### Immediate submission

Run `dispatch --config /absolute/path/headless.json route --kind audit-v1`.
By default the operator adapter resolves the current revision. Only contracts
with `source_mode` set to `verified-history` accept an additional
`--source-id <40 lowercase hex digits>`. The producer first checks the
current clean source, then asks the same trusted verifier to establish the
requested published identity. Its tooling pin must match the current pin unless the installed
public portable verifier independently authenticates both pins inside the
same reviewed source-v2 range.
Enable this mode only for adapters that enforce approved ancestry and
publication. Commands, paths and caps remain fixed.

The submitting operator maintains one versioned JSON contract in private
source control. Provision the same JSON object and its independently approved
SHA-256 on both hosts before enabling the lane. Use UTF-8 JSON with sorted
keys, ASCII escapes, compact separators and no trailing newline. The
`dispatch_core.workloads.fingerprint` function computes this digest.

| Contract field | Meaning |
| --- | --- |
| schema, lane, revision | `dispatch-workload-v1`, lane identifier and positive revision number |
| capability | Versioned adapter identifier, for example `connectivity-v1` |
| inputs | Named data shared by the source check, action and validator, such as an origin and history floor |
| caps | Exact integer cpu, memory and disk charges and timeout in seconds |
| priority, exclusive | Worker priority and exclusive resource names |
| producer | Capability digest for the template with the sole key `source_argv` |
| executor | Capability digest for the templates with keys `argv` and `validator` |

Use `workloads.capability_digest(templates, runtime, project)` with the local
command templates and two absolute paths. It binds the executable bytes,
a hash of the canonical workspace path and, for isolated Python module
commands, the installed package’s Python sources. Authorize those digests
in the contract before deployment. Keep paths and executable files local.

The private producer file and worker target each specify `contract` (absolute
manifest path), `contract_sha256`, `capability`, `project` (absolute working
directory), `runtime` (absolute executable), `executable_sha256` and the
respective template fields above. Each argv list starts with `{runtime}`
and includes `{project}` and each named input exactly once as separate
tokens, e.g. `{origin}`. The validator also requires `{output}`. No shell
expansion occurs. Keep credentials outside the manifest and argument lists.

Discovery advertises the verified contract digest as the target binding
and checks the exact resource limits separately. A different adapter or
revision cannot claim that work. Drain outstanding offers before changing
the contract. Replace the old producer file and worker target together,
retaining the previous private configuration for rollback.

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

## Renew a bound installation

Keep an immutable copy of the last acknowledged contract and producer file.
For a drained upgrade, the receiver's private `renewals` list names the existing
route journal, lane and absolute authority file. That file identifies the
previous contract path (`previous`), saved producer path (`producer`),
live kind path (`active`) and reviewed `policy`. Policy pins
the peer, old and new module digests, installed Dispatch source digest,
executor templates and next contract without its executor digest. Compute
release fingerprints independently from the approved wheels. Never promote
values from a registration request into the approval policy.

For a Dispatch-only upgrade, set `previous_release` to the previously
authenticated Dispatch digest and keep both module digests identical. The
new release must differ. Only the contract revision may advance, by one.
The receiver verifies the previous peer, binding and measurement in the
same transaction that records the new registration. A lost reply can be
retried with the exact new measurement. Missing history fails closed.

For a reviewed source-v2 unittest ceiling on the same installation, save a
private immutable producer snapshot. Beside the lane authority, atomically
publish a mode 0600 file named `<current-contract-sha256>.review` containing
only `reviewed_pin` (the independently verified tooling commit) and `producer`
(the absolute snapshot path). Never take either value from a peer notice.
With peer status and lane renewal enabled, the idle poller checks at most
once per minute. The current binding selects the review. Both peers verify
ancestry and unchanged execution scope. Waiting or active work holds the
transition. A fresh challenge can recover a lost reply. The next contract
needs no new review until its approved tooling ceiling changes.

On the executor, enable that existing lane in the private poller configuration
under `renew_lanes`. Keep its old target declaration intact during staging.
On startup under the poller lock the new environment measures its own
interpreter, project path and installed modules. The peer must reproduce the
old binding and pass the new policy over a single-use authenticated challenge.
A changed interpreter or moved project needs a separate operator review.
The broker records the accepted revision before replying. Retrying a lost
reply uses a new challenge. This relies on the trusted peer and installer,
without hardware attestation.

Stop independent admission and worker processes before switching.
The poller lock only excludes other pollers. The receiver records the
verified producer beside its authority under `.accepted` and atomically
updates the active kind before replying. Resume submissions after the
worker has installed its matching binding and resumed discovery.
Keep the old service and policy available for rollback until then.

### Recover one missing stage contract

Use this read-only command only when both installations support recovery and
the broker still holds the active registered stage contract. Keep the lane
stopped. Supply the private poller configuration and an owner-only JSON file
containing exactly these fields.

* `previous` is the absolute path to the retained stage contract immediately
  before the missing revision.
* `binding` is its independently recorded canonical SHA-256.
* `report` contains the missing revision’s original `peer`, `release`, `project`,
  `runtime` and `package` measurements. Use retained verified records. If these
  cannot be established independently, stop.

```sh
python3 -IB -m dispatch_core.stage_recovery --config "$POLLER" --retained "$RETAINED"
```

Keep stdout private. The command checks a fresh authenticated reply against the
exact local scope, historical executor and current registration. It prints the
recovered contract without installing it or enabling a lane. Verify the digest
against the broker registration and the retained local command templates before
restoring the worker declaration through the stopped-service procedure. Normal
drain and renewal checks still apply. Recovery cannot skip revisions or
authorize a changed scope.

### Migrate an existing source audit

An operator may migrate a legacy source-connectivity target after a
versioned lane has registered the same installation. The existing receiver
renewal entry points to a private authority with the saved legacy kind as
`previous`, a versioned local producer template as `producer`, and the
original kind path as `active`. Its `dispatch-legacy-source-migration-v1`
policy pins the peer, release, package, original binding and producer digest,
registered lane and revision, and first contract with the same origin,
anchor, limits and audited source command. The verifier derives priority,
exclusive resources and executor identity from the authenticated original
target and the registered installation. A mismatch requires operator review.

Stop admissions, workers and the poller after draining the lane. In the
private intake configuration, map the lane to its original binding in
`legacy_migrate_lanes` and to the already registered installation lane in
`legacy_registration_lanes`. Set `legacy_contract_dir` to an existing private
directory owned by the worker. Run the installed module once.

```sh
"$PYTHON" -IB -m dispatch_core.poller --config "$CONNECTION" --migrate-lane "$LANE"
```

The command acquires the poller lock and refuses pending offers. Check both
active bindings before resuming admission. A source audit verifies published
Git history and does not run project tests.

## Return a source bundle for review

The receiver accepts review bundles only from its pinned peer. Each
`source_reviews` entry selects an existing route `journal` and the absolute
path of an operator-owned `authority` file. The default policy pins an
exact project, base and candidate on both hosts. For successive candidates
under one standing approval, the receiver sets `mode` to `standing`, `source`
to JSON null and `pin_kind` to `gitlink` for the approved base's
`verified_tooling` gitlink or `self` for a tooling base that is itself the
pin and has no such gitlink. Keep the approved paths and a unique policy
generation. The sender still selects the exact local source commit.
For standing extraction append `--source FULL_COMMIT` to the command below.
The sender discovers the
receiver’s pin, generation, allowed paths and size bound through a fresh
authenticated challenge. Local repository paths stay private.
Each uses its own absolute repository
path. Keep the policy private and remove the receiver approval to revoke it.

The sender uses only `project`, `base`, `source` and `repository`. The receiver uses `project`, `base`, `source`, `pin`, `generation`,
`repository` and `paths`. Use a single-head Git v2 bundle with the exact base
as prerequisite, at most 256 KiB. List each executable text file by its
exact path. A directory prefix only grants review of ordinary non-executable
text. The verifier checks every intermediate change. Executable modes remain
in the Git bundle, which is stored as private data. This rule does not apply
to job attachments.

Use the installed interpreter, an existing
private connection configuration and a private spool directory.

```sh
"$PYTHON" -IB -m dispatch_core.review "$LOCAL_APPROVAL" "$BUNDLE" send "$CONNECTION" "$SPOOL"
"$PYTHON" -IB -m dispatch_core.review "$POLICY" "$NEW_FILE" extract "$JOURNAL"
```

Run the first command on the sender and the second on the receiving host.
Retry lost acknowledgements with the identical bundle. A successful return
confirms durable review intake only. Extraction refuses an existing output
path. Neither operation creates a ref, runs submitted code, updates a
worktree, satisfies a test gate or authorizes publication.

### Renewing a public portable profile

For a drained portable installation retain the initial target and contract.
Move its lane from the worker's first-use `portable_enrollments` map to
`renew_lanes` once, before upgrading both wheels. Refresh its producer and
executor using the same authenticated renewal path as other lanes. Do not
leave the initial enrollment active against a replacement interpreter.

For published source only, an authorized revision can extend a fixed unittest
selection with `inventory_mode` set to `source-v2`, a trusted `tooling_origin`
and an independent `approved_pin` upper bound. Preserve all existing selection
fields. The original count and sorted ID digest seal the anchor inventory.
The producer checks the candidate against that inventory, and the worker
independently derives the exact set from its clean checkout. Collection and
execution must cover that whole set exactly once without omissions or skips.
The original tooling pin must precede or equal the source pin, which must
precede or equal the upper bound on the authenticated main history.
The receipt binds the new exact count and ID digest. This renewal cannot
change module names, driver, dependency, budgets or source permissions.

For Cargo the same published range applies to a locked recipe. Keep the
features, toolchain, lock digest, limits and exact selectors unchanged.
The worker checks each selected name against the compiled target listing
and the execution receipt. A new HEAD needs no replacement profile.

Historical selection requires separate explicit permission. During a
drained release upgrade with unchanged tooling, the receiver may set
`reviewed_history` to true and `source_mode` to `verified-history` in the
successor contract. The worker must independently list the lane in
`verified_history_lanes` before registration. Only an unchanged public
source-v2 test recipe qualifies. A pin increase cannot accompany this
transition. Private attachments and current-only lanes remain excluded.

### Private installed-wheel profiles

An operator can enroll a separate `portable-check-v1` profile with
`driver` set to `installed-wheels` and the source attachment enabled.
Use a dedicated project cache and an approved linear candidate ref.
Keep the public revision profile unchanged. The worker can preview the
signed shell with the existing poller `--preview-profile` command.
Inspect the anchor, allowed source paths, pin, paired selectors, expected
IDs, property prefix, extensions, overlay directory, helper digest and
caps before enrolling. Only the selection input permits up to 4096 UTF-8
bytes. The registration and transport limits still apply.

The isolated Linux worker requires unprivileged Bubblewrap and a private
`portable-runtime.json` beside the cache. Set absolute `interpreter`,
`helper` and `wheelhouse` paths. Provide `interpreter_sha256`,
`compiler_sha256` and `bwrap_sha256` for the operator Python, system C++
compiler and Bubblewrap. For `helper_sha256` and `wheelhouse_sha256`,
hash a compact sorted UTF-8 JSON object mapping each relative POSIX path
to its SHA-256, including the final newline after the object. Use a
dedicated helper directory containing only the reviewed adapter files
and a flat directory of pinned wheel archives. Keep both read-only.
No wheel is published. The worker must verify both archives and the
guarded test results before retiring scratch. A successful profile
preview does not qualify a build or prove host isolation.

### Require X25519MLKEM768 on a managed mailbox service

Both hosts must use a Python build linked to OpenSSL 3.5 or newer with
the hybrid group enabled. Test the installed pair with disposable peer
certificates before enabling it. While drained, set
`"required_tls_group": "X25519MLKEM768"` in the private poller and
receiver settings, then use the normal stopped-service installer. Omission
retains platform negotiation. A present but unknown name is refused.
Do not assume older releases enforce this setting.

The installer writes a fixed owner-only `dispatch-openssl.cnf` into
service state, records its hash and sets OPENSSL_CONF in the clean
runit or launchd environment before Python starts. No path or configuration
text comes from the peer. Keep this file protected like the launch script.
The profile restricts OpenSSL to TLS 1.3 and the single named group.
The transport checks the profile and rejects initialization unless an
in-memory classical-only peer fails group negotiation. A strict standalone
sender also needs the approved file in OPENSSL_CONF at process startup.
Never load an untrusted OpenSSL configuration. Routed job commands do
not inherit the service's OPENSSL_CONF.

This policy concerns TLS key establishment only. Pinned certificate
signatures and the P-256 receipt key remain classical. Do not rotate
identities or replace old ACKs during this upgrade. Before any new
identity epoch, agree on versioned trust pins and a distinct receipt
domain, test isolated peers and downgrade rejection, drain old claims
and retain verification of committed receipts under the original epoch.
