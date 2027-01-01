# Architecture and trust boundaries

Dispatch Core admits work only from locally configured targets or approved
routes. A target fixes the command, validator, working directory, time budget
and resource charges. Charges control admission. They are not operating-system
resource limits. The validator must produce a nonempty receipt for a result to
qualify.

For routed work, the owner authorizes a versioned lane and a workload contract.
The worker discovers matching work over pinned mutual TLS, advertises its
available capacity and verifies its local binding. A route carries source and
resource identities, not an arbitrary command. The operator remains responsible
for approving the local adapter and for its source and result checks. See the
[contract and discovery guide](cli.md#reuse-a-source-aware-lane).

The queue stores work, claim generations and receipts in SQLite transactions.
An exact acknowledgement records delivery. A lost acknowledgement does not
justify executing the work again. The separate wake consumer handles a committed
notification and acknowledges only its exact event. Unknown outcomes remain held
for reconciliation. [Notification delivery](wake.md) describes those states.

The CLI supervisor verifies its process group before reporting retirement.
Generic callbacks are trusted to retire their own children before returning.
On the supported exclusive Linux path, the subreaper also checks adopted
children and owned task scratch. A dead owner, elapsed lease or missing response alone does
not prove every descendant retired. Keep uncertain claims and evidence. See
[expiry reconciliation](expiry-reconciliation.md). External filesystem quotas
are needed for a hard transient output limit.

The service uses the pinned Verified Tooling package for process supervision.
The initial notification, transport and launchd modules derive from that project.
See the [README](../README.md) for the source pin and license.

## Local runner contracts

An owner can use `opaque-runner-v1` in a paired `dispatch-workload-v1` contract.
Bind the local producer, runner and validator command templates, executable
digests, project directories, immutable inputs and exact resource limits.
The producer's `current` and `verify SUBJECT` operations must emit identical
bytes for the same work. Their JSON contains only `subject` (32–128 lowercase
hex digits) and `request` (1–15,500 bytes encoded as lowercase hex). A subject
must uniquely identify the work in that profile. No field selects a command,
environment or working directory.

Dispatch adds the four bound limits and delivers the canonical envelope
through `DISPATCH_PARAMETERS_FILE` in private scratch. The runner emits its
result on stdout. The independent validator receives the same parameters
and the result file at the local `{output}` slot. It must check the full
request and output, exit successfully and emit a nonempty bounded receipt.
Only that receipt can qualify the fenced claim. A validator must treat the
request as untrusted data and reject omissions, stale work and empty results.

The pinned VT portable adapter owns the Git, tooling ancestry, Cargo and
unittest rules. Published source profiles use this envelope while retaining
their existing capability name. Existing v1 approvals and receipts retain
their original bytes for replay. Private attachments and protected proof
profiles stay on their separate restricted paths. Drain outstanding work
before replacing either installed package or its paired bindings.
