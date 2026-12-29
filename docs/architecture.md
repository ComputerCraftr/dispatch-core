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
