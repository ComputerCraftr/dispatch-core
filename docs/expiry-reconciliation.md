# Broker expiry reconciliation

A broker expiry status is a fresh, nonce-bound request and an authenticated
reply for one exact offer, worker identity and claim generation. The broker
reports expiry only after the corresponding expiry receipt is committed.
Missing, stale or unauthenticated replies keep the local reservation held.
Queued work starts only after an authenticated current lease response, and the
child checks again before claiming work. A result already completed locally is
sent normally first; an expired broker offer is closed without sending a new or
fabricated result.

Future Linux worker attempts record `scratch-records/<nonce>.tree` only after
every started subprocess group has reported exclusive-subreaper retirement and
the claim's owned scratch has been retired. The owner-private JSON has schema
`dispatch-tree-retired-v1`, the full local claim (task, epoch, nonce, PID,
process start and boot identities), `scratch_sha256` matching the existing
`<nonce>.retired` receipt, and the number of retired groups. Reconciliation also
requires no remaining scratch journal or intent and a dead-owner generation
fence. This record is local trusted-supervisor evidence, not a certificate
against a malicious process with the same user identity. The worker retains the
actual authenticated broker exchange and marks the local claim `expired`, with
no result output or replay.

With the normal poller stopped, run the staged version's
`python -IBu -m dispatch_core.poller --config /absolute/private/poller.json --reconcile-only`.
It takes the same poller lock, launches no work, and reports counts closed and
held. A crash after the worker transaction but before the poller checkpoint is
recovered idempotently on the next run. An absent or uncertain proof remains
held. Older `.retired` scratch hashes alone do not prove descendants retired;
keep those claims and evidence until an independent, authenticated exact-claim
whole-tree verifier is available. Do not create a marker or change the database
by hand.

## Upgrade with a legacy hold

Stop the user poller after current jobs drain. Use the staged paired wheels'
normal installer while the authenticated receiver is available. For a stopped
Linux poller the installer takes the exclusive poller lock, checks the pending
offer and local owner generation, confirms owner death and the private scratch
retirement digest, and requests fresh authenticated broker expiry. A live owner,
unknown boot identity, missing offer, foreign input or unverifiable response
blocks the switch. A claim with a tree record goes through normal reconciliation.

An expired legacy claim without a tree record keeps its local running row,
nonce, resource charges, pending offer and scratch evidence. The installer
records the authenticated response and sets the route phase to `quarantined`.
It checks the entire running set again at the switch. This permits other slots
to work. It cannot authorize replay, release, a successful result or uninstall.
Reinstalling rechecks the existing hold. Only independent matching evidence of
whole-tree retirement permits the normal reconciliation transaction to release
the reservation.
