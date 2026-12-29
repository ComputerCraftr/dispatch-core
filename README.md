# Dispatch core

Private extraction candidate. The name is provisional. There is no public install target.

This first slice provides an SQLite delivery journal, bounded mutual-TLS frames and
a launchd template. It does not start services, execute commands or authorize work.
A local handler verifies each opaque packet, commits its effect durably and returns
a 32-byte acknowledgement. Peers are configured by certificate fingerprint.
Notification identity binds the task, generation and evidence digest. An ambiguous
send must be reconciled against consumer evidence before another dispatch.

Run `python3 -I -B -m unittest discover -s tests` after installing this package,
or `python3 -B -m unittest discover -s tests` from this checkout.

## Migration boundary

The source is BSD-3-Clause code extracted from ComputerCraftr/verified-tooling
at da7923f9d58fb6a3d7f59fe4dd5491c8f42b3987. The initial modules derive from
ci_plan/notifications.py, receipt_service.py and receipt_launchd.py. The original
license is retained. No credentials, endpoints or private state belong here.

* Keep the existing work table and WAL journal. Producers commit a qualified
  task and its notification in the same transaction. A single consumer can
  claim each attempt. Unrelated tasks remain independently claimable.
* Move claim leases and the sender spool next, preserving existing packet
  identity through an injected codec. Keep a single process lifecycle owner.
  Require concurrent claimant, lost ACK, process death, FIFO and restart
  controls before changing a live service.
* Keep eligibility, source and execution validation, release rules and agent
  authorization in consumers. No broker callback may run instructions supplied
  by a packet. Native supervisors select a fixed local driver and private config.
* Before deployment, verify a clean install from an immutable pin and replay
  against a disposable journal. The staging package has no independent worker,
  runit installation, remote listener or automatic agent wake enabled.
