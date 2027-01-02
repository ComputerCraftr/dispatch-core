# Documentation

Choose a route based on what you need to do.

## Install and use

- [User-scoped installation](setup.md) covers building and verifying pinned
  wheels, Void user runit registration, and safe upgrade or removal.
- The [CLI guide](cli.md) includes a local smoke example, blind discovery and
  the source-aware workload contract.
- [Sending a result](sender.md), [notification delivery](wake.md) and optional
  [agent profiles](agent-profile.md) describe receipts, acknowledgements and
  their limits.
- [Broker expiry reconciliation](expiry-reconciliation.md) explains how held
  claims are reconciled without replaying work.

## Architecture and development

- [Architecture](architecture.md) describes queue, authority, transport and
  process ownership boundaries.
- [Development and validation](development.md) covers checkout, local controls
  and the shared quality gate.

These guides describe the checked-in implementation. A reviewed revision is
not evidence that a host has installed, started or qualified it.
