# Dispatch Core

Dispatch Core queues bounded work for locally approved commands and delivers
validated results over authenticated connections. A worker claims jobs, a
receiver records receipts, and a separate notification consumer acknowledges
committed events. Source selection, command policy and authorization remain the
operator's responsibility.

## Start

The supported runtime is Python 3.12 or newer on POSIX. For a checkout, initialize
the pinned Verified Tooling submodule and inspect the CLI:

```sh
git submodule update --init
python3 -B -m dispatch_core.cli --help
```

Use the [installation guide](docs/setup.md) to provision pinned offline wheels
and private configuration. The [CLI guide](docs/cli.md) includes a local smoke
example and the routed-work contract. OpenSSL is needed for authenticated TLS.

## Documentation

The [documentation index](docs/index.md) links usage, notification delivery,
architecture and development checks. Repository documentation describes the
reviewed source. It does not establish which revision is installed, running or
connected on a particular host. Check the installed pins and service state before
using a deployment.

Dispatch Core is BSD-3-Clause. The initial notification, transport and launchd
modules derive from ComputerCraftr/verified-tooling at
`da7923f9d58fb6a3d7f59fe4dd5491c8f42b3987`.
