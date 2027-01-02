# User-scoped installation

Dispatch Core installs a user service from two reviewed wheels. It does not
create system accounts, configure a runit supervisor, start the service, or
establish peer authorization. The procedure below is for a Void Linux user
with runit installed and a dedicated user service tree. The operator owns the
configuration, journal, source and wheel provenance, and service lifecycle.
For other platforms the same installer selects launchd on macOS or desktop
autostart on Linux when no user runit link is present.

## Build and verify the wheels

Start in a clean, trusted Dispatch checkout at the reviewed commit, with its
exact `verified_tooling` gitlink initialized. Check that both working trees are
clean and record both commit IDs. A package version alone does not identify a
source revision.

```sh
git submodule update --init verified_tooling
git status --short
git rev-parse HEAD
git submodule status verified_tooling
git -C verified_tooling status --short
git -C verified_tooling rev-parse HEAD
```

Use a trusted Python 3.12 or newer build environment with pip and the build
backend required by each `pyproject.toml` already installed. For example,
with `BUILD_PYTHON` set to its absolute interpreter and `WHEEL_DIR` to an empty,
private absolute directory:

```sh
"$BUILD_PYTHON" -m pip wheel --no-index --no-build-isolation --no-deps \
  --wheel-dir "$WHEEL_DIR" ./verified_tooling .
sha256sum "$WHEEL_DIR"/*.whl
```

Select the single Dispatch wheel and single Verified Tooling wheel produced by
that build. Compare their SHA-256 values with independently approved artifact
digests before installation; merely computing a digest does not establish
provenance. These commands bind installation to exact wheel bytes; they do not
promise byte-for-byte reproducible builds. Review the source and build tools as
well. The installer validates wheel contents and uses the supplied revision as
operator-provided identity; it does not derive that revision from the wheel.

## Prepare and install on Void

Create owner-only configuration before registration. The Linux worker needs
`worker.json`; an outbound routed worker also needs `poller.json`.
Follow the [CLI guide](cli.md#blind-discovery-of-routed-work) for the locally
approved worker, lane, TLS and journal configuration. Keep secrets outside the
checkout. Setup validates the configured journal paths and private files, but
registration is not proof of an authenticated connection or a qualified job.

With default XDG paths, the service directory is
`$HOME/.local/state/dispatch-core/service` and configuration is under
`$HOME/.config/dispatch-core`. Owner-controlled, existing absolute XDG
overrides are supported. Set `SERVICE_DIR` to the selected state directory's
`dispatch-core/service`. To select a user runit tree, create the private
service directory and the `~/service/dispatch-core` symlink to that exact
directory before installation. For a first install, leave this new tree
unsupervised until registration finishes. A `down` marker prevents startup
but an active scanner can still create `supervise` before `run` exists.
Setup rejects this ambiguous state. Do not stop a shared supervisor, remove
its state, or use this procedure in a tree already scanned by another
supervisor. A conflicting desktop autostart registration is refused.

```sh
umask 077
SERVICE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/dispatch-core/service"
WORKER_CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/dispatch-core/worker.json"
install -d -m 700 "$SERVICE_DIR"
: > "$SERVICE_DIR/down"
mkdir -p "$HOME/service"
ln -s "$SERVICE_DIR" "$HOME/service/dispatch-core"
```

Create a fresh private bootstrap environment with Python 3.12 or newer; `-I`
does not import from a checkout. Its pip must support `--python`. Set
`BOOT_DIR` to a new absolute private path, `DISPATCH_WHEEL` and
`TOOLING_WHEEL` to canonical absolute wheel paths, and the two SHA-256
variables and `DISPATCH_REVISION` to the independently approved values. Check
both hashes before installing either wheel into the bootstrap environment:

```sh
umask 077
python3 -m venv --copies "$BOOT_DIR"
BOOT_PYTHON="$BOOT_DIR/bin/python"
printf '%s  %s\n' "$TOOLING_SHA256" "$TOOLING_WHEEL" | sha256sum -c - && \
printf '%s  %s\n' "$DISPATCH_SHA256" "$DISPATCH_WHEEL" | sha256sum -c - && \
"$BOOT_PYTHON" -m pip install --no-index --no-deps \
  "$TOOLING_WHEEL" "$DISPATCH_WHEEL"
```

Initialize a new, empty worker journal through the configured worker API
before setup; this validates the local target policy and creates the journal,
but does not launch a job. Set `WORKER_CONFIG` to the absolute private
`worker.json` path. For an existing queue, preserve its journal and use its
reviewed configuration and budget; do not replace it. Any other journals
referenced by optional receiver or wake configuration must already exist.

```sh
"$BOOT_PYTHON" -IB -c 'from pathlib import Path; import sys
from dispatch_core.cli import configured_worker
configured_worker(Path(sys.argv[1]))' "$WORKER_CONFIG"
```

Register the service with those same verified artifacts:

```sh
"$BOOT_PYTHON" -IB -m dispatch_core.setup install \
  --wheel "$DISPATCH_WHEEL" --sha256 "$DISPATCH_SHA256" \
  --tooling-wheel "$TOOLING_WHEEL" --tooling-sha256 "$TOOLING_SHA256" \
  --revision "$DISPATCH_REVISION"
"$BOOT_PYTHON" -IB -m dispatch_core.setup status
```

The bootstrap environment and the installed version are separate. Setup
stages a versioned environment without network access or global installation,
then writes the managed registration. Its status reports
`service_state: not_checked`; it does not check that the process is running.
For the new tree, start one unprivileged supervisor in a separate persistent
session as the same user. Use the existing user service manager for startup
across logins. Never start a second scanner over the same tree.

```sh
exec runsvdir "$HOME/service"
```

Once supervision is available, remove the marker for this service, request startup and inspect it:

```sh
rm "$SERVICE_DIR/down"
sv up "$SERVICE_DIR"
sv status "$SERVICE_DIR"
```

Check the actual authenticated registration and terminal receipt separately.
The generated service uses the versioned environment's interpreter and either
the configured poller or the local worker. It does not create a wake service.
See [notification delivery](wake.md) for the separate consumer.

## Upgrade and removal

Drain or reconcile active work first. Stop the service using the same user
supervisor and verify it is down before running setup:

```sh
: > "$SERVICE_DIR/down"
sv down "$SERVICE_DIR"
sv status "$SERVICE_DIR"
```

For an upgrade, repeat the wheel verification and `install` command with the
new exact artifacts, then start and check the service as above. Setup refuses
an active or unknown supervisor, live or uncertain journal state, unmanaged
changes, or a concurrent installer. It holds journal write locks across the
switch and restores the previous registration if the switch fails. Preserve the
previous verified artifacts for a reviewed rollback; do not replay held work.

To remove the managed registration after the same stopped and quiescent
checks, run:

```sh
"$BOOT_PYTHON" -IB -m dispatch_core.setup uninstall
```

Setup retains journals, configurations and staged versions. Once the
registration is removed, retire this service's link separately after confirming
that it points to the intended service directory:

```sh
rm "$HOME/service/dispatch-core"
```

The shared [Void account guide](../verified_tooling/docs/void-accounts.md)
describes separate privileged roles and their operator review boundary; ordinary
user-scoped Dispatch installation does not provision those accounts.

## Optional local agent configuration

Agent applications are not required for generic work. The optional
`install --agent-profile` preflights a private Codex, AGY or pinned
OpenCode conversation profile. Existing OpenCode conversations cannot be
delivered safely through that interface and remain held. Preflight does not start an agent or configure wake. See
[agent profiles](agent-profile.md) for their acceptance limits.

The optional [Void desktop recipe and integrity check](../packaging/void/README.md)
are separate from the service installation. Supply a trusted absolute executable
path for the selected client. Codex uses the configured client default.

Fresh receipt backends are separate, opt-in wake consumers. For AGY the
preflight `model` is `null` for the configured default or a single alias from
the trusted local `aliases` list. For OpenCode the `profile` includes
`provider` and literal loopback `base_url`; omit `model` for its configured
default or use the approved alias, optionally qualified as `provider/alias`.
The alias must be present in the locally verified configuration and endpoint
inventory. These are JSON fields, not shell arguments supplied by a job.
The [wake guide](wake.md#fresh-receipt-qualification) specifies the remaining
fields, dedicated home, tool restrictions, and separate hosted authorization.
Do not put credentials in these profiles or the repository.

## Incoming connections on macOS

After registration, `python -IB -m dispatch_core.setup status` reports the
read-only Application Firewall query for the installed Python executable.
Review any prompt for that exact receiver. A runtime change may require a new
decision. Setup does not modify firewall rules, and an allowed result does not
prove peer reachability or a successful TLS handshake.
