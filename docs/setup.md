# User-scoped installation

Run this command from an environment where Dispatch Core is already installed.
The isolated `-I` flag does not load the module from a checkout. Install both
pinned wheels into the private user environment:

```sh
python -IB -m dispatch_core.setup install \
  --wheel /absolute/dispatch_core-0.1.0-py3-none-any.whl --sha256 DISPATCH_SHA256 \
  --tooling-wheel /absolute/verified_tooling-0.1.0-py3-none-any.whl \
  --tooling-sha256 TOOLING_SHA256 --revision COMMIT
```

Build the tooling wheel from the exact `verified_tooling` Git link of the
Dispatch commit. Obtain and verify both wheel digests independently. The package
version does not identify a source revision. The revision supplied to setup is
an operator-provided identity, not a claim derived from the wheel. The invoking
Python must have pip with `--python` support. Setup uses no network or global
package installation.

Provide the owner-only `receive.json` or `worker.json` and initialize referenced
journals before installation. Setup checks both configurations when present. It
registers the receiver on macOS and the worker on Linux. A private `poller.json`
selects the outbound poller for the Linux service.

On macOS the files live under `~/Library/Application Support/dispatch-core`.
On Linux they live under XDG data, config and state roots, defaulting to
`~/.local/share`, `~/.config` and `~/.local/state`. Absolute, owner-controlled
XDG overrides are accepted. Linux selects either the preexisting
`~/service/dispatch-core` runit link or desktop autostart, never both. Setup
writes registration files but does not start or restart services.

## Incoming connections on macOS

Run `python -IB -m dispatch_core.setup status` after registration. The
`incoming_connections` field reports the read-only Application Firewall query
for the installed Python executable. Review the macOS prompt for that exact
receiver. A runtime change may require a fresh decision. Setup never modifies
firewall rules. An allowed result establishes neither peer reachability nor a
successful TLS handshake. Verify the authenticated receipt before treating a
remote task as complete.

## Upgrade and removal

Before upgrade or uninstall, stop and unregister the service with the relevant
user supervisor. Setup refuses an active or unknown supervisor, live or
uncertain journal state, unmanaged changes, or another installer. It holds the
journal write locks across the switch and restores the previous registration on
a switch failure. Journals, configs and staged versions are retained.

`python -IB -m dispatch_core.setup status` checks the registration and reports
`service_state: not_checked`. `python -IB -m dispatch_core.setup uninstall`
removes only the managed registration after the stopped and quiescent checks.

## Optional agent profiles

Wake is separate from the worker and receiver. Generic setup does not require an
agent application. `install --agent-profile /absolute/private/profile.json`
performs a side-effect-free preflight for an explicitly selected Codex or agy
profile before making changes. It validates the trusted executable and exact
configured conversation. Missing or invalid profiles fail preflight. It neither
starts an agent nor configures or starts wake. Use the separate
[notification guide](wake.md) for wake configuration.

On x86_64 glibc Void, an operator may separately use a verified void-packages
checkout containing `srcpkgs/chatgpt-bin/update.py` to verify the signed release
and build or install the optional Codex application. Supply a trusted absolute
executable in the profile, such as `/usr/lib/chatgpt/resources/codex` where
applicable. Missing or untrusted executables fail preflight. Setup does not
download or install the application.
