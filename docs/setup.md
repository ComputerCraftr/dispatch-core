# User-scoped installation

`python -m dispatch_core.setup install --wheel /absolute/pinned.whl --sha256 SHA256 --revision COMMIT --tooling-wheel /absolute/verified_tooling-0.1.0-py3-none-any.whl --tooling-sha256 TOOLING_SHA256` stages both offline wheels in a private per-user environment and registers one role: the receiver on macOS or the worker on Linux. Build the tooling wheel from the exact verified_tooling Git link of the Dispatch commit. Obtain and verify both wheel digests independently. The package version alone cannot identify a source revision. For each install, the revision is an operator-supplied identity, not a claim derived from the wheel. The invoking Python must have pip supporting `--python`. No network or global package installation is used.

Provide the owner-only `receive.json` or `worker.json` and initialize its referenced journals before installation. The installer checks both configurations when present. On macOS the files live under `~/Library/Application Support/dispatch-core`; on Linux they live under XDG data, config and state roots, defaulting to `~/.local/share`, `~/.config` and `~/.local/state`. Absolute, owner-controlled XDG overrides are accepted. Linux selects either the preexisting `~/service/dispatch-core` runit link or a desktop autostart entry, never both. The installer writes registration files but does not start or restart services.

## Incoming connections on macOS

Run `python -B -m dispatch_core.setup status` after registration. The
`incoming_connections` field reports the read-only Application Firewall query
for the installed Python executable. Review the macOS prompt for that exact
receiver. A runtime change may require a fresh decision. Setup never modifies
firewall rules. An allowed result establishes neither peer reachability nor a
successful TLS handshake. Verify the authenticated receipt before treating a
remote task as complete.

## Upgrade and removal

Before upgrade or uninstall, stop and unregister the service with the relevant user supervisor. The installer refuses an active or unknown supervisor, live or uncertain journal state, unmanaged changes, or another installer. It holds the journal write locks across the switch and restores the previous registration on a switch failure. Journals, configs and staged versions are retained. `python -m dispatch_core.setup status` checks the registration and reports `service_state: not_checked`; `python -m dispatch_core.setup uninstall` removes only the managed registration after the same stopped and quiescent checks.

Wake is separate from the worker and receiver. Agent applications are not required by generic setup. An explicitly selected coordinator profile must validate its trusted executable and exact conversation before setup changes anything. No agent bootstrap or proprietary installation is performed by this installer.

`install --agent-profile /absolute/private-profile.json` performs an optional, side-effect-free preflight of an explicitly selected Codex or agy profile before making setup changes. It checks the trusted executable and exact configured conversation using the agent-profile validator. It neither starts the agent nor configures or starts wake; use the separate wake configuration and service controls for that. Missing or invalid profiles fail before installation begins.

On x86_64 glibc Void, an operator may separately use a verified void-packages checkout containing `srcpkgs/chatgpt-bin/update.py` to verify the signed release and build or install the optional Codex application. Supply a trusted absolute executable in the profile (for example `/usr/lib/chatgpt/resources/codex` where applicable); missing or untrusted executables fail preflight. Setup does not download or install the application.
