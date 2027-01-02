# Optional ChatGPT desktop package for Void

This downstream recipe targets a fresh x86_64 glibc Void Linux desktop.
The Dispatch worker can run without any agent application. Follow
[the worker setup guide](../../docs/setup.md) for the verified Dispatch and
VT wheel pair, private worker configuration and a single user runit service.
Check registration with the installed interpreter's
`python -IB -m dispatch_core.setup status` and a managed runit service with
`sv status "$HOME/service/dispatch-core"`. The separate
[VT account procedure](../../verified_tooling/docs/void-accounts.md)
covers AGY and isolated proof roles only. No system account is needed for
this package.

John Studnicka's template and updater are covered by the repository BSD
license. The [vendor application](https://learn.chatgpt.com/docs/linux/linux-app)
is proprietary. Keep the nonfree, restricted package local. Do not commit
or redistribute the application, its archives or generated XBPS packages.

## Check and build as a regular user

Install Git, Python 3.10+, curl and GnuPG. Follow the
[Void builder instructions](https://github.com/void-linux/void-packages#quick-start)
to prepare a fresh, trusted checkout at a reviewed commit. Set
`VOID_PACKAGES` to its absolute path. From the Dispatch checkout run the
following in a shell with error checking. The copy refuses an existing recipe.

```sh
set -eu
target="${VOID_PACKAGES:?}/srcpkgs/chatgpt-bin"
test -x "$VOID_PACKAGES/xbps-src"
mkdir "$target"
for f in template update.py update.sh; do cp "packaging/void/srcpkgs/chatgpt-bin/$f" "$target/"; done
cd "$target"
sh update.sh --check
```

No arguments also selects `--check`. It verifies the signed vendor index
and reports versions. `sh update.sh --verify-only` checks the archive SHA256
and detached signature, and caches the archive without editing the template.
The expected primary signing fingerprint is
`3BFA0E4AE8B8CC16A2D9BA684A3B4A566C4660E4`. Stop on mismatch.
If the signed release has advanced, use `sh update.sh --template-only`
separately and review the exact version, revision and checksum diff before
building. An older signed release cannot replace the template.

Run `sh update.sh --build-only` only with a reviewed matching template.
It bootstraps the isolated builder if necessary and enables restricted
packages for that build. It refuses existing package output. Record the
printed hash and verify the output under `hostdir/binpkgs/nonfree`.

## Optional administrative installation

Only after reviewing that local repository and the actual package, select
the exact package version printed by the tool as `TARGET`, including its
`chatgpt-bin-` prefix and revision. As the operator run
`xbps-install --repository="$VOID_PACKAGES/hostdir/binpkgs/nonfree" "${TARGET:?}"`
with normal administrative authorization. Review the transaction before
accepting it. The updater never invokes sudo or installs on the host.

Check `xbps-query -o /usr/lib/chatgpt/resources/codex` and
`test -x /usr/lib/chatgpt/resources/codex` before explicitly configuring
that absolute path. AGY and OpenCode require their own separately verified
executables and profiles. Report a missing client as unavailable and do not
substitute a different provider.

## Offline archive check

For an already acquired archive of the release pinned in this checkout, run
`python3 -IB packaging/void/preflight.py /path/to/archive` from the repository
root. This checks the reported architecture, libc and archive digest without
downloading anything. It cannot verify a detached signature or authenticate a
later reopening of the file. Use the updater for signature checks and keep
the package builder's checksum validation enabled. Retain the
[Void packaging license](VOID-PACKAGES-LICENSE) with the recipe.
