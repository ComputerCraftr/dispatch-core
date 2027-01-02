# Optional Void Linux package recipe

This source-only recipe packages a proprietary ChatGPT desktop archive. It is
restricted and nonfree; the recipe does not grant redistribution rights. Review
the vendor terms and local package policy before use. This repository contains
no vendor archive or credentials, and this recipe is not part of Dispatch's
installation or runtime.

The recipe is copied without modification from `srcpkgs/chatgpt-bin/template`
in the approved source-only Void packaging change `a933b32e22863f1ea5fff9eb26beca9d2b07bfbd`,
parent `7ae7144e4433113a155fabc0e2893e22d8ed4a3a`. Its source handoff bundle
was verified against that upstream parent; the Void source license is retained
in [VOID-PACKAGES-LICENSE](VOID-PACKAGES-LICENSE). The recipe declares its
vendor payload proprietary and pins its version and SHA-256 together. The
checksum identifies the archive; it is not a vendor signature or an assurance
that its contents are safe.

On the target host, the optional preflight checks native x86_64 Linux, glibc,
and the SHA-256 of an already acquired regular local archive:

```sh
python3 -B packaging/void/preflight.py /path/to/already-acquired-archive
```

This check neither downloads nor installs anything. The reported architecture
does not establish whether the process is running under emulation. It verifies the descriptor
it reads, not a later reopening of its pathname; the package builder must perform
its own checksum verification. Building is a separate operator action using a
reviewed Void `xbps-src` checkout and the restricted package policy. The recipe
uses `archs="x86_64"`; musl builds are not supported. Verify current vendor
availability, payload compatibility and terms before building. Neither this
preflight nor the recipe invokes AGY, OpenCode, Codex or any provider.
