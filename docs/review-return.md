# Returning a single source review

This opt-in exchange uses the existing outbound poller and enrolled mTLS
receiver. Both hosts must independently approve the same fixed review.
Omitting the two settings leaves the exchange disabled. It grants no job,
ref update, checkout, import into a project, or execution permission.

* The receiver's private JSON accepts one optional `review_export` object
  containing `journal` (an existing routes journal), `authority` (a private
  fixed review policy path) and `bundle` (a private regular Git bundle path).
* The poller's private JSON accepts one optional `review_pull` string pointing
  to its local fixed review policy. Use absolute canonical paths and mode 0600
  under owner-only directories. Keep the export and both policies stable
  through confirmation.
* Both policies use the existing `project`, `base`, `source`, `pin`,
  `generation`, `repository`, `paths` schema. Only the local repository
  path differs. The exporter has the source and base objects. The recipient
  needs the trusted base. Use a fresh positive generation, a single direct
  child, an unchanged verified_tooling gitlink, and exactly two named new
  UTF-8 Python files in mode 100644. No prefixes or standing approvals.
  The existing review bundle format is required. This route caps the bundle
  at 65,536 bytes and never fragments a larger payload.

The poller checks after idle discovery. Each request contains the
`dispatch-review-pull-v1:` prefix, a SHA-256 scope binding both certificate
pins and the ordered policy fields except local paths, and a fresh 32-byte
challenge. The receiver binds the packet digest to the scope in
`review_return` at startup. It returns a framed HMAC over the request and
canonical review packet followed by that packet. Both ends independently
check the bundle digest, object graph, tree, parent, gitlink and changes.

The poller durably stages verified bytes in its own `review_return` before
appending an ACK to a subsequent challenge. The ACK authenticates the prefix,
scope, existing review ACK domain and exact packet. The receiver commits the
ACK before returning an authenticated empty response. Once committed, only
identical ACKs can recover a lost confirmation. Fresh reads fail closed.
The client then commits to the existing `review_inbox` and clears its pending
copy. A crash between local commits resumes idempotently. No job or wake
receipt is generated.

For isolated operator review only, use the installed interpreter with
`-I -B -m dispatch_core.review AUTHORITY NEW_BUNDLE extract SPOOL/poller.sqlite`.
The output path must be new. Extraction revalidates and writes a private
bundle without evaluating it. Retain both journals and remove the optional
settings during a reviewed configuration update after confirmation.
