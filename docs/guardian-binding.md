# Linux proof permit integration (review only)

These library hooks require the paired VT guardian service, revocation and
scan deadline APIs. Keep the former standalone service disabled. Neither
source staging nor a peer message authorizes proof execution.

1. While unprivileged, after verifying and importing the bounded candidate
   in the isolated Git cache, call `Approval.from_profile` with the approved
   `dispatch-workload-v1` contract, its independent binding digest, the
   separately reviewed source identity and the local immutable image digests.
   The exact capability is `guarded-proof-v1`, with exclusive resource
   `proof` and a `sha256-bytes-v1` attachment. The selection is the canonical
   VT proof policy JSON. It binds the candidate role and paths, ordered
   sessions, session timeout, caps and launcher digest. The local identity
   binds source, tree, base, tooling pin, devtools subtree and sessions.
   Recheck the sealed snapshot against that authority before launch. Never
   invoke Git in a root process or deserialize approval from an offer.

   A trusted local controller selects the approved execution lane, binding,
   path policy, anchor, pin, ordered sessions, interpreter, adapter and sealed
   environment digests independently of the request. Verify the attached
   candidate, manifest, dependencies and original monotonic start before
   building the immutable snapshot. Test inventories are fixtures only.
2. Use a separate ExitStack per claim. Supply capture_spawn as the callback
   factory for VT run_group on_spawn on the gated fixed launcher. Keep its
   pidfd through retirement. Never pin the connecting peer as its own
   authority. The controller must own the gate independently of the job.
3. Call serve_controller with that Admission, the local one-shot gate
   release and the serialized trusted renewal context. VT listens before
   release. The launcher must already be the approved isolated Python image, blocked
   before receiving its request. Dispatch verifies its image, environment,
   live lease and pinned identity before releasing the request gate,
   authenticates the matching socket and calls serve_bound. The lease loop
   must run outside the reaper and drain before returning. On failed renewal,
   service failure or nonzero exit, fence the generation and retain the charge.
   A revocation I/O failure requires quarantine. Do not resume a failed claim.
4. After successful retirement, the independent verifier must finish within
   the remaining lease. A zero exit alone grants no proof credit.

## Operator approval gates

Require paired reviewed wheels, a separately reviewed gate and root authority
entry point, working SO_PEERPIDFD and a root-owned cgroup v2 control/jobs
hierarchy with cpu, memory and pids. Follow the pinned
[Void account procedure](../verified_tooling/docs/void-accounts.md) for
the locked nc-proof and nc-verifier users. Run the account check before
activation and match the reviewed controller UID and proof UID/GID to
the local policy. The AGY account has no role in proof admission.
Keep the controller identity, credentials and other jobs inaccessible.
The root-only /etc/dispatch-guardian/policy contains controller UID, proof UID,
proof GID and approved PID ceiling. Follow VT docs/guardian-service.md for
the runtime hash, root-only fences and private leased ext4 or XFS mount.
Use separate read-only nodev,nosuid SquashFS mounts for the measured launcher
environment and runtime. Verify base Python separately. No writable overlays
or symlinks. Require independent kernel, dependency and AFP observations,
ordered theories and hashes bound to the retired generation. Preserve four
CPUs, 6 GiB RAM, zero swap, 12 GiB scratch, 300 seconds per session and
680 seconds overall. Obtain explicit host approval before activation.

## Native acceptance still required

Use two disposable jobs in separate cgroups. A uses the exclusive proof
slot with a pipeline and a grandchild in a separate session. B is an
independent ordinary workload with a progress counter. After a confirmed
renewal, interrupt only A's verified owner or withdraw its lease. Require a
revoked generation, rejected late renewal and acceptance, populated=0,
waitid-confirmed child retirement and matching fence before deleting A's
scratch or releasing its charge once. Preserve B's identity, progress,
scratch and normal completion. On uncertainty retain A's reservation.
No unrelated process, historical claim or real proof is a test target.

## Installed one-shot controller

Build the Dispatch wheel against the exact verified_tooling gitlink. Install
both hash-locked wheels offline into the image at their final absolute paths.
Verify the wheel inventory, interpreter digest, module origins and policy
before sealing. Never relocate a writable build venv into the live slot.
The admitted controller runs the following fixed command as a dedicated
Linux system authority, once per protected claim.

```
/opt/dispatch-guardian/venv/bin/python -I -B -m dispatch_core.guardian_entry bound
```

This is a pipe protocol. Do not run it interactively or register an always-on
runit unit. In particular, the old unbound serve script cannot launch it.
Only the trusted admission service may supply stdin, a root-owned private
anonymous pipe. It writes a bounded canonical routing.encode object without
a trailing newline and closes the writer. Fields are the exact encoded offer
object under `offer`, the original monotonic `started_ns`, host `boot` ID,
the independently measured `snapshot` hash and absolute `scratch` path
`/var/lib/dispatch-guardian/clients/<task>-<generation>`. The last directory
is private to the control UID with a protected parent. Never pipe a worker
message directly to the controller.

### Host authority

1. Qualify the account, mounts, pidfds, private cgroups and sealed
   client and runtime described in the
   [paired service guide](../verified_tooling/docs/guardian-service.md).
   Require a root-owned /usr/bin/setpriv. Keep the controller and job IDs
   separate. A trusted host installer must independently provision a root-only
   /etc/dispatch-guardian/transport.json for lease status with pinned peer
   and local worker identity and protected OpenSSL and certificate paths.
   Do not point it at user-writable configuration or expose it to the client.
2. Under /etc/dispatch-guardian, `approvals/<source>.json` is an independently
   reviewed private serialization of Approval. Use the same audited
   `from_profile` inputs as the unprivileged check. Under `scopes/<source>`,
   install the independently derived source, tree, base, pin,
   dependencies_sha256 and ordered sessions with name and ordered theories.
   The controller checks scope before releasing the client. The authority
   must verify the staged bytes against Git and the request before creating
   the pipe. A remote receipt may not establish this mapping.
3. The parent holds the launcher pidfd and gates stdin. A fresh isolated
   child owns the cgroup and subreaper and only inherits the authenticated
   client socket. The parent renews permits from authenticated lease status.
   On loss it fences the generation and leaves time for supervised retirement.
   Keep an external watchdog for blocked system calls. An uncertain exit
   retains the reservation.
4. The independent native observer must finish capturing real dependency,
   kernel and AFP evidence outside the writable job before review. Under
   /var/lib/dispatch-guardian/observations/<request-digest> it atomically
   publishes protected `dependencies`, `N.kernel`, `N.afp` and canonical
   `observation.json` matching the VT Observation schema. No path is supplied
   by the job. Review rehashes every raw capture, compares the expected scope
   and publishes through accept_review only after the retirement check.
   A signed exit status, arbitrary JSON or a copy of ML-written logs is
   insufficient. The controller does not itself produce native observations.
5. Keep ordinary pollers unprivileged. No proof registration is enabled by
   installing the wheels. Halt before host changes until the trusted staging
   and native capture producers are independently qualified. Run the
   isolation trials above before enabling real jobs. Retain all uncertain
   fences for supported recovery.

### Admission and protected capture handoff

Use `dispatch_core.guardian_admission.admit(offer, started_ns=...)` only
from the trusted Linux reservation owner, using the original local monotonic
start. The caller must retain the reservation and the original boot identity.
The ordinary poller must never invoke a privileged executable. The entry
point takes no user command, image path or time extension.

Before admission the host authority needs the following inputs.

* Independently verify the source-only bundle, ancestry, exact tree and
  initialized tooling revision outside the privileged process. Export a
  fresh, ordinary file tree into the protected slot at `input/checkout`.
  Install a private `/etc/dispatch-guardian/exports/<source>` JSON object
  with exactly `source`, `tree`, `pin`, `base`, `bundle` (SHA-256) and
  `checkout_sha256` (VT guardian_seal.measure over the independently
  approved export). Never derive authority from a worker-supplied digest.
  No Git operation runs as root. Keep the 36 existing parent heaps separate
  and read-only, selecting only compatible heaps for the sealed image.
* Prepare a fresh empty controller directory with mode 0700 under
  `clients/<task>-<generation>`. Keep the root-owned input directory
  readable inside the sandbox. The controller checks the protected scope,
  measures the export, creates the request exclusively and seals the pair.
  It checks the authenticated reservation again before opening the one-shot
  pipe. Any partial state requires reconciliation before another attempt.
* Inside the sealed image the fixed entry must map the logical checkout
  and proof paths in the request to `/input/checkout` and `/work`. Never
  expose host paths or the authority configuration to ML. Stage and run
  within 650 seconds from the original start, including seal checks. Only
  after successful supervisor retirement can review use the final 30 seconds
  of the 680-second budget. A shorter authenticated deadline takes precedence.
* The isolated supervisor requires a local `VerifierPeer` before starting
  the proof forest. The command line has no provider and refuses execution.
  A future reviewed host launcher must pin the separate verifier with
  `pin_launcher` at spawn, retain its pidfd and supply the controller end
  of its private Unix sequenced-packet channel. Never accept these values
  from an offer. The peer must connect after dropping privileges. The
  controller checks the kernel peer UID, pidfd, start time, boot and
  admission identity at setup and around result collection.
* Keep the ML sandbox on the original VT command. The verifier command
  reuses the VT isolation flags with a separate writable directory and a
  single private socket. An operator-supplied provider must register the
  callbacks before the supervisor starts. Registration alone must never
  start Java outside the fenced leaf.
* Both sandboxes must join the **same** VT claim leaf before executing.
  Keep the existing exclusive subreaper and pidfd owner. The kernel
  checks require the recorded device and inode, CPU quota 400000/100000,
  6 GiB memory, no swap and the approved PID limit. No additional resource
  allocation or new timer is available. Refuse an unverified membership,
  process identity, namespace or image. Authenticate the peer on each setup
  and on both sides of the handoff.
* At the last live callback, close and checkpoint each private Store.
  Supply one borrowed file descriptor and authenticated SHA-256 per
  target over the verifier channel. The controller streams a fresh 0400
  copy onto the same lease volume. It gives the verifier a read-only
  descriptor for this copy, never a writable handle or a path from the
  job. The adapter must use Isabelle `Store.read_build_uuid` on this
  exact copy with no fallback store. Finish within the original execution
  budget and serialize all callbacks before exiting. Keep the descriptor
  alive through the call and close it in the adapter on every exit.
* Only after the guardian reaps the entire leaf may the controller compare
  the retirement fence with the live capture, recheck the protected inode,
  join the enrolled graph and seven mandatory rules, and publish. Review
  never contacts a process that should already be dead. Only VT
  `accept_review` can grant credit. Retain interrupted records and capacity
  for reconciliation.

### Host provisioning for operator review

1. Review the paired wheels, runtime seal, source export and policy above.
   Provide the nc-verifier UID and matching private GID, distinct from
   the controller and proof account. Under the 12 GiB lease mount reserve
   root-owned `native` mode 0700 and an empty verifier-owned `verifier`
   mode 0700. Neither is visible to the ML sandbox. Budget the original
   databases and protected copies together.
2. Seal `/bin/java`, the fixed `/bin/verifier` entry, the observed JVM
   classpath and the `/observer` mount point in the reviewed runtime.
   Provide only a root-owned Unix sequenced-packet socket at
   `/run/dispatch-guardian/observer` with a dedicated verifier group,
   mode 0660. Keep all broker keys, environment and descriptors out of
   both sandboxes. Use the exact PATH, HOME and TMPDIR in the command.
3. The fixed VT launch gate currently drops to one UID before invoking
   the ML sandbox. The paired launch gate and JVM endpoint are still
   required. They must pin the verifier independently
   at spawn, place both siblings before either runs, close inherited
   descriptors and separate the ML protocol from the observer channel.
   Do not substitute an unsupervised JVM, a second claim, or a stock JVM
   that launches ML under its own credentials. Keep the installed entry
   disabled until operator approval and the following trials.

### Controller side of the native channel

The controller uses `guardian_channel.Verifier(register, connected)`.
The trusted launcher must register the fixed sandbox command locally and
return an already connected Unix sequenced-packet socket or `None` without
blocking. The launcher owns the socket and independently pinned JVM pidfd.
The controller never accepts an executable, PID, path or lease from a packet.
The installed command has no paired launcher and remains disabled.

Each verifier packet is canonical Dispatch JSON with exactly `binding`,
`kind` and `body`, at most 128 KiB including encoding. Replies are arrays
of binding, kind and value. Every packet requires kernel credentials
matching the authenticated peer. Only a target carries a descriptor.
The existing controller tick drives the exchange within the current lease.

1. Wait for `begin` with the request digest. Echo its fresh execution
   binding throughout. Send `setup` with each live session name and wait
   for `started` before continuing that callback.
2. After all setups, send `graph` with the exact native graph string and
   integer `exit`. Send one `target` per enrolled session in order with
   `name`, `uuid`, native `packet` string, `sha256` and the checkpointed
   database descriptor. An oversized capture remains unqualified.
3. For every `read` reply, use the attached read-only protected descriptor
   and the supplied session and challenge. Respond with `uuid` containing
   `name`, `challenge` and the actual Store `uuid`. A cached or unsolicited
   reply cannot satisfy the fresh challenge. Wait for `sealed` before exiting.
   This acknowledges the handoff only. Credit requires exact forest retirement
   and independent review.

### Required isolation trials before activation

For Isabelle2026 `096842708b28`, inspect `src/Pure/ML/ml_process.scala`
and `src/Pure/System/{scala.scala,isabelle_system.ML}`. The stock launcher
copies the environment, exposes process options including Bash server
credentials and supports ML calls into Scala services. A private socket
alone cannot separate these authorities.

Before enabling the provider, verify the sealed JVM image and restrict its
protocol handlers and callable services to the reviewed set. In a disposable
trial prove that ML cannot invoke privileged JVM or Bash services, read the
verifier process state, inherit secrets or control descriptors, write the
private database, or modify the read-only parent heaps. Give the verifier
and ML separate unprivileged identities and isolated process environments.
Check for denied access with disposable canaries. Require a fresh target,
reject a cached target without setup, and repeat with a revoked peer and
a surviving independent sibling as described in the
[VT qualification procedure](../verified_tooling/docs/guardian-service.md).
The host launcher, protected database handoff and these trials still require
separate provisioning and operator approval.
