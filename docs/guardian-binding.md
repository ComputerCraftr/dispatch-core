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
hierarchy with cpu, memory and pids. Require a locked nc-proof account with
a dedicated primary group, no other groups, /nonexistent and /usr/bin/nologin.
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
