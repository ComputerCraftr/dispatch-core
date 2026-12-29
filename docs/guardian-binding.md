# Linux proof permit integration (review only)

The binding library is inactive. It installs no entry point and grants no
execution authority to staged candidates.

The trusted controller must select a locally approved execution lane and
binding, source path policy, anchor, pin, ordered session tuple, adapter,
interpreter, launcher environment and runtime digests independently of the request. The examples in
the tests are fixtures. Neither staging role defines a production session list.
The controller must verify the attached candidate and build the sealed snapshot
before admission. Supply its measured digest and the original monotonic job
start time from the controller. Protect the transport configuration and all
authority inputs from both the client and the sandbox.

Use a separate ExitStack per claim. Pass capture_spawn as the callback factory
for VT run_group's on_spawn on the actual fixed launcher, before reaping.
Keep the stack open through service and retirement. Do not derive Launcher
from a connecting peer, a supplied PID or an outer worker process.

The trusted launcher environment must be a separate read-only squashfs
mount with no writable overlays or symlinks. Pin its complete measured
contents, including startup files and installed Python modules. Verify
the platform interpreter and its base installation independently.

After VT service preflight and socket readability, the controller can call
`Admission.serve_bound` on that connection. It authenticates the lease before
and after checking the seal, leaves the packet queued for VT and calls the
shared supervisor on the same socket. The controller supplies a context
manager that serializes renewal outside the reaper and drains callbacks
before returning. Any exception terminates renewal.
A previous permit remains bounded by its last verified deadline and the
original 680-second job cap. Never resume an interrupted generation.

The current bridge cannot revoke an earlier permit before its deadline.
Deployment still requires trusted spawn and service wiring, verified
revocation and bounded seal scans, target kernel pidfd checks, the sealed
runtime and snapshot builder, a locked proof identity and independent
kernel, dependency and AFP verification. A permit or exit code cannot
substitute for verifier evidence.
