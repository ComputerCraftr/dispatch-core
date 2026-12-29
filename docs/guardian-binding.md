# Linux proof permit integration (review only)

The binding library is inactive. It installs no entry point and grants no
execution authority to staged candidates.

The trusted controller must select a locally approved execution lane and
binding, source path policy, anchor, pin, ordered session tuple, adapter,
interpreter and runtime digests independently of the request. The examples in
the tests are fixtures. Neither staging role defines a production session list.
The controller must verify the attached candidate and build the sealed snapshot
before admission. Supply its measured digest and the original monotonic job
start time from the controller. Protect the transport configuration and all
authority inputs from both the client and the sandbox.

Use a separate ExitStack per claim. Pass capture_spawn as the callback factory
for VT run_group's on_spawn on the actual fixed launcher, before reaping.
Keep the stack open through service and retirement. Do not derive Launcher
from a connecting peer, a supplied PID or an outer worker process.

After VT service preflight and socket readability, enter Admission.bind on
the connected socket. It leaves the packet queued for VT serve. Serialize the
returned refresh calls in the trusted lease loop outside the reaper, and
drain them before leaving the context. Any exception terminates renewal.
A previous permit remains bounded by its last verified deadline and the
original 680-second job cap. Never resume an interrupted generation.

Deployment still requires trusted spawn and pre-serve hooks, the sealed
runtime and snapshot builder, a locked proof identity and independent
kernel, dependency and AFP verification. A permit or exit code cannot
substitute for verifier evidence.
