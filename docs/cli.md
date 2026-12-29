# Local dispatch CLI

The CLI accepts commands only from an owner-only configuration file. `submit`
compares every supplied argument with the selected target; it does not run the
command. `worker --once` claims one fitting task and runs it on the main thread
under the process-group supervisor. A trusted validator reads the captured
output and must exit successfully and emit a nonempty receipt on stdout.

The configuration file and queue directory must be private to the current user.
Each target defines an absolute working directory, exact argv, an exact
validator argv with one `{output}` argument, a timeout in seconds, a priority
from 0 through 1000, and resource charges. Exclusive resource identifiers are
exact strings. Charges govern admission; they do not impose operating-system
CPU, memory, or disk limits. The timeout covers both command and validation.
Output checks bound accepted stdout and stderr, but a file can grow between
checks; use an external filesystem quota when a hard disk cap is required.

This creates a private smoke configuration with one target. It uses the current
Python interpreter as both command and validator; replace it with locally
reviewed executables for actual work.

```sh
DS_ROOT="$(mktemp -d)"
export DS_ROOT="$(python3 -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).resolve())' "$DS_ROOT")"
chmod 700 "$DS_ROOT"
python3 - <<'PY'
import json, os, sys
from pathlib import Path
root = Path(os.environ['DS_ROOT']).resolve()
python = str(Path(sys.executable).resolve())
config = {
    'schema': 'dispatch-config-v1',
    'root': str(root),
    'budget': {'max_jobs': 1, 'cpu': 1, 'memory': 1024, 'disk': 1024},
    'targets': {
        'smoke': {
            'argv': [python, '-B', '-c', "print('smoke')"],
            'validator': [python, '-B', '-c',
                "import pathlib,sys; assert pathlib.Path(sys.argv[1]).read_bytes() == b'smoke\\n'; print('verified')",
                '{output}'],
            'cwd': str(root), 'timeout': 20, 'priority': 1,
            'resources': {'cpu': 1, 'memory': 1, 'disk': 1, 'exclusive': []},
        }
    },
}
path = root / 'config.json'
path.write_text(json.dumps(config), encoding='utf-8')
path.chmod(0o600)
PY
PYTHON="$(python3 -c 'import pathlib,sys; print(pathlib.Path(sys.executable).resolve())')"
dispatch --config "$DS_ROOT/config.json" submit --target smoke -- "$PYTHON" -B -c "print('smoke')"
```

Save the returned `task` value, then run:

```sh
dispatch --config "$DS_ROOT/config.json" worker --once
dispatch --config "$DS_ROOT/config.json" status "$TASK"
```

A successful status has phase `qualified` and a receipt SHA-256. The receipt is
stored in the queue database. Configuration changes change the target binding;
a previously queued task cannot run under the changed target policy.

`worker --once` exits when its single task finishes or when no task fits. To
stop an active foreground worker, send it `SIGTERM` and wait for it to exit.
The supervisor attempts to retire its process group. Interrupted or uncertain
work remains held; it is not automatically retried. If a user-installed
launchd job owns a worker, remove the job with `launchctl bootout` and verify
its process tree has retired before deciding how to recover the claim.
