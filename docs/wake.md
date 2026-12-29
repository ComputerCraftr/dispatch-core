# Local worker and notification delivery

`dispatch --config /absolute/private/config.json worker --serve` runs the
configured worker on its main thread, polling the durable queue while idle.
Stop it with `SIGTERM` or `SIGINT` and wait for it to exit. The supervisor
attempts to retire the active process group. Interrupted or uncertain work
remains held until independently verified recovery; stopping does not mark a
job as successful. `worker --once` remains available for a single claim.

The notification consumer is separate and has no persistent listener. It
starts only a locally configured trusted executable; it does not select or
invoke an agent. Prepare an owner-only configuration file such as:

```json
{
  "schema": "dispatch-wake-v1",
  "root": "/absolute/private/queue",
  "argv": ["/absolute/path/to/trusted-consumer"],
  "timeout": 20,
  "retry_seconds": 5
}
```

The configuration must be a regular owner-owned file with no group or other
permissions. Its executable must resolve without symlinks, be owned by root or
the current user, and not be group- or world-writable. The queue directory must
be private. Run one delivery with:

```sh
python3 -B -m dispatch_core.wake --config /absolute/private/wake.json
```

For a long-running local poller, add `--serve`. It waits one second when idle,
handles `SIGTERM` and `SIGINT`, and leaves interrupted deliveries attempted.
Stop it by sending a signal and waiting for the process to exit; no listener is
created. It does not retry an ambiguous delivery after restart.

The consumer receives only the exact event ID followed by a newline on stdin.
Exit 0 with exactly the same bytes on stdout acknowledges that event. Exit 75
means a definite active-writer refusal and schedules a retry after the
configured 1–300 second delay. Any other exit, missing or incorrect ACK,
timeout, interruption, or uncertain completion leaves the durable attempt
held. A later attempt requires reconciliation against independent consumer
evidence; a restart does not resend an ambiguous event. Output is checked while
running and bounded when read, but an external filesystem quota is needed for
a hard transient disk cap.

`python3 -B -m unittest tests.test_wake` exercises only fake consumers and
real local child processes. It does not invoke a model or agent.
