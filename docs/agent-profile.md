# Local agent notification profiles

A profile is an optional owner-trusted wake consumer. Generic jobs and notifications do not depend on an agent. Configure `dispatch_core.agent_profile` as wake's consumer; it reads exactly one 64-character lowercase hexadecimal event and newline from stdin. It prints that exact line only for a verified matching acceptance. Exit 75 means a definitively busy writer; all other failures and unknown outcomes leave wake's attempt held for operator review. A timeout is unknown, not a reason to resend.

The profile is a private, owner-owned regular JSON file, mode 0600, at an absolute canonical path. Use exactly these fields:

```json
{"schema":"dispatch-agent-profile-v1","adapter":"codex-exec","executable":"/absolute/trusted/codex","project":"/absolute/project","project_id":"project-name","conversation":"2e802ab0-2f6a-4f5a-9b26-e8979eae251d","capabilities":["explicit-conversation"],"timeout":120}
```

The executable must be a canonical absolute executable regular file owned by the user or root and not group- or world-writable. The project must be an existing canonical absolute directory. `project_id` and `conversation` are explicit local identifiers, never `--latest` or an implicit selection. Codex requires a canonical UUID. Timeout is an integer from 1 through 300 seconds. `load_profile(path)` validates configuration without invoking an agent; it does not prove that a conversation exists or belongs to the selected project.

* `codex-exec` runs the configured executable with `exec resume --json --output-last-message`, the exact thread UUID, and a receipt-only event prompt in the project directory. Acceptance requires exit zero, a matching `thread.started`, a completed turn in order, and exactly the requested event in the private final-message file. Only the exact documented active-writer diagnostic for that thread, with no output or final-message file, is busy. CLI versions may differ; incompatible or additional diagnostics are unknown. The owner must trust both the executable and the selected conversation's response. An agent response is not an independent cryptographic attestation.
* `agy-print` invokes the explicit `--conversation`, `--project`, `--output-format json`, and `--print` options. There is no established verified acceptance or busy receipt for this CLI, so every result is unknown and held. Do not use it where automatic acknowledgement is required.
* `fixed-v1` is for a separately trusted, owner-supplied fixed executable. Declare capabilities `["explicit-conversation","receipt-v1"]`. It receives `--project PROJECT_ID --conversation CONVERSATION` and the event line on stdin. It must return one JSON object with exactly `schema`, `project`, `conversation`, `event`, and `status`, using schema `dispatch-agent-receipt-v1`. Exit 0 with status `accepted`, or exit 75 with status `busy`, is recognized only when every identity and event matches. The owner is responsible for the adapter's implementation and its authority to assert acceptance or busy status.

No adapter uses latest-session selection, remote flags, permission bypasses, shell command strings, or alternate recipients. Processes run in the selected project with bounded output and time and a restricted environment. Tests use local executable fixtures only; real Codex and agy turns have not been exercised by these tests.
