---
description: "Read the executor control protocol before changing command replay, leases, authentication or results."
---

# Carrack control protocol

> **Superseded as normative authority:** consult [control protocol and leases](../specs/domains/control-plane/protocol-and-leases.md) and [placement and catalog](../specs/domains/control-plane/placement-and-catalog.md).
> This document remains available for design context and historical detail.

## Purpose

This document specifies the reliable control contract between the Cloudflare
control plane, `carrack-agent` on Hawk and remote collectors, the control web
application, and the Rust `carrackctl` client. It refines the deployment model
in [`cloudflare-control-plane-design.md`](cloudflare-control-plane-design.md).

The protocol optimizes for simple recovery rather than exactly-once delivery:

- D1 is the only command, desired-state, lease, and result authority.
- A hibernatable Durable Object keeps one outbound WebSocket per agent and
  carries notifications only.
- HTTPS is the authoritative read and mutation transport.
- Every delivery may repeat; every accepted operation is idempotent.
- Hawk persists commands and results locally before acknowledging them.
- Loss of Worker, Durable Object, WebSocket, or Hawk memory cannot lose an
  accepted D1 command or invent a successful result.

## Components and ownership

| Component | Owns | Must not own |
|---|---|---|
| Worker API | Authentication, authorization, validation, D1 transactions, audit | Long-running work, payload proxying |
| D1 control database | Desired state, command order, tasks, results, reports, audit | Raw bodies, telemetry bodies |
| D1 catalog state | Catalog versions, artifact identities, roots, lifecycle, consumer acknowledgements | Per-object source metadata, staged bodies |
| Agent Durable Object | Live socket and connection attachment | Commands, leases, results, desired state |
| `carrack-agent` | Durable inbox/outbox, capability execution, local reconciliation | Scheduling policy, remote deletion authority |
| Executor provider adapter | Typed infrastructure plan, provision, observation, retirement, reconciliation, and cost evidence | Task semantics, placement authority, arbitrary remote shell |
| Codex on Hawk | Strategic planning from durable history and configuration through `carrackctl` | Direct D1/R2 mutation, forged receipts, bypassing safety gates |
| `carrackctl` | Complete typed operator and configuration surface through the public API | Direct D1 writes, arbitrary remote shell |
| R2 | Deletable staged bodies, bounded telemetry, catalog recovery snapshots and deltas | Commands, reports, control backups, permanent catalog history |

Catalog scan callbacks only stage immutable candidate artifacts. An audited
operator commit request pins the expected generation, adjacent sequence, and
state root before D1 advances the authoritative head. The guarded batch also
marks the candidate artifacts verified and closes the discovery run. Replaying
the exact transition is safe; a stale head, mismatched root, or quarantined
candidate fails closed.

Catalog consumers obtain a D1-derived `carrack-catalog-sync-plan/v1`. The plan
selects a complete head snapshot or an exact adjacent delta chain using
generation, continuity, a 64-step ceiling, and compressed transfer size. A
consumer acceptance pins a committed generation, sequence, and state root;
D1 stores both the current monotonic watermark and immutable acceptance
history. Both routes require a generation-bound P-256 executor signature and
bind `consumer-id` to that executor identity; an operator bearer cannot advance
the consumer. This receipt does not authorize R2 deletion.

Codex intermittently originates strategic operator intent and immutable preset
revisions through `carrackctl`; it is not expected to remain connected. Worker
code deterministically validates and persists that state in D1, applies the
active preset's schedules and hard invariants while Codex is offline, and issues
typed work. Agents submit
observations, progress, and receipts; they do not forge follow-on work, accept
their own results, or authorize retention. Codex is the primary API operator,
not a privileged component that can bypass the control protocol.

## Identities and versions

Stable identifiers are opaque UUIDv7 values unless the source already has a
stronger immutable identity. The protocol uses these independent versions:

- `api_version`: HTTP path and response contract;
- `wire_version`: WebSocket envelope contract;
- `command_schema`: one typed command payload contract;
- `result_schema`: one typed result payload contract;
- `agent_generation`: incremented after revoke, re-enrollment, or identity
  replacement; and
- `resource_generation`: optimistic-concurrency version for mutable resources.

Unknown versions fail closed. Additive response fields are permitted only where
the schema explicitly allows them. Stored commands retain their original schema
and are never rewritten during a deployment.

An `executor_id` is provider-neutral and an `executor_generation` identifies one
enrolled incarnation. Provider resource IDs are opaque attributes, never task
identities. A replacement Lightsail instance, Hetzner server, or other VPS is a
new executor generation or executor according to the accepted pool repair plan;
provider naming cannot silently preserve authority.

An executor is the schedulable control-plane resource. An agent is a software
runtime and authenticated transport used by a long-lived executor. A
Cloudflare Container execution may implement an ephemeral executor without a
persistent agent, while a VPS normally runs `carrack-agent`. Agent connection
state must therefore never become placement or lifecycle authority.

## D1 control schema

The initial logical schema is below. Concrete migrations may normalize enum
values into constrained text or lookup tables, but must preserve the stated
keys and transitions.

### Agents and connections

```sql
CREATE TABLE agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    generation INTEGER NOT NULL,
    public_key_spki BLOB NOT NULL,
    status TEXT NOT NULL,
    desired_version TEXT,
    capabilities_digest BLOB,
    created_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER
);

CREATE TABLE agent_command_counters (
    agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id),
    next_sequence INTEGER NOT NULL
);

CREATE TABLE agent_connections (
    connection_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    agent_generation INTEGER NOT NULL,
    protocol_version INTEGER NOT NULL,
    connected_at_ms INTEGER NOT NULL,
    disconnected_at_ms INTEGER,
    disconnect_reason TEXT,
    last_observed_sequence INTEGER NOT NULL,
    remote_class TEXT NOT NULL
);

CREATE TABLE agent_request_nonces (
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    nonce_hash BLOB NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY(agent_id, nonce_hash)
);
```

`agent_connections` is diagnostic history, not a presence oracle. Presence is a
bounded-time observation derived from the current WebSocket and heartbeat age.
Nonce rows have a short replay window and are removed in bounded batches; they
are not permanent request history.

### Commands and results

```sql
CREATE TABLE agent_commands (
    command_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    agent_generation INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    command_kind TEXT NOT NULL,
    command_schema INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    payload_sha256 BLOB NOT NULL,
    idempotency_key TEXT NOT NULL,
    resource_generation INTEGER,
    state TEXT NOT NULL,
    not_before_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    UNIQUE(agent_id, sequence),
    UNIQUE(agent_id, idempotency_key)
);

CREATE TABLE command_results (
    command_id TEXT PRIMARY KEY REFERENCES agent_commands(command_id),
    attempt INTEGER NOT NULL,
    result_schema INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    result_json TEXT NOT NULL,
    result_sha256 BLOB NOT NULL,
    started_at_ms INTEGER,
    finished_at_ms INTEGER NOT NULL,
    agent_generation INTEGER NOT NULL,
    accepted_at_ms INTEGER NOT NULL
);

CREATE TABLE command_events (
    command_id TEXT NOT NULL REFERENCES agent_commands(command_id),
    event_sequence INTEGER NOT NULL,
    event_kind TEXT NOT NULL,
    event_at_ms INTEGER NOT NULL,
    body_json TEXT NOT NULL,
    PRIMARY KEY(command_id, event_sequence)
);
```

Command sequence allocation and insertion occur in one D1 transaction. A
command cannot target an old agent generation. Result insertion and terminal
command transition also occur in one transaction.

The first implemented command substrate uses the enrolled `executors` identity
and generation directly. Migration `0036_executor_commands.sql` persists a
per-generation sequence allocator, the immutable command envelope, and
acceptance events. Only typed control-plane compilers may allocate commands;
there is deliberately no generic operator endpoint for arbitrary JSON or shell
text.

An executor fetches:

```http
GET /api/v1/agents/{executor_id}/commands?after={sequence}&limit={1..50}
```

with the normal signed executor request. The response is ordered without
skipping terminal, future, or expired rows because hiding any sequence would
make gap detection ambiguous. It includes a SHA-256 page root over a
domain-separated encoding of executor identity, generation, cursor, count,
sequence, command identity, kind, schema, payload digest, resource generation,
and timing envelope. The executor must reject a
non-adjacent first sequence, a payload digest mismatch, a wrong generation, or
a page-root mismatch before persisting anything.

After the complete page is committed to its local SQLite inbox, it accepts each
exact command through:

```http
POST /api/v1/agents/{executor_id}/commands/{command_id}:accept
{"sequence":7,"payload_sha256_hex":"..."}
```

Acceptance is an idempotent state transition plus immutable event. A replay
returns the original acceptance timestamp and identity. Identity, generation,
sequence, digest, or non-acceptable-state disagreement fails closed. The fetch
route does not mark delivery as authority; `accepted` alone means the executor
has durably stored the command.

The normal command state machine is:

```text
queued -> delivered -> accepted -> running -> succeeded
   |          |           |          |
   |          |           |          +-> failed
   |          |           +------------> rejected
   |          +------------------------> expired
   +-----------------------------------> cancelled
```

`delivered` is informational. Only a durable `accepted` event means the agent
has stored the command locally. Cancellation is another sequenced command; it
does not erase history or imply that an irreversible operation was stopped.

Executor draining is a separate level-triggered control decision, not command
cancellation. An `executor.drain` operator intent binds one exact executor ID
and generation into an immutable plan digest. Applying that digest atomically
changes the executor and any active pool membership to `draining`, records one
audit event, and stops new placement and lease acquisition. Existing accepted
task leases may continue to renew while their other mutable safety gates remain
valid. Drain never restarts a recorder, revokes identity, or deletes provider
resources.

Identity revocation atomically terminates every non-removed pool membership for
the exact executor generation. A bounded Cloudflare Cron repair applies the
same terminal transition, with an audit event, to older inconsistent rows where
an executor generation is already revoked.

## WebSocket protocol

### Establishment

Hawk maintains one healthy connection indefinitely:

```http
GET /api/v1/agents/{agent_id}/connect
Upgrade: websocket
Sec-WebSocket-Protocol: carrack.agent.v1
Carrack-Key-Generation: 4
Carrack-Timestamp: 1784736000000
Carrack-Nonce: <random-128-bit-value>
Carrack-Signature: <base64url-signature>
```

The Worker verifies the request and proxies it to the Durable Object named by a
keyed hash of `agent_id`. The Durable Object uses `acceptWebSocket`, never the
standard `accept`, and stores a small serialized attachment containing only:

```text
agent_id, agent_generation, connection_id, wire_version, authenticated_at
```

One agent generation has one canonical socket. A new authenticated connection
replaces the older socket after sending it a `connection_replaced` close reason.
The replacement never changes D1 command state.

The Rust Worker implements this directory with Cloudflare's hibernation API.
The signed upgrade consumes the ordinary replay-protected executor nonce before
the socket reaches the Durable Object. Cron queries only a bounded aggregate of
currently pending D1 command sequences and sends a coalescible
`commands_available` hint through the per-agent object. Missing objects,
hibernation, duplicate hints, socket replacement, or notification failure never
change command state and never block the scheduled control loop.

### Envelopes

Frames are bounded JSON control envelopes. Raw data, logs, task manifests, and
large results never travel over this socket.

```json
{
  "wire_version": 1,
  "message_id": "019...",
  "kind": "commands_available",
  "sent_at_ms": 1784736000000,
  "agent_id": "019...",
  "agent_generation": 4,
  "body": {
    "through_sequence": 913
  }
}
```

Initial message kinds are:

| Direction | Kind | Meaning |
|---|---|---|
| Server to agent | `hello` | Connection identity and current server time |
| Server to agent | `commands_available` | D1 may contain commands through a sequence |
| Server to agent | `desired_state_changed` | Agent should reconcile through HTTPS |
| Server to agent | `connection_replaced` | A newer authenticated connection won |
| Agent to server | `resume` | Last locally accepted and completed sequences |
| Agent to server | `state_hint` | Bounded capability and outbox summary |
| Either | `protocol_error` | Fatal or recoverable envelope rejection |

The DO may coalesce notifications. `through_sequence = 913` means "query D1 up
to at least 913", not that all earlier frames were delivered. Messages do not
contain executable command payloads.

`run-command-inbox` maintains this signed socket beside its authoritative
SQLite/HTTPS loop. A valid `commands_available` frame wakes synchronization
immediately; a capacity-one channel coalesces duplicate hints. Socket failures
back off from one to thirty seconds, while the configured HTTPS polling
interval continues independently. Unknown, binary, malformed, wrong-agent, or
wrong-generation frames terminate only the hint connection and trigger a fresh
signed upgrade. On every connection the agent derives the resume sequences
from persisted SQLite acceptance and result-acknowledgement transitions rather
than process memory. These values are hints only: they never advance the local
cursor, replace D1 replay, or execute a command.

After D1 accepts an executor-generation revocation, the Worker also asks that
executor's isolated DO to close matching live sockets with
`identity_revoked`. Reconnect still fails against the revoked D1 key, so the
socket side effect accelerates enforcement but is not its authority.

### Hibernation and liveness

The DO contains no interval, periodic alarm, outbound socket, or mutable
in-memory authority. Cloudflare protocol ping/pong handling is used instead of
application keepalive traffic. The connection remains established while the DO
hibernates.

Agent state heartbeats default to 60 seconds with randomized phase and may slow
to five minutes when unchanged. Heartbeats use the HTTPS state endpoint because
they update D1 observations; they are not sent merely to keep WebSocket alive.
The first implementation runs one bounded `carrack-agent heartbeat` invocation
from a systemd timer. It reports release and capability digests, Linux uptime,
local spool usage and limit, receipt backlog count and age, and a compact local
state. D1 overwrites one latest row per executor instead of retaining heartbeat
history; detailed metrics continue directly to regional R2. Timer or control
plane failure cannot stop already accepted collection work.

## Authoritative HTTPS flow

### Agent endpoints

```text
POST /api/v1/agent-enrollments/{token}:complete
GET  /api/v1/agents/{agent_id}/commands?after=<sequence>&limit=<n>
POST /api/v1/agents/{agent_id}/commands/{command_id}:accept
POST /api/v1/agents/{agent_id}/commands/{command_id}/events
PUT  /api/v1/agents/{agent_id}/commands/{command_id}/result
PUT  /api/v1/agents/{agent_id}/state
GET  /api/v1/agents/{agent_id}/desired-state
POST /api/v1/agents/{agent_id}/credentials:rotate
```

Hawk operator APIs create and revoke bootstrap identity without exposing D1:

```text
POST /api/v1/executor-enrollments
GET  /api/v1/executor-enrollments/{enrollment_id}
POST /api/v1/executor-enrollments/{enrollment_id}/connect
POST /api/v1/executor-enrollments/{enrollment_id}:revoke
POST /api/v1/executors/{executor_id}/generations/{generation}:revoke
GET  /api/v1/executor-provider-operation-plans/{plan_id}
POST /api/v1/executor-provider-operation-plans/{plan_id}:approve
POST /api/v1/executor-provider-operation-plans/{plan_id}:claim
POST /api/v1/executor-provider-operation-plans/{plan_id}:result
```

Creation is bound to an approved executor/resource plan and returns an opaque
connect URL plus a high-entropy bootstrap secret to the authorized caller. D1
stores only the secret digest. The secret travels to the instance through the
Hawk AWS executor's non-logging bootstrap channel and is atomically consumed
when the planned machine enrolls its own public key. Revocation is a
control-plane decision that invalidates unused grants, the exact generation
key, its socket, future leases, and scoped credentials while retaining audit
history and the executor tombstone.

The one-shot `/connect` bootstrap exchange uses HTTP Basic authentication with
the grant-specific username and secret over HTTPS. Its strict JSON body carries
only the observed provider resource identity, pinned release digest, role, and
canonical P-256 SPKI public key. One D1 batch inserts the generation key,
consumes the matching unexpired grant, and advances the executor to `ready`.
An identical retry is accepted to recover a lost success response; another key
or mismatched plan evidence cannot consume the grant. Persistent WebSocket
notification starts only after this authoritative HTTPS identity activation.

Provider operations have a separate non-secret dispatch state machine.
Compilation freezes the adapter schema, deterministic executor identity,
provider resource identity, release and capability digests, operation body,
maximum estimated cost, and operation digest. An explicit approval covers only
that digest under a stated maximum cost and short expiry. Hawk can then claim
one bounded dispatch lease; the claim atomically creates `enrolling` executor,
planned pool-membership, and provisioning-resource rows before any cloud API
mutation. A result transition accepts only the matching dispatch and operation
digest. Neither claim nor result contains AWS, SSH, R2, or enrollment secrets.

The first executable task endpoints use the narrower executor identity naming:

```text
POST /api/v1/executors/{executor_id}/tasks/{task_id}:lease
POST /api/v1/executors/{executor_id}/tasks/{task_id}:renew
PUT  /api/v1/executors/{executor_id}/state
```

They require an active ECDSA P-256 key for the exact executor generation. The
signature covers the protocol label, HTTP method, path and query, executor ID,
generation, timestamp, random nonce, and SHA-256 of the exact request body.
The Worker permits at most five minutes of clock skew and atomically consumes
the nonce in D1 after signature verification. A replay therefore fails even if
the original lease attempt was rejected by a scheduling gate. Lease requests
are bounded to 10 seconds through five minutes; the server chooses capability
freshness policy and clamps expiry to both task and placement deadlines.
The successful lease response carries the complete frozen execution manifest
and limits alongside the one-time lease token. It omits operator audit fields,
internal lease hashes, and unrelated control state, so an executor never needs
the operator bearer merely to obtain its assigned work.

Command pages are ordered by sequence and return a page root over command IDs,
payload digests, and sequence numbers. The agent rejects gaps, conflicting
duplicates, expired commands, unknown schemas, wrong generations, and page-root
mismatches.

### Operator endpoints

Operator APIs are resource-oriented. Mutations require an idempotency key and,
where applicable, `If-Match` with the current resource generation:

```text
/api/v1/sources
/api/v1/catalogs
/api/v1/observations
/api/v1/syncs
/api/v1/tasks
/api/v1/agents
/api/v1/executors
/api/v1/executor-identities
/api/v1/executor-health
/api/v1/executor-pools
/api/v1/executor-providers
/api/v1/commands
/api/v1/hawk/materializations
/api/v1/backups
/api/v1/lightsail
/api/v1/retention
/api/v1/telemetry
/api/v1/alerts
/api/v1/audit-events
```

Executor-authenticated data-plane evidence uses generation-bound signed
requests rather than the operator surface:

```text
POST /api/v1/executors/{hawk_executor_id}/materializations:claim
POST /api/v1/executors/{hawk_executor_id}/tasks/{task_id}:materialization
```

The claim endpoint assigns the oldest eligible `output_uploaded` attempt to one
active Hawk generation with a bounded exclusive bearer. The strict report body
binds that bearer, the original successful attempt, upload-set bucket, key,
byte count and SHA-256, and exact segment and uncompressed-byte totals. D1
accepts it only while the claim is unexpired and every upload-set field equals
the prior successful task result. The control plane derives the logical
destination as `/carrack/tasks/{task_id}/attempt-{attempt}/raw`; Hawk cannot
select it. Acceptance
atomically advances `output_uploaded` to `verified`. It does not create a
backup receipt or authorize R2 retirement.

Retention begins as a read-only explanation surface. The evaluator returns
every predicate, supporting receipt, hold or lease, the policy revision, and
`delete_not_before`; it does not expose a delete mutation until a separate
production gate enables the exclusive Worker binding.

Incremental relay tasks are compiled from one sealed, dispatchable delta set.
The task freezes the ordered member identities and conservative byte, network,
runtime, and deadline limits. Its identity is deterministic over the delta and
policy revision, so a replay cannot create parallel work. A lease is issued
only to the executor already selected by a non-expired placement plan, and only
while the plan digest, executor generation, fresh capability observation,
active provider reservations, open capacity pools, and task dependencies still
agree. Reservations may represent Lightsail allowance, provider quota, prepaid
transfer, concurrency, or spend budget; an unsupported reservation kind cannot
be treated as satisfied. Lease issuance rechecks these facts in the atomic D1
write. Renewal requires possession of the lease token and repeats the mutable
placement, reservation, generation, and freshness gates. Expiry is reconciled
by the control plane into a recorded `lease_expired` attempt and `retry_wait`;
executors cannot self-assign replacement work.

The authenticated Rust control endpoint is:

```text
POST /api/v1/delta-sets/{delta_set_id}:compile-relay-task
```

It requires `Content-Type: application/json`, a 16–128 character
`Idempotency-Key`, and this exact body:

```json
{
  "budget": {
    "destination_bytes_limit": 1048576,
    "network_bytes_limit": 2097152,
    "runtime_limit_ms": 300000,
    "not_before_ms": 1784900000000,
    "deadline_ms": 1784900300000,
    "policy_revision": "relay-policy-v1"
  },
  "audit_reason": "Compile the reviewed immutable delta"
}
```

Admission recomputes ordered membership, checked source bytes, canonical
digests, and all policy limits before one D1 batch creates the task and member
rows, advances the delta to `dispatched`, and records idempotency and audit
evidence. The persisted state is read back and compared exactly before success
is returned. Compilation does not select an executor or bypass placement,
allowance, dependency, generation, or lease gates.

The lease store remains internal until executor requests use per-generation
signatures and nonce replay protection. The bootstrap operator bearer must
never authorize executor claim or renewal endpoints.

The initial raw-copy receipt endpoint is:

```text
GET  /api/v1/storage-pools:resolve?source_region=<provider-region>
POST /api/v1/artifact-copies:report
GET  /api/v1/artifacts/{artifact_id}
POST /api/v1/operator-intents
POST /api/v1/automation-presets/{preset_id}/revisions
GET  /api/v1/automation-presets/{preset_id}/revisions/{revision}
POST /api/v1/automation-presets/{preset_id}/revisions/{revision}:activate
GET  /api/v1/automation-presets/active
GET  /api/v1/automation-runs?limit={1..100}
POST /api/v1/delta-sets/{delta_set_id}:compile-relay-task
GET  /api/v1/tasks/{task_id}
GET  /api/v1/operator-intents/{operator_intent_id}
GET  /api/v1/retention/artifact-copies/{artifact_copy_id}:explain
```

The report request requires an `Idempotency-Key`, the selected storage pool,
logical artifact identity, exact stored-object identity, collector identity,
and source region. Reusing a key with another byte-level request is a conflict.
The control plane rejects a copy whose pool is not the currently selected
active regional pool. A reported receipt is not yet a verified R2 body.

Every response has a stable envelope:

```json
{
  "api_version": "v1",
  "request_id": "019...",
  "data": {},
  "page": null,
  "error": null
}
```

Errors carry a stable machine code, human message, retry classification, and
request ID. HTTP status alone is not an automation contract.

## Hawk durable execution

`carrack-agent` owns a local SQLite database on persistent storage.

The implemented `run-command-inbox` daemon validates the complete page root and
each exact payload digest, commits the adjacent page and cursor in one `SQLite`
transaction with WAL and `synchronous=FULL`, then submits idempotent
acceptances. On restart it sends every pending acceptance and exact result body
before fetching another page. Expired local envelopes are retained but never
executed, so one stale sequence cannot block later commands.

The first compiled handler is the closed `executor.observe` schema. It hashes
the running agent release and reports only bounded machine-local state:
configured role and capability digest, uptime, recorder spool bytes and file
count, oldest spool age, and spool pressure. It does not invoke a shell or
parse recorder payloads. The result body is committed to a durable SQLite
outbox before transmission. D1 accepts exact replays, rejects divergent
replays, and atomically stores the immutable result, latest observation,
executor freshness, terminal command state, and audit event. Cloudflare Cron
compiles at most a bounded page of stale-executor observation commands per
tick using deterministic identities and adjacent per-generation sequences. A
separate bounded Cron reconciler first transitions expired queued, delivered,
accepted, or running commands to the retained `expired` state and appends one
deterministic audit event; expiry never deletes or renumbers command history.

Immediately before invoking a compiled handler, the agent idempotently moves
the D1 command from `accepted` to `running`. A successful handler reports
`succeeded`; a bounded local handler failure reports `failed` with a closed,
non-sensitive error document; and an unknown command kind, command schema, or
typed payload reports `rejected`. Every terminal body is fsynced to the same
SQLite outbox before signed delivery, accepts exact replay, rejects divergent
replay, and creates one matching D1 audit event. A rejected command therefore
does not wedge later adjacent sequences.

Hawk operators inspect the authoritative sequence with
`carrack control executor commands <id> --generation <n>`. The bearer-protected
projection is bounded and cursor-paginated. It exposes command identity, kind,
state, timing, terminal outcome, result schema, and a stable error code only;
payload JSON, result JSON, payload hashes, result hashes, and executor
credentials are omitted.

The configured capability digest in `executors` remains control-plane
authority. Both the direct compatibility heartbeat and command-result path
require the reported digest to equal that value, recheck it in the D1 mutation,
and never replace it from agent input. A mismatch is retained as a rejected
request rather than a capability update.

The complete execution design contains at minimum:

```sql
CREATE TABLE inbox (
    sequence INTEGER PRIMARY KEY,
    command_id TEXT NOT NULL UNIQUE,
    payload_sha256 BLOB NOT NULL,
    command_json TEXT NOT NULL,
    state TEXT NOT NULL,
    accepted_at_ms INTEGER NOT NULL
);

CREATE TABLE outbox (
    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
    command_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    body_json TEXT NOT NULL,
    body_sha256 BLOB NOT NULL,
    delivered_at_ms INTEGER
);

CREATE TABLE agent_cursor (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    last_fetched_sequence INTEGER NOT NULL,
    last_accepted_sequence INTEGER NOT NULL,
    last_completed_sequence INTEGER NOT NULL
);
```

The receive path is `fetch -> validate -> transactionally insert inbox and
advance fetched cursor -> fsync -> accept`. The completion path is `execute ->
transactionally store terminal inbox state and outbox result -> fsync -> PUT
result until D1 accepts -> mark outbox delivered`.

After a crash, the agent resumes incomplete inbox rows according to the command
kind's recovery policy. A command declares one of:

- `reconcile`: inspect external state and converge idempotently;
- `resume`: continue from a durable command-owned checkpoint; or
- `manual`: stop and report ambiguous state for operator review.

No generic command may run a shell string. Each command kind maps to a compiled
handler with explicit validation, capability declaration, resource ceilings,
timeout, cancellation behavior, and recovery policy.

## Authentication and authorization

Agent enrollment uses a short-lived, single-use token. The agent generates its
private key locally and submits only a P-256 public key. Subsequent requests
sign a canonical request containing method, path, query, body SHA-256,
timestamp, nonce, agent ID, and generation. The Worker rejects stale timestamps,
replayed nonces, revoked generations, and signature mismatch.

Browser authentication is delegated to Cloudflare Access. The Worker still
validates the Access application JWT signature, issuer, audience, expiry,
identity subject, and email before returning browser control state. Browser
writes are restricted to typed same-origin endpoints. The initial surface
supports lifecycle-policy compare-and-swap and alert acknowledgement, each with
an idempotency key and audit reason. Acknowledgement records operator awareness
without claiming that the underlying condition is resolved. A separate exact
Access-subject allowlist distinguishes read-only viewers from browser
operators; absent or malformed authorization fails closed. Hawk CLI
authentication remains a separate operator contract and its bearer is never
copied into browser storage. A future interactive CLI login may use an
OIDC device or PKCE flow and operating-system credential storage; the current
implementation must not be described as providing that flow. Service
automation uses separately scoped service principals.

Cardea is the planned successor for browser identity, not a second operator
authorization source. Its exact `session.create` approval result will be
consumed server-side by the Rust Worker and exchanged for a Carrack-owned,
revocable HttpOnly session. Carrack derives viewer/operator capability and
audit actors from its own durable policy. The typed session endpoints,
verifier storage, CSRF checks, and revocation tests now exist; Cardea remains
disabled by default pending real browser acceptance and an explicit deployment
decision. Access remains authoritative for the deployed parity environment.

The first Carrack-session slice is implemented in Rust. Migration `0021`
creates the revocable browser-session table with a bounded subject, email,
role, absolute expiry, and revocation timestamp. The cookie contract is
`__Host-carrack_session=<id>.<256-bit credential>`; D1 stores only an
independently keyed, domain-separated HMAC verifier. Duplicate, malformed,
expired, revoked, or unverifiable cookies are unauthenticated.
`GET /api/v1/auth/session` returns only the no-store boolean session status and
does not extend session lifetime or write D1.

External human identity providers integrate through the
`carrack_control_worker::ControlAuthProvider` trait and
`handle_fetch_with_auth` entrypoint. The public repository ships
`NoopAuthProvider` by default (returning `404` for external IdP login routes
and using Carrack's own session verifier and Cloudflare Access compatibility
path). Private or self-hosted deployments implement `ControlAuthProvider` in an
outer Cloudflare Worker crate to mount OIDC, Passkey, or approval-exchange
login routes on top of Carrack's revocable D1 session tables (including
migrations `0022` and `0023`, which preserve bounded login-attempt state and
nullable display emails for IdPs that authenticate by stable subject rather
than email).

When an external `ControlAuthProvider` issues a Carrack browser session, it
uses Carrack's session issuer to create opaque session and CSRF credentials
with domain-separated D1 verifiers and bounded expiry, committing the session
atomically before returning cookies.

Read-only `/api/v1/browser/snapshot` accepts this verified Carrack session and
projects the exact subject, nullable display email, and role-derived mutation
capability. Browser mutations now prefer a presented Carrack session, require
its `operator` role, and validate the readable CSRF cookie against both the
request header and the session-bound D1 verifier. A malformed, expired,
revoked, viewer, or CSRF-invalid Carrack session fails closed and never falls
back to Access. Access remains a compatibility path only when no Carrack
session cookie is presented.

The browser labels authorization as Carrack control-operator or read-only
capability rather than naming the identity transport. Cardea session and
Cloudflare Access compatibility paths therefore render the same durable
Carrack role without implying that either provider grants that role.
The control header shows the snapshot's bounded display email when present and
otherwise the exact stable subject. It never derives an email, role, or
authorization decision in browser code.

Each session row also contains a separately domain-separated CSRF verifier.
`POST /api/v1/auth/logout` requires exact same-origin browser-action headers.
For an authenticated session it additionally requires the same bounded CSRF
credential in the readable `__Host-carrack_csrf` cookie and
`X-Carrack-CSRF` header before recording revocation. An already unauthenticated
logout is idempotent and clears both cookies without writing D1. Cross-origin
logout is rejected before cookie processing.

The control-web sign-out action calls this endpoint before leaving the
operational surface. It forwards the same unique readable CSRF credential used
by browser mutations, accepts only an explicit unauthenticated response, and
keeps the control plane open with an error if revocation cannot be confirmed.
Changing local React state alone is never presented as logout.

While the Cardea-enabled control surface is open, close code `4401` from the
bounded browser state stream is treated as session loss and returns the browser
to the login surface. Other transport or parsing failures retain the last valid
state and remain visible as reconnect errors instead of discarding operational
context.
The same transition occurs immediately when a typed browser mutation returns
HTTP 401; the UI does not wait for the next periodic snapshot. HTTP 403 remains
an authorization failure within the active session and does not force a new
identity exchange.

Hawk and Codex acknowledge the same durable alert state through
`carrack control alerts acknowledge`. The CLI validates the alert identifier as
one path segment and submits only the bounded audit reason plus idempotency key;
it does not write D1 or reinterpret acknowledgement as resolution.
`carrack control alerts list --state active` returns acknowledgement actor,
reason, and timestamp with the durable alert state. `alerts activity` returns
the same bounded safe audit projection used by the browser rather than the full
audit detail document.
The browser alert projection includes resource kind, generation, policy
revision, and first/latest observation timestamps. Human-readable labels never
replace or recompute the Worker-owned alert kind, severity, or state.
The browser snapshot includes bounded operator-intent metadata but omits
payload and decision JSON. This remains an audited strategic-request queue and
must not be presented as a recurring scheduler. Automation preset publication
stores an immutable schema-one document and requires the exact previous
revision. Activation uses an exact active-predecessor compare-and-swap,
persists an activation history row, and initializes durable cursors only for
enabled schedules. The active-preset endpoint exposes those cursors. Cursor
advancement is driven by the five-minute Worker Cron. Every due slot creates
one deterministic, preset-pinned planned run before the cursor advances by
exactly one configured interval. It never jumps directly to wall-clock time,
so downtime cannot silently skip due slots. One tick processes at most 100
slots and leaves excess backlog durable for later ticks.

The `executor.reconcile` program is implemented as a resumable compiler. It
freezes the ordered active executor-pool set and exact pool generations when a
planned run starts, then creates one deterministic reconciliation proposal per
target. Every output is linked to the run before it succeeds. A retry resumes
pending targets and cannot create a second proposal. An inactive target,
generation drift, and the 32-target safety bound produce durable blockers.
These proposals do not apply pool membership or authorize provider mutation.

An executable `catalog.scan` program requires an exact typed configuration in
the immutable preset. Legacy schema-one catalog schedules without configuration
remain decodable for immutable replay compatibility, but their runs block as
`invalid_preset` and never infer work from the schedule ID. The typed form pins
the catalog ID and expected policy generation,
reviewed generator release SHA-256, executor pool, maximum capability-
observation age, placement lifetime, runtime and deadline, and maximum listing
pages, listed objects, scanner memory, temporary filesystem, compressed
artifact bytes, and network bytes. Temporary filesystem capacity must cover
the memory ceiling and candidate artifact ceiling; executors may impose a
smaller platform limit but may never enlarge either frozen value. A due run
rechecks the active source, dataset, catalog policy generation, predecessor
sequence, and Region-near active storage pool before creating one deterministic
`catalog.scan` task. The complete canonical scan specification and digest are
stored in `task_specs` and returned through both operator task inspection and
the signed executor lease manifest. Compilation does not create a discovery
run, start a Container, access S3, or upload R2 data. A bounded Cron placement
pass selects only an active member of the pinned pool whose provider remains
allowed, generation and source Region match, capability observation is fresh,
and declared work-kind schema includes `catalog.scan@1`. Selection is
deterministic by active load, provider preference, failure domain, and executor
ID. The resulting immutable plan explicitly uses allowance requirement `none`;
historical relay plans retain the default `lightsail_transfer` requirement and
cannot lease without an active reservation. If no executor is eligible, the
task remains pending for a later pass. The discovery run begins only when the
selected executor leases and starts the frozen specification. An expired plan
for a still-pending task with no attempts is copied byte-for-byte into placement
history before the current selection is cleared and replanned; started tasks
and their placement evidence are never rewritten.

For a Cloudflare executor, the next bounded Cron pass compiles one immutable
non-secret Container dispatch. It pins the task/spec digest, placement input
digest, executor generation, reviewed scanner release digest, deterministic
Container instance name, and the earlier task/placement deadline. Dispatch
rows never contain a lease token, source credential, R2 credential, signed URL,
or task result. An unstarted dispatch is marked `superseded` before its expired
placement is archived; replanning therefore creates a new identity without
rewriting the old launch decision. Compilation still does not start a paid
Container. Starting it requires the Container binding adapter and a
control-plane-issued short-lived lease that preserves executor authentication.

Every executor kind reports a terminal attempt through the same signed
`POST /api/v1/executors/<executor>/tasks/<task>:result` contract. A first
acceptance requires the exact active attempt, executor generation, unexpired
lease bearer, task deadline, and a bounded secret-free versioned report. A
successful report additionally requires the digest of a completed upload
receipt and moves only to `output_uploaded`; it does not claim verification,
commitment, Hawk materialization, backup, or retention eligibility. A failed
report has no receipt and moves to `failed`. The Worker stores one immutable
content-addressed result per attempt and clears the bearer atomically.
Byte-equivalent signed retries by the same executor generation return the
existing acceptance; conflicting retries fail closed. Recorder completion
alone is not a successful task result because sealed local segments have not
yet reached R2.

The source-neutral Rust snapshot tool already supports atomic external sealing:
it creates bounded sorted runs below an owned temporary workspace, performs a
k-way streaming merge, recomputes canonical manifest and state roots during
the merge, rejects duplicates and resource overruns, and renames the candidate
manifest only after complete success. It deliberately does not infer that an
input listing was complete; the Container listing adapter must supply that
evidence from the frozen page and object bounds.

The source-neutral Rust `ListObjectsV2` adapter binds its endpoint, Region,
general-purpose bucket, exact S3 prefix, expected bucket owner, Requester Pays
mode, listing API version, and retained metadata fields into
`carrack-s3-list-scope/v1`. That digest must equal the catalog generation's
frozen source-scope digest before the first request. It always requests
`encoding-type=url`, no delimiter, and at most 1,000 keys per page. Every page
must echo the exact bucket, decoded prefix, maximum-key setting, key count, and
incoming continuation token. A truncated page must yield one non-empty fresh
next token; an untruncated page must not yield one. Directory buckets are not
accepted by this adapter because their ordering and endpoint contracts differ.
Requester Pays requires protected source credentials and a successful response
carrying `x-amz-request-charged: requester`.

The adapter streams each bounded XML body, accounts its exact bytes against the
task network ceiling, and atomically renames the raw JSONL inventory only after
the final untruncated page. It removes its owned partial after malformed XML,
scope drift, duplicate or non-increasing keys, repeated tokens, status errors,
or any page/object/network limit. The later artifact uploader must subtract
the returned LIST response bytes from the same frozen total network budget.

Every scan after sequence one also freezes the exact committed predecessor
snapshot artifact ID, regional storage pool, object key and generation,
encoding schema, compressed length, compressed SHA-256, and predecessor state
root into the immutable task specification. A missing or partial predecessor
binding blocks compilation rather than letting the executor discover a moving
catalog head.

Catalog artifact publication uses fixed-buffer zstd compression, an immutable
conditional PUT, and a complete streamed GET readback. The compressed artifact
and its exact source binding are reusable after interruption. A conditional
conflict is accepted only when the full remote bytes reproduce the expected
length and SHA-256. PUT and readback bytes share the frozen task network
ceiling; neither an `ETag` nor a successful PUT response replaces readback.
`telemetry.reconcile` is implemented as a bounded aggregate reconciliation.
It classifies D1 telemetry receipts against Hawk-reported watermarks and
records counts, bytes, and the oldest pending sample for the exact automation
run. It never advances a Hawk watermark or deletes an R2 object.
`retention.evaluate` remains reserved in automation presets. The active
task-upload retention reconciler runs directly in bounded Cron reconciliation:
it freezes the exact upload-set membership in D1, records
`delete_requested`, deletes members resumably, deletes the manifest last, and
records `deletion_verified`.

The authenticated Hawk operator-intent submit/get routes are Rust-owned. The
submit allowlist intentionally excludes remote shell and direct deletion,
accepts only schema-one object payloads with a bounded audit reason, and
atomically stores the intent with its 202 idempotency response. Reading one
intent returns its original payload and eventual decision without exposing the
internal JSON storage columns. An accepted intent remains a strategic request;
it is not itself a task, lease, retention decision, or infrastructure mutation.
A schema-one sample campaign is deterministically compiled into a frozen
non-executable decision. Hawk may explicitly promote only the exact decision
digest into the separate sample-campaign provider-operation ledger. Promotion
copies the frozen Lightsail operation and cost ceiling, caps its TTL at the
absolute deletion deadline, and leaves it in `planned`; approval, dispatch, and
provider mutation remain separate transitions.
Disposable sample operations use a separate approval, dispatch, and result
ledger so they never fabricate persistent pool reconciliation lineage. Their
Hawk dispatch wire format remains identical to the reviewed Lightsail adapter.
A successful result requires the reserved generation to be ready plus exact
self-delete lifecycle evidence; failure retires the reserved resource and
revokes an executor that never completed enrollment.

The five-minute alert sweep also evaluates ready or draining executors against
the versioned executor-health monitor policy. Its evidence is limited to the
latest signed observation: heartbeat age, spool bytes versus the hard limit,
receipt outbox count and oldest age, and explicit `degraded` local state. The
default warning/critical thresholds are 10/30 minutes for heartbeat age, 70/90
percent for spool usage, and 15/60 minutes for a non-empty receipt outbox.
These alerts mean that observability delivery or executor health is at risk;
they must never be reported as proof that source data was lost.
Alert transitions are independently copied into the D1 delivery outbox.
Opened, reopened, severity-changed, and resolved events use immutable
`carrack-alert-event/v1` payloads. The optional generic HTTPS sink receives a
stable `Idempotency-Key`; delivery is at least once because a response may be
lost after remote acceptance. Failures use bounded exponential retry and end
in a durable dead letter after twenty attempts. Missing sink configuration
leaves events pending without affecting the control plane or collectors.
The complete threshold set is updated atomically through
`alerts health-policy-set`; the request carries the expected revision and audit
reason, and the Worker binds the successful CAS to its idempotency record and
audit event.
The browser snapshot also includes that complete health policy. An allowlisted
Access operator may update it through
`PUT /api/v1/browser/executor-health-monitor-policy`; Access viewers remain
read-only, and the Worker applies the same validation, CAS, idempotency, and
durable audit contract as the Hawk API.
The snapshot includes one bounded latest signed health observation for each
ready or draining executor. This D1 projection supports current diagnosis only;
historical metrics and logs continue to travel directly through R2 and do not
pass through the control plane.
The telemetry-delivery projection contains only per-pool/per-signal receipt
aggregates and the accepted Hawk import watermark. It omits object keys,
checksums, and telemetry bodies. A pending count means the corresponding
receipt sorts after the watermark; it is delivery lag evidence, not proof of
missing source data or permission to remove R2 objects.
The GUI prefers one authenticated `carrack.browser.v1` WebSocket. The first
frame is a complete D1-backed baseline; subsequent `delta` frames contain only
changed or removed top-level projection domains, and an unchanged projection
produces a bounded `heartbeat` frame. The Durable Object refreshes the bounded
projection every two seconds while at least one browser is connected. If the
initial stream frame stalls, authenticated HTTPS snapshots provide a bounded
baseline and polling fallback until the stream becomes live. Returning to a
visible tab or completing a browser mutation requests a fresh baseline.
Reconnection always begins with another complete baseline, so a disconnected
browser never treats a missing delta as authority.
The last validated state remains visible across transient stream failures;
transport failure is not synthesized into executor state or a control alert.
The snapshot includes a bounded task queue ordered by actionable persisted
state and update time. This is a read-only D1 projection: browser code cannot
select placement, issue a lease, dispatch work, or infer task state from
WebSocket presence.
An independent grouped state count covers all persisted tasks even when the
row projection reaches its limit. The GUI compares not-before, deadline, and
lease timestamps only with the snapshot's Worker-issued observation time; these
labels do not mutate or advance task state.
The snapshot also includes bounded executor inventory across every lifecycle
status, including offline and revoked tombstones. Provider, region, failure
domain, generation, and sorted registered work kinds are durable identity and
capability facts. This inventory is distinct from the ready/draining health
projection and does not make inactive executors task-eligible.
The identity projection binds enrollment, generation-key, permanent revocation,
and connection observations to the exact executor generation. It omits connect
paths, bootstrap usernames and hashes, public keys, and credential digests.
Connection presence is not enrollment, readiness, or lease authority.
Executor-pool summaries expose versioned desired capacity, minimum failure
domains, ordered eligible-provider preferences, and counts of planned, active,
and draining memberships. These are desired-state and observation facts;
shortfall presentation cannot trigger reconciliation, paid provisioning, or
placement from browser code.
The infrastructure-operation projection normalizes executor provider plans and
lifecycle renewals for presentation while preserving their operation class.
It exposes frozen estimates, approval ceilings, plan expiry, and dispatch lease
state without operation payloads or credentials. Browser code cannot approve,
claim, replay, or execute provider mutations; an expired dispatched lease
remains uncertain until typed reconciliation.
The Hawk lifecycle list and exact renewal-plan read routes are Rust-owned.
Lifecycle rows are ordered by deletion deadline and classify only durable
evidence as `armed`, `renewal_open`, `overdue`, or `uncertain`; optional
`due_before_ms` and limits are validated before D1. Exact plan reads expose the
parsed immutable operation plus approval and dispatch evidence without
returning the internal JSON column. These projections grant no claim lease and
carry no AWS credential.
Lifecycle renewal plan creation is Rust-owned as well. It requires the exact
ready executor generation and active provider resource, expires stale
unclaimed plans, rejects an already-open renewal, and bounds the requested
deadline by both the immutable absolute deadline and the rolling planning
horizon. The resulting canonical operation freezes the current revision,
slots, exact provider ARN, new deterministic slot, and maximum incremental
cost. Planning does not approve the cost, issue a dispatch lease, or call AWS.
Lifecycle renewal approval and claim are Rust-owned. Approval accepts only the
exact frozen operation digest, requires an explicit external approval
reference, and rejects a maximum-cost ceiling below the plan estimate. Approval
expiry is capped by the plan expiry, and the approval row plus
planned-to-approved transition are committed together. Claim rechecks the exact
lifecycle revision, slot, deadline, digest, approval expiry, and cost ceiling
before issuing one bounded, idempotent dispatch lease. Neither action contacts
the provider.
Lifecycle renewal result acceptance is also Rust-owned. A successful result
must carry the exact deterministic slot and a credential horizon at least ten
minutes beyond the requested deadline. D1 advances the lifecycle revision and
then accepts dispatch and plan completion in one atomic batch guarded by the
frozen previous revision, slot, and deadline. A failed result records failure
without modifying lifecycle authority. Both paths are strictly idempotent.
The exact executor provider-operation projection is Rust-owned. It returns the
immutable compiled operation together with bounded approval, dispatch, and
completion evidence, while omitting the stored `operation_json` representation.
Provider-operation approval is Rust-owned as well. It binds the exact operation
digest and cost ceiling, then atomically records approval, advances the plan,
and reserves the deterministic executor, pool membership, and provider
resource identity before any provider mutation. The statement order ensures
reservation predicates observe the newly accepted approval and plan state.
Provider-operation claim is Rust-owned. It rechecks plan and approval expiry,
the exact digest, and the frozen cost ceiling before atomically issuing one
bounded dispatch lease. The returned dispatch contains the parsed immutable
operation but no provider credential; claim itself performs no provider call.
Provider-operation result acceptance is Rust-owned. Failed results close only
the dispatch and plan. Successful provision or replacement requires exact
Lightsail lifecycle evidence, a ready reserved executor, and an ARN matching
the approved account and Region; one atomic batch then completes the operation,
creates lifecycle authority, and activates the reserved resource and pool
membership. Idempotent replay never repeats provider work.
Provider-operation plan compilation is Rust-owned. It decodes one immutable
reconciliation action, applies the strict versioned Lightsail adapter, derives
deterministic executor and instance identities, freezes the absolute lifetime
deadline and maximum cost, canonicalizes the operation, and persists its digest.
Compilation never reserves resources, grants approval, or calls AWS.
The catalog projection joins source and dataset policy to the optional catalog
head and latest persisted discovery and transfer-delta summaries. Datasets
without a catalog remain visible. Object membership stays in immutable R2
artifacts and Hawk SQLite; browser code cannot list object metadata, recompute
roots, commit versions, or turn a dispatchable delta into a task.
The storage-pool projection exposes region-local bucket placement, ordered
source-region preferences, and aggregate artifact-copy verification,
retirement, stored-byte, and deletion-receipt counts. It deliberately omits
object keys and credentials. These rows are evidence for operators: browser
code cannot authorize retirement or invoke an R2 deletion API.
The allowance-pool projection exposes the persisted monthly Lightsail transfer
envelope, safety reserve, active and frozen reservation aggregates, and latest
network or billing observation. Missing cost is represented as unknown, never
zero. A browser may visualize utilization but cannot create a reservation,
unfreeze a pool, select placement, or turn an observation into authorization.
The retirement-evidence projection exposes bounded per-copy staging, Hawk,
backup/readback, lease, and latest saved decision facts without object keys.
When no saved decision exists it reports `unevaluated`; browser code does not
reimplement retention predicates, infer eligibility, or request R2 deletion.

Authorization evaluates actor, action, resource, environment, and risk class.
High-risk operations such as R2 retirement, agent revocation, paid infrastructure
creation, or allowance override require an explicit audit reason and current
resource generation. The API never returns long-lived collector, R2 deletion,
AWS root, or backup-provider credentials to the CLI.

## `carrackctl` contract

The CLI is a thin but complete Rust API client and is Codex's primary Carrack
tool. It shares generated or hand-reviewed protocol types with `carrack-agent`,
but contains no D1 SQL and no provider transfer implementation. The web
application is an alternate presentation of this contract and cannot expose a
mutation absent from the CLI/API.

Global behavior:

```text
--endpoint <url>        select an explicitly configured control plane
--profile <name>        select operator credentials
--output table|json     table for humans, JSON for automation
--request-id <uuid>     reuse a stable mutation idempotency identity
--if-generation <n>     optimistic-concurrency precondition
--reason <text>         required audit reason for mutations
--wait                  follow an operation to a terminal state
--timeout <duration>    bound client waiting, never server execution
```

Exit codes are stable:

```text
0 success
2 invalid local invocation
3 authentication or authorization failure
4 resource not found
5 generation or idempotency conflict
6 remote operation rejected or failed
7 timeout while the remote operation remains non-terminal
8 temporary control-plane or network failure
9 response or protocol integrity failure
```

`--wait` first subscribes to notifications, then always re-reads authoritative
operation state over HTTPS. A socket failure transparently falls back to
conditional polling and does not change the remote operation.

## Failure cases

| Failure | Required behavior |
|---|---|
| Worker or D1 unavailable | Agent continues accepted bounded work and spools results |
| Durable Object unavailable | HTTPS commands remain usable; agent polls slowly |
| WebSocket frame lost or duplicated | Sequence query closes the gap; duplicate is harmless |
| Hawk power loss | SQLite inbox/outbox resumes or reconciles commands |
| Worker deployment closes sockets | Agent reconnects with jitter and resumes sequence |
| D1 commit succeeds but DO notify fails | Command remains queued; polling or reconnect finds it |
| DO notify succeeds after commit but before agent query | Agent queries committed D1 command normally |
| Result upload response is lost | Agent repeats identical result; D1 idempotently returns accepted state |
| Agent key revoked | Existing generation cannot reconnect or mutate state |
| Command expires before acceptance | Agent records rejection and never executes it |

## Implementation boundaries

The intended Rust workspace shape is:

```text
crates/carrack-control-protocol/  versioned API, wire, command, and result types
apps/carrack-agent/               durable agent runtime and typed handlers
apps/carrackctl/                  operator API client
apps/control-worker/              Rust/Wasm Cloudflare Worker and D1 access
apps/control-web/                 browser control UI using the same HTTP API
```

The control-plane backend is Rust compiled to `wasm32-unknown-unknown` with
`workers-rs`; only the browser UI remains TypeScript. Cloudflare's generated
wasm-bindgen JavaScript shim is build plumbing and contains no Carrack policy or
state-machine logic. During the migration, the existing TypeScript Worker
remains the deployment entrypoint until Rust route, D1, authentication, and
scheduled-handler parity gates pass. No partially migrated Rust Worker may
replace production merely because it compiles.

The Rust parity Worker currently owns the authenticated read projections for
alert lists, alert-related audit activity, lifecycle monitor policy, and
executor-health monitor policy. It also owns alert acknowledgement as an
atomic, idempotent D1 mutation with durable audit evidence. Its local
Wrangler/D1 gate verifies first acceptance, exact replay, request-hash conflict,
resulting alert state, and activity projection. Both lifecycle and
executor-health monitor policy updates are also Rust-owned revision
compare-and-swap mutations: bounded threshold validation precedes D1, and the
winning update atomically binds its idempotency record and audit event. Alert
sweeps are now Rust-owned scheduled writes as well. Lifecycle classification
prioritizes an expired dispatched renewal lease over deadline windows; health
classification uses only the latest signed observation and the active policy
revision. Each sweep refreshes the exact deduplicated condition, preserves its
acknowledged state while active, and resolves conditions no longer observed.
The local runtime gate exercises signed degraded evidence, Cron materialization,
policy-revision binding, and later resolution when the executor leaves the
eligible set.
Executor-pool reconciliation planning is also Rust-owned. It reads one active
pool, its enabled provider preferences, and generation-bound memberships,
fails closed on generation or provider-policy drift, then freezes deterministic
provision, drain, or failure-domain replacement proposals with membership,
policy, and action digests. The proposal never reserves capacity or calls a
provider. Hawk can list bounded recent proposals or inspect one exact proposal;
both projections expose the frozen actions, blockers, digests, audit origin,
and an observation-time expiry flag without changing stored authority. The
five-minute Cron advances at most 64 elapsed `planned` proposals to `expired`
per tick using exact state and deadline guards. Expiry never cancels or changes
an already compiled provider operation, whose separately frozen authority and
deadline remain authoritative. Proposal bodies are lineage evidence and are
not independently deleted while an automation target or provider operation
can reference them; future physical compaction must cover the complete linked
lineage under a versioned retention policy. The runtime parity gate replays the
exact reconciliation request and then compiles its resulting action through
the Rust provider adapter, preserving the decision boundary across both stages.
Versioned executor-pool desired-state plan creation and application are
Rust-owned as well. Creation freezes canonical policy, normalized eligible
providers, the expected resource generation, and a complete plan digest without
reserving or creating infrastructure. Application uses one D1 transaction to
compare-and-swap the pool generation, replace normalized provider eligibility,
and bind the exact plan and apply idempotency key. Transaction-local assertions
fail the entire write if the pool generation, provider set, or resulting plan
state disagrees.
Source-neutral artifact-copy receipt admission and artifact projection are now
Rust-owned. Admission strictly validates logical paths and byte identities,
recomputes deterministic artifact and physical-copy IDs, selects the active
regional staging pool from D1, rejects object-key identity reuse, and atomically
persists the artifact, dataset binding, reported copy, idempotency response, and
audit event. A reported copy is not verified and cannot authorize retirement.
The read projection deliberately omits physical object keys.
Raw-staging retirement explanation is Rust-owned and remains read-only. It
evaluates fresh exact-generation R2 observation, verified staging bytes, an
accepted Hawk full-body receipt, required backup replicas and failure domains,
remote readback, active copy leases, retention holds, and the policy safety
delay. Every predicate is returned explicitly and all must pass for
`eligible`; processor success is intentionally absent. The endpoint neither
persists a retirement decision nor exposes any R2 deletion binding.
The current task upload-set path uses a separate versioned retention policy.
Its pre-GA Phase 1 generation requires an accepted Hawk full-body
materialization receipt, zero backup replicas, no active task/global hold, no
active materialization claim, and an elapsed safety delay. Before deletion,
the Worker re-reads and hashes the exact upload-set manifest, validates every
member against the accepted receipt, and freezes all body and receipt keys in
D1. Member deletion is bounded and resumable; the manifest is deleted last.
Only the Worker R2 binding can execute these deletes. Phase 2 replaces this
policy generation with backup prerequisites rather than weakening the
controller boundary.
Catalog candidate staging is Rust-owned. Reports use the shared strict
snapshot/delta schema and must be exactly adjacent to the committed generation,
sequence, state root, and object count. Snapshot identity is always required;
delta identity is forbidden for sequence one and required afterward. Complete
transitions containing source deletions are quarantined for policy review.
Staging is idempotent by immutable catalog, generation, sequence, discovery run,
and artifact identity, and never advances the committed catalog head.
Regional staging-pool resolution is Rust-owned as well. It accepts exactly one
bounded `source_region` query value, reads only active configured mappings, and
orders candidates by preference, write priority, failure domain, and stable pool
identity. The response exposes the selected regional bucket metadata but no
credential or deletion capability; absence of an eligible pool fails closed.
The Rust Worker now also contains the Cloudflare Access admission primitive
needed by the browser routes. It accepts only an exact HTTPS
`*.cloudflareaccess.com` issuer, fetches the issuer's bounded JWKS, permits only
RS256 app tokens, and requires signed expiry, issuer, audience, and subject
claims. Unknown key IDs refresh the per-isolate key set for rotation. Browser
mutations additionally require same-origin JSON action headers and an exact,
fail-closed subject allowlist. The Hawk bearer is never used as a browser
substitute.
The three browser mutation routes are Rust-owned: lifecycle-policy update,
executor-health-policy update, and alert acknowledgement. They execute the same
Rust CAS/idempotency state machines as Hawk while binding the verified Access
subject and email into the durable actor field. Authentication and allowlist
failure occur before request-body consumption or D1 mutation. The runtime gate
proves missing Access configuration fails closed and that method drift is
rejected before authentication. The read-only browser snapshot remains on the
TypeScript deployment while its bounded D1 projections are migrated in
independently reviewable groups. The Rust core group now owns read-only loaders
for lifecycle and health policy, active alerts, executor lifecycle state,
latest executor-health evidence, data-catalog progress, executor pools and
members, task state and counts, regional storage-pool aggregates, and related
audit activity. Every list has an explicit limit and uses Worker observation
time. Catalog projections omit artifact object locations, and storage
projections expose only aggregate copy evidence rather than credentials or
deletion bindings. The second operational group also covers allowance
reservations and latest billing evidence, saved retention evidence, immutable
provider-operation lifecycle and cost bounds, generation-scoped executor
identity state, and telemetry delivery watermarks. It never returns operation
payloads, bootstrap or device keys, connection paths, OTLP bodies, R2 object
keys, or deletion capability. The final strategic group exposes only bounded
operator-intent metadata, the active immutable automation preset, its matching
schedule cursors, recent automation runs, and the alert-policy activity
projection. Intent payload and decision JSON remain private, and audit details
are reduced to the allowlisted action and extracted audit reason. The complete
loader is exposed at `GET /api/v1/browser/snapshot` by the Rust parity Worker.
It authenticates the Cloudflare Access assertion before reading D1, derives
`can_mutate` from the exact subject allowlist, fails closed when either monitor
policy is missing, and returns `Cache-Control: no-store`. Wrong methods are
rejected before authentication. Production still uses the TypeScript Worker
until the remaining parity and deployment gates explicitly switch it.
The Rust response finalizer and the control-web parser consume one checked-in
parity fixture, so actor identity, mutation capability, policy shape, timestamp,
and every bounded collection cannot drift independently before a real Access
acceptance test.
