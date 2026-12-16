---
description: "Consult fleet control authority before changing executor lifecycle, provisioning or finite work placement."
---

# Carrack fleet control design

## Scope

This document defines how the Cloudflare control plane creates, enrolls,
operates, upgrades, drains, and retires Lightsail and other VPS agents. It builds
on [`control-protocol.md`](control-protocol.md) and preserves the proven finite
job, allowance, deadline, and self-delete safeguards in the historical
Lightsail runbooks.

## Retention classes

Fleet placement freezes one of two retention contracts into every paid
executor operation. Disposable capacity is `ephemeral` and carries an approved
deadline enforced by an exact-resource self-delete guard. Recurring regional
capacity is `persistent`, carries no automatic deletion deadline, and can only
be deleted through the approved retirement state machine. Catch-up completion
changes task state, not resource retention state.

This lets the control plane scale temporary initial-sync capacity down while
retaining a small steady-state regional fleet for incremental sync.

The same fleet model covers:

- Hawk as a materialization and backup agent;
- long-lived real-time recorders;
- reusable historical relay workers;
- disposable finite backfill workers; and
- future Hetzner, Vultr, OVH, or other provider agents.

Provider drivers differ, but agent identity, command delivery, task evidence,
telemetry, lifecycle policy, and deletion gates remain source-neutral.

## One agent, one connection object

Each managed machine has one Carrack `agent_id`, one current agent generation,
one logical hibernatable Durable Object, and at most one canonical WebSocket:

```text
machine provider resource
  -> Carrack agent identity
  -> DO name = HMAC(connection-routing-secret, agent_id)
  -> one outbound carrack-agent WebSocket
```

The provider resource ID and the Carrack agent ID are separate. Rebuilding a
machine creates a new provider resource identity and normally a new agent ID.
Re-enrolling the same retained machine increments its agent generation and
invalidates its old key and socket.

The Durable Object is created logically on first access. Carrack does not run a
provisioning operation for the DO, reserve compute for it, or store fleet state
inside it. When the machine is retired, the agent is revoked, its socket closes,
and the connection object becomes inactive.

## Control schema

The control D1 database adds these fleet domains:

```sql
CREATE TABLE providers (
    provider_id TEXT PRIMARY KEY,
    provider_kind TEXT NOT NULL,
    account_ref TEXT NOT NULL,
    status TEXT NOT NULL,
    config_generation INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    UNIQUE(provider_kind, account_ref)
);

CREATE TABLE fleet_specs (
    fleet_spec_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider_id TEXT NOT NULL REFERENCES providers(provider_id),
    region TEXT NOT NULL,
    role TEXT NOT NULL,
    desired_count INTEGER NOT NULL,
    bundle_or_plan TEXT NOT NULL,
    image_id TEXT NOT NULL,
    addressing_mode TEXT NOT NULL,
    agent_release_sha256 BLOB NOT NULL,
    lifecycle_policy_id TEXT NOT NULL,
    cost_policy_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE infrastructure_plans (
    plan_id TEXT PRIMARY KEY,
    fleet_spec_id TEXT NOT NULL REFERENCES fleet_specs(fleet_spec_id),
    fleet_spec_generation INTEGER NOT NULL,
    action TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    plan_sha256 BLOB NOT NULL,
    maximum_cost_usd_micros INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL,
    approved_by TEXT,
    approved_at_ms INTEGER,
    approval_reason TEXT
);

CREATE TABLE provider_resources (
    resource_id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL REFERENCES providers(provider_id),
    provider_resource_id TEXT NOT NULL,
    agent_id TEXT REFERENCES agents(agent_id),
    plan_id TEXT NOT NULL REFERENCES infrastructure_plans(plan_id),
    region TEXT NOT NULL,
    role TEXT NOT NULL,
    lifecycle_state TEXT NOT NULL,
    created_at_ms INTEGER,
    retirement_deadline_ms INTEGER NOT NULL,
    observed_cost_usd_micros INTEGER NOT NULL DEFAULT 0,
    last_inventory_at_ms INTEGER,
    UNIQUE(provider_id, provider_resource_id)
);

CREATE TABLE enrollment_tokens (
    enrollment_id TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    resource_id TEXT NOT NULL REFERENCES provider_resources(resource_id),
    expected_role TEXT NOT NULL,
    expected_release_sha256 BLOB NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER,
    consumed_agent_id TEXT
);

CREATE TABLE desired_agent_state (
    agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id),
    resource_generation INTEGER NOT NULL,
    mode TEXT NOT NULL,
    desired_release_sha256 BLOB NOT NULL,
    desired_config_digest BLOB NOT NULL,
    maximum_active_tasks INTEGER NOT NULL,
    local_spool_limit_bytes INTEGER NOT NULL,
    telemetry_policy_id TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE lifecycle_events (
    resource_id TEXT NOT NULL REFERENCES provider_resources(resource_id),
    event_sequence INTEGER NOT NULL,
    event_kind TEXT NOT NULL,
    event_at_ms INTEGER NOT NULL,
    evidence_json TEXT NOT NULL,
    PRIMARY KEY(resource_id, event_sequence)
);
```

Provider API responses, inventories, invoices, and metrics are normalized into
typed observations. Secrets, cloud-init bodies, access keys, session tokens,
signed URLs, and authorization headers never enter these rows.

## Resource lifecycle

The provider resource state machine is:

```text
planned -> approved -> provisioning -> bootstrapping -> enrolling -> idle
   |          |             |               |              |
   |          |             +-> failed      +-> quarantined|
   |          +-> expired                                  |
   +-> rejected                                             |
                                                            v
idle <-> assigned -> running -> verifying -> idle
 |          |           |           |
 |          +-> failed  +-> failed  +-> quarantined
 |
 +-> draining -> retiring -> deleted -> reconciled
          |           |
          +-> failed  +-> deletion_unknown
```

The lifecycle never infers success from a missing instance. `deleted` requires
a successful provider delete response; `reconciled` requires a later complete
regional inventory proving the exact resource and attachments are absent.

`quarantined` means no new task, credential, upgrade, or retention authority is
issued. Existing local safety guards remain active. An operator or automated
reconciliation rule must provide evidence before returning it to `idle`.

## Planning and paid approval

Fleet reconciliation first creates an immutable plan without cloud mutation.
The plan freezes:

- provider account, Region, image, bundle or plan, and addressing mode;
- exact create, replace, retain, and delete sets;
- agent release digest and bootstrap schema;
- maximum resource lifetime and retirement deadline;
- maximum compute, request, storage, and network cost;
- Lightsail allowance pool and reservation impact;
- provider quota observations and observation times; and
- all relevant policy generations.

Creating or enlarging paid infrastructure requires approval of the exact plan
digest and maximum cost. Reconciliation cannot silently reinterpret an approved
plan after price, quota, image, bundle, desired count, or release changes. A
changed input creates a new plan.

Emergency stop or deletion does not require new spending approval. It still
requires exact resource identity and produces lifecycle and audit events.

## Bootstrap and enrollment

### Bootstrap payload

Cloud-init or equivalent instance user data contains only non-secret bootstrap
configuration:

- control-plane URL;
- one opaque enrollment ID and connect URL;
- expected provider resource and role identities;
- agent release URL, SHA-256, and signature identity;
- bootstrap schema and absolute expiry; and
- enough systemd configuration to start `carrack-agent`.

It contains no bootstrap secret, provider controller key, AWS root credential,
source credential, R2 signing key, backup credential, or R2 deletion authority.
The separately delivered bootstrap secret is bound in D1 to one planned
resource, role, release digest, and expiry. Disclosure after first use or expiry
provides no authority.

Hawk obtains the enrollment through the authenticated `carrack control` CLI.
The Worker returns a 256-bit bootstrap secret once (or deterministically on an
idempotent retry while the grant is live) and stores only its digest. The Hawk
AWS executor creates the exact approved Lightsail resource and passes the secret
over the controlled SSH channel on stdin into a root-only file. It must not put
the secret in argv, environment inherited by unrelated processes, cloud-init,
instance tags, task payloads, logs, or evidence. The file is removed immediately
after successful consumption.

### Enrollment flow

```text
1. Instance downloads the pinned carrack-agent release.
2. Bootstrap verifies signature and exact SHA-256 before execution.
3. Agent generates its local P-256 signing key.
4. Agent performs the grant-specific HTTPS bootstrap exchange with its
   enrollment account, bootstrap secret, public key, self-measured running
   release digest, role, and bootstrap evidence.
5. Worker verifies the expected provider resource, atomically consumes the
   grant, creates the executor generation key, and returns the `ready`
   activation. Only then may the agent open its generation-authenticated
   WebSocket notification channel.
6. Control plane independently observes provider inventory and correlates the
   expected planned resource before activating the agent.
7. Agent receives its non-secret desired state and opens its own DO WebSocket.
8. A capability and local-safety preflight must pass before state becomes idle.
```

The enrollment account/secret deliberately supports a familiar
username/password bootstrap experience, but it is not a durable WebSocket
password. Once consumed, every WebSocket reconnect and authoritative HTTPS
request uses the executor generation key, timestamp, nonce, and body digest.
The connect URL is not itself a credential and may be requested or inspected by
Hawk CLI; the secret is returned only to the authorized delivery path.

Enrollment request, inspection, cancellation, generation revocation, and
resource retirement are typed `carrack control` operations. Codex may invoke
them on Hawk, but cannot write D1 or AWS directly. AWS calls run in a Hawk agent
selected by the control plane because Hawk owns the durable AWS login; their
observations and results return to D1 before another decision is made.

Enrollment does not prove the machine is healthy or correctly provisioned. The
activation preflight verifies operating-system identity, clock skew, disk and
filesystem headroom, cgroup availability, binary digest, service unit policy,
network reachability, local spool permissions, telemetry, and the independent
lifecycle guard.

## Agent modes and desired state

An agent has one desired mode:

| Mode | Meaning |
|---|---|
| `active` | May accept compatible tasks within all budgets |
| `idle` | Connected and healthy but may not accept a new task |
| `draining` | Finish or checkpoint accepted work; accept nothing new |
| `maintenance` | No data work; bounded upgrade or diagnostic commands allowed |
| `quarantined` | No new credentials or work; safety guard remains armed |
| `retiring` | Flush evidence, revoke data access, then delete exact resource |
| `revoked` | Identity may not connect or mutate control state |

Desired state is level-triggered, not a one-time imperative message. On every
reconnect or periodic reconciliation, the agent compares its durable local
state with the current D1 generation and converges through typed commands.

## Task assignment

A task may be assigned only when all of these are true:

- agent generation, release, role, and capability digest match;
- desired mode is `active`;
- no incompatible task is active;
- provider resource exists and its retirement deadline admits task runtime;
- local disk, memory, CPU, and network budgets admit the task;
- source and destination scopes are exact and approved;
- Lightsail metrics are fresh and the complete pool reservation exists;
- task member root, byte totals, object totals, and deadlines are frozen; and
- required credentials can expire after the task plus audit margin but before
  the infrastructure safety boundary.

Assignment is a D1 transaction that binds task, attempt, agent generation,
resource generation, allowance reservation, cost envelope, and command ID. The
WebSocket notification occurs only after commit. If notification fails, normal
sequence replay or polling discovers the assignment.

The agent fsyncs the assignment before accepting it. It then validates all
limits before requesting any data credential or constructing a network client.
A finite transfer unit uses `Restart=no` and a hard runtime limit. A recorder
uses a separately versioned continuous specification, bounded local spool, and
supervised restart policy.

## Credential hierarchy

Carrack separates credentials by authority and lifetime:

| Credential | Holder | Scope | Persistence |
|---|---|---|---|
| Provider controller | Cloudflare secret binding | Inventory and approved lifecycle actions | Long-lived, rotated |
| Agent signing key | Agent host | Authenticate only that agent generation | Long-lived until revoke |
| Source read session | Agent job | Exact reviewed bucket/prefix, read-only | Short-lived, removed on exit |
| R2 upload authorization | Agent job | Exact object key and method | Short-lived presigned request |
| R2 read authorization | Hawk task | Exact staged object or bounded set | Short-lived presigned request |
| Self-delete session | Exact VPS | Delete only the exact resource | Rolling, expires at safety deadline |
| Backup credential | Hawk backup service | Exact backup destination | Host credential binding |
| R2 retirement authority | Cloudflare retention Worker | Delete verified eligible staging objects | Never issued to agents or CLI |

The control plane does not give a collector a reusable R2 credential that also
permits deletion. It signs bounded PUT, multipart-part, completion, HEAD, or GET
requests for exact staged keys. URLs are returned only to the authenticated
task and are never stored in D1 events or logs. The data body travels directly
between agent and R2, not through Worker compute.

Source sessions are minted only after exact task validation. Their policy cannot
exceed the controller identity's own reviewed source scope. A session refresh
requires the same task attempt, an unexpired task and resource, fresh safety
observations, and remaining byte budget.

## Local independent safety guard

Every paid remote resource runs a guard independently from `carrack-agent` and
the transfer or recorder process. The guard owns:

- absolute infrastructure retirement deadline;
- rolling exact-resource self-delete credential;
- maximum resource cost envelope;
- local task runtime and byte ceilings;
- Lightsail network circuit-breaker inputs when available;
- disk emergency thresholds; and
- a fail-closed state when its binding or clock is invalid.

The control plane may renew a rolling deadline only by replacing the complete
signed lifecycle binding before the previous deadline. Failure to renew leaves
the earlier deadline armed; it never disables deletion. Recorders first attempt
to flush sealed local segments within bounded time, but expiry and disk safety
remain hard limits.

The persisted lifecycle row carries the provider's actual resource ARN,
active-slot digest, rolling delete time, credential expiry, absolute deadline,
and a monotonic revision. Renewal is an independent approved state machine.
Planning derives from the current row; claim and result use revision/slot/time
compare-and-swap gates. Executor installation activates and verifies the new
slot before disabling the old slot, so control-plane, Hawk, SSH, or STS failure
cannot leave the paid resource without an autonomous deadline.

The approved operation freezes
`expected_new_slot = SHA256(actual_resource_arn + "\n" + new_delete_at_ms +
"\n")[0:24]`. Hawk recomputes it before mutation and reconciliation, and D1
rejects a success result whose slot differs. Milliseconds are used directly so
the digest has one cross-language representation.

Each installed slot also includes root-only, non-secret reconciliation metadata
containing the exact ARN, slot, delete deadline, and credential expiry. An
expired dispatch whose result is missing is `uncertain`. Hawk may reconstruct
only the standard result after read-only provider and remote verification; it
must not replay the renewal. D1 applies that recovered result through the same
revision, previous-slot, deadline, dispatch, and digest compare-and-swap gates.

## Connectivity and offline behavior

Presence states are observations, not task authority:

```text
online   current WebSocket or recent authenticated state update
stale    expected heartbeat interval exceeded
offline  longer observation threshold exceeded
lost     provider exists but agent absent beyond lifecycle policy
gone     provider inventory proves exact resource absent
```

Thresholds are configurable by fleet role. They do not immediately destroy a
machine because home connectivity, provider routing, or a Cloudflare incident
may be transient.

When the control plane is unavailable:

- a finite worker finishes only its accepted task, persists results, then idles;
- a recorder continues its signed continuous specification and stages or spools
  data within local limits;
- Hawk continues accepted materialization or backup operations;
- no agent discovers new source windows, accepts later tasks, broadens scopes,
  or disables its lifecycle guard; and
- all agents retry outbox delivery with bandwidth, CPU, disk, and memory limits.

When R2 is unavailable, recorders retain bounded local sealed segments and
upload oldest-first after recovery under a low-priority bandwidth ceiling. On
spool exhaustion they delete the oldest telemetry first; raw-data overflow uses
the dataset's explicit emergency policy and raises a durable alert.

## Upgrade and rollback

An upgrade is a typed, digest-pinned desired-state transition:

```text
idle -> maintenance -> download -> verify -> stage -> restart
     -> reconnect with same generation -> health gate -> active
```

The agent downloads to a new immutable path, verifies signature and SHA-256,
runs local protocol and checkpoint compatibility checks, and atomically changes
the executable link. The previous verified release remains available for
automatic rollback.

If the new process does not reconnect and pass health within the local upgrade
deadline, the independent launcher restores the previous release. An upgrade
cannot change a running finite task's binary unless that task explicitly
declares checkpoint-compatible restart. Recorder upgrades are not part of this
single-process transition. Sealing the current segment before restart preserves
earlier bytes but cannot preserve bytes sent by the source during the restart.
Pre-GA recorder installation and replacement instead use the dedicated,
target-bound release adapter in
[`deployment-boundaries.md`](deployment-boundaries.md); replacement records the
bounded interruption, requires two advancing durable shard-health samples, and
stops the candidate before restoring the previous verified artifacts if
activation fails. GA recorder replacement remains disabled until that
document's redundant overlap-and-handoff protocol is implemented and accepted.
Other agent workloads retain this restart-and-rollback transition.

Non-recorder fleet rollout proceeds canary first, then bounded waves. A wave freezes when
crash rate, reconnect latency, resource consumption, recording gaps, or protocol
errors exceed policy.

## Drain and retirement

Retirement proceeds in this order:

```text
1. Set desired mode to draining.
2. Stop assigning new tasks and credentials.
3. Finish, checkpoint, or explicitly abandon current work by policy.
4. Flush command results, telemetry, and sealed data within bounded time.
5. Revoke source and staging authorizations.
6. Record final task, disk, network, and cost observations.
7. Increment or revoke the agent generation and close its WebSocket.
8. Delete the exact provider resource.
9. Run a later complete provider inventory.
10. Mark reconciled only when instance, disks, snapshots, and static addresses
    are absent as required by policy.
```

Retiring a collector never authorizes deletion of its R2 staged data. R2
retention remains a separate Cloudflare decision based on verified Hawk and
backup receipts.

## Alerts and audit

Carrack records alerts without requiring an external sink. When
`CARRACK_ALERT_WEBHOOK_URL` is configured, immutable transition events are
delivered through the generic HTTPS sink with a stable idempotency key. Sink
credentials remain Worker secrets, and an unavailable or unconfigured sink
never blocks alert persistence, scheduling, or collection. At minimum Carrack
raises durable alert records for:

- provisioning or enrollment deadline exceeded;
- wrong release, capability, resource, role, Region, or generation;
- duplicate canonical connection;
- heartbeat stale, offline, or lost;
- local guard invalid or retirement renewal failed;
- disk or spool threshold crossed;
- CPU throttling, memory pressure, or task lag threatens capture;
- R2 or source unavailable beyond policy;
- command/result sequence gap or signature failure;
- Lightsail allowance reservation or metric freshness failure;
- paid transfer overage or cost ceiling exceeded;
- self-delete, provider delete, or final inventory failure; and
- upgrade canary or rollback failure.

Every mutation records actor, request ID, idempotency key, reason, before and
after generations, affected resource identities, policy versions, and outcome.
Secret material and signed URLs are redacted before event construction rather
than filtered after logging.

The first implemented monitor runs from a Cloudflare five-minute cron and reads
only D1 lifecycle state. Its persisted default policy warns six hours before a
rolling deadline and becomes critical at one hour. Expired renewal dispatches
are `lifecycle_uncertain` and take precedence over deadline alerts; elapsed
deadlines are `lifecycle_overdue`. A sweep resolves alerts no longer observed
and reopens the same revision/kind through a stable dedupe key. Monitoring
never creates or approves a paid renewal. Hawk can change the warning and
critical windows through a revisioned, idempotent, audited policy update; a
different request cannot claim a concurrent update merely because it proposed
the same values.

## Delivery order

1. Implement provider-neutral fleet, resource, plan, enrollment, and desired
   state migrations.
2. Implement Lightsail read-only inventory and plan generation.
3. Implement one paid-approval-gated Lightsail create path with one-time agent
   enrollment.
4. Implement per-agent hibernatable DO connection and D1 sequence delivery.
5. Port the finite worker and local lifecycle guard to the typed command model.
6. Add task-scoped source sessions and exact-key R2 presigning.
7. Implement drain, revoke, delete, and independent final inventory.
8. Add agent release canary, rollback, and bounded fleet rollout.
9. Generalize the provider driver contract only when adding the second VPS
   provider; do not design unused provider abstractions in advance.
