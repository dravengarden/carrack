---
description: "Consult the authoritative Cloudflare control-plane design before changing task planning, catalog state or acceptance."
---

# Cloudflare control-plane design

## Status and scope

This document defines the first production architecture for Carrack as a
multi-source collection platform. The control plane runs on Cloudflare and
remains available independently of Hawk. Collectors continue bounded work when
the control plane is unavailable, R2 durably stages immutable data, and Hawk
resumes verified materialization after any local outage.

The initial Cloudflare stack is deliberately small:

- one Worker for the API, scheduler entrypoints, and control web application;
- D1 as the authoritative catalog version chain, relational control database,
  and durable task queue;
- R2 as deletable staging for collected bodies and bounded telemetry plus
  bounded catalog snapshot-and-delta recovery artifacts;
- one hibernatable Durable Object per connected agent for WebSocket delivery;
- Cron Triggers for discovery scheduling, lease recovery, reconciliation, and
  retention; and
- no Queues, Workflows, Kafka in the active data path.

## Operating model

Carrack deliberately separates strategic control from durable execution:

- Codex on Hawk is an intermittent operator and strategic planner, not an
  online service. When available, it inspects
  control-plane history, costs, failures, source progress, and fleet state,
  then uses `carrackctl` to publish a versioned preset, request exceptional
  work, and provision or retire infrastructure. It may disconnect immediately
  after the accepted mutation is durably recorded.
- Cloudflare is a deterministic state machine and state center. It runs
  checked-in programs from the latest accepted preset on configured schedules,
  validates typed requests, enforces budgets and safety invariants, persists
  history, issues finite commands, and reconciles their receipts. It continues
  without Codex and does not perform open-ended agentic reasoning.
- Containers perform configured source scans and other bounded compute jobs.
  The catalog scanner owns complete S3 listing plus snapshot and adjacent-delta
  generation.
- Hawk and remote agents execute typed commands according to their credentials
  and capabilities. Hawk owns authenticated AWS API execution because its
  local operator session is not copied into Cloudflare.
- The control web application is a secondary human surface over the same API.
  Normal operation is Codex through the CLI; a person uses the GUI for review,
  inspection, and occasional configuration.

The first browser-authenticated read surface is placed behind Cloudflare
Access. The Worker independently verifies the `Cf-Access-Jwt-Assertion`
signature against the team JWKS and requires the configured issuer and
application audience. Identity tokens must contain a non-empty subject and
email; Access service-token claims are not accepted as browser users.
`ACCESS_TEAM_DOMAIN` is the exact `https://<team>.cloudflareaccess.com` origin
and `ACCESS_POLICY_AUD` is the Access application's audience tag. Missing or
invalid configuration fails closed. The browser calls only the same-origin
read-only snapshot endpoint with credentials included and never receives or
stores the Hawk operator bearer.

Access application admission and Carrack mutation authorization are separate.
`ACCESS_OPERATOR_SUBJECTS` is a comma-separated list of exact, stable Access
JWT `sub` values. A valid Access user not in that list remains a read-only
viewer. Missing, empty, malformed, oversized, or whitespace-padded operator
configuration authorizes nobody. The snapshot exposes only `can_mutate`; the
subject list is never returned to the browser. Every mutation repeats this
server-side check, so hiding GUI controls is not the authorization boundary.

The first browser mutations are deliberately narrow: acknowledge an active
lifecycle alert and update the lifecycle monitor policy. Both require the
validated Access user identity, an exact same-origin `Origin`, an optional
`Sec-Fetch-Site` value that must be `same-origin`, JSON content, an explicit
browser-action header, a bounded audit reason, and an idempotency key. Policy
updates retain revision compare-and-swap. Alert acknowledgement is not
resolution: a sweep preserves acknowledgement while the condition remains
active, and resolves it only after the condition disappears. Audit events name
the Access subject and email; the browser still never receives or stores the
Hawk control bearer.

The browser snapshot includes only a bounded recent activity projection for
these actions: event identity, Access actor, action, resource, timestamp, and
audit reason. It does not expose the complete audit detail document. Mutation
dialogs show the policy revision and acknowledgement semantics before submit,
retain server conflict messages for the operator, and refresh durable state
only after the HTTPS mutation succeeds.

### Pluggable browser identity providers

Carrack decouples human identity provider authentication from the core control
Worker via the `ControlAuthProvider` trait and `handle_fetch_with_auth`
entrypoint (`apps/control-worker`). The public repository ships
`NoopAuthProvider` by default; external or self-hosted deployments implement
`ControlAuthProvider` in a thin wrapper Worker crate to authenticate operators
through their own OIDC, Passkey, or approval-based IdP. An external IdP never
becomes a Carrack API bearer and never decides Carrack roles or mutation policy.

After validating an external identity exchange, the Rust Worker creates its own
revocable Carrack browser session. Carrack owns the session verifier, expiry,
revocation, CSRF binding, operator role, mutation authorization, and audit
identity in D1. Browser cookies must be `Secure`, `HttpOnly`, `SameSite=Lax`,
`Path=/`, and `__Host-` scoped; mutation requests retain the same-origin and
idempotency gates used by the Access path. The browser never receives executor
control bearers or IdP client credentials.

The web application (`apps/control-web`) renders its login surface from
generic `VITE_OIDC_*` build-time flags (`VITE_OIDC_LOGIN_ENABLED`,
`VITE_OIDC_START_URL`, `VITE_OIDC_STATUS_URL`, `VITE_OIDC_PASSKEY_URL`,
`VITE_OIDC_PROVIDER_NAME`, `VITE_OIDC_TURNSTILE_SITE_KEY`) only after checking
Carrack's own `/api/v1/auth/session`; build flags grant no authority. The
default build keeps external OIDC login disabled.

The deployable Wrangler config (modeled on
`apps/control-worker/wrangler.production.example.jsonc`) builds the Vite SPA
and Rust/Wasm Worker together. Static files and SPA navigations use
Cloudflare's asset path directly, while `/api/*`, `/internal/*`, and `/healthz`
always run the Worker first. The browser surface therefore shares one origin
with its session cookies without charging a Worker invocation for every static
asset.

The Rust Worker owns the no-store session-status endpoint and a D1 schema that
stores only independently domain-separated keyed verifiers for the opaque
browser credential and CSRF credential. Its same-origin logout route validates
both CSRF copies before revocation and clears both cookies idempotently.
Migrations `0022` and `0023` preserve bounded single-use login-attempt state and
nullable display emails for providers that authenticate by stable subject
without exposing a delivery email address.

The browser sign-out control confirms Carrack session revocation over the
same-origin CSRF-protected logout route before returning to the login surface.
If confirmation fails, the operational surface remains visible with an explicit
error instead of pretending that a still-valid session was removed. A
session-expired close from the browser state stream likewise returns an
OIDC-enabled browser to the login surface, so expiry or out-of-band revocation
cannot leave a stale operational view open. Non-authentication stream failures
retain the last valid state while the client reconnects.

The read-only browser snapshot prefers a valid Carrack session and falls back
to the Cloudflare Access identity only when no session cookie is present. Its
actor projection represents an absent email as JSON `null`, while mutation
capability reflects the Carrack session role. Browser mutations accept an
operator Carrack session only after same-origin and session-bound double-submit
CSRF verification. A presented but invalid Carrack session never falls back to
Access; Access remains a compatibility path only when the Carrack session
cookie is absent. Session audit actors use the exact verified subject and never
synthesize an email.

`GET /api/v1/browser/stream` upgrades that same authenticated admission to the
`carrack.browser.v1` WebSocket protocol. One hibernatable Durable Object reads
the bounded D1 projection while browser sockets exist, sends a complete
baseline on every connection, then sends changed top-level projection domains
or a bounded heartbeat when nothing changed. A stalled initial frame falls back
to the authenticated HTTPS projection until the stream recovers. D1 remains
authoritative: the stream never accepts state mutations or turns connection
presence into control state. Carrack sessions are rechecked for revocation or
expiry every thirty seconds; the Access compatibility path must reconnect and
reauthenticate at least every five minutes.

Cloudflare Access remains the isolated Rust parity admission gate. An external
`ControlAuthProvider` must not silently fall back to Access identity inside one
session contract. Access may remain an outer infrastructure defense or be
removed separately without changing Carrack session semantics.

The five-minute sweep now also creates executor-health alerts from signed
latest observations. It evaluates heartbeat freshness, bounded local spool
usage, non-empty receipt-outbox age, and explicit degraded state. This is a
transport and health risk signal only; it does not assert that recorder source
data is missing.

Codex is expected to be offline most of the time. Its absence does not stop
configured schedules, recorders, catalog scans, finite jobs, retries, bounded
  executor repair recipes, cost enforcement, alerts, or safety reconciliation.
Cloudflare may not invent a new strategy while Codex is absent; it follows the
latest accepted preset and deterministic program. A condition outside that
preset becomes a durable blocked state and alert for Codex to inspect later.

### Versioned presets

A preset is an immutable, typed operating program rather than an agent prompt.
It contains:

```text
enabled sources and catalog scan schedules
executor-pool desired counts, roles, and failure-domain requirements
eligible executor providers, accounts, Regions, images, and resource shapes
maximum executor count, lifetime, monthly cost, and transfer allowance
health thresholds and pre-authorized repair recipes
retry limits, cooldowns, circuit breakers, and escalation conditions
R2 placement, backup, retention, and deletion policy generations
telemetry cadence and alert thresholds
```

D1 stores:

```text
automation_presets
  preset_id, revision, schema, digest, state, created_by, reason, created_at

automation_activations
  preset_id, revision, predecessor_revision, activated_at, activated_by

automation_runs
  run_id, preset_revision, trigger, cursor, state, started_at, completed_at,
  blocker

automation_run_targets
  run_id, sequence, kind, id, generation, state, output, blocker

schedule_cursors
  preset_revision, schedule_id, last_due_at, last_started_at, next_due_at

task_specs
  task_id, kind, schema, canonical_spec, spec_sha256
```

Activation uses an optimistic predecessor revision and is atomic. Runs pin the
exact preset revision they started with; a later Codex update affects new work
and never silently rewrites an in-flight finite task.

Catalog scan schedules carry complete typed bounds rather than encoding
configuration in a schedule name. Their compiler freezes the current catalog
generation and predecessor, source scope and dataset policy, selected
Region-near R2 pool, scanner release digest, and listing/output/network limits
into an immutable task spec. Container placement and execution remain separate
gated transitions.

Executor auto-repair is permitted only when the active preset fully determines
the replacement identity and bounds: provider, account, Region, resource shape,
image, role, release digest, maximum cost, maximum attempts, cooldown, and
retirement deadline. Otherwise the control plane quarantines the resource and
waits for a new Codex-authored preset or explicit intent.

## Executor abstraction

An executor is one enrolled generation capable of accepting typed Carrack
commands. Lightsail is only one provider implementation. Initial and future
examples include:

```text
hawk-local
cloudflare-container
aws-lightsail
hetzner-cloud
vultr
ovhcloud
generic-vps
```

Every executor exposes the same control-plane identity:

```text
executor_id and generation
provider and opaque provider_resource_id
account, Region, zone, and failure_domain
roles and supported command/result schemas
release and configuration digests
credential capabilities by opaque reference
CPU, memory, disk, network, and spool capacity
cost model, allowance model, and lifecycle deadline
health, pressure, connectivity, and last observation
desired state and observed state
```

Provider adapters implement only typed infrastructure operations:

```text
plan
provision
observe
resize              # optional capability
stop/start           # optional capability
retire
reconcile
estimate_cost
```

They do not own task selection, recorder semantics, source schemas, retry
policy, or retention. The generic placement engine selects an executor by role,
capability, locality, failure domain, capacity, cost, and preset constraints.
Provider-specific fields remain inside a versioned provider specification and
never leak into generic task schemas.

An executor pool is desired state over interchangeable eligibility, not a list
of permanent machines. A preset may require, for example, two
`realtime-recorder` executors in different providers near Tokyo. The control
program may repair that pool using any provider and resource shape explicitly
allowed by the pinned preset.

## Availability model

```text
collectors ─────────────── immutable segments ───────────────► R2
    │                                                           │
    │ heartbeat, task claims, receipts                          │ catalog pages
    ▼                                                           ▼
Cloudflare Worker ───────────── D1                         Hawk materializer
    │                                                           │
    │ desired state, finite jobs                                │ ZFS snapshot
    └───────────────────────────────────────────────────────────┤
                                                                ▼
                                              cloud-drive backup replicas
```

The control plane is not a byte proxy. Collectors and Hawk transfer bodies
directly with least-privilege R2 credentials. A temporary Worker or D1 outage
therefore does not interrupt an existing recorder or finite transfer task.

Hawk is neither the scheduler nor the authority for remote lifecycle. It may be
offline for power loss, maintenance, or relocation while collectors continue
to fill R2. After Hawk returns, it resumes from the D1 catalog version chain,
R2 recovery artifacts, and durable receipts. Only the Cloudflare retention
controller may delete R2 raw objects or catalog artifacts.

## Control-plane ownership

### Worker

The Worker owns authenticated APIs for:

- agent registration, desired state, heartbeat, and version inventory;
- source and dataset configuration;
- task claim, lease renewal, event append, and completion receipt;
- R2 staging declaration and verification receipt;
- Hawk materialization and backup receipts;
- retention holds and deletion decisions; and
- Hawk command creation, acknowledgement, cancellation, and result APIs; and
- read APIs used by the control web application and `carrackctl`.

Activated source metadata lives in immutable compressed R2 snapshots and exact
adjacent deltas. D1 retains only their authoritative version chain, artifact
identities, roots, lifecycle decisions, and consumer acknowledgements. Hawk
retains an independently verified SQLite replica. Large logs and metric bodies
stay outside D1. R2 is not a permanent catalog or control-backup store: raw
bodies and obsolete catalog recovery artifacts may be deleted after Hawk and
backup acceptance without removing their compact identities, roots, lineage,
or reports from D1.

### D1

D1 is the authoritative state and queue. The first schema groups tables into
the following domains:

| Domain | Tables |
|---|---|
| Sources | `sources`, `source_datasets`, `discovery_runs`, `catalogs`, `catalog_versions`, `catalog_artifacts`, `catalog_consumers`, `catalog_holds` |
| Work | `tasks`, `task_members`, `task_attempts`, `task_events`, `task_dependencies`, `agent_commands`, `command_results` |
| Fleet | `agents`, `agent_capabilities`, `agent_assignments`, `heartbeats` |
| Data | `artifacts`, `r2_staged_objects`, `dataset_partitions`, `generation_members` |
| Local copies | `hawk_materializations`, `backup_sets`, `backup_replicas` |
| AWS safety | `bundle_snapshots`, `service_quota_observations`, `allowance_pools`, `instance_contributions`, `network_observations`, `allowance_reservations`, `billing_observations` |
| Evidence | `reports`, `report_dependencies`, `verification_receipts`, `cost_evidence` |
| Operations | `retention_holds`, `alerts`, `audit_events` |

Every state-changing request carries an idempotency key. Unique constraints
bind natural identities such as source object generations, task input sets,
artifact hashes, receipt identities, and reservation IDs. Rows use explicit
schema versions rather than permissive JSON blobs as their only contract.

Catalog version rows remain in the small control database because their count
scales with discovery runs, not source objects. Complete membership is never
expanded into D1 rows. Indexes are limited to version lookup, lifecycle work,
consumer progress, and artifact retention paths.

### R2

R2 prefixes are separated by authority and retention policy:

Production staging also uses separate buckets per source-region placement pool.
For example, Tokyo and Virginia do not share a convenience bucket. D1 maps each
logical artifact copy to its selected pool and retains the bucket's creation
hint plus measured network observations. Cloudflare location hints are only
best-effort coarse regions, so they never replace measured placement or imply a
guaranteed city.

```text
staging/<source>/<feed>/<partition>/<collector>/<content-sha256>.sealed
telemetry/<agent>/<batch>.sealed
quarantine/<reason>/<object-id>/...
catalogs/<bucket-id>/snapshots/<sequence>.jsonl.zst
catalogs/<bucket-id>/deltas/<from>-<to>.jsonl.zst
```

Staging keys are immutable while present. Content-addressed names make ambiguous
retries safe and prevent last-writer-wins replacement from becoming part of
the protocol. Collectors can write only their assigned prefixes and cannot
delete. Hawk can read but cannot delete. The Worker retention binding is the
only deletion authority. R2 is not the permanent catalog history, task queue,
or report store. Catalog snapshots and deltas are retained only while needed
as current baselines, rollback points, or unacknowledged recovery chains.

## D1 task queue

Cloudflare is the only durable task and lifecycle enforcement authority. Codex
normally decides what configuration or infrastructure action Carrack should
pursue and submits it through the CLI. A source agent
cannot create its next incremental window; an executor cannot select
or lease itself; Hawk cannot accept its own materialization receipt; and none of
them can mark an R2 body deletable. They report facts, while the Worker validates
the Codex-authored configuration and observed facts, then advances D1 state
through its deterministic program.

The `tasks` table is the durable queue. Cloudflare Queues and Workflows are not
needed for the initial expected task volume.

```text
pending -> leased -> running -> output_uploaded -> verified -> committed
              │          │              │
              └──────────┴──────────────► retry_wait

terminal alternatives: failed, cancelled, blocked, quarantined
```

A claim is a conditional write over a task whose `not_before` has passed and
whose prior lease is absent or expired. The write sets an opaque lease token,
agent identity, expiry, and incremented attempt. Completion requires the same
lease token. Re-delivery is allowed; task input and output identities make it
idempotent.

Each finite task pins:

- task kind and schema;
- source, dataset, and source-observation identity;
- immutable D1 task-member set identity and object-set root;
- exact object count and byte limits;
- source and destination scopes;
- not-before, absolute deadline, and maximum runtime;
- resource and network budgets;
- expected report schema; and
- idempotency identity.

An agent that loses control-plane connectivity may finish only its current
finite task. It appends task events and receipts to a durable local outbox and
replays them after recovery. It cannot discover a new source window or claim a
later task without D1 authorization. Continuous recorders instead run from a
long-lived, signed collector specification with an offline grace period.

Codex automation on Hawk is the normal strategic control path. It submits an
`operator_intent` through the authenticated API with an idempotency key and
audit reason. The intent can alter desired policy, request reconciliation, or
request typed Lightsail creation and retirement. It cannot forge a receipt,
bypass a hard budget or safety gate, mutate D1 directly, or directly delete R2.
The deterministic control program converts an accepted intent into ordinary
plans, commands, and tasks.

Cron invocations perform only bounded control work: create due discovery
tasks, recover expired leases, reconcile R2 orphans, evaluate retention, and
roll up alerts. Long transfers run on agents, never inside a Cron request.

Cron also performs bounded metadata retention. Destroyed paid executors become
small tombstones rather than disappearing: historical tasks, attempts,
placement decisions, allowance evidence, receipts, and audit records keep their
executor identity. High-volume transient rows are first rolled up where
required, then deleted in small resumable batches under a versioned policy and
recorded cleanup run. No foreign key uses cascade deletion for executor history.

Metadata cleanup is disabled by default and uses three classes:

1. **Permanent decision evidence:** executor tombstones, terminal task identity
   and frozen members, attempts, placement plans, transfer estimates, allowance
   reservations, accepted receipts, R2 retirement tombstones, audit events, and
   rollup roots are retained. They explain what the control plane authorized.
2. **Roll up, then delete detail:** connection history, progress samples, and
   high-frequency network observations may be removed only after the owning
   task or billing period is final, a content-rooted summary exists, all foreign
   references are absent or repointed to retained evidence, required evidence
   is backed up, and no cleanup hold matches.
3. **Short-lived protocol debris:** expired replay nonces and abandoned partial
   connection state may be deleted after their safety window when unreferenced.

Idempotency rows are not enabled for cleanup until every endpoint proves that a
late replay resolves to the same durable resource without creating a second
side effect. Age alone never makes a referenced row deletable. Cleanup policy
changes are operator intents and cannot retroactively shorten already held
evidence without a new reviewed policy revision.

The cross-plane authority, gates, and initial production defaults are specified
in [`deletion-policy.md`](deletion-policy.md).

## Historical source synchronization and catalog

Each upstream dataset has an independent observation stream. A daily date or
lexical key is a scheduling hint, not a correctness cursor.

```text
scheduled -> listing -> catalog_compared -> observation_sealed
          -> delta_computed -> transfer_tasks_created
          -> R2_verified -> Hawk_verified -> committed
```

One observation records bucket, key, version when available, ETag, size, and
retained metadata in a complete compressed snapshot. A streaming comparison
against the preceding snapshot emits one exact adjacent delta. Neither artifact
is expanded into per-object D1 rows. New metadata does not replace committed
metadata until the complete listing and artifact readback succeed. If listing
fails, its staged artifacts are discarded and the prior committed catalog
remains authoritative. The complete schema, integrity, Container discovery,
retention, and Hawk SQLite protocol is in
[`catalog-sync-design.md`](catalog-sync-design.md).

Committed catalog artifacts are converted into finite raw-copy work by a
separate source-neutral planner. It stages bounded content-addressed batch
manifests in regional R2 and reports only compact batch evidence to D1.
Executors receive one exact manifest identity and budget; they do not enumerate
the source, choose the next catalog transition, or create successor work.
Control-plane acceptance of the complete planning report is the only operation
that makes those batches dispatchable.

After a complete listing, the Container verifies and stages a candidate
snapshot and delta. One control-DB transaction commits the next sequence only
when its predecessor is still the current head. Readers select only committed
versions, so a crash or commit race cannot expose a partial transition. Missing
keys become deletions only after successful listing completion; an interrupted
listing can never manufacture deletions.

D1 retains compact version and artifact facts. Hawk retains the complete
queryable metadata replica and content-rooted transition evidence. R2 handoff
artifacts are deleted only after their Hawk, backup, rollback, consumer, and
hold gates.

D1 Time Travel supplies short-window operational recovery. Periodic D1 exports
are pulled directly to Hawk when it is available and then included in the same
cloud-drive backup policy as Carrack control evidence; R2 is not an intermediate
control-backup destination.

Discovery revisits a provider-defined overlap on every run and periodically
performs a complete listing. Same-key replacements create new observations;
disappearances create tombstones and never automatically delete accepted raw
data. A delta is split into deterministic, disjoint, byte-balanced finite
task-member sets before agents may claim it.

## Lightsail allowance and time-window planning

The control plane owns every transfer forecast and allowance reservation.
CloudWatch, billing APIs, Hawk, or a capable observation executor supply typed
facts only. The Worker runs the shared checked-integer planner, records its
inputs and rejected candidates, and atomically reserves the worst-case network
bytes before issuing a lease. A Lightsail worker never infers spare allowance
from its own counters.

Historical S3 relay work must retain the production accounting rules proven by
the earlier campaigns. AWS counts both instance ingress and egress against the
included Lightsail allowance, while charging only qualifying excess outbound
traffic. Carrack treats any paid transfer overage as a failed safety gate.

The accounting pool identity is:

```text
(AWS account, Region, AWS bundle-size group, UTC billing month)
```

An instance is an attribution identity, not its own allowance wallet. IPv4 and
IPv6 variants that AWS pools together map to one bundle-size group. Deleting or
recreating an instance does not reset pool usage. A reservation cannot cross a
UTC month boundary; split the transfer or wait for the next pool.

For one pool at decision time:

```text
earned = monthly_planning_allowance
       * contributed_instance_seconds
       / billing_month_seconds

safe = earned * safety_percent / 100

committed = observed_network_in
          + observed_network_out
          + active_reservations
          + calibration_reserve

safe_dispatchable = max(0, safe - committed)
```

The retained default is `safety_percent = 70`. This is the complete 30 percent
allowance margin; the scheduler must not multiply planned network by another
1.3 for the same uncertainty.

For an S3-to-R2 byte-faithful relay:

```text
logical_network = source_bytes_read
                + destination_bytes_missing_from_R2

planned_network = logical_network * measured_network_overhead_factor
```

The overhead factor covers measured retries and control traffic. Source bytes
plus destination bytes normally approach twice the newly mirrored payload.
`NetworkIn + NetworkOut` is therefore the allowance counter, not payload
throughput.

Before task creation, the planner freezes a current bundle snapshot from the
Lightsail API: bundle ID and group, Region, price, vCPU, memory, disk, transfer
allowance, addressing mode, and observation time. Historical prices remain
evidence only. Bundle selection optimizes safe allowance accrual, disk headroom,
measured throughput, quota, and maximum compute cost; bundle size is never
treated as a network-speed SLA.

The earliest dispatch instant is the first future time `t` at which projected
contributed instance seconds make the complete planned network fit after
subtracting observed usage and other reservations:

```text
projected_contributed_seconds(t)
  = observed_contributed_seconds
  + sum(max(0, min(t, month_end) - max(observed_at, instance_created_at)))

projected_safe_dispatchable(t)
  = monthly_planning_allowance
  * projected_contributed_seconds(t)
  / billing_month_seconds
  * safety_percent / 100
  - committed
```

The scheduler chooses the first `t` where
`projected_safe_dispatchable(t) >= planned_network` and
`t + finite_runtime <= month_end`. It reserves the complete planned network
before dispatch and never depends on allowance that would accrue while the job
is running. A fresh AWS metric observation is mandatory immediately before the
reservation and again before dispatch.

Task runtime is separately bounded from a representative pilot:

```text
measured_relay_rate = (pilot_source_bytes + pilot_destination_bytes)
                    / pilot_elapsed_seconds

projected_runtime = planned_network / measured_relay_rate
finite_runtime = projected_runtime * time_margin
```

The normal time margin is 1.20 to 1.30. It protects completion scheduling and
credential lifetime; it is distinct from the 70 percent allowance factor. The
task deadline, runtime cap, source credential expiry, instance lifecycle, and
month boundary must all admit the finite runtime before dispatch.

The live circuit breaker remains independent of D1 projections. It uses local
source/destination counters, a finite manifest, `Restart=no`, an absolute
deadline, and five-minute AWS `NetworkIn`/`NetworkOut` observations. Cost
Explorer and billing APIs are delayed audit evidence and can freeze future
dispatch, but can never authorize additional bytes.

## Reports and acceptance

The existing campaign report is retained as a correctness foundation but is
split into asynchronously composable reports:

1. `source-observation-report`: canonical listing completeness and roots.
2. `transfer-report`: exact finite manifest, worker ledger union, attempted and
   verified bytes, R2 membership, allowance reservation, and cost evidence.
3. `materialization-report`: exact Hawk path set, sizes, full SHA-256 bodies,
   and object-set root.
4. `backup-report`: immutable ZFS snapshot, pack manifest, destination receipt,
   remote verification, and optional restore-test evidence.
5. `retirement-report`: satisfied backup policy, holds, safety delay, R2 delete
   request, and independent confirmation that the object is absent.
6. `generation-report`: composition of the accepted reports and provider-owned
   coverage, deduplication, schema, and quality gates.

Every report declares its schema, identity, creation time, producer revision,
configuration digest, nested evidence keys and hashes, and one of
`provisional`, `committed`, or `rejected`. Unknown cost is not zero. Estimated
billing keeps a cost report provisional. No optimization report may weaken
membership, checksum, allowance, or retention gates.

Transfer cost evidence separates source request charges, source data-transfer
charges, Lightsail compute, Lightsail network overage, R2 operations, and R2
storage. Each value carries its pricing source, Region, currency, observation
time, and whether it is measured, billed, or estimated. The planner may use a
current estimate, but final acceptance requires the campaign's configured
billing-finality gate; absent or unclassifiable charges remain unknown rather
than becoming zero.

Hawk may be offline after a transfer report commits. R2 remains authoritative
staging until the active phase policy commits its required evidence. The
retention controller may mark a raw object `delete_eligible` only when:

```text
R2 body verified
AND Hawk body and exact path verified
AND active phase policy satisfied
AND no active retention hold
AND safety retention delay elapsed
```

The pre-GA Phase 1 policy treats source-recoverable historical data as
satisfied with zero backup replicas after verified Hawk ZFS materialization.
Phase 2 activates a new policy generation that requires the configured
cloud-drive backup receipts. This changes evidence requirements, not deletion
authority.

Deletion is two-phase: D1 first records `delete_requested`, the Worker deletes
through its exclusive R2 binding, and a later check records
`deletion_verified`. Metadata, hashes, reports, and audit events remain after
body retirement.

## Hawk connectivity and command delivery

The detailed wire, API, persistence, and CLI contract is specified in
[`control-protocol.md`](control-protocol.md).
Per-machine Durable Object mapping, paid provisioning, enrollment, desired
state, credentials, upgrades, and retirement are specified in
[`fleet-control-design.md`](fleet-control-design.md).
Capability-based execution placement, remote observations, deterministic cost
planning, Lightsail allowance windows, calibration, and reservations are
specified in [`work-placement-design.md`](work-placement-design.md).
The schema-agnostic low-resource recorder, binary segment, crash recovery,
compression relay, and Hawk processing boundary are specified in
[`realtime-recorder-design.md`](realtime-recorder-design.md).
The R2-to-Hawk lifecycle, redundant-observation deduplication, processing replay,
backup receipts, and safe staged-body retirement are specified in
[`data-lifecycle-design.md`](data-lifecycle-design.md).

Hawk runs a supervised Rust daemon, `carrack-agent`, which initiates all
connections outbound over HTTPS. No inbound port, public Hawk address, router
forward, or Cloudflare Tunnel is required.

The primary delivery channel is an authenticated WebSocket:

```text
carrack-agent on Hawk
  -> TLS WebSocket upgrade at the Cloudflare Worker
  -> per-agent hibernatable Durable Object
  -> D1 command log and desired state
```

The Durable Object is only a connection directory and low-latency notifier. It
does not own desired state, command state, leases, task order, or results. D1 is
the sole authority. Each agent command has a monotonically increasing sequence,
stable command ID, idempotency key, creation and expiry times, required agent
generation, payload schema, and optional precondition.

A WebSocket frame contains either a compact notification that a D1 sequence is
available or a bounded acknowledgement. Hawk fetches the authoritative command
over HTTPS, durably records it in its local SQLite inbox, executes it, records
the result in a local outbox, and acknowledges D1. A command is complete only
after D1 accepts its result; WebSocket delivery alone proves nothing.

Hawk keeps this WebSocket established continuously and does not rotate a healthy
connection on a timer. The Durable Object uses the Hibernation WebSocket API;
it has no `setInterval`, periodic alarm, standard accepted WebSocket, or
outbound socket that would keep it resident. Cloudflare handles protocol
ping/pong without waking the object. Application heartbeats are infrequent and
carry useful agent state rather than existing only to keep the socket alive.

Reconnect uses exponential backoff with jitter and resumes from Hawk's last
durably acknowledged sequence. If WebSocket establishment repeatedly fails,
the agent polls the same HTTPS command endpoint at a slow configurable interval.
Runtime updates, Worker deployments, network changes, duplicate frames, and
lost frames therefore affect latency but not correctness. While completely
offline, Hawk may finish already accepted bounded work but cannot infer new
commands.

Agent authentication uses a per-agent asymmetric identity. Enrollment creates
a short-lived one-time token; Hawk generates and retains the private key and
registers only its public key. Requests sign method, path, body digest,
timestamp, nonce, and agent generation. Key rotation and revocation are D1
state. Neither the WebSocket nor the CLI receives R2 deletion credentials.

The hibernatable Durable Object is a justified narrow exception to the initial
"no Durable Objects" rule: Cloudflare can keep inbound WebSockets connected
while the object sleeps, so an idle Hawk does not require an always-running
server. One object per agent avoids a global coordination bottleneck.

## Control CLI

`carrackctl` is the complete Rust operator client for the same versioned HTTPS
API used by the web application. It is the primary control surface for Codex on
Hawk, but does not bypass Cloudflare or edit D1 directly. Every GUI operation
must have an equivalent CLI/API operation; the GUI must not contain exclusive
control behavior. Mutation commands support JSON output, dry-run, explicit
preconditions, stable idempotency keys, and an audit reason.

Initial command groups are:

```text
carrackctl auth login|status|logout
carrackctl source list|get|add|update|pause|resume
carrackctl catalog status|objects|changes|reconcile
carrackctl sync plan|start|pause|resume|cancel|status
carrackctl task list|get|retry|cancel|events
carrackctl agent list|get|enroll|drain|resume|upgrade|revoke
carrackctl executor list|get|capabilities|health|history
carrackctl executor plan|provision|resize|drain|retire|reconcile
carrackctl executor-pool list|get|plan|apply|status|history
carrackctl executor-provider list|get|shapes|regions|quota|cost
carrackctl hawk status|materialize|verify|backup|receipts
carrackctl lightsail bundles|quota|allowance
carrackctl config list|get|set|history|rollback
carrackctl preset list|get|plan|apply|history|rollback
carrackctl schedule list|get|set|pause|resume|run
carrackctl retention holds|explain|approve|status
carrackctl telemetry status|fetch
carrackctl alert list|ack
carrackctl audit list|get
```

Long operations return an operation or task ID. `--wait` follows state through
WebSocket notifications when available and falls back to conditional HTTP
polling. `--output json` is a stable automation contract; human tables are not.
Destructive commands require the current resource generation and an explicit
confirmation flag, and server-side authorization remains decisive.

The CLI exposes control intent, not arbitrary remote shell execution. A typed,
versioned command allowlist maps to agent capabilities. Emergency SSH remains a
separate operational recovery channel and is never tunneled through the Carrack
command protocol.

## Telemetry and alerts

The canonical cross-runtime topology, current production coverage audit, and
Cloudflare-native logs plus Analytics integration are specified in
[`observability-architecture.md`](observability-architecture.md).

Collectors upload low-cost OTLP metrics and bounded log batches directly into
regional R2 telemetry buckets; telemetry bodies never pass through the Worker
or D1. Executors report only bounded object receipts, time and sequence ranges,
digests, and health summaries. Hawk imports the R2 bodies into VictoriaMetrics
and VictoriaLogs, then advances a digest-bound control-plane watermark.
Telemetry has a separate, explicitly lossy retention policy and must never
share raw-market-data deletion rules.

After an R2 `PUT` and independent `HEAD` verify the exact length and SHA-256,
the collector atomically persists a content-addressed JSON receipt before
removing its local OTLP body. A separate low-frequency sender signs the exact
JSON bytes with the active executor generation's P-256 key and reports them
over HTTPS. The private key is loaded only from a root-only systemd credential.
Every request binds method, path, executor ID, generation, timestamp, random
nonce, and body digest; D1 consumes each nonce once. Rejection, timeout, or
control-plane downtime leaves the receipt in the bounded outbox and never
blocks sampling or R2 upload until that explicit metadata bound is reached.
The recorder, telemetry sender, task client, and future WebSocket reconnect
path share the `carrack-agent` executor identity SDK; protocol signing must not
be reimplemented per subsystem. The Lightsail telemetry package is built from
a dedicated two-member Cargo workspace and lock containing only
`carrack-agent` and `telemetry-spool`, preserving the small deployment closure
without duplicating authentication code.

The Hawk fetch daemon pages receipts after the accepted watermark, downloads
the exact object directly from R2, verifies its size and SHA-256, imports the
bounded OTLP envelope, and durably writes a local `delete-pending` receipt
before advancing the watermark. Only after the watermark is accepted may Hawk
delete that exact telemetry object. Restart recovery processes
`delete-pending` receipts before requesting newer pages, closing the
watermark-before-delete crash window without routing any body through the
control plane.

The control model reserves versioned alert records and an `AlertSink`
interface, but the first release does not configure external notification
channels. Agents retain alerts in the same durable outbox used for receipts.

## Initial delivery sequence

1. Define D1 migrations, typed API contracts, and local Worker tests.
2. Extract the checked integer generic planning core and the first
   provider-specific Lightsail accounting model, with native and Worker-Wasm
   golden-vector parity.
3. Implement capability, observation, work, placement, and reservation schemas.
4. Implement compact D1 catalog versions and immutable R2 snapshot/delta
   artifact registration.
5. Import existing Lightsail accounting, task, and report evidence into new
   schema adapters without rewriting historical files.
6. Implement the `carrack-agent` durable inbox/outbox and HTTPS polling path.
7. Add Hawk-executed AWS observation tasks and signed normalized reports.
8. Add the per-agent hibernatable WebSocket notifier and resume protocol.
9. Implement `carrackctl` against the versioned Cloudflare API.
10. Move discovery scheduling and finite task placement from Hawk to D1.
11. Change Hawk raw materialization to report success without deleting R2.
12. Phase 2: add backup reports and Cloudflare-owned retention deletion.
13. Register current real-time collectors and telemetry as the first fleet.
14. Add a second VPS provider and provider-owned reconciliation before declaring
   real-time capture generally available.
