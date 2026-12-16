---
description: "Consult the deterministic placement and cost planning design before changing capabilities or reservation policy."
---

# Carrack work placement and cost planning

## Purpose

Carrack's control plane is a deterministic coordination, safety, and state
system, not the strategic operator or the machine that must perform every
operation. Codex on Hawk normally chooses desired work and configuration through
the CLI. This document defines how those accepted intents and configured
schedules are described, placed on a suitable execution node, costed, reserved,
observed, and reconciled.

The central rule is:

> Codex authors strategic intent through the CLI. Cloudflare validates and
> persists desired state, policy, ordering, reservations, and acceptance.
> Agents own bounded execution close to the required data, credentials,
> hardware, or backup destination.

The same placement system schedules AWS observations, S3 discovery, Lightsail
relay, real-time recording, R2-to-Hawk materialization, cloud-drive backup,
verification, telemetry import, and future provider work.

## Execution planes

Carrack recognizes these initial execution planes:

| Plane | Best suited work |
|---|---|
| Cloudflare Worker | Small D1 transactions, deterministic policy evaluation and placement, API calls with an approved secret binding |
| Cloudflare Container | Deadline-gated fallback for bounded compute whose recovery window would otherwise be lost |
| Cloudflare Cron | Bounded due-work discovery, lease recovery, observation scheduling, reconciliation triggers |
| Hawk agent | AWS CLI/API observations when credentials stay on Hawk, local materialization, ZFS, cloud-drive backup, large verification |
| Regional cloud executor | Same-Region relay, real-time recording, regional network measurement |
| Hawk local executor | Default zero-marginal-cost replayable batch work, materialization, ZFS, cloud-drive backup, and local verification |

A task never selects an executor merely because it is online. Placement must
prove hard compatibility, safety, credential locality, cost authorization, and
resource reservations first.

Lightsail, Hetzner, Vultr, OVH, Cloudflare Containers, Hawk, and a generic VPS
are provider or locality variants of one executor contract. Placement consumes
normalized capabilities and observations. Provider adapters own provisioning
and provider inventory only; they never define task semantics.

Meter direction, allowance scope and allocation, reset behavior, plan facts,
and overage pricing are provider-specific inputs governed by
[executor billing rules](runbooks/executor-billing.md). A checked-in rule is a
freshness-bounded drift contract; only a matching live observation can
authorize a reservation.

### S3 discovery and diff authority

S3 listing is execution work, not strategic control authority. The same frozen
Rust runner can execute on the independent `hawk-batch` identity or in a
Cloudflare Container. Replayable listings wait for Hawk and never authorize a
paid fallback merely because Hawk is offline. A bounded-replay-window task may
use Container only after its configured fallback window is reached. Either
runtime uploads one candidate snapshot, one exact adjacent delta, and identical
roots and receipts.

The existing `hawk` materializer identity is not extended. `hawk-batch` has a
separate key, generation, heartbeat, work-kind set, state directory, systemd
unit, cgroup weights, and deployment lifecycle. A batch release therefore does
not restart or mutate raw recording or materialization.

D1 stores the authoritative catalog version chain, not per-object metadata.
The deterministic control program validates listing completeness, artifact
readback, predecessor identity, and policy thresholds before promoting a new
catalog sequence and creating downstream tasks. A failed or partial listing
cannot expose a partial diff or manufacture removals. Complete catalog
membership remains in bounded R2 recovery artifacts and Hawk SQLite under the
retention protocol.

## Shared deterministic planner

The generic placement arithmetic and provider-specific accounting models are
extracted into a future I/O-free Rust crate:

```text
crates/carrack-planner-core/
```

It contains checked integer and rational arithmetic for:

- generic capacity, quota, allowance, and spend reservations;
- Lightsail allowance pools and projected earning windows as the first provider
  model;
- network, runtime, request, compute, staging, and backup cost estimates;
- hard requirement filtering;
- candidate scoring inputs and deterministic tie-breaking;
- capacity and budget reservations; and
- planned-versus-observed reconciliation.

The crate has no AWS, Cloudflare, filesystem, clock, random, or network client.
Every observation time and policy value is an explicit input. Native Rust is
used by Hawk and CLI tools; a size-optimized Wasm build is loaded by the
Cloudflare Worker. Both builds must pass the same checked-in golden vectors and
produce the same canonical result digest.

If Wasm is temporarily unavailable, Hawk may compute a signed proposal, but the
control plane must either recompute it with an accepted planner revision or
verify its golden-vector-compatible result and inputs. A remote calculation is
never accepted merely because the agent is trusted.

## Node capability model

Each agent reports static capabilities and dynamic capacity separately.

### Static and attested capabilities

```text
agent role and release
provider, account reference, Region, and availability zone when relevant
architecture and operating system
supported command and result schemas
credential capabilities by opaque reference, never secret value
network reachability classes and tested endpoints
filesystem, ZFS, backup-driver, and local-verifier capabilities
maximum supported object, multipart, and task sizes
local safety-guard and cgroup feature versions
```

Static capability changes increment a capability generation and require a new
preflight. The control plane does not infer capability from hostname or tags.

### Dynamic observations

```text
online and heartbeat age
CPU pressure, throttling, and allocatable shares
memory pressure and allocatable bytes
disk free, inode free, spool use, and I/O pressure
measured network rate, error rate, and recent retry amplification
active tasks and reservations
provider quota and allowance observations
credential expiry and refresh availability
retirement deadline and remaining approved cost
```

Dynamic capacity has `observed_at`, maximum age, coverage, source, and quality.
Unknown or stale safety inputs fail closed for new work.

## Work specification

Every schedulable unit has a typed immutable specification:

```text
work_id and work_kind
schema and planner revision
input identities and object-set root
source and destination location classes
required capabilities and minimum versions
credential requirements by scope
CPU, memory, disk, network, request, and runtime ceilings
earliest start, deadline, and maximum runtime
cost policy and maximum total cost
data-loss and retry class
recovery policy
redundancy and anti-affinity requirements
acceptance report schema
idempotency identity
```

Initial work kinds include:

```text
aws.lightsail.inventory.observe
aws.lightsail.bundles.observe
aws.lightsail.metrics.observe
aws.cost_explorer.observe
aws.service_quotas.observe
s3.catalog.observe
s3.delta.plan
s3.r2.relay
market.realtime.record
market.segment.compress_upload
r2.hawk.materialize
hawk.raw.verify
hawk.snapshot.create
hawk.process.raw
hawk.backup.publish
hawk.backup.verify
r2.retention.evaluate
r2.retention.delete
telemetry.hawk.import
agent.release.upgrade
```

Observation and planning are normal work kinds. They do not receive a hidden
privileged path around audit, freshness, schema, or idempotency.

## Requirement filtering and placement

Placement is lexicographic rather than one opaque weighted score.

### Phase 1: hard rejection

A candidate is removed if any of these fail:

- command schema, role, release, or capability compatibility;
- source, destination, or credential scope;
- required geographic or provider locality;
- agent, resource, and desired-state generation;
- lifecycle deadline and task runtime fit;
- CPU, memory, disk, network, spool, or concurrency ceilings;
- allowance, cost, quota, or paid-plan authorization;
- freshness and completeness of required observations;
- redundancy or failure-domain separation; or
- local guard and telemetry health.

Safety, correctness, and authorization cannot be traded for a lower price.

### Phase 2: deterministic preference

Surviving candidates are ordered by:

1. lower worst-case paid cost;
2. lower source and destination egress;
3. required data locality and measured goodput;
4. lower current CPU, memory, disk, and network pressure;
5. higher recent success and evidence completeness;
6. lower staging delay and expected completion time; and
7. stable `agent_id` tie-break.

Policy may change the ordering for a work kind, but the exact policy revision
and candidate explanations are retained with the placement plan.

### Phase 3: reservation and offer

One D1 transaction reserves:

- task attempt and selected agent generation;
- local CPU, memory, disk, network, and concurrency budget;
- provider quota and Lightsail allowance capacity;
- maximum paid cost;
- source request budget and destination staging budget; and
- redundancy group and failure-domain slot.

Only after commit does the control plane notify the agent. The agent may reject
the offer if its newer local state violates a ceiling. Rejection releases no
reservation optimistically: a reconciliation transaction first records the
reason and proves that no external work started.

## Placement schema

The D1 control database adds:

```sql
CREATE TABLE agent_capability_sets (
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    generation INTEGER NOT NULL,
    capabilities_json TEXT NOT NULL,
    capabilities_sha256 BLOB NOT NULL,
    accepted_at_ms INTEGER NOT NULL,
    PRIMARY KEY(agent_id, generation)
);

CREATE TABLE agent_capacity_observations (
    observation_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    observed_at_ms INTEGER NOT NULL,
    valid_until_ms INTEGER NOT NULL,
    coverage TEXT NOT NULL,
    capacity_json TEXT NOT NULL,
    capacity_sha256 BLOB NOT NULL
);

CREATE TABLE work_specs (
    work_id TEXT PRIMARY KEY,
    work_kind TEXT NOT NULL,
    schema INTEGER NOT NULL,
    planner_revision TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    spec_sha256 BLOB NOT NULL,
    state TEXT NOT NULL,
    not_before_ms INTEGER NOT NULL,
    deadline_ms INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE
);

CREATE TABLE placement_plans (
    placement_id TEXT PRIMARY KEY,
    work_id TEXT NOT NULL REFERENCES work_specs(work_id),
    planning_epoch_ms INTEGER NOT NULL,
    inputs_sha256 BLOB NOT NULL,
    candidates_json TEXT NOT NULL,
    selected_agent_id TEXT,
    selected_agent_generation INTEGER,
    explanation_json TEXT NOT NULL,
    maximum_cost_usd_micros INTEGER NOT NULL,
    result_sha256 BLOB NOT NULL,
    state TEXT NOT NULL
);

CREATE TABLE resource_reservations (
    reservation_id TEXT PRIMARY KEY,
    placement_id TEXT NOT NULL REFERENCES placement_plans(placement_id),
    resource_kind TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    amount INTEGER NOT NULL,
    unit TEXT NOT NULL,
    state TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    UNIQUE(resource_kind, resource_key, reservation_id)
);
```

Candidate explanations include every rejection code and preference input. The
UI and `carrackctl work explain` can therefore answer both "why this node?" and
"why not that node?" without re-running a changed planner.

## Observation tasks

External facts enter the planner only through typed observation reports. An
observation request specifies:

```text
provider and account reference
exact API operation class
Region and resource scope
requested time and coverage range
maximum result age
credential capability required
pagination and completeness requirements
result schema and hard response bounds
```

The scheduler places it on the cheapest eligible executor:

- use the Cloudflare Worker when the approved provider credential is already a
  secret binding and the API call is small and reliable from Workers;
- use Hawk when credentials intentionally remain on Hawk, an existing AWS CLI
  session is required, response inspection is operationally useful, or the
  call needs longer local tooling;
- use a regional agent when the observation must originate in that Region or
  depends on local worker state; and
- never move credentials merely to make placement superficially uniform.

For AWS calibration, the initial safe default is Hawk execution. The control
plane creates commands such as `aws.lightsail.metrics.observe`; Hawk calls AWS,
normalizes every page into the checked schema, signs the report with its agent
identity, and uploads it through the control API. D1 validates request identity,
coverage, pagination completion, account, Region, instance set, timestamps,
counter monotonicity, schema, and report digest before accepting it.

Later, a Worker-native AWS adapter may execute the same request with a
least-privilege Cloudflare secret binding. Both executors must emit identical
normalized schemas. Executor location is evidence metadata, not part of the
arithmetic.

## Cost and allowance model

Every placement computes a lower estimate, expected estimate, and conservative
upper bound. Dispatch uses the upper bound. Unknown components remain unknown
and block paid work when policy requires a complete bound.

Cost dimensions are:

```text
provider compute and allocated storage
source API requests
source ingress or egress charges
destination requests and transfer charges
R2 storage until projected Hawk and backup acceptance
Hawk download and backup-provider transfer
control-plane request, D1, and DO consumption when material
expected retry overhead
potential overage under the hard safety policy
```

Values carry currency, pricing source, Region, observation time, effective time,
tax treatment when known, confidence, and whether they are quoted, measured,
estimated, or billed. Currency conversion, if introduced, uses a separately
observed rate and uncertainty window; no floating-point binary arithmetic is
used in acceptance decisions.

### Lightsail allowance pools

The retained accounting key is:

```text
(AWS account, Region, bundle group, UTC billing month)
```

For decision time `t`:

```text
earned(t)
  = monthly_allowance
  * projected_contributed_instance_seconds(t)
  / billing_month_seconds

safe(t) = earned(t) * safety_percent / 100

committed
  = observed_network_in
  + observed_network_out
  + active_reservations
  + calibration_reserve

safe_dispatchable(t) = max(0, safe(t) - committed)
```

The default `safety_percent` remains 70. Planned relay network includes source
bytes plus missing R2 destination bytes and measured retry/control overhead.
The earliest eligible start is the first `t` where the complete network
reservation fits and `t + finite_runtime <= month_end`. A task reserves its
complete upper bound before dispatch and never borrows allowance expected to
accrue while it runs.

Runtime uses measured combined relay rate and a separate 1.20 to 1.30 time
margin. The time margin is not another network allowance multiplier.

## Calibration loop

Carrack compares five evidence layers:

```text
planned upper bounds
agent local source/destination/request counters
R2 verified body and request observations
AWS Lightsail NetworkIn/NetworkOut metrics
AWS billing and Cost Explorer observations
```

Calibration records drift by provider, Region, work kind, release, source, and
time window. It may:

- increase the calibration reserve;
- widen retry or runtime overhead;
- reduce candidate capacity or concurrency;
- freeze a pool or provider;
- require a new pilot; or
- mark a pricing or metric model superseded.

Delayed low billing or unexpectedly low metrics never releases extra capacity.
A reservation is released only after a later complete observation covers the
execution. Non-zero paid Lightsail transfer overage freezes the pool.

Model changes create a new revision and apply only to future placement plans.
Historical plans retain their original inputs and result digests.

## Redundant collection placement

Redundant collectors are one placement group, not independent cheapest-node
choices. The work specification declares the required replica count and
anti-affinity dimensions, initially:

```text
provider account
provider company
Region or availability zone where compatible with source latency
network path class
agent host
software release wave
```

The scheduler first satisfies failure-domain diversity, then optimizes cost and
load. Two cheap Lightsail instances in one account do not satisfy a two-provider
reliability requirement. Duplicate raw events retain source, collector, receive
time, and payload hashes so later Hawk processing can deduplicate without
discarding provenance.

## Control surface

The control web application and `carrackctl` expose the same placement evidence:

```text
carrackctl node list|get|capabilities|capacity
carrackctl executor list|get|capabilities|capacity|health
carrackctl executor-pool list|get|plan|apply|status
carrackctl executor-provider list|get|regions|shapes|quota|cost
carrackctl work list|get|plan|explain|cancel|retry
carrackctl observation request|list|get|refresh
carrackctl cost estimate|actual|drift|models
carrackctl lightsail pools|observe|project|reserve|release|freeze
carrackctl placement candidates|explain|history
```

`work plan` performs no external mutation. Its output pins observation IDs,
policy and planner revisions, rejected candidates, selected agent, upper cost,
required reservations, earliest start, and expiry. `work start` rejects an
expired or changed plan instead of silently replanning.

## Scheduler operation

Cloudflare Cron wakes a bounded scheduler pass. One pass:

1. identifies due work with indexed D1 queries;
2. creates missing observation tasks;
3. waits when required observations are incomplete or stale;
4. runs the pure planner for due configured work with complete inputs;
5. commits placement and reservations atomically;
6. writes the agent command;
7. notifies the selected per-agent Durable Object; and
8. records alerts for blocked, expired, or repeatedly rejected work.

It processes a fixed item and CPU budget, then exits. A later Cron continues
from D1. No in-memory scheduler loop is required for correctness.

## Delivery order

1. Extract generic placement arithmetic plus the current Lightsail provider
   model and golden vectors into `carrack-planner-core` without changing
   results.
2. Define capability, capacity, work, observation, placement, reservation, and
   reconciliation schemas.
3. Implement native Hawk observation execution and signed report upload.
4. Compile the pure planner to Worker Wasm and prove native/Wasm parity.
5. Migrate the Lightsail pool event semantics into D1 while retaining old
   immutable filesystem evidence unchanged.
6. Implement `work plan`, `work explain`, and dry-run cost output.
7. Enable one observation task and one finite transfer task through the new
   scheduler before moving recurring or real-time workloads.
8. Add redundant cross-provider placement only with the second provider.
