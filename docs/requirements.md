---
description: "Consult normative Carrack requirements before changing product behavior or acceptance criteria."
---

# Carrack requirements

> **Superseded as normative authority:** consult [Living Specs](../specs/README.md).
> This document remains available for design context and historical detail.

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are normative.

## Multi-source product boundary

- The repository MUST support many independently versioned data-source crates;
  no source, including Hyperliquid, may define the root architecture.
- A provider MUST own source discovery, acquisition, parsing, validation,
  deterministic transformations, and source-specific lineage.
- Shared core code MUST be source-neutral and MUST NOT acquire cloud-driver or
  exchange-specific behavior.
- Source semantics MUST live in versioned connectors; physical byte protocols
  MUST live in versioned compiled drivers. A connector MUST NOT copy signing,
  Range scheduling, multipart resume, rotate, receipt, or object-store code.
- Every generic transfer task MUST freeze the exact connector revision,
  source/optional-intermediate/sink driver descriptor digests, required
  operations, storage-pool aliases, and complete composition digest before
  payload I/O.
- Every storage-pool binding MUST carry a non-empty isolated namespace prefix,
  opaque credential reference, failure domain, and route posture. A task MUST
  select a registered pool alias and MUST NOT invent a bucket-wide scope.
- An active driver MUST classify every closed capability as supported or
  unsupported and enforce its finite limits. A driver with unknown capability
  evidence or a `requires_canary` state MUST fail closed for production work.
- Shared sequence batching and recorder rotation MUST remain semantics-free.
  Providers MAY supply boundaries, schema identities, and member metadata but
  MUST NOT fork the shared mechanics.
- Carrack MUST NOT contain strategy, portfolio, signal, or order logic.

## Control-plane boundary

- The production control plane MUST run on Cloudflare Worker, D1, R2, Cron, and
  a narrowly scoped hibernatable WebSocket Durable Object independently of Hawk
  availability.
- D1 MUST be the authoritative catalog version chain, relational state, command
  log, durable finite-task queue, and cloud-drive recovery bootstrap. It MUST
  NOT store one authority row per source object; a generic namespace MAY use
  bounded authenticated page rows. R2 MUST be only deletable body and telemetry staging plus catalog
  handoff, not a permanent source-data archive, report, or control backup.
  Catalog R2 objects are retained only as current recovery baselines and
  unacknowledged delta chains, then retired by control-plane policy after Hawk
  and required backups accept a successor.
- Staging MUST use distinct region-specific R2 buckets selected by explicit
  source-region policy and measured network observations. A location hint MUST
  NOT be treated as a guaranteed city placement or justify one global bucket.
- Hawk MUST be treated as an intermittently available materialization and
  backup node, not as the scheduler or remote-lifecycle authority.
- Every deletion-eligible Hawk generation MUST be completely recoverable on a
  machine with no Hawk state from an exported accepted D1 recovery catalog, one
  required cloud-drive replica, the named Carrack release, and fresh credentials
  for those two systems. Archive-specific recovery keys or metadata MUST NOT
  depend on Hawk, a separately retained secret, or any third system. Selective
  restore evidence MUST NOT satisfy this requirement.
- A complete recovery generation MUST be materialized immutably at admission.
  Recovery discovery and export MUST NOT query current destination status,
  current credentials, or Hawk liveness. Supersession, quarantine, credential
  expiry, or Hawk loss MAY block new publication but MUST NOT erase an already
  admitted restore or regress its archive head.
- An archive recovery head MUST initialize only from a unique recovery-lineage
  terminal and MUST advance only to a generation whose exact accepted direct
  predecessor is the current head. Verification time, finalization time, plan
  identifier ordering, or a late independent full upload MUST NOT order or
  replace recovery authority. A branch or rebaseline requires a separate
  explicit compare-and-swap promotion contract before it can become the head.
- Shared backup membership, VFS, pack, transfer, and restore logic MUST NOT
  require source-specific fields. Source extensions MAY publish optional access
  and packing hints keyed by opaque member ID, but loss of those hints MUST fall
  back to correct complete traversal.
- Cloud-drive implementations MUST be compiled adapters behind one versioned
  provider-neutral interface. A provider API change or a new China Mobile,
  Tianyi, or other adapter MUST NOT require changes to namespace, packing,
  recovery, D1 VFS, or control-web logic.
- Every domestic cloud-drive adapter MUST bind its payload route posture into
  the accepted capability digest. A direct adapter MUST disable ambient proxy
  discovery for control and body clients, require the reviewed native direct
  host route, and fail rather than fall back to HTTP, SOCKS, VPN, tunnel,
  Worker, relay, or jump-host payload transport.
- The control web MUST expose a read-only generic archive filesystem view with
  revision-pinned directory pages, paths, counts, logical bytes, replica bytes,
  driver health, and complete-restore state. It MUST NOT require or expose file
  contents or source-specific schemas.
- Full D1 VFS browse projections MUST have a versioned bounded retention policy.
  Projection deletion MUST require immutable exact-root evidence and enough
  newer verified projections, preserve compact finalizations and every recovery
  root, and remain resumable. Loss of all disposable browse rows MUST NOT change
  complete restore results from D1 authority and cloud metadata.
- Framed archive encryption (`CARRENC1` / `aead-framed/v1`) MUST remain
  disabled for production generation admission until Phase 2 wires the
  authenticated D1 keyring export endpoint, scheduled off-D1
  `key_id_set_digest` integrity verification, `key_backup_verified_receipt`
  enforcement (>= 2 offline `carrack-keyring-export/v1` copies in independent
  failure domains outside Cloudflare and Hawk), and clean-machine restore
  verification on top of Phase 1's `WITHOUT ROWID` append-only
  `archive_encryption_keys` table, abort triggers, and SQLite authorizer DDL
  guard. Every recovery key needed for an accepted generation MUST remain
  contained in the authenticated D1 export and its offline keyring backup
  copies; a Worker secret, Hawk-only file, password, or hardware token MUST NOT
  become an undocumented recovery dependency.
- Datasets transitioning incrementally from V1 Hawk-only retention to V2
  quorum-controlled retention MUST carry an explicit single-value
  `dataset_retention_owners` binding (`v1_hawk_only` vs
  `v2_quorum_controller`) paired with a protected non-expiring dataset hold,
  MUST opt in only while holding the `'raw-retention'` lease in
  `task_raw_retention_worker` with zero queued V1 `delete_requested` decisions,
  and MUST remain fenced from V1 retention across candidate discovery, pending
  decisions, frozen member/receipt keys, and pre-delete hold checks. V2 R2
  staging MUST use dedicated V2 regional buckets (`carrack-v2-staging-*`) with
  isolated `CARRACK_V2_STAGING_R2_*_PARENT` credentials so V1 bucket-wide
  `PutObject` leases can never overwrite V2 staged objects.
- Codex on Hawk MUST be an intermittent strategic operator, not an online
  service dependency. It MUST use the versioned CLI/API to inspect durable
  history, publish immutable preset revisions, change desired configuration,
  and request typed infrastructure and data operations. The control plane MUST
  remain a deterministic scheduled program and state center rather than an
  open-ended agentic planner.
- Configured collection, catalog scanning, retries, lease recovery, and safety
  reconciliation MUST continue without Codex or Hawk. In their absence the
  control plane MUST follow the latest accepted preset revision and MUST NOT
  invent a new strategy. Conditions outside that revision MUST become durable
  blocked states and alerts rather than waiting in memory or guessing.
- Every automation run and finite task MUST pin the exact preset revision that
  produced it. Activating a new preset MUST be atomic, require the expected
  predecessor revision, and MUST NOT mutate already accepted finite work.
- A preset MAY pre-authorize bounded executor repair, replacement, or retirement
  only when provider, account, Region, resource shape, image, role, release
  digest, count, cost, attempts, cooldown, and lifetime are all finite. Any
  missing or stale safety input MUST block new paid work until Codex changes the
  preset or submits an explicit intent.
- Carrack MUST model Hawk, Cloudflare Containers, Lightsail, Hetzner, Vultr,
  OVH, and future compute through one executor identity, generation,
  capability, capacity, placement, lease, health, and lifecycle contract.
  Provider-specific provisioning fields MUST remain in versioned provider
  specifications and MUST NOT enter generic task schemas.
- Executor providers MUST expose typed plan, provision, observe, retire,
  reconcile, and cost capabilities. Optional resize, start, or stop operations
  MUST be advertised as capabilities rather than assumed by core code.
- Executor pools MUST express desired role count, eligible providers and
  resource shapes, locality, failure-domain diversity, capacity, budget, and
  repair bounds. No provider implementation MAY self-select work or become
  control authority.
- The control web application MUST be a secondary human interface over the same
  API. Every mutating GUI capability MUST have an equivalent stable CLI
  operation suitable for Codex automation.
- Provider crates MUST NOT import R2/S3 SDKs.
- Logical dataset paths MUST NOT expose or depend on physical R2 object keys.
- Queues, Workflows, or another broker MUST NOT become an additional task
  authority without a measured need and an explicit migration from D1 task
  identities. The WebSocket Durable Object MUST remain a connection router and
  notifier and MUST NOT own commands, leases, ordering, or results.
- Hawk MUST initiate its control connection outbound. Command execution MUST
  survive disconnects through a durable local inbox/outbox, monotonically
  sequenced D1 commands, idempotent results, reconnect replay, and HTTPS polling
  fallback.
- The Rust `carrackctl` MUST expose the versioned control API for sources,
  catalogs, syncs, tasks, agents, Hawk materialization and backup, Lightsail,
  retention, telemetry, alerts, and audit. It MUST NOT edit D1 directly or
  provide arbitrary remote shell execution.
- The control plane MUST describe work through typed requirements and place it
  only on agents with fresh compatible capabilities, capacity, credential
  locality, lifecycle headroom, cost authorization, and required failure-domain
  separation. Executor availability alone MUST NOT make it eligible.
- Only the control plane MUST persist incremental windows, freeze task members,
  enforce executor eligibility, issue leases, accept receipts, advance
  lifecycle state, and authorize or execute R2 retirement. Codex MAY choose the
  desired operation and preferred eligible placement through the CLI, but the
  resulting request MUST pass the control plane's deterministic constraints.
  All executors MUST report observations and receipts rather than
  mutating authoritative state locally.
- Hawk-hosted Codex automation SHOULD submit authenticated operator intents
  through the versioned API as the normal strategic control path. Such intents
  MUST carry an audit reason and MUST pass the
  same validation, planning, budget, placement, acceptance, and retention gates
  as ordinary UI or CLI changes; it MUST NOT write D1 directly.
- External metrics, prices, quotas, inventories, and billing MUST enter as typed
  observations with source, coverage, freshness, completeness, and digest.
  Cloudflare MAY collect a small observation directly; otherwise it MUST assign
  the same observation contract to Hawk or another capable agent.
- Raw logs, OTLP batches, and high-frequency machine samples MUST flow directly
  from executors to regional R2 telemetry buckets and then to Hawk. The control
  plane MUST accept only bounded metadata receipts, health summaries, and
  digest-bound Hawk import watermarks; it MUST reject telemetry bodies.
- Executor telemetry MUST cover work-path performance as well as host health,
  including cumulative source/download and R2/upload bytes, object and range
  progress, concurrency, retries, throttles, time-to-first-byte, request and
  local-I/O latency, stalled-progress age, cgroup CPU throttling, disk pressure,
  and network I/O. Rates MUST be calculated from cumulative counters after
  ingestion. High-cardinality object, request, URL, and task identities MUST
  NOT become metric labels. Control-plane progress and completeness MUST remain
  derived from immutable plans and accepted receipts, never executor metrics.
- Cloudflare-owned Worker and Durable Object logs SHOULD remain in provider-
  native Workers Logs by default. Full-volume Logpush, a control-log R2 bucket,
  and continuous Hawk/Victoria ingestion MUST NOT be required. A filtered,
  short-lived Logpush incident copy MAY be enabled after a measured need for
  longer retention. Cloudflare platform metrics MUST use the authoritative
  native Analytics/GraphQL surfaces; bounded custom measurements SHOULD be
  emitted directly to Analytics Engine, while correctness state remains in D1.
  Logs MUST NOT be parsed to calculate authoritative metrics or alerts.
- Cost and Lightsail allowance decisions MUST use one deterministic checked
  integer planner with native and Worker-Wasm parity. Agent-computed proposals
  MUST NOT bypass control-plane input, revision, reservation, or digest checks.
- Before placing any Lightsail network task, the control plane MUST account for
  exact source and destination bytes, retry amplification, protocol overhead,
  bounded background traffic, active reservations, safety reserve, and the
  freshest complete observation covering the account, Region, bundle, and
  billing month. Missing or delayed usage MUST fail closed rather than become
  zero. Executors MUST NOT make this authorization decision locally.
- Paid executor destruction MUST retain a compact immutable executor tombstone
  and all referenced task, placement, allowance, receipt, and audit identities.
  Transient connections, nonces, progress events, detailed metrics, expired
  idempotency rows, and covered reservations MAY be compacted by bounded,
  resumable, policy-versioned control-plane cleanup after required rollups.
- Destructive metadata cleanup MUST be disabled by default. It MUST fail closed
  on active holds, open tasks or billing periods, missing rollups or backups,
  foreign references, provisional reports, or an endpoint whose late
  idempotency behavior has not been proven. Allowance reservations, placement
  plans, accepted receipts, task membership roots, audit events, and deletion
  tombstones MUST remain permanent decision evidence.
- A real-time recorder MUST preserve complete received WebSocket application
  payloads without parsing or depending on the exchange data schema. Provider
  discovery and subscription construction MUST remain outside its hot path.
- Development, test, and production MUST use separate cloud identities, D1
  databases, regional R2 buckets, executor generations, receipts, retention
  state, and Hawk catalogs. A name or object-key prefix MUST NOT substitute for
  an isolation boundary.
- Cloud acceptance MUST use bounded representative real source samples rather
  than fixtures alone. A paid test executor MUST be a finite, approval-gated,
  cost-capped provider operation with an absolute retirement deadline and
  independently verified deletion.
- Test sampling MUST preserve production protocol and artifact shape while
  bounding source members, bytes, runtime, frequency, and retention. Provider
  code MUST own representative sample selection; generic transport MUST NOT
  infer source semantics.
- Releases MUST classify whether they change processor, provider specification,
  relay/materializer, recorder kernel, or control plane. A payload-schema,
  market-catalog, parser, normalization, or transform change MUST NOT require a
  recorder release unless the source-neutral transport or segment contract also
  changed.
- Production promotion MUST use the exact executable, Worker Wasm, and
  container image digests accepted in test rather than rebuilding equivalent
  source into different artifacts.
- Carrack MUST NOT expose a repository-wide deployment operation that restarts
  multiple runtime subsystems. Control plane, control web, agent, recorder,
  segment relay, telemetry, Hawk materializer, and processor MUST be
  independently versioned and independently deployable.
- A deployment MUST name exactly one deployment unit and its exact current and
  desired release digests. Its observed restart set MUST equal that one unit.
  Deploying any non-recorder unit MUST NOT stop, restart, replace, drain,
  re-enroll, or change desired state for an active recorder.
- An initial pre-GA recorder installation MUST bind one ready executor
  generation, one exact shard, and the executable, environment, service, and
  sysusers digests. It MUST use the empty-body SHA-256 as the absent current
  release and MUST NOT claim an interruption or gap.
- Recorder release success MUST require two fresh advancing health samples
  that bind the exact recorder identity and shard and are published only after
  real WebSocket application payloads have been synchronized into the segment.
  Process liveness, an active systemd unit, or a header-only segment MUST NOT
  satisfy this gate. A failed candidate MUST be stopped before a previous
  release is restored; a failed initial candidate MUST remain stopped.
- A pre-GA production recorder deployment MAY interrupt one exact active
  recorder generation only through a content-addressed plan that bounds the
  interruption, explicitly accepts possible data loss, and requires retained
  gap evidence. It MUST NOT claim completeness or lossless continuity.
- GA recorder deployment MUST remain disabled without an accepted redundant
  overlap-and-handoff protocol. Segment sealing before restart MUST NOT be
  described as lossless because source bytes arriving during the interruption
  are irrecoverable.
- A claimed redundancy flag MUST NOT enable recorder deployment. Production
  recorder rollout MAY be enabled only after a versioned overlap-and-handoff
  protocol independently proves the new generation is receiving, durably
  recording, staging, and materializing data before the old generation drains.
- Provider payload, catalog, parser, normalization, transformation, processor,
  control-plane, UI, relay, or telemetry changes MUST preserve the accepted
  recorder binary and running generation unless they also change a reviewed
  source-neutral recorder transport contract.
- Recorder and segment-relay release claims MUST require the exact target
  generation to remain ready, hold an active generation key, and retain an
  active membership in a `realtime-recorder` pool. A relay release
  MUST verify the recorder service and digest before and after its own mutation
  and MUST NOT replace the recorder environment.
- Segment rotation MUST belong to the recorder, while compression and R2 upload
  MUST run in a separate lower-priority process and cgroup. Relay failure or
  throttling MUST NOT stop recording while bounded local spool remains.
- Recorder and relay memory MUST be byte-bounded. Neither process may buffer a
  complete segment or compressed object in memory; compression and upload MUST
  stream with fixed reusable buffers.
- A Hawk processing or schema failure MUST retain the accepted raw segment for
  replay and MUST NOT feed back into recorder payload acceptance.
- Redundant raw observations MUST retain collector, connection, segment, frame,
  receive-time, and payload-digest provenance. Deduplication MUST produce
  derived canonical events and MUST NOT discard or silently merge raw evidence.

## Direct raw collection and materialization

- Carrack MAY mirror source objects directly between S3-compatible endpoints
  and stage collector segments in R2.
- Only source-neutral transport components MAY import storage SDKs; provider
  crates remain storage-independent.
- The approved Go `carrack-download` runtime MAY adapt explicit finite source
  objects into the source-neutral byte contract. Each invocation MUST receive
  exactly one opaque reference, logical destination, expected byte count, and
  positive maximum byte limit. It MUST NOT list, discover adjacent objects,
  choose later work, parse provider payload semantics, upload, accept its own
  result, or make lifecycle and retention decisions.
- A downloader driver MUST validate exact range response metadata before body
  I/O. The generic engine MUST resume only from a regular private partial,
  hash all pre-existing and newly received bytes, enforce the pinned total,
  fsync the body, and publish without overwriting an existing destination.
  When an upstream SHA-256 is supplied it MUST match before promotion; otherwise
  the computed digest is local body evidence and MUST NOT be represented as an
  independently supplied upstream identity.
- Opaque downloader references and physical destination roots MUST enter only
  through runtime environment bindings. Receipts and structured errors MUST
  contain only stable driver names, logical paths, bounded counters, typed
  error codes, and non-reversible reference digests.
- Route policy belongs to the downloader driver. Public-source drivers MAY use
  an explicitly reviewed ambient proxy. Any direct-R2 driver MUST disable proxy
  discovery and fail closed under the production direct-route invariant.
- The mirror MUST preserve exact source-relative keys and body bytes, freeze
  source identity before transfer, account retry bytes before I/O, and append
  fsync-backed verification evidence.
- A finite worker MUST remain bounded without the control plane: it receives exactly one
  immutable finite shard, disables implicit SDK and service retries, enforces
  local byte/object/runtime ceilings before I/O, and stops after one attempt.
- A disposable worker MUST disable unattended package and snap refreshes for
  its bounded lifetime. Background operating-system downloads count against
  the same network allowance and are not part of the frozen shard.
- A disposable paid worker SHOULD delete itself after success, failure, or an
  absolute deadline using a separate short-lived credential restricted to that
  exact instance. Reusable workers and recorders MUST instead retain an
  independent absolute lifecycle guard and rolling exact-instance deletion
  credential. These credentials MUST NOT authorize create, list, source-read,
  R2, or any other infrastructure operation.
- Long-lived relay workers MUST schedule transfer allowance at the AWS
  account, Region, bundle-size, and billing-month pool level while retaining
  independent per-worker hard network ceilings.
- Pool reservations MUST be immutable, idempotent, crash-durable, and accepted
  only under a single-writer lock after a complete fresh AWS metric observation.
  They MUST remain active until a later observation covers the dispatched
  transfer.
- Accounting state MUST be rebuildable from Rust-typed immutable events. A
  mutable projection, delayed low billing result, or missing metric interval
  MUST NOT authorize new network use.
- A long-lived worker MUST remain business-logic-free and idle between finite
  controller-pushed jobs. Each job MUST pin an exact D1 task-member set and
  object-set root,
  exact object and byte totals, activation time, deadline, source and
  destination scope, checkpoint identity, and positive object, object-size,
  source-byte, and destination-byte limits.
  It MUST NOT list a source, derive a date cursor, claim a later job, or continue
  after its deadline when the control plane is unavailable.
- A recurring finite-worker source credential MUST be short-lived, read-only, scoped
  to reviewed public bucket prefixes, and issued only after the exact task set
  and finite deadline pass validation. A long-lived controller credential MUST
  NOT be copied to a worker.
- The source-neutral transfer layer MAY materialize a frozen D1 task-member set
  from R2 staging to Hawk. It MUST discover any remote
  worker pool dynamically, keep adaptive scheduling outside the per-object hot
  path, verify size and SHA-256 before atomic promotion, remove failed partial
  bodies, safely adopt verified finals after restart, and independently prove
  the exact final path set and every body digest.
- Every production R2-to-Hawk payload transfer MUST use Hawk's native direct
  network route to the R2 S3-compatible endpoint. It MUST NOT inherit ambient
  proxy configuration or traverse an HTTP proxy, SOCKS proxy, VPN or tunnel
  egress, Cloudflare Worker, Durable Object, relay, or SSH jump host. If the
  direct path is unavailable, the task MUST block or fail rather than fall back
  to an indirect path. Low-volume control-plane and management connections MAY
  use separate routes but MUST NOT carry dataset bodies. R2 clients MUST
  explicitly disable proxy discovery, and acceptance evidence MUST identify
  the reviewed direct transport profile.
- Each later direct-R2 materialization observation MUST be a cumulative frozen
  catalog version for one dataset-scoped local root. The materializer MUST
  classify the transition against the previous committed set, fetch only absent
  objects, adopt only locally rehashed exact objects, and reject replacements
  or removals before network I/O. It MUST NOT delete or overwrite raw files to
  reconcile a non-append transition.
- R2 object keys and local dataset-relative paths MUST be represented
  separately. The local mapping MUST be safe and injective, while remote GETs
  MUST continue to address the exact immutable R2 key.
- Materializer performance events MUST use a versioned local schema and MUST
  contain enough timing, byte, retry, shard, and concurrency information for
  offline analysis. Event durability MUST NOT be required to prove data
  correctness; final files and the frozen catalog artifact remain independently
  re-verifiable after a controller crash.
- Complete source observations MUST be canonicalized separately from
  observation time and retained as immutable R2 snapshots and exact adjacent
  deltas. D1 MUST retain their authoritative ordered version chain, artifact
  identities, roots, lifecycle state, and consumer acknowledgements. The
  catalog MUST distinguish transfer identity from metadata-only changes and
  reject replacement or removal transitions from automatic incremental
  dispatch. R2 MUST NOT store source listing snapshots beyond the bounded
  recovery baselines and delta chains defined by the catalog synchronization
  protocol.
- Every source manifest, transfer-identity root, and retained-metadata root
  MUST declare its canonical encoding schema. Digest equality without matching
  supported schema identity MUST NOT be accepted.
- Final acceptance MUST compare the exact destination-key, size, and full-body
  SHA-256 object-set root produced by the S3-to-R2 fleet with the independently
  rehashed R2-to-hawk root. Both roots MUST declare the same supported
  canonical encoding. Equal untyped digests, object counts, or aggregate byte
  totals alone MUST NOT be accepted as proof of equality.
- Only the Cloudflare retention controller MAY delete production raw objects
  from R2. It MUST require an independently verified Hawk materialization, a
  satisfied versioned phase policy, no active hold, and an elapsed safety
  delay. The pre-GA Phase 1 policy MAY require zero backup replicas for
  source-recoverable historical data after verified Hawk ZFS materialization.
  Phase 2 MUST use a new policy generation that requires its configured backup
  replicas before deletion.
- Processor or derived-generation success MUST NOT be an R2 raw-retirement
  prerequisite once exact Hawk raw bytes and the active phase policy verify.
- Collector and Hawk credentials MUST NOT authorize production raw deletion.

## Historical correctness

- Every raw artifact MUST retain immutable source identity, source path, byte
  length, source version when available, observation time, and verified digest.
- Dataset membership MUST be reconstructable as known at a declared observation
  time. Current listings MUST NOT silently rewrite past universes.
- Delisted instruments and superseded upstream objects MUST remain represented.
- Time intervals MUST use explicit half-open bounds and UTC nanoseconds unless
  an upstream contract requires a documented lossless alternative.
- Raw data MUST be immutable. Corrections and normalization MUST create new
  derived artifacts with a versioned transform identity and complete input
  lineage.
- Successful staging MUST mean R2 body identity was independently verified, not
  merely that an upload request completed.

## Operations

- Every acquisition, transform, publish, and sync operation MUST be idempotent
  and safe to retry after an ambiguous external side effect.
- Publish retry identity MUST pin provider, logical destination, layer, and
  artifact content.
- Hawk MUST materialize only from a frozen manifest, verify exact size and
  SHA-256 before atomic promotion, and report success without deleting R2.
- Secrets, signed URLs, tokens, driver credentials, and physical object paths
  MUST NOT enter argv, catalogs, logs, metrics, repository files, or datasets.
- Backfill and live-capture pipelines MUST share artifact, lineage, and quality
  contracts even when their acquisition mechanisms differ.
