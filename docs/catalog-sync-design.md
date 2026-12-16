---
description: "Consult the snapshot and delta contract before changing catalog publication or Hawk catalog replication."
---

# Source catalog snapshot and delta design

## Decision

Carrack represents each enabled S3 source bucket as an ordered chain of
complete catalog snapshots and exact adjacent deltas:

```text
snapshot N
  -> delta N..N+1
  -> delta N+1..N+2
  -> ...
  -> snapshot M
```

Cloudflare is the catalog authority:

- the provider-neutral Rust runner performs complete source listings and
  streaming comparisons, normally on `hawk-batch` and only on Cloudflare
  Container when a bounded recovery deadline explicitly permits paid fallback;
- R2 temporarily holds immutable compressed snapshots, deltas, and manifests;
- D1 stores only the authoritative version chain, artifact identities,
  lifecycle decisions, and consumer acknowledgements;
- Hawk keeps the complete queryable catalog in SQLite and normally advances by
  downloading deltas; and
- only the control plane may commit a catalog version or retire an R2 catalog
  artifact.

Initial source registration follows the same authority boundary. An operator
submits a typed `catalog.bootstrap` intent and separately applies its frozen
digest. The plan binds the complete S3 LIST policy, source-scope digest, first
catalog generation, and a predeclared regional staging pool. It creates no scan
until a separately reviewed automation-preset revision supplies the scanner
release and bounded cadence. Direct D1 seeding is not an operating procedure.

D1 does not store one row per source object. R2 is an operational handoff and
recovery layer, not the permanent catalog archive. Hawk and the required backup
destinations are the durable consumers.

This decision supersedes the per-object D1 design represented by development
migration `0003_incremental_catalog.sql`. That migration must not be populated
at production catalog scale. A replacement migration is required before the
catalog protocol is enabled.

## Goals

The protocol must:

- keep replayable discovery pending while Hawk is offline without losing its
  immutable schedule or silently spending on fallback;
- transfer a complete catalog to a new or recovering Hawk;
- make routine Hawk synchronization proportional to changed objects;
- detect missing, duplicated, reordered, or corrupted deltas;
- never interpret an incomplete source listing as object deletion;
- bound Cloudflare memory, temporary disk, network, and execution cost;
- preserve exact S3 key bytes and source metadata;
- remain recoverable without D1 containing millions of object rows; and
- let the control plane make every commit and deletion decision.

It does not prove source object body contents. Source ETags are validators, not
universal content hashes. Carrack computes a body SHA-256 when an object is
actually transferred and records that result in the transfer ledger.

## Measured scale

The 2026-07 survey found:

| Bucket or family | Region | Objects | Expected zstd catalog |
|---|---|---:|---:|
| Hydromancer Reservoir full observed bucket | `ap-northeast-1` | 134,239 | 3.93 MB measured |
| `hyperliquid-archive` including L2 and asset contexts | `us-east-1` | about 3.93 million | about 110-140 MB |
| `hl-mainnet-node-data` surveyed families | `ap-northeast-1` | about 10.81 million | about 300-390 MB |

The Hydromancer measurement used canonical TSV with bucket, key, size, ETag,
last-modified time, and version ID compressed using zstd level 3. The production
wire format is canonical JSONL and may be slightly larger. Exact canaries must
replace the two extrapolations before resource admission.

Object count does not authorize body transfer. Dataset activation, byte budget,
provider allowance, and operator approval remain independent decisions.

## Source identity and timestamp semantics

Each snapshot record contains:

```text
bucket
key
version_id_presence
version_id
size
etag
last_modified
source_checksum_algorithm
source_checksum
```

`source_checksum_*` is present only when the source API supplies a checksum. An
ETag must never be relabeled as MD5 or another content hash.

Ordinary S3 listing does not provide a distinct object creation time.
`last_modified` is retained exactly as supplied and the observation manifest
records `observed_at`. Carrack must not synthesize `created_at`.

The exact object identity is:

```text
bucket + key bytes + explicit version presence + version bytes
```

For an unversioned listing, replacement detection uses key, size, ETag,
last-modified time, and any source checksum. A later body transfer adds a
separate verified SHA-256 to the transfer ledger.

## Canonical encoding

Version 1 uses canonical JSON Lines compressed with zstd:

```text
carrack-source-catalog-snapshot/v1
carrack-source-catalog-delta/v1
```

JSON strings preserve S3 key text with JSON escaping, including tabs and
newlines. Records are sorted by the UTF-8 bytes of `key`, then by explicit
version presence and version bytes. Duplicate identities are invalid.

Every artifact has two integrity values:

- `artifact_sha256` covers the exact compressed bytes stored in R2; and
- `state_root` commits to the ordered canonical logical records.

Artifact verification detects storage and transport corruption. The state root
binds a catalog transition to its logical membership. Neither value claims to
be the content hash of the source objects.

The schema version is explicit. Readers reject unknown versions rather than
guessing field semantics. A future binary representation requires a new schema
version and measured bandwidth justification.

## Complete snapshots

A snapshot is a complete, sorted observation of one configured bucket scope at
one committed sequence:

```text
catalogs/<bucket-id>/snapshots/<sequence>.jsonl.zst
catalogs/<bucket-id>/snapshots/<sequence>.manifest.json
```

The manifest contains at least:

```text
schema_version
bucket_id
source_bucket
source_region
source_scope_digest
policy_generation
sequence
predecessor_sequence
object_count
total_source_bytes
uncompressed_catalog_bytes
compressed_catalog_bytes
artifact_sha256
state_root
listing_started_at
listing_completed_at
observed_at
page_count
container_execution_id
generator_release_digest
```

`source_scope_digest` binds the exact bucket, prefix or deterministic filter,
version-listing policy, and metadata fields. A scope change starts a new catalog
generation; it is never presented as ordinary additions and deletions.

Snapshots provide:

- bootstrap for a new Hawk;
- bounded recovery after a missing or corrupt delta;
- compaction of a long delta chain; and
- an independently verifiable baseline for retention.

## Adjacent deltas

A delta describes the exact transition from sequence `N` to `N+1`:

```text
catalogs/<bucket-id>/deltas/<N>-<N+1>.jsonl.zst
catalogs/<bucket-id>/deltas/<N>-<N+1>.manifest.json
```

Each record is one of:

```json
{"op":"add","key":"...","new":{...}}
{"op":"update","key":"...","old":{...},"new":{...}}
{"op":"delete","key":"...","old":{...}}
```

The old value is mandatory for update and delete. It acts as a compare-and-set
precondition when Hawk applies the delta and prevents silently applying a valid
delta to the wrong local state.

The manifest contains:

```text
schema_version
bucket_id
sequence
predecessor_sequence
predecessor_state_root
result_state_root
added_count
updated_count
deleted_count
result_object_count
artifact_sha256
generated_at
```

Deltas are strictly adjacent. Carrack does not produce a delta that skips an
authoritative sequence. A consumer may download several adjacent deltas in one
request plan, but it verifies and applies them in order.

## Discovery and streaming comparison

For each discovery run, the Container:

1. obtains a finite, idempotent discovery specification from the control plane;
2. downloads and verifies the preceding committed snapshot;
3. performs a complete paginated source listing;
4. writes the candidate records to bounded temporary storage;
5. externally sorts them when the source API does not guarantee the required
   global canonical order;
6. performs a two-way streaming merge between the old and candidate streams;
7. emits the new snapshot and exact adjacent delta in one pass;
8. computes counts, byte totals, artifact hashes, and state roots;
9. uploads artifacts under immutable staged keys; and
10. submits an evidence receipt to the control plane.

For AWS S3 general-purpose buckets, discovery uses `ListObjectsV2` without a
delimiter and requests URL-encoded keys so XML 1.0 cannot make valid object
names unparseable. Page scope, counts, continuation-token echo and progress,
Requester Pays evidence, and all configured ceilings fail closed. Directory
buckets require a future separately versioned adapter; they must not silently
enter this ordered-list contract.

The merge needs only the current old and new records in memory:

```text
old key < new key  -> delete
old key > new key  -> add
old key = new key:
  metadata equal   -> unchanged
  metadata differs -> update
```

Temporary files are bounded by the admitted plan. A run that exceeds its disk,
time, request, or byte ceiling fails without advancing catalog state.

## Listing completeness and delete safety

S3 listing is an observation, not transactional snapshot isolation across a
mutating bucket. Carrack commits only after every pagination page and
continuation token completes successfully.

A run is ineligible for commit if:

- any page is missing, malformed, timed out, or exhausted its retry policy;
- listing scope, Region, account, policy generation, or credential generation
  differs from the accepted plan;
- output contains duplicate or unsorted identities;
- counts, roots, or artifact readback verification disagree;
- temporary resource ceilings were exceeded; or
- the predecessor is no longer the committed head.

Incomplete discovery never produces authoritative deletions.

The control plane quarantines a candidate for review when:

- delete count exceeds the configured absolute threshold;
- delete ratio exceeds the configured percentage threshold;
- total object count changes beyond the configured growth or shrink envelope;
- a previously quiet historical partition changes unexpectedly; or
- listing statistics differ materially from recent observations.

Thresholds are dataset policy, not hard-coded core semantics. A quarantined
transition requires an explicit typed control-plane decision and audit reason.

## D1 authority

The control D1 database stores compact catalog state:

```text
catalogs
  catalog_id, bucket_id, source_scope_digest, policy_generation,
  active_generation, committed_sequence, committed_state_root, state

catalog_versions
  catalog_id, generation, sequence, predecessor_sequence,
  snapshot_artifact_id, delta_artifact_id,
  state_root, object_count, total_source_bytes,
  added_count, updated_count, deleted_count,
  observed_at, state

catalog_artifacts
  artifact_id, kind, r2_region, r2_bucket, r2_key,
  schema_version, compressed_bytes, artifact_sha256,
  staged_at, verified_at, retirement_state

catalog_consumers
  catalog_id, consumer_id, accepted_generation, accepted_sequence,
  accepted_state_root, accepted_at

catalog_holds
  catalog_id, artifact_id, reason, created_at, released_at
```

D1 never contains the millions of snapshot object records. Version rows are
immutable after commit except for explicit lifecycle state. Every mutation is
idempotent and audited.

Raw-transfer planning preserves that boundary. A source-neutral Rust planner
streams the first committed snapshot, or one exact adjacent delta, and writes
bounded immutable worker manifests. D1 stores only each batch's catalog
sequence, ordinal, object count, source-byte total, manifest length, digest,
R2 identity, and lifecycle state. It does not expand catalog members into
`delta_members` or `task_members`.

The initial snapshot selects every object. Later deltas select additions and
updates whose transfer identity changed; last-modified-only changes do not
copy the same bytes again. An upstream deletion advances metadata state but
never instructs Carrack to delete preserved raw history. Object-count,
source-byte, manifest-byte, and input-record ceilings are fixed before
planning. Batches remain private until the complete artifact has parsed,
validated canonical ordering, and matched its committed evidence, so a bad
late record cannot publish a partial plan.

Candidate artifacts are not authoritative merely because they exist in R2.
Only a D1 commit decision advances the catalog head. WebSocket notifications
are hints; consumers confirm state through signed HTTPS.

The operator API commits a safe candidate through
`POST /api/v1/catalogs/<catalog-id>/versions:commit`. The request pins the
expected generation, adjacent sequence, resulting state root, and a bounded
audit reason. D1 records one immutable decision and advances the version,
artifact verification state, discovery run, and catalog head in one guarded
batch. A retry of the exact committed transition is read-only and idempotent.
Candidates quarantined for source deletions cannot use this path until a
separately audited policy-review decision exists.

## Hawk synchronization

Hawk maintains a SQLite database containing the complete accepted metadata:

```text
source_objects
  catalog_id
  key
  version_presence
  version_id
  size
  etag
  last_modified
  source_checksum_algorithm
  source_checksum
  accepted_sequence
```

### Bootstrap or rebase

Hawk:

1. requests a control-plane synchronization plan;
2. downloads the selected snapshot to a temporary path;
3. verifies its compressed artifact SHA-256;
4. imports it into a new SQLite database;
5. validates ordering, uniqueness, object count, and state root;
6. atomically replaces the active SQLite database; and
7. submits an acceptance receipt containing sequence and state root.

A live SQLite file is never overwritten in place.

### Incremental advance

For every adjacent delta, Hawk:

1. verifies predecessor sequence and predecessor state root;
2. downloads and verifies the artifact;
3. starts a SQLite transaction;
4. applies add records only when absent;
5. applies update and delete records only when the stored value matches `old`;
6. checks resulting operation counts and object count;
7. verifies the resulting state root;
8. commits the transaction; and
9. acknowledges the accepted sequence to the control plane.

Any missing delta, compare-and-set failure, hash mismatch, or root mismatch
aborts the transaction. Hawk requests a verified rebase instead of guessing.

The planner compares the total available delta bytes with the latest snapshot
bytes and chooses the smaller valid recovery path. It may also prefer a
snapshot when replay time or chain length exceeds policy.

The control API exposes one deterministic bounded plan at
`GET /api/v1/catalogs/<catalog-id>/consumers/<consumer-id>:sync-plan`. It reads
the D1 consumer watermark, proves an adjacent committed delta chain of at most
64 artifacts, and compares its compressed bytes with the committed head
snapshot. Missing, non-adjacent, oversized, cross-generation, or more expensive
delta recovery falls back to that snapshot. The response contains only exact
regional R2 artifact identities, compressed sizes and SHA-256 values, plus each
step's expected sequence, object count, and state root.

The plan also carries the exact previous generation, sequence, and state root.
This makes a generation reset unambiguous: a delta may advance only within the
same generation, while a complete snapshot may replace an older-generation
replica even when its numeric sequence was higher.

After the Hawk SQLite transaction and durable filesystem sync succeed, Hawk
submits the exact generation, sequence, and state root through
`POST /api/v1/catalogs/<catalog-id>/consumers/<consumer-id>:accept`. D1 accepts
only an active-generation committed version, advances monotonically, and
retains an immutable acceptance history row. Replaying the same receipt is
idempotent; a stale or conflicting receipt cannot regress the watermark.
Both consumer routes require the enrolled executor generation's P-256 request
signature, consume a one-time nonce, and require the signed executor identity
to equal `consumer-id`. An operator bearer cannot impersonate a catalog
consumer or advance its watermark.

## Snapshot cadence and compaction

Every successful discovery may produce a new staged snapshot because that is a
simple by-product of streaming comparison. Retention does not keep every
snapshot indefinitely.

The control plane selects a new retained baseline when any configured condition
is met:

- the retained baseline is older than 30 days;
- the chain exceeds 1,000 deltas;
- cumulative delta bytes exceed 30 percent of a fresh snapshot;
- measured Hawk replay time exceeds its budget; or
- an operator requests a recovery checkpoint.

These are initial defaults and remain configurable per catalog.

## R2 placement and retention

Catalog artifacts use a Region-near bucket selected by the control plane. Source
catalogs from Tokyo and Northern Virginia are not forced into one R2 bucket.
Placement identity is stored with every artifact.

R2 retains enough state to recover every required consumer:

- the latest committed baseline snapshot;
- the preceding rollback baseline during its safety window;
- all deltas required from retained baselines to the committed head;
- every artifact needed by an offline consumer that has not acknowledged a
  successor; and
- artifacts protected by incident, audit, or legal holds.

Only the control plane may authorize retirement. Retirement additionally
requires:

- a newer verified baseline exists;
- Hawk accepted a sequence that no longer depends on the artifact;
- required backup destinations accepted the corresponding catalog state;
- no active lease, synchronization plan, or hold references the artifact;
- the rollback safety delay elapsed; and
- an independently observed R2 generation still matches the decision.

The executor deletes only the exact immutable object identities in the accepted
retirement plan and submits a deletion receipt. It never derives extra targets
from a prefix.

When Hawk is offline, unacknowledged snapshots and deltas accumulate within the
admitted R2 retention budget. Exceeding that budget creates an alert and pauses
nonessential catalog cadence; it does not silently discard the only recovery
chain.

## Failure recovery

| Failure | Recovery |
|---|---|
| Container stops during LIST | Discard staged run; committed head is unchanged |
| Source LIST is incomplete | Fail run; emit no authoritative deletes |
| R2 upload is interrupted | Resume or replace staged immutable artifact, then verify readback |
| Candidate loses commit race | Discard candidate or recompute from the new head |
| Delta is missing or corrupt | Rebase Hawk from the latest verified snapshot |
| Hawk SQLite transaction fails | Roll back and retry the same idempotent delta |
| Hawk SQLite is corrupt | Build a new database from a verified snapshot |
| Hawk is offline | Continue discovery and retain its unacknowledged recovery chain |
| Control plane is unavailable | No catalog head advances; accepted collectors continue independently |
| R2 is unavailable | Fail discovery safely and alert; never advance a version without artifacts |

## Cost and bandwidth behavior

The first Hawk synchronization transfers one complete compressed snapshot.
Routine synchronization transfers only changed records. For a roughly 120 MB
`hyperliquid-archive` snapshot, a run adding a few thousand objects should
normally produce a delta measured in kilobytes or low megabytes rather than
another 120 MB Hawk download.

Cloudflare still performs a complete source listing and reads the preceding
catalog artifact to prove deletions. Discovery admission therefore accounts
for:

- provider LIST request cost;
- Container runtime, temporary disk, and R2 read/write traffic;
- source Region and any request-payer or egress policy;
- expected snapshot and delta sizes; and
- retained recovery bytes while consumers are offline.

The control plane records estimates and actual observations separately. A
catalog optimization must not weaken complete-listing or recovery guarantees
merely to reduce requests.

## Implementation sequence

1. Replace development migration `0003_incremental_catalog.sql` with compact
   version, artifact, consumer, and hold tables before production use.
2. Define shared canonical snapshot, delta, and manifest schemas with golden
   vectors in Rust and TypeScript.
3. Streaming adjacent diff generation is implemented in Rust with exact
   add/update/delete records, old-value compare-and-set evidence, canonical
   predecessor/result roots, bounded input/output, and atomic publication. The
   finite Rust runner now binds the exact D1 task digest, performs the complete
   bounded LIST and external seal, restores and verifies the immutable
   predecessor, publishes snapshot and delta with conditional writes plus full
   readback, and emits the closed version report. Source and R2 credentials are
   isolated. An R2 ETag is deliberately not reported as an object generation.
4. Implement staged artifact registration, commit, quarantine, and retirement
   decisions in the Worker.
5. The Hawk-only `carrack-catalog-replica` Rust crate now implements compressed
   artifact SHA-256 verification, canonical snapshot import into a newly built
   SQLite database, atomic active-database replacement, adjacent delta
   application with old-value compare-and-set, full result-root verification,
   and transaction rollback. Its CLI exposes explicit `bootstrap`, `apply`,
   and `state` operations without adding SQLite to collector, uploader,
   transfer-worker, or Container scanner dependency closures. The Worker now
   supplies deterministic bounded snapshot-or-delta plans and persists exact
   monotonic acceptance receipts. Both routes now use the existing
   executor-generation P-256 authentication contract. The Hawk-only
   `carrack-catalog-sync` daemon now streams exact regional R2 artifacts,
   verifies compressed length and SHA-256, applies them through the crash-safe
   SQLite replica, and recovers a locally committed but unreported acceptance.
   Its NixOS module creates one independently deployable unit per catalog.
6. The thin Cloudflare Container lifecycle adapter invokes the Rust runner and
   submits its result through the existing typed task API. The adapter is
   lifecycle-only JavaScript required by Cloudflare's `Container` class. APAC
   and ENAM use separate class bindings with the same tiny image. The Rust
   launcher requires the task row and immutable spec to agree on the exact
   source Region before selecting the corresponding class; unsupported Regions
   fail closed before a launch claim. Cron records and starts a unique
   `(task, attempt)` Container and returns immediately; it never waits for the
   scan. The Rust runner reads the exact spec from a bounded environment
   binding and runs independently. It emits one bounded final result after
   durably writing that same result locally; the lifecycle adapter submits it
   from the Worker runtime and retries the scoped HTTPS callback until the
   frozen task deadline. This keeps public callback transport out of the
   scratch process without moving catalog semantics into JavaScript. D1 stores
   only the callback-token SHA-256.
   Source and R2 HTTPS requests use native Container internet egress. The
   runner validates the real upstream certificate against its immutable CA
   bundle; it does not enable HTTPS interception because the ephemeral
   Container CA is unavailable to the non-root scratch process.
   The statically linked scratch runner uses a reqwest Hickory resolver pinned
   to Cloudflare's public DNS endpoints rather than libc `getaddrinfo` or the
   runtime resolver file. This preserves non-root execution even when the
   injected resolver file is not readable inside a scratch image.
   The static asset boundary must route both `/api/*` and `/internal/*` through
   the Worker first; otherwise the asset layer rejects finite-runner callbacks
   before the typed Rust endpoint can authenticate them.
   The callback first passes through the existing Rust catalog staging gate and
   only then advances the dispatch and task. A lost start response remains
   uncertain until callback or expiry and never authorizes a duplicate launch.
   After a finite runner exits and its callback attempt completes, the lifecycle
   adapter explicitly stops the idle container so failed and completed scans do
   not occupy a regional instance slot until the two-hour activity ceiling.
7. Run complete-list canaries for every target bucket and replace catalog-size
   estimates with measured artifacts.

Container deployment requires `CARRACK_CONTROL_CALLBACK_ORIGIN`,
`CARRACK_R2_ACCOUNT_ID`, `CARRACK_R2_ENDPOINT`, and `CARRACK_R2_REGION` as
non-secret bindings. R2 access keys and any protected source credentials are
Worker secrets. The catalog R2 parent remains inside the Worker and signs one
task-lifetime credential for the exact selected staging bucket with only
`PutObject`, `GetObject`, and `HeadObject`; the Container receives the
delegated session, never the parent, and cannot list or delete. Public source
catalogs set `unsigned` and receive no source credential variables.

On Hawk, NixOS owns one user-scoped rootless Docker engine. The Carrack
development shell owns the Docker client and selects only
`$XDG_RUNTIME_DIR/docker.sock`; it must never use the root-equivalent system
Docker socket. `just container-smoke` first builds the catalog runner as a
static `x86_64-unknown-linux-musl` binary with the pinned Rust toolchain and
jemalloc, strips it, rejects a dynamic interpreter, and enforces a 12 MiB
binary ceiling. Docker receives a deny-by-default context containing only that
binary, the Nix CA bundle, and the writable state-directory skeleton. The
result is a non-root `scratch` image with no shell, libc, OpenSSL runtime, or
package manager. The smoke gate executes the runner and rejects an uncompressed
image larger than 16 MiB. This split keeps private Git credentials and the
source tree outside the Docker build and Cloudflare image upload.

Tokyo-source scans use `CatalogScanApacContainer` with the
`carrack-example-staging-apac` pool. Northern Virginia scans use
`CatalogScanEnamContainer` with the `carrack-example-staging-enam` pool. The
two classes have independent placement constraints and Durable Object
namespaces; sharing an image does not merge storage pools or source locality.
The production config may raise only the ENAM class through
`CARRACK_CATALOG_ENAM_INSTANCE_TYPE` after a measured complete-list canary
proves the default 2 GB `lite` disk cannot hold the immutable pre-commit
working set. APAC remains `lite`; lowering ENAM again requires another complete
scan or a bounded streaming implementation that removes the peak.

`CARRACK_CONTAINER_LAUNCH_ENABLED` defaults closed and must be exactly `true`
only in a deployment that has the Container class, image, callback origin, and
scoped secrets configured. Local parity keeps it false and validates scheduling
without attempting to start a paid Container.

Committed catalog versions enter a separate raw-transfer planning Container.
The Rust control plane claims at most four pending plans per Cron tick, freezes
the active policy's planner binary SHA-256 and deadline into a single-use
attempt, stores only the callback-token SHA-256, and selects APAC or ENAM from
the destination R2 pool. The scratch Container streams the exact committed
snapshot or delta through its scoped Worker endpoint, verifies it to disk,
executes only the frozen planner binary, and uploads bounded immutable JSONL
batches through the same attempt-scoped endpoint. Complete source and batch
files are atomically published locally, so a Container process restart can
revalidate and resume them. D1 advances the plan to `dispatchable` only after
the Worker recomputes the complete contiguous batch-set root. Expiry leaves
attempt-specific R2 output for the bounded cleanup reconciler; neither the
runner nor its lifecycle adapter can delete it.

`CARRACK_CATALOG_TRANSFER_PLANNING_ENABLED` is an additional closed-by-default
launch gate. Both it and `CARRACK_CONTAINER_LAUNCH_ENABLED` must be exactly
`true`; deploying the classes and image alone creates no paid planning
instances and no transfer work.

An accepted batch compiles deterministically into one
`catalog.raw_transfer` task and one bounded spec that references the immutable
R2 manifest rather than expanding its members into D1. The policy freezes the
executor pool, observation freshness, placement TTL, runtime, deadline, and a
conservative network budget of at least two source bytes per source byte. A
newly compiled task is `blocked`, not pending: a separate cost and allowance
decision must create an exact transfer estimate and Lightsail allowance
reservation before the control plane may admit it to placement. Compilation
therefore assigns immutable work without authorizing egress. Policies created
before these task fields existed remain planning-only until replaced by an
explicit new generation.

Replacing an enabled raw-transfer policy does not reinterpret or duplicate a
plan already frozen under the previous generation. The previous generation is
disabled for new plans but retains a narrow `drain_existing` authority for its
own unfinished planning, compilation, admission, successor, and alert chain.
An explicit policy disable clears that authority from every earlier generation
of the catalog. This distinction lets configuration evolve without stranding
accepted work while preserving a real operator stop.

An admitted raw-transfer lease receives two independently bucket-scoped,
task-lifetime R2 credentials. The manifest credential is bound only to the
immutable catalog artifact bucket and permits `GetObject` and `HeadObject`.
The destination credential is bound only to the selected regional raw bucket
and permits `GetObject`, `HeadObject`, and `PutObject` so an interrupted worker
can verify existing bodies and resume its checkpoint. Neither credential can
list or delete, and one credential must never be reused for the other bucket.

Hawk may submit a repair selection only after it has verified one exact
committed catalog replica against local raw bytes. The repair object is a
canonical snapshot-shaped JSONL subset, not a synthetic catalog version or
delta. An audited repair request binds the catalog generation, sequence, state
root, subset digest, object count, source-byte total, regional staging pool,
and canonical R2 key. The control plane accepts it only after the staged object
length and self-describing metadata match, then runs the ordinary bounded
planner. Planner completion must reproduce the repair object's exact record
count and source-byte total with no deletions or metadata-only updates. All
later allowance, placement, transfer, Hawk materialization, and retention
contracts remain unchanged.

8. Prove interruption, missing-page, stale-predecessor, corrupt-artifact,
   offline-Hawk, and rebase recovery before enabling automatic cadence.
