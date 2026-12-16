---
description: "Read the system responsibility split before moving work across provider, transport, control-plane or storage boundaries."
---

# Carrack architecture

> **Superseded as normative authority:** consult [system boundaries](../specs/architecture/system.md) and [Living Specs](../specs/README.md).
> This document remains available for design context and historical detail.

## Responsibility split

```text
upstream sources
  ├── Hyperliquid
  ├── future source A
  └── future source B
          |
          v
providers/<source>
  acquire -> decode -> transform -> validate -> lineage
          |
          v
Cloudflare Worker + D1
  discovery -> finite task -> receipt -> retention state
          |
          v
R2 immutable staging -> verified Hawk materialization -> cloud-drive backup
                                                        |
                                                        v
                                           Corsair and other read-only consumers
```

Cloud-drive backup is a Hawk-hosted Rust data path controlled
through finite Cloudflare tasks and accepted receipts. See
[`cloud-drive-backup-design.md`](cloud-drive-backup-design.md). Its hybrid
standalone/pack layout, immutable manifest index, and provider-owned extension
boundary, including per-dataset semantic usage batches that remain separate
from destination-specific physical packs, are defined in
[`cloud-drive-pack-index-design.md`](cloud-drive-pack-index-design.md).
The implemented local boundary consists of `carrack-backup-layout`,
`carrack-backup-index`, `carrack-backup-pack`, and `carrack-cloud-drive`. The
Aliyun adapter has mock conformance, a Hawk-local encrypted refresh-credential
vault, restart-safe rotation, live-canary evidence, and an exact compiled
driver descriptor. Complete-generation acceptance and retention still depend
on their ordinary control-plane evidence rather than adapter availability.

Drivers, connectors, storage pools, frozen multi-leg compositions, shared Go
batch/object transport, and the generic Rust recorder are defined in
[`transfer-platform.md`](transfer-platform.md). China Mobile and Tianyi remain
fail-closed candidate adapters until their own official-access and live-canary
programs pass.

Carrack owns dataset semantics, workflow policy, transport evidence,
materialization, backup, and remote lifecycle. A provider decides what an
artifact means but never sees an R2 credential or physical transfer retry.
Cloudflare is the always-available controller. D1 owns the source catalog
version chain and control state; R2 buffers deletable data plus bounded catalog
recovery artifacts while Hawk is offline. Hawk is a
materialization and backup node, not the controller, and reaches the control
plane through an outbound resumable connection.

Codex on Hawk is the primary strategic operator and uses the complete Rust CLI
to inspect history, tune configuration, and request typed executor, catalog,
materialization, backup, and retention operations. Cloudflare executes the
latest accepted configuration as deterministic scheduled programs and enforces
hard safety gates; it is not an autonomous reasoning agent. The control web
application is an optional human view over the same API and has no exclusive
mutation capability.

All compute targets implement one executor abstraction. Hawk, Cloudflare
Containers, Lightsail, Hetzner, Vultr, OVH, and future providers differ in
provisioning adapters and capabilities, not in task authority or protocol.

The detailed production design is
[`cloudflare-control-plane-design.md`](cloudflare-control-plane-design.md),
with the R2 snapshot-and-delta catalog, Container discovery, version
transitions, and Hawk SQLite replica specified in
[`catalog-sync-design.md`](catalog-sync-design.md).

The Hawk catalog database implementation lives in the separate
`carrack-catalog-replica` crate. Keeping `rusqlite` out of `carrack-transfer`
and the generic executor agent prevents the native SQLite closure from
entering minimal recorder, uploader, transfer-worker, and catalog-scanner
binaries and preserves the recorder deployment boundary.
The Hawk-only `carrack-catalog-sync` binary combines that replica with the
executor-signing SDK and scoped read-only R2 transport; each catalog runs as an
independent systemd unit.
Development, disposable real-sample testing, change classification, and
digest-preserving production promotion are specified in
[`environment-and-release-design.md`](environment-and-release-design.md).
Independent subsystem releases and the pre-GA/GA recorder continuity policy
are specified in [`deployment-boundaries.md`](deployment-boundaries.md).
Earlier Hawk-controlled campaign documents remain exact historical evidence,
but their control-plane placement is superseded by this design.

## Monorepo layers

### `providers/<source>`

Each provider is an independently testable crate. It may grow source-local
modules for discovery, acquisition, decoding, transforms, quality, and
manifests. Source quirks remain here even when another provider has a similar
shape; common code moves to core only after two real consumers prove the same
contract.

Every provider exports one stable `ProviderSpec`. The application registry is
compiled and explicit. Adding a provider therefore changes one workspace member
and one registry entry, with no dynamic loading or hidden configuration.

Provider discovery may also produce an immutable `RecorderSpec` containing
exact endpoint, subscription, heartbeat, and safety bytes. The generic recorder
sends that specification and preserves received WebSocket application messages
without linking provider payload schemas into its hot path. Compression and R2
upload run in a separate lower-priority relay; Hawk owns all schema processing
and replay. See
[`realtime-recorder-design.md`](realtime-recorder-design.md).
Accepted raw data then follows the catalog, materialization, redundant-capture
processing, backup, and R2 retirement contract in
[`data-lifecycle-design.md`](data-lifecycle-design.md).

### `carrack-core`

Core defines source identity, raw versus derived artifact layers, safe logical
paths, and future source-neutral lineage records. It cannot depend on
cloud SDKs or a provider crate.

### `carrack-transfer`

This source-neutral transport layer owns immutable source manifests,
conservative byte and request budgets, resumable multipart evidence,
directional benchmark records, and object-set roots. It may speak S3-compatible
APIs for byte-faithful raw mirroring, but it cannot decode source formats,
transform datasets.

The same crate owns the R2-to-Hawk raw materializer. Its Rust client
uses R2's native S3-compatible endpoint, classifies each frozen incremental
workload once, applies the retained direct small/mixed/large profile, streams
SHA-256 while downloading, atomically promotes only exact bodies, removes
failed fragments, and performs an independent exact-tree verification. Kyle
Worker and Durable Object routing are outside the active client path. Its
versioned local JSONL event stream is diagnostic and performance evidence, not
the authority for accepting files; a restart rehashes already promoted objects.

Direct means a physical data-plane invariant: R2 payload bytes leave through
Hawk's native route and never through an ambient HTTP/SOCKS proxy, VPN or
tunnel egress, Cloudflare relay, or SSH jump host. The client disables proxy
discovery explicitly and fails closed when that direct path is unavailable;
there is no indirect fallback. Control API calls and management SSH may use a
separate route, but those connections never carry dataset bodies.

The same layer currently owns the first provider accounting model for
AWS Lightsail historical relay: immutable Rust-typed events,
account/Region/bundle allowance-pool projections, atomic finite-shard
reservations, AWS metric and billing reconciliation, and fail-closed
verification. The generic planner consumes this through the executor-provider
contract; future providers supply their own quota, allowance, and cost models.
Runtime accounting stays in the gitignored run tree and never becomes provider state.

### `carrack-download`

`runtimes/carrack-download` is an independently built Go data-plane binary for
finite downloads from protocols that need a small source-side adapter. Its
generic engine owns exact byte ranges and limits, source-bound restart-safe
partials, bounded large-object range concurrency, durable per-range receipts,
full-body SHA-256, per-logical-path exclusion, and no-overwrite atomic local
promotion. Its compiled drivers own only protocol request construction,
provider response validation, typed transport failures, and route policy.

The runtime consumes one opaque object reference injected through the process
environment and one Carrack logical destination. It does not list a source,
derive a dataset universe, choose a next object, decode a payload, schedule
work, upload, accept its own result, or decide retention. Provider code and the
Cloudflare control plane retain those responsibilities. The emitted receipt
contains a digest of the source reference and the logical path, never the
physical locator or local storage root.

The first driver supports explicit public Google Drive file IDs and deliberately
honors the reviewed ambient proxy environment. Future R2, S3, or GCS drivers
join the same compiled registry only when needed. A direct-R2 driver is a
separate route profile and must disable proxy discovery; sharing an S3 protocol
implementation cannot weaken the existing direct-R2 invariant. See
[`download-runtime.md`](download-runtime.md).

### Recurring raw synchronization

Historical backfill and incremental synchronization share one controller
contract. Cloudflare Worker and D1 perform discovery scheduling and task
leasing; a selected executor
receives exactly one immutable finite shard and must never list upstream
storage to claim more work. A worker that loses contact with the control plane can finish
only its assigned shard, then stop and remain bounded by its rolling deletion
deadline.

Each upstream dataset has an independent discovery stream. In particular,
Hyperliquid's official archive and Hydromancer must not share a cursor merely
because they describe related markets. One discovery observation freezes the
complete object identities visible at that time. The controller derives a
delta manifest against the last committed observation, then advances state
only through:

```text
discovered -> reserved -> mirrored -> R2 verified
           -> hawk materialized -> hawk verified
           -> active phase policy satisfied -> committed -> R2 retired
```

Date partitions are scheduling hints, not correctness cursors. Discovery must
revisit an overlap window and periodically reconcile a full listing so that
late objects, backfills, layout changes, and same-key replacements are not
missed. Object identity includes bucket, key, version when available, ETag,
and size. A changed immutable identity becomes a new raw observation; an
upstream disappearance records a tombstone but never deletes a previously
verified raw object automatically.

The recurring path remains byte-faithful. R2 is durable
staging, and the OpenZFS raw hierarchy contains only final verified local trees.
Control state, catalog versions, task membership, and reports are authoritative
in D1. Complete source object metadata lives in immutable R2 catalog artifacts
and Hawk SQLite rather than per-object D1 rows. R2 holds staged bodies only
until the active, versioned retention policy is satisfied and the Cloudflare
retention controller approves deletion. During pre-GA Phase 1, an accepted
full-body Hawk ZFS materialization, no active hold, and the safety delay are
sufficient because historical source bytes are recoverable; the policy
requires zero backup replicas. Phase 2 will activate a new policy generation
that also requires verified cloud-drive replicas. R2 retains only the bounded
catalog baselines and
unacknowledged delta chains required for synchronization and recovery; it is
not the permanent source-listing archive.

The bootstrap kept canonical source observations and accepted campaign reports
in a separate Git-backed catalog. Its historical storage and digest model
remains in [`snapshot-catalog.md`](snapshot-catalog.md), while production
catalog authority now follows the D1 version chain and bounded R2 recovery
artifacts above. See
[`recurring-sync-framework.md`](recurring-sync-framework.md) for the long-lived
Lightsail control plane, correctness chain, adaptive transfer policy, and
reporting contract. The compatibility-preserving consolidation into one Rust
controller, one finite Rust worker, and one independent Rust guard is specified
in [`raw-sync-refactor.md`](raw-sync-refactor.md).

### `apps/carrack`

The Rust `carrackctl` uses the same versioned Cloudflare API as the control web
application and is the complete agent/operator surface on Hawk. A supervised
Rust `carrack-agent` maintains an outbound WebSocket through a per-agent
hibernatable Durable Object, with D1 sequence replay and HTTPS polling fallback.
The connection is notification transport, never command authority. Executor
workloads and their independent provider safety guards are separate internal
Rust binaries so controller failure cannot broaden an already dispatched
finite job.

## Logical storage layout

```text
/carrack/
└── <source>/
    ├── raw/
    │   └── <dataset>/<source-owned partitions>/<artifact>
    └── derived/
        └── <dataset>/<transform identity>/<partitions>/<artifact>
```

These are logical Carrack paths, independent of the active physical R2 key. Source-neutral transport maps them to
safe, injective local paths while preserving exact upstream provenance.

### Carrack identities

Carrack names source packages, binaries, operator terminology, schemas,
idempotency domains, AWS profiles, Lightsail users, and operational state.
Historical evidence remains immutable, but no retired product identity is an
active runtime alias.

## Publication sequence

1. Discover and pin immutable upstream identity.
2. Acquire into private local staging in the upstream region when egress cost
   or throughput makes that placement useful.
3. Decode and transform deterministically inside the provider crate.
4. Validate content, coverage, schema, ordering, and lineage.
5. Stage the immutable artifact in R2 and record it only after independent
   identity verification.
6. Materialize the frozen manifest on Hawk and independently rehash the exact
   local path set and every body.
7. Back up an immutable Hawk snapshot according to the dataset policy.
8. Allow only the Cloudflare retention controller to retire R2 bodies after
   Hawk, backup, hold, and safety-delay gates pass.

For Hyperliquid, source-region compute may be evaluated only when its actual
workflow complies with the service terms and is not a relay intended to avoid
another AWS service's data-transfer charges. Placement optimization never
changes source identity, allowance accounting, report, or retention contracts.
