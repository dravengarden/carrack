---
description: "Consult the semantic layout and physical index design before changing pack planning, sharding or member lookup."
---

# Cloud-drive pack, index, and layout design

## Status

This document refines the physical backup and retrieval model in
[`cloud-drive-backup-design.md`](cloud-drive-backup-design.md). It replaces the
assumption that every file belongs in a fixed-size sequential pack.

The design is source-neutral at the byte-transport boundary but allows a
provider-owned, versioned layout specification to describe useful retrieval
locality. It distinguishes index partitions, used to prune metadata, from pack
affinity, used to co-locate bodies. It does not make
a cloud drive, a local SQLite cache, or a semantic index authoritative for
Carrack raw membership.

## Decision summary

Carrack uses a hybrid immutable repository:

1. large or natively seekable files remain byte-identical standalone objects;
2. every provider dataset revision declares data-specific usage batches and
   allowed physical co-location from typed member metadata;
3. the generic planner places small files into rolling, immutable,
   range-readable packs without inventing data semantics;
4. an immutable logical manifest index describes provider-owned partitions and
   exact members independently from any backup destination;
5. each replica has a separate immutable location index that maps those member
   IDs to standalone objects or exact pack byte ranges;
6. Hawk materializes both portable indexes into SQLite for fast queries;
7. provider-owned layout metadata chooses usage batches and ordering, while the
   generic packer remains unable to parse source bodies; and
8. row-level or event-level indexes remain derived products and never gate raw
   preservation or backup correctness.

There is no universal pack size. A destination-independent dataset layout and
a replica-specific physical plan remain separate. The latter combines layout
affinity, member sizes, expected fetch shape, and the exact destination
capability generation. The Hyperliquid initial Aliyun profile uses a 1 GiB
maximum for aggregated small-file packs and leaves files at least 256 MiB
standalone. Its 768 MiB preferred target is only a ceiling: one finite backup
set may lower that soft target to expose the measured upload concurrency.

## Empirical calibration on Hawk

The accepted generation manifests on Hawk were measured again on 2026-08-09.
These are manifest-authoritative logical sizes, not directory estimates or
compressed ZFS allocation. They expose two sharply different storage shapes:

| Generation dataset | UTC days | Files | Logical bytes | File p50 | File max | Largest day |
|---|---:|---:|---:|---:|---:|---:|
| 2026H1 perp order book | 180 | 33,480 | 8,851,357,845 | 266,441 | 456,938 | 195 files / 58,853,446 bytes |
| Global multi-DEX perp order book | 168 | 49,223 | 11,262,912,621 | 247,403 | 456,155 | 342 files / 79,223,134 bytes |
| Spot order book | 168 | 41,430 | 1,876,491,135 | 18,796 | 415,157 | 288 files / 13,571,057 bytes |

The production official-archive materialization has a third shape: hourly
`l2Book` LZ4 fragments. One accepted 2026-03-17 batch contains 256 explicit
members and 75,514,972 bytes across hours 20 and 21, covering 193 distinct
market names. Its content-addressed upload-set manifest, rather than a
filesystem walk, is the membership source. These fragments use the same
`(dataset, DEX, market, UTC day)` usage batch as the daily Parquet order books,
but order each market's hourly fragments by event time inside the shared day
affinity. A market/day restore can therefore fetch only that market's
contiguous ranges. Planner v5 retains v4's rule that applies its preferred
target only before entering a new usage batch, so it cannot split one
market/day merely to balance packs; only the 1 GiB hard object bound or
member-count bound may force that split. Version five additionally represents
zero-byte members without creating fake remote payload objects.

The first production publication left this 75,514,972-byte finite set in one
75,588,920-byte pack. The publisher was configured for four objects, but one
large data object made the transfer sequential. Lane-aware replanning selected
an 18,901,404-byte soft target and produced four packs of
18,665,085-19,046,032 bytes. All 193 market/day selections remain one exact
Range at 1.00x amplification; the whole day remains 1.00x and changes only
from 19 to 20 bounded 4 MiB Range requests. Pack metadata remains 0.10% of
logical bytes.

The next independent production set contained 84,004,344 bytes. Calibration
selected a different 20,966,583-byte target and four 20.7-21.4 MB packs, while
all 193 market/day selections again remained one exact Range at 1.00x. Its
complete publication reached D1 verification in 254.315 s, compared with
403.252 s for the original one-pack publication; normalized stored-byte
throughput improved 76.328%. A real two-member `SOL` restore fetched one
content Range and reproduced both immutable source files exactly. See
the production pack-lane experiment.

The daily files are much larger. In the complete 2026H1 generation, asset
contexts have a p50 of 11,228,821 bytes, candles 24,139,148 bytes, and fills
281,286,826 bytes; the largest fill is 745,331,913 bytes. Global fills reach
962,595,870 bytes. These native daily Parquet files should not be wrapped just
to make the object count look uniform.

This evidence fixes the initial Aliyun shape:

- order-book `usage_batch` is `(dataset, dex, market, UTC day)`, matching an
  entity/day read;
- order-book `pack_affinity` is `(provider, dataset, schema, UTC day)`, allowing
  all compatible small market files for one day to share one physical object;
- daily fills and candles carry `PreferNative` and remain standalone;
- entity-major and time-major reads are both executable index projections; and
- exact Range support means one entity fetches only its own member range while
  a whole day becomes a few large sequential reads.

The complete 2026H1 input already exposes more than four independent objects,
so lane calibration keeps the 768 MiB ceiling unchanged. Its dry plan reduces
34,020 source members to 720 content objects: 180 daily order-book packs plus
540 native daily objects. The 180 order-book packs have
154-195 members and 22,526,860-58,908,384 stored bytes. A one-day time-major
read has 1.00x byte amplification; an entity-major day read is exactly one
16,070-456,938 byte Range request. The complete portable logical index is
5,687,340 bytes for 34,020 members, so rebuilding the local query projection is
small relative to the 67,477,387,286 data bytes.

## Separate the four decisions

Packing has four concerns that must not share one implementation boundary.

### Logical layout

Logical layout answers how a query can exclude irrelevant files. An index
partition may be narrow, such as `(dataset, market, UTC day)`, and its fields
remain provider and dataset knowledge.

The provider owns a versioned layout specification and, only when necessary,
an annotator that derives bounded file-level metadata. It never owns remote
object names, multipart upload, cloud-drive credentials, or retention.

### Semantic batching

Semantic batching answers which files are normally consumed together. It is
owned per `(provider, dataset, source schema)` rather than once per provider.
The layout emits a canonical `usage_batch_key`, total order, and a
`pack_affinity` boundary that states which usage batches may ever share a
physical object. These are different concepts:

| Identity | Meaning | Owner |
|---|---|---|
| usage batch | Data-specific retrieval or co-processing unit | Provider dataset layout |
| batch segment | Immutable members newly added to one usage batch by one backup set | Logical planner |
| pack affinity | Maximum semantic boundary within which segments may be co-located | Provider dataset layout |
| pack | Destination-specific immutable byte container | Generic physical planner |

One usage batch may require several packs because of object-size limits. One
pack may contain segments from several small usage batches only when their
declared pack affinity matches and the destination has verified exact Range
behavior. Fetch amplification is enforced later against the exact selected
ranges and optional coalescing gaps; using the complete pack size here would
incorrectly model an exact-Range destination as whole-object-only. A
whole-object-only destination keeps usage batches in separate packs.

### Physical packing

Physical packing answers whether a logical member is standalone or stored at
an exact range in a pack, whether compatible usage batches may be co-packed,
and where destination-size boundaries occur. This is generic, replica-specific
backup machinery. It consumes frozen semantic-batch records, destination
capability generation, and exact member bytes but does not import a provider
crate or inspect a body schema. Target bytes, maximum bytes, maximum members,
and the verified maximum Range length belong here, not in data semantics.
The policy constructor accepts the complete destination capability projection;
it never manufactures a provider generation or a default Range claim.

### Indexing

The logical preservation index answers which exact members exist and how to
select them. The replica location index answers where one destination stores
them. Both are mandatory and source-neutral at the transport boundary.
Optional semantic fields improve selection, but a missing or unsupported
semantic field cannot make raw bytes unrestorable.

An event-level, row-level, or strategy index answers different questions. It
belongs to provider processing and Corsair-facing derived data. It is
rebuildable from raw and cannot affect whether a backup replica is complete.

## Common member descriptor

The layout input is an explicitly enumerated, byte-pinned member set. A common
descriptor contains:

```text
logical_member_id
logical_path
source_dataset_id
physical_format
provider_schema_id
event_start_utc_ns
event_end_utc_ns
bytes
sha256
source_identity
```

These fields already closely match `GenerationArtifact`. Backup planning may
consume an accepted generation manifest or an equivalent raw-membership
manifest, but it must never rediscover membership by walking a directory or
listing a cloud drive.

Provider-specific annotations are typed scalar fields keyed by stable numeric
field IDs. Allowed scalar types are initially UTF-8, signed and unsigned
integers, booleans, fixed bytes, and UTC nanoseconds. Arbitrary provider JSON
is not a partition key and is not indexed by the core.

## Dataset layout extension

### Declarative layout specification

The common mechanism is a provider-owned `carrack-backup-layout/v2` document.
It declares:

- its provider, dataset, source schema, and immutable layout revision;
- typed source fields and stable field IDs;
- index-partition, usage-batch, and pack-affinity transforms such as identity,
  year, month, day, hour, truncate, or deterministic bucket;
- a stable total order within each usage batch;
- named executable access shapes, each with a typed exact-match tuple and
  common event-interval-overlap semantics;
- semantic standalone hints such as native seekability;
- forbidden co-location boundaries such as dataset, schema, tenant, or
  confidentiality class; and
- whether a semantic partition is sealed or can receive immutable late
  segments.

The generic evaluator implements the small closed set of transforms. It does
not parse paths with provider-specific regular expressions and does not know
that a format named `parquet` is self-indexed. The provider declares the
access shapes, batch keys, and standalone hints as semantic facts. Backup
freshness belongs to control-plane policy. Pack-size and member-count limits
belong to the replica physical plan; Range request size, coalescing gap, and
fetch-amplification bounds belong to the destination fetch policy.

For example, an initial candidate Hyperliquid order-book layout is time-major:

```text
index_partition = (source_dataset_id, dex, market, day(event_start_utc_ns))
usage_batch = (source_dataset_id, dex, market, day(event_start_utc_ns))
pack_affinity = (provider_id, source_dataset_id, provider_schema_id, day(event_start_utc_ns))
sort = (dex, market, event_start_utc_ns, logical_path, logical_member_id)
access time_major = exact(source_dataset_id) + event_interval_overlap
access entity_major = exact(source_dataset_id, dex, market) + event_interval_overlap
standalone_hint = none
late_members = new_immutable_segment

# Replica physical policy, not provider semantics:
target_pack_bytes = smallest calibrated value yielding one useful object per upload lane
target_pack_bytes_ceiling = 768 MiB
maximum_pack_bytes = 1 GiB
maximum_pack_members = destination_policy_value
co_pack_usage_batches = verified_exact_range_only
soft_target_boundary = between_usage_batches
```

The candidate must be calibrated against actual market/day and multi-market
fetches before acceptance. The exact published layout and physical-plan
documents, not this explanatory text, are the authority for a backup-set
generation.

Other datasets can select different layouts without changing the planner:

| Dataset shape | Illustrative usage batch | Physical consequence |
|---|---|---|
| Per-market order books | market and UTC day | Optimize market/day range retrieval |
| Large daily fills | source and UTC day | Keep native seekable files standalone |
| Opaque recorder segments | feed identity and bounded event-time window | Group using recorder metadata without parsing payloads |
| Universe or metadata snapshot | immutable source revision | Restore the small revision as one logical unit |
| Prefix-partitioned S3 archive | declared source partition and time window | Use catalog annotations; never infer from storage paths |

These are examples, not repository defaults. Each registered dataset freezes
its own typed layout revision and measured acceptance evidence.

### Frozen batching output

The data-specific extension produces canonical records rather than pack bytes:

```text
logical_member_id
layout_revision
index_partition_tuple
usage_batch_tuple
pack_affinity_tuple
batch_sort_tuple
access_keys = [(shape_name, exact_match_tuple, time_mode), ...]
standalone_hint
```

The complete records are content-addressed as one bounded-shard hierarchy. D1
stores its root, revision set, member and byte totals, and accepted producer
identity rather than one row per member. The replica planner consumes only this
frozen output. It cannot call back into provider code while writing or
uploading a pack, which makes retries independent from provider releases.

### Optional provider annotator

Some sources do not expose enough file-level metadata in their catalog. A
statically compiled provider annotator may read accepted local bytes in a
separate finite task and emit canonical annotations bound to the exact member
root and source schema.

The annotator is outside the packer and uploader. Its output is accepted only
when it covers the exact frozen members and its schema and executable digests
match the task. An annotator failure has two safe outcomes chosen by policy:

- delay optimized packing while retaining the raw Hawk copy; or
- use the generic path-and-size fallback layout and record that no semantic
  optimization was applied.

It must never cause a raw member to disappear. Content-derived row statistics
or searchable event indexes remain separate derived artifacts even if the
same provider scanner can produce them.

### Static registry and evolution

Carrack retains compiled provider crates rather than a runtime plugin ABI. The
`carrack-backup-layout` contract crate defines the closed layout document and
canonical record types. A composition registry resolves
`(provider_id, dataset_id, source_schema_id)` to an accepted layout-spec schema
and optional annotator kind. Adding a source or another dataset normally adds
one provider-owned layout document and, only if common metadata is
insufficient, a compiled annotator. It does not modify the cloud-drive adapter,
physical planner, pack writer, index format, or restore engine.

Every backup set pins the active layout-spec ID and digest plus a selected
layout-registry root covering exactly the specifications used by its current
and reused members. The complete compiled registry authorizes that selection,
but an unrelated newly registered dataset does not change the backup-set root.
Each logical member retains the revision that classified it. Changing index
fields, usage batching, pack affinity, ordering, or annotation semantics
creates a new layout revision for later members. Pack thresholds and
destination-capability adjustments create a replica physical-plan revision
instead. Old packs and indexes remain readable using the revisions stored in
their manifests; they are never reclassified or repacked under a new default.

Every registered layout must pass shared conformance vectors proving:

- exact input membership is covered once with no omission or duplicate;
- native Rust and Worker-Wasm evaluators produce identical canonical records
  when body annotation is not required;
- all keys use declared typed fields and form a deterministic total order;
- forbidden co-location boundaries cannot share a pack affinity;
- a late member creates a new batch segment rather than mutating an old one;
- unknown fields, layouts, schemas, and annotations fail closed; and
- old revision records remain decodable after a new revision is registered.

A native body annotator has separate golden vectors and emits only the same
canonical typed records. Its executable and output roots are frozen before the
generic planner runs.

## Physical content objects

### Standalone object

A standalone object contains exactly one accepted raw file with no wrapper and
the same SHA-256. This preserves native range access and allows a recovered
Parquet, LZ4, or other supported file to be handed directly to ordinary tools.

Standalone is preferred when any of these is true:

- the file is already large relative to the partition fetch unit;
- its native format has useful footer, row-group, stripe, or page indexes;
- expected reads normally consume the whole file;
- destination range behavior is weak and wrapping would increase recovery
  amplification; or
- adding the file would exceed a frozen pack boundary.

If a single source file exceeds the destination's object limit, its replica
physical plan uses ordered immutable extents only as a capability fallback.
Extents are reassembled and checked against the original file SHA-256 during
restore.

### Aggregate pack

`carrack-raw-pack/v2` is a minimal append-only range container:

```text
fixed header
exact member bytes concatenated without recompression
canonical recovery footer
fixed trailer: footer offset, length, digest, pack length, magic
```

The pack does not add a provider-specific record header before each body.
Offsets and lengths select the exact original bytes. The recovery footer lists
member ID, logical-path digest, offset, length, and SHA-256. Reading the fixed
trailer and then the footer is sufficient to reconstruct one pack when the
portable repository index is unavailable.

The footer is recovery evidence, not the normal query index. The normal index
is sharded across the complete backup set so Hawk does not need one remote
request per pack merely to discover membership.

Version 2 does not recompress member bodies. Small text metadata in manifests
is compressed separately. A future body-compression mode requires independent
frames and exact uncompressed-range metadata under a new pack-format version.

### Deterministic packing algorithm

For one frozen replica physical plan, the generic planner:

1. validates exact membership, layout-spec identity, and destination
   capability generation;
2. separates mandatory standalone members;
3. groups remaining new members into immutable segments by canonical
   usage-batch tuple;
4. orders each segment by the declared total order and logical member ID;
5. groups compatible segments by pack affinity without crossing any forbidden
   co-location boundary;
6. permits cross-usage-batch co-packing only under the frozen destination Range
   capability;
7. appends whole members until the next member would cross the maximum pack
   bytes or member-count bound;
8. seals the pack and starts another pack in the same affinity group; and
9. hashes the resulting segments, packs, footers, physical-location records,
   and complete replica plan with domain-separated SHA-256.

Version 2 never splits an ordinary member between packs. The same accepted
inputs, layout revision, exact destination capability generation, and packer
revision must produce the same plan and bytes on native Rust and the test
reference. Different destinations may use different physical plans while
proving the same logical membership root.

An active usage batch or affinity group never causes an already accepted data
pack to be rewritten when a late member arrives. A later backup set adds a new
batch segment, one or more new packs, and new manifest segments. Sealing or
metadata compaction may rewrite only index metadata, not accepted content
objects.

### Rolling incremental publication

An aggregate pack is a sealed physical object, not a semantic batch and not a
remote append log. Carrack never reopens, extends, truncates, or replaces an
accepted pack. For backup set
`n + 1`, the planner compares its exact logical membership with predecessor
`n`, reuses every unchanged member location, and constructs new content objects
only from members that do not yet have an accepted location in that replica.

The control plane freezes each finite batch segment and its physical-plan
revision. Its newly planned packs are sealed when the first applicable boundary
is reached:

- adding another whole member would cross the maximum bytes or member count;
- the affinity partition is declared closed;
- the policy's maximum unbacked age is reached; or
- the finite backup-set cutoff is reached.

The target pack size is an efficiency goal, not a publication prerequisite. A
tail below the target is still sealed at the age or backup-set boundary, so a
quiet partition cannot leave raw members pending indefinitely. Hawk may build
one pack in bounded local scratch with streaming I/O, but it must not buffer
the complete pack in memory or independently extend the control-plane cutoff.

Later members in the same usage batch create another immutable segment and its
new ordered pack or packs. For example, one semantic batch may resolve to
`segment-0001/pack-0001`, `segment-0001/pack-0002`, a small final
`segment-0001/pack-0003`, and, after closure,
`segment-late-0001/pack-0001`. These names are explanatory only; actual objects
are content-addressed. A new replica root references the previous packs plus
the new pack and its new location segment:

```text
root 40 -> pack A
root 41 -> pack A + pack B
root 42 -> pack A + pack B + tail C
root 43 -> pack A + pack B + tail C + late D
```

Publishing follows `seal locally -> hash and fsync -> upload or adopt the exact
content-addressed object -> verify -> publish immutable index segments ->
accept the new replica root`. Interruption before root acceptance resumes from
the SQLite journal. Adoption is allowed only when the complete remote identity,
length, and required byte verification match; an existing pack is never used
as a best-effort append target.

An implemented version-2 successor carries both an exact accepted predecessor
binding and the predecessor's flattened data-object authority. Its bundle
embeds the complete predecessor logical and replica indexes, proves that the
current member set is a strict byte-identical append, and asks the generic
planner to place only new members. Hawk uploads or exactly adopts only the
current transfer objects, combines old and new locations into complete current
roots, and persists those roots plus a new flattened content authority as the
only valid cache for the next successor. Restore consumes the flat current
authority and never replays the predecessor chain.

This keeps incremental cost proportional to new bytes. Backup cadence controls
the trade-off between freshness and small tail-pack count. Metadata compaction
may later collapse manifest segments without touching pack bytes. Repacking
accepted data, if ever justified, is a separate copy-verify-root-swap migration
with overlapping replicas and control-plane retirement; it is not incremental
maintenance.

## Portable immutable index

### Hierarchy

The remote repository index has a logical branch and a replica-location
branch:

```text
replica root
  -> logical manifest-list page(s)
       -> compressed logical-member shard(s)
  -> location manifest-list page(s)
       -> compressed replica-location shard(s)
            -> standalone object, pack range, or ordered extents
```

The backup-set logical root is small canonical JSON and pins:

- backup-set, predecessor, membership, and layout identities;
- complete member and logical byte totals;
- ordered logical manifest-list page identities;
- complete logical-manifest root; and
- destination-independent logical-index format versions.

A replica root pins that logical root plus destination generation, physical
plan and packer revisions, complete content-object and stored-byte totals,
ordered location manifest-list page identities, physical-location root, and
stable remote identity root.

A logical manifest-list page carries one bounded row per logical-member shard,
including its digest, byte length, member and byte counts, partition-spec ID,
and lower and upper bounds for indexed partition fields. A reader can prune
logical shards before downloading them.

Each logical-member shard is canonical JSON Lines compressed with zstd. It is
bounded to at most 8 MiB compressed in version 1 and contains sorted records.
Physical shards roll across adjacent ordered semantic partitions instead of
creating one object per partition. Their inclusive partition bounds support
metadata pruning, and exact selection filters the requested partition inside
the verified bounded shard:

```text
logical member identity and path
source dataset, format, schema, event bounds, size, SHA-256
layout revision and typed index-partition, usage-batch, pack-affinity,
and batch-segment tuples
```

Each replica-location shard is independently bounded and contains sorted
records:

```text
logical member identity
exact logical partition
storage kind: standalone | pack_range | ordered_extents
content object digest and exact remote identity digest
pack offset and length, or ordered extent locations
```

Location shards are scoped to exactly one logical shard and carry partition
summary bounds. One logical shard may map to one or more independently bounded
location shards. Selecting one logical shard therefore selects a bounded
location shard set rather than forcing a scan of the complete replica.

All roots and index layers are content-addressed and immutable. A destination
stores both branches so that its replica is independently restorable. D1
stores their accepted identities, roots, totals, and bounded content-object
receipts; it does not expand every logical member into a row.

### Incremental maintenance

Each backup-set logical root directly resolves its complete member set, and
each replica root directly resolves its complete physical locations. Restore
does not replay an unbounded chain of deltas.

Unchanged, sealed logical shards are reused by digest across backup sets. New
members write a new bounded rolling shard or immutable append segment, and the
new logical root references the appropriate old and new shards. The physical
shard boundary is independent from the semantic partition boundary. Late data
therefore adds metadata without changing earlier logical history.

Each destination independently reuses its unchanged content objects and
location shards. New members add replica content objects and location records
without repacking earlier bytes. A new cloud-drive adapter can choose another
physical plan and location root while proving the same backup-set logical
root.

Replica reuse requires the predecessor replica and its exact predecessor
logical index as one proof pair. A current logical root merely naming the old
logical-root digest is not enough to prove that a caller-supplied old replica
covered every old member. The validator first proves the old pair, then proves
the current logical root is an append-only successor, and only then reuses old
location pages and shards byte-for-byte.

When an active partition accumulates too many small segments, a metadata-only
compaction writes new complete logical and, when needed, location shards plus
new roots. It does not rewrite data packs. Old roots continue to reference the
old shards until their backup sets or replicas are separately retired by
control-plane policy.

This is closer to immutable snapshot manifest reuse than to a mutable global
database. It bounds remote metadata reads while avoiding a full index rewrite
for every increment.

### Hawk SQLite projection

Hawk maintains `backup-catalog.sqlite` as a disposable query projection, not a
portable authority. Its common tables index:

- logical path and member ID;
- dataset, physical format, and provider schema;
- event start and end;
- layout revision, index-partition tuple, and pack-affinity tuple;
- provider-declared access-shape name and exact-match tuple;
- usage-batch and immutable batch-segment identities;
- content-object identity, offset, and length; and
- backup-set reachability and verification state.

Every immutable logical member carries evaluated access keys from the exact
registered provider extension. The projection stores them in a generic
`access_keys` table keyed by shape name, canonical exact-match digest and JSON,
with the common event interval copied into a composite lookup index before
joining the replica location. A day query therefore scans the selected key's
overlapping interval rather than every historical member in that dataset. A
provider may build additional derived SQLite views, but those views are not
part of backup completeness.

Version 2 keeps only the primary partition bounds in remote shard descriptors;
alternate access shapes become indexed when the small portable logical index
is projected locally. The measured complete 2026H1 index is 5,687,340 bytes,
so a cold rebuild is cheaper than adding another remote object hierarchy now.
If measured cold-restore latency or portable-index bytes cease meeting the
restore objective, a later logical-index schema may add content-addressed
secondary access pages. That decision must be based on workload evidence and
must reuse member IDs rather than duplicate data objects.

To advance from one backup set or replica root to the next, Hawk compares
content-addressed manifest-list and shard identities, downloads only new
shards, joins logical members to replica locations in one transaction, checks
all roots and totals, fsyncs, and atomically advances the accepted-root rows.
The cache can be rebuilt from the remote roots and manifests or, more slowly,
from logical manifests plus pack recovery footers.

## Fetch behavior

### Fetch one exact file

1. Resolve the member through the local SQLite projection or the pruned logical
   manifest hierarchy, then join its selected replica location.
2. For standalone, download the exact remote object.
3. For a packed member, issue one exact HTTP Range for its offset and length.
4. Verify the original member SHA-256 before publication.

The caller does not download the whole pack when the adapter has proven exact
range support.

### Fetch a time window or partition

Use provider-declared access keys and the common event-overlap window in the
SQLite projection, or use logical manifest-list partition summaries for the
primary remote-pruned path. Join selected member IDs through location shards,
then group them by content object. The deterministic fetch planner splits large
members at the verified 4 MiB Aliyun Range limit and merges adjacent small
ranges only while both the frozen gap and fetched-to-requested amplification
bounds hold. Every response retains slice mappings back to member and extent
offsets. A response boundary may split a logical member when that fills the
remaining verified Range capacity; reconstruction slices make this exact and
avoid wasting one partial request per group of small files. Execute independent
reads concurrently under the Hawk bandwidth, memory, and provider-rate
controllers.

The adapter enforces the same capability maximum independently of the planner.
Its larger local response-memory ceiling is not permission to issue an
unverified Range request.

The Hyperliquid time-major projection makes a day restore mostly sequential
while the entity-major projection still fetches one market file by its exact
range. The complete 2026H1 calibration produced 720 time-major day selections:
request-count p50 10, p90 71, p99 104, and maximum 178, with 1.00x byte
amplification throughout. The high tail is native large fills split into
bounded ranges, not small-file overfetch.

### Full restore

Read the replica root first, then its logical and location manifest branches,
then stream each reachable content object. This publication order guarantees
that every object referenced by an accepted replica root was already uploaded
and verified. Full restore rehashes every pack or standalone object and every
reconstructed member.

### Destination without reliable Range

Exact range behavior is an adapter capability proven by a live canary. If it
is absent, that destination's physical planner uses a smaller whole-fetch
ceiling, may refine pack affinity by adding the dataset field, and may keep
more members standalone. It may refine but never coarsen the provider-declared
affinity. It must not pretend a partial restore is efficient merely because
another provider supports Range.

## Publication and correctness

Upload order is content objects, logical and location shards, their
manifest-list pages, and finally the replica root. The control plane accepts
the replica root only after it matches the frozen backup-set logical root and
all referenced object and index receipts verify. Cloud-drive directory listing
and same-name discovery are never commit authority.

The following roots remain distinct:

- logical membership root over source identities and exact member bytes;
- logical-index root over provider layout fields and logical members;
- layout-plan root over provider-owned partition decisions;
- replica physical-plan and location roots over content objects and exact byte
  ranges; and
- destination replica root over stable provider object identities.

Equality of counts, aggregate bytes, filenames, or one untyped digest cannot
substitute for these schema-qualified roots.

Packing, indexing, or semantic annotation failure never authorizes removal of
the Hawk raw copy. Only an accepted replica root bound to the exact backup-set
logical root and its required remote verification can satisfy a Phase 2 backup
policy; only the Cloudflare retention controller may then decide whether
staged R2 bytes can be retired.

## Formats considered

### Restic-style pack and external index

Retained in simplified form. Restic demonstrates immutable packs with a footer
that can reconstruct offsets, separate bounded index files, and a publication
order of packs, indexes, then snapshots. Carrack does not adopt content-defined
chunking, restic repository encryption, or blob deduplication in this phase.
Those would split native files, increase index cardinality, and solve a
different threat and retention model.

### Apache Iceberg manifest hierarchy

Retained as an indexing pattern, not as a table format dependency. Iceberg's
snapshot -> manifest list -> manifest hierarchy reuses unchanged immutable
metadata and stores partition summaries that prune lower-level manifests.
Carrack applies the same shape to byte-preserving backup objects using its own
small canonical contracts.

### ZIP or TAR

Rejected as the primary repository contract. ZIP has useful central-directory
random access but introduces ZIP64, timestamp, attribute, duplicate-name, and
cross-implementation canonicalization behavior that Carrack would still need
to constrain. TAR is excellent for sequential interchange but has no native
complete random-access index. Export tooling may produce either format from a
verified Carrack restore without making it the durable repository model.

### CARv2

Rejected for this phase. CARv2 adds a block index suitable for CID-addressed
content, but Carrack needs logical paths, source identity, file-level event
bounds, and unchanged native files. Adopting CAR would still require a second
path and semantic manifest and would encourage content chunking before a
measured deduplication need exists.

### SQLite as the remote authoritative index

Rejected, while retained as the Hawk cache. SQLite is a stable and useful
application file format, but uploading a newly modified monolithic database
for every backup increment causes avoidable remote rewrites and weakens
content-addressed manifest reuse. Immutable compressed manifests remain the
portable authority; SQLite provides local SQL query performance.

## Implementation order

1. Add `carrack-backup-layout` contracts, scalar values, index partitions,
   usage batches, pack affinities, transforms, layout validation, and native/
   Worker-Wasm conformance vectors.
2. Add dataset-specific Hyperliquid layout specifications using existing
   generation artifact metadata, then measure representative retrieval shapes;
   do not add a body-reading annotator initially.
3. Add `carrack-backup-index` logical and replica roots, manifest lists,
   logical-member and location shards, pruning, and SQLite projection
   contracts.
4. Add the standalone planner and `carrack-raw-pack/v2` streaming writer,
   trailer/footer recovery, exact range extraction, and corruption tests.
5. Run a local dry plan over an exact Hawk generation manifest and record object
   count, pack-size distribution, index bytes, plan time, peak RSS, and random
   and daily fetch amplification.
6. Only then connect the frozen objects and indexes to the Aliyun canary
   adapter and verify full and partial restores through real provider Range
   behavior.

Current repository status:

- steps 1 and 2 are implemented with native and Worker-Wasm gates;
- step 3 now includes immutable logical roots, replica roots, bounded
  manifest-list pages, zstd logical and location shards, append-only artifact
  reuse, exact partition pruning, full corruption validation, golden vectors,
  and an atomically replaceable disposable Hawk SQLite projection with exact
  root identity, normalized extents, provider-declared access-key lookup,
  indexed partition lookup, and rollback tests;
- step 4 now includes a deterministic source-neutral physical planner,
  byte-identical standalone and ordered-extent fallbacks, complete-object size
  accounting, Range-aware cross-usage-batch packing, and the streaming
  `carrack-raw-pack/v2` writer, canonical footer/trailer recovery, exact range
  extraction, corruption tests, and frozen golden roots;
- the native fetch planner groups selected locations by immutable object,
  splits requests at the frozen destination Range limit, coalesces adjacent
  ranges under explicit gap and amplification bounds, and preserves exact
  member reconstruction slices; and
- step 5 has exact local evidence for one 34,020-member, 67,477,387,286-byte
  historical exploratory Hyperliquid generation. The current Range-aware dry
  plan has 10 shards, 5,687,340 portable index bytes, 180 order-book packs,
  540 standalone daily objects, and 1.00x fetch amplification for every
  calibrated entity-major and time-major daily selection. See
  the 2026-08-03 cloud drive pack dry plan report.
  Raw-body restore sampling and an accepted production generation remain part
  of the next canary gate; and
- the source-neutral `carrack-cloud-drive` boundary now freezes adapter
  capabilities, brackets every multipart side effect with append-only state,
  and validates its `SQLite` recovery chain and receipt bindings;
- `carrack-cloud-drive-aliyun` implements the byte-transport boundary and a
  live-canary-verified encrypted refresh-credential source; its verified Range
  behavior is not yet a production capability generation or production task
  wiring; and
- production cloud-drive I/O, D1 replica acceptance, and retention behavior
  remain inactive. These local contracts cannot delete an object or change an
  active recorder.

## Research references

- [restic repository and pack design](https://github.com/restic/restic/blob/master/doc/design.rst)
- [Apache Iceberg specification](https://iceberg.apache.org/spec/)
- [Apache Iceberg metadata pruning](https://iceberg.apache.org/docs/latest/performance/)
- [Apache Parquet concepts](https://parquet.apache.org/docs/concepts/)
- [Aliyun PDS resumable and range download guidance](https://help.aliyun.com/zh/pds/drive-and-photo-service-dev/user-guide/file-download-for-deverloper-edition)
- [IPLD CARv2 specification](https://ipld.io/specs/transport/car/carv2/)
- [SQLite as an application file format](https://www.sqlite.org/appfileformat.html)

The Aliyun PDS documentation establishes that the related drive service can
use HTTP Range for resumable downloads. Carrack must still prove the exact
Aliyun Drive Open API endpoint, signed download URL, short-response, expiry,
and retry behavior in its own official-API canary before enabling packed
partial restore.
