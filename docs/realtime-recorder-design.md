---
description: "Consult the schema-agnostic recorder design before changing capture, rotation, compression or upload."
---

# Lightweight schema-agnostic recorder design

## Purpose

Carrack recorders preserve received exchange data with the least possible work
on cheap regional machines. They deliberately do not parse, normalize,
validate, deduplicate, enrich, or interpret market payloads.

The contract is:

> Once a complete WebSocket application message is received, preserve its exact
> payload bytes, opcode, order, connection identity, and receive timestamps in a
> durable segment. Exchange schema interpretation happens only on Hawk.

A future exchange field addition, type change, or JSON layout change must not
require a recorder release. A Hawk processor may fail loudly on the new schema
while the opaque source bytes remain staged in R2 and retained locally according
to spool policy.

This boundary cannot protect bytes the exchange never sent or bytes lost before
the local WebSocket stack received a complete message. Carrack therefore records
connection and backpressure evidence so probable capture gaps are visible.

## Process separation

Recording, compression/upload, telemetry, and processing are separate failure
domains:

```text
exchange WebSocket
  -> carrack-recorder          high-priority opaque disk writer
  -> immutable .sealed files
  -> carrack-segment-relay     low-priority compression and R2 upload
  -> R2 staging
  -> Hawk materializer
  -> Hawk schema processor
  -> Hawk and cloud-drive backup
```

Only `carrack-recorder` owns active segment creation and rotation. The relay
never opens a `.current` file. The recorder never compresses, uploads, calls
R2, parses JSON responses, or waits for the relay.

The Rust `carrack-recorder` library now owns the reusable append, checksum,
seal, receipt, verification, and crash-recovery mechanics. A provider supplies
only its compiled `SegmentContract` schema identities and selected-member
metadata. Hyperliquid keeps its deployed v1 wire names and receipts through
that binding; another realtime connector must reuse the library rather than
copying its rotate path.

The recorder and relay use separate systemd units and cgroups. A relay crash,
R2 outage, codec bug, or schema processor failure cannot stop the recorder.

## Subscription specification

Provider discovery and control-plane planning produce an immutable
`RecorderSpec`. The generic recorder consumes it without understanding market
semantics:

```text
source and feed identity
WebSocket URL and allowed TLS identity
non-secret headers and credential references
exact ordered on-connect outbound messages
optional exact application heartbeat message and interval
connection and read deadlines
maximum received message bytes
segment size and age limits
local spool and emergency policy
subscription-set digest
spec generation and expiry
```

For Hyperliquid, a provider-owned discovery task may parse market metadata and
construct exact subscription request bytes. That parser is not linked into the
recording hot path. The recorder merely sends the configured bytes after each
connection and records every received application message, including subscription
responses and errors, as opaque payload.

Changing the exchange payload schema does not change the spec. Endpoint,
authentication, WebSocket handshake, subscription request, or heartbeat
protocol changes may require a new provider spec generator, but still do not
require a raw payload parser in the recorder.

The Hyperliquid selection contract currently admits `trades`, `l2Book`, and
`activeAssetCtx`. The last feed is the prospective source for per-market
funding, open interest, premium, oracle, mark, mid, and impact-price context.
Builder-deployed perpetuals retain their DEX-qualified market name, for example
`xyz:XYZ100`; processors must preserve that coordinate. A context campaign
must use an exact all-perpetual selection generated from `allPerpMetas`, not
the combined spot-and-perpetual catalog. Adding this feed to production must
use a separate recorder identity or the accepted overlap-and-handoff protocol;
it must not restart an active recorder.

Generate a create-new selection and retain the printed semantic digest:

```bash
cargo run -p hyperliquid-provider \
  --bin carrack-hyperliquid-context-selection -- \
  --output /path/to/all-perp-active-context-selection.json
```

The generator rejects malformed responses, duplicate market coordinates,
unsafe names, noncanonical membership, and more than 1,000 subscriptions. Its
receipt binds both the semantic selection digest used by the recorder and the
SHA-256 of the exact manifest bytes.

## Recorded identity

Carrack records complete WebSocket application messages after WebSocket framing
and any negotiated transport extension has been handled by the protocol stack.
It is not a packet capture and does not preserve TCP segmentation or WebSocket
fragment boundaries. It does preserve:

- exact text or binary application payload bytes;
- ping, pong, and close payloads when exposed by the WebSocket stack;
- application-message order within one connection;
- connection epoch and per-connection sequence;
- wall-clock and monotonic receive timestamps; and
- the immutable recorder specification digest.

Recorder-generated connection, rotation, backpressure, and error events are
written to a separate local operational event stream. They are not mixed with
exchange raw records.

## Segment format v2

The source-neutral v2 container uses a small binary header:

```text
magic and container version
source, feed, recorder, shard, and segment IDs
recorder release and RecorderSpec digests
connection-independent segment open wall and monotonic times
record encoding and checksum identities
```

It does not repeat a full market catalog or subscription list in every segment.
Those live in D1 under the referenced `RecorderSpec` digest.

Each record is:

```text
kind: u8
flags: u8
connection_epoch: u64
connection_sequence: u64
receive_wall_ns: u64
receive_monotonic_ns: u64
payload_length: u32
payload: [u8; payload_length]
crc32c: u32
```

The checksum covers the fixed header and exact payload. Fields are fixed-width
little-endian values with explicit bounds. The container does not depend on the
payload being UTF-8, JSON, or any known exchange schema.

A sealed receipt records:

```text
segment identity and path
container schema
spec and recorder release digests
first and last connection sequence by connection epoch
record and payload byte counts
opened and sealed times
exact uncompressed file length
SHA-256 of exact uncompressed segment bytes
recovery classification
```

## Disk hot path

The production writer avoids per-record serialization and whole-record copies:

1. Receive the WebSocket message into a library-owned byte buffer.
2. Construct the fixed record header on the stack.
3. Update CRC32C and segment SHA-256 incrementally over header and borrowed
   payload slices.
4. Append header, payload, and checksum with vectored or buffered sequential
   writes.
5. Release the message buffer immediately after the append completes.

There is no `serde_json`, market lookup, allocation proportional to the catalog,
compression, remote request, or log formatting in this path. Metrics are simple
integer counters sampled by the telemetry agent outside the frame loop.

The current prototype allocates an encoded `Vec` containing a second copy of
every payload. Production v2 must replace that implementation and must benchmark
allocation count, copied bytes, writer latency, and CPU per GiB before rollout.

## Buffering and backpressure

The recorder uses a byte-bounded queue rather than a record-count queue because
message sizes vary. Initial tuning targets a small fixed bound, measured on the
actual cheapest instance, rather than a buffer that grows with traffic.

It never intentionally drops a raw record to reduce pressure. Queue thresholds
produce warning and critical metrics. If the writer cannot keep up, the reader
eventually applies socket backpressure; that is observable risk, not proof of
losslessness.

Required metrics include:

```text
received messages and payload bytes
written records and bytes
last received and last durable sequence
queue bytes, high-water mark, and oldest age
writer call and sync latency
event-loop lag
connection duration, reconnects, and downtime
segment rotation latency
disk free, inode free, and spool age
process CPU, RSS, faults, and cgroup throttling
```

`received - written`, a growing queue, an old queued record, event-loop lag,
CPU throttling, disk latency, reconnects, or a stale last-message time makes a
capture gap increasingly likely and raises an alert. The recorder does not need
to parse exchange sequence fields to provide this operational judgment.

## Durability and rotation

Active files use `.current`; only immutable files use `.sealed`.

The writer periodically calls `fdatasync` using a configurable time and byte
threshold. The default target is one second, but the real cheapest-instance
benchmark determines whether a shorter interval is safe. This bounds the local
power-loss exposure without syncing every message.

Rotation is owned by the writer:

```text
open and validate next .current
switch subsequent records to it
flush and fdatasync previous file
write final receipt
rename previous .current to .sealed
fsync directory
publish segment_sealed operational event
```

Sealing work runs outside the WebSocket read loop. A slow `fsync`, SHA finalization,
receipt write, or directory sync must not pause receipt of later frames.

On restart, recovery scans every `.current` from the last known good offset,
validates fixed bounds and CRC32C, truncates only an incomplete final record,
recomputes the segment SHA-256, and seals it with a `crash_recovered` receipt.
Corruption before the final incomplete record quarantines the segment and raises
an alert; it is never silently skipped.

## Recorder runtime profile

The recorder uses one small Tokio runtime and avoids task fan-out proportional
to markets or messages. Subscription requests may be prepared as one immutable
byte set and sent sequentially at connection setup. The steady state consists
of one socket read path and one sequential writer path per connection shard.

The initial resource policy for a 512 MiB-class worker is conservative and must
be replaced by measured values:

```text
bounded recorder queue: 8-32 MiB
no unbounded log or metrics channel
one active and at most one sealing segment per shard
single allocator arena group appropriate to available CPUs
no compression threads in the recorder cgroup
no uploader memory charged to the recorder cgroup
```

Carrack retains `tikv-jemallocator` as an opt-in production allocator. The
recorder uses a low arena count and short dirty/muzzy decay chosen from RSS and
CPU measurements. Jemalloc is not assumed to be faster merely because it is
present; the release gate compares it with the system allocator on the exact
workload and machine.

Jemalloc-enabled Carrack binaries compile a memory-constrained fallback policy:
one arena, one optional background purge thread, a one-second dirty-page decay,
and immediate muzzy-page decay. The TiKV runtime-support feature is required;
setting `background_thread:true` without compiling that support does not enable
the thread. Because TiKV jemalloc uses the `_rjem_` symbol prefix, a service may
override individual keys through `_RJEM_MALLOC_CONF` after sustained workload
measurements. Plain `MALLOC_CONF` does not configure these prefixed binaries.

Operational memory diagnosis must distinguish allocator RSS from reclaimable
cgroup page cache. Recorder, relay, and materializer services perform sustained
file I/O, so `memory.current` can be much larger than process `VmRSS` while
`memory.stat` attributes the difference to inactive `file` pages. Alerts must
report at least anonymous memory, file cache, process RSS/high-water mark, and
cgroup memory pressure; file cache alone is not an allocator-leak signal.

## Compression and relay

`carrack-segment-relay` processes immutable sealed segments oldest-first. It
has three streaming phases:

```text
verify uncompressed receipt while reading
  -> stream lossless compression into a local .partial file
  -> fsync and atomically promote compressed file
  -> stream compressed file into a single R2 PUT
```

It never reads a complete segment or compressed object into memory. Compression
and upload buffers are fixed and reused. The Rust relay hashes the compressed
staging file, streams it through the signed request with a fixed 256 KiB body
chunk, and incrementally hashes the remote readback.

The initial preferred codec is single-threaded Zstandard at level 1. It provides
substantially better JSON compression than a raw copy while retaining high
throughput. The release benchmark also measures Zstd fast negative levels and
LZ4 on actual Hyperliquid segments. A codec is selected by measured:

```text
compressed bytes saved per CPU-second
compression throughput under cgroup quota
peak RSS
upload wall time
Hawk decompression throughput
```

Codec, level, library version, and all compressed/uncompressed hashes are stored
with every staged object. The format permits `zstd`, `lz4`, and `none`; changing
the configured codec never changes the uncompressed segment identity. The
initial default remains `zstd level 1` until real cheapest-instance evidence
justifies another choice.

Segments remain below the configured single-PUT threshold. The relay supplies
`Content-MD5` and an exact content length so R2 validates transport integrity,
then performs the configured remote readback and records returned object
identity and metadata. After a finite relay pass it publishes one immutable
`carrack-segment-upload-set/v1` manifest containing the exact sorted receipts.
The manifest key is content-addressed by its full SHA-256 and is accepted only
after byte-identical readback. D1 stores the task-level manifest identity, not
one row per segment.

## Resource isolation

Recorder work has priority over relay and telemetry work. A representative
systemd policy is:

```text
carrack-recorder:
  high CPUWeight and IOWeight
  protected MemoryLow
  bounded MemoryMax with alert headroom
  no restrictive CPUQuota that can create capture lag

carrack-segment-relay:
  low CPUWeight and IOWeight
  explicit CPUQuota
  strict MemoryHigh and MemoryMax
  low-priority network rate limit
  one compression and one upload operation at a time

telemetry-spool-agent:
  lower weights and bounded spool
```

Exact values come from the two real cheapest Lightsail workers. When the machine
is pressured, relay yields CPU, memory, disk, and network to recording. It slows
or stops before the recorder does.

The relay has no automatic concurrency increase. The control plane may adjust
its CPU quota or codec only through a measured placement/config generation. A
backlog is acceptable while local disk remains within policy.

## Local spool and R2 outage

The local spool accounts separately for:

```text
active recorder files
sealed uncompressed files
compressed relay staging
upload receipts and retry state
telemetry
```

The relay removes compressed temporary files after verified R2 acceptance. A
sealed uncompressed segment remains until its R2 receipt is accepted by D1 and
the local deletion safety delay passes. R2 data remains until Hawk and required
cloud-drive backups verify it.

During R2 failure, the recorder continues until the raw spool reaches warning,
critical, and emergency thresholds. Recovery uploads oldest-first with rate
limits and does not burst CPU or network. Telemetry is discarded before raw
records. Raw overflow follows an explicit dataset policy and creates a durable
alert; the implementation never pretends an overflow deletion was lossless.

## Hawk processing boundary

Hawk receives the bucket, immutable upload-set key, and expected manifest
SHA-256 from a control-plane assignment. It never discovers membership with an
R2 list. The source-neutral materializer verifies the manifest, streams each
exact compressed object into private partial state, verifies compressed
transport identity, decompresses it, verifies the uncompressed segment
SHA-256, syncs it, and atomically promotes it. An interrupted run reuses a final
file only after rehashing it completely. The provider-owned processor may then
verify record CRC32C and interpret the opaque payload.

A processor owns exchange schemas, sequence semantics, normalization, quality
rules, and derived outputs. Processing failure records:

```text
processor release and schema
source segment identity
record offset and connection sequence
error classification
retry and quarantine state
```

It does not delete or mutate raw segments. A corrected processor can replay the
same accepted raw input. Thus an exchange schema change creates a visible Hawk
processing failure without interrupting collection or destroying evidence.

## Production acceptance

Before declaring the recorder generally available, test on the actual cheapest
instance for at least a representative full day and record:

- all subscribed markets and feeds, including third-party DEX feeds;
- input and compressed bytes per minute and day;
- recorder and relay CPU separately, including quota throttling;
- RSS, allocation rate, queue high-water mark, and page faults;
- writer, sync, rotation, compression, and upload latency distributions;
- disk and network throughput and backlog recovery behavior;
- codec ratio and CPU-seconds per GiB;
- reconnects, downtime, probable-gap indicators, and processor replay;
- R2 outage and local spool exhaustion drills; and
- crash recovery at every segment and upload transition.

The acceptance gate prefers the lowest sustained resource use that keeps the
recorder queue near zero and leaves clear CPU, memory, disk, and network
headroom. Peak benchmark throughput is not the objective.

## Delivery order

1. Define the source-neutral `RecorderSpec` and v2 binary container with golden
   vectors and forward-compatible readers.
2. Separate provider discovery/spec generation from recorder execution.
3. Replace per-record full payload copies with borrowed vectored writes.
4. Separate raw records from operational events and move metrics off the hot
   path.
5. Add `.current` crash scanning, truncation, and quarantine tests.
6. Replace whole-file relay buffering with streaming compression and upload.
7. Benchmark Zstd level 1, Zstd fast modes, LZ4, and no compression on the
   actual cheapest Lightsail and retained raw samples.
8. Apply cgroup isolation and prove relay pressure cannot starve recording.
9. Run R2 outage, process crash, machine reboot, disk pressure, and schema-change
   replay drills before GA.
