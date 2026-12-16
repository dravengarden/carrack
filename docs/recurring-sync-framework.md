---
description: "Read the finite-job and reporting contracts before changing recurring raw synchronization."
---

# Recurring raw synchronization framework

> **Control-plane transition:** The correctness, accounting, finite-job, and
> report contracts in this document remain required. Hawk-controlled scheduling
> is superseded by the Cloudflare Worker and D1 design in
> [`cloudflare-control-plane-design.md`](cloudflare-control-plane-design.md).
> Hawk becomes an intermittently available materializer and backup worker.

## Goals and ordering

The framework optimizes in this strict order:

1. Preserve a byte-for-byte raw copy on hawk and produce independently
   replayable correctness evidence.
2. Fail closed before AWS transfer allowance or the approved cost ceiling can
   be exceeded. Expensive egress overage is never a speed tradeoff.
3. Maximize verified throughput inside the first two constraints.

R2 is a staging layer. It may be deleted only after one committed source
snapshot has an exact verified R2 object set and an exact fully rehashed hawk
tree.

## Control and data planes

Cloudflare Worker and D1 are the authoritative controller. Provider code may
list business-specific source objects on Hawk when credentials are local, or on
a regional executor when locality and transfer cost favor it. That executor
submits bounded observation pages; it cannot commit a catalog epoch, advance a
cursor, declare removals, or create transfer work. D1 accepts a complete
observation, promotes its catalog changes, computes the authoritative diff, and
only then schedules source-neutral finite jobs.

```text
control plane schedules a discovery run and chooses an eligible executor
  -> Hawk or a regional executor lists bounded source-observation pages
  -> D1 seals the complete observation and atomically promotes catalog changes
  -> control plane derives the canonical delta and byte-balanced finite jobs
  -> allowance reservation and cost gate
  -> dispatch one immutable job to an idle Lightsail worker
  -> worker streams exact S3 objects to R2 and writes a verified ledger
  -> control plane accepts job receipts and Hawk reconciles the exact byte set
  -> hawk materializes the cumulative R2 manifest
  -> hawk rehashes every final file and exact path set
  -> control plane accepts the completion report and advances dataset state
```

Lightsail workers are long-lived infrastructure but jobs are short-lived and
finite. OpenTofu owns instances, static service configuration, disk, tags, and
network policy. It does not own dataset cursors or daily schedules.

The control plane authorizes a strict `carrack-lightsail-transfer-job/v1`
document and an exact manifest. A credential-local dispatch executor may stage
that authorization and start the worker service, but cannot alter it. The job
pins manifest SHA-256,
exact object and byte totals, not-before, deadline, source and destination,
checkpoint identity, and hard limits for objects, one object, source bytes, and
destination bytes. Unknown fields, duplicates, changed totals, unsafe paths, or
expired jobs fail before credentials or network clients are loaded.

Immediately before staging, an authorized Hawk executor may derive a
short-lived STS source-read
session from the exact manifest and reviewed public source-scope configuration.
This removes periodic UI/token preparation: the AWS credential stays on Hawk,
the worker receives only object reads within its source scope, and the
job environment is deleted when the finite unit exits.

The worker never lists the source, chooses a date, computes newest-first
priority, claims a later job, or relaxes a limit. If hawk crashes, it can finish
only the current job and then becomes idle. The systemd template consumes a
one-shot dispatch marker, has `Restart=no`, deletes the remote job credential
file on exit, and retains the manifest, ledger, and logs for reconciliation.
Retry accounting and the absolute deadline remain local circuit breakers.

An authorized planner executor creates exact candidate worker manifests with:

```bash
carrack-shard-plan-rust \
  --manifest /path/to/append-only-delta.jsonl \
  --shards 3 \
  --output-directory /private/campaign/jobs
```

The control plane accepts the plan identity before dispatch. The resulting plan
records each shard path and SHA-256. Only that shard file, not the complete
source snapshot, is copied to its worker.

## End-to-end correctness

Correctness is a chain of independently checkable claims, not one provider
metadata field:

1. **Source discovery:** pagination completes and the canonical source
   snapshot fixes bucket, key, version, ETag, size, and observation metadata.
   Its manifest, transfer-identity root, and metadata root each declare a
   supported canonical encoding; untyped source digests fail the report gate.
2. **S3 read:** the worker uses version ID or `If-Match` when available,
   validates response length and ETag, and streams every byte through MD5 and
   SHA-256 before accepting the object.
3. **R2 write:** single PUT uses Content-MD5 and create-only semantics. The
   worker HEAD verifies length, ETag, source identity, manifest digest, MD5,
   and SHA-256 metadata. Multipart support must retain per-part checksums and a
   full SHA-256; multipart ETag is never treated as MD5.
4. **Fleet union:** hawk proves job manifests are disjoint and complete, each
   ledger is bound to the correct job and source snapshot, and computes an
   object-set root from destination key, size, and full SHA-256. New evidence
   declares `carrack-object-set/v1`: a domain-separated, key-sorted,
   length-prefixed binary encoding with unsigned 64-bit big-endian lengths and
   sizes. Delimiter-concatenated roots are historical evidence only.
5. **R2 set:** a complete paginated R2 LIST proves the scoped prefix has the
   expected keys, sizes, and expected ETags. This is an inexpensive membership
   proof, not a substitute for the fleet's full-body SHA-256 root. HEAD is
   reserved for changed/new objects and targeted audit rather than used as
   daily discovery.
6. **R2 read:** the materializer uses conditional full or Range GETs. Every
   range validates status, Content-Range, length, ETag, and its local receipt.
7. **Hawk body:** assembled partials are synchronized, fully SHA-256 hashed,
   and atomically renamed only on a manifest match. A separate final pass
   rehashes every file and rejects missing, duplicate, extra, symlink, size, or
   digest mismatches.
8. **Root equality:** S3-to-R2 fleet root and R2-to-hawk materializer root must
   declare the same supported encoding and match exactly. Matching digests
   without their algorithm identity, or matching counts and byte totals alone,
   is insufficient.

For an append-only source, a cumulative committed snapshot defines the exact
hawk tree as known at one observation. Later source appends do not invalidate
that historical claim. Replacements and removals never silently mutate prior
raw files.

## Adaptive R2-to-hawk transfer

Scheduling separates small-object concurrency from large-object intra-file
parallelism.

- Objects below the current threshold use one full GET. Global concurrency
  feeds independent Kyle shards and avoids Range setup overhead.
- Large objects use preallocated same-filesystem partial files and bounded
  disjoint ranges. Receipts bind object identity, ETag, offset, length, and
  range SHA-256. Restart rereads and rehashes completed offsets before reuse.
- The default threshold is 64 MiB, range size is 32 MiB, and maximum ranges per
  object is eight. These are initial control values, not fixed product limits.

Kyle's pool is discovered dynamically. A pool of 64 or 128 Durable Objects may
be used when it produces measured end-to-end gains, but the scheduler never
assumes pool cardinality equals useful concurrency.

Adaptation occurs per control window, not per file:

1. Maintain an immutable active-shard selection snapshot for the hot path.
2. Aggregate verified bytes, request duration, retries, 429/5xx/timeouts, and
   range tail latency over a minimum time/completion window.
3. Increase global concurrency or ranges per large object only when verified
   throughput improves materially and error rate remains low.
4. Stop increasing after two plateau windows. Reduce quickly on throttling,
   timeout growth, or worse p95 completion time.
5. Reserve a small exploration share so previously slow shards can recover.
   Rebuild shard weights between windows; never sort the pool for every small
   object.
6. Bound concurrency by discovered healthy shards, file descriptors, memory,
   disk write pressure, and the job's network/cost ceiling.

The acceptance metric is verified MiB/s, not response starts, combined ingress
plus egress, or bytes later discarded by checksum failure.

## Logs, rollups, and agent reports

Every stage emits versioned JSONL events to local runtime state. Events include
run/job IDs, code revision, configuration digest, snapshot roots, object/range
identity, selected shard, attempt, verified and attempted bytes, monotonic
duration, response class, retry reason, and concurrency window. They never
contain credentials, signed URLs, or authorization headers.

High-volume events are not committed to Git. Each control window emits a small
rollup with:

- verified and attempted bytes;
- median, p90, p95, and p99 duration;
- retry and error rates by category;
- concurrency and healthy pool size;
- per-size-class and full-versus-range throughput;
- shard selection and exploration counts;
- disk/hash time separated from network time.

The final campaign report committed to the catalog contains:

- source observation and canonical roots;
- exact S3-to-R2 ledger root and R2 inventory result;
- exact R2-to-hawk root and final local verification;
- AWS allowance reservation, NetworkIn/NetworkOut observations, compute cost,
  transfer cost, R2 operation/storage estimates, and whether billing remains
  estimated;
- throughput summaries and bounded failure examples;
- code revisions and complete evidence-file SHA-256 references;
- explicit `provisional`, `committed`, or `rejected` state and rejection
  reasons;
- machine-generated tuning observations for the next run.

Finite-window data and completion receipts promote the canonical
`object_set_schema` and `object_set_sha256` alongside the hashes of their
nested evidence files. Reconciliation rejects a fleet verifier that does not
prove the exact immutable manifest, totals, allowed destination actions, and
`carrack-object-set/v1` root before writing either receipt. This keeps
the fast agent-facing report self-describing without replacing the immutable
worker ledgers, R2 inventory, or body samples it references.

Agents may use reports to propose threshold, range size, concurrency, or pool
changes. No report-driven optimization may automatically weaken checksum,
snapshot completeness, job limits, safety reserve, or the expensive-egress
circuit breaker.

## Daily operation

Each dataset has a Cloudflare schedule. A run creates one D1 discovery identity
and leases bounded listing work to an eligible Hawk or regional executor. Only
after every page is accepted does the control plane seal the observation,
promote the catalog epoch, derive an append-only delta, refresh or request AWS
metrics and billing, reserve allowance, and dispatch jobs that fit. Repeated
schedule invocations are idempotent and reconcile existing work before creating
anything.

Before advancing either catalog pointer, an assigned verifier runs
`carrack-snapshot verify` against the exact observation descriptor and
canonical manifest bytes and reports the result to the control plane. Sorting
during load, permissive JSON parsing, or Git blob integrity alone must never
turn a non-canonical file into an accepted snapshot.

Workers publish periodic ledgers and a final summary to a private control
prefix so hawk can recover after interruption. Checkpoints are evidence copies,
not a queue: workers cannot discover or claim work from that prefix.

Monthly allowance projections are rebuilt from immutable accounting events.
Reservations remain charged until a later complete AWS metric observation
covers them. Delayed billing can keep a run provisional but can never authorize
additional bytes.

### Finite-window queue controller

The operator window queue is the source-neutral bridge between a
provider's frozen object windows and the reusable Lightsail fleet. Its local,
gitignored queue document contains only ordered run IDs, complete manifests,
exact shard plans, and paths to reviewed transfer inputs. Provider discovery
and newest-first ordering happen before this boundary.

The controller validates every queued window before making an AWS mutation,
binds the queue ID to the exact queue-file SHA-256, and rejects any later edit
under that ID. A new or extended campaign therefore gets a new queue ID. It
also rejects a deployment or completion receipt after the first unfinished
window, so no second finite window can overlap an in-flight one.

One invocation does exactly one of these things:

- reconcile the earliest deployed window and stop while R2 checkpoints,
  post-completion metrics, or the R2-only proxy are pending, while checking
  every active shard against its deployment-time network baseline first;
- observe the current allowance pool and stop before dispatch when the
  remaining unreserved bytes do not fit;
- verify current Lightsail billing still reports zero transfer cost, complete
  any crash-interrupted reservations, issue a bounded source-read session, and
  dispatch the single current window; or
- report that the finite queue is complete.

This ordering makes an interrupted reservation recoverable without double
charging it. A crash after deployment is also safe: the next invocation sees
the immutable deployment receipt and enters reconciliation. Hawk never stages
the next window until the current completion receipt proves R2 membership,
body samples, delayed network metrics, zero observed transfer cost, and durable
allowance release.

The reusable-fleet watchdog must not reuse a prior window's baseline. During
an in-flight window the queue controller runs `check-circuit-breaker` with the
task-specific policy frozen by deployment for each worker. This preserves the
per-window output and total-network fuses while allowing legitimate cumulative
fleet traffic to exceed the first window's ceiling.

Runtime state lives under `runs/queues/<queue-id>/`. `binding.json` fixes the
queue and immutable-input digests; `inputs.json` fixes the fleet, its allowance
policy, the finite-job policy, source scopes, manifests, and plans;
`latest.json` is the current agent-facing state;
`events/<event-id>.json` contains atomic event receipts; and
`events.jsonl` is a convenient derived event stream. Worker and verifier
binaries may improve between windows because each window receipt binds their
actual digest. These files contain no credentials. The R2 environment path in
the queue must point to a mode-0600 local file; the file's contents are never
copied into queue state or logs.

While a finite window is running, reconciliation reads every shard checkpoint
once per control interval and atomically publishes
`runs/<run-id>/progress/latest.json` plus an append-only JSONL event stream.
This progress is explicitly observational rather than correctness evidence: it
binds the immutable manifest and plan, reports per-shard and aggregate object
and payload-byte counts, and lets the queue's `latest.json` answer progress
without querying workers. Final acceptance still requires the complete fleet
ledger, R2 inventory, body samples, delayed metrics, and billing gates.
An incomplete checkpoint remains an ordinary waiting state only before the
immutable finite-job deadline; after that deadline it becomes a noisy
controller failure and blocks every later window.

Each attempted dispatch persists the complete cost-gate output under
`billing/<run-id>-<event-id>.txt` before acting on its exit status. This keeps
failed circuit-breaker evidence and repeated staging-attempt costs auditable;
successful `deployed` events reference the exact receipt and SHA-256.

The controller clears ambient AWS credentials and generic HTTP proxy variables
before selecting the queue's named AWS profile. Reconciliation alone receives
the queue's exact loopback R2 proxy. A crash between persisting `inputs.json`
and `binding.json` is recoverable only when the persisted input digest still
matches the fully revalidated queue.
