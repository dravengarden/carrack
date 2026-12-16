---
description: "Review the raw synchronization refactor outcome when modifying provider-neutral transfer boundaries."
---

# Raw synchronization refactor

## Outcome

Carrack operates one byte-faithful raw synchronization framework for
historical backfills and recurring append-only deltas:

```text
source observation on hawk
  -> finite time-partitioned manifests
  -> Lightsail S3-to-R2 workers with allowance accounting
  -> exact S3/R2 reconciliation
  -> adaptive Kyle/DO R2-to-Hawk materialization
  -> exact R2/Hawk reconciliation
  -> committed catalog observation
```

Correctness is the first constraint, avoiding paid transfer overage is the
second, and verified throughput is the third. The design must stream manifests
and use checked `u64` counters so a 1.6 TB dataset is ordinary input rather than
a special migration.

## Consolidated requirements

- Preserve source keys and bodies exactly. Never bundle, compress, rename,
  overwrite, or automatically delete raw objects.
- Treat date and month partitions as scheduling and accounting windows only.
  Correctness is bound to an immutable complete observation, not a date cursor.
- Process newest finite deltas first, use half-open time bounds, revisit an
  overlap period, and periodically perform a complete listing so late appends
  and layout changes remain visible.
- Keep hawk as the only business-aware controller. A Lightsail worker receives
  one immutable manifest, has no discovery or queue-claim logic, and becomes
  idle after that bounded job even when hawk crashes.
- Account Lightsail allowance at account, Region, bundle group, and UTC billing
  month. Reserve both ingress and egress before dispatch and retain a 20 to 30
  percent safety margin. Delayed billing is audit evidence, never the live
  circuit breaker.
- Keep Kyle topology client-owned in a typed object manifest. Kyle exposes one
  generic Durable Object pool and routes the exact signed object name supplied
  by the client; it must not own membership, location grouping, or workload
  policy. Schedule small objects with continuously refilled object concurrency
  and large objects with bounded Range requests. Adapt only at control windows
  and optimize verified MiB/s, not request starts.
- Promote a Hawk file only after exact size and full SHA-256 verification.
  Final raw data alone belongs in the OpenZFS raw hierarchy; partials, receipts,
  events, catalogs, credentials, and infrastructure state remain on the system
  disk.
- Regularly diff S3 to R2 and R2 to Hawk. A new-object transfer may reuse the
  worker's streaming SHA-256 as S3 body evidence and the materializer's full
  R2 read as R2 body evidence; periodic scrubs independently reread historical
  bodies so silent corruption cannot persist indefinitely.

## Lessons retained as invariants

- A complete R2 LIST is inexpensive membership evidence; per-object HEAD on
  every daily run is slower and more expensive. HEAD is for new, changed, or
  sampled objects.
- Direct Hawk-to-R2 reads can develop an unbounded slow tail. Kyle/DO pool
  discovery, continuous refill, and bounded range splitting produced the useful
  path, while direct R2 remains a fallback and diagnostic baseline.
- Large objects need parallel disjoint ranges, preallocated same-filesystem
  partials, range receipts, and a final whole-file hash. Small objects must not
  pay per-object global pool analysis or range setup overhead.
- Checkpoints and reports are written to run-scoped partials, parsed and
  validated, synchronized, and atomically renamed. Never overwrite the last
  known-good state during a download.
- Reused Lightsail instances require a per-job network baseline. Lifetime
  counters cannot be compared directly with a later job ceiling.
- AWS metric queries are chunked below the 1,440-point API limit. Missing or
  stale intervals fail closed.
- Stage every shard before starting any worker. Remote staging is one
  fail-atomic transaction; no start marker exists until binary, manifest,
  credentials, unit, and resume verification are durable.
- A failed staging attempt retains a valid allowance reservation and resumes
  idempotently. It must not reserve the same bytes twice.
- Source appends during an audit do not mutate the frozen result. A subsequent
  complete observation classifies additions, replacements, removals, and
  metadata-only changes.

## Target binaries and command surface

The steady state has three Rust binaries:

1. `carrack` is the public hawk controller and operator CLI.
2. `carrack-worker` is the business-logic-free finite Lightsail worker.
3. `carrack-guard` independently stops work when local byte, time,
   network, credential, or lifecycle bounds are reached.

OpenTofu remains responsible for infrastructure, and systemd remains
responsible for timers and process supervision. They invoke Rust rather than
reimplementing workflow policy.

The public controller converges on:

```text
carrack doctor
carrack status [DATASET]
carrack plan DATASET
carrack sync DATASET [--to r2|hawk|committed]
carrack diff DATASET [--boundary s3-r2|r2-hawk|all]
                           [--level identity|metadata|full-content]
carrack report DATASET
carrack infra plan|apply|retire
```

Internal commands may remain during migration, but shell scripts are adapters,
not authorities. Immutable Rust-typed events and frozen manifests are the
authority. A small status JSON is a rebuildable projection only and can never
authorize network I/O.

## State and verification model

Normal observations advance monotonically:

```text
observed -> planned -> allowance_reserved -> s3_r2_running
         -> r2_identity_verified -> r2_hawk_running
         -> end_to_end_verified -> committed
```

Fail-closed states are `blocked_cost`, `blocked_allowance`,
`blocked_source_changed`, `blocked_integrity`, and `blocked_credentials`.
Recovery appends a new reviewed event; mutable state is never edited to hide a
failure.

Verification cadence is layered:

- every finite window: exact manifest membership and full body hashes for all
  newly transferred objects;
- daily: complete identity and size diff across S3, R2, and Hawk;
- rolling scrub: full historical body verification over a configurable cycle;
- before R2 deletion: one complete end-to-end full-content audit.

Progress and ETA always use verified objects and verified bytes. Attempted and
retry bytes remain separate cost/performance counters.

## Completed non-interrupting migration

The legacy finite-worker migration is complete. Production historical-transfer
executors run the Rust `carrack-agent run-raw-transfer` path, while standalone
finite compatibility windows use the Rust worker. The completed sequence was:

1. Freeze current JSON schemas, object-set root vectors, worker ledgers, queue
   receipts, and accounting events as golden fixtures.
2. Add the Rust projection, controller command tree, and read-only status and
   diff operations. They observe existing state without mutating it.
3. Move shell parsing and report assembly into Rust libraries while preserving
   exact files, exit states, and idempotency. Shell wrappers call the Rust CLI.
4. Port shard planning and fleet-ledger verification to Rust and prove byte-for-
   byte compatible outputs against real retained campaigns.
5. Port the finite worker and independent guard. Deploy them only to an idle
   worker, run resume-only and one small newest-first window, then expand.
6. Switch the timer to the Rust controller only between finite windows. Keep
   the previous controller executable and immutable queue state for rollback.
7. Remove the legacy implementation and obsolete wrappers only after one complete incremental cycle,
   one restart recovery, one credential-expiry failure, and one end-to-end audit
   succeed under the Rust path.

The retired implementation was removed on 2026-08-02 after live inventory
proved that active Virginia executors contained only `carrack-agent` and
`carrack-lightsail-self-delete-rust`. No source change reloads an active
systemd unit.

## Retained migration evidence

- The Rust control-plane phase, audit-boundary, audit-level, and rebuildable
  projection contracts exist in `carrack-transfer`. The public CLI can
  validate a projection with `carrack raw status --projection PATH` and
  performs no network I/O.
- `carrack-shard-plan-rust` is the canonical finite shard planner. Its sorting,
  byte balancing, normalized JSONL bytes, and shard SHA-256 values retain the
  accepted golden vectors.
- `carrack-fleet-ledger-verify-rust` implements deterministic legacy v1 shards
  and exact finite-manifest v2 verification. Committed fixtures retain byte
  accounting and destination object-set-root expectations without a second
  runtime.
- `carrack-lightsail-self-delete-rust` is the deployed independent lifecycle
  guard. It preserves the temporary
  credential environment contract and success/error schemas, signs the one
  exact regional `DeleteInstance` JSON request without an AWS SDK retry layer,
  and rejects ambiguous regions or instance names.
- `carrack-transfer-job-validate-rust` now enforces the finite assignment
  schema, fixed executor paths, active time window, plain HTTPS destination,
  exact manifest digest and totals, duplicate identities, and all pre-network
  circuit breakers. Its credential-free validation response remains frozen by
  committed fixtures.
- The fleet verifier and `carrack-transfer-resume-verify-rust` now share one
  Rust parser and invariant checker for the append-only ledger schema. The
  resume verifier preserves deterministic newest/shard selection,
  validates every trusted record and destination identity, and reports prior
  source/destination bytes without constructing network clients. A committed
  mixed uploaded/adopted fixture retains the accepted normalized output.
- A source-neutral minimal S3 `SigV4` module now owns credential loading,
  path-style object URL construction, canonical query/header encoding, and
  region-specific request signing. Both the existing recorder segment uploader
  and R2-to-Hawk materializer use it, including temporary session tokens and
  signed Kyle routing headers. This removes the two pre-existing signer copies
  before the finite Rust worker consumes the same implementation. The signer
  has no retry policy; retry and byte reservation remain caller-owned.
- The shared S3 layer can now stream a staged file into an HTTP request in
  fixed 256 KiB chunks while signing a precomputed lowercase payload SHA-256.
  A boundary test proves exact reconstruction across multiple full chunks and
  a final partial chunk. This preserves the finite worker design: one object is
  first hashed and synchronized on disk, then uploaded without allocating an
  object-sized memory buffer. Content length and byte reservations remain
  explicit caller inputs and must be checked before the request is sent.
- The finite Rust worker I/O candidate now stages a source GET into a private
  0600 partial file below a 0700 work directory. It signs immutable version,
  `If-Match`, and Requester Pays requests; requires the advertised length and
  `ETag` to agree with the manifest; computes MD5 and SHA-256 while writing;
  and flushes plus synchronizes the complete file before returning it.
  Destination publication performs HEAD-before-PUT adoption, a conditional
  `If-None-Match: *` streaming PUT with Content-MD5 and pinned provenance
  metadata, race reconciliation, and an independent post-PUT HEAD. The three
  ledger actions retain their deployed accounting semantics: `adopted` sends
  zero destination body bytes, while `uploaded` and `raced-existing` account
  the complete attempted body.
- `carrack-transfer-worker-rust` now joins validation, resume verification,
  source staging, conditional destination publication, synchronized ledger
  append, staging cleanup, and finite summary accounting. It validates the job
  and exact manifest before reading either credential environment. Ledger
  checkpoints use a bounded-memory signed PUT after each configured interval
  and again at every successful exit; the final retry also runs when no new
  objects were needed, so a prior post-ledger checkpoint interruption is
  recoverable. Its single deployable binary now implements the exact
  `--describe-capabilities`, controller-side `--validate-job-only`, remote
  `--verify-resume-only`, and finite `--job` modes used by the Lightsail
  deployment path. A loopback MinIO integration now proves signed source GET,
  conditional destination PUT, byte-exact Unicode-key materialization,
  synchronized ledger and event checkpoints, and a no-duplicate second-run
  resume. It also covers SigV4 authority canonicalization for non-default
  endpoint ports. The retained `hydromancer-incremental-20260721` campaign
  additionally proves exact recovery of all three deleted manifest files from
  their sealed ledgers: 2,643 objects and 5,954,992,696 source bytes reproduce
  the three recorded manifest SHA-256 values. After the historical schema name
  is normalized, the retained resume fixtures reproduce every shard without
  network clients. The reusable
  `carrack-retained-manifest-recover` command accepts both sealed ledger schema
  names, refuses duplicate or inconsistent records and existing outputs, and
  publishes a recovered manifest only after its complete SHA-256 matches.
  A bounded local AWS error-response test now covers both `ExpiredToken` and
  `RequestExpired`. The full worker path classifies an expired finite source
  session as `credential_expired`, appends no ledger progress, performs no
  automatic retry, publishes the sanitized terminal event checkpoint, and
  excludes credentials, provider error text, and raw source keys from its
  event stream.
  `just lightsail-rust-worker-prepare` now produces the exact stripped,
  static-PIE `x86_64-unknown-linux-musl` canary artifact with a content digest,
  capability document, and checked byte ceiling in a machine-readable release
  receipt. The 2026-07-26 Hawk build is 8,013,504 bytes against the 12 MiB
  binary ceiling; preparing an artifact still performs no deployment.
  The standalone worker remains available for audited finite compatibility
  windows; ordinary production transfers use the enrolled Rust agent path.
- R2-to-Hawk materialization now has a dated, test-covered large-object
  transport profile. Automatic selection fails back to caller settings unless
  a frozen inventory contains at least 50 GiB and at least 90 percent of bytes
  are eligible for ETag-pinned ranges. It also has a dated small-object batch
  profile which `auto` selects only when every object in the incremental
  workload is no larger than 4 MiB and has a pinned destination ETag. Large
  qualification is evaluated first, so batch tuning cannot replace the
  accepted large Range policy. The immutable event stream records the
  requested and resolved profile, decision reason, workload totals, request
  ceiling, and Range settings. DO pool size remains independent evidence and
  is not treated as a request-concurrency setting.
- Client-owned Kyle pool manifests use
  `carrack-kyle-client-pool/v1` and pin one ordered set of exact object
  names plus a best-effort first-placement hint. The materializer signs the
  selected object name on every status, whole-object, and Range request and
  records the logical pool and observed execution colo. Small edge batches do
  not use Durable Objects. Pool selection remains outside Kyle and changes only
  between finite runs.
- The Hawk queue can consume a client-owned pool manifest together with the
  durable offline selection report. It fails closed when evidence is absent,
  selected no candidate, or names a different pool. Current production remains
  on its existing pool until an idle-link, repeated exact canary produces an
  eligible selection; code validation never reloads or interrupts that run.
- The finite worker, queue controller, enrolled raw-transfer agent, and
  lifecycle guard are Rust-owned. Retained fixtures preserve the former wire
  and ledger contracts without keeping the retired implementation buildable.
