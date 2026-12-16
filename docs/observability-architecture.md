---
description: "Consult observability ownership and telemetry boundaries before changing collection, delivery or reporting."
---

# Carrack observability architecture

## Purpose

Carrack needs enough historical evidence to distinguish source slowness,
executor failure, quota pressure, control-plane failure, R2 backlog, and Hawk
ingestion failure without turning observability into another control plane.
Metrics and logs are operational evidence, not lossless market data. Traces
remain deferred until a distributed request path creates a measured need.

Carrack has two query planes with different availability boundaries:

- Cloudflare's native Workers Logs and analytics surfaces retain and query
  control-plane telemetry close to its source;
- VictoriaMetrics and VictoriaLogs retain executor and Hawk telemetry;
- Carrack control state retains only bounded health summaries, immutable batch
  receipts, import watermarks, and alert decisions;
- telemetry bodies never pass through the Carrack Worker, Durable Objects, or
  D1.

## Clio and Hermes compatibility

Hawk's telemetry fetcher sends gzip-compressed OTLP protobuf. For a local
Clio v0.3 sink, set `CARRACK_TELEMETRY_LOGS_ENDPOINT` and
`CARRACK_TELEMETRY_METRICS_ENDPOINT` to the full `/v1/logs` and `/v1/metrics`
URLs and set `CARRACK_TELEMETRY_CLIO_METRICS=true`. Clio accepts gauges and delta
sums. The Clio mode exports cumulative counter snapshots as gauges with their
absolute values, timestamps and attributes. The Victoria defaults and stored
source bytes retain their original temporality. Treat endpoint changes as a
sink cutover because the Hawk watermark belongs to the pool and signal.

A protobuf acknowledgment with rejected items stops that signal before its
watermark advances. The other signal is still attempted. The rejected batch
remains staged with a local `.rejected` marker, which prevents automatic
replay and blocks later batches of that signal pending investigation.
Clio's age and size limits must accommodate the intended import window.

For Hermes HTTP ingress, set `CARRACK_ALERT_WEBHOOK_FORMAT=hermes-event-v1`
and configure the Hermes `/api/events` URL and its bearer secret. The legacy
`clio-event-v1` format retains its string evidence pointer. Hermes receives a
structured reference to the Carrack alert and Workers Logs. Clio v0.3 signed
webhook headers apply when Clio sends its own alerts to a webhook receiver.

## Runtime audit on 2026-08-02

The reusable Rust path is implemented and the Virginia historical-transfer
executors have passed the end-to-end production acceptance path.

- `telemetry-spool-agent` samples Linux, cgroup, process, and scoped journald
  evidence into bounded gzip-compressed OTLP protobuf batches.
- `ObjectRelay` uploads one sealed batch at a time to a regional R2 telemetry
  bucket with a 64 KiB/s default limit, verifies its length and SHA-256, and
  reports bounded signed metadata.
- Hawk runs `carrack-telemetry-fetch` every minute with low CPU and I/O weight.
  It can verify OTLP batches, import them into VictoriaMetrics or VictoriaLogs,
  persist restart-safe deletion state, advance a control-plane watermark, and
  delete the exact R2 object.
- Both Virginia executors run the independently released, statically linked
  `telemetry-spool-agent`. Their exact executable, configuration, unit, pool,
  executor, and generation digests are bound by audited control-plane intents.
- Both executors have produced metrics and logs batches in the dedicated ENAM
  telemetry bucket. Hawk has verified and imported those batches, advanced the
  control-plane watermarks, and deleted only the exact imported R2 objects.
- Hawk-local Carrack services are visible in VictoriaLogs through the host-wide
  journald-to-Vector path. They are not evidence of remote executor coverage.
- VictoriaMetrics contains current host, cgroup, and process series for both
  Virginia executor identities. VictoriaLogs contains structured journald
  records from both telemetry agents and their allowlisted Carrack units.
- The production Worker has native Cloudflare observability enabled, but no
  export into Hawk. Worker and Durable Object logs and platform metrics are
  therefore available only in Cloudflare's own observability surfaces.
- The telemetry sampler now ingests bounded, atomic external metric snapshots
  and samples host network, disk, pressure, memory, load, and configured cgroup
  counters. The Rust Lightsail transfer worker emits live source-byte progress,
  request/failure/concurrency counters, destination progress, completed objects,
  and last-progress time without exposing object identity.
- The Rust-Wasm control Worker now has a closed structured log envelope and a
  non-blocking Analytics Engine measurement helper. Its five-minute Cron emits
  one completion measurement and structured summary; invocation logs are
  disabled to avoid duplicating low-value provider events.

An empty successful Hawk fetch is not a healthy remote-telemetry signal. The
control plane and UI must distinguish `empty`, `producer stale`, `R2 backlog`,
`import lag`, and `import failed`.

## One simple split model

```text
Lightsail/VPS                   Cloudflare Worker and Durable Objects
Rust sampler + journal         structured Workers Logs + native analytics
        |                                    |
        v                                    +--> Workers/DO dashboards
regional machine R2                         +--> Analytics Engine summaries
        |                                    +--> D1 authoritative projections
        v
Hawk restart-safe fetcher
        |
        +--> VictoriaMetrics / VictoriaLogs
```

Control-plane WebSockets may send a `telemetry_available` wake hint after an
executor receipt is accepted. The hint is an optimization only. A persistent
Hawk timer, R2 listing, local SQLite state, and control-plane watermark are the
recovery contract, so a disconnected Hawk or sleeping Durable Object cannot
lose work.

## Lightsail and future VPS executors

Every managed executor release must declare a telemetry sidecar contract
separately from its work binary. Adding or updating telemetry must not restart
a recorder or an active historical-transfer agent.

Production executor artifacts are statically linked x86-64 ELF binaries. The
release adapter rejects a dynamic interpreter, wrong architecture, or an
artifact/config/unit digest mismatch before installation. Telemetry
configuration is intentionally non-secret and readable by the isolated dynamic
service user; credentials remain separate systemd credentials with restrictive
permissions.

The existing Rust implementation remains the standard:

- sample every 3 seconds by default, with pressure-aware degradation;
- seal every 5 minutes or at 256 KiB uncompressed, whichever happens first;
- collect only allowlisted units and fields;
- use deterministic resource identity and bounded label cardinality;
- keep at most 256 MiB or seven days locally and evict oldest sealed telemetry
  when either limit is exceeded;
- upload with concurrency one, 64 KiB/s default bandwidth, idle I/O priority,
  and strict CPU and memory cgroups;
- retain local data during R2 failure and drain it slowly after recovery;
- delete a local sealed body only after R2 `PUT` plus independent `HEAD`
  verification and a durable metadata receipt;
- never make executor work availability depend on telemetry.

Executor telemetry includes work-path performance, not only machine health.
Every historical-transfer, incremental-sync, recorder relay, and materializer
must expose cumulative counters and bounded gauges for:

- source bytes received, objects completed, range requests, retries, timeouts,
  response status classes, and checksum failures;
- R2 bytes uploaded, objects committed, multipart parts, retries, throttles,
  and verification failures;
- current source and R2 request concurrency, queued objects and bytes, active
  transfer phase, retry backoff, and age since the last received byte and last
  committed object;
- source time-to-first-byte and request duration, local write/fsync duration,
  R2 upload duration, and end-to-end object completion duration distributions;
- network receive/transmit bytes, disk read/write bytes and latency, free disk,
  process RSS, CPU time, cgroup throttled periods and seconds, pressure stalls,
  and open-file/socket counts.

An atomic external metrics snapshot is a non-secret cross-service interface.
Its producer explicitly sets mode `0644` after the atomic rename so a telemetry
sidecar with a distinct dynamic user can read it even when the producer runs
with `UMask=0077`. The file contains bounded counters and gauges only; object
keys, credentials, URLs, and payload data are forbidden.

Use cumulative byte and operation counters at the producer. Compute rates over
one-, five-, and fifteen-minute windows in VictoriaMetrics so a delayed metrics
batch does not corrupt throughput. Histograms use fixed buckets. Labels are
limited to environment, provider, region, executor generation, service,
operation class, source, and outcome. Object keys, URLs, request IDs, and task
IDs belong in structured logs or D1 receipts, never unbounded metric labels.

The control plane derives planned bytes, accepted bytes, verified bytes,
remaining bytes, completion ratio, and durable progress age from immutable task
plans and signed receipts. These D1 projections are authoritative for progress.
Executor counters diagnose performance but cannot advance task state, reserve
allowance, prove completeness, or authorize retention. Comparing both planes
distinguishes source slowness, insufficient range concurrency, local CPU quota
throttling, disk pressure, R2 upload backpressure, and a stale executor.

Use one dedicated machine-telemetry bucket per placement region, for example
APAC and ENAM. Credentials are bucket-scoped and role-specific: an executor can
only write its immutable prefix, while Hawk can list, read, and delete. A
Tokyo credential must not write Virginia telemetry and neither credential may
touch raw-data staging.

Provisioning acceptance requires a first metrics batch, a first logs batch,
their signed receipts, Hawk import watermarks, and queryable Victoria evidence.
An executor that is `ready` for work but has not met this gate is explicitly
`telemetry_pending`, not fully observed.

## Cloudflare Worker and Durable Object logs

Do not add an application buffer inside a Worker or Durable Object. Isolate
eviction, hibernation, deployment, and exceptions make memory an invalid batch
boundary, while Durable Object storage would add write cost and couple logging
to control availability.

Use Cloudflare Workers Logs as the default store and query surface. Its seven-day
Paid-plan retention is sufficient for deployment diagnosis and short incident
forensics. Durable correctness evidence, operator decisions, task transitions,
receipts, and alert state already belong in D1 and must not depend on log
retention.

Do not enable full-volume `workers_trace_events` Logpush or create a control-log
R2 bucket by default. It would duplicate provider-native storage, add another
credential and retention loop, and make an intermittent Hawk part of a path
that does not need Hawk. Enable a filtered Logpush job only after a measured
requirement for more than seven days of invocation evidence or an independent
forensic copy. Such a job should export only exceptions, non-success outcomes,
and explicitly allowlisted high-severity Carrack events, with a short R2
lifecycle. R2 is then a bounded incident spool, not the normal log database and
not a route to VictoriaLogs.

Application logs are structured JSON. A shared Rust-Wasm helper emits a closed,
versioned envelope with `schema`, `severity`, `event.name`, `service.name`,
`deployment.environment.name`, `service.version`, `outcome`, and only the
relevant bounded correlation fields such as request, task, executor, catalog,
or Durable Object identity. A short human-readable `message` is optional and is
never parsed for correctness. Error detail uses a stable `error.code` plus one
bounded redacted description. Credentials, headers, cookies, signed URLs,
provider payloads, environment values, and arbitrary debug serialization are
forbidden. High-cardinality correlation IDs are valid log fields but must not
be promoted to metric labels.

The control web UI should link to the relevant Cloudflare deployment, time
window, request/Ray ID, and Durable Object identity rather than copy raw logs
into D1. A later operator CLI may query recent Workers Logs on demand, but it
must not maintain a second continuous log database.

## Cloudflare Worker and Durable Object metrics

Cloudflare does not currently export Worker metrics through OTLP. Do not derive
platform health from application logs or make the Worker periodically write
self-measurements to R2; either approach is lossy and misses provider-owned CPU,
memory, invocation, storage, and WebSocket evidence.

Use Cloudflare's native dashboards and GraphQL Analytics API as the authority
for Worker and Durable Object platform metrics:

- poll Worker invocation counts, errors, outcomes, CPU time, wall time, and
  duration distributions;
- poll Durable Object invocation, periodic CPU and memory percentiles,
  storage, subrequest, and WebSocket message datasets;
- use fixed five-minute UTC windows and bounded-cardinality labels for script,
  environment, namespace, class, and selected object identity;
- display current operational summaries in Cloudflare's own dashboard and the
  Carrack control UI;
- query fixed UTC windows with overlap whenever the UI, CLI, or alert evaluator
  needs a recent aggregate.

Emit low-volume custom operational measurements directly from the event source
to Workers Analytics Engine. One data point may contain the bounded dimensions
and numeric fields for one meaningful event, such as planner duration, Cron
work discovered, reconciliation result, or dispatch latency. Writes are
non-blocking, support high-cardinality dimensions, and are retained for three
months. Do not emit one data point for every internal log message.

Correctness and workflow state remains in D1. A bounded Cron alert evaluator
reads D1 projections and recent Analytics/GraphQL aggregates, then persists a
deduplicated alert transition back to D1. It does not parse logs. An external
uptime probe is still required to detect total Cloudflare/control-domain
unavailability because a failed control plane cannot reliably alert on itself.

Hawk does not continuously mirror these metrics. A future Rust poller may pull
coarse hourly or daily aggregates into VictoriaMetrics if cross-infrastructure
correlation proves useful; this is an optional cache, not the authority or a
Phase 1 dependency.

Application-level counters that determine correctness remain D1 state or audit
events first. Metrics are projections of that authoritative evidence, not a
replacement for it.

Carrack therefore uses three metric sources:

1. Cloudflare platform metrics come directly from native dashboards and
   GraphQL Analytics. They own
   invocation, CPU, wall-time, memory, storage, subrequest, and WebSocket facts.
2. Carrack correctness and workflow metrics are D1 projections, supplemented by
   source-emitted Analytics Engine measurements for performance distributions.
   Examples include backlog bytes, lease age, verified bytes, retention lag,
   executor freshness, planner duration, and reconciliation outcomes.
3. Executor host and process metrics come from the Rust OTLP sampler.

Logs are not a metric source. Ad-hoc log queries may count exception
fingerprints during diagnosis, but sampled, truncated, duplicated, or
temporarily unavailable logs must never drive dashboards, task completeness,
bytes transferred, billing allowance, or alert resolution.

## Cost model

Workers Logs on the Paid plan includes 20 million written events per month and
charges USD 0.60 per additional million, with seven-day retention. Carrack must
therefore disable unnecessary invocation logs where safe and emit only a few
meaningful structured application events.

Workers Analytics Engine currently includes 10 million data points and one
million SQL reads per month on the Paid plan. Its announced overage prices are
USD 0.25 per million writes and USD 1.00 per million reads; Cloudflare currently
states that billing has not yet begun. A five-minute evaluator makes about 8,640
queries per month per query shape, far below the included read allowance.

Filtered Logpush remains an optional incident-retention feature. It includes 10
million delivered request records per month and then costs USD 0.05 per million.

The monthly estimate is:

```text
workers_logs = max(persisted_log_events - 20M, 0) / 1M * USD 0.60
analytics_writes = max(data_points - 10M, 0) / 1M * USD 0.25
analytics_reads = max(sql_queries - 1M, 0) / 1M * USD 1.00
optional_logpush = max(delivered_requests - 10M, 0) / 1M * USD 0.05
```

At Carrack's expected control-plane volume, all three paths should remain in
their included allowances. More importantly, the default design has no R2
objects, Hawk fetch loop, VictoriaLogs ingestion, or extra deletion protocol for
Cloudflare control logs. Re-evaluate filtered Logpush with a one-day canary only
when an incident-retention requirement appears.

## Hawk fetch scheduling and cost

Keep the existing one-minute timer, but avoid unnecessary work:

- when backlog exists, continue every minute with bounded object and byte
  budgets;
- after repeated empty runs, list each pool every five minutes;
- a signed executor receipt or WebSocket hint may wake Hawk early;
- each pool has an independent cursor and failure backoff, so one unavailable
  bucket cannot block another;
- imported telemetry is deleted from R2 promptly after restart-safe local
  acceptance because R2 is a handoff queue, not the observability archive.

The fetcher must export its own metrics: objects discovered, imported,
duplicated, corrupt, delete-pending, and deleted; bytes and oldest-object age;
Victoria response failures; control watermark lag; and consecutive empty runs.
These local metrics make a broken producer distinguishable from an idle one.

## Alerts and gaps

Initial alert candidates are metadata only:

- executor heartbeat fresh but no telemetry receipt for two batch intervals;
- receipt accepted but Hawk watermark lag exceeds the handoff objective;
- R2 oldest-object age or local executor spool use exceeds its threshold;
- corrupt batch or persistent Victoria import failure;
- Workers/DO error or resource-exhaustion aggregates exceed policy;
- Analytics Engine or GraphQL query freshness exceeds policy;
- observer pressure mode or explicit local spool eviction.

Alerts never carry telemetry bodies and never stop collection or transfer.
External notification remains a later sink behind the existing alert
interface.

## Delivery order

1. Deploy the existing telemetry agent as an independent unit on the two active
   Virginia executors and prove both signal types through Hawk and Victoria.
2. Add an ENAM machine-telemetry pool and make regional telemetry configuration
   part of executor provisioning acceptance.
3. Expose producer freshness, R2 backlog, Hawk import lag, and last Victoria
   success in the Carrack status/UI projection.
4. Add structured Rust-Wasm control-plane log helpers and bounded Analytics
   Engine measurements.
5. Add GraphQL/Analytics summaries and D1-backed alert transitions to the
   control UI and CLI.
6. Run an outage campaign covering Hawk, executor telemetry R2, Victoria, and
   control-plane downtime before treating telemetry as production evidence.
7. Add filtered Logpush only if the measured seven-day native retention is
   insufficient for incident response.
