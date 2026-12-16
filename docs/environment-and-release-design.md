---
description: "Consult environment separation and release contracts before changing build or promotion workflows."
---

# Carrack environment and release design

## Purpose

Carrack uses three environments with different evidence goals:

- `development` proves deterministic code paths locally without cloud cost;
- `test` proves the real provider, network, executor, R2, control-plane, Hawk,
  and backup contracts with bounded representative production data; and
- `production` runs complete continuous collection against real infrastructure.
  It starts at the `pre_ga` availability stage, where bounded, explicitly
  recorded data gaps are acceptable, and moves to `ga` only through a separate
  reviewed policy transition.

Environment and availability stage are independent facts. Test and production
remain separate cloud security and storage boundaries. `pre_ga` and `ga`
select continuity policy inside one environment and never create another
credential, bucket, or D1 isolation domain.

Test is not a long-running miniature production fleet and must not use invented
payload fixtures as its only acceptance evidence. It creates disposable
pay-as-you-go executors for a finite sample campaign, accepts the evidence, and
retires the exact paid resources. Creation remains approval-gated and
cost-bounded through the normal provider operation contract.

## Isolation

Each cloud environment has independent Worker deployments, D1 databases,
Durable Object namespaces, Cardea clients, executor identities, credentials,
regional R2 buckets, presets, receipts, retention state, and audit history.
Hawk uses a separate local root and SQLite catalog for test materialization.
An environment label or R2 key prefix is not an adequate isolation boundary.

Test credentials cannot read or delete production staging. Test receipts cannot
satisfy production materialization, backup, or retention gates. The same source
object or WebSocket payload observed in both environments remains two
environment-scoped observations.

## Representative real sample campaigns

A test campaign is an immutable, finite specification. It pins:

- real public source endpoints and source identity;
- a stratified source-owned sample selection;
- exact Region, executor shape, image, release, and maximum lifetime;
- the exact executor capability-set digest used for enrollment eligibility;
- maximum object, byte, request, runtime, disk, and network use;
- expected control, recording, relay, materialization, and backup evidence; and
- an absolute retirement deadline and maximum cost.

Samples preserve production shape rather than merely minimizing bytes. A
real-time source sample SHOULD include:

- at least one high-rate market;
- at least one ordinary-rate market;
- at least one third-party venue or protocol variant when the source exposes
  one;
- the production endpoint, handshake, heartbeat, subscription construction,
  segment format, rotation, compression, upload, and receipt paths; and
- enough uninterrupted runtime and at least one forced reconnect to exercise
  recovery and sequence evidence.

A historical object sample SHOULD be stratified across small, medium, and large
objects, active and immutable time partitions, pagination boundaries, and any
known source metadata variants. The provider owns this selection logic because
only the provider knows which source partitions are representative.

The default test execution is a disposable smallest-suitable Lightsail instance
in the production Region. Hawk submits a typed plan with a short lifetime and
explicit cost ceiling; the control plane records and validates it; Hawk performs
the provider mutation; and an independent exact-instance guard retires it after
success, failure, or deadline. No paid test resource is created automatically
without approval of the frozen plan digest.

Build the campaign intent from fresh account observations and exact artifact
digests. Submit it with the operator CLI.

```text
carrack control intent submit \
  --file <campaign-intent.json> \
  --idempotency-key <stable-campaign-key>
```

Intent submission deterministically freezes a non-executable campaign plan in
the intent decision, including the exact proposal, finite task, cleanup
sequence, deadlines, budgets, artifact digests, and plan digest. This `planned`
state neither authorizes nor creates a paid executor. A separate explicit
promotion must preserve that digest and enter the ordinary immutable
provider-operation approval and claim sequence.

After Hawk reports the approved provider operation as succeeded and the exact
executor generation is enrolled and ready, Cloudflare Cron autonomously
compiles the frozen finite task. Each pass is bounded and idempotent; a blocked
plan remains durable for a later pass. This transition does not create another
paid resource, change the frozen budget, select a different executor, acquire a
task lease, or authorize retention. Expired campaign deadlines are not revived.

The collected raw sample follows the real R2-to-Hawk verification path. Its
finite relay seals a content-addressed exact upload-set manifest; Hawk consumes
that immutable membership rather than listing an R2 prefix. Test data may use a
short retention policy after its evidence and required test backup are
accepted, but only the test control plane decides retirement.

The executor agent acquires the finite task with its enrolled P-256 identity
and seals the returned lease bearer plus frozen task document into a new
root-only local handoff file. It prints no bearer or task payload. The
source-specific runner is a separate process boundary and must validate the
work kind, release digests, runtime, deadline, byte budgets, and output root
before consuming that handoff.

The Hyperliquid realtime runner also recomputes the canonical task and embedded
recorder-spec digests, verifies the recorder executable bytes, renews the
short-lived lease every two minutes through the signed executor client, and
stops the recorder if renewal, deadline, or local spool enforcement fails.
The root-only handoff remains available for bounded relay-phase recovery and is
removed only after the control plane accepts the terminal result. The recorder
writes a new root-only completion
document proving its message counters, connection attempts, requested forced
reconnect, and finite termination reason. The runner accepts that document and
atomically emits a bounded task-result candidate. Until the generic signed
source-neutral relay then streams compression and upload under the frozen
relay-spec, verifies every remote object and receipt, and produces one canonical
receipt-set digest. Only then does the runner call the signed task-result API
and advance to `output_uploaded`. Recorder completion alone remains local
evidence rather than permission to update D1.

Hyperliquid realtime samples use the provider-owned
`carrack-hyperliquid-realtime-selection/v1` manifest. Every exact
market/feed/stratum member is embedded in the frozen task, canonicalized, and
content-addressed; a count plus digest is not an executable selection. The
control plane bounds the opaque provider document and binds it into the task
digest. The frozen task also embeds the exact shard and segment rotation
settings behind a separately checked recorder-spec digest. The recorder
performs the provider-specific validation, accepts the
manifest only with its expected digest, rejects duplicate, noncanonical,
oversized, or currently unknown markets, and then sends exactly those
subscription bytes. A finite recorder invocation also carries the frozen
maximum runtime and forced-reconnect point; it seals and exits at the runtime
boundary. The receive/write hot path remains payload-opaque. Omitting the
manifest and finite bounds retains the separately deployed production shard
mode.

## Stable recorder kernel

The recorder kernel is deliberately a rarely changed component. Its only
source-facing inputs are transport and safety facts from an immutable
`RecorderSpec`; its outputs are source-neutral opaque segments and receipts.
It does not link provider payload schemas, market catalogs, JSON models,
normalization, deduplication, or transformation code into the receive and disk
hot path.

The following changes normally do not require a recorder release:

- exchange payload fields, types, nesting, or ordering;
- new markets represented by new subscription bytes;
- provider parser, normalization, validation, or transform changes;
- Hawk processor changes; and
- catalog or derived-data schema changes.

These changes may require a new provider spec generator, processor, or preset,
but the accepted recorder binary remains unchanged.

A recorder release is required only when a low-level invariant changes, such as:

- WebSocket or TLS transport behavior;
- supported opcode or negotiated extension handling;
- heartbeat transmission semantics that the generic transport cannot express;
- segment container encoding, checksums, durability, rotation, or crash
  recovery;
- queue, backpressure, timestamp, or safety-bound implementation; or
- the recorder-to-relay receipt contract.

This boundary keeps expensive recorder validation uncommon. Provider semantics
are expected to change frequently and are validated by replaying already
preserved opaque sample segments on Hawk.

## Change classes and gates

Every release classifies changed components before selecting tests:

1. `processor-only`: replay the pinned real corpus and new samples on Hawk; do
   not replace a healthy recorder.
2. `spec-only`: generate and review a new immutable `RecorderSpec`, then run one
   disposable real sample campaign with the existing recorder binary.
3. `relay-or-materializer`: reuse sealed real segments and verify byte identity,
   retry recovery, R2 receipts, Hawk hashes, and resource isolation.
4. `recorder-kernel`: run the complete disposable campaign, failure injection,
   cheapest-instance resource benchmark, segment recovery, and an extended
   soak before production canary promotion.
5. `control-plane-only`: use isolated test D1/R2 state and simulated plus one
   real bounded executor lifecycle; it must not force a recorder rollout unless
   the recorder protocol changed.

Promotion uses the exact tested Git revision, Worker Wasm digest, executable
digest, and container image digest. Production artifacts are not rebuilt from
the same source after test acceptance.

The first recorder on a newly enrolled pre-GA executor is still a separate
`recorder` release, not a side effect of provider provisioning. Its plan uses
the empty-body SHA-256 as the current release, binds the exact target executor,
shard, environment, systemd unit, and sysusers artifact, and carries no gap
evidence because it stops no active recorder. Segment upload is then installed
through a separate `segment_relay` release. That release verifies the active
recorder and its configuration before and after changing only the relay binary,
unit, and credentials.

During pre-GA, an exact recorder generation may be replaced without redundant
handoff. The release plan must bind the target executor generation, current and
desired digests, maximum interruption, explicit acceptance that bytes may be
lost, and mandatory gap evidence. The resulting gap is an honest operational
observation, not a failed claim of completeness. Permission, cost, disk,
credential, deletion, and subsystem-isolation gates remain unchanged.

At GA, the same interruption path is rejected. Recorder rollout then requires
the independently accepted overlap-and-handoff protocol; changing a label or
supplying a redundancy boolean cannot bypass it.

## Cost and cleanup evidence

The campaign report records estimated and observed compute, network, R2, D1,
and source-side cost; actual runtime and bytes; resource metrics; artifact and
receipt roots; and the final provider inventory observation. A test campaign is
complete only when:

- all required test evidence is accepted or the failure is durably recorded;
- the exact paid executor is deleted and later inventory proves it absent;
- temporary credentials and executor generation are revoked;
- test R2 retention is scheduled by policy; and
- no production receipt, allowance, or retention state changed.

Deletion evidence is retained as a compact tombstone even after transient test
rows and payloads are compacted.
