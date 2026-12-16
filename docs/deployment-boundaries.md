---
description: "Consult independent release and recorder continuity constraints before planning a deployment."
---

# Carrack independent deployment boundaries

## Core invariant

Carrack is a repository and control system, not one runtime deployment unit.
There is no safe operation whose meaning is "restart Carrack everywhere."

An accepted deployment targets exactly one independently versioned subsystem:

| Deployment unit | May restart | Must not restart |
|---|---|---|
| `control_plane` | Worker/Wasm deployment | Any executor workload |
| `control_web` | Static browser assets | Worker, agents, recorder |
| `agent` | One agent generation between work | Recorder, relay, telemetry |
| `recorder` | One exact pre-GA generation, or GA handoff after acceptance | Every other unit |
| `segment_relay` | Relay service | Recorder |
| `telemetry` | Telemetry sampler/relay | Recorder or segment relay |
| `hawk_materializer` | Hawk materializer | Remote recorder |
| `processor` | Hawk schema processor | Raw acquisition or staging |
| `source_download` | One finite downloader process between tasks | Control plane, recorder, materializer |

Every release has its own immutable digest, desired state, rollout evidence,
rollback artifact, and operation ID. A source schema or processor release never
changes the recorder release digest. A control-plane deployment never changes
an executor's desired release.

## Recorder is a protected continuous data plane

The recorder owns the only irrecoverable boundary: bytes not received and
durably appended during an interruption cannot be reconstructed later. Segment
sealing makes already received bytes durable; it does not make a restart
lossless.

Pre-GA production deliberately accepts that recorder development may create a
known data gap. GA production has no zero-gap handoff implementation yet.
Therefore:

- the accepted recorder binary and `RecorderSpec` continue running across every
  control-plane, UI, agent, relay, telemetry, Hawk, processor, and repository
  deployment;
- ordinary deployment tools cannot stop, restart, replace, re-enroll, drain, or
  change the desired release of an active recorder;
- an initial pre-GA recorder install targets one ready executor generation whose
  recorder executable is absent, binds the executable, environment, service,
  sysusers, and shard digests, and carries no interruption or gap claim;
- pre-GA production `release.deploy` intents may target exactly one active
  recorder generation only when the immutable plan bounds the maximum
  interruption, explicitly accepts possible data loss, and requires retained
  gap evidence;
- execution requires a digest-bound approval and one short Hawk claim; success
  requires two fresh advancing shard-bound health samples after segment sync,
  then records the observed release digest and immutable gap evidence, while a
  failed result remains terminal and requires a new intent;
- release execution resolves the merged unit's exact `ExecStart` path and
  verifies the digest at that path before and after atomic replacement; a
  same-named binary elsewhere is not release evidence;
- GA `release.deploy` intents targeting `recorder` fail closed, including
  intents that carry a pre-GA interruption declaration or merely claim
  redundant capacity exists;
- recorder configuration is immutable for the life of that generation except
  for protocol fields explicitly proven hot-reloadable without touching the
  socket or writer; initially no such fields are assumed;
- a pre-GA test or production recorder may be interrupted only by an
  environment-scoped deployment intent that identifies the exact executor
  generation and records the observed interruption; and
- an emergency stop remains possible as a data-loss-prevention incident, not a
  deployment or rollback mechanism.

The accepted `carrack-release-deployment/v2` payload separates cloud
`environment` (`test` or `production`) from `availability_stage` (`pre_ga` or
`ga`). Changing the stage is therefore a policy transition, not an R2 prefix or
an informal operator convention. Both recorder installation and replacement
bind one exact target executor generation and one exact shard. Initial install
uses the SHA-256 of the empty body as its current release, excludes the target
from `active_recorders`, and omits `pre_ga_interruption`. A pre-GA recorder
replacement declaration
contains the exact executor identity and generation, a gap ceiling no greater
than 24 hours and no shorter than the 90-second activation reserve, explicit
data-loss acceptance, mandatory gap evidence, and a bounded reason. The
compiled v2 plan digest binds every one of those fields.
Non-recorder releases reject the interruption declaration. `agent`, `recorder`,
`segment_relay`, and `telemetry` releases separately require one exact target
executor identity and generation in the compiled plan. Recorder and relay
claims additionally require an active membership in a `realtime-recorder`
pool; claim also requires that generation to remain `ready` with an active
signing key. A deployment ID or audit reason is never a substitute for this
machine authority.

This means most Carrack releases have no recorder rollout phase. The recorder
should change rarely because provider payload schemas, parsing, normalization,
catalogs, transforms, and processors are outside its binary and hot path.

## Process and artifact isolation

Recorder, relay, telemetry, agent, finite source downloader, and lifecycle guard
use separate executables, systemd units or bounded invocations, cgroups, state
directories, credentials, and release links.
Their unit relationships must not use `PartOf`, failure propagation, or a shared
deployment target that restarts the recorder. In particular:

- relay and telemetry may observe sealed files and recorder counters but never
  own `.current`;
- agent restart cannot stop child workload units that already hold accepted
  continuous specifications;
- lifecycle guard replacement cannot be coupled to recorder replacement;
- package upload or executable staging writes a new immutable path and does not
  alter another unit's active symlink; and
- repository build, test, Worker deploy, UI deploy, or Nix evaluation performs
  no remote runtime activation.

The control plane stores release intent and evidence. Hawk performs a scoped
provider or host mutation only after the exact deployment unit and digest are
accepted. A deployment receipt lists the units actually restarted; acceptance
requires that list to equal the one requested unit. Recorder activation removes
stale health evidence before process start and does not succeed on
`systemctl is-active` alone. Any post-start digest, service, durable-write, or
gap-ceiling failure stops the candidate before restoring the prior release.

Executor-local `agent`, `recorder`, `segment_relay`, and `telemetry` releases
bind one exact executor ID and generation in the compiled plan. Recorder and
relay releases also bind their shard index and count. A relay release verifies
the recorder executable digest and active service both before and after its
own mutation, rolls back its own failed candidate without restarting the
recorder, and verifies rather than replaces the recorder environment.
Regional placement, machine identity, artifacts, and the one service restarted
must all be covered by the same approval digest.

## Future redundant handoff

Recorder redundancy and overlap-and-handoff are Phase 2 work. They are not a
Phase 1 delivery requirement and must not delay the Phase 1 control plane,
single-recorder test operation, relay, telemetry, catalog, materialization, or
retention evidence paths. Phase 1 may interrupt a specifically authorized
pre-GA recorder and must retain the resulting gap evidence; it does not claim
continuous rollout.

GA recorder deployment remains disabled until a separate versioned handoff
protocol is implemented and accepted. At minimum it must prove:

1. old and new recorder generations run concurrently with independent local
   spools and provenance;
2. the new generation has connected, subscribed, received, durably written,
   sealed, uploaded, and been materialized by Hawk;
3. overlap is long enough to assess reconnects, queue pressure, and probable
   gaps rather than relying on process liveness;
4. raw overlap remains preserved and downstream deduplication does not gate
   capture;
5. control-plane state atomically promotes the new generation before the old
   one is drained;
6. failure leaves the old generation recording; and
7. bounded-wave rollout can freeze automatically on gap-risk evidence.

Only after this protocol exists should the GA deployment validator gain
a `redundant_handoff` transition. A boolean redundancy claim is intentionally
insufficient.
