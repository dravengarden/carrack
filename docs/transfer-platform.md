---
description: "Consult the transfer platform boundaries before adding connectors, drivers, placement pools or route policies."
---

# Carrack transfer platform

> **Superseded as normative authority:** consult [raw transfer](../specs/domains/transfer/raw-transfer.md), [finite download](../specs/domains/download.md), [materialization and tuning](../specs/domains/transfer/materialization-and-tuning.md), and [opaque recording](../specs/domains/providers/recording-and-sync.md).
> This document remains available for design context and historical detail.

## Status and decision

Carrack is a long-lived data-movement platform, not a collection of
source-specific copy scripts. A new dataset is assembled from four independently
versioned pieces:

```text
connector semantics
        |
        v
source driver -> optional staging driver -> sink driver
        \________ frozen composition ________/
                       |
             batch, budget, evidence
```

A **connector** owns what the source means: discovery, immutable observation,
ordering, semantic batch boundaries, and source lineage. A **driver** owns how
bounded bytes move over one physical protocol. A **storage-pool binding** maps
one exact driver generation to a secret-free pool alias and mandatory namespace
prefix. A **composition** freezes the connector plus every source, optional
intermediate, and sink leg before payload I/O.

The registries are compiled and closed. Carrack does not load executable
plugins, provider scripts, or remote code from D1, R2, a cloud drive, or task
input. Adding an implementation requires source review, conformance tests, a
new immutable revision, and a normal Carrack release.

## Language boundary

Rust remains the authority language for contracts, control-plane integration,
durable journals, recorder mechanics, verification, cloud-drive publication,
restore, and lifecycle decisions. Go remains the small data-plane language for
independently deployed transfer binaries where low memory use, static delivery,
and simple streaming concurrency are valuable.

This is deliberately not a repository-wide rewrite:

| Concern | Owner |
|---|---|
| Wire contracts and compiled registry | Rust `carrack-transfer-contract`; conformance mirror in Go |
| Realtime rotate, checksums, sealing, receipts, crash recovery | Rust `carrack-recorder` |
| Raw mirror, R2 materialization, verification, adaptive scheduling | Rust `carrack-transfer` |
| Complete cloud-drive backup and restore | Rust `carrack-cloud-drive` plus adapter crates |
| Finite one-object download | Go `runtimes/carrack-download` |
| Ordered sequence batching and R2 single-object transport | Go `go/carrack-transfer` |
| Provider semantics | `providers/<provider>` in the language appropriate to that connector |

Rust and Go read the same JSON fixtures under `contracts/transfer/`. Canonical
descriptor and composition digests are checked in both languages so field
ordering or enum drift cannot silently create two control contracts.

## Stable contracts

### Driver descriptor

`carrack-transfer-driver/v1` binds:

- driver kind, exact implementation revision, protocol family, and capability
  generation;
- activation state: `active`, `requires_canary`, or `disabled`;
- payload route: `local_only`, `direct_no_ambient_proxy`, or a separately
  reviewed proxy environment;
- positive, unsupported, or unknown evidence for stat, list, read, exact Range,
  write, conditional create, exact delete, multipart, resume, authoritative
  part listing, stable provider version, and server SHA-256; and
- hard object, Range, multipart, and concurrency ceilings.

An active descriptor cannot contain an unknown capability. A candidate may
record unknown capabilities, but no registry resolution or production task may
activate it.

Drivers return byte and protocol evidence only. They do not choose datasets,
dates, checkpoint frontiers, market membership, retention, backup policy, or
alert severity.

### Connector descriptor

`carrack-transfer-connector/v1` binds:

- connector kind, revision, provider owner, and activation;
- finite objects, ordered sequence, append log, or realtime stream acquisition;
- the minimum driver operations required at the source leg; and
- target and maximum members, target and maximum bytes, maximum duration,
  semantic boundary, and packing mode.

Connector code may normalize provider pagination, freeze a source frontier, and
produce immutable member identity. It must not sign R2, S3, GCS, cloud-drive, or
local filesystem requests.

### Storage-pool binding

`carrack-storage-pool-binding/v1` is secret-free. It binds a stable pool alias
to an exact active driver descriptor digest, capability generation, mandatory
namespace prefix, secret-manager reference, failure domain, and route policy.

Several logical pools may use the same physical R2 bucket. Every consumer must
receive a distinct non-empty prefix and credentials scoped as narrowly as the
provider permits. A task selects a pool alias; it never receives a bucket-wide
credential or invents a prefix.

Raw staging, telemetry, catalog recovery, and backup replicas should normally
use different pools even when an operator temporarily maps them to one account.
Pool identity is configuration; artifact identity is independent of physical
placement.

### Endpoint and complete transfer binding

`carrack-transfer-endpoint-binding/v1` closes one independently versioned
physical endpoint over its complete driver descriptor, descriptor digest,
storage-pool binding, pool digest, and implementation-specific recovery-profile
digest. Endpoint generation, driver capability generation, and credential
revision are deliberately separate:

- endpoint generation changes for an account, root, namespace, or pool change;
- capability generation changes when a compiled driver gains new measured
  behavior or limits; and
- credential revision changes when the secret rotates without changing either
  immutable contract.

`carrack-transfer-binding/v1` then embeds the connector, ordered endpoint
bindings, and composition with all canonical digests. This wrapper closes the
pool-alias indirection in a composition; a task digest therefore identifies the
exact source and sink, not only logical aliases that mutable configuration
could later reinterpret.

### Transfer composition

`carrack-transfer-composition/v1` orders exactly:

```text
source -> sink
source -> intermediate -> sink
```

Every leg pins the pool alias, driver kind and revision, complete descriptor
digest, and canonical operation set. Validation proves:

- the connector and every driver are registered and active;
- the source leg includes every connector-required operation;
- every operation is positively supported by that exact driver generation;
- every pool matches the driver digest, capability generation, and route; and
- pool aliases are unique, so a task cannot accidentally collapse isolated
  namespaces.

The composition digest is frozen into task and status evidence. Mutable
configuration may select a later composition for new work but cannot reinterpret
an accepted task.

## Generic recorder and spool

`carrack-recorder` owns the source-neutral hot path:

- exclusive append-only `.current` segments;
- bounded payloads and CRC32C record checksums;
- size- or age-based rotation;
- fsync, atomic `.sealed` publication, whole-file SHA-256, and durable receipt;
- startup scan, incomplete-tail truncation, missing-receipt restoration, and
  quarantine of corrupt evidence.

The connector supplies a `SegmentContract` containing segment and receipt
schema identities. Hyperliquid now supplies its existing v1 identities from its
provider module; the magic, filenames, serialized header field names, and
receipts remain compatible. Future realtime connectors reuse the crate and
provide their own schema contract and selected-member metadata.

`telemetry-spool` remains the shared low-cost logs and metrics connector. Its
sealed OTLP batches bind to an explicit telemetry R2 driver descriptor, and its
R2 object client disables ambient proxy discovery. The Hawk importer uses a
separate direct object client from its low-volume control and local Victoria
clients.

Alerts are not a storage driver. Runtime components emit bounded alert
candidates and telemetry; the control plane alone owns deduplication, severity,
acknowledgement, and durable alert state. This prevents a transfer retry or
provider parser from becoming alert authority.

## Direct R2-to-Hawk invariant

Every R2 payload read into Hawk uses the native direct network route:

- object clients explicitly disable `HTTP_PROXY`, `HTTPS_PROXY`, and other
  ambient proxy discovery;
- redirects are rejected;
- dataset and telemetry bodies do not traverse VPN or tunnel egress,
  an HTTP or SOCKS proxy, Cloudflare Worker or Durable Object, a relay, SSH jump
  host, or operator workstation;
- control-plane API traffic uses a separate client and cannot carry payload
  bytes; and
- loss of the direct route blocks the task instead of selecting a fallback.

This is a correctness and cost invariant, not a performance preference.
Driver descriptors and storage-pool bindings carry the route identity, while
the concrete HTTP transport enforces it.

## Batch policy

Batching is connector-owned and source-semantic first. The shared batch planner
only partitions an already frozen ordered range; it never discovers a frontier.
A batch has both a target and a hard maximum for members and bytes. Size,
duration, provider request ceilings, and semantic boundaries may close a batch
before the target.

Sui mainnet checkpoints currently use:

| Setting | Value |
|---|---:|
| Target members | 16,000 checkpoints |
| Maximum members | 65,536 checkpoints |
| Target aggregate bytes | 768 MiB |
| Maximum pack bytes | 1 GiB |
| Boundary | contiguous half-open checkpoint range |
| Packing | indexed immutable aggregate |

This avoids one R2 object request per checkpoint while preserving exact member
offsets, lengths, and hashes. Hyperliquid realtime uses sealed segment
boundaries. Cloud-drive backup uses provider-tested physical part sizes without
changing source membership.

## Current and future drivers

An implementation is added only for a real measured path. Empty S3 or GCS
stubs are not useful evidence.

| Driver family | Current posture | Intended combinations |
|---|---|---|
| Cloudflare R2 S3 API | Active, exact implementations have separate descriptors | Sui staging, raw relay, telemetry, Hawk materialization |
| Google Drive public/API | Active in the finite Go downloader | Explicitly selected source objects |
| Aliyun Drive Open API | Active compiled cloud-drive adapter with live-canary evidence | Complete backup publication and restore |
| China Mobile Cloud Drive Open API | `requires_canary` candidate | Future backup or source pool after official access |
| Tianyi Cloud Drive official capability API | `requires_canary` candidate | Future backup or source pool after official access |
| Generic AWS S3 | Add when one concrete source or sink needs it | Historical archives |
| Google Cloud Storage | Add when one concrete source or sink needs it | Public or authenticated datasets |
| Local POSIX/ZFS | Active read/stat snapshot-source descriptor with `local_only` routing | Hawk snapshot source and local materialization |

China Mobile publishes an [official Cloud Drive open
platform](https://open.yun.139.com/). Tianyi exposes
[official capability access](https://cloud.189.cn/open/web_main/index_open.html)
and a separate [server-side cloud token
flow](https://miniapp.cloud.189.cn/doc/miniapp/develop/server/mp/ecloud/getECloudToken.html).
Those pages establish a possible official integration path, not Carrack
capability evidence. Consumer web scraping, undocumented endpoints, cookie
automation, or unofficial plugins cannot promote either candidate.

## Cloud-drive adapter admission

Every new cloud-drive adapter uses the existing
`carrack-cloud-drive::CloudDriveDriver` SPI and complete-generation engine.
Promotion from candidate to active requires:

1. approved official developer or partner access and documented credential
   lifecycle;
2. a compiled adapter revision with secret-safe control and data clients;
3. bounded mock conformance for stat, write, readback, retries, conflicts,
   pagination, and expiry;
4. a disposable live canary against the exact account class and namespace;
5. measured multipart/Range/concurrency ceilings and authoritative resume
   behavior;
6. observed control and signed data hosts plus a direct-route allowlist;
7. full-object verification and a clean-machine restore drill;
8. a new immutable capability generation and descriptor digest; and
9. explicit activation for new tasks without rewriting prior receipts.

Unsupported capabilities stay `unsupported`; untested capabilities stay
`unknown`. Core backup, VFS, pack, restore, D1, and UI code must not branch on
Aliyun, China Mobile, or Tianyi.

## Adding a new dataset

For Avalanche, BSC, Base, another exchange, or a non-chain dataset:

1. create `providers/<source>` and freeze a connector descriptor;
2. implement only discovery, source identity, ordering, and semantic batching;
3. select existing source, staging, and sink drivers by exact revision;
4. register isolated storage-pool bindings and namespace prefixes;
5. freeze and digest the transfer composition;
6. run a finite sample through source observation, byte transfer, independent
   readback, end-to-end root comparison, telemetry, and failure injection;
7. admit the connector revision; and
8. create production work only through bounded tasks and existing lifecycle
   authority.

If a protocol capability is missing, extend or add a driver with conformance
evidence. Do not copy signing, range scheduling, resume, rotate, receipt, or R2
code into the new provider.

## Migration and compatibility

- Legacy `carrack-raw-sync-projection/v1` remains readable. New generic status
  uses `carrack-transfer-projection/v2` and binds the composition digest.
- Go download receipts use `carrack-download-receipt/v2`; sequential state is
  v3 and parallel state is v4. Old incomplete state fails closed rather than
  being adopted under a different driver generation.
- Hyperliquid segment v1 bytes and receipt identities remain unchanged while
  mechanics move into `carrack-recorder`.
- Legacy backup destination v1 and content-plan v1/v2 documents remain
  readable. New publication uses destination v2 and content-plan v3/v4, whose
  complete transfer binding is immutable in D1 alongside the credential
  revision observed at admission.
- Agent commands accept one `--cloud-drive-config`. Provider-specific JSON is
  parsed only by its statically compiled factory; core publication, restore,
  observer, VFS, pack, and D1 code do not expose Aliyun flags or types.
- Sui capacity planning and collection retain their command surface while
  delegating sequence lanes and R2 transport to the shared Go library.
