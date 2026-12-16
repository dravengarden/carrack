---
description: "Extraction rules, leaf-crate boundaries, and verification gates for reusable Carrack storage primitives."
---

# Shared public crate extraction boundaries

Carrack separates reusable protocol primitives from Carrack-specific control
plane, backup format, and runtime orchestration. The normative requirements
live in [Shared Public Crate Boundaries](../specs/architecture/shared-crate-boundaries.md)
and [Storage and Transfer Primitives](../specs/architecture/storage-primitives.md).

## Extraction rules

Extract code into a shared public crate under `crates/` only when **all** of
the following hold:

1. **Clean, isolated boundary**: a leaf package has zero dependencies on
   other Carrack workspace crates (including other leaves), performs no HTTP
   I/O or OAuth exchange, stores no credentials, and owns no D1/SQLite/DO
   state, receipt signing or authorization policy. Caller-supplied ephemeral
   signing inputs may be used in memory only. All sensitive credentials,
   upload IDs, presigned URLs, session URIs and prepared requests redact their
   capabilities and headers in `Debug`.
2. **Dual-target portability**: Edition 2024, MIT, explicit MSRV 1.97,
   `unsafe_code = "forbid"`, explicit caret dependency ranges and minimal
   features. Never inherit workspace dependency features or use exact pins.
   Neither native nor all-feature graphs may pull in Tokio, reqwest, ureq or
   the Worker crate. `default = ["native"]` is free of JS/Wasm bindings.
   Native Worker stream adapters are opt-in and wasm32-only, using only the
   required js-sys, web-sys, wasm-bindgen, wasm-bindgen-futures and futures-util
   bindings.
3. **Proven multi-consumer reuse**: at least two real consumers (such as
   Carrack and Pika) already share the same invariant. Do not extract
   speculative abstractions, single-consumer caches, divergent backup
   formats, credential vaults, control planes, or HTTP client runtimes.
4. **Verified real reuse and zero regression**: preserve Carrack's existing
   V1/V2 serialization, D1 migrations, profiles, telemetry and deployment
   contracts. Commit pre-migration wire/signing/behavior golden vectors;
   pass the full strict `just verify-compact` and `just leaf-check` gates,
   real local workerd E2E for Worker changes, and Gabriel control-worker
   parity. Record Worker Wasm bundle-size deltas. Demonstrate the actual
   downstream consumer build, tests and Worker targets against a pinned
   revision before closing the wave.
5. **Git-pinned first, crates.io later**: use `publish = false` and immutable
   Git revisions/tags until the API stabilizes across production consumers
   and explicit publication approval is recorded.

## Wave 1 protocol leaves

| Leaf | Reusable boundary | Carrack retains |
|---|---|---|
| `carrack-exact-stream` | Bounded native exact-length SHA-256; native workerd BYOB/DigestStream with typed absolute deadlines, stall intervals and Drop-safe cleanup. Carrack selects full 4 MiB or frame `readAtLeast`; slow-stream consumers may explicitly choose a smaller quantum. | CARRENC1 framing, the legacy MD5 tee and FixedLengthStream writer, receipt/error mapping, grant and HTTP orchestration. |
| `carrack-s3-create-only` | Closed typed operations, conditional create/complete, bounded SigV4 query and header signing, canonical fixed-width checksums and streaming XML result parsing including HTTP 200 Error rejection. Only unfinished multipart sessions may be aborted. | D1 attempt bounds, staging namespace, credential vending, exact claim DTO casing/order and storage lifecycle. |
| `carrack-gdrive-resumable` | Preallocated create-only requests, manual redirects, bounded 256 KiB-aligned chunk geometry, exact 308 reconciliation, strict session URI, projected file expectations, sibling/root-chain checks and metadata drift. My Drive's absent driveId maps to its pin; missing SHA-256 requires full readback. | OAuth interlocks, D1/DO journals, receipts, deadlines, actual provider I/O and lookup/envelope verification policy. |
| `carrack-aliyun-drive-protocol` | Token-free Open API models, refuse-only creates, typed new/existing outcomes, exact sequential parts, split upload/download host capabilities, idempotent-read throttle classification and metadata/digest checks. | Native exact recovery of already-finalized candidates (Worker new creates fail closed), native 60-second URL cache, credential refresh, provider transport, DO state and receipts. |

The leaves do not depend on one another. Consumer adapters retain transport
credential ownership, including the decision to retry idempotent reads or
reconcile ambiguous writes. Neither a signed URL nor a parsed completion is
proof of verified remote bytes.

## Wave 2 range transfer leaf

| Leaf | Reusable boundary | Carrack retains |
|---|---|---|
| `carrack-range-transfer` | Runtime-only range geometry, provider request/classification hooks, honest admission cooldown and epoch-gated limiter, sealed byte/open budgets, exact continuation cursor, raw 206 framing, bounded error-body reader, cooperative cancellation and secret-free metrics. Native blocking execution uses a fixed scoped worker pool, private positional-write files, bounded transport attempts and full SHA-256 before create-only promotion. | v1 profile validation, canonical digests and versioned telemetry envelope; Tokio/reqwest pool ring; Google pinned-revision authentication and response classification, output naming, manifest/orchestration and operator signal handling. |

The Carrack v1 adapter keeps its exact 64 MiB envelope (including the R2
whole/mixed presets) and absolute-floor slow-stream behavior, with slowness
step-down disabled. The blocking preset budgets stacks, error bodies, active
I/O and idle connections independently at the low-memory host floor. It uses
whole-object slots independently of its ranged-object cap. The leaf never
creates HTTP clients or refreshes credentials itself.

The public `conformance::run_transport_conformance` suite exercises a
consumer's actual blocking adapter with injected resolver/connector stalls,
loopback TLS/status/header/body stalls and cancellation through scope drain.
See the [range transfer crate guide](../crates/carrack-range-transfer/README.md)
for adapter requirements. Frozen pre-extraction v1 vectors cover all built-in
profile digests and all download preset geometry/telemetry. Downstream reuse,
measured low-bandwidth behavior and Gabriel parity remain separate wave-closing
gates; the Carrack extraction alone does not claim those results.

## Spec and boundary gates

Substantial boundary and protocol changes are tracked as Git-backed Vasco specs
under `specs/`. Run `CARRACK_REQUIRE_VASCO=1 nix develop -c just verify-compact`
for strict spec verification. The `ops/check-leaf-crates` gate (also exposed as
`just leaf-check`) checks package identity, uncoupled manifests, minimal native
and Wasm dependency graphs, and executed redaction unit tests.
