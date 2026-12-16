---
description: Read before extracting or changing shared public leaf crates consumed outside Carrack.
---

# Shared Public Crate Boundaries

Normative criteria for extracting reusable public Rust crates from Carrack so
sibling projects (such as Pika) and external users can consume stable storage
and protocol primitives without pulling in Carrack's control plane, async
runtime, or backup format.

### req-9k2m4p: Leaf crate with zero internal coupling and sans-IO boundary

Any crate extracted from Carrack for cross-project reuse MUST be a leaf crate
with zero dependencies on other Carrack workspace crates. It MUST perform no
HTTP I/O, no OAuth token exchange or credential persistence, no D1/SQLite/DO
state management, and no application-specific receipt signing or authorization
decisions. Caller-supplied ephemeral signing inputs (such as S3 signing keys or
per-attempt request headers) are permitted only in memory without persistence
or refresh state, and all sensitive secrets and bearer capabilities (such as
secret access keys, signatures, presigned URLs, upload IDs, resumable session
URIs, and prepared requests) MUST redact their values in `Debug` output.

Verified-by: `check:leaf-check`
Verified-by: `check:dependencies`
Verified-by: `check:ops-check`

### req-3n7v5r: Dual-target portability without Worker crate or HTTP client runtime bloat

Reusable storage primitive crates MUST compile with `unsafe_code = "forbid"`,
Edition 2024, explicit MSRV (`rust-version = "1.97"`), MIT licensing, and
explicit caret dependency ranges with minimal feature sets (never inheriting
workspace features under `[dependencies]` that leak unrelated capabilities).
They MUST NEVER depend on `tokio`, `reqwest`, `ureq`, or the `worker` crate
under any feature set, and default features (`default = ["native"]`) MUST NOT
depend on `web-sys`, `js-sys`, or `wasm-bindgen`. Cloudflare Worker stream
adapters MUST be gated strictly behind an opt-in `worker` feature compiled only
under `cfg(all(feature = "worker", target_arch = "wasm32"))` using only minimal
`js-sys`/`web-sys`/`wasm-bindgen`/`wasm-bindgen-futures`/`futures-util`
bindings.

Verified-by: `check:leaf-check`
Verified-by: `check:lint`
Verified-by: `check:control-check`

### req-6w4x8t: Proven multi-consumer reuse before extraction

Code MUST only be extracted into a shared public crate when its boundary is
clean enough that internal changes cannot silently ripple into unrelated
Carrack or consumer modules, AND at least two real consumers (for example
Carrack and Pika) already need the same protocol or transfer invariant. Do not
extract speculative abstractions, single-consumer caches, or divergent backup
formats, control planes, credential vaults, or HTTP client stacks
(`tokio`/`reqwest` vs synchronous `ureq`); consumers retain their own HTTP
client runtimes and drive shared sans-IO kernels or transport traits.

Verified-by: `manual:Design review confirms dual-consumer boundary before implementation`

### req-8b5d2z: Zero Carrack regression and verified real consumer reuse

Every shared-crate extraction or contract change MUST pass Carrack's full
verification suite (`just verify-compact`, `just leaf-check`, and live
`workerd` Worker E2E when Worker adapters are touched) without altering
existing V1/V2 wire formats, profile/telemetry schemas, D1 migrations, or
production deployment contracts, AND MUST be proven against a real downstream
consumer checkout (building and passing the consumer's test suite and Worker
targets with committed pre-migration golden vectors and recorded Wasm
bundle-size deltas) plus Gabriel control-worker parity before closing the
change.

Verified-by: `check:verify-compact`
Verified-by: `check:leaf-check`
Verified-by: `manual:Downstream consumer workspace, live workerd E2E, and Gabriel parity verified against pinned rev`

### req-4f9h7c: Git-pinned distribution before crates.io publication

Shared public crates in Carrack start with `publish = false` and are consumed
externally via immutable Git revisions and release tags on the public
repository. Publication to `crates.io` (`publish = true`) is deferred until a
zero-internal-dependency leaf crate has stabilized across real production
consumers and explicit publication approval is recorded.

Verified-by: `check:ops-check`
