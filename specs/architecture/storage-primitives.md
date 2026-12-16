---
description: Read before changing the five reusable storage, protocol, and range-transfer leaf crates or their downstream contracts.
---

# Storage and Transfer Primitives

Normative contracts for Carrack's five zero-coupling public MIT leaf crates
shared with downstream consumers such as Pika.

### req-2t8m5k: Five zero-coupling, HTTP-client-free leaf crates separate stream, S3, Drive, Aliyun, and Range transfer

Carrack MUST provide five independent MIT leaf crates under `crates/` with
`unsafe_code = "forbid"`, Edition 2024, `rust-version = "1.97"`, explicit
caret dependency ranges with minimal feature sets (never inheriting workspace
features under `[dependencies]`), and zero dependencies on any other Carrack
workspace crate: `carrack-exact-stream`, `carrack-s3-create-only`,
`carrack-gdrive-resumable`, `carrack-aliyun-drive-protocol`, and
`carrack-range-transfer`. None of the five crates may depend on `tokio`,
`reqwest`, `ureq`, or the `worker` crate under any feature set, and default
native builds MUST NOT pull in `web-sys`, `js-sys`, or `wasm-bindgen`.

Verified-by: `check:leaf-check`
Verified-by: `check:dependencies`
Verified-by: `check:lint`

### req-4x8j6m: carrack-exact-stream provides native std::io and CPU-preserving wasm32 BYOB readAtLeast DigestStream hashing

`carrack-exact-stream` MUST provide bounded 64 KiB native `std::io::Read`
exact-length SHA-256 verification with `EINTR` retry and mandatory EOF probes,
and under `cfg(all(feature = "worker", target_arch = "wasm32"))` MUST depend
only on `futures-util`, `js-sys`, `wasm-bindgen`, `wasm-bindgen-futures`, and
`web-sys` (zero `worker` crate). It MUST accept typed `DeadlineAtMs` (absolute
epoch, enforced before and after completion) and `StallMs` (interval per
progress quantum), expose `ByobReadMode::AtLeast(min_progress_bytes)` so
Carrack preserves its full-chunk/frame `readAtLeast` CPU profile while Pika
selects a smaller explicit progress quantum (with `ByobReadMode::AnyProgress`
strictly opt-in), and provide `within_body_deadline`, `ExactByobReader`
(`read_exact`, `finish`, `Drop`-safe cancel/release), and `hash_exact_body` /
`verify_exact_body` returning `[u8; 32]` via native
`crypto.DigestStream("SHA-256")`.

Verified-by: `check:test`
Verified-by: `check:control-check`
Verified-by: `check:leaf-check`
Verified-by: `manual:ops/check-cf-backup-data-plane-workers passes in live workerd with no Worker CPU-per-MiB regression`

### req-7p3n9w: carrack-s3-create-only provides closed typed SigV4 operations, tighten-only bounds, and zero base64/serde coupling

`carrack-s3-create-only` MUST expose a closed `S3Operation` enum (`HeadObject`,
`GetObjectIfMatch`, `ListObjectsV2`, `ListMultipartUploads`,
`PutObjectCreateOnly`, `CreateMultipartUpload`, `UploadPart`,
`CompleteMultipartUpload`, `AbortMultipartUpload`) with zero object-delete or
generic `method: &str` signing APIs. It MUST enforce `If-None-Match: *` on
`PutObjectCreateOnly`, `CompleteMultipartUpload`, and query-presigned
`CreateMultipartUpload`; enforce tighten-only protocol bounds (`<= 5 GiB` per
PUT/part, `<= 10,000` parts, `<= 86,400 s` presign TTL); use streaming bounded
XML parsing rejecting HTTP 200 `<Error>` bodies; encode/decode 16-byte/32-byte
checksums without a `base64` crate or `serde` dependency; and redact
`S3Credentials`, `R2Signer`, `PresignedS3Request`, `SignedS3Request`, and
`IncompleteMultipartUpload` in `Debug`.

Verified-by: `check:test`
Verified-by: `check:leaf-check`

### req-5c6v2q: carrack-gdrive-resumable enforces dual-consumer Drive v3 resumable and tri-state My Drive/Shared Drive drift invariants

`carrack-gdrive-resumable` MUST build token-free create-only Drive v3 requests
with `RedirectPolicy::Manual` and forbidden `DELETE`, enforce 256 KiB chunk
alignment and strict `308 Range` offset reconciliation, validate
`UploadSessionUri` against the strict `https://www.googleapis.com/upload/drive/v3/files`
origin and dual-consumer query allowlist (`uploadType`/`upload_protocol`,
`upload_id`, `session_crd`, `supportsAllDrives`, `keepRevisionForever`,
`fields`) rejecting unknown or duplicate keys, verify pre/post metadata drift
with tri-state field matchers (`Require`, `AbsentMeans` for My Drive missing
`driveId` -> `my_drive`, `Optional` for missing `sha256Checksum` ->
`RequireFullByobReadback`, `NotRequested`) plus rooted folder chains, and
redact session URIs in `Debug`.

Verified-by: `check:test`
Verified-by: `check:leaf-check`

### req-8m3k4p: carrack-aliyun-drive-protocol enforces split canary data-URL allowlists, typed create outcomes, and idempotent-read OSS 60s classification

`carrack-aliyun-drive-protocol` MUST build token-free Aliyun Drive Open API v1
requests (`getDriveInfo`, `openFile/{create,complete,getUploadUrl,get,
getDownloadUrl,list}`) with `check_name_mode: "refuse"` and forbidden
`content_hash`/`pre_hash` rapid upload; classify create responses into typed
`AliyunCreateOutcome` (`NewSession` | `ExistingFinalized` | `RapidUpload`,
always hard-rejecting `RapidUpload` and missing new-session IDs while letting
native Carrack adopt exact finalized candidates and Worker/Pika fail closed);
reject duplicate listing names; track strictly sequential multipart parts;
enforce split typed data-URL allowlists (`AliyunUploadPartUrl` on
`*.aliyundrive.net` and `AliyunDownloadUrl` on `*.aliyundrive.cloud`,
forbidding generic `.aliyuncs.com`/`.alipan.com` in production defaults) with
redacted `Debug`; provide idempotent-read `AliyunReadErrorClassifier` for
`403 ExceedMaxConcurrency` / `RequestDeniedByCallback` (`Connection: close` +
cross-60-second backoff while keeping other 403s as `AuthRejected`); and
verify pre/post metadata drift and SHA-256/SHA-1 readback integrity.

Verified-by: `check:test`
Verified-by: `check:leaf-check`

### req-6v2p9n: carrack-range-transfer shares a provider-agnostic sans-IO Range kernel and end-to-end-bounded blocking executor without breaking v1 profiles

`carrack-range-transfer` MUST provide a runtime-only `RangeEngineConfig`
(keeping `DownloadTransferProfile` and `v1` schemas untouched in
`carrack-backup-contract`, reconciling v1's `max_concurrency * (write_buf +
256 KiB) <= 64 MiB` envelope and rate-limit-only backoff via
`TryFrom<&ResolvedDownloadTransferProfile>`), explicit `EvictionMode`
(`Disabled` | `AbsoluteFloor` for Carrack v1 | `PeerRelative` for Pika
`standard()`), a per-object `RangeObjectSource` trait (`prepare_attempt` per
attempt for URL/token refresh and `If-Match`, `classify_response` separating
`RateLimit` / `CredentialOrUrlExpired` / `Retryable` / `Fatal`, provider
kernel bounds, caller-owned output naming), and a sans-IO transfer kernel
(`AdmissionGate`, `RateLimitLimiter`, `RunBudget`, 3-variable continuation
cursor, strict all-header `206 Content-Range` parser, cooperative
`CancelToken`, secret-free telemetry). It MUST also expose a pure-`std`
fixed-pool `BlockingRangeTransport` executor whose transport contract bounds
BOTH `open()` (DNS, connect, TLS, request write, response headers) and every
`body.read()` by `min(stall_timeout, attempt_deadline - now)` (disabling
redirects/proxies/retries/decoding/status-as-error, `pwrite` +
drain-before-`TempDir`-drop + fail-closed partial cleanup + full SHA-256
verify before promote) with `constrained()` `<= 32 MiB` and zero `tokio`/
`reqwest`/`ureq` dependencies.

Verified-by: `check:test`
Verified-by: `check:leaf-check`
Verified-by: `manual:Pika throttled multi-range restore integration tests prove speedup, mid-run URL/token refresh, peer-relative zero-eviction under shared cap, 206 rejection, and bounded RSS`

### req-9d4r7b: Real downstream reuse verified in Pika, live workerd, and Gabriel across both waves with committed golden vectors

Before closing each wave, committed pre-migration golden vectors (Wave 1:
S3/Drive/Aliyun wire, claim DTO JSON, `crypto-worker` seal-encrypt error-code
vectors, and signing vectors from Carrack `f8ef5335` and Pika `76499fc`; Wave
2: `carrack-transfer-telemetry/v1` JSON, `carrack-transfer-profile/v1` digests,
and pre-migration `v2_transfer_engine.rs` engine-effective parameters across
all built-in presets reproduced by `TryFrom`) MUST pass byte-identically;
Carrack MUST pass `CARRACK_REQUIRE_VASCO=1 just verify-compact`, `just
leaf-check`, and (Wave 1) `ops/check-cf-backup-data-plane-workers` in live
`workerd`; Gabriel MUST pass `ops/build-control-worker &&
ops/check-control-worker-parity`; Worker `.wasm` bundle-size deltas MUST be
recorded; and an isolated Pika worktree consuming the pinned Carrack leaf
crates MUST pass `just verify` plus all affected Workers (`pika-gateway`,
`pika-drive-account`, `pika-r2-attestor`) and native targets (`pika-targets`,
`pika-restore`).

Verified-by: `check:verify-compact`
Verified-by: `check:leaf-check`
Verified-by: `manual:ops/check-cf-backup-data-plane-workers passes in live workerd`
Verified-by: `manual:Pika isolated worktree just verify + wasm32 Worker builds pass against pinned Carrack leaf crates`
Verified-by: `manual:Gabriel ops/check-control-worker-parity passes against updated Carrack worktree`
