---
description: "Consult the generalized transfer tuning design before changing JSONC bounds, range telemetry or AI tuning inputs."
---

# Carrack V2 Generalized Transfer Engine & AI-Safe Tuning Config

> **Status**: Approved Design — dual high-risk review passed with zero findings (Opus Max R2 `call-sfackq3e`: `No findings.`; Sol Max R3 `call-kf4b3hjt`: `No findings.`).
>
> **Scope**: Generalizes empirically validated transfer mechanics from legacy Carrack
> (`runtimes/carrack-download`, `crates/carrack-transfer`, and historical experiment reports)
> into a reusable V2 transfer engine governed by a compiled-in, AI-safe JSONC
> configuration contract under `carrack_backup_contract::ai_tuning`.

---

## 1. Problem & Goals

### 1.1 Why this design is needed

1. **Legacy Carrack already solved recurring transport pitfalls — V2 should not
   relearn them one hardcoded constant at a time.**
   During M6/M7 production canary drills,
   V2's Google Drive restore fetch (`apps/carrack/src/v2_restore.rs`) repeated
   failures legacy Carrack had already diagnosed and fixed:
   - Single-stream / whole-object downloads collapsed to `0.22 MiB/s` on degraded
     evening proxy flows (the 2026-08-10 Google Drive range tuning report previously
     measured `0.173 MiB/s` single-stream vs `1.857 MiB/s` with 8 × 32 MiB ranges).
   - Idle-only timeouts (`read_timeout(45s)`) cannot evict a crawling
     `10 KiB/s` stream; a single degraded TCP flow can occupy a worker slot for
     tens of minutes (the 2026-07-21 R2 EEUR long tail mitigation report addressed long
     tails with a permit-gated absolute `range_deadline` and lowered the mixed
     range threshold from `64 MiB` to `16 MiB`).
   - Short-read drops discarded completed bytes inside a range instead of
     advancing from the durably persisted cursor (`runtimes/carrack-download/internal/download/parallel.go`
     recorded 9 mid-range continuations in a single 4-range Google Drive run).
   - A single HTTP/1.1 connection pool lacked pool diversification across
     retries (`crates/carrack-transfer/src/materialize.rs` used 2–4 independent
     client pools and rotated on retry).
2. **Existing Tier-1 AI-Safe Tuning (`docs/ai-safe-tuning-plan.md`) does not
   yet govern client-side direct transfer or restore mechanics.**
   `crates/carrack-backup-contract/src/ai_tuning` provides a hardened
   zero-approval tuning contract (string-aware JSONC parser, compiled-in kernel
   bounds, `HARD_SEALED` exclusions, multi-error diagnostics, step-ratio guards,
   and LKG rollback) for `dataset`, upload-side `sink`, `data_plane`, and two
   placeholder `executor_profile` scalars (`object_concurrency`, `read_concurrency`).
   However:
   - Direct download/restore engines (`v2-restore-fetch`, `v2-drill-fetch`, and
     future Aliyun/R2 direct downloaders) have no typed Tier-1 transfer profile.
   - `v2-restore-fetch` and `v2-drill-fetch` MUST preserve **Zero-D1
     Clean-Machine Restore**: they cannot require Control D1 reachability to
     obtain or validate transfer parameters.
3. **Different cases require different proven parameters, and AI must be able
   to tune per case without risking correctness, security, OOM, or retry storms.**
   Parameters validated for Hawk-to-R2 EEUR (`4 MiB` ranges, `128` shared
   concurrency, `45 s` deadline, fixed concurrency) are harmful on
   Falcon-to-Google Drive (`8–32 MiB` ranges, `<= 8` concurrency, `120 s+`
   deadline, `1–2 s` backoff), and vice versa. Meanwhile, legacy Carrack's
   interleaved experiments (the 2026-07-20 adaptive direct R2 controller report,
   the 2026-07-20 direct R2 final decision report) proved that **inline upward
   concurrency exploration and uncalibrated AIMD collapse lower-tail goodput**
   (collapsing R2 median `28.2 -> 11.3 MiB/s`, min `6.08 MiB/s`, and crushing
   `128` concurrency down to `1`).

### 1.2 Design Goals & Non-Goals

- **Goals**:
  1. Extract and generalize empirically proven legacy download mechanics into
     a reusable V2 engine: (a) intra-object Range chunking with shared worker
     stealing and exact-extent support, (b) permit-gated absolute per-attempt
     deadline covering the entire HTTP exchange + optional post-TTFB
     received-byte slow-stream eviction, (c) atomic-cursor in-range byte-offset
     continuation on retryable body failures, (d) multi-pool HTTP/1.1 client
     diversification with bounded idle sockets and explicit connection
     retirement on slow/errored flows, and (e) non-disableable account/route
     rate-limit admission cooldown plus opt-in, epoch-gated rate-limit-only
     downward concurrency backoff (off by default on fixed R2 winners).
  2. Define one **AI-Safe Transfer Profile Config** (`carrack-transfer-profile/v1`)
     inside `carrack_backup_contract::ai_tuning::transfer` that reuses
     `ai_tuning::jsonc`, enforces compiled-in per-case kernel bounds +
     provider capability intersections + cross-field invariants + redacted
     `HARD_SEALED` rejections, and ships compiled-in presets that faithfully
     preserve legacy Carrack's exact reproduction controls alongside new
     hardened candidates.
  3. Maintain a strict **authority discriminator** between Control-managed
     fleet execution (single source of truth in Control D1, Phase B) and
     explicitly isolated Zero-D1 recovery/drill invocations (Phase A).
  4. Emit compact, secret-free Range-level telemetry (`carrack-transfer-telemetry/v1`)
     stored strictly outside immutable ciphertext/fetch-bundle directories so
     AI agents can evaluate candidates under legacy Carrack's non-survivorship
     acceptance rules.
- **Non-Goals**:
  - Reintroducing Kyle Worker/DO proxy pools (retired in
    the 2026-07-20 direct R2 final decision report).
  - Enabling inline upward concurrency exploration or unvalidated latency-based
    AIMD on R2 (`adaptive_mode` remains `HARD_SEALED`).
  - Changing Cloudflare Worker-side readback (the 2026-12-01 Google Drive worker canary report
    proved single-stream 4 MiB BYOB at `232.6 MiB/s` beats 4-way Range at `181.1 MiB/s`).
  - Mutating existing closed Control drill receipt wire DTOs (`ApiFetchEvidence`,
    `DrillEvidence`, `RecordRecoveryReceiptRequest`) or blocking M7 Falcon
    re-measurement on a Control D1 schema migration.

---

## 2. Authority Model & Zero-Split-Brain Integration

`docs/ai-safe-tuning-plan.md` §1.1 requires Control D1 to remain the sole
runtime authority for managed fleet tuning. To avoid creating a shadow local
authority while preserving Zero-D1 disaster recovery, the runtime enforces an
explicit **`TransferAuthorityMode` discriminator**:

| `TransferAuthorityMode` | Allowed Profile Sources | Authority & Freeze Semantics | Telemetry `authority_source` |
| :--- | :--- | :--- | :--- |
| **`ControlManaged`** (Phase B managed runners & fleet jobs) | **ONLY** a task-bound immutable effective profile issued by Control (carrying `scope_id`, `config_revision`, `digest_hex`, `expires_at_ms`, and task authorization context). | **Rejects** `--transfer-config`, local JSONC overrides, CLI concurrency overrides, and silent fallback to compiled-in defaults. Honors Control `:freeze`, LKG rollback, and `:reset-baseline` strictly. | `"control_managed"` (binds `scope_id`, `config_revision`, `digest_hex`) |
| **`StandaloneRecovery`** (Zero-D1 `v2-restore-fetch` and `v2-drill fetch`) | (1) Compiled-in named preset for the command's fixed `case_class`, OR (2) an explicit operator/experiment `--transfer-config <path.jsonc>` file validated fail-closed by the compiled-in kernel validator before opening any socket. | Explicitly **non-authoritative** for fleet enrollment. Never claims Control signature unless verified against a compiled-in pinning key (Phase B `control_export`). AI tuning loops targeting a D1 scope MUST ignore `"local_unattested"` runs unless explicitly staged as an isolated pre-apply experiment. | `"builtin"` or `"local_unattested"` (or `"control_verified_export"` once Phase B verification is wired) |

### 2.1 CLI Precedence, Explicit Presence Tracking & Fail-Closed Rules

1. **Command-to-`case_class` pinning**:
   - Every transfer command fixes its `case_class` (e.g., `v2-restore-fetch` and
     `v2-drill fetch` pin `gdrive_direct_download`). If `--transfer-config`
     declares a different `case_class`, validation **fails closed** before any
     network I/O.
2. **Named built-in preset lookup without a file**:
   - `--transfer-profile <name>` works **both with and without**
     `--transfer-config`:
     - Without `--transfer-config`: looks up `<name>` (default `"default"`) in
       the compiled-in preset table for `case_class`; unknown names **fail closed**.
     - With `--transfer-config <path.jsonc>`: parses via `ai_tuning::jsonc`
       (`<= 16 KiB`, strict duplicate-key, NUL-byte, control-char, safe-integer,
       and depth `<= 32` checks). Each named entry in `"profiles"` optionally
       declares `"extends": "<builtin_preset_name>"` (default `"default"`),
       inherits that compiled-in preset, applies typed patch semantics (`omit`
       retains base value, `null` resets field to base value, concrete value
       overrides), and validates the **final materialized profile** against
       kernel bounds and cross-field invariants. Unknown `--transfer-profile`
       or unknown `"extends"` fails closed.
3. **Legacy `--concurrency` flag (`v2-restore-fetch` ONLY — intentional safety tightening)**:
   - `v2-drill fetch` does **not** expose `--concurrency` (matching existing
     `apps/carrack/src/v2_restore.rs:564-582`).
   - Narrowing `v2-restore-fetch --concurrency` from the prototype's `1..=16` to
     `1..=8` on `gdrive_direct_download` is an **intentional breaking safety
     tightening** aligning the CLI ceiling with the empirically verified Google
     Drive `1..=8` envelope (the 2026-08-10 Google Drive range tuning report). Phase A
     explicitly migrates any unit tests or callers that previously passed
     `9..=16`.
   - In `v2-restore-fetch`, change `FetchOptions.concurrency` from eagerly
     defaulted `usize` to `Option<u16>` so omission is cleanly distinguishable
     from an explicit CLI override:
     - If `--concurrency` is omitted (`None`): use the resolved profile's
       `max_concurrency`.
     - If `--concurrency <N>` is explicitly passed AND `--transfer-config`'s
       selected profile explicitly sets a non-null `max_concurrency`: **reject as
       a CLI conflict**. (An explicit `null` in the JSONC patch resets to preset
       default and does NOT conflict with `--concurrency`.)
     - Otherwise validate `N` against the `case_class` kernel bound, clamp
       dependent sub-caps (`min_concurrency`, `max_ranges_per_object`,
       `http_connection_pools`, `max_active_ranged_objects`) to `<= N`, re-run
       **all** cross-field invariants on the final effective config, and compute
       `config_digest_hex` over the **final effective config**.
   - **Explicit `--concurrency 1` semantics**: sets `max_concurrency = 1`
     (strictly serial HTTP execution). Objects `>= range_threshold_bytes` still
     issue sequential `Range` chunks (preserving continuation & deadline bounds
     unless `range_threshold_bytes` exceeds object size); this deterministic
     behavior is documented explicitly in `--help`.

### 2.2 Clean-Machine Drill Isolation & Wire Compatibility (Phase A)

To avoid breaking existing systemd isolation (`apps/carrack/src/v2_drill_isolation.rs`,
`apps/carrack/ops/v2-drill-unit`) or Control's closed receipt DTOs
(`apps/carrack/src/v2_drill_evidence.rs`, `apps/control-worker/src/cf_v2_phase1_drill.rs`):

1. **Launcher & isolation checker updated in Phase A**:
   - `apps/carrack/ops/v2-drill-unit fetch` accepts optional fetch-only options
     `--transfer-profile <name>` and `--transfer-config <host_file_path>`.
   - When `--transfer-config` is supplied, `v2-drill-unit` binds **that single
     regular file** read-only into `INPUT_ROOT/transfer-config.jsonc` for
     `DrillMode::Fetch` ONLY.
   - `DrillMode::Fetch` in `v2_drill_isolation.rs` validates `INPUT_ROOT` as
     required `{"carrack", "age", "env", "authority.age"}` plus optional
     `"transfer-config.jsonc"` (must be a non-symlink regular file on a
     `RDONLY` mount), and rejects any unexpected name. `DrillMode::OfflineApi`
     and `DrillMode::OfflineLocal` remain **completely unchanged** (zero
     broadening of offline visibility or inherited environment).
2. **Closed receipt wire format & immutable fetch bundle preserved untouched**:
   - Phase A does **not** add fields to `ApiFetchEvidence`, `DrillEvidence`, or
     `RecordRecoveryReceiptRequest` (all `deny_unknown_fields`).
   - `v2-drill fetch` writes `carrack-transfer-telemetry/v1` (which pins
     `effective_config`, `config_digest_hex`, and `authority_source`) to
     `$STATE_DIRECTORY/transfer-telemetry.json` — strictly **outside**
     `$STATE_DIRECTORY/fetch/` — so `OfflineApi`'s
     `exact_names(["objects", "fetch-evidence.json", "fetch-provenance.json"])`
     and Control receipt submission remain 100% byte-compatible.

---

## 3. Safety Partition: `HARD_SEALED` vs Tier-1 AI-Tunable Knobs

### 3.1 `HARD_SEALED` Invariants (Permanently Rejected & Redacted)

Any config or patch containing any of the following fields is rejected
fail-closed with `constraint_source = "hard_sealed"`:

- **Correctness, Incarnation Pinning & Cryptographic Integrity**:
  - Provider-specific immutable identity verification on **every** initial
    request and continuation:
    - **Google Drive**: pinned `file_id` + `revision_id` endpoint, exact
      `expected_bytes` total in `Content-Range`, identity encoding (no silent
      compression), and whole-file SHA-256 against authority digest.
    - **R2 S3 Direct**: pinned quoted `ETag` required for Range eligibility;
      every Range & continuation signs `If-Match: <etag>` and verifies exact
      response `ETag` match (`crates/carrack-transfer/src/materialize.rs:3334,3663-3686,3886-3914`),
      exact response length, identity encoding, AND independent whole-file
      SHA-256 verification.
    - **Aliyun Drive**: pinned file/revision identity, exact `Content-Range`
      total, and whole-object SHA-256 (for full restore) or exact member/frame
      integrity checks (for authority-pinned selective Range restore).
  - Strict `HTTP 206 Partial Content` + **exact single** `Content-Range` header
    (`HeaderMap::get_all` count == 1 matching `bytes {start}-{end}/{total}`) on
    every ranged/continuation `2xx` response (`200 OK` rejected fail-closed).
  - Checked `pwrite` offset/length bounds, mandatory drain of all in-flight
    `spawn_blocking` writes before retry/cleanup, `sync_all()`, exact length
    check, full sequential SHA-256, and atomic `persist_noclobber`.
- **Auth, Routing, Proxy Isolation & Secret Redaction**:
  - **Mandatory native physical route for R2 and Aliyun**: every R2 (and direct
    Aliyun) `reqwest::Client` pool MUST set `.no_proxy()`, preserve native
    physical-route validation (`materialize.rs:4169-4192`), and fail closed
    without silent proxy fallback regardless of ambient `HTTP_PROXY`/`HTTPS_PROXY`.
  - Provider-specific authentication (SigV4 for R2, short-lived OAuth bearer
    for Google Drive, account-gated signed URLs for Aliyun) — never treating a
    generic bearer header as universal.
  - Zero token, credential, or full URL echo in logs, errors, or telemetry;
    error body capture capped at `16 KiB`.
  - **Secret redaction in validation diagnostics**: `scan_patch_for_hard_sealed`
    (in BOTH existing `ai_tuning/mod.rs` and new `ai_tuning/transfer.rs`) MUST
    emit `actual: "<redacted>"` for URL-bearing or credential-bearing
    `HARD_SEALED` fields (`endpoint_url`, `proxy_url`, `authorization`, `token`,
    `access_key`, `secret_key`, `signed_url`, `kyle_pool`, etc.) so rejecting a
    malformed payload never echoes secrets into diagnostics.
- **Explicitly Sealed Field Names**:
  - `endpoint_url`, `proxy_url`, `proxy_mode`, `direct_only`, `no_proxy`,
    `topology_legs`, `sink_id`, `bucket`, `allow_insecure_http`, `verify_sha256`,
    `skip_verification`, `allow_200_on_range`, `adaptive_mode`,
    `upward_probing_enabled`, `kyle_pool`, `run_deadline_ms`, `authorization`,
    `token`, `signed_url`, `if_match_etag`, `max_total_memory_bytes`,
    `max_run_request_amplification`, `max_run_byte_amplification`.
- **Sealed Run-Level Budgets & Rate-Limit Circuit Breakers (Non-Disableable)**:
  - Caller absolute deadline (`run_deadline: Instant`, e.g., 1-hour online
    consent window) is propagated without resetting across permit waits, HTTP
    attempts, and backoff sleeps.
  - Non-disableable account/route-scoped rate-limit admission cooldown.
  - Sealed aggregate open budget derived from **all planned initial HTTP
    requests** (including whole-object requests, planned ranges, and required
    provider metadata/URL calls):
    `planned_initial_requests = planned_ranges + planned_whole_objects + planned_metadata_calls`,
    with `max_run_opens = planned_initial_requests + retry_allowance` (where
    `retry_allowance = max(2 * planned_initial_requests, 16)`, ensuring a
    4,096-object whole-only R2 corpus receives `4,096` initial requests plus
    bounded retry allowance instead of starving at `32`), paired with a sealed
    aggregate byte ceiling (`<= 1.5x` expected bytes, or `min_extra = 32 MiB`
    for small manifests) enforced **during streaming** as bytes arrive.

### 3.2 Case Classes (`TransferCaseClass`) & Workload Separation

Every profile is tagged with an immutable `case_class` that binds direction,
provider capability ceiling, routing policy, and compiled-in kernel bounds:

| `case_class` | Direction | Target Path & Scope | Pinned Routing & Provider Capability |
| :--- | :--- | :--- | :--- |
| `gdrive_direct_download` | `download` | V2 Google Drive full-object restore (`v2-restore-fetch`, `v2-drill fetch`) | Standard TLS/HTTPS (`http1_only` default); verified concurrency `1..=8`; Range `4..=64 MiB` |
| `r2_direct_download_whole` | `download` | Direct R2 S3 whole-object-only materialization | Mandatory `.no_proxy()` + native route; ETag pinned; Range disabled |
| `r2_direct_download_mixed` | `download` | Direct R2 S3 mixed whole + Range materialization | Mandatory `.no_proxy()` + native route; ETag + `If-Match`; Range `4..=16 MiB` |
| `r2_direct_download_large` | `download` | Direct R2 S3 large-object-only materialization | Mandatory `.no_proxy()` + native route; ETag + `If-Match`; Range `4..=16 MiB` |
| `aliyun_direct_download` | `download` | Direct Aliyun Drive restore (full-object OR separate authority-pinned selective Range mode) | Mandatory `.no_proxy()`; **pinned capability ceiling `4 MiB` Range** (the 2026-08-09 Aliyun resource measurement report); shared account JSON API gate + single-flight 60 s download-URL cache |
| `r2_staging_upload` | `upload` | Host -> R2 staging multipart upload (`v2_staging.rs`, Phase B) | Control-admitted discrete part geometry & lease-aware wave calculation (see §3.4) |

> **Selective vs Full-Object Restore Separation**: Authority-pinned selective
> Range restores (e.g. fetching a single `1.95 MiB` member slice from a packed
> Aliyun object, the 2026-08-10 Aliyun production pack lanes report) execute a
> distinct `SelectiveExtentPlan` (preserving exact requested byte extents and
> member/frame verification) and NEVER emit full-object recovery receipts.

### 3.3 Tier-1 Download Transfer Knobs & Compiled-In Kernel Bounds

All download case classes use `DownloadTransferProfile`
(`#[serde(deny_unknown_fields)]`), intersected against both per-case kernel
envelopes and (when applicable) pinned provider capability generations:

| Field | Type | Per-Case Compiled-In Kernel Envelope | Safety & Engineering Rationale |
| :--- | :--- | :--- | :--- |
| `max_concurrency` | `u16` | `gdrive`: `1..=8`; `aliyun`: `1..=16`; `r2_large`: `1..=64`; `r2_mixed`/`r2_whole`: `1..=128` | `gdrive` capped at empirically verified `8` (the 2026-08-10 Google Drive range tuning report); `r2` caps prevent P99 collapse. |
| `min_concurrency` | `u16` | `1 ..= max_concurrency` | Floor for opt-in rate-limit backoff; `== max_concurrency` when backoff is off. |
| `max_active_ranged_objects` | `u16` | `gdrive`/`aliyun`: `1..=4`; `r2_*`: `1..=8` | Applied **ONLY** to ranged objects (never caps sub-threshold whole-object fetches). |
| `range_threshold_bytes` | `u64` | `gdrive`/`r2_mixed`/`r2_large`: `4 MiB ..= 128 MiB` (`1 MiB` aligned); `aliyun`: **`4 MiB` exact** (`4..=4 MiB`, enforcing the verified `4 MiB` provider capability on every request including sub-threshold objects); `r2_direct_download_whole`: `0` *(disabled)* | Objects `< range_threshold_bytes` execute as one bounded request; objects `>=` split into `range_chunk_bytes` chunks. Setting `aliyun` threshold = chunk = `4 MiB` guarantees no request ever exceeds the `4 MiB` capability ceiling. |
| `range_chunk_bytes` | `u64` | `gdrive`: `4..=64 MiB`; `r2_mixed`/`r2_large`: `4..=16 MiB`; `aliyun`: **`4 MiB` exact** (`4..=4 MiB`, intersected with verified provider capability) | `4 MiB` floor prevents `2 MiB` connect-failure storms (the 2026-07-20 direct R2 final decision report); Aliyun cannot exceed verified `4 MiB` capability. |
| `max_ranges_per_object` | `u16` | `gdrive`: `1..=8`; `aliyun`: `1..=16`; `r2_*`: `1..=32` | Bounds per-object fan-out so a second active ranged object overlaps tail drain. |
| `http_connection_pools` | `u8` | `gdrive`/`aliyun`: `1..=4`; `r2_*`: `1..=8` | Independent `reqwest::Client` pools with bounded `pool_max_idle_per_host` (`<= min(4, ceil(max_concurrency / pools))`). |
| `http_version_policy` | enum | `http1_only` \| `auto_alpn` | Direct download presets default `http1_only` to prevent HTTP/2 single-TCP head-of-line blocking. |
| `connect_timeout_ms` | `u64` | `5_000 ..= 60_000` | TCP + TLS handshake timeout. |
| `idle_read_timeout_ms` | `u64` | `10_000 ..= 120_000` | Per-chunk idle timeout between received bytes (`120_000` needed to faithfully reproduce legacy `carrack-download` v0.3.0). |
| `range_deadline_ms` | `u64` | `r2_*`: `15_000..=180_000`; `gdrive`: `30_000..=300_000`; `aliyun`: **`15_000..=50_000`** (`<= 60 s` download URL TTL minus 10 s safety margin) | **Absolute wall-clock deadline covering the ENTIRE HTTP attempt** (connect, request send, response headers, bounded error-body read, AND body streaming), started strictly AFTER permit acquisition. |
| `min_progress_bytes_per_sec` | `u64` | `0` (off) or `gdrive`/`aliyun`: `16_384 ..= 262_144` (`16..256 KiB/s`); `r2_*`: `65_536 ..= 1_048_576` (`64 KiB/s..1 MiB/s`) | Optional post-TTFB slow-stream eviction measured strictly on **received body bytes** (`attempt_received`) after `progress_grace_ms` has elapsed since the **first body byte**. |
| `progress_grace_ms` | `u64` | `5_000 ..= 45_000` | Post-TTFB warm-up grace window before `min_progress_bytes_per_sec` can evict a stream. |
| `continuation_enabled` | `bool` | `true` \| `false` | Enables in-range byte-offset continuation from `persisted_cursor` on retryable body failures. |
| `max_continuations_per_range` | `u8` | `0 ..= 6` | Caps progress-advancing continuations per range (when `continuation_enabled == false`, must be `0`). |
| `max_range_attempts` | `u8` | `2 ..= 6` | Caps zero-progress / failed attempts per range. Total HTTP opens per range is hard-sealed at `<= max_range_attempts + max_continuations_per_range <= 10`. |
| `retry_backoff_base_ms` | `u64` | `gdrive`/`aliyun`: `1_000..=15_000`; `r2_*`: `250..=5_000` | Base delay for exponential backoff (R2 retains provider error-category multipliers, e.g. `1 s * 4^n` on connect failure per `materialize.rs:4861`). |
| `retry_backoff_max_ms` | `u64` | `1_000 ..= 60_000` | Backoff ceiling for client-generated delays. (Server `Retry-After` is NEVER shortened below server's requested delay; see §5.2.) |
| `rate_limit_backoff_enabled` | `bool` | `true` \| `false` | Opt-in **rate-limit-only** downward concurrency backoff (`429` / `403 rateLimitExceeded` ONLY — never triggered by intentional `range_deadline` or `slow_stream_evicted`). `false` on fixed R2 presets! |
| `rate_limit_recovery_clean_ranges` | `u16` | `4 ..= 64` | Same-epoch clean completions required after cooldown to recover `+1` concurrency permit toward `max_concurrency`. |
| `rate_limit_cooldown_ms` | `u64` | `10_000 ..= 120_000` | Minimum wall-clock interval per backoff/recovery epoch. |
| `write_buffer_bytes` | `u64` | `256 KiB ..= 4 MiB` (`256 KiB` aligned) | Per-worker pwrite staging buffer size (see §3.5 full memory envelope). |

### 3.4 Tier-1 Upload Transfer Knobs (`r2_staging_upload`, Phase B)

To remain 100% compatible with Control's discrete multipart whitelist
(`apps/control-worker/src/cf_data_plane_attempts_routes.rs:1088-1094`) and
`apps/carrack/src/v2_staging.rs:115-193` (`Geometry::calculate` / `for_cap` /
`wave_limit` / `operation_count`), `UploadTransferProfile` does **NOT** expose
arbitrary raw `part_bytes`, `wave_concurrency`, or unbudgeted retry counts.
Instead, it exposes only bounded **geometry derivation inputs**:

- `payload_time_target_secs`: `30 ..= 120` (default `90`, matching `PAYLOAD_TIME_SECS`; feeds `budget = cap * payload_time_target_secs`, from which `Geometry::for_cap` selects strictly from the Control-reviewed discrete set `{256, 192, 128, 96, 64, 48, 32} MiB` and checks `part_count <= 64`).
- `max_upload_bps_override`: optional soft cap strictly `>= 360 KiB/s` and clamped `<= min(measured_p25 / 2, local_read_gate_bps)` (and `<= 4 MiB/s` when unmeasured).
- `request_timeout_ms`: `30_000 ..= 120_000` (default `120_000`, matching `REQUEST_TIMEOUT`). Because `v2_staging.rs` shares one aggregate rate limiter across concurrent lanes (`apps/carrack/src/v2_staging.rs:1455-1474,1836-1842`), validation MUST check **concurrent lane payload plus connection overhead** against the effective timeout before creating any remote upload session:
  - For multipart uploads: `(part_size * lanes) / cap + connect_overhead_secs <= request_timeout_ms / 1000` (where `connect_overhead_secs = ceil(connect_timeout_ms / 1000)`), deriving `lanes` (1 or 2) strictly so concurrent parts fit inside both `request_timeout_ms` and the lease renewal margin.
  - For single-PUT uploads (`size <= budget`): `size / cap + connect_overhead_secs <= request_timeout_ms / 1000` (falling back to multipart or failing closed before attempt creation if a single PUT cannot fit within `request_timeout_ms`).
- `connect_timeout_ms`: `5_000 ..= 30_000` (default `10_000`).
- `http_connection_pools`: `1 ..= 4` (default `1`).
- **Hard-sealed upload invariants**: `Geometry` computes `part_size`, `lanes`,
  lease-aware `wave_limit`, and `operation_count` **before** creating any remote
  session; any transport retry budget requires explicit Control Class-A
  operation authorization; ambiguous multipart create/complete operations remain
  strictly outside generic retry loops.

### 3.5 Compiled-In Cross-Field Mathematical Invariants

Validation fails closed (`ConstraintSource::CrossField`) if **any** invariant fails:

1. `min_concurrency <= max_concurrency` (and when `rate_limit_backoff_enabled == false`, `min_concurrency == max_concurrency` or normalized/warned).
2. `max_ranges_per_object <= max_concurrency` and `http_connection_pools <= max_concurrency`.
3. `range_chunk_bytes <= range_threshold_bytes` (for ranged case classes).
4. `connect_timeout_ms <= range_deadline_ms` and `idle_read_timeout_ms <= range_deadline_ms`.
5. `retry_backoff_base_ms <= retry_backoff_max_ms`.
6. **Total range opens ceiling**: `u16::from(max_range_attempts) + u16::from(max_continuations_per_range) <= 10`.
   If `continuation_enabled == false`, `max_continuations_per_range` MUST be `0`
   (when a JSONC patch disables `continuation_enabled` and omits
   `max_continuations_per_range`, normalization sets it to `0`; explicitly
   supplying a non-zero value with `continuation_enabled: false` is rejected).
7. **Complete Memory Envelope (`<= 64 MiB` hard ceiling, fixed-capacity streaming)**:
   - Because the engine allocates one **fixed-capacity** `Vec<u8>` of exact
     length `write_buffer_bytes` per active worker, copies bounded slices into
     it (flushing via synchronous `spawn_blocking(pwrite)` BEFORE any slice
     could exceed `write_buffer_bytes`, so the buffer NEVER reallocates or
     grows past capacity), AND all adapters MUST stream chunks rather than
     buffering entire Range bodies in `Vec<u8>`, per-worker memory residency is
     bounded by `write_buffer_bytes` plus a fixed `256 KiB` overhead allowance
     (covering the retained incoming HTTP stream chunk during a flush plus
     client frame buffers):
     `u64::from(max_concurrency) * (write_buffer_bytes + 256 KiB) <= 64 MiB`.
   - At runtime, a byte-weighted permit guard holds each worker's buffer budget
     until both stream reads and `spawn_blocking(pwrite)` have joined.
   - *(Note on Aliyun Phase B)*: before wiring `aliyun_direct_download` into
     this engine, `crates/carrack-cloud-drive-aliyun/src/http.rs:330-368` MUST
     be upgraded from full-body `Vec<u8>` buffering to chunked streaming so the
     memory envelope holds identically across every adapter.
8. **Deadline Feasibility & Continuation Coupling (Sanity Bound, Not a Guarantee)**:
   - Define `implied_min_stream_bps = (range_chunk_bytes * 1000) / range_deadline_ms`.
   - Hard sanity ceiling: `implied_min_stream_bps <= case_class.max_implied_bps`
     (`256 KiB/s` for `gdrive`/`aliyun`; `4 MiB/s` for `r2_*`).
   - **Coupling with continuation on cloud drives**: on `gdrive_direct_download`
     (where measured p25 per-stream rates on slow routes drop to `~93–110 KiB/s`),
     if `implied_min_stream_bps > 96 KiB/s`, validation **requires**
     `continuation_enabled == true` AND
     `u64::from(max_continuations_per_range) + 1 >= implied_min_stream_bps.div_ceil(96 * 1024)`.
     This eliminates predictable 100%-timeout-storm configs (e.g., `64 MiB / 128 s`
     with `continuation_enabled = false`) while still allowing short `16 MiB / 90 s`
     ranges that finish in 1–2 continuations even on a `100 KiB/s` stream!
   - Static bounds remain a sanity guardrail, paired always with the sealed
     aggregate open/byte budgets and rate-limit circuit breaker.
9. **Slow-Stream Eviction Consistency**:
   - If `min_progress_bytes_per_sec > 0`:
     - `progress_grace_ms <= range_deadline_ms / 2`
     - `min_progress_bytes_per_sec <= implied_min_stream_bps` (no ambiguous
       alternative — eviction threshold must never exceed the deadline's own
       implied floor rate).
10. **Whole-Object Sub-Threshold Execution, Capability Ceiling & Exact Millisecond Math**:
    - Every planned request MUST obey the provider's pinned capability ceiling
      (`<= range_chunk_bytes` when a hard provider capability cap exists, e.g.,
      Aliyun `4 MiB` — enforced automatically by `aliyun` `range_threshold_bytes == 4 MiB`
      so a `12 MiB` object is always planned as 3 × `4 MiB` ranges and never as
      a single `12 MiB` range).
    - For objects `0 < size < range_threshold_bytes` on Range-capable providers
      (where `size` is strictly within the provider's single-request capability),
      the engine executes a **single ranged request** `Range: bytes=0-(size-1)`
      using the exact same `persisted_cursor` continuation & `206` contract.
    - For non-ranged whole-object fallback (`r2_direct_download_whole` or
      zero-length objects), the attempt deadline is computed in checked
      milliseconds:
      `max(range_deadline_ms, (object_bytes.saturating_mul(1000)).div_ceil(effective_floor_bps))`
      where `effective_floor_bps = max(min_progress_bytes_per_sec, 64 KiB/s)`
      (clamped to the caller's remaining run deadline).

### 3.6 Phase B D1 Migration, Step-Ratio & Zero-Sentinel Transition Rules

Because existing `tier1_tuning_scopes` and `tier1_tuning_audit_events` enforce
`CHECK (scope_kind IN ('dataset', 'sink', 'data_plane', 'executor_profile'))`
(`apps/control-worker/migrations/0122_v2_ai_safe_tier1_tunables.sql:75-78,271-273`),
Phase B adds a **dedicated D1 migration introducing companion tables**
(`tier1_transfer_profile_scopes` [Class A] and
`tier1_transfer_profile_audit_events` [Class B]) that share the existing
`tier1_tuning_freeze_state` singleton kill switch, `tier1_tuning_requests`
idempotency table, and identical unconditional `BEFORE INSERT` CAS/freeze
triggers — preserving every existing Class A row, audit row, and trigger
untouched with **zero Class A table rebuild**:
- **Scope ID format**: `<case_class>.<profile_name>` (using `.` separator,
  e.g. `gdrive_direct_download.default`, `gdrive_direct_download.falcon-evening`),
  100% compatible with `valid_scope_id` (`[A-Za-z0-9._-]`,
  `crates/carrack-backup-contract/src/ai_tuning/mod.rs:604-612`) and `carrack tune`
  `<scope_kind>:<scope_id>` parsing.
- **Symmetric zero-sentinel step-ratio rules** for `0`-means-disabled fields
  (`min_progress_bytes_per_sec`, `max_continuations_per_range`):
  - **Disabling (`old > 0 -> new == 0`)**: exempt from the `0.5x` step floor
    (turning off an aggressive eviction or continuation cap is always a safe
    relaxation, still subject to the 15-min per-scope cooldown).
  - **Enabling (`old == 0 -> new > 0`)**: MUST enter within
    `[kernel_min_nonzero, kernel_min_nonzero * 2]` (e.g., enabling
    `min_progress_bytes_per_sec` from `0` starts in `16..=32 KiB/s` on Google
    Drive, never jumping directly to `256 KiB/s` in one step!).
- **Discrete `bool` / `enum` transitions**: subject to the 15-min per-scope
  cooldown (no multi-oscillation within one window); rollback to LKG remains
  exempt from cooldown and step guards.

---

## 4. Built-In Presets: Exact Legacy Controls vs Hardened V2 Candidates

Exact legacy reproduction baselines are strictly separated from proposed
hardened candidates so A/B benchmarks compare against unmodified controls:

| Knob | `gdrive_direct_download.legacy_v030` *(exact 2026-08-10 control)* | `gdrive_direct_download.default` *(M7 hardened candidate)* | `r2_direct_download_whole.default` *(2026-07-20 whole control)* | `r2_direct_download_mixed.default` *(2026-07-21 EEUR winner)* | `r2_direct_download_large.default` *(2026-07-20 APAC winner)* | `aliyun_direct_download.default` *(2026-08-10 capability-pinned)* |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `max_concurrency` | `8` | `8` | `128` | `128` | `32` | `16` |
| `min_concurrency` | `8` | `2` | `128` | `128` | `32` | `2` |
| `max_active_ranged_objects` | `2` | `2` | `1` *(n/a)* | `4` | `4` | `2` |
| `range_threshold_bytes` | `64 MiB` | `16 MiB` | `0` *(disabled)* | `16 MiB` | **`64 MiB`** | **`4 MiB`** |
| `range_chunk_bytes` | `32 MiB` | `16 MiB` | `0` *(disabled)* | `4 MiB` | `4 MiB` | **`4 MiB`** |
| `max_ranges_per_object` | `8` | `8` | `1` *(n/a)* | `32` | `32` | `16` |
| `http_connection_pools` | `1` | `4` | `4` | `4` | `2` | `4` |
| `http_version_policy` | `http1_only` | `http1_only` | `http1_only` | `http1_only` | `http1_only` | `http1_only` |
| `connect_timeout_ms` | `30_000` | `30_000` | `15_000` | `15_000` | `15_000` | `15_000` |
| `idle_read_timeout_ms` | **`120_000`** | `30_000` | `30_000` | `20_000` | `30_000` | `20_000` |
| `range_deadline_ms` | `300_000` *(safety cap)* | `120_000` | `120_000` | `45_000` | `120_000` | **`45_000`** |
| `min_progress_bytes_per_sec` | `0` *(off)* | `65_536` (`64 KiB/s`) | `0` | `0` | `0` | `32_768` (`32 KiB/s`) |
| `progress_grace_ms` | `20_000` | `15_000` | `15_000` | `15_000` | `15_000` | `15_000` |
| `continuation_enabled` | `true` | `true` | `false` | `false` | `false` | `true` |
| `max_continuations_per_range` | `4` | `4` | `0` | `0` | `0` | `3` |
| `max_range_attempts` | `5` | `5` | `3` | `3` | `3` | `5` |
| `retry_backoff_base_ms` | `1_000` | `1_000` | `250` | `250` | `250` | `2_000` |
| `retry_backoff_max_ms` | **`30_000`** | `16_000` | `4_000` | `4_000` | `4_000` | `30_000` |
| `rate_limit_backoff_enabled` | **`false`** | `true` | **`false`** | **`false`** | **`false`** | `true` |
| `rate_limit_recovery_clean_ranges` | `8` | `8` | `16` | `16` | `16` | `8` |
| `rate_limit_cooldown_ms` | `30_000` | `30_000` | `15_000` | `15_000` | `15_000` | `30_000` |
| `write_buffer_bytes` | `1 MiB` | `1 MiB` | `256 KiB` | `256 KiB` | `1 MiB` | `1 MiB` |

> **Notes on legacy fidelity**:
> 1. `r2_direct_download_mixed` memory check: `128 * (256 KiB + 256 KiB) = 64 MiB` (fits exact memory envelope!).
> 2. R2 presets retain `rate_limit_backoff_enabled = false`, per-error-category
>    retry delays (e.g. connect failure `1 s * 4^n`), and same-run verified
>    range reuse across bounded outer object retries (`materialize.rs:3223,3579,4861`).
> 3. Aliyun presets bind `range_chunk_bytes = 4 MiB` and `range_deadline_ms = 45 s`
>    (strictly under the `60 s` download URL TTL), paired with the shared
>    account-level JSON API gate and single-flight expiry-aware `getDownloadUrl`
>    cache across all client pools (`crates/carrack-cloud-drive-aliyun/src/http.rs:130-149`,
>    `adapter.rs:372-455`), refreshing expired URLs before continuation/retry
>    instead of failing fatally on 60 s URL expiry.

---

## 5. Generalized V2 Download Engine Mechanics

### 5.1 Multi-Pool Client Diversification (`ClientPoolRing`)
- Build `http_connection_pools` independent `reqwest::Client` instances with
  `pool_max_idle_per_host(ceil(max_concurrency / pools).min(4))`, `connect_timeout_ms`,
  `idle_read_timeout_ms`, `http_version_policy`, no redirects, and provider-pinned
  routing (`.no_proxy()` mandatory for R2 and direct Aliyun).
- Initial pool for range `i` is `(object_idx + i) % pools`; each retry or
  continuation advances `pool_idx = (pool_idx + 1) % pools`.
- **Accurate semantics**: modulo rotation provides connection-pool
  diversification, not a guarantee of a fresh TCP socket when `attempts > pools`
  or `pools == 1`. To actively retire a classified degraded socket (after
  `slow_stream_evicted` or `range_deadline`), the engine attaches
  `Connection: close` on the retry/eviction fallback (or drops the errored
  response body immediately without draining into the pool so Hyper closes the
  underlying TCP connection rather than recycling it).

### 5.2 Account/Route Admission Gate & Epoch-Gated Rate-Limit Limiter

The engine separates two distinct controls (both covering whole-object AND
ranged requests):

1. **Non-disableable Account/Route Admission Cooldown (`AdmissionGate`)**:
   - Shared across all workers for the active account/route.
   - Whenever any response returns `HTTP 429` or Google `403 rateLimitExceeded`:
     - Parse valid `Retry-After` (delta seconds or HTTP-date).
     - Compute `wait = max(client_backoff, retry_after)` — **NEVER shorten** a
       valid `Retry-After` below the server's requested delay!
     - If `now + wait >= run_deadline` (or `retry_after > hard_retry_after_ceiling`,
       e.g., `300 s`), **terminate/defer the run fail-closed** rather than
       hammering a throttled account or silently truncating `Retry-After`.
     - Advance `gate.cooldown_until = max(gate.cooldown_until, now + wait)`.
   - Every worker waits until `now >= gate.cooldown_until` (cancellation- &
     `run_deadline`-aware), acquires `(concurrency_permit, byte_buffer_permit)`,
     and then **revalidates `AdmissionGate` AFTER permit acquisition**: if
     another worker established a cooldown while this worker was queued on
     permits, it **releases its permits immediately**, sleeps until
     `gate.cooldown_until`, and retries acquisition — closing the permit-wait
     TOCTOU window completely.

2. **Opt-In Epoch-Gated Rate-Limit Limiter (`RateLimitLimiter`)**:
   - Bounded strictly to `[min_concurrency, max_concurrency]`; starts at
     `effective_limit = max_concurrency`, `epoch = 0`. Never revokes in-flight
     permits and **never exceeds `max_concurrency`**.
   - **Triggered ONLY by explicit rate-limit signals (`HTTP 429` / Google `403 rateLimitExceeded`)**
     when `rate_limit_backoff_enabled == true` — NEVER by intentional
     `range_deadline` or `slow_stream_evicted` tail cuts!
   - **Epoch hysteresis**:
     - At most **one** multiplicative reduction (`effective_limit = max(min_concurrency, effective_limit / 2)`)
       per `rate_limit_cooldown_ms` epoch (a burst of N simultaneous 429s from
       in-flight requests collapses into **1** step, not N steps!).
     - Increment `epoch += 1`, reset `clean_in_epoch = 0`, set
       `next_change_after = now + rate_limit_cooldown_ms`.
     - Each permit records its `dispatch_epoch`. Only clean completions where
       `dispatch_epoch == current_epoch` AND `now >= next_change_after`
       increment `clean_in_epoch`.
     - When `clean_in_epoch >= rate_limit_recovery_clean_ranges`, increment
       `effective_limit = min(max_concurrency, effective_limit + 1)`,
       increment `epoch += 1`, reset `clean_in_epoch = 0`, and set a fresh
       `next_change_after = now + rate_limit_cooldown_ms` (at most `+1`
       recovery per cooldown interval).

### 5.3 Exact Range Attempt & Continuation State Machine

For each planned `FetchByteRange { offset, len }` (including sub-threshold
objects planned as single range `{ offset: 0, len: size }`):

1. **State variables (strict separation, zero double-counting)**:
   - `persisted_cursor: u64 = 0` — bytes confirmed written to `tmp` via
     completed `pwrite`.
   - `failed_attempts: u8 = 0`, `continuations: u8 = 0`, `total_opens: u16 = 0`.
   - `pool_idx = (object_idx + range_idx) % pools`.
2. **Loop while `!range_completed`**:
   - Wait on `AdmissionGate` (watching cancellation + `run_deadline`).
   - Acquire `(concurrency_permit, byte_buffer_permit)` from `RateLimitLimiter`
     + byte-weighted memory guard.
   - **Post-permit atomic recheck & budget reservation (zero TOCTOU)**:
     - Revalidate `AdmissionGate`: if `Instant::now() < gate.cooldown_until`,
       **release permits immediately**, wait until cooldown expires, and loop.
     - Check `run_deadline` and **atomically reserve 1 open slot** in the sealed
       run open budget (`run_budget.try_reserve_open()`); if exhausted, release
       permits and fail closed with `retry_exhausted`.
   - **Start single absolute attempt deadline AFTER permit acquisition & recheck**:
     `attempt_deadline = min(Instant::now() + range_deadline_ms, run_deadline)`.
   - Snapshot `attempt_start = persisted_cursor` (immutable for this attempt),
     `attempt_received: u64 = 0`, `attempt_persisted: u64 = 0`,
     `first_body_byte_at: Option<Instant> = None`, `body_eof_clean = false`.
   - Charge `total_opens += 1`.
   - **Entire HTTP exchange runs under `attempt_deadline` + cancellation**:
     - Issue `GET` with `Range: bytes={offset + attempt_start}-{offset + len - 1}`
       (plus provider immutable headers, e.g., R2 `If-Match: <etag>`).
     - **Step A — Provider Status Classification (BEFORE `206` check)**:
       - `429` -> parse `Retry-After`, notify `AdmissionGate` + `RateLimitLimiter`,
         retryable rate-limit.
       - Google `403` -> read bounded error body (`<= 16 KiB`) **under
         `attempt_deadline`** returning `Complete(bytes) | Interrupted | Oversized | Cancelled`:
         - `Complete` matching rate-limit JSON -> notify `AdmissionGate` +
           `RateLimitLimiter`, retryable rate-limit.
         - `Interrupted` (transient transport/timeout while reading 403 body) ->
           retryable transport error (charged to `failed_attempts`).
         - `Complete` non-rate-limit or `Oversized` -> **fatal fail-closed**.
         - `Cancelled` -> abort immediately.
       - `408` / `5xx` -> retryable transient error.
       - Other `4xx` -> **fatal fail-closed**.
     - **Step B — Exact `2xx` Response & Incarnation Validation**:
       - Require `HTTP 206 Partial Content`.
       - Require `headers.get_all(CONTENT_RANGE)` has **exact count == 1**
         matching `bytes {offset + attempt_start}-{offset + len - 1}/{total_bytes}`.
       - Reject non-identity `Content-Encoding`; if `Content-Length` is present,
         require exact match `len - attempt_start`.
       - Verify provider incarnation header (e.g., R2 exact response `ETag`).
     - **Step C — Fixed-Capacity Streaming Read, Live Byte Budget, Post-TTFB Eviction & Atomic `pwrite`**:
       - Allocate one **fixed-capacity** `buf: Vec<u8>` (`Vec::with_capacity(write_buffer_bytes)`).
       - Read body chunks under `tokio::select!` watching cancellation and
         `attempt_deadline`:
         - When `stream.next()` returns `None`: if `attempt_received == len - attempt_start`,
           set `body_eof_clean = true`; otherwise break as a short read
           (`body_eof_clean = false`).
         - When `stream.next()` returns `Some(Err(_))` (even if
           `attempt_received == len - attempt_start`!): keep
           `body_eof_clean = false` and break with `AttemptOutcome::TransportError`.
         - On each `Some(Ok(chunk))`:
           - On first non-empty chunk, set `first_body_byte_at = Some(Instant::now())`.
           - Reject any stream delivering more than `len - attempt_start` bytes
             (protocol error, fatal).
           - **Enforce sealed run byte ceiling during streaming**: atomically
             charge `chunk.len()` against `run_budget.try_reserve_bytes(chunk.len())`;
             if exceeded, fail closed immediately (`retry_exhausted` / byte budget).
           - Increment `attempt_received += chunk.len()`.
           - **Bounded slice copy (never grows `buf` past `write_buffer_bytes`)**:
             loop over `let mut rem: &[u8] = &chunk; while !rem.is_empty()`:
             - `let space = write_buffer_bytes - buf.len();`
             - `let take = space.min(rem.len());`
             - `buf.extend_from_slice(&rem[..take]); rem = &rem[take..];`
             - If `buf.len() == write_buffer_bytes`, flush via
               `flush_buffer(&file, offset + attempt_start + attempt_persisted, &mut buf).await`:
               - **NEVER place `spawn_blocking(pwrite)` inside `select!` against
                 network deadline**: always `.await` the blocking write to
                 completion!
               - Local I/O error from `pwrite` is **immediately fatal** (never
                 retried as a network error).
               - Only on `Ok(n)` advance `attempt_persisted += n; persisted_cursor = attempt_start + attempt_persisted; buf.clear()`.
           - **Post-TTFB slow-stream check** (if `min_progress_bytes_per_sec > 0`
             and `first_body_byte_at` elapsed `>= progress_grace_ms`):
             - Compute `rate_bps = attempt_received * 1000 / body_elapsed_ms`.
             - If `rate_bps < min_progress_bytes_per_sec`, drop the response
               stream (closing the slow TCP socket) and break with
               `AttemptOutcome::SlowStreamEvicted`.
       - **Mandatory tail flush on ALL non-local-error exits** (EOF,
         `SlowStreamEvicted`, `AttemptDeadline`, `IdleTimeout`, `TransportError`):
         - If `!buf.is_empty()` and cancellation was not triggered, run
           `flush_buffer` to completion so every received byte is durably
           reflected in `persisted_cursor` before releasing permits! (If
           cancelled, discard `buf` cleanly without leaving any background write.)
   - **Step D — Permit Release, Explicit HTTP Completion Check & Retry Transition**:
     - Release `(concurrency_permit, byte_buffer_permit)` **before** sleeping.
     - **Strict completion condition**: mark `range_completed = true` **ONLY**
       when `body_eof_clean && persisted_cursor == len`!
       - If `persisted_cursor == len` **but `!body_eof_clean`** (e.g., transport
         error/timeout occurred after delivering the final byte before valid
         HTTP body termination): do **NOT** treat as clean completion and do NOT
         credit `RateLimitLimiter`! Charge `failed_attempts += 1`; if
         `failed_attempts >= max_range_attempts`, return fatal error; otherwise
         reset `persisted_cursor = attempt_start` (re-fetching the unframed
         tail cleanly on the next pool) after bounded backoff.
     - Else (`persisted_cursor < len`):
       - Let `delta = persisted_cursor - attempt_start`.
       - Check `total_opens < max_range_attempts + max_continuations_per_range`.
       - If `continuation_enabled && delta >= 64 KiB && continuations < max_continuations_per_range`:
         - `continuations += 1`, `pool_idx = (pool_idx + 1) % pools`, continue
           immediately from `persisted_cursor` (after `AdmissionGate` check).
       - Else:
         - `failed_attempts += 1`; if `failed_attempts >= max_range_attempts`,
           return fatal error.
         - Rotate `pool_idx = (pool_idx + 1) % pools`, sleep bounded backoff
           (watching cancellation + `run_deadline`), and retry from
           `persisted_cursor` (if `continuation_enabled`, keeping any flushed
           bytes) or `0` (if `!continuation_enabled`, resetting `persisted_cursor = 0`).
3. **Final Object Verification & Atomic Publish**:
   - After all ranges finish, run `verify_and_publish_ranged_temp`: `sync_all()`
     -> exact `metadata.len() == expected_len` -> full sequential SHA-256 match
     -> `persist_noclobber`.

### 5.4 Sub-Threshold Object Scheduling
- `object_semaphore` (sized `max_active_ranged_objects`) is acquired **strictly
  inside `fetch_entry_ranged`** (for objects `>= range_threshold_bytes`).
- Sub-threshold objects (`< range_threshold_bytes`) run through the same
  `AdmissionGate` + `RateLimitLimiter` + single-range continuation path without
  acquiring `object_semaphore`, so many small objects utilize full `max_concurrency`.

---

## 6. JSONC Config Schema & Valid Example

```jsonc
{
  // Schema tag validated by carrack_backup_contract::ai_tuning::transfer
  "schema": "carrack-transfer-profile/v1",
  "case_class": "gdrive_direct_download",

  // Named profiles under this case_class; select via `--transfer-profile <name>`.
  "profiles": {
    "default": {
      // Inherits compiled-in gdrive_direct_download.default
      "range_chunk_bytes": 16777216,       // 16 MiB
      "range_deadline_ms": 120000,         // 120 s full-attempt deadline
      "http_connection_pools": 4,
      "min_progress_bytes_per_sec": 65536  // 64 KiB/s post-TTFB eviction
    },
    "falcon-evening": {
      // High-variance overseas evening proxy: smaller 8 MiB ranges + tighter deadline
      "extends": "default",
      "max_concurrency": 8,
      "min_concurrency": 2,
      "range_threshold_bytes": 8388608,    // 8 MiB (>= range_chunk_bytes)
      "range_chunk_bytes": 8388608,        // 8 MiB
      "range_deadline_ms": 75000,          // 75 s (implied ~109 KiB/s; continuation enabled)
      "min_progress_bytes_per_sec": 65536,
      "progress_grace_ms": 15000,
      "http_connection_pools": 4
    },
    "hawk-daytime": {
      // Fast daytime route: explicitly raises threshold alongside 32 MiB chunk (invariant 3!)
      "extends": "legacy_v030",
      "max_concurrency": 8,
      "range_threshold_bytes": 67108864,   // 64 MiB
      "range_chunk_bytes": 33554432,       // 32 MiB
      "range_deadline_ms": 240000,         // 240 s (implied ~136 KiB/s; continuation enabled)
      "min_progress_bytes_per_sec": 0
    }
  }
}
```

### 6.1 Offline AI-Facing CLI Surface (`apps/carrack/src/tune.rs`)
- `carrack tune transfer-bounds [--case-class <class>]` — prints compiled-in
  per-case kernel bounds, cross-field invariants, `HARD_SEALED` exclusions, and
  all built-in named presets as structured JSON.
- `carrack tune check-transfer --file <path.jsonc> [--profile <name>]` — parses
  with `ai_tuning::jsonc`, validates every profile (or one named profile)
  fail-closed, redacts any secret/URL `HARD_SEALED` values, and emits a
  multi-error `TuningValidationReport` plus canonical `digest_hex` per valid
  profile.

---

## 7. Structured Telemetry & Non-Survivorship AI Tuning Protocol

Every transfer run emits `carrack-transfer-telemetry/v1` (`--telemetry-out <path.json>`,
always written **outside** immutable ciphertext/fetch-bundle directories, plus
one compact summary line on stderr):

- **Identity & Provenance**: `schema`, `authority_source` (`builtin` | `local_unattested` | `control_managed` | `control_verified_export`), `case_class`, `profile_name`, optional `scope_id`/`config_revision`, `config_digest_hex`, `effective_config`.
- **Workload & Route Context**: `workload_digest_hex` (canonical digest of sorted object sizes/count for matched A/B comparisons), `route_context_hint` (coarse host/region tag, zero credentials/IPs), `objects_total`, `objects_ranged`, `verified_bytes`, `attempted_bytes_total` (including cancelled/aborted attempts), `discarded_bytes`, `waste_amplification_ratio`, `elapsed_ms`, `verified_goodput_mib_per_sec`, `exact_verified`, `outcome` (`ok` | `retry_exhausted` | `deadline_exceeded` | `rate_limit_deferred` | `fatal_error` | `infra_invalid`).
- **Range & Reliability Metrics**: `ranges.{planned, completed, duration_ms_{p50,p95,p99}, ttfb_ms_{p50,p95}}`, `retries.{http_requests_total, timeout_deadline, timeout_idle, slow_stream_evicted, http_429, http_403_rate_limit, http_403_interrupted, http_5xx, transport_error, continuations, continuation_saved_bytes}`, `admission_cooldown_ms_total`, `rate_limit_limiter.{backoff_events, min_effective_concurrency, recovery_events}`, per-pool stats, and `local_io.{pwrite_ms_{p50,p95}, verify_and_fsync_ms_total}`.

### 7.1 Acceptance & LKG Promotion Rules (Zero Survivorship Bias)

Following the 2026-07-20 direct R2 final decision report and
the 2026-07-19 adaptive R2 materialization principles report:

1. **Failed runs are retained as negative eligibility evidence** (never
   silently discarded!):
   - Only runs marked `infra_invalid` (e.g., operator SIGTERM, expired OAuth
     before start) are excluded from candidate scoring.
   - Any candidate that produces **`retry_exhausted` or `exact_verified == false`**
     is **immediately disqualified** from LKG promotion (preventing the 2 MiB R2
     survivorship trap).
2. **Matched Interleaved Comparisons**:
   - Compare incumbent vs challenger only on the **same `workload_digest_hex`**
     and matching `route_context_hint` across at least **3 interleaved exact
     repetitions** (reversing order on alternating repetitions).
   - Require `waste_amplification_ratio <= 0.05`, `(http_429 + http_403_rate_limit) / http_requests_total <= 0.01`,
     and improvement in **both median and lower-tail (minimum)** verified goodput
     before promoting LKG (plus the existing 15-min Control observation window
     in Phase B).
3. **Diagnostic Decision Matrix**:
   - Local I/O dominates `elapsed_ms` -> stop tuning network knobs.
   - High `duration_ms_p95` / `slow_stream_evicted` / `timeout_deadline` with
     zero `429`/`403` -> step `range_chunk_bytes` down one power-of-two, check
     `http_connection_pools`, ensure `continuation_enabled = true`.
   - Non-zero `http_429` / `http_403_rate_limit` / `admission_cooldown_ms_total` ->
     lower `max_concurrency`, raise `retry_backoff_base_ms`, do NOT shrink
     `range_chunk_bytes`.

---

## 8. Phased Rollout Plan

### Phase A — Immediate (Zero D1 Migration; Unblocks M7 Falcon A/B Benchmark)
1. Add `crates/carrack-backup-contract/src/ai_tuning/transfer.rs` with
   `TransferCaseClass`, `DownloadTransferProfile`, `UploadTransferProfile`,
   per-case kernel envelopes, cross-field invariants, exact legacy + hardened
   built-in presets, JSONC validator reusing `ai_tuning::jsonc`, and redacted
   `HARD_SEALED` diagnostics (also patching `scan_patch_for_hard_sealed` in
   `ai_tuning/mod.rs` to redact URL/credential values).
2. Add `carrack tune transfer-bounds` and `carrack tune check-transfer` in
   `apps/carrack/src/tune.rs`.
3. Upgrade `apps/carrack/src/v2_restore.rs` + `apps/carrack/src/v2_drill.rs` +
   `apps/carrack/ops/v2-drill-unit` + `apps/carrack/src/v2_drill_isolation.rs`:
   - Wire generalized download engine (`ClientPoolRing`, `AdmissionGate`,
     `RateLimitLimiter`, exact 3-variable continuation cursor, full-attempt
     `range_deadline_ms`, post-TTFB `attempt_received` slow-stream eviction,
     ranged-only `object_semaphore`, `Complete|Interrupted|Oversized|Cancelled`
     403 body handling, exact single `Content-Range` header check,
     `Option<u16>` `--concurrency`, and `carrack-transfer-telemetry/v1` written
     outside `fetch/`).
   - Add fetch-only optional read-only `transfer-config.jsonc` binding in
     `v2-drill-unit` and `DrillMode::Fetch` isolation check without modifying
     offline drill isolation or Control wire receipts.
4. Comprehensive unit + integration tests covering every invariant, redaction,
   cursor/pwrite atomicity, partial-buffer eviction, short continuation tails,
   403 interrupted-body retry, duplicate `Content-Range` rejection, pool
   diversification, admission cooldown, epoch-gated backoff, sub-threshold
   concurrency, and `v2_drill_isolation` optional config binding.
5. Build release binary, sync to Falcon, and run matched M7 Falcon A/B live
   comparison (`gdrive_direct_download.legacy_v030` vs `gdrive_direct_download.default`)
   recording full telemetry in deployment-specific evidence.

### Phase B — Control D1 Tier-1 Enrollment & Multi-Lane Adoption
1. Enroll `Tier1ScopeKind::TransferProfile` via a dedicated D1 migration adding
   companion tables `tier1_transfer_profile_scopes` (Class A) and
   `tier1_transfer_profile_audit_events` (Class B) sharing `tier1_tuning_freeze_state`
   and `tier1_tuning_requests` (preserving all existing `0122` tables/rows/triggers
   untouched), using `<case_class>.<profile_name>` scope IDs, symmetric
   zero-sentinel step guards, `TransferAuthorityMode::ControlManaged` task-bound
   immutable profiles (rejecting local overrides in managed mode), and
   compiled-key verified `carrack tune export-transfer-profile`.
2. Wire `r2_staging_upload` geometry inputs into `apps/carrack/src/v2_staging.rs`.
3. Upgrade `crates/carrack-cloud-drive-aliyun/src/http.rs` to streaming Range
   bodies and wire `aliyun_direct_download` (preserving shared JSON API gate,
   single-flight URL cache, and separate selective-extent mode) + `r2_direct_download_*`
   (preserving `.no_proxy()`, `If-Match` ETag pinning, and same-run verified
   range reuse).

### Phase C — Multi-Session Resumable Restore (>10 GiB Datasets)
1. Scoped strictly to standalone `v2-restore-fetch --resume` (or a future
   versioned `api-fetch-evidence/v2` multi-consent drill protocol + Control
   acceptance; existing single-consent `ApiFetchEvidence` and empty-StateDirectory
   drill contract remain unchanged).
2. Persist atomic range receipts (fsync data before publishing receipt, bound to
   `(authority_digest, file_id, revision_id, offset, len, range_sha256, consent_lineage)`),
   rehashing retained ranges on resume before trusting them.
