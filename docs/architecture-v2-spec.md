---
description: "Consult the V2 architecture contract before changing packing, sink authority, encryption, restore or lifecycle policy."
---

# Carrack Architecture V2 Specification

> **Superseded as normative authority:** consult [Living Specs](../specs/README.md), especially the [backup authority](../specs/domains/backup/authority-and-retention.md) and [finite data-plane worker](../specs/domains/backup/data-plane-workers.md) contracts.
> This document remains available for design context and historical detail.

- **Status:** Post-Round-4 Dual-Review + Final Hardened Dataset Policy Model (2026-11-29, Revision 12
  — integrates all 26 design-review findings [3 Critical, 13 High, 10 Medium]
  from **Astra Max** Rev 11 re-review (`call-ccd2759128d6dfe304b93909`) on top
  of Rev 11's 24 findings (`call-0caa063f15a3f481aa859d2e`): transaction-resolved
  forward-only vs retrospective policy scoping, strictly mutually exclusive
  `QuorumSatisfied` (>=1 replica) vs `DiscardAuthorized` (per-generation
  `DiscardEvidenceReceipt`), full hold-scope & active-task matcher in
  `delete_committed` with live D1 `unixepoch('now','subsec')` & `control_hold_state`
  joins, Phase 3 proof-gated release of `dataset_retention_owners.hold_id` over
  frozen owned-catalog/copy population, dual-layout V1 fence gate before
  `v2/datasets/<physical_root_slug>/...` writes, separated historical
  `archive_id` vs single-segment `<physical_root_slug>`, unified `CARRENC1`
  across ALL `ArchiveSink`s (cutting plaintext archive fork; unpacked plaintext
  stays on `DeliverySink`), prepared checkpoint vs signed `commit_attestation`,
  `physical_layout_repack` successor contract, activation-frozen
  `approved_sink_principals[]`, monotonic `dataset_policy_activation_seq`
  decoupled from content digest, canonical `dataset_retention_owners` in the
  25-table inventory, mode-specific `topology_legs[]`, exhaustive fail-closed
  change classifier, sink-side delivery idempotency, and honest 7d/30d scrub
  SLOs across cloud + local ZFS + checkpoints; built on Revision 9,
  which integrated all critical/high/medium/low findings from Round-2 **Astra Max**
  [32 code-verified findings] and **Fable Max** [18 findings + simplification
  cut list] on top of Rev 6–8: closes retention/credential/ingest/incarnation
  data-loss races, sharpens `TopologySpec` [preserving `direct_only` on
  `R2 -> Hawk` and cutting unmeasured speculative gateways], fixes host
  credential-broker locking & idle rotation amplification, separates
  `api_clean_restore` vs `local_dir_restore`, adds `backup.repair` sink-to-sink
  healing, and eliminates all Rev 6–8 contract/terminology drift)
- **Companion Document:** [`v2-doc-design.md`](v2-doc-design.md) defines the
  V2 documentation taxonomy, core concept glossary, persona reading paths, and
  synchronized normative-contract update checklist.
- **Normative Alignment Note:** V2 deliberately evolves specific V1 clauses in
  [`requirements.md`](requirements.md), [`deletion-policy.md`](deletion-policy.md),
  [`deployment-boundaries.md`](deployment-boundaries.md),
  [`transfer-platform.md`](transfer-platform.md),
  [`cloud-drive-backup-design.md`](cloud-drive-backup-design.md),
  [`control-web.md`](control-web.md), and
  [`cloudflare-control-plane-design.md`](cloudflare-control-plane-design.md)
  (specifically: configurable multi-domain quorum superseding Hawk-only
  retirement, low-complexity `CARRENC1` with simple 2-copy offline keyring
  backup [amending `requirements.md:88-91`], policy-configured `direct` vs
  `cf_proxy` on eligible non-Hawk legs while preserving `R2 -> Hawk`
  `direct_only`, host credential broker + proactive keepalive monitoring,
  Clio `L0–L3` + Analytics Engine replacing mandatory R2 telemetry for
  persistent nodes, per-archive sunset of D1 browse-VFS rows in favor of a
  bounded rebuildable R2 latest-generation namespace cache [amending
  `requirements.md:79-87`], and Worker-enforced read-only config/policy
  boundary on `control-web`). Each contract amendment **MUST** be committed
  atomically in the phase that activates the corresponding behavior; existing
  V1 contracts remain binding until superseded by their phase gate.
- **Normative keywords:** **MUST**, **MUST NOT**, **SHOULD**, and **MAY** carry
  their RFC 2119 meaning.

---

## 0. Supreme Invariant: Restore-First ("An Unrestorable Backup Does Not Exist")

**Restorability is the non-negotiable core of the entire Carrack system.** Every
packing, encryption, compaction, quorum, retention, and monitoring rule is
subordinate to five absolute laws:

1. **No upload response counts as a backup:** An `ArchiveSink` `ReplicaProof` is
   admissible **only** after the complete generation graph — Ed25519-signed
   checkpoint, portable VFS namespace root, VFS replica location index, and
   every referenced physical object with an authenticated per-sink physical
   locator `(provider_file_id, version, codec, key_id, encoded_bytes,
   cipher_sha256)` — is uploaded and independently verified against native
   reference checksums.
2. **Simple multi-copy key-backup verification gates encrypted retirement
   (`key_backup_verified_receipt`):** Encryption stays deliberately lightweight
   (blinding cloud-drive content/filenames without heavy KMS or scheduled key
   rotation; rotated only manually if compromise is suspected). Every
   `ReplicaProof` and checkpoint binds its `key_id` to D1
   `archive_encryption_keys`, and the versioned offline export bundle preserves
   **ALL historical `key_id` epochs + the Ed25519 checkpoint verifying public
   key** across **at least 2 offline copies in 2 failure domains outside BOTH
   Cloudflare and Hawk** (eliminating single-file loss in Zero-D1 recovery).
   `key_backup_verified_receipt` binds `(archive_id, key_id_set_digest,
   export_bundle_sha256)`; at `delete_committed`, D1 verifies that every
   `key_id` referenced by the generation is covered by a verified receipt
   (adding any new `key_id` automatically pauses encrypted retirement for
   generations referencing it until the updated export bundle is verified!).
3. **Two explicit restore proofs per sink (`api_clean_restore` +
   `local_dir_restore`):**
   - **`api_clean_restore`:** Proves live cloud-API recoverability on a clean
     machine using a **fresh OAuth grant** (zero D1, zero Hawk/`SinkAccountDO`
     state; streaming verify-only permitted so drills do not require terabytes
     of scratch disk), binding `(archive_id, generation_seq, sink_id,
     endpoint_generation, grant_id, driver_revision, key_id_set_digest,
     checkpoint_sha256, namespace_root_sha256, replica_root_sha256)`. Establishes
     a per-`(archive, sink, driver_revision, key_id_set)` baseline re-verified
     on a bounded cadence (e.g., every 30 days or N generations) so individual
     generations retire on `ReplicaProof` + unexpired baseline without
     re-downloading terabytes per generation.
   - **`local_dir_restore`:** Proves air-gapped offline decoding of manually
     downloaded / Google Takeout `.enc` exports (bounded manual sample + full
     offline decode of an API-mirrored export with networking disabled),
     resolving objects strictly by `(encoded_bytes, cipher_sha256)` +
     `CARRENC1` header (never relying on filenames or `provider_file_id`)
     against a trusted `checkpoint_sha256` or explicitly named historical
     generation.
4. **No deletion or GC may break an already-admitted restore:** Every dataset
   has **one explicit `retention_owner`** (`v1_hawk_only` vs
   `v2_quorum_controller`). R2 staged raw (including `v2/ingest/` packs) retires
   **only** through the linearized `delete_committed` gate. Historical archived
   cloud packs are **immutable and retained by default** (no automatic GC).
5. **Continuous integrity verification, automatic hold, and sink-to-sink repair
   (`backup.repair`):** Scheduled sink inventory (bounded pagination or
   per-locator `stat`/`read` reconciliation) + deterministic round-robin Range
   decryption scrubbing automatically writes a **sink-scoped system hold** on
   any integrity anomaly AND schedules **`backup.repair`** to copy verified
   byte-identical `CARRENC1` ciphertext (`cipher_sha256`) from a surviving
   healthy sink to restore redundancy after R2 has retired.

---

## 1. Operational Baseline, 140-Day Lessons & Dual-Review Simplifications

### 1.1 Hard-Won Lessons from 682 Commits & 112 Migrations (2026-07 to 2026-11)

| # | Real V1 Production Scar | Root Cause | V2 Direct, Low-Cost Solution |
|---|---|---|---|
| **1** | D1 grew to `4.55 GiB` (112 migrations), silent `>4 GiB` `meta()` stall (9.2 days), `191,666` VFS writes/gen (`2.67 GiB`/30 gens) | D1 stored browse VFS JSON, `5.47M` auth nonces (`810 MiB`), `464k` telemetry receipts (unindexed `MIN()` trigger), and 6 duplicated task tables | **Compact 25-table D1 core (explicitly classified in Section 8.1):** VFS authority lives on immutable sink objects + bounded latest-gen R2 cache (`~50,000x` fewer D1 writes/gen); replay protection moves in-place onto `executors` (`0` extra rows, `0` extra DO!); Clio `L0–L3` + Analytics Engine replaces telemetry D1 table -> steady-state **`< 500 MiB`** |
| **2** | 25+ lease-expiry, orphaned-lock, repair-loop, and offline-lockout fixes (`a271fb9`, `af330af`, `bc150c6`, `994cc2e`) | Every subsystem built its own task state machine and sweeper; `offline` locked executors out of self-recovery | **ONE generic 7-state finite-task engine** (`queued / leased / verifying / accepted / blocked / retryable_failed / terminal_failed`) + 1 sweeper; offline nodes ALWAYS remain authorized to submit fresh-signed heartbeats and terminal receipts |
| **3** | 3 overlapping pack formats (`CSUIPK01`, `KYLEBAT1`, `CARRPKV2`) & 7.8M flat small objects | Small files landed flat in R2 (`~800x` metadata bloat, `5–6x` slower local sync, budget deadlocks) | **Unify strictly on `CARRPKV2`** (`carrack-raw-pack-footer/v2`) with sans-IO wasm32 verification + configurable LSM tiered compaction (`v2/datasets/<slug>/ingest/` -> `v2/datasets/<slug>/packs/`) |
| **4** | Silent proxy leak (45x slower Aliyun run) & adaptive-controller tail collapse (`42e8041`, `20260720`, `20260721`) | Ambient proxy env hijacked clients; adaptive concurrency (`v1/v2`) triggered HTTP 503 storms | Route posture bound in compiled driver + **physical-interface socket enforcement** (guards against transparent VPN/TUN without DNS TOCTOU). **Static measured profiles** (Direct R2 per-route Range deadline; GDrive `8x32 MiB` = `10.73x`; Aliyun `20 MiB` parts) |
| **5** | Aliyun `getDownloadUrl` 429 storm (>2m cooldown), `exist=true` null crash, `512 MiB` RSS spike, third-party OpenList refresh issuer (`20260809`) | Unserialized Open API calls, uncached download URLs, full-object RAM buffering, `api.oplist.org` issuer | **Per-account `SinkAccountDO`** (for CF-hosted grants) & **single host credential broker daemon** (for direct host grants: serialized `load -> refresh -> stage` lock + Control-API permit + Signed URL Cache) + **O(1) streaming RSS** + explicit `managed_third_party_issuer_domain` classification (pragmatically keeping working `openlist-online/v1`, `native-oauth/v1` optional) |
| **6** | Cloud-drive plaintext exposure & content-scan ban risk without heavy KMS (`20260811` benchmark: `2,278 MiB/s`) | Plaintext backups exposed data/filenames; a separate KMS added heavy complexity | **Deterministic `CARRENC1` (`aead-framed/v1`, ~150 LOC):** exact `1 MiB` ciphertext frames (`1,048,560 B` plaintext + `16 B` GCM tag), HMAC-derived salt & opaque filename, D1 hardened keyring + 2-copy offline export verified via `key_backup_verified_receipt` |
| **7** | Host-coupled `hawk.*` tasks & conflating research workspace with durable backup | Hardcoded host names; routed overseas cloud-to-cloud bytes through domestic home link | **Machine Role routing** + **Two-Axis Sink Taxonomy (`ArchiveSink` vs `DeliverySink` × `authoritative_backup` vs `consumer_only`)** + Topology-Driven Execution Plane |
| **8** | Billing traps & 15–20 min AWS metric lag ([executor billing](runbooks/executor-billing.md)) | Lightsail meters `ingress+egress` (persists across instance delete); Vultr meters `outbound_only`; premature lock release caused overage | Explicit `metering_direction` in `QuotaPool`, executor hard stop before lease expiry, permanent immutable reservations (for delayed-metric providers, released **ONLY** by provider observation covering `last_body_ts`, NEVER on terminal receipt!) |
| **9** | Concurrent destination corruption, moving S3 listings, silent 9.2-day Cron stall | Missing local `flock`; live listings treated as snapshots; Cron swallowed step errors | Mandatory canonical-destination **`flock`**; frozen discovery manifests with overlap windows; **4-Ring Monitor** with `$0` external DMS liveness + cross-sink head anchor |

### 1.2 Dual-Review Simplification Cut List (Fable Max + Astra Max Consensus)

To keep the core minimal, robust, and low-churn, Rev 6 explicitly **removes**
seven over-engineered or risky components proposed in Rev 5:

| Removed Rev 5 Component | Replaced By (Simpler & Stronger) |
|---|---|
| `ExecutorAuthDO` (extra DO SPOF) | In-place `(boot_epoch, max_seq, replay_bitmap_64)` on existing `executors` row (`0` new rows, `0` new DO) |
| Wall-clock 30s `hold_epoch` barrier | Keep 20-min retention lease; use atomic D1 `UPDATE ... SET state='delete_committed' WHERE ... hold_epoch=?E AND NOT EXISTS(<hold>)` as exact linearization point |
| `HEAD.enc` mutable pointer on Drive | Deleted; use Ed25519-signed immutable checkpoints written only after D1 CAS + out-of-band DMS `(generation_seq, checkpoint_sha256)` anchor |
| Orphan R2 reaper | Deleted; unknown R2 objects go to `quarantined` + Clio `L3` alert; incomplete multiparts expire via bucket lifecycle |
| `backup.recompact` automatic GC | Deferred out of V2 core; forward-only parameter tuning (`$0`); historical packs remain immutable by default |
| Custom `security_epoch` / `metadata_expires_at_ms` | Deleted; existing `carrack-release-deployment/v2` exact `(current_digest -> desired_digest)` approved plans already prevent rollback without clock-skew lockout |
| 3 hand-written crypto/pack SDKs | **1 authoritative Rust codec/verifier core** (native + Wasm bundle for `@carrack/sdk` TS + thin Go client/CLI wrapper), eliminating 3x crypto bug surface |
| Unmeasured Rev 7/8 speculative transport gateways & normative inline adaptive concurrency (Rev 9 cut) | Keep V2 core strictly to measured topology modes (`local_only`, `direct`, `cf_proxy[cf_do_streamer \| object-scoped cf_worker_stream]`) and **static measured transfer profiles** (experimental adaptive/mixed modes stay non-normative benchmarks); simplify `TokenWatchdog` to 2 timers (`max_idle`, `max_probe_age`) + orthogonal D1 fields; drop Go option for Ring 4 watchdog (`AGENTS.md:139-140`) |

### 1.3 P0 Stabilization Baseline (Already Shipped 2026-11-28)

`f99d1ee` (6 P0 fixes) and `4d4462c` (Clio `event-v1` alert sink + D1 retention
policies for alert outbox & telemetry receipts) are deployed and live-verified:
`task_raw_retention_worker` runs cleanly in `~250–900 ms`, dataset hold
`hold_hl_mainnet_node_data_backup_gate_20261128` protects all `4,142` unsettled
realtime sets (`~71 GiB`), and `d1_maintenance` (`policy_revision = 3`,
`batch_size = 1000`, `~288k rows/day`) is steadily auto-vacuuming the historical
nonce backlog (`-14.5 MiB` verified immediately).

---

## 2. End-to-End Content-Addressed Data Flow, `CARRPKV2` & `CARRENC1`

```text
Stage 1: Edge Uploader          Stage 2: Tiered R2 Staging (Per-Node Isolated)    Stage 3: Dual-Axis Sink Fanout                 Stage 4: Linearized Retirement
──────────────────────          ──────────────────────────────────────────────    ──────────────────────────────                 ──────────────────────────────
Upstream / Realtime WS          2a. Per-Dataset + Collector Warm Ingest           [ArchiveSinks — Immutable CARRENC1 Packs]      D1 Retention Controller
  │                               v2/datasets/<slug>/ingest/<id>/<gen>/                ├─ CF BackupStreamerDO -> Google One (.enc)    ├─ Linearized delete_committed
  ▼                                 <aa>/<sha>-<inc>.carrpk                            ├─ Physical Host       -> Aliyun (.enc)      ├─ Unified QuorumSatisfied OR
Configurable Flush (e.g. 5m)      (PutObject-only prefix token; NEVER deleted          └─ Optional Local ZFS  -> Pack Archive (.enc) │  DiscardAuthorized (exclusive!)
Seal & Hash to Private Spool       by compactor — retires only via retention!)           (each emits full-gen ReplicaProof +        │  + live D1 clock & epochs
-> Conditional PUT / S3 MP        │                                                       signed commit_attestation!)               ├─ Checks ALL hold scopes +
(64 KiB buf, ~5–15 MiB RAM,       ▼                                                                                                 │  active task/copy leases
 signed LayoutSpec JSON)        2b. Pack Compactor (Scratch-Disk Runner)          [DeliverySinks — Consumer-Only Unpacked/Custom]   ├─ Retires compacted + ingest
  └─────────────────────────>     Verifies member multiset -> writes 1 fresh        ├─ carrack-sink-posix-fs (original FS tree)     │  packs together
                                  CARRPKV2 into v2/datasets/<slug>/packs/           └─ Custom Data-House Sinks (ClickHouse /        └─ Retains compact permanent
                                    <aa>/<sha>-<inc>.carrpk                            DuckDB / Iceberg / Corsair via SPI;             generation & policy authority
                                  (sized to frozen GATING sinks' ENCODED               sink-persisted idempotency + watermark;
                                   wire ceilings; excludes async_mirrors!)             strictly consumer_only w/ bounded lease)
                                  └─────────────────────────────────────────────>
```

### 2.1 Unified `CARRPKV2` Format & Exact Crate Alignment

V2 standardizes on **`CARRPKV2`** (`crates/carrack-backup-pack`), pinning to
the wire contracts in `crates/carrack-backup-pack`. The fixed magic is shared by
wire versions 2 and 3.

| Region | Size | Exact Wire Contract |
|---|---|---|
| Fixed header | `32 bytes` | Magic `CARRPKV2` (8B), version `2` or `3` (u16 LE), header bytes `32` (u16 LE), 20 reserved zero bytes |
| Member payload stream | Sum of stored member bytes | Contiguous member ranges in physical order. Version 2 stores original bytes. Version 3 declares one codec per member, either `raw` or a single dictionary-free `zstd` frame with a maximum 2 MiB window. |
| Canonical `PackFooter` | Up to 64 MiB host recovery and 32 MiB streaming Worker seal | Version 2 uses `carrack-raw-pack-footer/v2`. Version 3 uses `carrack-raw-pack-footer/v3` and adds `encoding: {codec, stored_bytes}` to each record. In both versions, `length` and `sha256` describe the original file. Offsets advance by stored bytes. Version 3 can represent an empty file with `raw` and zero stored bytes. |
| Fixed trailer | `96 bytes` | Magic `CARRTRL2` (8B), same version as the header (u16 LE), trailer bytes `96` (u16 LE), 4 reserved zero bytes, `footer_offset` (u64 LE), `footer_bytes` (u64 LE), `pack_bytes` (u64 LE), raw SHA-256 of the footer (32B), 24 reserved zero bytes |

The existing writer continues to emit version 2. Hawk preparation opts into
version 3 through `carrack v2-pack`. It uses zstd level 1 when a member saves
at least 5% and maps each decoded member back to its exact original digest.
`CARRENC1` framing is independent of the pack version.

1. **Streaming verification:** The Worker checks the trailer and hashes the
   footer as the body arrives. It independently encodes and hashes the
   expected canonical footer one member at a time from the frozen manifest.
   It verifies the SHA-256 of every decoded member and caps version 3 at
   2 GiB of decoded bytes. A 65,536-member maximum is also subject to the
   exact serialized manifest, footer and encoded pack ceilings. Native
   restore checks the pack identity and every decoded file before promotion.

2. **True re-packing during compaction (never raw byte concatenation):**
   `pack_compactor` runs on a runner with local scratch disk, constructs one
   frozen output `PackPlan` respecting `usage_batch_key`, `pack_affinity`,
   `max_members (65,536)`, and the **intersection of the frozen gating
   authoritative sinks' ENCODED wire byte limits** (excluding non-gating
   `async_mirrors`, whose incompatible ceilings yield a bounded
   `mirror_unsupported_geometry` or separately planned mirror job), streams ONLY verified member payloads into ONE fresh
   `CARRPKV2` header/footer/trailer, hashes the full sealed file to a private
   spool, and uploads via single conditional `PUT` (or S3 API conditional
   multipart completion — never native Worker `multipart.complete()` which
   lacks conditional headers).
3. **Independent compaction acceptance:** Before `v2/datasets/<slug>/packs/` output is accepted,
   an independent verification confirms whole-body SHA-256 == key AND exact
   member multiset `(logical_member_id, length, sha256)` equals the union of
   all input ingest footers. A pack is treated as "full" when EITHER encoded
   bytes hit `target_encoded_bytes` OR member count hits `65,536`.
4. **Hybrid placement & V1 raw-mirror coexistence:** Large natively seekable
   files (`>= standalone_threshold_bytes`, default `256 MiB`) stay standalone
   blobs (or ordered extents when exceeding a sink's encoded object ceiling);
   zero-byte members remain metadata-only (planner v5). Existing V1 byte-
   identical raw-mirror datasets continue operating unchanged until migrated
   per versioned dataset with an independent full rehash matching the same
   frozen member root.

### 2.2 Per-Collector Isolated Content-Addressed Staging & Incarnations

To eliminate both cross-collector overwrite risk and delayed-delete collisions:

```text
Warm ingest (per dataset+collector): <pool_prefix>/v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/<sha256[0..2]>/<sha256>-<incarnation>.carrpk
Compacted pack (per dataset):        <pool_prefix>/v2/datasets/<physical_root_slug>/packs/<sha256[0..2]>/<sha256>-<incarnation>.carrpk
Standalone blob (per dataset):       <pool_prefix>/v2/datasets/<physical_root_slug>/blobs/<sha256[0..2]>/<sha256>-<incarnation>
```

- **Per-dataset `<physical_root_slug>`, per-collector isolation & dual-layout V1 fence:**
  Every `Dataset` permanently reserves an immutable, single-component ASCII
  **`<physical_root_slug>`** (`^[a-z0-9][a-z0-9._-]{0,62}$`) per R2 pool and
  per `ArchiveSink` — strictly decoupled from legacy cryptographic `archive_id`
  text (which Migration `0111:8–14` allows up to 128 UTF-8 bytes including `/`).
  Migration 0007 keys executor identity by `(executor_id, executor_generation)`
  (two collectors in one pool can both be generation 1). Each collector
  receives a temporary `PutObject`-only R2 credential scoped strictly to
  `v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/`,
  and every object embeds its unique `incarnation_id`.
- **Mandatory Phase 2a dual-layout V1 fence gate:** Because Phase 1 V1 matchers
  (`crates/carrack-backup-pack/src/staging.rs:102`, Migration `0111` triggers,
  and `task_raw_retention.rs`) currently fence `v2/{ingest,packs,blobs}/`
  (bare and pool-prefixed), Phase 2a **MUST** ship and test **dual-layout
  recognition** (`v2/{ingest,packs,blobs}/` AND `v2/datasets/<slug>/{ingest,packs,blobs}/`,
  both bare and pool-prefixed) across key builders, V1 candidate exclusion,
  frozen-member checks, and D1 pre-delete/auto-settle triggers **BEFORE**
  minting credentials or writing any object under `v2/datasets/...`!
- **Physical incarnation safety:** Every staged copy has an immutable
  `incarnation_id`. Re-uploading identical content while a prior copy is in
  `delete_requested` / `delete_committed` fails closed (or allocates a fresh
  `incarnation_id`), so a delayed R2 delete can NEVER clobber a newly pinned
  identical copy.
- **Domain-separated vs raw digests:** Provider/object checksums use raw
  lowercase SHA-256 of exact wire bytes; all Carrack manifests, plans, and
  checkpoints use explicit schema-prefixed canonical digests (`carrack-pack/v2`,
  `carrack-enc/v1`, `carrack-ckpt/v2`).

### 2.3 Declarative `LayoutSpec` vs Edge Wasm

Constrained edge nodes (`112–512 MiB` cgroups, realtime recorders, relays)
**MUST NOT** execute dynamically loaded Wasm plugins. Packing boundaries, usage
batches, affinity, access shapes, and thresholds are driven by signed
declarative `LayoutSpec` JSON (`carrack-backup-layout/v2`); protocols and
codecs live in compiled drivers; Wasm stays strictly for Cloudflare Workers /
DOs and the `@carrack/sdk` TS wrapper (never untrusted edge plugins).

### 2.4 Low-Complexity Deterministic Framed Encryption (`CARRENC1` / `aead-framed/v1`)

**Threat Model & Simplicity Goal:** Blind external cloud-drive vendors (Google
Drive, Aliyun Drive) to **both file content and real filenames/directory
structure** and prevent false-positive content-scan bans — using ~150–200 LOC
with zero KMS ceremony.

#### Proven Performance & Exact Alignment Wire Format (`CARRENC1`)

Built on Carrack's `2,278 MiB/s` `AES-256-GCM + HKDF-SHA-256` benchmark
(the 2026-08-11 cloud drive recovery cost model report)
and WebCrypto hardware acceleration in Cloudflare Workers/DO, **with Rev 6
exact wire-alignment fixes**:

- **Exact `1 MiB` Ciphertext Frames (`1,048,576 B`):**
  - `frame_ciphertext_bytes = 1,048,576` (`1 MiB`, exact `4 x 256 KiB` multiple)
  - `frame_plaintext_bytes = 1,048,560` (`1 MiB - 16 B`) + `16 B` GCM tag!
  - Frame count: `N = max(1, ceil(plaintext_total_bytes / 1_048_560))` (so
    even a 0-byte object produces 1 authenticated empty frame; exact golden
    vectors published in `contracts/`).
  - **Why exact `1 MiB` ciphertext frames:** 4 encrypted frames = **exact
    `4 MiB`** (fits Aliyun's verified `4 MiB` Range ceiling without overflow!),
    16 encrypted frames = **exact `16 MiB`**, and the planner constrains
    plaintext pack size so `64 + ceil(P / 1_048_560) * 16 + P <= min(sink.max_encoded_bytes)`
    (e.g., for Aliyun's `1 GiB` = `1,073,741,824 B` encoded ceiling, exact max
    plaintext is `1,073,725,376 B` = 1,024 frames!).
- **Deterministic Plaintext-Bound Salt & Opaque Filename (Idempotent Across
  Retries & Shared Across Sinks!):**
  - Derive three subkeys from the archive's `master_key` (32B) via RFC 5869
    HKDF-SHA-256 with zero 32-byte salt (`salt = 0x00 * 32`):
    `K_salt = HKDF(master_key, info="carrack-k-salt/v1")`,
    `K_name = HKDF(master_key, info="carrack-k-name/v1")`, and
    `K_enc  = HKDF(master_key, info="carrack-k-enc/v1")`.
  - `salt = HMAC-SHA256(K_salt, "carrack-salt/v1" || sha256_raw_32B || u64_le(plaintext_len))[0..16]`
  - `opaque_name = hex(HMAC-SHA256(K_name, "carrack-name/v1\x00" || object_kind || "\x00" || sha256_raw_32B))`
  - Per-object DEK (derived in memory on demand, **never persisted to SQLite**):
    `dek = HKDF-SHA256(ikm = K_enc, salt = salt, info = "carrack-enc/v1")`.
  - **Why this solves all retry & cross-sink traps:**
    - Exact opaque filename (`<opaque_name>.enc`) is known **before** creating
      the resumable upload session (zero rename needed).
    - Identical plaintext produces **identical ciphertext and identical
      `cipher_sha256`** across retries and across **BOTH Google One and Aliyun
      Drive** — restoring zero-upload adoption (`exist=true` / `409` / `412`),
      preventing duplicate orphans, and allowing native runners to pre-compute
      the authoritative reference `cipher_sha256` pinned into the task!
    - Distinct plaintexts produce distinct `plaintext_sha256` -> distinct 16B
      `salt` -> distinct `dek`, so AES-GCM nonces (`u32_be(0) || u64_be(i)`)
      are **never reused across distinct plaintexts**.
- **Fixed 64-byte header (`CARRENC1`):** Magic `CARRENC1` (8B), version `1`
  (u16 LE), cipher `1 = AES-256-GCM` (u16 LE), `frame_plaintext_bytes = 1_048_560`
  (u32 LE), `key_id` (8B = `SHA256("carrack-key-id/v1" || master_key)[0..8]`),
  16B deterministic `salt`, `plaintext_total_bytes` (u64 LE), 16B reserved zero.
  AAD per frame `i`: `header[0..64] || u64_be(i) || u8(is_final_frame)`.
- **Exact O(1) Range Decryption (Decoupled from Wire Range Ceilings):**
  Plaintext `[start, end)` maps to frames `[start / 1_048_560 .. (end-1) / 1_048_560]`,
  at ciphertext offset `64 + f * 1_048_576`. HTTP Range fetches split
  independently to each sink's verified wire ceiling (e.g., `<= 4 MiB` on
  Aliyun, `32 MiB` on Google Drive), authenticate complete GCM frames, and
  slice plaintext.

#### Hardened D1 Append-Only Keyring (`archive_encryption_keys`) & Offline Escrow

- **Per-archive keys in D1 (`archive_encryption_keys`):**
  `(archive_id, key_id PRIMARY KEY, key_material_b64, created_at_ms, status
  ['active'|'retired_read_only'])`. Per-archive isolation limits blast radius;
  publishers receive only the single archive key they are authorized for.
- **Bypass-proof immutability & audit guards (verified against SQLite 3.51.2):**
  1. Three SQLite triggers on `archive_encryption_keys`:
     - `BEFORE UPDATE` on immutable columns -> `RAISE(ABORT, ...)`
     - `BEFORE DELETE` -> `RAISE(ABORT, ...)`
     - **`BEFORE INSERT WHEN EXISTS(SELECT 1 FROM archive_encryption_keys WHERE key_id = NEW.key_id)` -> `RAISE(ABORT, ...)`** (blocks `INSERT OR REPLACE` / `REPLACE INTO` even when `recursive_triggers = OFF`!)
  2. `ops/check-d1-lifecycle-contract` rejects any migration containing DDL
     (`DROP`, `ALTER`, `REBUILD`) targeting `archive_encryption_keys`.
  3. 5-min Cron compares `SELECT key_id FROM archive_encryption_keys` against
     an **external reference digest stored outside D1** (e.g., Worker env /
     external audit record — never inside D1 where a Time Travel rollback would
     also roll back the reference!), firing immediate Clio `L3` on mismatch.
  4. Key rows are **excluded from ordinary D1 diagnostic dumps** and accessible
     only via a narrowly authorized recovery-export endpoint.
  5. Marked **`EXTREME DANGER`** in `AGENTS.md`, `carrackctl`, and approval
     policies; simple **versioned offline keyring export** containing **ALL
     historical `key_id` epochs + the Ed25519 checkpoint verifying public key**,
     stored in **at least 2 offline copies across 2 failure domains outside
     BOTH Cloudflare and Hawk** (never plaintext inside the blinded cloud
     drives; no scheduled key rotation unless compromise is suspected),
     verified via `key_backup_verified_receipt` (Section 0.2) plus monthly
     export-file digest check. Phase 1 atomically amends `docs/requirements.md:88-91`.

#### Isolated Crypto Worker Keyring Cutover & Drift Audit (`K1`, `K2`)

For the Cloudflare-operated backup data plane
([`cloudflare-backup-data-plane-design.md`](cloudflare-backup-data-plane-design.md)),
control-plane and byte-mover Workers MUST NEVER hold raw archive master keys;
only the isolated Crypto Worker (`carrack-crypto-worker`) holds the wrapping
secret and unwraps archive keys from a dedicated wrapped-keyring store.

- **Keyring cutover contract (`K1`):**
  1. Migration `0113` validation (`archive_key_backup_verified_receipts` /
     `key_id_set_digest`) and the Worker receipt validator switch to
     **crypto-attested keyring metadata** signed/attested by the Crypto Worker
     rather than reading plaintext rows directly from legacy
     `archive_encryption_keys`.
  2. During cutover, a durable `keyring_cutover_fence` blocks new archive-key
     writes, replica admissions, and `delete_committed` transitions until the
     whole-database rebind is independently verified.
  3. If legacy `archive_encryption_keys` is non-empty, cutover executes a
     verified whole-database rebind proving that every legacy `key_id` is
     present in the isolated wrapped keyring with bit-identical unwrapped key
     material and matching `key_id_set_digest`.
  4. **Legacy preservation (`EXTREME DANGER` invariant):** Legacy
     `archive_encryption_keys` rows and all three SQLite immutability triggers
     MUST remain untouched (never dropped, altered, or mutated). Cutover
     migrations and Worker validators MUST be tested against BOTH empty and
     populated legacy tables and across BOTH deployed and rollback releases.
- **Two-way drift audit & secret-independent rehydration (`K2`):**
  - The scheduled drift audit compares the Crypto Worker's unwrapped `key_id`
    set against the externally anchored historical `key_id_set_digest` in BOTH
    directions (missing or unexpected keys) and fails closed on any mismatch.
  - Disaster rehydration from the offline `carrack-keyring-export/v1` bundle
    into a new Crypto Worker wrapping secret MUST NOT require the original
    wrapping secret (preserving `docs/requirements.md:88-99` recovery
    independence).

---

## 3. Unified 7-State Task Engine, Machine Roles, and Directional `QuotaPool`

### 3.1 One Generic 7-State Finite-Task Engine

Replaces V1's six bespoke task state machines and 25+ lease-recovery patches
with ONE generic engine (`tasks` + `task_leases`):

```text
queued ──(lease + QuotaPool reserve)──> leased ──(receipt)──> verifying ──> accepted
  ▲  ▲                                    │                       │
  │  └──(unblocked when sink recovers)────┼──(sink quarantined)──> blocked(reason)
  └────(1-min sweeper, fenced attempts)───┴──(retryable)─────────> retryable_failed
                                                                 └> terminal_failed -> Clio L3
```

- **Adds `blocked(reason)` state:** When a sink's circuit breaker is
  `quarantined` or `tripped_open`, queued tasks transition cleanly to
  `blocked` without leasing, burning attempts, or spamming `terminal_failed`.
- **Strict attempt fencing & local hard stop:** Every executor enforces a local
  hard stop at `lease_expires_at_ms - safety_margin` (so a partitioned runner
  cannot keep spending after lease expiry). All receipts are fenced by
  `(task_id, attempt, executor_generation, frozen_plan_digest)`; late evidence
  from a superseded attempt is recorded for audit without advancing state.
- **Offline self-recovery auth:** Marking a node `offline` pauses *new* leases
  but NEVER blocks authenticated heartbeats or terminal receipts for its active
  generation.
- **Permanent compact task authority:** Compact permanent rows for terminal
  tasks, membership roots, attempts, reservations, and receipts remain in D1
  Class C (preserving audit & late-replay deduplication per
  [`deletion-policy.md`](deletion-policy.md)); only high-volume subordinate
  progress detail is TTL-pruned.

### 3.2 Machine-Role Capability Routing & In-Place Replay Protection

- Core control never names hosts (`hawk`, `falcon`, `ovh`) or sources
  (`hyperliquid`, `sui`). Runners register `executor_capabilities/v2`
  (`runtime_kind`, `failure_domain`, `roles`, `reachable_pools`,
  `route_posture`, `egress_cost_class`, `driver_digests`, `quota_pool_ids`).
- **In-place replay protection (replaces `ExecutorAuthDO`):** Each row in
  `executors` stores `(boot_epoch INTEGER, max_seq INTEGER, replay_bitmap_64 INTEGER)`
  updated atomically in place on authenticated requests: **zero row growth,
  zero extra DO SPOF, supports 64 concurrent out-of-order in-flight requests,
  and is immune to host clock skew**. Transport signatures use fresh current
  timestamps on reconnect while preserving original event timestamps inside the
  payload.

### 3.3 Directional `QuotaPool` & Uniform Circuit-Breaker States

- **Directional `QuotaPool` (`quota_pools/v1`):**
  - Explicit `metering_direction`: `outbound_only` (Vultr),
    `ingress_plus_egress` (AWS Lightsail), `daily_upload_bytes`,
    `file_creates_per_day`, `qps_bucket`, and **`stored_bytes`** (fed by Google
    Drive `about.get` and Aliyun `getSpaceInfo` — alerting immediately if quota
    approaches full or a subscription downgrade lowers `limit`!).
  - **Immutable reservations & delayed-metric release:** Reserve every metered
    hop (including retries, readback, and overlapping attempts) BEFORE
    dispatch. For providers with delayed cumulative billing metrics (e.g., AWS
    Lightsail CloudWatch, `docs/requirements.md:323`, `accounting.rs:153`), a
    terminal receipt **NEVER** releases consumed or uncertain allowance —
    reservations release **ONLY** after a fresh covering provider observation
    (`observed_through >= last_body_ts`, with `settling_grace_s = 1,200 s` as a
    minimum floor, NEVER a blind upper bound!). Instant-metered buckets
    (`daily_upload_bytes`, `file_creates_per_day`, `qps_bucket`) settle from
    authoritative receipts/DO counters.
  - **Uniform Circuit-Breaker States (everywhere in spec & code):**
    `healthy` (allowing traffic) -> `tripped_open` (cooling down / blocking) ->
    `half_open` (single bounded probe) -> `quarantined` (explicit cooldown or
    operator resume required).

### 3.4 Declarative Transfer Topology (`TopologySpec`) & Direct-Path Toolkit Optimization Algorithms

**Data-plane topology is configuration-managed, never hardcoded by sink vendor
or transfer direction.** Every transfer leg resolves deterministically by
**`(source_pool, target_sink_or_pool, direction, executor_route_class)`** —
covering the complete direction set `{upstream_ingest, compaction,
r2_materialize, archive_upload, archive_download_restore, delivery_read}` —
from an **immutable, content-addressed `TopologySpec`
(`carrack-transfer-topology/v2`)** governed by the existing preset approval
chain (stored as append-only immutable rows in D1 matching Migration 0096, plus
a tiny active pointer; never overwritten in place!).

#### 1. Configuration-Managed Transfer Topologies (`local_only` / `direct` / `cf_proxy`)

Per `AGENTS.md` (add drivers only for real measured needs), V2 core restricts
topologies to **three concrete measured modes** (deferring speculative gateway
variants and automatic fallback chains until a measured leg justifies them):

| Topology Mode | Sub-Posture / Data Path | Eligible Legs & Hard Boundaries |
|---|---|---|
| **`local_only`** | Direct local POSIX / ZFS snapshot I/O (zero network hop) | Local pack archive, `carrack-sink-posix-fs`, local Data-House loading |
| **`direct`** | Executor connects directly to the origin or sink endpoint without a Cloudflare data-plane hop: **`direct_no_ambient_proxy`** (strips `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`, disables HTTP redirects, AND enforces **physical-interface / source-IP socket binding** — see below!) or **`direct_reviewed_proxy`** (explicitly audited proxy env) | **`R2 -> Hawk` raw materialization & telemetry (`direct_only` invariant!)**, domestic Host <-> Aliyun Drive upload/restore, overseas VPS <-> Google Drive / S3 direct restore |
| **`cf_proxy`** | Payload bytes flow through the isolated **`carrack-backup-worker`** (using **object-scoped short-lived read-only credentials — NEVER native `R2Bucket` binding with delete authority!**): **`cf_do_streamer`** (`BackupStreamerDO` for R2 -> Cloud Drive) and optional **`cf_worker_stream`** (authenticated, byte-bounded read-only streaming proxy added only for eligible legs with measured need, e.g., overseas Google Drive -> domestic restore) | R2 -> Personal Google One / S3 / GCS upload (`$0` R2 egress, zero China transit); optional proxied overseas Cloud-Drive restore for domestic clients |

- **Preserving the `R2 -> Hawk` Direct-Only Invariant (`AGENTS.md:63`,
  `requirements.md:348`, `transfer-platform.md:180`):** Dataset and telemetry
  bodies entering Hawk from R2 remain strictly **`direct_only`** — proxy
  alternatives on that leg are rejected at admission (matching
  `materialize.rs:4674` `KyleEndpointRemoved`). Configurable `direct` vs
  `cf_proxy` asymmetry applies cleanly to **eligible legs** (e.g., `Personal
  Google One`: `archive_upload = cf_proxy(cf_do_streamer)`,
  `archive_download_restore = direct` on overseas runners or
  `cf_proxy(cf_worker_stream)` for domestic clients; `Edge -> R2` ingest).
- **Versioned Transfer Binding (`carrack-transfer-binding/v2`) & LKG
  Compatibility:** Version the binding schema across Rust and Go together
  (preserving v1 digests for legacy receipts). `transfer_binding_digest` pins
  **ONLY `HARD_SEALED` invariants** — selected runner, ordered hops, compiled
  driver descriptors, topology mode, egress posture, credential refs, and hard
  bounds — while `TUNABLE_ENVELOPE` knobs bind only as an allowed envelope (and
  the receipt reports actual `config_rev` + applied values), so local
  `lkg-config.json` rollback NEVER causes receipt-fencing storms!
- **Interface-Bound Direct Route Enforcement (Replaces Fragile DNS Proofs):**
  Because R2 uses Anycast, Aliyun returns dynamic signed data hosts, and
  placement-time probes suffer from VPN/TUN TOCTOU, `direct_no_ambient_proxy`
  enforces direct egress by **binding data-plane sockets to an approved
  physical network interface / source address** (rejecting HTTP redirects,
  re-validating peer/local address on pool reconnect or signed-host rotation,
  and stopping affected streams immediately on drift), emitting a fresh typed
  `egress_interface_digest` observation. Platforms without socket interface
  binding declare `route_enforcement: unsupported` and fail closed under
  direct-only fleet policy.
- **Zero Silent Switching & Replan Fencing:** Switching topology requires an
  explicit operator-approved `TopologySpec` revision + new
  `transfer_binding_digest` + credential-locality & `QuotaPool` re-check. Any
  replan fences superseded executors and `BackupStreamerDO` instances by
  `(task_id, attempt, binding_digest, lease_expires_at_ms, remaining_budget)`
  and reconciles ambiguous remote objects before launching a replacement (same
  for `DeliverySink` fallback reads).

#### 2. Direct-Path Toolkit Optimization Algorithms (`TransferStrategy` SPI)

When a leg runs in **`direct`** mode — orchestrated or standalone via `carrack`
CLI / Rust-TS-Go SDK — the transfer toolkit (`crates/carrack-transfer` and
`runtimes/carrack-download`) composes pluggable, **measured static**
optimization strategies (optimizations **NEVER** relax full SHA-256
verification, atomic no-clobber promotion, or destination locking):

1. **Workload-Shape Splitting, Parallel Ranges & Ciphertext-Aware Coalescing:**
   - **Direct R2 (`ChinaDirectR2Strategy` / `verified-direct-mixed-long-tail`):**
     `4` HTTP client pools, **`128` shared global requests**, objects
     `>= 16 MiB` split into `4 MiB` ranges (**per-object Range cap `32`**;
     note `materialize.rs:4646-4657` does not enforce a shared global 32-Range
     cap — adding a shared global Range cap requires a newly measured profile
     with global request+byte permits across all objects and pools!), `EEUR`
     location hint.
   - **Direct Google Drive API (`carrack-download`):** `>= 64 MiB` -> `32 MiB`
     × `8` concurrent Range streams (`10.73x`).
   - **Direct Aliyun Drive:** `20 MiB` ordered multipart upload × `4` parallel
     sealed-object lanes; `4 MiB` × `16` concurrent Range readers on restore.
   - **Ciphertext-Aware Range Coalescing & Budget Reservation:** For encrypted
     `CARRENC1` selective restores, expand plaintext member extents to enclosing
     **`1 MiB` authenticated ciphertext frames**, deduplicate overlaps, split
     at the sink's verified wire Range ceiling, and reserve **actual encoded
     bytes + headers + index reads** in `QuotaPool` (never quoting plaintext
     `1.00x` amplification for encrypted selective fetches!).
2. **Multi-Pool Connection Striping & Single-Index Pool Assignment:**
   - Stripes across `pool_count` independent persistent HTTP client pools
     (essential where R2 ALPN negotiates HTTP/1.1), assigning the pool **once**
     from `(object, range, attempt)` (fixing the double-index bug between
     `range_retry_shard` and `request_client` that left half the pools idle!)
     and enforcing separate ceilings for `global_requests`,
     `max_ranges_per_object`, and **`max_inflight_bytes`**.
3. **Route-Scoped Range Deadlines, Honest Byte Accounting & Separate Range
   Journals:**
   - Per-Range deadlines are scoped by **`(route, range_bytes)`** with a
     compiled cross-field invariant **`deadline >= range_bytes / floor_rate`**
     (e.g., `45 s` for `4 MiB` on direct R2 `EEUR` — NEVER applied blindly to
     `32 MiB` Google Drive ranges at `1.86 MiB/s` where each range takes
     `~138 s`!). If the deadline-abort ratio spikes on a degraded link,
     automatically step down concurrency (or switch to progress-based timeout)
     to prevent zero-progress thrashing.
   - **Honest Cancelled-Attempt Byte Accounting:** Maintain the received-byte
     counter **outside** the cancelled Range future (fixing
     `materialize.rs:3601` which reported `0` bytes on timeout!), ensuring
     discarded bytes are truthfully reflected in `retry_amplification_bps` and
     `QuotaPool` reservations.
   - **Distinct Resumable Journals (Never Interchangeable Across Replans):**
     Go's `carrack-download-state/v4` and Rust R2's `carrack-r2-range-receipt/v1`
     remain separate protocol journals; adopting partial bytes under a new
     binding requires verifying frozen object version/ETag, digest, range
     geometry, and rehashing resumed bytes.
4. **Static Measured Profiles Normative (Adaptive/Mixed Demoted to Non-Normative
   Benchmarks):**
   - Per the 2026-07-20 APAC campaign and Round-2 dual review, **`AdaptiveController`
     and `MixedLanePolicy` are removed from V2 normative core and excluded from
     `TUNABLE_ENVELOPE`**. Production uses verified **static profiles** promoted
     via preset revisions; any future experimental concurrency study must use
     explicit `static | diagnostic_shadow | paired_canary` modes (excluding
     deadline aborts from failure backoff and zero-network-byte adopt windows
     from controller updates, bounded by `driver.maximum_concurrency`, and
     promoted ONLY via HARD approval citing a paired-trial digest).
5. **Pacing, Zero-Copy Pipeline & Canonical-Destination Locking:**
   - Token-bucket bandwidth/QPS shaping (`SinkShapingProfile`), smooth
     post-outage ramp-up, `O(1)`-RAM streaming SHA-256 / `CARRENC1`, and a
     **common `flock` lock identity derived from the canonical physical
     destination path** (NOT the caller's `--state-dir`, preventing two CLI/SDK
     invocations with different state directories from racing promotion!).
6. **Standardized Strategy Telemetry:** Uniform Clio `L1` rollups export
   `(topology_mode, strategy_id, config_rev, goodput_mib_s, p95/p99_attempt_ms,
   retry_amplification_bps, actual_discarded_bytes, deadline_aborts,
   negotiated_http_version, egress_interface_digest)`.

---

## 4. Two-Axis Sink Taxonomy: Authority × Delivery Mode (`ArchiveSink` vs `DeliverySink`)

V2 models every destination along **two orthogonal axes**, cleanly separating
durable backup from unpacked filesystems and custom Data-House ingestion:

### Axis 1: Sink Delivery Mode (`sink_kind`)

| Kind | What It Stores / Does | Implementations | Core Contract |
|---|---|---|---|
| **`ArchiveSink`** (Pack-Preserving Backup) | Stores immutable `CARRPKV2` (+ `CARRENC1` on external cloud drives), standalone large blobs, portable VFS indexes, and Ed25519-signed checkpoints — **never unpacks individual files** | `carrack-sink-gdrive` (Google One / Workspace), `carrack-sink-aliyun` (Aliyun Open API), `carrack-sink-s3` (R2 / S3 / GCS / MinIO), `carrack-sink-local-archive` (immutable local pack archive) | `prepare_object`, `upload_chunk`, `finalize`, `stat`, `read_range`, `list_prefix`, `classify_error`; optimized for low file count, anti-ban safety, and Zero-D1 recovery |
| **`DeliverySink` / `MaterializeSink`** (Unpacked FS & Custom Components) | Consumes verified `CARRPKV2` streams (from warm R2 OR transparently via exact Range reads from an `ArchiveSink` after R2 retires), verifies every member's SHA-256, and writes unpacked files or loads a downstream **Data House / DB / Bus** | ① **`carrack-sink-posix-fs`** (unpacks exact original logical tree on POSIX/ZFS with `flock`, `.partial`, per-member SHA-256, atomic rename & batched dir `fsync`); ② **User-authored Custom `DeliverySink`s** (ClickHouse, DuckDB, Iceberg/Parquet Lakehouse, Postgres, Kafka, Corsair feature store) | Transactional SPI: `begin_batch` / `deliver_member` / `commit_batch` / `rollback_batch`; **the `DeliverySink` MUST persist `(subscription_generation, batch_idempotency_key)` atomically alongside its downstream writes** and replay the identical acknowledgment on retry, while core advances `(subscription_generation, delivery_watermark)` monotonically ONLY over contiguous acknowledged batches |

### Axis 2: Sink Authority (`authority_class`)

| Authority | Role & Retirement Power | Typical Pairing |
|---|---|---|
| **`authoritative_backup`** | Emits verified complete-generation `ReplicaProof`s; **COUNTS** toward multi-domain `BackupQuorumPolicy` | `ArchiveSink` ONLY (Personal Google One, Aliyun Drive, S3/GCS, and `carrack-sink-local-archive` on protected local ZFS) |
| **`consumer_only`** | **NEVER** unlocks staging deletion. Holds optional bounded **Consumer Lease** (`max_hold_age = 72h`, `max_hold_bytes = 200 GiB`, overflow `drop_lease_fallback_to_backup` when the dataset has authoritative `ArchiveSink` replicas). Falls back transparently to an `ArchiveSink` (preferring domestic Aliyun for China hosts!) after R2 retires | ALL `DeliverySink`s (`carrack-sink-posix-fs` unpacked trees, ClickHouse/DuckDB/Iceberg/Corsair Data Houses, developer checkouts, mutable research workspaces) |

- **Zero Core Coupling for Custom Sinks:** Writing a new Data-House
  `DeliverySink` requires **0 edits** to `carrack-control`, D1 schema,
  `CARRPKV2`, `CARRENC1`, or `ArchiveSink` — and a ClickHouse/DuckDB bug can
  **never** stall raw preservation or cause unbounded R2 bills.
- **Logical Separation on Shared Hardware:** One physical machine MAY register
  `local-zfs-archive` (`authoritative_backup`) and `research-workspace` /
  `clickhouse-loader` (`consumer_only`) independently.

### 4.3 First-Class `Dataset` Policy Model (`DatasetSpec`, `DatasetPolicyPreset` & Compiled `EffectiveDatasetPolicy`)

**`Dataset`** is the single canonical top-level logical data, ownership, and
policy boundary across Carrack V2. Every ingest pipeline, physical staging/sink
root, compaction profile, encryption key domain, backup placement/quorum rule,
downstream `DeliverySink` subscription, retention gate, restore drill, and SLO
is anchored to one `dataset_id`.

1. **Naming, Historical `archive_id` vs `<physical_root_slug>`, 1:N `Catalog` Binding & Append-Only Reservations:**
   - **Exclusive 1:1 cryptographic `archive_id` + separate validated `<physical_root_slug>`:**
     Every `Dataset` owns an immutable, strictly exclusive 1:1 cryptographic
     `archive_id` (`<= 128` bytes, matching Migration `0111`
     `archive_encryption_keys` and `:v2-cutover`; `UNIQUE` in D1) AND an
     immutable single-segment ASCII **`physical_root_slug`**
     (`^[a-z0-9][a-z0-9._-]{0,62}$`, never interpolating untrusted or
     path-separator-bearing historical IDs directly into object paths!). For
     new compliant datasets `archive_id == physical_root_slug == dataset_id`;
     for legacy Migration `0095`/`0111` IDs containing non-ASCII or `/`, the
     exact historical `archive_id` is preserved verbatim for keyring/crypto
     compatibility and mapped 1:1 to a deterministic canonical slug
     (`arch-<sha256[0..16]>`). Legacy `0095` IDs `> 128` bytes are rejected
     from automatic alias binding and require explicit audited mapping.
   - **Shared append-only identity reservation ledger across ALL V1 & V2 writers:**
     During the per-archive rollout, **every V1 finalizer AND every V2 dataset
     creator** MUST claim the same append-only reservation table (backfilled
     from Migration `0095` & `0111` in Phase 2a, preserving all historical
     multi-epoch `key_id`s per `archive_id`), with SQLite `BEFORE INSERT` /
     `BEFORE UPDATE` / `BEFORE DELETE` abort triggers guarding **every unique
     conflict key** (`dataset_id`, `archive_id`, `(pool_id, physical_root_slug)`,
     `(sink_id, physical_root_slug)`) so replacement inserts can never displace
     a reservation.
   - **Preserve 1:N `Dataset -> Catalog` ownership & dataset-wide cutover coverage:**
     One `Dataset` MAY own multiple `catalogs` (Migration `0003`), each keeping
     its own `catalog_raw_transfer_policies.policy_generation` drain semantics.
     The dataset-level activation counter is named distinctly
     **`dataset_policy_activation_seq`** (never overloading `datasets.policy_generation`).
     Every V2 archive generation freezes its participating `catalog_ids[]`,
     `(catalog_id, generation, sequence, state_root_hex)`, and collision-free
     member mapping. For **Phase 3 dataset cutover release**, listing
     participating catalogs alone is insufficient: the cutover transaction MUST
     freeze the **entire authoritative owned-catalog set (`catalogs WHERE dataset_id = ?`)
     AND all held V1/V2 copies at `cutover_watermark`**, fence catalog/policy
     changes during verification, and verify **exact population-equality
     coverage** before lifting the cutover hold.
2. **Preset Publish vs Per-Dataset Monotonic Activation, Wire Compatibility & Bounded Evidence:**
   - **Separate immutable content from monotonic per-dataset activation (`A -> B -> A` safe):**
     Publishing a **`DatasetPolicyPreset`** writes an immutable template into
     Class C `policy_and_topology_revisions` (separate from UPSERT-able Class A
     `config_presets`) and mutates **ZERO** datasets. Each `DatasetSpec` pins
     an exact `(preset_id, preset_revision)` + `override_digest_hex` under
     closed deterministic merge rules (scalar replace, keyed map merge, full
     list replacement). Compiling an `EffectiveDatasetPolicy` deduplicates the
     immutable policy payload by `policy_content_digest`, while each dataset
     advances a **strictly monotonic `dataset_policy_activation_seq`**
     (`1, 2, 3, ...`) recording `(dataset_id, activation_seq, predecessor_seq,
     policy_content_digest, retrospective_scope, approval_ref)` — so reverting
     `A -> B -> A` reuses immutable content `A` cleanly at `seq=3` while
     preventing stale CAS replays against `seq=1`!
   - **Activation-frozen destination principals (zero silent inventory grants):**
     `candidate_selector` is resolved into an explicit, activation-frozen
     **`approved_sink_principals[]`** list `(sink_id, account_id,
     physical_root_slug, endpoint_generation, capability_revision)` inside the
     compiled `EffectiveDatasetPolicy`. Later inventory additions or sink
     retagging can **NEVER** grant a dataset's data to a new principal without
     going through a new privileged activation!
   - **In-flight policy binding & wire rollout compatibility (`transfer-binding/v1 -> v2`):**
     Because `crates/carrack-transfer-contract/src/lib.rs:804,886` (`v1`)
     rejects unknown fields and hashes its entire JSON, Phase 2a binds
     `(dataset_policy_activation_seq, hard_policy_digest, allowed_envelope_digest)`
     in a **versioned outer control-plane plan record** referencing `v1` wire
     bindings unchanged; Phase 2b deploys dual `v1`/`v2` readers before
     enabling `carrack-transfer-binding/v2` and hashes `hard_policy_digest` +
     `allowed_envelope_digest` **separately from applied `TUNABLE_ENVELOPE`
     scalar values** so offline `v1` receipts and local LKG scalar rollback
     remain verifiable. Routine scalar tuning stays on §9.1 `config_presets`
     without minting permanent Class C revisions on idle datasets.
   - **Bounded compiled policy, evidence & reconciliation outputs:**
     Compiled `EffectiveDatasetPolicy` JSON `<= 64 KiB`, `catalog_ids <= 32`,
     `required_sinks <= 8`, `approved_sink_principals <= 8`,
     `async_mirrors <= 8`, `delivery_subscriptions <= 16`,
     `topology_legs <= 16`. Large compaction input manifests (e.g., up to
     65,536 members) are stored as **content-addressed R2 manifest objects
     anchored by a compact SHA-256 root in D1** (or bounded indexed pages —
     never one 2 MiB inline D1 column!). Hold/policy activations return an
     **epoch-pinned paginated `pending_reconcile_cursor`** rather than an
     unbounded inline copy list.
3. **Nine Orthogonal Configuration Dimensions & Safety Classification:**
   Every field belongs explicitly to **`HARD_SEALED`** (never auto-tuned, never
   writable from `control-web`) or **`TUNABLE_ENVELOPE`** (allowlisted scalars
   inside `[hard_min, hard_max]` on the §9.1 `commit-confirmed` chain; excluded
   for `RecorderSpec`):

   | # | Dimension | Configurable Fields | Classification | Hard Invariants / Guardrails |
   |---|---|---|---|---|
   | **1** | **Identity & Ingestion Class** | `dataset_id`, `archive_id` (`<= 128B`), `physical_root_slug` (`^[a-z0-9][a-z0-9._-]{0,62}$`), `replayability` (`unreplayable_realtime` \| `replayable_upstream` \| `derived_recomputable`), `ingest_mode` (`stream_collector` \| `catalog_mirror` \| `batch_import`), `layout_spec_ref` (owns `standalone_threshold_bytes`) | `HARD_SEALED` | `replayability` enforces mandatory safety floors; all unique keys (`dataset_id`, `archive_id`, `(pool/sink, slug)`) guarded by append-only reservations across V1 & V2 writers |
   | **2** | **Packing & Compaction** | `pack_format` (`carrpkv2` for version 2, `carrpkv2_member_codecs` for version 3 per §2.1), `compaction.enabled`, `ingest_flush` (`max_flush_age`, `target_ingest_bytes`, `max_members`), `compaction_target` (`min_pack_bytes`, `target_pack_bytes`, `max_encoded_pack_bytes`, `max_flush_age`, `max_members`) | Format, ceiling & mode: `HARD_SEALED`; flush/pack scalar sizes & cadences: `TUNABLE_ENVELOPE` | Encoded ceiling is derived before packing strictly from the **frozen gating authoritative placement's pinned capability revisions** (never from `async_mirrors`; `discard_policy` datasets use dataset ceiling). When `compaction.enabled = false`, **direct-ingest promotion** MUST verify `(pool, key, incarnation_id, version)`, whole-body SHA-256, independent `CARRPKV2` footer & member multiset equality against the **frozen source manifest**, AND encoded geometry at flush & promotion — tracking working copies in bounded Class B `ingest_copy_deletions` (not permanent per-5m-copy Class C rows!). Adding a smaller newly required sink fences unpublished work and uses a **`physical_layout_repack` successor generation** (Rule 4 below, never `backup.repair`!) |
   | **3** | **Encryption & Key Governance** | `encryption_mode = carrenc1_required` (unified across ALL V2 `ArchiveSink`s — cloud AND `carrack-sink-local-archive`!), `key_scope` (per-dataset `archive_id` keyring; multi-epoch `key_id`s preserved) | `HARD_SEALED` | Unifying ALL V2 `ArchiveSink`s on `CARRENC1` (`~2.3 GiB/s` native) guarantees ONE wire format, ONE keyring/Ed25519 trust bootstrap (`keyring.rs`), and zero encryption-downgrade paths! Unpacked plaintext local files live cleanly on `DeliverySink` (`carrack-sink-posix-fs`). `key_backup_verified_receipt` covering EVERY historical `key_id` of every counted replica is unconditionally mandatory (no opt-out toggle!) |
   | **4** | **Backup Placement & Quorum** | `required_sinks[]` (AND), `candidate_selector` (resolved at activation into frozen `approved_sink_principals[]`), `min_authoritative_replicas`, `min_distinct_failure_domains`, `min_non_deletable_or_local_domains`, `allow_managed_third_party_issuer`, `discard_policy` (ONLY when `min_authoritative_replicas = 0`, mutually exclusive with quorum!), `async_mirrors[]` (disjoint from gating sinks; incompatible mirrors yield bounded `mirror_unsupported_geometry` or separate mirror plan), `read_preference[]` | `HARD_SEALED` (`read_preference` is non-safety read routing) | Expresses single-sink pinning (`required_sinks: ["aliyun-main"]`, `min_authoritative_replicas: 1`) through multi-domain quorum seamlessly; `async_mirrors` NEVER count toward quorum, constrain gating pack geometry, or block retirement |
   | **5** | **Topology, Scheduling & Quota Share** | Mode-specific `topology_legs[]`: `direct` binds measured `transfer_strategy_ref` validated for `(direction, driver, direct)`; `cf_proxy` binds DO/worker streaming params (no direct HTTP strategy); `local_only` binds local verification params. Plus `executor_pool_selector`, `priority_class` (`critical_realtime` \| `normal` \| `background_backfill`), `quota_share` (weight + daily sub-cap inside sink `AccountSafetyPolicy`) | `topology_legs` mode/routes & `R2 -> Hawk` `direct_only`: `HARD_SEALED`; `priority_class`, `quota_share`, mode-valid scalar knobs: `TUNABLE_ENVELOPE` | `priority_class` controls **dispatch ordering of unreserved work ONLY** — never revoking/reclaiming unsettled quota reservations (§3.3). Dataset sub-caps debit atomically with shared sink `QuotaPool` limits |
   | **6** | **Delivery & Consumer Subscriptions** | `delivery_subscriptions[]`: each binds `(delivery_sink_id, authority_class = 'consumer_only', delivery_watermark_mode, consumer_lease { max_hold_age, max_hold_bytes, overflow_policy })` | `authority_class = 'consumer_only'`, sink identity & hard caps: `HARD_SEALED`; lease sizing inside caps: `TUNABLE_ENVELOPE` | ALL `DeliverySink`s (`carrack-sink-posix-fs`, ClickHouse, DuckDB, Iceberg, Corsair) are strictly `consumer_only` (local ZFS quorum uses `ArchiveSink` `carrack-sink-local-archive`). Every `DeliverySink` persists `(subscription_generation, batch_idempotency_key)` atomically with its writes and replays identical acks; copy leases reject once `delete_committed`; `drop_lease_fallback_to_backup` is valid ONLY when `min_authoritative_replicas >= 1` |
   | **7** | **Staging Retention & Archive Presentation Lifecycle** | `retention_owner` (**READ-ONLY** join to canonical `dataset_retention_owners` — NEVER writable via preset/policy publish!), `staging` (`safety_delay_ms`, `warm_cache_ttl_ms`, `max_staging_bytes`), `archive_lifecycle` (`permanent` \| `logical_expiry_only(ttl)`), `deletion_protection` | `safety_delay_ms` floor, `archive_lifecycle`, `deletion_protection`: `HARD_SEALED`; `warm_cache_ttl_ms` within bounds: `TUNABLE_ENVELOPE` | **Physical archive GC is deferred / FORBIDDEN** (§1.2, §0 Law 4, `deletion-policy.md:102-109`): `logical_expiry_only(ttl)` affects presentation/default listing ONLY, never deletes physical archive objects, and preserves signed-checkpoint recovery. Retention ownership transitions occur ONLY via atomic Phase 1 `:v2-cutover` (`task_raw_retention.rs:1873-1884`); Phase 3 releases `dataset_retention_owners.hold_id` via a dedicated migration + audited transaction verifying full owned-catalog & held-copy coverage while preserving `v2_quorum_controller` and V1 exclusion! |
   | **8** | **Restore Baselines & Mandatory Integrity Scrubs** | Transport × codec derived restore & health evidence (NO opt-out switches!), `scrub_policy` covering ALL authoritative object classes (packs, blobs, VFS indexes, signed checkpoints & commit attestations) across BOTH cloud AND local ZFS sinks | Mandatory baseline, health, & 30d full-scrub floors: `HARD_SEALED`; tighter cadence: `TUNABLE_ENVELOPE` | **Per-transport evidence matrix (all `CARRENC1`):** ① `(cloud_api, CARRENC1)` -> `key_backup_verified_receipt` + `api_clean_restore` + `local_dir_restore` + live OAuth `credential_health` (`auth_state='healthy'`, probe fresh, refresh unexpired); ② `(local_archive, CARRENC1)` (e.g., `local-zfs-archive`) -> `key_backup_verified_receipt` + `local_dir_restore` + mounted ZFS pool/dataset UUID match & fresh local health probe (no OAuth refresh!); ③ `(s3_iam_or_static, CARRENC1)` -> `key_backup_verified_receipt` + `api_clean_restore` + `local_dir_restore` + fresh probe & explicit `expires_at_ms` check |
   | **9** | **SLO, Alerting & Cost Guardrails** | `freshness_alert_tier` (`L3_page` \| `L2_digest` \| `L1_log` — **lag/freshness ONLY!**), `freshness_slo` (ingest lag, backup RPO lag, consumer lag), `cost_guardrails` (staging/DO/egress thresholds + `alert_only` \| `throttle_discretionary`) | Mandatory `L3` integrity paging & `unreplayable_realtime` capture reservation: `HARD_SEALED`; lag/budget thresholds: `TUNABLE_ENVELOPE` (audited) | `freshness_alert_tier` NEVER suppresses mandatory `L3` paging for archive integrity failures (§10.3). Cost throttling applies ONLY to discretionary work (`background_backfill`, `async_mirrors`, optional `warm_cache_ttl` shrinkage) — NEVER pauses `unreplayable_realtime` capture or integrity checks |

4. **Mutually Exclusive Retirement Gates, Placement Integrity, Physical-Layout Successors, Exhaustive Change Classification & Capacity Rules:**
   - **Mutually exclusive `QuorumSatisfied` (>= 1 replica) vs `DiscardAuthorized` (0 replicas):**
     - **Branch A — Archive-Backed Datasets (`min_authoritative_replicas >= 1`, required for §6.1 archive head commit):**
       `QuorumSatisfied(generation, deciding_policy, exec_now_ms)` REQUIRES:
       1. `deciding_policy.min_authoritative_replicas >= 1` AND complete
          verified `ReplicaProof`s joined to the **exact `(dataset_id,
          generation_seq, reserved_checkpoint_sha256, namespace_root,
          logical_membership_root)`**, frozen placement `(sink_id, account_id,
          physical_root_slug, endpoint_generation)`, AND required codec
          `CARRENC1` (plus verified signed **`commit_attestation`** at
          `delete_committed` time; head commit §6.1 issues the attestation
          after predecessor CAS!).
       2. Counted distinct physical authoritative replicas cover every
          `required_sink`, `>= min_authoritative_replicas`,
          `>= min_distinct_failure_domains`, and
          `>= min_non_deletable_or_local_domains` (all within
          `approved_sink_principals[]`).
       3. For **EVERY counted replica** (both `required_sinks` AND
          selector-chosen replicas): sink eligibility &
          `allow_managed_third_party_issuer` still hold, zero active holds
          apply, `key_backup_verified_receipt` covers every historical `key_id`
          of that replica, and its transport-appropriate restore baselines +
          live `exec_now_ms` health/credential checks (Dimension 8 matrix)
          pass!
       *(Note: During initial Phase 3 cutover head commit, the Phase 1
       cutover-fence hold `dataset_retention_owners.hold_id` blocks
       `delete_committed` ONLY while permitting proof verification and initial
       head commit inside the audited cutover transaction!)*
     - **Branch B — Zero-Replica Discard-Eligible Datasets (`min_authoritative_replicas == 0`, FORBIDDEN from §6.1 head commit and ALWAYS forbidden for `unreplayable_realtime`):**
       Cannot enter Branch A! May retire ONLY an exact generation via
       **`DiscardAuthorized(generation, deciding_policy, exec_now_ms)`**, which
       requires an accepted, currently-valid per-generation
       **`DiscardEvidenceReceipt`** binding either:
       - `derived_recomputable`: retained pinned parent dataset generation
         roots (verified still held/archived at `exec_now_ms`) + immutable
         transform/config digest + lineage proof + output root
         (`docs/deletion-policy.md:111-117`); OR
       - `replayable_upstream`: verified exact upstream object versions/ETags +
         active upstream retention horizon `> exec_now_ms`.
       *(V1 raw-retirement exception remains Hawk-verified local bytes per
       `docs/requirements.md:407-413`.)*
   - **`physical_layout_repack` successor generation (when a new sink lowers pack ceiling):**
     Distinct from Migration `0096` strict-growth incremental generations: a
     `physical_layout_repack` successor performs predecessor CAS
     (`predecessor_generation_seq`), verifies **exact `namespace_root` and
     `logical_membership_root` equality** with new compliant pack/extent
     geometry, collects fresh per-sink `ReplicaProof`s + signed
     `commit_attestation`, and writes explicit `repack_coverage_links` binding
     original staging copies to the verified successor generation so
     `delete_committed` can safely retire staging without mutating predecessor
     packs via `backup.repair`.
   - **Constraint-first selector freeze, fenced replanning & single-sink recovery:**
     Planner freezes a freshness-bounded snapshot of eligible inventory within
     `approved_sink_principals[]`, solves **all hard constraints first**
     (`required_sinks`, replica count, distinct failure domains,
     non-deletable/local domains, issuer policy), and tie-breaks
     lexicographically **only among feasible subsets**. Transient sink
     degradation **blocks** the active plan; permanent replacement requires a
     fenced replan (within `approved_sink_principals[]`, or via privileged
     activation if adding a new principal) producing fresh `ReplicaProof`s for
     the same `logical_membership_root`. Single-sink datasets
     (`min_authoritative_replicas = 1`) MUST declare an external checkpoint
     anchor (or explicit operator checkpoint selection, §6.1) AND a defined
     `single_sink_recovery.backup_repair_mode` (`verified_upstream_replay` with
     explicit verified replay source, OR `unavailable_manual_recovery`), routing
     sole-sink failures to replay/manual recovery + immediate `L3` page and
     blocking sole-sink retirement until a replacement verifies full coverage.
   - **Exhaustive fail-closed field-level change classifier & transaction-resolved policy scoping:**
     Every field of `DatasetSpec` maps to one explicit class (with **fail-closed
     default = `privileged_authorization_or_relaxation`** for any unknown or
     unclassified field; mixed diffs take the strictest class):
     1. `tunable_scalar_only`: ONLY allowlisted `TUNABLE_ENVELOPE` scalar knobs
        within `[hard_min, hard_max]` -> §9.1 `commit-confirmed` chain.
     2. `immediate_reader_revocation`: strictly **removing** a `DeliverySink`
        or `async_mirror` (e.g., compromised consumer) -> audited fast-track
        activation that immediately fences active delivery leases/grants and
        revokes destination credentials without relaxation delay.
     3. `safety_tightening_existing_principals`: strictly stronger quorum,
        domain, scrub, or delay floors with **ZERO new destinations/readers**
        and unchanged layout -> audited CAS activation.
     4. `audited_structural_change`: changing `layout_spec_ref` or
        `compaction.enabled` without adding readers or relaxing floors ->
        audited forward-only activation fencing new ingest under the new
        layout while draining compatible in-flight receipts.
     5. `privileged_authorization_or_relaxation`: **ANY new principal/reader**
        (adding a `DeliverySink`, `ArchiveSink`, `async_mirror`, expanding
        `approved_sink_principals[]`, or enabling historical backfill) OR **ANY
        safety relaxation** (removing a `required_sink`, lowering
        quorum/domain/delay floors, or broadening `discard_policy`) ->
        destination-specific & dataset-scoped out-of-band approval (never via
        `control-web`) + explicit `audit_reason`.
     Activation serializes on the retention authority shard (advancing
     `policy_epoch` / `hold_epoch` in `control_hold_state` and returning an
     epoch-pinned `pending_reconcile_cursor`). Inside `delete_committed`, D1
     resolves the **applicable deciding policy** from the copy's bound
     `dataset_policy_activation_seq`, any subsequent tightening activations,
     and any relaxation activation **ONLY IF the copy's generation/watermark
     falls inside that relaxation's explicitly approved `retrospective_scope`**
     (`NULL` = forward-only, NEVER weakening older copies!).
   - **Staging retention precedence & realtime capacity reservation:**
     `delete_committed` (Section 8.2) checks in strict order:
     (1) canonical `dataset_retention_owners.retention_owner == 'v2_quorum_controller'`,
     `deletion_protection == 0`, zero matching active holds across **ALL**
     scopes (`global`, `dataset`, `task`, `artifact`, `artifact_copy`, `sink`)
     and zero active task/materialization/backup or copy-level consumer leases;
     (2) mutually exclusive `QuorumSatisfied` (Branch A) OR `DiscardAuthorized`
     (Branch B) under the transaction-resolved deciding policy;
     (3) `exec_now_ms >= last_prerequisite_accepted_at_ms + safety_delay_ms`;
     (4) `exec_now_ms >= warm_cache_expires_at_ms` OR `max_staging_bytes`
     pressure eviction **ONLY over copies already passing (1)–(3)**.
     When protected copies exceed `max_staging_bytes`, Carrack **NEVER** evicts
     them and **NEVER** backpressures `unreplayable_realtime` capture: it
     pauses ONLY replayable/discretionary admissions (`background_backfill`,
     `catalog_mirror`, `async_mirrors`), reserves dedicated pool headroom for
     live realtime capture, and pages `L3` immediately (with hard pool
     exhaustion handled separately as a critical incident per §10.1).
5. **Validated Reference Fleet Presets (Concrete Fleet Bindings Live in `columbus`; Every Example Passes Publish Validation):**
   - `gold-unreplayable`: `replayability = unreplayable_realtime`,
     `encryption_mode = carrenc1_required`,
     `required_sinks = ["gdrive-main", "aliyun-main", "local-zfs-archive"]`
     (all `ArchiveSink`s storing `CARRENC1`; `local-zfs-archive` uses local
     ZFS `local_dir_restore` + mounted pool/dataset UUID health probe),
     `min_authoritative_replicas = 3`, `min_distinct_failure_domains = 3`,
     `min_non_deletable_or_local_domains = 1`,
     `allow_managed_third_party_issuer = true`, `archive_lifecycle = permanent`,
     `freshness_alert_tier = L3_page`.
   - `silver-dual-cloud`: `replayability = replayable_upstream`,
     `encryption_mode = carrenc1_required`,
     `required_sinks = ["gdrive-main", "aliyun-main"]`,
     `min_authoritative_replicas = 2`, `min_distinct_failure_domains = 2`,
     `min_non_deletable_or_local_domains = 0`,
     `allow_managed_third_party_issuer = true`,
     `archive_lifecycle = permanent`, `freshness_alert_tier = L2_digest`.
   - `bronze-single-sink`: `replayability = replayable_upstream`,
     `encryption_mode = carrenc1_required`,
     `required_sinks = ["aliyun-main"]`, `min_authoritative_replicas = 1`,
     `min_distinct_failure_domains = 1`,
     `min_non_deletable_or_local_domains = 0`,
     `allow_managed_third_party_issuer = true`,
     `single_sink_recovery = { checkpoint_anchor: "external_trusted_head", backup_repair_mode: "unavailable_manual_recovery" }`,
     `priority_class = background_backfill`, `freshness_alert_tier = L1_log`.
   - `staging-delivery-only`: `replayability = derived_recomputable`,
     `min_authoritative_replicas = 0`,
     `discard_policy = { mode: "derived_recomputable", allowed_parent_datasets: ["<parent_dataset_id>"], require_per_generation_discard_receipt: true }`
     (retirement requires an accepted per-generation `DiscardEvidenceReceipt`
     binding retained parent generation roots, transform/config digest,
     lineage, and output root!),
     `delivery_subscriptions = [{ delivery_sink_id: "data-house", authority_class: "consumer_only", consumer_lease: { max_hold_age: "72h", max_hold_bytes: "200 GiB", overflow_policy: "drop_lease_recompute_from_inputs" } }]`,
     `staging.warm_cache_ttl_ms = 7d`, `freshness_alert_tier = L1_log`.
---

## 5. Topology-Driven Execution Plane, `SinkAccountDO`, Anti-Ban, Compaction & Token Lifecycle

### 5.1 Runner Classes & Honest Throughput / Cost Economics

Which runner class executes any transfer leg is selected by the configured
**`TopologySpec`** (Section 3.4) rather than hardcoded per sink vendor:

| Runner Class | Configured Topology Modes | Typical Workloads & Data Path | Resource & Cost Reality |
|---|---|---|---|
| **1. CF `BackupStreamerDO` / Read-Only Proxy** (in **separate** `carrack-backup-worker`) | `cf_proxy(cf_do_streamer \| optional cf_worker_stream)` | R2 -> Personal Google One / S3 / GCS (`CARRENC1` WebCrypto streaming via **object-scoped read-only temporary S3 token**, NEVER native `R2Bucket` binding! `$0` R2 egress, zero China transit); optional authenticated read-only proxy for eligible overseas Cloud-Drive restores | Stateless ciphertext-offset streaming (`< 8 MiB` RAM/shard); DO wall duration costs **`~$0.15/TB` at 10 MiB/s up to `~$1.49/TB` at 1 MiB/s** beyond included quota |
| **2. CF Container / Scratch Runner** | Internal R2 scratch compaction | `pack_compactor` (R2 `v2/datasets/<slug>/ingest/` -> `v2/datasets/<slug>/packs/`), legacy repack, host-only footer verification above the Worker limit | Local scratch spool -> whole-body SHA-256 -> single conditional `PUT` |
| **3. Physical / Home Machine** | `direct(direct_no_ambient_proxy)` (`direct_only` for `R2 -> Hawk`!) / `local_only` | Aliyun Drive Open API (`~4.9 MiB/s` single-lane domestic uplink), direct R2 materialization (`TransferStrategy` static profiles), local ZFS archive, `carrack-sink-posix-fs`, custom Data-House `DeliverySink`s, clean-restore drills | `$0` cloud compute; independent physical failure domain outside Cloudflare |
| **4. Overseas Micro-VPS** | `direct` | Persistent realtime WS recording, region-pinned upstream capture, overseas direct Google Drive clean-restore drills | `112–512 MiB` cgroup, `64 KiB` streaming buffer, directional `QuotaPool` |

### 5.2 Stateless `BackupStreamerDO` Protocol (256 KiB Ciphertext-Aligned & Alarm-Safe)

1. `carrack-control` leases a `backup.publish` shard pinning: exact source R2
   `(physical_key, incarnation_id, etag/version)` + object-scoped read-only
   temp S3 creds, `(task_id, attempt, transfer_binding_digest,
   lease_expires_at_ms)`, archive `key_id`, deterministic `opaque_name`,
   **native-computed reference `cipher_sha256`, `encoded_bytes`, and
   `frame_manifest_digest`** (committing the ordered per-frame SHA-256 digests
   `frame_sha256s`, `32 B / MiB` = `32 KiB` per `1 GiB` pack, inside
   `transfer_binding_digest`), and a
   **pre-generated Google Drive `file_id`** (`files.generateIds` -> duplicate
   create returns `409`, never duplicate files!).
2. `carrack-backup-worker` routes the shard to `BackupStreamerDO`. All
   CF-hosted control-API calls (session init, token refresh, create, stat,
   completion) acquire a permit from the **per-account singleton
   `SinkAccountDO`** (which coordinates **CF-owned grants** — enforcing
   `concurrency = 1`, file-create rate limit, serialized OAuth refresh,
   `stored_bytes`, and `RiskControlTrip` across shard DOs; direct host grants
   coordinate locally via their host credential broker, and standalone CLI runs
   an exclusive local account coordinator!).
3. **Stateless ciphertext-offset alarm loop (fenced & `If-Match`-pinned):**
   - Persisted shard state in DO SQLite: `(task_id, attempt, binding_digest,
     lease_expires_at_ms, source_etag, frame_manifest_digest, frame_sha256s,
     drive_file_id, resumable_uri, committed_cipher_offset C)` — **DEK is
     re-derived on wake (never stored), no cross-wake chunk buffer, no in-memory
     running whole-object SHA-256!**
   - Before every wake's R2 read, the DO enforces `now < lease_expires_at_ms -
     safety_margin` (stopping cleanly if superseded/expired!), verifies
     `frame_sha256s` against the lease-pinned `frame_manifest_digest`, passes a
     strong non-wildcard **`If-Match: <source_etag>`** on every R2 Range
     request, and verifies each frame's SHA-256 against `frame_sha256s[f]`
     BEFORE WebCrypto AES-256-GCM encryption so deterministic `CARRENC1` can
     **NEVER** encrypt misaligned or mutated plaintext under the same
     `(dek, nonce)`!
   - Each wake computes the exact next aligned slice `[C, min(C + k * 256 KiB,
     encoded_bytes))` (e.g., `k = 32` -> `8 MiB`, keeping total isolate RAM
     `< 16 MiB`), maps `[C..end)` to enclosing `1 MiB` ciphertext frames,
     deterministically re-encrypts via WebCrypto AES-256-GCM, slices exact wire
     bytes, and streams `PUT` with exact `Content-Range` (always an exact
     `256 KiB` multiple for every non-final chunk!).
   - On `308`: verifies Google's inclusive `Range: bytes=0-X` header, updates
     `C = X + 1` atomically in SQLite. On uncertain PUT or alarm retry: queries
     `Content-Range: bytes */<total>` BEFORE resending!
   - **Alarm safety:** Alarm handlers on BOTH `BackupStreamerDO` and
     `SinkAccountDO` catch all errors (never throwing unhandled exceptions ->
     avoiding 6-failure alarm death) and always reschedule next wake; Ring 2
     Cron idempotently re-kicks any stalled `BackupStreamerDO` and re-arms
     `SinkAccountDO`'s keepalive alarm on every tick.
4. **Mandatory verification before `ReplicaProof`:**
   - Asserts Google returned `size == encoded_bytes` AND `sha256Checksum ==
     reference_cipher_sha256` (if optional `sha256Checksum` is omitted, falls
     back to streaming full readback verification!).
   - Performs bounded Range readback of the `CARRENC1` 64B header + final
     frame(s) -> decrypts -> validates the 96B `CARRTRL2` trailer and streaming
     `footer_sha256` equality via sans-IO `carrack-backup-pack` (packs with
     footers above the bounded Worker seal limit delegate verification to a host/Container).
   - Retains the receipt in DO SQLite until `carrack-control` acknowledges
     durable acceptance, then clears shard state.

### 5.2a Cloudflare Write-Once Data Plane Amendments (`R1–R3`, `E1–E3`, `V1–V5`)

When the Cloudflare-operated backup data plane
([`cloudflare-backup-data-plane-design.md`](cloudflare-backup-data-plane-design.md))
executes ingest, sealing, encryption, and cloud-drive replication, stateless
Workers carry all payload bytes while Durable Objects coordinate only and never
buffer or proxy payload streams:

1. **Create-only staging & fresh ciphertext keys (`R1`, `E1`):** Client staging
   writes use short-lived AWS SigV4 presigned URLs signing `if-none-match: *`
   (and exact `content-length` plus optional `x-amz-checksum-sha256`) to
   attempt-unique keys under
   `v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/attempts/<attempt_id>/`.
   Each physical multipart upload of sealed `CARRENC1` ciphertext to R2 uses a
   fresh key under
   `v2/datasets/<physical_root_slug>/packs/attempts/<attempt_id>/<physical_upload_id>.carrenc1`,
   and downstream byte movers bind to the exact committed incarnation.
2. **Verification policy boundary (`V2`):**
   - **Google Drive lookup + envelope verification** (`files.get` verifying
     `size == encoded_bytes` and non-empty `sha256Checksum == cipher_sha256`
     pinned to `headRevisionId`, plus bounded 64 KiB `Range` read-back of the
     `CARRENC1` header and trailer on `revisions/{headRevisionId}`) is
     permitted **ONLY** when the dataset's compiled `EffectiveDatasetPolicy`
     explicitly enables `drive_checksum_plus_envelope_verify` AND Google
     returns non-empty `sha256Checksum` and `headRevisionId`.
   - In all other cases — including when policy requires full verification,
     when `sha256Checksum` is omitted, and on Aliyun Drive (whose
     `content_hash` is SHA-1 rather than SHA-256) — the verifier MUST perform a
     full streaming read-back (using 4 MiB BYOB `readAtLeast` in Workers) to
     independently verify the complete `cipher_sha256` against the pinned
     sealed ciphertext digest before emitting `ReplicaProof`.
3. **Sink + generation winner slots & authenticated `backup.repair` successor (`V4`):**
   - Authoritative publication winner slots in D1 are uniquely keyed by
     `(dataset_id, generation_seq, sink_id, logical_object_id)` — never a
     global cross-sink or cross-generation slot. Each winner binds the exact
     committed remote identity (`(drive_id, file_id, revision_id, content_hash)`
     on Aliyun Drive; `(drive_id, file_id, head_revision_id, sha256_checksum)`
     on Google Drive), `attempt_id`, `cipher_sha256`, and `encoded_bytes`.
   - If a counted sink copy is later found missing or corrupted **after** its
     R2 staging/ciphertext source has already retired via `delete_committed`,
     an authenticated `backup.repair` successor task copies the exact verified
     ciphertext from a surviving verified sink (or authorized restore source),
     writes a fresh attempt-unique remote object, independently verifies it
     against the pinned `cipher_sha256` (`V1`/`V2`), and atomically publishes a
     fresh successor locator into a monotonic `repair_seq` slot without
     overwriting historical receipts or reopening retired R2 staging.
4. **Disposition of published outputs of fenced or canceled generations (`V5`):**
   - When a generation is fenced or canceled before `archive_head` commit (for
     example superseded plan, failed quorum, or operator cancellation), any
     already-published sink outputs or R2 ciphertext winners MUST NOT be
     silently deleted by the data plane (`D4.4`) and MUST NOT remain untracked.
   - Each such generation transitions to `disposition_pending` with exactly two
     legal terminal outcomes recorded in D1:
     - **`transferred_to_successor`**: an authenticated successor generation
       explicitly adopts the exact verified `(sink_id, remote_identity,
       cipher_sha256, encoded_bytes)` under its own frozen plan binding,
       preserving immutability and avoiding redundant uploads; or
     - **`governed_disposal`**: if no successor adopts the output within the
       policy disposition window, ownership hands off to the governed
       retention/GC path (§8.2 item 5 / `G3`, `G5`), where R2 objects require
       hold clearance, zero active references, a durable per-incarnation
       decision, and confirmed absence, and cloud-drive outputs remain
       recorded-only orphans (excluded from locators and adoption) until
       `G2`–`G5` are closed.

### 5.3 Credential-Domain Classification & Configurable `BackupQuorumPolicy`

1. **Tested Credential-Domain Classes (No False Append-Only Claims):**
   - `verified_worm_domain`: S3/GCS with enabled Object Lock / versioned
     non-overwrite verified by canary (note: neither Workspace `Contributor` —
     which allows editing existing files — nor unversioned S3 `Deny
     DeleteObject` qualifies as WORM!).
   - `deletable_credential_domain`: Personal Google One (`drive.file`,
     Production mode, delete-free adapter code, 256 pre-created hex folders).
   - `managed_third_party_issuer_domain`: Any sink whose OAuth refresh runs
     through an approved managed renewal endpoint (currently Aliyun's already-
     working `openlist-online/v1` via `api.oplist.org`). Explicitly tagged in
     policy so operators know its issuer dependency; `native-oauth/v1` remains
     a compiled optional upgrade path rather than a hard deployment blocker.
   - `local_independent_domain`: Protected physical-host ZFS archive outside
     Cloudflare's credential blast radius.
2. **Configurable `BackupQuorumPolicy` (Zero Hardcoded Vendors in Core; Dimension 4 of `DatasetSpec`, Section 4.3):**
   - Policy fields (safe-by-default, evaluated via the unified
     `QuorumSatisfied` predicate in Section 4.3): `required_sinks[]`,
     `candidate_selector`, `min_authoritative_replicas`,
     `min_distinct_failure_domains`, `min_non_deletable_or_local_domains`
     (**default `>= 1` for unreplayable streams** — lowering to `0` requires an
     explicit audited per-dataset policy revision!),
     `allow_managed_third_party_issuer` (**default `false`**; issuer dependency
     is classified separately from deletion authority), `safety_delay_ms`.
   - Mandatory recovery & health evidence (`key_backup_verified_receipt`
     covering every referenced `key_id`, `api_clean_restore` for cloud/API
     sinks, `local_dir_restore` for cloud and local `CARRENC1` archives, and
     transport-appropriate live health checks per Section 4.3 Dimension 8) is
     **derived automatically from the actual counted replicas** — never exposed
     as opt-out boolean toggles.
   - **Current production fleet configuration (owned in `columbus`):**
     - Requires **BOTH `Personal Google One` AND `Aliyun Drive`** (with
       explicit audited opt-in `allow_managed_third_party_issuer = true` for
       Aliyun's already-working `openlist-online/v1`, keeping `native-oauth/v1`
       as an optional separately canary-gated upgrade), verified with
       complete-generation `ReplicaProof`s; AND
     - Pins **`min_non_deletable_or_local_domains = 1` (`local-zfs-archive` on
       Hawk)** for unreplayable realtime streams initially; dropping local ZFS
       later requires an explicit audited policy revision ONLY after both cloud
       sinks pass `api_clean_restore`, `local_dir_restore`, and
       `key_backup_verified_receipt`.

### 5.4 Cloud-Drive Anti-Ban Shaping, Shared Sink Geometry & Tiered Compaction

1. **Shared Encoded Geometry (Intersection Across Frozen Gating Authoritative Sinks):**
   Every generation freezes ONE compacted pack profile bounded by the
   intersection of ALL its frozen **gating authoritative** sinks' **encoded**
   ceilings (derived from pinned sink capability revisions and excluding
   non-gating `async_mirrors`, so a single compacted pack uploads unchanged to
   BOTH Personal Google One and Aliyun Drive):
   - Max encoded pack: `<= 1 GiB` (`1,073,741,824 B` -> max plaintext pack
     `1,073,725,376 B`, honoring Aliyun's frozen `1 GiB` ceiling with `64 B`
     header + `1,024 * 16 B` GCM tags).
   - Target encoded pack: `512 MiB – 960 MiB`; `min_pack_bytes = 256 MiB` (or
     `max_members = 65,536` or `max_flush_age = 12–24h`).
   - **Honest Daily Throughput Budget:** At `max_files_created_per_day <= 300`,
     `512 MiB` packs yield `~150 GiB/day` max and `960 MiB` packs yield
     `~280 GiB/day` max — well inside Google's `750 GB` (Workspace-documented;
     Personal Google One ceiling frozen empirically during Phase 3 canary!)
     daily limit, with file count explicitly tracked as a first-class
     `QuotaPool` constraint alongside bytes and `stored_bytes`!
   - **Error Classification & Domestic Fallback:** Freeze Google's exact
     `(HTTP status, reason, message)` table during Phase 3 live canary
     (distinguishing daily cap from project API cap and true `RiskControlTrip`,
     preserving read-only recovery access if storage fills). Domestic China
     fallback reads default to **Aliyun Drive** (fast direct route), while
     Google Drive restore drills run on overseas runners (~1.86 MiB/s measured
     on Hawk vs high speed overseas).
2. **Tiered LSM Compaction Without Bypassing Retention:**
   - Edge uploaders flush small `CARRPKV2` packs into per-dataset +
     per-collector
     `v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/`
     on configurable cadences (e.g., `5m` / `64 MiB`).
   - Configurable `pack_compactor` merges compatible ingest packs into
     `v2/datasets/<physical_root_slug>/packs/` (shared once across Google One,
     Aliyun, and `DeliverySink`s). When a dataset explicitly sets
     `compaction.enabled = false`, **direct-ingest promotion** verifies exact
     `(pool, key, incarnation_id, version)`, whole-body SHA-256, independent
     `CARRPKV2` footer & member multiset equality against the **frozen source
     manifest**, and encoded geometry against the frozen gating placement at
     both flush and promotion (tracking working rows in bounded Class B
     `ingest_copy_deletions` rather than permanent per-5m-copy Class C rows!).
   - **Ingest packs are NEVER deleted by the compactor** — they retire ONLY via
     the retention controller's linearized `delete_committed` gate once the
     compacted (or directly promoted) pack satisfies `QuorumSatisfied` (or
     `DiscardAuthorized` for zero-replica datasets).

### 5.5 Client Token Authorization Lifecycle & Proactive Refresh Monitoring (`CredentialLifecycleManager` & `TokenWatchdog`)

An expired or silently revoked OAuth refresh token turns a healthy backup sink
into an unrestorable archive. Carrack therefore manages **long-lived cloud
OAuth grants** (Google One `drive.file`, Aliyun rotating JWTs, future official
cloud-drive OAuth) through a single-owner broker and proactive keepalive —
strictly **separated** from finite task-scoped R2 temporary credentials
(`r2_temporary_credentials.rs:80`, which are issued and renewed ONLY by
`carrack-control` after checking active generation, lease, object scope,
topology, and budget, and stop immediately when authorized work ends!).

1. **True Single Refresh Owner per Grant (Host Credential Broker +
   `SinkAccountDO`):**
   - **CF-hosted grants** (e.g., Google One used by `BackupStreamerDO`): owned
     exclusively by the per-account singleton **`SinkAccountDO`** (bootstrapped
     via encrypted CF Worker secret binding into DO encrypted storage — never
     in D1, logs, or Git, honoring `AGENTS.md:124`).
   - **Direct host-pinned grants** (e.g., Hawk Aliyun Drive): existing
     `oauth.rs:534` releases `flock` before HTTP exchange and `production.rs:115`
     constructs independent token sources per process, which races across
     observer/publisher/scrub/CLI processes. V2 therefore runs **ONE local
     credential broker daemon per `(host, grant)`** holding an exclusive
     grant-wide lock across the **entire `load -> persist intent -> HTTP
     refresh -> durable candidate stage`** sequence, serving ephemeral access
     tokens, Control-API permits (`c = 1`), and signed URL caching to local
     clients over a peer-cred-authenticated Unix socket! Any CAS conflict never
     discards a returned token (stages to recovery slot & marks
     `rotation_outcome_unknown`). `rebind-generation` fences the prior owner
     before handoff instead of copying active tokens.
   - **Standalone CLI (`without Cloudflare`):** Runs one exclusive local
     account coordinator with its own dedicated grant and local pacing limits;
     sharing the same cloud account with orchestrated runners requires an
     explicit ownership handoff.
   - **Never Duplicate a Rotating Refresh Token + Google `drive.file` Grant
     Hygiene:** Never copy one rotating refresh token across runtimes. For
     Google `drive.file`, multiple runtimes use independent grants under the
     **same OAuth `client_id`** (required by `drive.file` per-app visibility).
     To avoid silently evicting the oldest production upload grant at Google's
     100-token-per-`(user, client_id)` ceiling, periodic drills **reuse one
     dedicated long-lived restore grant (or revoke ephemeral drill grants
     immediately after use)**, `credential_health` tracks `grant_count_on_client`,
     and `carrack credential authorize` **rejects short-lived `Testing`-mode
     grants at enrollment** for production sinks! Because a `drive.file` bearer
     still carries write/delete capability on app-created files, delegate
     short-lived bearers ONLY to write-trusted executors (use object-scoped
     read paths or `--local-dir` for untrusted restore runners).
2. **Crash-Safe, Revision-Bound Probe-Before-Promote (`http.rs:193` &
   `oauth.rs:763` Fixes):**
   - Persist refresh intent BEFORE calling the token issuer; on restart,
     recover any staged `candidate` first. If the network reply or process
     crashes after remote rotation and before durable staging, transition to
     **`rotation_outcome_unknown`** (blocks retirement, runs bounded recovery
     check, or triggers audited re-authorization into a new grant revision —
     never pretending `previous` can undo remote single-use invalidation!).
   - Decode and validate the full provider response BEFORE accepting any token
     (fixing `http.rs:193`), bind every read-only probe strictly to
     `(grant_revision, account_id, drive_id, root_folder_id)` (discarding late
     successes/failures from superseded revisions, fixing `oauth.rs:763`), and
     for a second Google `drive.file` restore grant prove visibility by reading
     a writer-created checkpoint!
3. **Minimal-Rotation Idle Keepalive (`TokenWatchdog` — 2 Timers Only):**
   - **NEVER keep access tokens hot during idle periods** (which would multiply
     single-use Aliyun/OpenList rotations to 18–36/day and increase GET-query
     JWT exposure!). Access tokens renew **on demand during active work**
     (`TTL / 3` or `5–10 min` margin).
   - `TokenWatchdog` schedules just **two orthogonal timers** per grant:
     - **`refresh_token_max_idle_ms` (Idle Keepalive):** Performs one
       serialized refresh + validated probe per idle window (e.g., every
       `7–14 days` for Google OAuth; `<= 25%` of live-canary-verified JWT TTL
       for Aliyun). Phase 3 Aliyun live canary MUST measure old-token grace
       period, reuse semantics, and actual refresh JWT TTL!
     - **`max_probe_age_ms`:** Periodic read-only metadata probe (e.g.,
       `6–12 h`, strictly `< 1/2` of the `24 h` stale critical threshold so
       jitter never triggers false pages!). Lightweight `5–15 min` vault
       heartbeats report local metadata ONLY (zero provider API calls).
   - **Signed Failure Observations (`backup_authority.rs:82` Fix):** Observers
     MUST emit **signed failure observations** to D1 (never only logging
     failures locally while leaving the last healthy D1 row stuck!), tracking
     `last_probe_ok_at_ms` separately from `observer_seen_at_ms` and rejecting
     replayed older revisions.
4. **Orthogonal `credential_health` Model & Linearized Retention Interlock:**
   - Replace a leaky single enum with **orthogonal D1 columns** (zero secrets!):
     `(grant_id, sink_id, grant_revision, auth_state [healthy | probe_pending |
     rotation_outcome_unknown | degraded_transient | reauthorization_required],
     last_probe_ok_at_ms, refresh_expires_at_ms [nullable when provider omits
     it], observer_seen_at_ms, grant_count_on_client)`.
   - **Clean Alert & Quarantine Semantics:**
     - `refresh_expires_at_ms - now <= 14d` -> Clio `L2` (UI/CLI only, no page);
       `<= 3d` -> Clio `L3` critical page.
     - Intermittent host offline (`observer_seen_at_ms` stale on Hawk) merges
       into host heartbeat alerting and **auto-clears on the next healthy
       probe** (does NOT latch permanent `quarantined` requiring manual resume!).
     - `degraded_transient` past its bounded SLA, `rotation_outcome_unknown`,
       or `reauthorization_required` quarantines **the affected grant**
       (reserving account-wide quarantine for account-wide risk evidence),
       writes a **sink-scoped system hold** incrementing `hold_epoch` (so
       `delete_committed` blocks atomically in Section 8.2!), moves dependent
       tasks to `blocked`, and emits Clio `L3` critical alerts over primary +
       independent second channel.
   - **Retention-Authority Refresh Interlock (`K3`, `K4`):**
     - Every OAuth/token refresh allocates a durable `refresh_op_id` and
       executes explicit idempotent phases (`intent` -> `interlock_armed` ->
       `dispatched` -> `staged` -> `promoted` -> `cleared`), fencing candidate
       promotion on `(grant_revision, refresh_op_id)` (`K3`).
     - Before dispatching a provider refresh call, `SinkAccountDO` arms a
       durable refresh interlock on the **retention authority shard** (co-located
       with `control_hold_state`, `credential_health`, and `retention_holds`)
       bound strictly to `(grant_id, sink_id, account_id, endpoint_generation,
       refresh_op_id)`.
     - Both replica admission and the linearized `delete_committed` transaction
       (§8.2) MUST check for any active refresh interlock matching the target
       `(grant_id, sink_id, account_id, endpoint_generation)` and fail closed
       while a refresh is armed, in flight, or in `rotation_outcome_unknown`.
     - Publishing the updated healthy `credential_health` state and clearing
       both the refresh interlock and any refresh-scoped hold MUST execute
       atomically in a single retention-authority D1 transaction.
     - Operator reauthorization or credential-owner handoff monotonically
       advances `grant_revision` / `endpoint_generation` and atomically fences
       all older `refresh_op_id`s so stale refresh completions can never clear
       a newer hold or overwrite newer health state.
5. **Secret-Safe Authorization & Re-Authorization Surface:**
   - `carrack credential authorize|init|inspect|probe` supports native OAuth
     PKCE/loopback/device flows and create-only non-terminal stdin bootstrap
     (refusing TTY/argv secrets). Tokens, auth codes, client secrets, and
     signed URLs NEVER enter D1, Clio events, receipts, `desired-envelope.json`,
     argv, or Git.

---

## 6. Zero-D1 Clean Restore & Self-Describing `ArchiveSink` Layout

### 6.1 Deterministic Self-Describing Sink Layout (No `HEAD.enc`!)

Every `ArchiveSink` initializes 256 `<aa>` bucket folders once (storing exact
Google Drive folder IDs) and stores only immutable objects:

```text
<sink_root>/v2/datasets/<physical_root_slug>/
  packs/<aa>/<opaque_name>.enc                          # CARRENC1(CARRPKV2) (unified across cloud & local ZFS archives)
  blobs/<aa>/<opaque_name>.enc                          # CARRENC1(standalone >=256 MiB / extents)
  vfs/
    namespace/<opaque_name>.enc                         # CARRENC1(portable VFS pages .json.zst)
    replica/<opaque_name>.enc                           # CARRENC1(member -> per-sink physical locator .json.zst)
  checkpoints/
    gen-<seq_zero_padded>-<ckpt_sha256>.prepared.enc    # Phase 1: CARRENC1(Ed25519-signed prepared checkpoint)
    gen-<seq_zero_padded>-<ckpt_sha256>.committed.enc   # Phase 2: CARRENC1(Ed25519-signed commit_attestation issued ONLY after D1 head CAS!)
```

- **Per-sink authenticated physical locators on every graph edge:** Every link
  from `checkpoint -> namespace/replica VFS -> pack/blob` embeds the exact
  per-sink locator `(provider_file_id, provider_version, opaque_name, codec,
  key_id, encoded_bytes, cipher_sha256, plaintext_sha256)` plus the named
  reader release. Logical roots never rely on ambiguous Drive filename lookup!
- **Mandatory Ed25519 signatures & Crash-Safe Head Advancement (Never Advance
  Before Publication!):**
  - Ed25519 checkpoint signing private key stays restricted to the authoritative
    checkpoint signer; the verifying public key ships inside the 2-copy offline
    keyring export bundle.
  - **Two-phase head commit + signed `commit_attestation` (unified `QuorumSatisfied` gate):**
    1. **Prepare:** D1 durably reserves `(generation_seq,
       predecessor_generation_seq, reserved_checkpoint_sha256)` (binding
       participating `catalog_ids[]`, `logical_membership_root`, and frozen
       placement) and publishes + independently verifies the complete graph and
       signed `gen-<seq>-<ckpt_sha256>.prepared.enc` across the frozen
       authoritative placement.
    2. **Predecessor-checked D1 head CAS + Commit Attestation:** D1 executes a
       predecessor-checked `archive_head` CAS (`WHERE current_head_seq =
       predecessor_seq AND QuorumSatisfied(...)`, requiring
       `min_authoritative_replicas >= 1`), then issues and publishes a signed
       **`gen-<seq>-<ckpt_sha256>.committed.enc` (`commit_attestation`)**
       binding `(archive_id, generation_seq, predecessor_checkpoint_sha256,
       reserved_checkpoint_sha256, committed_at_ms, counted_replica_set_digest)`
       across the counted sinks!
    3. **Zero-D1 discovery, shared-drive root/prefix isolation & commit-root protection (`D4.6`, `V6`):**
       - Both Aliyun Drive and Google Drive share the underlying user account
         with unrelated personal files. Every Carrack sink MUST pin one
         dedicated root folder (`sink_root_folder_id`) and one explicit
         object-name prefix (`sink_object_prefix`). Writers, verifiers,
         Zero-D1 discovery, and GC MUST NEVER write to drive root and MUST
         NEVER list, inspect, adopt, trash, or delete any object outside that
         pinned root folder and explicit prefix.
       - Zero-D1 restore head discovery and `delete_committed` scan strictly
         inside the sink's pinned root folder and explicit prefix, recognize
         attempt-qualified object names (`...-<attempt_id>...`) anchored by a
         verified signed **`commit_attestation`**, and ignore un-committed
         `.prepared.enc` artifacts or abandoned attempt objects not referenced
         by a verified signed commit root.
       - **Discoverable signed commit root protection:** Once a verified signed
         `commit_attestation` (`gen-<seq>-<ckpt_sha256>.committed.enc`) is
         discoverable on a counted sink, that exact remote object and its
         reachable recovery graph remain permanently protected from GC and
         disposal on that sink until an equivalent or newer verified signed
         `commit_attestation` is independently discoverable on that same sink.
  - **Cross-sink anti-rollback & fork detection:** Forks at the same
    `generation_seq` fail closed. Because free heartbeat DMS services cannot
    verify rollback monotonicity, independent sinks cross-verify each other's
    highest Ed25519-signed generation head (plus optional authenticated
    per-archive head store if running a self-hosted Rust watchdog on `ovh`).
    Without a trusted head anchor, `carrack restore` requires an explicit
    `--checkpoint-sha256` or `--generation-seq` and refuses silent head
    promotion.
- **Aliyun Inventory & Listing Gate (Phase 3 Mandatory):** Because
  `driver-aliyun-cloud-drive-v1.json` currently marks `list` unsupported,
  Phase 3 MUST either promote bounded paginated listing via live canary OR
  reconcile every expected signed locator via supported `stat`/`read_range`
  operations (charging account API budgets and persisting coverage) so Ring 3
  inventory covers packs, blobs, VFS pages, and checkpoints on BOTH sinks.
- **Safe D1 reconstruction:** `carrack catalog import-checkpoint` always boots
  the rebuilt D1 with **deletion and task dispatch DISABLED** until an operator
  restores holds, revocations, and reservations.
- **Offline Local-Directory Restore (`carrack restore --local-dir`):** Manually
  downloaded / Google Takeout trees need not preserve `provider_file_id`,
  versions, or original filenames. `--local-dir` scans local files and indexes
  them strictly by **`(encoded_bytes, cipher_sha256)` + validated `CARRENC1`
  header**, resolving the entire signed recovery graph from an explicit
  `--checkpoint-sha256` or `--generation-seq`:
  `carrack restore --local-dir <dir> --keyring-file <export_bundle> --checkpoint-sha256 <sha256>`.
  Phase 3 tests renamed files, split exports, missing index pages, un-committed
  `.prepared.enc` rejection, and an older complete export with networking
  disabled — covering BOTH cloud-drive exports AND `carrack-sink-local-archive`
  (`local-zfs-archive`) under the single unified `CARRENC1` wire format and
  keyring bundle.
- **Worker-Enforced Read-Only Config/Topology UI (`control-web`) & Bounded R2
  Latest-Gen VFS Cache:**
  - `apps/control-web` is **read-only for all configuration, topology,
    credential, policy, and retention state** — Phase 2b revokes browser
    policy-mutation authority **at the Worker (`apps/control-worker/src/browser_actions.rs:19`)**
    (so cached older browser bundles cannot mutate state, preserving audited
    CLI equivalents), while explicitly retaining **L3 alert acknowledgment** as
    the sole narrow mobile-PWA triage write verb (amending `docs/control-web.md`
    and `docs/cloudflare-control-plane-design.md` atomically!).
  - Primary UX prioritizes **interactive data-plane topology visualization**
    (Source -> R2 -> configured `direct` / `cf_proxy` legs -> `ArchiveSink` /
    `DeliverySink` graph with live goodput, backlog, circuit state,
    `TransferStrategy` posture, and `credential_health` status).
  - **Lazy VFS Source (Zero Cloud-Drive API Burn):** To avoid burning
    `SinkAccountDO` `c = 1` permits or needing Hawk-only Aliyun tokens on every
    UI click, `control-web` browses a **bounded, rebuildable, non-authoritative
    R2 cache of the latest generation's plaintext namespace VFS pages** (zero
    D1 browse rows, zero cloud-drive reads, zero archive key exposure in
    `control-web`; amends `docs/requirements.md:79-87` atomically).

---

## 7. Clio-Native Low-Cost Observability (`L0–L3`) + Safe LLM Tuning

V2 builds directly on **`Clio`**
paired with **Cloudflare Workers Analytics Engine (`CONTROL_ANALYTICS`)**:

- **`L0` (Local-Only):** `clio-fs` segmented NDJSON + zstd (`~1x` write amp,
  `8–15x` compression) with synchronous compaction (`clio maintain --max-bytes`
  covering ALL files incl. `.partial`/fault snapshots), pressure-aware shedding
  (`normal -> constrained -> critical -> survival`, never using monotonic
  `memory.peak`), and `local_log_dropped_bytes` exported in `L1`.
  - **Ephemeral VPS off-node evidence preservation:** Before destroying an
    ephemeral VPS (Lightsail / Vultr), a bounded final diagnostic bundle flushes
    off-node (to regional R2 telemetry or physical host) until a verified
    replacement proves equivalent post-destruction forensic coverage.
- **`L1` (Uploaded Rollups, ~$0/mo):** 5–15 min rollups (`< 2 KiB`) tagged with
  `running_release_id`, `config_rev`, and direct cost counters (`r2_class_a/b`,
  `r2_gb_hours`, `do_wall_ms`, `quota_utilization_pct`, `goodput_mib_s`,
  `p99_chunk_ms`, `retry_amplification_bps`, `429/RiskControlTrip`). Written to
  Analytics Engine for 90-day SQL trends, while **safety-gate counters are
  computed from unsampled incoming rollup payloads in the Worker/D1** (never
  from sampled Analytics Engine queries!).
- **`L2/L3` (Transitions & Alerts):** Clio `event-v1` (`<= 4 KiB`) +
  `EpisodeBudget` storm protection + `evidence_ref` pointers -> on-demand
  `clio query` / `carrack diag` (Zero-SPOF fallback across `clio-fs`,
  `journald`, optional `victoria_logs`).

---

## 8. Minimal D1 Governance & Linearized Deletion Safety

### 8.1 Complete 25-Table D1 Inventory (Phase 2a CI Gate: `ops/check-d1-lifecycle-contract`)

| Class | Exact Tables (25 Total) | Lifecycle / Growth Control |
|---|---|---|
| **Class A (Active Mutable State — `UPSERT`, 10 tables)** | `executors` (incl. in-place `boot_epoch, max_seq, replay_bitmap_64`, `node_latest_health`, & retirement tombstones), `datasets_and_sinks` (canonical `Dataset` registry w/ exclusive `archive_id` & `physical_root_slug`, active `dataset_policy_activation_seq` pointer, sink registry w/ `endpoint_generation` & `capability_revision`, & per-subscription `(subscription_generation, delivery_watermark)`), `dataset_retention_owners` (**CANONICAL** Phase 1 Migration `0111` table co-located on the retention authority shard — zero stale mirror!), `storage_pools`, `credential_health` (co-located on the retention authority shard; orthogonal metadata-only cloud OAuth & local ZFS volume-UUID/probe health — **zero secrets!**), `quota_pools`, `retention_holds` (co-located on the retention authority shard: `global`, `dataset`, `task`, `artifact`, `artifact_copy`, `sink` system holds AND bounded copy-level `consumer_leases`, unified under `hold_epoch`), `control_hold_state` (singleton `hold_epoch`, `policy_epoch`, & active global topology pointer -> topology rows in `policy_and_topology_revisions`), `control_retention_policies`, `config_presets` (active `TUNABLE_ENVELOPE` scalar tuning state ONLY; immutable preset templates live in Class C!) | Strictly bounded `O(nodes + datasets + sinks + subscriptions + pools + grants + holds/leases + active policies)` |
| **Class B (Bounded TTL / Lifecycle Windows — Clio `D1Rotate`, 7 tables)** | `task_leases` (incl. exact-copy task/materialization/backup references), `task_progress_events`, `ingest_copy_deletions` (bounded per-copy physical key + incarnation working rows for 5m ingest packs — including directly promoted / `discard_policy` copies — compacted ONLY after `deletion_verified`!), `core_events`, `control_alerts`, `alert_delivery_outbox`, `cleanup_runs` (incl. bounded staged policy rollout & validation records) | Dedicated indexed expiry/verified column, zero `TEMP B-TREE`, zero unindexed `MIN()/MAX()` triggers |
| **Class C (Permanent Compact Authority — Append-Only / Immutable, 8 tables)** | `archive_encryption_keys` (`WITHOUT ROWID`, 3 SQLite abort triggers + DDL CI ban), `policy_and_topology_revisions` (`WITHOUT ROWID`, immutable `DatasetPolicyPreset` templates, `TopologySpec` revisions, deduplicated `EffectiveDatasetPolicy` payloads by `policy_content_digest`, monotonic per-dataset `dataset_policy_activation_seq` ledger, AND shared V1+V2 append-only identity reservations guarding every unique key `dataset_id` / `archive_id` / `(pool_or_sink, physical_root_slug)` via `BEFORE INSERT` / `BEFORE UPDATE` / `BEFORE DELETE` abort triggers), `catalog_versions` (compact catalog version chain + operator intents + signed command log), `releases` (exact approved artifact digests), `tasks_and_attempts` (compact terminal rows + `quota_reservations`), `staging_copies` (compacted packs + compact SHA-256 compaction input manifest roots — large manifests live in R2 — + `repack_coverage_links` + tombstones), `archive_generations_and_proofs` (reserved/committed generations + participating `catalog_ids[]` + `replica_proofs` + signed `commit_attestation`s + `DiscardEvidenceReceipt`s), `recovery_verification_receipts` (`key_backup_verified_receipt`, `api_clean_restore`, `local_dir_restore`, & `audit_events`) | Strictly `O(compacted_packs + generations + distinct_referenced_policy_revisions)` (deduplicated content; routine scalar tuning stays in Class A `config_presets`; 5m directly promoted / discard-only copies use bounded Class B `ingest_copy_deletions`; zero per-small-file or browse-VFS rows in D1; steady-state **`< 500 MiB`**) |

- **Transaction & Shard Discipline:** Each decision (`task lease + quota reserve`,
  `delete_committed + hold/credential/key/proof check`, `generation head
  commit`) lives inside ONE authoritative D1 database transaction boundary
  within D1's 2 MB row / 100-bound-parameter limits; capacity alerts fire at
  `2 / 4 / 6 GiB` via `d1_compat` `f64` probe.

### 8.2 Linearized `delete_committed` Protocol (Atomic Policy, Hold, Credential & Key Gate)

1. Retain the proven **20-minute `raw_retention` lease** (matching uncancelable
   in-flight R2 HTTP semantics).
2. `hold_epoch` / `policy_epoch` in `control_hold_state` increments atomically
   on the retention authority shard (co-located with canonical
   `dataset_retention_owners`, `credential_health`, and `retention_holds`) on
   **BOTH** `INSERT` AND `UPDATE OF released_at_ms, expires_at_ms` on
   `retention_holds` (covering all hold scopes + copy-level `consumer_leases`)
   AND on every `EffectiveDatasetPolicy` activation!
3. Immediately before each R2 delete chunk (for compacted packs OR
   authenticated `ingest_copy_deletions` rows — NEVER reconstructing ingest
   keys from a prefix!), D1 executes inside ONE retention-authority transaction
   reading **live D1 execution time**
   (`exec_now_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)`,
   matching Migration `0111:337`), **live `control_hold_state` epochs**, and
   the **transaction-resolved deciding policy** (resolving from the copy's
   bound `dataset_policy_activation_seq`, any subsequent tightening
   activations, and any relaxation activation ONLY when the copy's
   generation/watermark falls inside its approved `retrospective_scope`):
   ```sql
   -- All clocks, epochs, ownership, and deciding policy resolved INSIDE the transaction!
   UPDATE staging_copies -- (or ingest_copy_deletions)
      SET state = 'delete_committed',
          deciding_activation_seq = (<resolved activation_seq for this copy>),
          deciding_policy_digest  = (<resolved policy_content_digest for this copy>)
    WHERE physical_key = ?1 AND incarnation_id = ?2
      AND state = 'delete_requested'
      AND hold_epoch   = (SELECT hold_epoch   FROM control_hold_state WHERE singleton = 1)
      AND policy_epoch = (SELECT policy_epoch FROM control_hold_state WHERE singleton = 1)
      AND EXISTS (
          SELECT 1 FROM dataset_retention_owners o
           WHERE o.dataset_id = staging_copies.dataset_id
             AND o.retention_owner = 'v2_quorum_controller'
      )
      AND deletion_protection = 0
      AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
          >= last_prerequisite_accepted_at_ms + (<resolved safety_delay_ms>)
      AND (
          CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) >= warm_cache_expires_at_ms
          OR ?pressure_evict_eligible = 1
      )
      -- Full hold-scope matcher (matching retention_explain.rs:324 + deletion-policy.md:35)
      -- plus copy-level consumer leases AND active task/materialization/backup references:
      AND NOT EXISTS (<active hold matching scope IN ('global','dataset','task','artifact','artifact_copy','sink')
                       OR active copy-level consumer_lease>)
      AND NOT EXISTS (<active task_leases / materialization_claims / backup_leases referencing (physical_key, incarnation_id)>)
      AND NOT EXISTS (<active credential_refresh_interlocks (K4) matching any counted sink's (grant_id, sink_id, account_id, endpoint_generation)>)
      -- STRICTLY MUTUALLY EXCLUSIVE retirement branches:
      AND (
          (
              (<resolved min_authoritative_replicas>) >= 1
              AND EXISTS (<QuorumSatisfied(generation OR verified repack_coverage_link, resolved_policy, exec_now_ms):
                           joined to reserved_checkpoint_sha256 + signed commit_attestation +
                           frozen approved_sink_principals endpoint_generation + required CARRENC1 codec;
                           AND for EVERY counted replica: eligibility + key_backup_verified_receipt
                           covering every historical key_id + transport-appropriate restore baselines +
                           live exec_now_ms health/credential check per §4.3 Dim 8>)
          )
          OR (
              (<resolved min_authoritative_replicas>) = 0
              AND EXISTS (<DiscardAuthorized(generation, resolved_policy, exec_now_ms):
                           accepted per-generation DiscardEvidenceReceipt with currently retained
                           parent roots + transform/lineage OR valid upstream replay horizon > exec_now_ms>)
          )
      );
   ```
   - Live D1 `exec_now_ms` and `control_hold_state` epochs mean a queued
     statement can NEVER pass with a caller-supplied stale timestamp, stale
     epoch, or stale policy revision!
   - Copy-level consumer leases are rejected once a copy reaches
     `delete_committed`, and `max_staging_bytes` pressure eviction may set
     `?pressure_evict_eligible = 1` ONLY after holds, active task references,
     `deletion_protection`, `QuorumSatisfied` / `DiscardAuthorized`,
     `safety_delay_ms`, and consumer-lease gates all pass.
   - Retention deletes **only** rows that actually transitioned to
     `delete_committed`, confirms absence independently before marking
     `deletion_verified`, and compacts `ingest_copy_deletions` ONLY after
     `deletion_verified`.
4. Any hold created/reactivated or policy activation returns an **epoch-pinned
   paginated `pending_reconcile_cursor`** covering in-scope copies already in
   `delete_committed` until their in-flight deletes resolve — zero unbounded
   responses and zero bogus wall-clock promises!
5. **Governed GC for Never-Published R2 Staging & Ciphertext Attempts (`G1`–`G4`):**
   - First-version Cloudflare GC
     ([`cloudflare-backup-data-plane-design.md`](cloudflare-backup-data-plane-design.md)
     §D5) is strictly limited to R2 staging and ciphertext attempt objects that
     were **never published** (no winner slot, no durable pin, no active
     task/copy/backup reference per `G1`), whose attempt is fenced dead in D1,
     and which are older than the grace period. Published data is NEVER touched
     by GC and retires solely through steps 1–4 (`delete_committed`).
   - Every GC sweep MUST honor all active incident, billing, legal, operator,
     global, dataset, task, artifact, artifact-copy, and sink holds and the
     raw-retention evidence rules in [`deletion-policy.md`](deletion-policy.md)
     and [`requirements.md`](requirements.md) (`G3`), MUST suspend across any
     D1 recovery or Time Travel with an authority-epoch fence (`G2`), and MUST
     authorize each sweep per exact `(bucket, physical_key, attempt_id /
     incarnation_id)` via a durable D1 decision record before deletion followed
     by independently confirmed absence (`G3`, `G4`).

---

## 9. Fail-Safe Parameter Publishing & Multi-Node Release Management

### 9.1 Safe Parameter Publishing (`commit-confirmed` + Preset Chain + LLM Advisor)

- **Unified preset chain:** `ConfigSpec` extends Carrack's existing preset
  revision chain (no parallel second revision chain!). **`RecorderSpec` is
  strictly excluded from `TUNABLE_ENVELOPE`.**
- **`HARD_SEALED` vs `TUNABLE_ENVELOPE`:** Keys, Quorum floors, holds,
  **topology mode (`local_only` / `direct` / `cf_proxy`), `R2 -> Hawk`
  `direct_only` posture, egress interface allowlists, credential
  locality/single-refresh-owner invariants**, checksum/Range verification,
  delete-free mode, and hard anti-ban caps are `HARD_SEALED`. Within an
  already-authorized topology, tunable scalar knobs (`flush_interval`,
  `target_pack_bytes`, `data_lanes`, `pool_count`, `range_bytes`,
  `range_deadline_s`, `pacing_mib_s`) sit in `TUNABLE_ENVELOPE` and enforce
  compiled-in `[hard_min, hard_max]`, cross-field invariants (e.g.,
  `range_deadline_s >= range_bytes / floor_rate`), and `<= 2x` per-step bounds
  (experimental adaptive/mixed modes are excluded from `TUNABLE_ENVELOPE`!).
- **LLM proposes -> Control validates -> `commit-confirmed` Canary proves:**
  - The LLM diagnostic advisor emits structured `TuningProposal`s (with
    projected cost/risk delta); human or Codex promotes via preset revision
    (avoiding runaway autonomous compounding across consecutive hours!).
  - **Local `commit-confirmed` & denylist:** A candidate revision is **provisional**
    on the canary node — if the node does not receive an explicit `promote_ack`
    before soak timeout (even if partitioned!), it **automatically reverts to
    local `lkg-config.json`** and adds the failed revision to a **persistent
    local denylist** (preventing try-B -> fail -> revert-A -> retry-B loops!).
    Local LKG advances **only** on `promote_ack`.
  - **Representative work + unsampled counters + CAS:** A soak cannot promote
    until the exercised knob actually completed representative work (e.g., a
    6h compactor knob requires at least 1 real compaction; account-wide Google
    Drive knobs soak across a full 24h quota window), evaluated on **unsampled**
    Worker/D1 rollup counters, using **CAS against `evaluated_rev`** for both
    promotion AND rollback!

### 9.2 Unified Multi-Node Release Management (Built on `deployment-boundaries.md`)

- **Preserves existing per-executor approval authority:** Built directly on
  `carrack-release-deployment/v2` — a fleet rollout wave is N individually
  approved, exact-digest `(current_digest -> desired_digest)` per-executor
  plans. **Eliminates custom `security_epoch` / `metadata_expires_at_ms`** (no
  clock-skew or floor-lockout traps; exact digest binding already prevents
  rollback!).
- **Complete subsystem catalog (aligned with `deployment-boundaries.md`):**
  `control_plane`, `backup_worker` (separate Worker!), `control_web`, `agent`,
  `recorder`, `segment_relay`, `pack_compactor`, `telemetry`,
  `hawk_materializer`, `processor`, `source_download` — spanning **machine
  code** (`linux/x86_64|aarch64-musl`, `darwin/arm64` static `<= 16 MiB`),
  **bytecode** (CF Workers/DO `wasm32`, Control Web `esm-js`), and **OCI
  images** (`@sha256:...` digest-pinned).
- **Strict `realtime_recorder` exclusion:** `recorder` is **excluded from
  automatic fleet convergence, automatic LKG rollback, and hot config apply**.
  Pre-GA replacement requires an explicit bounded-gap plan; failed recorder
  deploys remain terminal and require a new intent; GA replacement requires
  dual-recorder overlap-and-handoff.
- **Safe rollback & bidirectional state compatibility:** Non-recorder machine-
  code units use local A/B symlink probation (`--self-check` + 600s watchdog +
  2 advancing heartbeats, reverting cleanly only within the probation window).
  All D1/DO/SQLite schema changes **MUST use expand/contract bidirectional
  compatibility** tested by resuming work under the previous binary (since
  rolling back code never rolls back D1/DO state, and CF restricts rollback
  across DO class lifecycle changes!).
- **Environment isolation:** `test` uses dedicated isolated Google/Aliyun
  accounts and a separate test keyring; `production` promotes ONLY exact
  artifact digests already accepted in `test`.
- **Per-unit fleet health:** `node_latest_health` reports per-unit/per-shard
  `(running_release_id, running_artifact_sha256, running_config_rev,
  lkg_fallback_active)`.

---

## 10. Offline-First Static Stability, Bounded Self-Healing & 4-Ring Monitoring

### 10.1 Honest Offline-First Client Autonomy (AWS Static Stability + OpenYurt/KubeEdge)

- **Real autonomy horizon:** `autonomy_window = min(credential_ttl,
  available_spool_bytes / ingest_rate)`. Configure R2 upload token TTL >= target
  autonomy window (e.g., `24h` instead of `6h`), renew proactively at `TTL / 3`,
  and inject tokens strictly via **systemd credentials / environment** (NEVER
  persisted inside `desired-envelope.json`!).
- **Local autonomous shadow (`<state_dir>/autonomy/`):** Atomic signed
  `desired-envelope.json` (bound to `env`, `executor_generation`, monotonic
  revision, active spec digests — **zero secrets!**) + durable `outbox.sqlite`
  (WAL receipt queue + exact Range/chunk journal + persistent pre-I/O byte
  consumption counter surviving reboots).
- **Role behavior while disconnected:**
  - `realtime_recorder`: Keeps capturing and sealing continuously; recovers
    capture automatically after an OS reboot and **records immutable gap
    evidence** (never falsely claiming lossless capture across downtime!).
    Reserves dedicated disk headroom BEFORE spool exhaustion so gap records &
    WAL commits always succeed; **no wall-clock `offline_hard_stop_at_ms`** on
    continuous recorders (byte/spool ceiling only).
  - `edge_uploader`: Keeps packing & uploading to its isolated prefix
    `v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/` until token TTL or byte ceiling; spools
    locally if R2 is unreachable; releases each local raw segment ONLY after
    exact independent R2 acceptance.
  - `pack_compactor` / `sink_publisher` / `DeliverySink`: Finishes already-
    leased finite shards up to `lease_expires_at_ms - safety_margin`; buffers
    receipts in `outbox.sqlite`.

### 10.2 Class-Differentiated Self-Healing & Safe Reconciliation

- **Jittered reconnect & fresh-signed replay:** On reconnect, clients stagger
  start, **re-sign HTTP transport requests with fresh timestamps** (while
  retaining original event timestamps & deterministic `idempotency_key`s inside
  the payload), replay `outbox.sqlite` monotonically, and adopt already-
  uploaded R2 packs with zero re-upload.
- **No orphan reaper:** Unknown R2 objects enter `quarantined` + Clio `L3`
  alert; incomplete multiparts expire via R2 bucket lifecycle rules; adoption
  requires full streaming SHA-256 == key + canonical footer validation +
  manifest/receipt binding.
- **Class-differentiated circuit breakers (NEVER silence a healthy recorder!):**
  - **Capture & owned-infra upload paths (`realtime_recorder`, `edge_uploader`):**
    **NEVER latch into `quarantined`** on transient WAN/exchange outages! Use
    capped exponential backoff + jitter + alerts so they self-heal the instant
    connectivity returns.
  - **Third-party account risk signals (`RiskControlTrip` on Google/Aliyun):**
    Immediately latch `SinkAccountDO` to `quarantined` + Clio `L3` alert.
  - **Deployment/config probation failures:** Persisted rejected-revision
    denylist prevents install -> fail -> revert -> reinstall loops; LKG
    fallback does not consume transient heal budgets.

### 10.3 Four-Ring Layered Monitoring ("Who Monitors the Monitor?")

- **Ring 1 (Local Watchdog — Zero Cloud Dependency):** `systemd WatchdogSec`
  (`sd_notify`) + 600s post-deploy probation watchdog + local memory/PSI/disk
  Clio shedding (`normal -> survival`).
- **Ring 2 (Control-Plane Absence & Credential Monitor):** 5-min Cron monitors
  absence of heartbeats, retention/maintenance/compactor lag, oldest unsettled
  pack age, backlog bytes & time-to-fill against slowest required sink, D1 size
  (`2/4/6 GiB`), `QuotaPool` (`bytes`, `creates`, `stored_bytes`),
  **`credential_health`** (orthogonal fields: `14d` L2 log / `3d` L3 critical
  page, overdue keepalive, unresolved `probe_pending` /
  `rotation_outcome_unknown`, `degraded_transient` past SLA, and
  `reauthorization_required`; idempotently re-arms `SinkAccountDO` keepalive
  alarm on every tick!), `lkg_fallback_active`, `archive_encryption_keys`
  external digest integrity, and `local_log_dropped_bytes > 0`.
- **Ring 3 (Weekly Sink Inventory + Deterministic Scrubbing + `backup.repair` +
  Restore Baselines):**
  - Weekly sink inventory per cloud sink (Google Drive paginated `list`, ~60
    calls / 60k packs; Aliyun either newly canary-admitted bounded `list` OR
    per-locator `stat`/`read_range` reconciliation — charging account API
    budgets and persisting coverage!).
  - **Phase 1 Production Scrub & Retirement Coupling (D6 / E3, verified in M7):**
    In Phase 1 (`canary-v2-google-001`), Byte-Mover executes authenticated
    provider scrubs and returns P-256 signed receipts
    (`result_origin = "signed_receipt"`) bound to exact `(provider_file_id,
    head_revision_id, encoded_bytes, cipher_sha256_hex)` in two distinct modes:
    1. **`lookup_envelope` (routine health & post-drain pre-delete check):**
       Verifies provider metadata, pinned revision identity, and bounded
       envelope read-back (`< 30 min` fresh required immediately after the
       `660 s` drain window before fenced temporary R2 deletion).
    2. **`full` read-back scrub (pre-retirement & periodic bitrot gate):**
       Streams the complete remote ciphertext from Google Drive and verifies the
       exact whole-object `cipher_sha256_hex` (`< 24 h` fresh with
       `outcome = "ok"` required on every pinned generation object before E5
       temporary R2 retirement may commit). Full scrub is independent sink
       integrity evidence and does **not** substitute for clean-machine
       `api_clean_restore` or `local_dir_restore` drills.
    Any non-`ok` or inconclusive scrub automatically opens a `scrub_failure`
    admission hold in `v2_admission_holds`, retains all temporary R2 copies, and
    blocks retirement until operator resolution and fresh `ok` re-verification.
  - **Phase 2+ Target (Multi-Sink Round-Robin Decryption Scrub & Self-Heal):**
    Deterministic round-robin Range decryption scrub tracking oldest-unchecked
    **packs, standalone blobs, VFS namespace/replica indexes, AND signed
    checkpoints + `commit_attestation`s** across **EVERY authoritative sink
    (cloud AND `local-zfs-archive`)** (**30-day full scrub-cycle SLA**), plus
    periodic `api_clean_restore` (30-day / N-gen cadence for cloud sinks) and
    `local_dir_restore` drills (cloud + local ZFS) + monthly offline keyring
    export digest check.
  - **Automatic Hold + Redundancy Self-Heal (`backup.repair`) / Single-Sink Routing:**
    Any integrity or missing-object anomaly **automatically writes a
    sink-scoped system hold** and fires immediate Clio **`L3` critical** alert
    (honest detection SLO: **`<= 7d`** missing-object detection via weekly
    inventory, **`<= 30d`** silent-bitrot detection via full Range scrub). When
    a surviving peer sink exists, Carrack schedules **`backup.repair`**
    (`<= 24h` repair SLO) to copy byte-identical `CARRENC1` ciphertext
    (`cipher_sha256`) from the surviving healthy sink and emit a fresh
    `ReplicaProof`; for single-sink datasets after staging retires, anomalies
    route explicitly to the configured `single_sink_recovery` mode
    (`verified_upstream_replay` or `unavailable_manual_recovery`) with the
    mandatory `L3` critical page!
- **Ring 4 (Zero-Cost External Liveness DMS + Cross-Sink Head Verification —
  Outside BOTH Cloudflare & Hawk!):**
  - **Honest Liveness Semantics:** Emits independent pings ONLY when each step
    finishes full evaluation with **zero swallowed errors** (and sends an
    explicit fail-ping on error) for `{retention, maintenance, compactor,
    credential_watchdog, ring2_evaluated}`. Never requires data-head progress
    during legitimate idle/held periods!
  - **Anti-Rollback Head Anchor Decoupled from Heartbeat:** Independent archive
    sinks cross-verify each other's highest Ed25519-signed generation head (an
    optional static **Rust** watchdog on `ovh` — not Go, honoring
    `AGENTS.md:139-140` — may additionally store authenticated per-archive
    heads; free hosted `Healthchecks.io` handles pure liveness at `$0`).
  - **Critical-Only Paging + Weekly Synthetic Second-Channel Canary:** Only
    genuine `L3` critical faults page externally via a `$0` independent second
    channel outside the archive Google One Gmail inbox; a **weekly synthetic
    check (doubling as the L2 warning summary)** verifies the second channel
    has not silently rotted.

---

## 11. Frozen Core, Multi-Language Toolkit (`carrack`) & Private (`columbus`) Split

### 11.1 Single Authoritative Rust Core Serving Rust, Go, and TypeScript

To deliver **Rust, Go, and TypeScript SDKs** without duplicating error-prone
`CARRPKV2` / `CARRENC1` binary/crypto code across three languages:

```text
carrack/
  contracts/                # Versioned JSON Schemas & cross-language golden byte vectors (CARRPKV2, CARRENC1, VFS, checkpoints)
  crates/
    carrack-pack/           # Single authoritative CARRPKV2 + CARRENC1 (~150 LOC) + sans-IO wasm32 verifier
    carrack-layout/         # Declarative LayoutSpec (v2) evaluator
    carrack-index/          # Portable VFS namespace & per-sink replica location indexes
    carrack-vfs/            # Zero-D1 checkpoint verifier & stateless restore engine
    carrack-transfer/       # Generic transfer engine, TopologySpec (local_only/direct/cf_proxy), directional QuotaPool, TransferStrategy SPI (static measured profiles; experimental adaptive/mixed non-normative)
    carrack-credentials/    # Provider-neutral encrypted CredentialVault, host credential broker daemon (Unix socket), standalone account coordinator, & 2-timer TokenWatchdog
    carrack-sinks/          # ArchiveSink + DeliverySink SPI, Signed URL Cache, AccountSafetyPolicy, SinkShapingProfile
    carrack-sink-gdrive/    # Generic Google Drive ArchiveSink (Personal Google One + Workspace; native + wasm32)
    carrack-sink-aliyun/    # Generic Aliyun Drive ArchiveSink (pluggable CredentialVault + refresh_issuer capability)
    carrack-sink-s3/        # Generic S3 / R2 / GCS / MinIO ArchiveSink
    carrack-sink-posix-fs/  # Built-in DeliverySink unpacking verified members to POSIX/ZFS (+ flock)
    carrack-recorder/       # Semantics-free opaque realtime WS recorder
    carrack-control-worker/ # Cloudflare Control Worker + D1 + SinkAccountDO (Clio event-v1 + pluggable ControlAuthProvider SPI)
    carrack-backup-worker/  # SEPARATE isolated Worker hosting BackupStreamerDO (read-only temp R2 S3 creds, zero R2Bucket delete binding!)
    carrack-cli/            # Standalone & orchestrated CLI: carrack pack|push|restore|deliver|diag + carrackctl
  runtimes/
    carrack-download/       # Existing bounded Go data-plane downloader
  sdk/
    rust/                   # Direct Rust library facade (native + wasm32)
    ts/                     # @carrack/sdk (idiomatic TS + compiled Rust-Wasm codec/verifier; CF Workers / Node / Bun)
    go/                     # Thin Go control/DeliverySink SDK invoking shared contracts & static carrack binary (zero duplicated crypto!)
  providers/                # Decoupled optional reference connectors (hyperliquid, sui, pumpfun — zero imports from core)
  infra/opentofu/modules/   # Parameterized OpenTofu modules (zero hardcoded IDs)
```

### 11.2 Public (`carrack`) vs Private (`columbus`) Boundary

| Category | Public `carrack` | Private `columbus` |
|---|---|---|
| Core engines, `TopologySpec` (`local_only`/`direct`/`cf_proxy`), `TransferStrategy` static measured profiles (`ChinaDirectR2Strategy`, etc.), `carrack-credentials` (`CredentialVault` + host broker + `TokenWatchdog`), `carrack-sink-gdrive`/`aliyun`/`s3`/`posix-fs`, `DeliverySink` SPI, `sdk/{rust,ts,go}`, Clio wiring, reference `providers/` | **Owned here** | Consumed as pinned release / flake input |
| Cloudflare account IDs, D1/R2 UUIDs, domains, hosts (`hawk`/`falcon`/`ovh`), private identity and telemetry integrations, OAuth tokens, keys, fleet quorum presets | **FORBIDDEN** (CI `ops/check-public-hygiene`) | **Owned here** |

---

## 12. Phased Migration Roadmap & Per-Phase Retention Ownership

Each phase is independently releasable, preserves V1 continuity, and updates
normative contracts (`requirements.md`, `deletion-policy.md`,
`deployment-boundaries.md`) in the same commit that activates the new policy:

| Phase | Deliverables | Active Retention Owner for Objects Created in This Phase | Exit / Acceptance Gate |
|---|---|---|---|
| **Phase 0 (Done 2026-11-28)** | P0 fixes (`f99d1ee`), Clio alert sink + D1 retention (`4d4462c`), realtime hold, live 5m Cron nonce drain (~19d gradual) | Existing `phase1_hawk_only` + active dataset holds | Live production verified |
| **Phase 1 — `CARRPKV2` Sans-IO + `CARRENC1` + Per-Collector Isolated Staging** | Sans-IO wasm32 pack verifier (`just backup-contract-check`); lightweight deterministic `CARRENC1` (`1 MiB` ciphertext frames, golden vectors, Rust/WebCrypto cross-test); D1 `archive_encryption_keys` (3 abort triggers + DDL CI guard + metadata-only `key_id_set_digest` helper + 2-copy offline keyring export incl. Ed25519 pubkey; scheduled external reference-digest Cron lands with Phase 2b DMS/R2 wiring); per-collector `v2/ingest/<executor_id>/<executor_generation>/<aa>/<sha256>-<incarnation>.carrpk` + `v2/packs/` (`V2StagingCredentialIssuer` requires a live R2 `paths.prefixPaths` canary before Phase 2 dispatch wiring); explicit per-dataset `retention_owner` column, audited `:v2-cutover` route, & V1 exclusion test; amend `requirements.md:88-91` | **Single explicit owner:** Opting a dataset into V2 atomically sets `retention_owner = 'v2_quorum_controller'` + creates a **non-expiring dataset hold** (V1 `task_raw_retention.rs` explicitly excludes V2 datasets & `v2/` prefix!); legacy V1 datasets stay `v1_hawk_only` | `CARRENC1` cross-platform & Range tests 100%; SQLite `INSERT OR REPLACE` abort test & V1-exclusion regression test pass; V1 mirror unaffected |
| **Phase 2a — D1 Compaction, Dataset Policy Authority, Linearized Delete & Unified Task Engine** | First-class `DatasetSpec` / `DatasetPolicyPreset` publish-vs-activate (`plan_envelope/v2` outer binding compatible with `transfer-binding/v1`) + `WITHOUT ROWID` 3-trigger immutable `policy_and_topology_revisions` + shared V1/V2 append-only `archive_id`/`physical_root_slug` reservations + dual-layout V1 fence BEFORE enabling `<physical_root_slug>` scoping in `V2StagingCredentialIssuer` + CI `ops/check-d1-lifecycle-contract`; in-place `executors` replay bitmap (drop `executor_request_nonces` after cutover); linearized `delete_committed` (20m lease + atomic hold/credential/key/proof predicate + bounded `ingest_copy_deletions` until `deletion_verified`); 7-state task engine (`blocked` state + `backup.repair` kind, fenced attempts); Clio `L0–L3` (critical-only paging) + Analytics Engine (unsampled safety counters; keep ephemeral VPS flush); **per-archive** sunset of D1 browse VFS writes (preserving V1 Migrations 0094/0095 until each archive cuts over!) | Linearized `delete_committed` controller (`v2_quorum_controller` datasets stay held until Phase 3; `v1_hawk_only` keeps V1 rules) | Production D1 `< 500 MiB`; concurrent hold/credential-expiry-vs-delete test passes; zero unindexed delete triggers; V1 publication unaffected |
| **Phase 2b — `TopologySpec`, Worker-Enforced Read-Only UI, Host Broker, `TokenWatchdog` & `$0` DMS** | Immutable `TopologySpec` (`local_only` / `direct` [`R2 -> Hawk` `direct_only`!] / `cf_proxy`) + `carrack-transfer-binding/v2` (Rust+Go) + interface-bound direct route enforcement; Worker-enforced read-only config/policy boundary (`browser_actions.rs`, keeping mobile L3 alert ack) + interactive topology graph + bounded R2 latest-gen VFS cache (`requirements.md:79-87`); host credential broker daemon (Unix socket, full lock across `load->refresh->stage`, signed failure observations, `rotation_outcome_unknown`) + 2-timer `TokenWatchdog` (zero idle access-token churn!) + orthogonal `credential_health`; `commit-confirmed` preset tuning + local LKG denylist; `desired-envelope` + `outbox.sqlite`; non-recorder A/B probation; `$0` external DMS liveness + weekly second-channel synthetic check; amend `transfer-platform.md`, `control-web.md`, & `cloudflare-control-plane-design.md` | Same linearized controller + sink-scoped credential system holds + `$0` DMS liveness | Bad-config auto-rollback, bad-binary LKG revert, cached-browser-write rejection test, interface-drift block, offline reboot+reconnect zero-reupload, and simulated token-rotation/crash/revocation drills pass 100% |
| **Phase 3 — Two-Axis Sinks, `SinkAccountDO`, `BackupStreamerDO`, Direct Toolkit Profiles & Restore-First Cutover** | `ArchiveSink` (`gdrive` w/ `drive.file` same-`client_id` multi-grant & Testing-mode rejection, `aliyun` retaining working `openlist-online/v1` + live canary measuring old-token grace/TTL + optional `native-oauth/v1`) + `DeliverySink` (`posix-fs` + custom Data-House SPI); `SinkAccountDO` (CF-grant owner + Cron-rearmed keepalive); separate `carrack-backup-worker` (`BackupStreamerDO` w/ `If-Match` incarnation pin + optional object-scoped read-only `cf_worker_stream`, zero `R2Bucket` delete binding, `files.generateIds`, 256 KiB aligned chunks); static measured `TransferStrategy` profiles (fixing timeout byte accounting, pool double-indexing, canonical-path `flock`, ciphertext-frame restore budgeting); `carrack restore --local-dir` (`(encoded_bytes, cipher_sha256)` resolver); `pack_compactor`; weekly inventory (Google `list` + Aliyun canary `list` or per-locator `stat`) + 30d scrub + `backup.repair`; update `requirements.md`, `deletion-policy.md`, & `cloud-drive-backup-design.md` | Full V2 `BackupQuorumPolicy` (**incremental-first**: prioritize currently held `~71 GiB` realtime streams; `Google One + Aliyun` + `min_non_deletable_or_local_domains = 1` [`local-zfs-archive`] unless explicitly lowered by audited revision; gated by `key_backup_verified_receipt` covering all referenced `key_id`s + `api_clean_restore` + `local_dir_restore`) | Both Personal Google One & Aliyun independently pass fresh-grant `api_clean_restore` AND offline `local_dir_restore` (renamed/split/network-off) using the 2-copy keyring export + `backup.repair` drill + keepalive drill; freeze authoritative owned-catalog set + all held V1/V2 copies at `cutover_watermark`, verify exact dataset-wide population coverage & signed `commit_attestation` while deletion stays held, fence V1 retries, and execute Phase 3's dedicated audited cutover-completion migration/transaction releasing ONLY `dataset_retention_owners.hold_id` (and realtime hold) while preserving `v2_quorum_controller` and V1 exclusion! |
| **Phase 4 — Multi-Language Toolkit & Open-Source / `columbus` Split** | Pluggable `ControlAuthProvider`; standalone `carrack` CLI (`pack|push|pull|restore|deliver|credential|diag`) + `sdk/{rust,ts,go}` (single Rust/Wasm codec core + reusable `TopologySpec` & `TransferStrategy` toolkit); extract private fleet topologies/configs to `columbus`; enable `ops/check-public-hygiene` | Production V2 policy | Clean public build, 3-language golden-vector conformance, zero private identifiers |
