---
description: "Read the V2 documentation architecture and concepts when updating cross-document contracts or choosing a reading path."
---

# Carrack V2 Documentation Design & Core Concepts Reference

- **Status:** Post-Round-2 Dual-Review Final Documentation Architecture
  (2026-11-28, aligned with [`architecture-v2-spec.md`](architecture-v2-spec.md)
  Rev 12)
- **Purpose:** Define a clean, maintainable documentation structure for Carrack
  V2 (reorganizing 74 organically grown V1 documents), explain every V2 core
  concept unambiguously in one place, establish reading paths by persona, and
  enforce strict public (`carrack`) vs private (`columbus`) documentation
  boundaries.

---

## 1. Documentation Principles

1. **Single Source of Truth per Concept:** Every invariant, wire format, or
   state machine has **one** canonical normative document. Guides and runbooks
   link to it rather than copy-pasting rules that drift over time.
2. **Restore-First Framing:** Every backup, packing, encryption, and retention
   doc starts from the recovery contract: *"How do I restore exact verified
   bytes on a blank machine?"*
3. **Public vs Private Clean Split:** Public `carrack/docs/` explains generic
   mechanisms, wire formats, SPIs, and reference providers with zero account
   IDs, domains, private hostnames, or internal fleet integrations. Fleet-specific
   inventory, secrets wiring, and operational runbooks live outside the public repository.
4. **Normative Sync Rule:** Whenever a V2 phase supersedes a V1 clause in
   `requirements.md`, `deletion-policy.md`, or `deployment-boundaries.md`, that
   contract file **MUST** be updated in the same commit as the enabling code —
   never left contradicting the active architecture.
5. **Bilingual Review Workflow:** Checked-in canonical docs in `carrack/docs/`
   remain strictly English-only (matching `AGENTS.md:148` and open-source
   standards). Optional Chinese review companions (`reviews/*-zh.md`) remain
   **untracked local/preview review artifacts outside Git** — never committed
   to the public repository. (Fleet-specific host/preview references in
   transitional V2 planning docs move to `columbus/docs/carrack/` in Phase 4
   and are guarded by `ops/check-public-boundary`.)

---

## 2. Core Concepts Reference (Mental Model in One Place)

### 2.1 Data & Cryptographic Primitives

| Concept | Plain-Language Meaning | Hard Invariant |
|---|---|---|
| **`Dataset` (`DatasetSpec`, `DatasetPolicyPreset` & `EffectiveDatasetPolicy`)** | The single canonical top-level logical data, ownership, and policy unit (exclusive 1:1 cryptographic `archive_id <= 128B` mapped to a single-segment ASCII `<physical_root_slug>`; 1:N `Dataset -> Catalog` preserved; unified `CARRENC1` on ALL `ArchiveSink`s). Explicit pinned `(preset_id, preset_revision)` opt-in + overrides across 9 orthogonal dimensions (class/layout, packing/compaction, encryption, placement/quorum, mode-specific `topology_legs[]`/quota, sink-idempotent `consumer_only` delivery, read-only `dataset_retention_owners`/staging lifecycle, transport-specific restore baselines & 30d scrubs, lag SLO/cost). | Separate immutable content digest (`policy_content_digest`, `<= 64 KiB`) from monotonic per-dataset `dataset_policy_activation_seq` in `WITHOUT ROWID` 3-trigger `policy_and_topology_revisions`; activation-frozen `approved_sink_principals[]`; mutually exclusive `QuorumSatisfied` (>=1 replica + signed `commit_attestation`) vs `DiscardAuthorized` (per-generation `DiscardEvidenceReceipt`); exhaustive fail-closed change classifier; transaction-resolved forward-only vs retrospective policy scope with live D1 clock & full hold-scope matcher. |
| **Logical Member** | One immutable raw file or artifact produced by a source connector (`logical_member_id`, NFC relative `logical_path`, `bytes`, plaintext `sha256`). | Source-neutral at core; transport & backup never parse exchange/chain payload schemas. |
| **`LayoutSpec`** | A signed, declarative JSON document (`carrack-backup-layout/v2`) owned per `(provider, dataset, schema)` defining `usage_batch_key`, `pack_affinity`, sort order, and standalone threshold. | Evaluated by a small pure-Rust closed transform engine — never arbitrary scripts or edge Wasm. |
| **`CARRPKV2` Pack** | The single immutable, Range-readable container format (`32B` header `CARRPKV2` + contiguous un-recompressed member bytes + canonical `carrack-raw-pack-footer/v2` + `96B` trailer `CARRTRL2`). | `CARRTRL2` binds `footer_sha256` (not whole-pack hash); whole-body verification hashes the complete file. Files `>= 256 MiB` stay standalone blobs. |
| **`CARRENC1` Envelope** | Low-complexity framed encryption wrapper (`aead-framed/v1`, `AES-256-GCM + HKDF-SHA-256`) blinding cloud drives to both data content and filenames. | Exact `1 MiB` ciphertext frames (`1,048,560 B` plaintext + `16 B` tag), HMAC-derived deterministic salt & opaque `<name>.enc`, O(1) exact Range decryption, `~2.3 GiB/s` native & hardware WebCrypto in CF Workers. |
| **Physical Incarnation** | A unique write instance (`incarnation_id`) attached to a staged R2 copy (`<sha256>-<incarnation>`). | Prevents a delayed R2 delete retry from deleting newly re-uploaded identical bytes. |
| **Portable VFS & Zero-D1 Checkpoint** | Immutable `<sink_root>/v2/datasets/<physical_root_slug>/vfs/{namespace,replica}/` + two-phase Ed25519-signed `checkpoints/gen-<seq>-<sha256>.prepared.enc` & post-CAS `.committed.enc` (`commit_attestation`). | Enables complete, verified recovery on a blank machine with **zero Cloudflare D1** and **zero prior host state** while distinguishing committed heads from crashed prepared uploads (no mutable `HEAD.enc`!). |

### 2.2 Pipeline, Roles & Compute Abstraction

| Concept | Plain-Language Meaning | Hard Invariant |
|---|---|---|
| **Executor & Machine Role** | Any compute participant (`cf_durable_object`, `cf_container`, `physical_host`, `cloud_vm`) advertising generic capabilities (`roles`, `reachable_pools`, `route_posture`, `egress_cost_class`). | Core never hardcodes host names (`hawk`, `falcon`) or vendor names (`lightsail`, `vultr`). |
| **LSM Tiered Staging** | Two-tier R2 staging: `edge_uploader` flushes small packs on a configurable cadence (e.g., `5m`) into per-dataset + per-collector `<pool_prefix>/v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/<aa>/<sha256>-<incarnation>.carrpk`; `pack_compactor` merges them into ONE `CARRPKV2` pack (`<pool_prefix>/v2/datasets/<physical_root_slug>/packs/<aa>/<sha256>-<incarnation>.carrpk`) sized to the frozen gating authoritative sinks' encoded wire ceilings. | Compactor NEVER deletes ingest packs directly; dual-layout V1 fence gates new `v2/datasets/...` writes; ingest packs retire only via linearized retention after independent verification + `QuorumSatisfied` (or `DiscardAuthorized`). |
| **`QuotaPool`** | Generic accounting unit governing provider caps across `outbound_only`, `ingress_plus_egress`, `daily_upload_bytes`, `file_creates_per_day`, `qps_bucket`, and `stored_bytes`. | Reservations are immutable audit records released ONLY by terminal receipt or fresh observation covering `last_body_ts`. |
| **`SinkAccountDO`** | One singleton Durable Object per external cloud-drive account coordinating account-wide Control-API serialization (`c = 1`), file-create pacing, serialized OAuth refresh & keepalive, `stored_bytes` monitoring, and shared `RiskControlTrip` circuit breaker. | Prevents multiple concurrent shard DOs or hosts from collectively flooding and banning one cloud account or racing on rotating refresh tokens. |
| **`TopologySpec` (`local_only` / `direct` / `cf_proxy`)** | Immutable, content-addressed per-`(source_pool, target_sink_or_pool, direction, executor_route_class)` route policy declaring `local_only`, `direct` (`direct_no_ambient_proxy` with physical-interface socket binding, or `direct_reviewed_proxy`), or `cf_proxy` (`cf_do_streamer` / optional object-scoped read-only `cf_worker_stream` — zero `R2Bucket` delete binding!). | `R2 -> Hawk` remains strictly `direct_only`; eligible legs may use asymmetric upload/download topologies; **zero silent switching** (`HARD_SEALED`), and `transfer_binding_digest` pins only hard invariants so local LKG rollback never causes fencing storms. |
| **`TransferStrategy` (Direct Static Profiles Toolkit)** | Composable direct-path static measured profiles in `carrack-transfer` / `carrack-download`: workload-shape Range/multipart splitting, `1 MiB` ciphertext-frame-aware restore coalescing, single-index multi-pool HTTP striping, route-scoped Range deadlines (`deadline >= range_bytes / floor_rate`) with honest cancelled-byte accounting, and token-bucket pacing. | Optimizations **NEVER** relax full SHA-256 verification, atomic promotion, or canonical-destination `flock`; experimental adaptive/mixed modes remain non-normative benchmarks outside V2 core. |
| **`CredentialLifecycleManager` & `TokenWatchdog`** | Active OAuth grant lifecycle enforcing a true single refresh owner per grant (`SinkAccountDO` for CF-hosted grants; one host credential broker daemon holding a full `load->refresh->stage` lock over Unix socket for direct grants; exclusive local coordinator for standalone CLI), revision-bound probe-before-promote, and minimal 2-timer keepalive (`max_idle`, `max_probe_age` — zero idle access-token churn!). | Strictly separate from finite task-scoped R2 temp creds; never duplicate rotating refresh tokens; Google `drive.file` multi-grants share one `client_id` & reject `Testing`-mode grants; signed failure observations + orthogonal D1 `credential_health` fields drive atomic `delete_committed` blocking. |

### 2.3 Two-Axis Sink Abstraction (Delivery Mode × Authority)

| Dimension | Values | What It Governs |
|---|---|---|
| **Delivery Mode (`sink_kind`)** | **`ArchiveSink`** vs **`DeliverySink`** | `ArchiveSink` stores immutable packed `CARRPKV2` (+ `CARRENC1`) without unpacking (Google Drive, Aliyun Drive, S3, local pack archive). `DeliverySink` unpacks verified members to original files (`carrack-sink-posix-fs`) or loads user-authored Data Houses (ClickHouse, DuckDB, Iceberg, Corsair) via transactional `begin_batch/deliver_member/commit_batch/rollback_batch` + durable `delivery_watermark`. |
| **Authority (`authority_class`)** | **`authoritative_backup`** vs **`consumer_only`** | Only `authoritative_backup` sinks count toward R2 staging retirement (`BackupQuorumPolicy`). `consumer_only` sinks (including custom Data Houses) NEVER unlock deletion and use bounded Consumer Leases (`72h / 200 GiB`, fallback to `ArchiveSink` on overflow). |
| **`ReplicaProof`, `key_backup_verified_receipt`, `api_clean_restore` & `local_dir_restore`** | Cryptographic durability & recovery evidence | `ReplicaProof` binds complete generation roots + per-sink locators + `key_id`. `key_backup_verified_receipt` verifies the 2-copy offline keyring export (covering ALL historical `key_id`s + Ed25519 pubkey). `api_clean_restore` proves fresh-grant Zero-D1 cloud recovery; `local_dir_restore` proves air-gapped recovery by `(encoded_bytes, cipher_sha256)`. |
| **`BackupQuorumPolicy` & `backup.repair`** | Declarative per-dataset retirement & self-heal | Safe defaults: `min_non_deletable_or_local_domains >= 1` for unreplayable streams, `allow_managed_third_party_issuer = false` (explicit audited `true` for working Aliyun `openlist-online/v1`), mandatory `key_backup_verified_receipt` + restore baselines. `backup.repair` heals corrupt/missing sink copies from surviving sinks after R2 retires. |

### 2.4 Control, Safety, Autonomy & Monitoring

| Concept | Plain-Language Meaning | Hard Invariant |
|---|---|---|
| **7-State Finite-Task Engine** | Single task/lease state machine (`queued`, `leased`, `verifying`, `accepted`, `blocked`, `retryable_failed`, `terminal_failed`) shared by all task kinds. | Attempt-fenced; executor stops locally before lease expiry; `blocked` prevents quarantined sinks from burning retries. |
| **Linearized `delete_committed`** | Atomic D1 conditional `UPDATE` checking `retention_owner`, `hold_epoch`, active dataset/sink holds, `ReplicaProof`s, `key_backup_verified_receipt` for every referenced `key_id`, restore baselines, and live `now_ms` credential/probe freshness immediately before R2 delete. | Credential/probe expiry takes effect immediately without waiting for Cron; holds created mid-delete report `pending_reconcile`. |
| **Simple D1 Immutable Keyring** | `archive_encryption_keys` table storing per-archive 32B keys in D1 with 3 lightweight SQLite abort triggers (`BEFORE INSERT` duplicate, `BEFORE UPDATE`, `BEFORE DELETE`) + DDL CI ban + external key-set reference digest; no scheduled rotation ceremony. | Marked `EXTREME DANGER`; exported as ONE versioned keyring bundle containing ALL historical `key_id`s + Ed25519 verify pubkey across >= 2 offline copies in 2 failure domains outside CF & Hawk. |
| **`commit-confirmed` Safe Tuning** | Hard separation of `HARD_SEALED` safety invariants vs `TUNABLE_ENVELOPE` knobs within the preset revision chain. | LLM only emits `TuningProposal`s; canary requires representative completed work + unsampled counters + CAS promotion; unacknowledged canary auto-reverts to local `lkg-config.json` and denylists the failed rev. |
| **Offline Autonomy (`desired-envelope` + `outbox.sqlite`)** | Signed secret-free local shadow spec + WAL receipt outbox + systemd-injected short-lived credentials (`TTL >= autonomy_window`, renewed at `TTL / 3`). | Recorders survive control outages & OS reboots (recording immutable gap evidence); capture paths NEVER latch `quarantined` on WAN outages. |
| **4-Ring Monitor, Worker-Enforced Read-Only Topology UI & Clio `L0–L3`** | Ring 1 (`systemd` watchdog + LKG probation), Ring 2 (Cron absence + `credential_health` + `SinkAccountDO` alarm re-arm), Ring 3 (weekly inventory + 30d Range scrub + `backup.repair` + restore baselines), Ring 4 (`$0` external DMS liveness + cross-sink head verification + weekly second-channel synthetic canary); Worker-enforced read-only config/topology UI (`control-web`, preserving mobile L3 alert ack) + bounded R2 latest-gen VFS cache. | `L0` local in `clio-fs`; `L1` rollups to Analytics Engine (`~$0/mo`); **critical-only paging** (`L3` pages; `L2` warnings log to UI/CLI + weekly digest only). |

---

## 3. Target V2 Documentation Tree (Reorganizing the 74 Existing Files)

Carrack's current flat `docs/` (74 pages) mixes normative contracts, V1
historical campaigns, Hawk-specific runbooks, and dated tuning logs. As V2
phases land, docs consolidate into five clear top-level sections in public
`carrack/docs/`, while fleet-private files move to `columbus/docs/carrack/`:

```text
carrack/docs/                              # PUBLIC open-source toolkit documentation
  INDEX.md                                 # Auto-checked complete map (ops/check-docs-index)
  concepts/                                # Mental models & architecture (human-first)
    overview.md                            # 10-minute system tour + DAG diagrams
    glossary.md                            # Canonical definitions (from Section 2 above)
    architecture-v2-spec.md                # Full normative V2 architecture spec (Rev 9)
    v2-doc-design.md                       # This documentation design & maintenance rules
  contracts/                               # Frozen normative specs & wire formats
    requirements.md                        # Product requirements (updated per V2 phase)
    pack-and-encryption.md                 # CARRPKV2 + CARRENC1 wire spec & golden vectors
    topology-and-transport.md              # TopologySpec (local_only/direct/cf_proxy), static TransferStrategy & interface binding
    sink-spi.md                            # ArchiveSink + DeliverySink traits, QuotaPool, AccountSafetyPolicy, CredentialPolicy
    control-and-tasks.md                   # 7-state task engine (+ backup.repair), 25-table D1 inventory, linearized delete
    deletion-and-recovery.md               # Restore-first contract, Zero-D1 api_clean_restore & local_dir_restore, key_backup_verified_receipt
    deployment-boundaries.md               # Subsystem isolation, recorder protection, A/B LKG probation
    offline-and-monitoring.md              # Static stability, outbox replay, host broker & TokenWatchdog, 4-ring Monitor, Clio L0–L3
  guides/                                  # Hands-on toolkit & extensibility guides
    quickstart-standalone.md               # Pack -> encrypt -> push (GDrive/Aliyun) -> Zero-D1 restore w/o CF (local account coordinator)
    transfer-topology-and-tuning.md        # Configuring direct vs cf_proxy legs & direct-path static profile benchmarks
    cloud-drive-safety.md                  # Personal Google One (drive.file) & Aliyun anti-ban setup
    writing-a-delivery-sink.md             # Build a custom ClickHouse / DuckDB / Iceberg Data-House sink
    writing-a-source-connector.md          # Author a connector + LayoutSpec without touching core
    sdk-rust-go-ts.md                      # Using Rust crate, @carrack/sdk (Wasm+TS), and Go SDK
    safe-llm-tuning.md                     # Querying Analytics Engine + Clio to craft TuningProposals
  operations/                              # Generic operator runbooks (zero private IDs!)
    zero-d1-restore-drill.md               # Step-by-step api_clean_restore, local_dir_restore & key_backup_verified_receipt drill
    token-lifecycle-and-reauth.md          # OAuth bootstrap, proactive keepalive monitoring & safe re-authorization SOP
    keyring-management.md                  # EXTREME DANGER key creation, offline escrow, and recovery SOP
    d1-maintenance-and-dms.md              # D1 capacity guardrails, Clio D1Rotate, external DMS setup
  archive/v1/                              # Frozen historical V1 designs & 2026-07..08 experiments
    experiments/                           # Retained as dated empirical evidence (never silently edited)
    v1-designs/                            # Superseded V1 docs marked "Superseded by V2" with pointer

columbus/docs/carrack/                     # PRIVATE fleet documentation (extracted in Phase 4)
  fleet-topology.md                        # Concrete hosts (hawk, falcon, VPS pools), R2 buckets, domains
  production-quorum-and-credentials.md     # Active Google One + Aliyun + ZFS policy & secret manager wiring
  cardea-and-victoria-integration.md       # Internal auth gateway & optional Victoria adapter config
  incident-runbooks.md                     # Fleet-specific emergency procedures & DMS endpoints
```

---

## 4. Persona Reading Paths

| Persona | Recommended Reading Order |
|---|---|
| **1. New Open-Source User (Standalone Backup/Transfer)** | `concepts/overview.md` -> `guides/quickstart-standalone.md` -> `guides/transfer-topology-and-tuning.md` -> `guides/cloud-drive-safety.md` -> `operations/zero-d1-restore-drill.md` |
| **2. Custom Data-House `DeliverySink` Author** | `concepts/glossary.md` -> `contracts/sink-spi.md` -> `guides/writing-a-delivery-sink.md` -> `guides/sdk-rust-go-ts.md` |
| **3. New Data-Source Connector Author** | `concepts/glossary.md` -> `contracts/pack-and-encryption.md` -> `guides/writing-a-source-connector.md` |
| **4. Production Operator / SRE** | `contracts/deletion-and-recovery.md` -> `contracts/topology-and-transport.md` -> `contracts/deployment-boundaries.md` -> `contracts/offline-and-monitoring.md` -> `operations/token-lifecycle-and-reauth.md` -> `operations/keyring-management.md` -> `operations/zero-d1-restore-drill.md` |
| **5. LLM Diagnostic & Tuning Agent** | `concepts/glossary.md` -> `contracts/topology-and-transport.md` -> `contracts/offline-and-monitoring.md` -> `guides/safe-llm-tuning.md` -> `contracts/control-and-tasks.md` |

---

## 5. Synchronized Normative Contract Update Checklist

To eliminate the V1->V2 contract drift caught during the Fable Max and Astra
Max reviews, every V2 phase MUST apply its exact contract updates atomically
with its code:

- **Phase 1:** Update `docs/requirements.md` (amending `:88-91` for simple
  2-copy offline keyring export) and `docs/cloud-drive-complete-generation-design.md`
  to formally admit `CARRENC1` (`aead-framed/v1`) with `archive_encryption_keys`
  + mandatory `key_backup_verified_receipt` (covering all referenced `key_id`s
  + Ed25519 verify pubkey), per-dataset explicit `retention_owner`, and
  `carrack-raw-pack-footer/v2` sans-IO wasm32 verification.
- **Phase 2a/2b:** Update `docs/deletion-policy.md` (linearized `delete_committed`
  with atomic hold/credential/key/proof predicate, explicit 25-table D1
  inventory, per-archive sunset of D1 browse-VFS rows, bounded
  `ingest_copy_deletions`), `docs/requirements.md` (amending `:79-87` for
  bounded R2 latest-gen VFS cache), `docs/transfer-platform.md` (immutable
  `TopologySpec` `local_only`/`direct`/`cf_proxy` preserving `R2 -> Hawk`
  `direct_only`, `carrack-transfer-binding/v2`, interface-bound route
  enforcement), `docs/control-web.md` & `docs/cloudflare-control-plane-design.md`
  (Worker-enforced read-only config/policy UI retaining mobile L3 alert ack +
  interactive topology visualization), `docs/observability-architecture.md`
  (Clio `L0–L3` critical-only paging + Analytics Engine + ephemeral VPS flush +
  2-timer `TokenWatchdog` & `$0` DMS liveness), and
  `docs/deployment-boundaries.md` (non-recorder A/B probation + expand/contract
  rollback compatibility + `commit-confirmed` preset tuning excluding
  `recorder`, topology class, and adaptive modes).
- **Phase 3:** Update `docs/requirements.md`, `docs/deletion-policy.md`, and
  `docs/cloud-drive-backup-design.md` to replace hardcoded Hawk-only retirement
  with configurable `BackupQuorumPolicy` (`min_non_deletable_or_local_domains
  >= 1` default for unreplayable streams, `allow_managed_third_party_issuer`
  default `false` with audited opt-in `true` for working Aliyun
  `openlist-online/v1`, optional canary-gated `native-oauth/v1`), codify
  `ArchiveSink` vs `DeliverySink`, static measured `TransferStrategy` profiles,
  `backup.repair` sink-to-sink self-healing, host credential broker daemon, and
  separate `api_clean_restore` (fresh-grant) + `local_dir_restore` (air-gapped
  `(encoded_bytes, cipher_sha256)`) baselines per sink.
- **Phase 4:** Execute the public (`carrack/docs/`) vs private
  (`columbus/docs/carrack/`) split, move superseded V1 pages into
  `docs/archive/v1/` with status banners, and enforce `ops/check-docs-index` +
  `ops/check-public-boundary` in CI.
