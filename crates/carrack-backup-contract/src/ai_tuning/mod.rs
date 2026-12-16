//! Tier-1 AI-Safe Parameter Tuning contract, compiled-in kernel bounds,
//! multi-error validation, and host-profile interval intersection.
//!
//! All routine AI tuning operates with **zero human approval** strictly inside
//! Tier-1 safe-by-construction bounds. Tier-2 high-coupling parameters
//! (`monthly_*_budget_cents`, `CostPerfBaseline`, `warm_cache_ttl_ms`,
//! `discard_ttl_ms`, `max_staging_bytes`, `gc_*`, `attempt_grant_ttl_ms`,
//! `staging_upload_window_ms`, `publication_window_ms`, `scrub_*`,
//! `account_max_inflight_transfers`, `ingest_max_flush_age_ms`,
//! `compaction_max_flush_age_ms`, `max_r2_stream_verify_bytes`,
//! `byob_readback_chunk_bytes`) are explicitly rejected with
//! `constraint_source = "hard_sealed"`.

pub mod jsonc;
pub mod shadow;
pub mod transfer;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::dataset_policy::MAX_D1_SAFE_INTEGER;

/// Schema tag for one Tier-1 AI tuning apply/preview bundle.
pub const TIER1_TUNING_BUNDLE_SCHEMA: &str = "carrack-tier1-tuning-apply/v1";
/// Schema tag for one materialized Tier-1 scope configuration stored in D1.
pub const TIER1_SCOPE_CONFIG_SCHEMA: &str = "carrack-tier1-scope-config/v1";
/// Maximum number of scopes allowed in one atomic apply bundle.
pub const MAX_TIER1_BUNDLE_SCOPES: usize = 16;
/// Maximum number of validation issues returned in one report.
pub const MAX_VALIDATION_ISSUES: usize = 50;
/// Minimum cooldown between autonomous non-rollback applies per scope (15 minutes).
pub const TIER1_AUTONOMOUS_COOLDOWN_MS: u64 = 15 * 60 * 1_000;

const MIB: u64 = 1_048_576;

// ============================================================================
// Compiled-in Tier-1 Kernel Hard Bounds (zero-approval safe-by-construction)
// ============================================================================

/// Minimum safe `ingest_target_bytes` (16 MiB — prevents Class A small-pack storm).
pub const TIER1_INGEST_TARGET_BYTES_MIN: u64 = 16 * MIB;
/// Maximum ingest target below the 1 GiB encoded ceiling (960 MiB).
pub const TIER1_INGEST_TARGET_BYTES_MAX: u64 = 960 * MIB;
/// Minimum safe `ingest_max_members`.
pub const TIER1_INGEST_MAX_MEMBERS_MIN: u32 = 64;
/// Maximum ingest membership. Encoders also enforce the exact footer byte ceiling.
pub const TIER1_INGEST_MAX_MEMBERS_MAX: u32 = 65_536;

/// Minimum safe `compaction_min_pack_bytes` (16 MiB).
pub const TIER1_COMPACTION_MIN_PACK_BYTES_MIN: u64 = 16 * MIB;
/// Maximum safe `compaction_min_pack_bytes` (256 MiB).
pub const TIER1_COMPACTION_MIN_PACK_BYTES_MAX: u64 = 256 * MIB;
/// Minimum safe `compaction_target_pack_bytes` (16 MiB).
pub const TIER1_COMPACTION_TARGET_PACK_BYTES_MIN: u64 = 16 * MIB;
/// Maximum compaction target below the 1 GiB encoded ceiling (960 MiB).
pub const TIER1_COMPACTION_TARGET_PACK_BYTES_MAX: u64 = 960 * MIB;
/// Minimum safe `compaction_max_members`.
pub const TIER1_COMPACTION_MAX_MEMBERS_MIN: u32 = 64;
/// Maximum compaction membership. Encoders also enforce the exact footer byte ceiling.
pub const TIER1_COMPACTION_MAX_MEMBERS_MAX: u32 = TIER1_INGEST_MAX_MEMBERS_MAX;

/// Minimum safe `cf_proxy_max_concurrent_shards`.
pub const TIER1_CF_PROXY_SHARDS_MIN: u16 = 1;
/// Maximum safe `cf_proxy_max_concurrent_shards`.
pub const TIER1_CF_PROXY_SHARDS_MAX: u16 = 8;

/// Minimum safe `aliyun_part_bytes` (16 MiB — prevents 4 MiB 16x request amplification).
pub const TIER1_ALIYUN_PART_BYTES_MIN: u64 = 16 * MIB;
/// Maximum safe `aliyun_part_bytes` (64 MiB).
pub const TIER1_ALIYUN_PART_BYTES_MAX: u64 = 64 * MIB;
/// Alignment required for Aliyun and `GDrive` transport chunks (1 MiB, divisible by 256 KiB).
pub const TIER1_TRANSPORT_PART_ALIGNMENT_BYTES: u64 = MIB;

/// Minimum safe `aliyun_part_stall_timeout_ms` (20s).
pub const TIER1_ALIYUN_STALL_TIMEOUT_MS_MIN: u64 = 20_000;
/// Maximum safe `aliyun_part_stall_timeout_ms` (90s, strictly `<= sealed_grant_ttl / 2`).
pub const TIER1_ALIYUN_STALL_TIMEOUT_MS_MAX: u64 = 90_000;

/// Minimum safe `gdrive_resumable_chunk_bytes` (16 MiB).
pub const TIER1_GDRIVE_CHUNK_BYTES_MIN: u64 = 16 * MIB;
/// Maximum safe `gdrive_resumable_chunk_bytes` (64 MiB).
pub const TIER1_GDRIVE_CHUNK_BYTES_MAX: u64 = 64 * MIB;

/// Minimum safe `retry_backoff_base_ms` (2s).
pub const TIER1_RETRY_BACKOFF_BASE_MS_MIN: u64 = 2_000;
/// Maximum safe `retry_backoff_base_ms` (15s).
pub const TIER1_RETRY_BACKOFF_BASE_MS_MAX: u64 = 15_000;
/// Minimum safe `retry_backoff_max_ms` (15s).
pub const TIER1_RETRY_BACKOFF_MAX_MS_MIN: u64 = 15_000;
/// Maximum safe `retry_backoff_max_ms` (60s).
pub const TIER1_RETRY_BACKOFF_MAX_MS_MAX: u64 = 60_000;

/// Minimum safe `crypto_ciphertext_part_bytes` (8 MiB, matches default single-PUT threshold).
pub const TIER1_CRYPTO_PART_BYTES_MIN: u64 = 8 * MIB;
/// Maximum supported signed Tier-1 ciphertext part (256 MiB).
/// Large parts are a dataset-scoped rollout profile, never a global override.
pub const TIER1_CRYPTO_PART_BYTES_MAX: u64 =
    carrack_backup_pack::R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX;
/// Legacy global tuning scope. Do not promote a canary geometry globally.
pub const TIER1_GLOBAL_CRYPTO_PART_BYTES_MAX: u64 =
    carrack_backup_pack::R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX;
/// Minimum part size for the reserved streaming canary profile.
pub const TIER1_CRYPTO_STREAMING_PART_BYTES_MIN: u64 =
    carrack_backup_pack::R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN;
/// Maximum part size for the reserved streaming canary profile.
pub const TIER1_CRYPTO_STREAMING_PART_BYTES_MAX: u64 =
    carrack_backup_pack::R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX;

/// Validates geometry of the separate signed, dataset-scoped streaming lane.
#[must_use]
pub const fn valid_scoped_crypto_streaming_part_bytes(bytes: u64) -> bool {
    bytes >= TIER1_CRYPTO_STREAMING_PART_BYTES_MIN
        && bytes <= TIER1_CRYPTO_PART_BYTES_MAX
        && bytes.is_multiple_of(TIER1_TRANSPORT_PART_ALIGNMENT_BYTES)
}

/// Minimum safe static executor `object_concurrency`.
pub const TIER1_EXECUTOR_OBJECT_CONCURRENCY_MIN: u16 = 1;
/// Maximum safe static executor `object_concurrency`.
pub const TIER1_EXECUTOR_OBJECT_CONCURRENCY_MAX: u16 = 8;
/// Minimum safe static executor `read_concurrency`.
pub const TIER1_EXECUTOR_READ_CONCURRENCY_MIN: u16 = 1;
/// Maximum safe static executor `read_concurrency`.
pub const TIER1_EXECUTOR_READ_CONCURRENCY_MAX: u16 = 16;

/// Known Tier-2 / Zone-0 `HARD_SEALED` field names explicitly rejected with
/// `constraint_source = "hard_sealed"` for clear AI diagnostics.
/// Compiled-in default Aliyun part size (16 MiB) used as effective baseline for step checks.
pub const TIER1_DEFAULT_ALIYUN_PART_BYTES: u64 = 16 * MIB;
/// Compiled-in default Aliyun per-part stall timeout (45s).
pub const TIER1_DEFAULT_ALIYUN_STALL_TIMEOUT_MS: u64 = 45_000;
/// Compiled-in default Google Drive resumable chunk size (64 MiB).
pub const TIER1_DEFAULT_GDRIVE_CHUNK_BYTES: u64 = 64 * MIB;
/// Compiled-in default retry backoff base (2s).
pub const TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS: u64 = 2_000;
/// Compiled-in default retry backoff max (30s).
pub const TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS: u64 = 30_000;
/// Compiled-in default Crypto Worker ciphertext part size (8 MiB).
pub const TIER1_DEFAULT_CRYPTO_PART_BYTES: u64 = 8 * MIB;
/// Compiled-in default executor object concurrency (4).
pub const TIER1_DEFAULT_EXECUTOR_OBJECT_CONCURRENCY: u16 = 4;
/// Compiled-in default executor read concurrency (4).
pub const TIER1_DEFAULT_EXECUTOR_READ_CONCURRENCY: u16 = 4;

/// Known `HARD_SEALED` Tier-2 / Zone-0 field names rejected with `constraint_source = "hard_sealed"`.
pub const HARD_SEALED_FIELD_NAMES: &[&str] = &[
    "CARRACK_V2_GC_EXTERNAL_ENABLED",
    "archive_encryption_keys",
    "CARRENC1",
    "backup_quorum_policy",
    "topology_legs",
    "direct_only",
    "recorder_spec",
    "cost_perf_baseline",
    "monthly_staging_budget_cents",
    "monthly_transfer_budget_cents",
    "warm_cache_ttl_ms",
    "discard_ttl_ms",
    "discard_not_before_ms",
    "max_staging_bytes",
    "ingest_max_flush_age_ms",
    "compaction_max_flush_age_ms",
    "gc_sweep_grace_ms",
    "gc_tick_work_budget",
    "gc_max_expire_per_tick",
    "gc_max_supersede_per_tick",
    "gc_max_authorize_per_tick",
    "attempt_grant_ttl_ms",
    "staging_upload_window_ms",
    "publication_window_ms",
    "max_r2_stream_verify_bytes",
    "account_max_inflight_transfers",
    "sink_max_inflight_permits",
    "scrub_inventory_cadence_days",
    "scrub_full_cycle_days",
    "byob_readback_chunk_bytes",
    "priority_class",
    "quota_weight",
    "baseline_cpu_ms_per_mib",
    "baseline_usd_per_tib",
    "cpu_warn_multiplier",
    "cpu_critical_multiplier",
    "usd_warn_multiplier",
    "usd_critical_multiplier",
    "allowance_burn_warn_ratio",
    "allowance_burn_critical_ratio",
    "rate_429_warn_ratio",
    "rate_429_critical_ratio",
    "wasted_byte_warn_ratio",
    "wasted_byte_critical_ratio",
    "scrub",
    "encryption_mode",
    "adaptive_mode",
    "backup",
    "retention",
    "slo_cost",
    "delivery_subscriptions",
    "replayability",
    "ingest_mode",
    "layout_spec_ref",
    "discard_policy",
    "single_sink_recovery",
    "required_sinks",
    "candidate_selector",
    "min_authoritative_replicas",
    "min_distinct_failure_domains",
    "min_non_deletable_or_local_domains",
    "allow_managed_third_party_issuer",
    "drive_checksum_plus_envelope_verify",
    "max_encoded_pack_bytes",
    "pack_format",
    "compaction_enabled",
    "endpoint_url",
    "proxy_url",
    "proxy_mode",
    "no_proxy",
    "sink_id",
    "bucket",
    "allow_insecure_http",
    "verify_sha256",
    "skip_verification",
    "allow_200_on_range",
    "upward_probing_enabled",
    "kyle_pool",
    "run_deadline_ms",
    "authorization",
    "token",
    "access_key",
    "secret_key",
    "signed_url",
    "if_match_etag",
    "max_total_memory_bytes",
    "max_run_request_amplification",
    "max_run_byte_amplification",
];

/// Supported Tier-1 tuning scope kinds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier1ScopeKind {
    /// Dataset-level packing, proxy shard concurrency, and read preference.
    Dataset,
    /// Sink-level cloud-drive part/chunk sizes, stall timeout, and retry backoff.
    Sink,
    /// Data-plane fleet Crypto Worker ciphertext part size (`scope_id = "global"`).
    DataPlane,
    /// Static executor profile concurrency (`object_concurrency`, `read_concurrency`).
    ExecutorProfile,
}

impl Tier1ScopeKind {
    /// Canonical SQL / wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dataset => "dataset",
            Self::Sink => "sink",
            Self::DataPlane => "data_plane",
            Self::ExecutorProfile => "executor_profile",
        }
    }

    /// Parses canonical scope kind string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "dataset" => Some(Self::Dataset),
            "sink" => Some(Self::Sink),
            "data_plane" => Some(Self::DataPlane),
            "executor_profile" => Some(Self::ExecutorProfile),
            _ => None,
        }
    }
}

/// Complete materialized Tier-1 tunables for one `dataset` scope.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetTier1Tunables {
    /// Target ingest pack size in bytes (`16 MiB ..= 960 MiB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_target_bytes: Option<u64>,
    /// Max members per ingest pack (`64 ..= 65_536`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_max_members: Option<u32>,
    /// Minimum compaction pack size in bytes (`16 MiB ..= 256 MiB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_min_pack_bytes: Option<u64>,
    /// Target compaction pack size in bytes (`16 MiB ..= 256 MiB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_target_pack_bytes: Option<u64>,
    /// Max members per compacted pack (`64 ..= 65_536`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_max_members: Option<u32>,
    /// Per-leg `CfProxy` concurrent shard cap (`1 ..= 8`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cf_proxy_max_concurrent_shards: BTreeMap<String, u16>,
    /// Ordered archive-sink read preference (`[]` valid for 0-archive-sink datasets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_preference: Option<Vec<String>>,
}

/// Complete materialized Tier-1 tunables for one `sink` scope.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SinkTier1Tunables {
    /// Aliyun Drive upload part size in bytes (`16 MiB ..= 64 MiB`, `1 MiB` aligned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aliyun_part_bytes: Option<u64>,
    /// Aliyun Drive per-part stall timeout in milliseconds (`20_000 ..= 90_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aliyun_part_stall_timeout_ms: Option<u64>,
    /// Google Drive resumable upload chunk size in bytes (`16 MiB ..= 64 MiB`, `1 MiB` aligned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_resumable_chunk_bytes: Option<u64>,
    /// Base retry backoff delay in milliseconds (`2_000 ..= 15_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_backoff_base_ms: Option<u64>,
    /// Maximum retry backoff delay in milliseconds (`15_000 ..= 60_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_backoff_max_ms: Option<u64>,
}

/// Complete materialized Tier-1 tunables for the `data_plane` scope.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DataPlaneTier1Tunables {
    /// Crypto Worker ciphertext R2 multipart size (`8 MiB ..= 16 MiB`, `1 MiB` aligned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_ciphertext_part_bytes: Option<u64>,
}

/// Complete materialized Tier-1 tunables for one static `executor_profile` scope.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorTier1Tunables {
    /// Concurrent object uploads on static executor profile (`1 ..= 8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_concurrency: Option<u16>,
    /// Concurrent restore reads on static executor profile (`1 ..= 16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_concurrency: Option<u16>,
}

/// Tagged materialized Tier-1 scope configuration stored in D1.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "scope_kind", content = "values", rename_all = "snake_case")]
pub enum Tier1ScopeConfig {
    /// Dataset scope values.
    Dataset(DatasetTier1Tunables),
    /// Sink scope values.
    Sink(SinkTier1Tunables),
    /// Data-plane scope values.
    DataPlane(DataPlaneTier1Tunables),
    /// Executor static profile values.
    ExecutorProfile(ExecutorTier1Tunables),
}

impl Tier1ScopeConfig {
    /// Default empty configuration for a given scope kind.
    #[must_use]
    pub fn empty_for(kind: Tier1ScopeKind) -> Self {
        match kind {
            Tier1ScopeKind::Dataset => Self::Dataset(DatasetTier1Tunables::default()),
            Tier1ScopeKind::Sink => Self::Sink(SinkTier1Tunables::default()),
            Tier1ScopeKind::DataPlane => Self::DataPlane(DataPlaneTier1Tunables::default()),
            Tier1ScopeKind::ExecutorProfile => {
                Self::ExecutorProfile(ExecutorTier1Tunables::default())
            }
        }
    }

    /// Returns the scope kind of this configuration.
    #[must_use]
    pub const fn kind(&self) -> Tier1ScopeKind {
        match self {
            Self::Dataset(_) => Tier1ScopeKind::Dataset,
            Self::Sink(_) => Tier1ScopeKind::Sink,
            Self::DataPlane(_) => Tier1ScopeKind::DataPlane,
            Self::ExecutorProfile(_) => Tier1ScopeKind::ExecutorProfile,
        }
    }

    /// Computes canonical SHA-256 hex digest over the normalized typed config.
    ///
    /// # Errors
    ///
    /// Returns a static error message if serialization fails or exceeds 16 KiB.
    pub fn canonical_json_and_digest(&self) -> Result<(String, String), &'static str> {
        let json = serde_json::to_string(self).map_err(|_| "failed to serialize Tier-1 config")?;
        if json.len() > jsonc::MAX_TUNING_SCOPE_JSON_BYTES {
            return Err("serialized Tier-1 scope config exceeds 16 KiB limit");
        }
        let mut hasher = Sha256::new();
        hasher.update(TIER1_SCOPE_CONFIG_SCHEMA.as_bytes());
        hasher.update(b"\0");
        hasher.update(json.as_bytes());
        Ok((json, hex::encode(hasher.finalize())))
    }
}

/// Source of a validation constraint violation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstraintSource {
    /// Schema/format or unknown-field error.
    Schema,
    /// Attempted mutation of a `HARD_SEALED` Tier-2 / Zone-0 field.
    HardSealed,
    /// Outside compiled-in Tier-1 kernel safe bounds.
    KernelHard,
    /// Cross-field or alignment invariant violation.
    CrossField,
    /// Violates per-step `<= 2x` / `>= 0.5x` anti-oscillation ratio.
    StepLimit,
    /// Violates per-scope 15-minute autonomous cooldown.
    Cooldown,
    /// Outside dataset/sink/host policy or capability context.
    ContextBound,
    /// CAS revision or freeze-epoch conflict.
    CasConflict,
}

/// One structured validation error returned in a multi-error validation report.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TuningValidationIssue {
    /// Scope string (e.g. `sink:aliyun-main` or `bundle`).
    pub scope: String,
    /// Dot-separated field path.
    pub field_path: String,
    /// Actual submitted value as concise string.
    pub actual: String,
    /// Optional allowed minimum value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_min: Option<String>,
    /// Optional allowed maximum value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_max: Option<String>,
    /// Which safety layer rejected the field.
    pub constraint_source: ConstraintSource,
    /// Actionable fix guidance for AI or human operator.
    pub fix_hint: String,
}

/// One field-level diff entry produced during preview/apply.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TuningFieldDiff {
    /// Scope string (`kind:id`).
    pub scope: String,
    /// Dot-separated field path.
    pub field_path: String,
    /// Previous value (`null` when unset).
    pub before: Value,
    /// Proposed new value (`null` when reset).
    pub after: Value,
}

/// Result of full all-or-nothing validation over a Tier-1 tuning bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TuningValidationReport {
    /// `true` iff zero issues exist across the entire bundle.
    pub valid: bool,
    /// Collected validation issues (capped at [`MAX_VALIDATION_ISSUES`]).
    pub issues: Vec<TuningValidationIssue>,
    /// Count of additional issues omitted past [`MAX_VALIDATION_ISSUES`].
    pub truncated_issues: usize,
    /// Computed field diffs for valid scopes.
    pub diffs: Vec<TuningFieldDiff>,
}

/// One scope patch inside an atomic Tier-1 tuning apply bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedTier1ScopePatch {
    /// Scope kind (`dataset`, `sink`, `data_plane`, `executor_profile`).
    pub scope_kind: Tier1ScopeKind,
    /// Scope identifier (`"global"` for `data_plane`).
    pub scope_id: String,
    /// Expected current revision (`0` for first-row creation).
    pub expected_revision: u64,
    /// Raw strict JSON object of patched fields (`omit` = retain, `null` = reset, value = set).
    pub patch_fields: serde_json::Map<String, Value>,
}

/// Parsed atomic Tier-1 tuning apply/preview bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedTier1Bundle {
    /// Idempotency key for atomic apply.
    pub apply_request_id: String,
    /// Human/AI audit rationale (8..=512 printable ASCII chars).
    pub reason: String,
    /// Optional telemetry/evidence pointer (e.g. Clio query window or rollup ID).
    pub evidence_ref: Option<String>,
    /// Expected `tier1_tuning_freeze_state.freeze_epoch` (optional for offline `check`).
    pub expected_freeze_epoch: Option<u64>,
    /// Distinct scope patches to apply atomically.
    pub scopes: Vec<ParsedTier1ScopePatch>,
}

/// Per-scope runtime context supplied by Control Worker (or defaults for offline CLI check).
/// Typed active dataset policy bounds and effective defaults extracted from
/// [`crate::dataset_policy::EffectiveDatasetPolicy`] so live dataset Tier-1
/// tuning never bypasses approved envelopes or inherited cross-field bounds.
#[derive(Clone, Debug)]
pub struct DatasetPolicyEnvelopeContext {
    /// Active policy activation sequence.
    pub activation_seq: u64,
    /// Active policy allowed envelope digest hex (64 lowercase hex).
    pub allowed_envelope_digest_hex: String,
    /// Resolved tunable envelope bounds from the active dataset policy.
    pub bounds: crate::dataset_policy::TunableEnvelopeBounds,
    /// Effective default `ingest_flush.target_ingest_bytes`.
    pub default_ingest_target_bytes: u64,
    /// Effective default `ingest_flush.max_members`.
    pub default_ingest_max_members: u32,
    /// Effective default `compaction_target.min_pack_bytes`.
    pub default_compaction_min_pack_bytes: u64,
    /// Effective default `compaction_target.target_pack_bytes`.
    pub default_compaction_target_pack_bytes: u64,
    /// Effective default `compaction_target.max_members`.
    pub default_compaction_max_members: u32,
    /// Effective default `cf_proxy_max_concurrent_shards` per approved leg.
    pub default_cf_proxy_shards: BTreeMap<String, u16>,
}

/// Per-scope runtime context supplied by Control Worker (or defaults for offline CLI checks).
#[derive(Clone, Debug, Default)]
pub struct ScopeValidationContext {
    /// Existing active configuration before this patch.
    pub current: Option<Tier1ScopeConfig>,
    /// Existing active revision (`0` when uninitialized).
    pub current_revision: u64,
    /// Timestamp of last non-rollback apply (ms) for cooldown enforcement.
    pub last_applied_at_ms: Option<u64>,
    /// Optional approved `CfProxy` leg IDs for a dataset scope.
    pub approved_cf_proxy_legs: Option<BTreeSet<String>>,
    /// Optional approved archive sink IDs for a dataset scope (empty set = 0-archive dataset).
    pub approved_archive_sinks: Option<BTreeSet<String>>,
    /// Optional `max_plaintext_pack_bytes` ceiling from active dataset policy.
    pub max_plaintext_pack_bytes: Option<u64>,
    /// Optional typed active dataset policy bounds and effective defaults.
    pub dataset_policy: Option<DatasetPolicyEnvelopeContext>,
    /// Optional per-leg sealed target-account concurrency caps (`leg_id -> cap`).
    /// When `Some`, every tuned `cf_proxy_max_concurrent_shards` leg must have an entry
    /// and cannot exceed `min(kernel, dataset_envelope, account_cap)`.
    pub cf_proxy_leg_account_caps: Option<BTreeMap<String, u16>>,
    /// Optional authoritative cloud provider kind for `sink` scopes (`AliyunDrive` or `GoogleDrive`).
    pub sink_provider_kind: Option<Tier1SinkProviderKind>,
    /// Optional static host-profile bounds for `executor_profile` scopes.
    pub host_profile_bounds: Option<HostProfileBounds>,
}

/// Authoritative cloud sink provider kind used to reject cross-provider sink overrides.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier1SinkProviderKind {
    /// Aliyun Drive sink (`aliyun_part_bytes`, `aliyun_part_stall_timeout_ms`, retry backoff).
    AliyunDrive,
    /// Google Drive sink (`gdrive_resumable_chunk_bytes`, retry backoff).
    GoogleDrive,
}

/// Static host-profile concurrency ceiling/floor (e.g. from `host-profile.jsonc`).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostProfileBounds {
    /// Minimum allowed `object_concurrency` on host.
    pub object_concurrency_min: u16,
    /// Maximum allowed `object_concurrency` on host.
    pub object_concurrency_max: u16,
    /// Minimum allowed `read_concurrency` on host.
    pub read_concurrency_min: u16,
    /// Maximum allowed `read_concurrency` on host.
    pub read_concurrency_max: u16,
}

/// Materialized validated scope ready for atomic D1 persistence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedScopeMutation {
    /// Scope kind.
    pub scope_kind: Tier1ScopeKind,
    /// Scope identifier.
    pub scope_id: String,
    /// Previous revision (`0` for insert).
    pub prev_revision: u64,
    /// New monotonic revision (`prev_revision + 1`).
    pub new_revision: u64,
    /// Previous materialized configuration (empty default when `prev_revision == 0`).
    pub prev_config: Tier1ScopeConfig,
    /// New materialized configuration.
    pub new_config: Tier1ScopeConfig,
    /// Serialized canonical JSON of `new_config`.
    pub new_json: String,
    /// Canonical SHA-256 hex digest of `new_config`.
    pub new_digest_hex: String,
}

struct IssueCollector {
    issues: Vec<TuningValidationIssue>,
    truncated: usize,
}

impl IssueCollector {
    fn new() -> Self {
        Self {
            issues: Vec::new(),
            truncated: 0,
        }
    }

    fn push(&mut self, issue: TuningValidationIssue) {
        if self.issues.len() < MAX_VALIDATION_ISSUES {
            self.issues.push(issue);
        } else {
            self.truncated += 1;
        }
    }

    fn is_empty(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Validates a 1..=128 char ASCII scope/request identifier.
#[must_use]
pub fn valid_scope_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validates printable ASCII text within `[min_len, max_len]`.
#[must_use]
pub fn valid_printable_ascii(value: &str, min_len: usize, max_len: usize) -> bool {
    let trimmed = value.trim();
    trimmed.len() >= min_len
        && value.len() <= max_len
        && value.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

fn check_step_ratio_u64(
    prev: Option<u64>,
    next: Option<u64>,
    default_val: Option<u64>,
    scope: &str,
    field: &str,
    enforce_step_limit: bool,
    collector: &mut IssueCollector,
) {
    if !enforce_step_limit {
        return;
    }
    let resolved_prev = prev.or(default_val);
    let resolved_next = next.or(default_val);
    if let (Some(old), Some(new_val)) = (resolved_prev, resolved_next)
        && old > 0
        && (new_val > old.saturating_mul(2) || new_val.saturating_mul(2) < old)
    {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: new_val.to_string(),
            allowed_min: Some(old.div_ceil(2).to_string()),
            allowed_max: Some(old.saturating_mul(2).to_string()),
            constraint_source: ConstraintSource::StepLimit,
            fix_hint: format!(
                "change [{field}] by at most 2x up or 0.5x down per step from current value {old}"
            ),
        });
    }
}

/// Strictly intersects an executor concurrency value against both kernel bounds
/// and static host-profile bounds, failing closed on empty intersections.
///
/// # Errors
///
/// Returns [`TuningValidationIssue`] if the intersection is empty or `desired`
/// falls outside the intersection.
pub fn intersect_executor_concurrency(
    scope: &str,
    field: &str,
    desired: u16,
    kernel_min: u16,
    kernel_max: u16,
    host_min: u16,
    host_max: u16,
) -> Result<u16, Box<TuningValidationIssue>> {
    let eff_min = kernel_min.max(host_min);
    let eff_max = kernel_max.min(host_max);
    if eff_min > eff_max {
        return Err(Box::new(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: desired.to_string(),
            allowed_min: Some(eff_min.to_string()),
            allowed_max: Some(eff_max.to_string()),
            constraint_source: ConstraintSource::ContextBound,
            fix_hint: format!(
                "empty intersection between kernel [{kernel_min}, {kernel_max}] and host profile [{host_min}, {host_max}]"
            ),
        }));
    }
    if desired < eff_min || desired > eff_max {
        return Err(Box::new(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: desired.to_string(),
            allowed_min: Some(eff_min.to_string()),
            allowed_max: Some(eff_max.to_string()),
            constraint_source: ConstraintSource::ContextBound,
            fix_hint: format!("set [{field}] within intersected range [{eff_min}, {eff_max}]"),
        }));
    }
    Ok(desired)
}

/// Parses a JSON/JSONC Tier-1 apply/preview bundle and validates top-level
/// structure, rejecting duplicate scopes and unknown top-level keys.
///
/// # Errors
///
/// Returns a [`TuningValidationReport`] with `valid = false` if JSONC parsing
/// or bundle structure validation fails.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass multi-error JSONC bundle parser"
)]
pub fn parse_tier1_bundle_jsonc(input: &str) -> Result<ParsedTier1Bundle, TuningValidationReport> {
    let mut collector = IssueCollector::new();
    let stripped = match jsonc::strip_jsonc_comments(input, jsonc::MAX_TUNING_BUNDLE_JSONC_BYTES) {
        Ok(s) => s,
        Err(err) => {
            collector.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "$".to_owned(),
                actual: "<jsonc>".to_owned(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: err.to_string(),
            });
            return Err(TuningValidationReport {
                valid: false,
                issues: collector.issues,
                truncated_issues: collector.truncated,
                diffs: Vec::new(),
            });
        }
    };
    // R6-L1: Enforce the 16 KiB per-scope limit against each scope's ORIGINAL raw JSONC
    // byte span (including whitespace, comments, and escapes) BEFORE materializing any
    // `serde_json::Value` tree or cloning patch maps.
    if let Some(raw_spans) = jsonc::measure_top_level_scopes_raw_byte_spans(input) {
        for (idx, span_bytes) in raw_spans.into_iter().enumerate() {
            if span_bytes > jsonc::MAX_TUNING_SCOPE_JSON_BYTES {
                collector.push(TuningValidationIssue {
                    scope: format!("scopes[{idx}]"),
                    field_path: "patch".to_owned(),
                    actual: format!("{span_bytes} bytes"),
                    allowed_min: None,
                    allowed_max: Some(format!("{} bytes", jsonc::MAX_TUNING_SCOPE_JSON_BYTES)),
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: format!(
                        "reduce scope entry raw JSONC input size to at most {} bytes",
                        jsonc::MAX_TUNING_SCOPE_JSON_BYTES
                    ),
                });
            }
        }
        if !collector.is_empty() {
            return Err(TuningValidationReport {
                valid: false,
                issues: collector.issues,
                truncated_issues: collector.truncated,
                diffs: Vec::new(),
            });
        }
    }
    let root = match jsonc::parse_strict_json_stripped(&stripped) {
        Ok(v) => v,
        Err(err) => {
            collector.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "$".to_owned(),
                actual: "<jsonc>".to_owned(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: err.to_string(),
            });
            return Err(TuningValidationReport {
                valid: false,
                issues: collector.issues,
                truncated_issues: collector.truncated,
                diffs: Vec::new(),
            });
        }
    };

    let Some(obj) = root.as_object() else {
        collector.push(TuningValidationIssue {
            scope: "bundle".to_owned(),
            field_path: "$".to_owned(),
            actual: "non-object".to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "top-level Tier-1 tuning bundle must be a JSON object".to_owned(),
        });
        return Err(TuningValidationReport {
            valid: false,
            issues: collector.issues,
            truncated_issues: collector.truncated,
            diffs: Vec::new(),
        });
    };

    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "schema"
                | "apply_request_id"
                | "reason"
                | "evidence_ref"
                | "expected_freeze_epoch"
                | "scopes"
        ) {
            collector.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: key.clone(),
                actual: key.clone(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: format!("remove unknown top-level field [{key}]"),
            });
        }
    }

    match obj.get("schema").and_then(Value::as_str) {
        Some(s) if s == TIER1_TUNING_BUNDLE_SCHEMA => {}
        other => collector.push(TuningValidationIssue {
            scope: "bundle".to_owned(),
            field_path: "schema".to_owned(),
            actual: other.unwrap_or("<missing>").to_owned(),
            allowed_min: Some(TIER1_TUNING_BUNDLE_SCHEMA.to_owned()),
            allowed_max: Some(TIER1_TUNING_BUNDLE_SCHEMA.to_owned()),
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!("set schema to \"{TIER1_TUNING_BUNDLE_SCHEMA}\""),
        }),
    }

    let apply_request_id = match obj.get("apply_request_id").and_then(Value::as_str) {
        Some(id) if valid_scope_id(id) => id.to_owned(),
        other => {
            collector.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "apply_request_id".to_owned(),
                actual: other.unwrap_or("<missing>").to_owned(),
                allowed_min: Some("1 char".to_owned()),
                allowed_max: Some("128 ASCII [A-Za-z0-9._-]".to_owned()),
                constraint_source: ConstraintSource::Schema,
                fix_hint: "provide a unique ASCII apply_request_id (1..=128 chars)".to_owned(),
            });
            String::new()
        }
    };

    let reason = match obj.get("reason").and_then(Value::as_str) {
        Some(r) if valid_printable_ascii(r, 8, 512) => r.to_owned(),
        other => {
            collector.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "reason".to_owned(),
                actual: other.unwrap_or("<missing>").to_owned(),
                allowed_min: Some("8 printable ASCII chars".to_owned()),
                allowed_max: Some("512 printable ASCII chars".to_owned()),
                constraint_source: ConstraintSource::Schema,
                fix_hint: "provide an audit reason of 8..=512 printable ASCII characters"
                    .to_owned(),
            });
            String::new()
        }
    };

    let evidence_ref = match obj.get("evidence_ref") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if valid_printable_ascii(s, 1, 256) => Some(s.clone()),
        _ => {
            collector.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "evidence_ref".to_owned(),
                actual: "<invalid>".to_owned(),
                allowed_min: Some("1 char".to_owned()),
                allowed_max: Some("256 printable ASCII chars".to_owned()),
                constraint_source: ConstraintSource::Schema,
                fix_hint: "set evidence_ref to a 1..=256 printable ASCII string or omit it"
                    .to_owned(),
            });
            None
        }
    };

    let expected_freeze_epoch = match obj.get("expected_freeze_epoch") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(ep) if ep <= MAX_D1_SAFE_INTEGER => Some(ep),
            _ => {
                collector.push(TuningValidationIssue {
                    scope: "bundle".to_owned(),
                    field_path: "expected_freeze_epoch".to_owned(),
                    actual: v.to_string(),
                    allowed_min: Some("0".to_owned()),
                    allowed_max: Some(MAX_D1_SAFE_INTEGER.to_string()),
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: "set expected_freeze_epoch to a non-negative integer".to_owned(),
                });
                None
            }
        },
    };

    let mut scopes = Vec::new();
    let mut seen_scopes = BTreeSet::new();
    match obj.get("scopes").and_then(Value::as_array) {
        Some(arr) if !arr.is_empty() && arr.len() <= MAX_TIER1_BUNDLE_SCOPES => {
            for (idx, item) in arr.iter().enumerate() {
                parse_scope_patch_entry(idx, item, &mut seen_scopes, &mut scopes, &mut collector);
            }
        }
        Some(arr) => {
            collector.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "scopes".to_owned(),
                actual: arr.len().to_string(),
                allowed_min: Some("1".to_owned()),
                allowed_max: Some(MAX_TIER1_BUNDLE_SCOPES.to_string()),
                constraint_source: ConstraintSource::Schema,
                fix_hint: format!("provide between 1 and {MAX_TIER1_BUNDLE_SCOPES} scope patches"),
            });
        }
        None => {
            collector.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "scopes".to_owned(),
                actual: "<missing>".to_owned(),
                allowed_min: Some("1".to_owned()),
                allowed_max: Some(MAX_TIER1_BUNDLE_SCOPES.to_string()),
                constraint_source: ConstraintSource::Schema,
                fix_hint: "provide a non-empty array of scope patches in [scopes]".to_owned(),
            });
        }
    }

    let bundle = ParsedTier1Bundle {
        apply_request_id,
        reason,
        evidence_ref,
        expected_freeze_epoch,
        scopes,
    };
    if !collector.is_empty() {
        // Also run per-scope semantic validation on any parseable scopes so
        // envelope errors never suppress independent field/hard_sealed issues (L1).
        if !bundle.scopes.is_empty()
            && let Err(scope_report) =
                validate_tier1_bundle(&bundle, &BTreeMap::new(), 0, false, false, false)
        {
            for issue in scope_report.issues {
                collector.push(issue);
            }
            collector.truncated += scope_report.truncated_issues;
        }
        return Err(TuningValidationReport {
            valid: false,
            issues: collector.issues,
            truncated_issues: collector.truncated,
            diffs: Vec::new(),
        });
    }

    Ok(bundle)
}

pub(crate) fn is_hard_sealed_field(name: &str) -> bool {
    if HARD_SEALED_FIELD_NAMES
        .iter()
        .any(|sealed| sealed.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.starts_with("scrub_")
        || lower.starts_with("gc_")
        || lower.starts_with("adaptive_")
        || lower.starts_with("encryption_")
        || lower.starts_with("cost_perf_")
        || lower.starts_with("monthly_")
}

pub(crate) fn diagnostic_type_name(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(_) => "<bool>".to_owned(),
        Value::Number(_) => "<number>".to_owned(),
        Value::String(_) => "<string>".to_owned(),
        Value::Array(_) | Value::Object(_) => "<redacted>".to_owned(),
    }
}

pub(crate) fn redacted_hard_sealed_actual(field: &str, value: &Value) -> String {
    if value.is_string() || value.is_object() || value.is_array() {
        return "<redacted>".to_owned();
    }
    let lower = field.to_ascii_lowercase();
    if lower.contains("url")
        || lower.contains("proxy")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("key")
        || lower.contains("auth")
        || lower.contains("cred")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("bearer")
        || lower.contains("sig")
        || lower.contains("cookie")
        || lower.contains("endpoint")
        || lower.contains("kyle_pool")
        || lower.contains("topology")
    {
        "<redacted>".to_owned()
    } else {
        value.to_string()
    }
}

fn scan_patch_for_hard_sealed(
    scope: &str,
    map: &serde_json::Map<String, Value>,
    collector: &mut IssueCollector,
) {
    if let Some(patch_obj) = map.get("patch").and_then(Value::as_object) {
        for (k, v) in patch_obj {
            if is_hard_sealed_field(k) {
                collector.push(TuningValidationIssue {
                    scope: scope.to_owned(),
                    field_path: k.clone(),
                    actual: redacted_hard_sealed_actual(k, v),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::HardSealed,
                    fix_hint: format!(
                        "[{k}] is HARD_SEALED and cannot be modified via Tier-1 AI tuning"
                    ),
                });
            }
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "validates scope entry metadata and patch envelope"
)]
fn parse_scope_patch_entry(
    idx: usize,
    item: &Value,
    seen_scopes: &mut BTreeSet<(Tier1ScopeKind, String)>,
    scopes: &mut Vec<ParsedTier1ScopePatch>,
    collector: &mut IssueCollector,
) {
    let prefix = format!("scopes[{idx}]");
    let Some(map) = item.as_object() else {
        collector.push(TuningValidationIssue {
            scope: prefix,
            field_path: "$".to_owned(),
            actual: "non-object".to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "each entry in scopes must be a JSON object".to_owned(),
        });
        return;
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "scope_kind" | "scope_id" | "expected_revision" | "patch"
        ) {
            collector.push(TuningValidationIssue {
                scope: prefix.clone(),
                field_path: key.clone(),
                actual: key.clone(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: format!("remove unknown scope entry field [{key}]"),
            });
        }
    }

    let Some(kind) = map
        .get("scope_kind")
        .and_then(Value::as_str)
        .and_then(Tier1ScopeKind::parse)
    else {
        collector.push(TuningValidationIssue {
            scope: prefix.clone(),
            field_path: "scope_kind".to_owned(),
            actual: map
                .get("scope_kind")
                .map_or_else(|| "<missing>".to_owned(), Value::to_string),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "use one of: dataset, sink, data_plane, executor_profile".to_owned(),
        });
        scan_patch_for_hard_sealed(&prefix, map, collector);
        return;
    };

    let scope_id = match map.get("scope_id").and_then(Value::as_str) {
        Some(id) if valid_scope_id(id) => {
            if kind == Tier1ScopeKind::DataPlane && id != "global" {
                collector.push(TuningValidationIssue {
                    scope: format!("{}:{id}", kind.as_str()),
                    field_path: "scope_id".to_owned(),
                    actual: id.to_owned(),
                    allowed_min: Some("global".to_owned()),
                    allowed_max: Some("global".to_owned()),
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: "data_plane scope_id must be \"global\"".to_owned(),
                });
                scan_patch_for_hard_sealed(&format!("{}:{id}", kind.as_str()), map, collector);
                return;
            }
            id.to_owned()
        }
        other => {
            collector.push(TuningValidationIssue {
                scope: prefix.clone(),
                field_path: "scope_id".to_owned(),
                actual: other.unwrap_or("<missing>").to_owned(),
                allowed_min: Some("1 char".to_owned()),
                allowed_max: Some("128 ASCII [A-Za-z0-9._-]".to_owned()),
                constraint_source: ConstraintSource::Schema,
                fix_hint: "provide a valid ASCII scope_id".to_owned(),
            });
            scan_patch_for_hard_sealed(&prefix, map, collector);
            return;
        }
    };

    let scope_label = format!("{}:{scope_id}", kind.as_str());
    if !seen_scopes.insert((kind, scope_id.clone())) {
        collector.push(TuningValidationIssue {
            scope: scope_label.clone(),
            field_path: "scope_id".to_owned(),
            actual: scope_id,
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "merge duplicate scope entries into one patch per (scope_kind, scope_id)"
                .to_owned(),
        });
        scan_patch_for_hard_sealed(&scope_label, map, collector);
        return;
    }

    let expected_revision = match map.get("expected_revision").and_then(Value::as_u64) {
        Some(rev) if rev <= MAX_D1_SAFE_INTEGER => rev,
        _ => {
            collector.push(TuningValidationIssue {
                scope: scope_label.clone(),
                field_path: "expected_revision".to_owned(),
                actual: map
                    .get("expected_revision")
                    .map_or_else(|| "<missing>".to_owned(), Value::to_string),
                allowed_min: Some("0".to_owned()),
                allowed_max: Some(MAX_D1_SAFE_INTEGER.to_string()),
                constraint_source: ConstraintSource::Schema,
                fix_hint: "provide expected_revision (0 for initial creation, or active revision)"
                    .to_owned(),
            });
            scan_patch_for_hard_sealed(&scope_label, map, collector);
            return;
        }
    };

    let Some(patch_fields) = map.get("patch").and_then(Value::as_object) else {
        collector.push(TuningValidationIssue {
            scope: scope_label,
            field_path: "patch".to_owned(),
            actual: "<missing or non-object>".to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "provide a non-empty JSON object of patched Tier-1 fields in [patch]"
                .to_owned(),
        });
        return;
    };

    if patch_fields.is_empty() {
        collector.push(TuningValidationIssue {
            scope: scope_label,
            field_path: "patch".to_owned(),
            actual: "{}".to_owned(),
            allowed_min: Some("1 field".to_owned()),
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "include at least one field in [patch]".to_owned(),
        });
        return;
    }

    scopes.push(ParsedTier1ScopePatch {
        scope_kind: kind,
        scope_id,
        expected_revision,
        patch_fields: patch_fields.clone(),
    });
}

/// Validates an entire [`ParsedTier1Bundle`] all-or-nothing against compiled-in
/// Tier-1 kernel bounds, `HARD_SEALED` rejection rules, cross-field invariants,
/// step-size limits, cooldowns, and CAS revisions.
///
/// # Errors
///
/// Returns [`TuningValidationReport`] with `valid = false` containing all
/// collected issues when ANY field in ANY scope fails validation.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass all-or-nothing multi-scope validator collecting every issue"
)]
pub fn validate_tier1_bundle(
    bundle: &ParsedTier1Bundle,
    contexts: &BTreeMap<(Tier1ScopeKind, String), ScopeValidationContext>,
    now_ms: u64,
    enforce_cas: bool,
    enforce_cooldown: bool,
    enforce_step_limit: bool,
) -> Result<(Vec<ValidatedScopeMutation>, TuningValidationReport), TuningValidationReport> {
    let mut collector = IssueCollector::new();
    let mut diffs = Vec::new();
    let mut mutations = Vec::new();

    for patch in &bundle.scopes {
        let scope_label = format!("{}:{}", patch.scope_kind.as_str(), patch.scope_id);
        let default_ctx = ScopeValidationContext::default();
        let ctx = contexts
            .get(&(patch.scope_kind, patch.scope_id.clone()))
            .unwrap_or(&default_ctx);

        if enforce_cas && patch.expected_revision != ctx.current_revision {
            collector.push(TuningValidationIssue {
                scope: scope_label.clone(),
                field_path: "expected_revision".to_owned(),
                actual: patch.expected_revision.to_string(),
                allowed_min: Some(ctx.current_revision.to_string()),
                allowed_max: Some(ctx.current_revision.to_string()),
                constraint_source: ConstraintSource::CasConflict,
                fix_hint: format!(
                    "refresh diagnostics and set expected_revision to {}",
                    ctx.current_revision
                ),
            });
        }

        if enforce_cooldown
            && let Some(last_ms) = ctx.last_applied_at_ms
            && now_ms.saturating_sub(last_ms) < TIER1_AUTONOMOUS_COOLDOWN_MS
        {
            let remaining_s = TIER1_AUTONOMOUS_COOLDOWN_MS
                .saturating_sub(now_ms.saturating_sub(last_ms))
                .div_ceil(1_000);
            collector.push(TuningValidationIssue {
                scope: scope_label.clone(),
                field_path: "$".to_owned(),
                actual: format!("elapsed {} ms", now_ms.saturating_sub(last_ms)),
                allowed_min: Some(format!("{TIER1_AUTONOMOUS_COOLDOWN_MS} ms")),
                allowed_max: None,
                constraint_source: ConstraintSource::Cooldown,
                fix_hint: format!(
                    "wait {remaining_s}s for the 15-minute scope cooldown to elapse, or use rollback if recovering to LKG"
                ),
            });
        }

        let prev_config = ctx
            .current
            .clone()
            .unwrap_or_else(|| Tier1ScopeConfig::empty_for(patch.scope_kind));

        let next_config = match &prev_config {
            Tier1ScopeConfig::Dataset(prev) => {
                Tier1ScopeConfig::Dataset(apply_and_validate_dataset(
                    &scope_label,
                    prev,
                    &patch.patch_fields,
                    ctx,
                    enforce_step_limit,
                    &mut diffs,
                    &mut collector,
                ))
            }
            Tier1ScopeConfig::Sink(prev) => Tier1ScopeConfig::Sink(apply_and_validate_sink(
                &scope_label,
                prev,
                &patch.patch_fields,
                ctx.sink_provider_kind,
                enforce_step_limit,
                &mut diffs,
                &mut collector,
            )),
            Tier1ScopeConfig::DataPlane(prev) => {
                Tier1ScopeConfig::DataPlane(apply_and_validate_data_plane(
                    &scope_label,
                    prev,
                    &patch.patch_fields,
                    enforce_step_limit,
                    &mut diffs,
                    &mut collector,
                ))
            }
            Tier1ScopeConfig::ExecutorProfile(prev) => {
                Tier1ScopeConfig::ExecutorProfile(apply_and_validate_executor(
                    &scope_label,
                    prev,
                    &patch.patch_fields,
                    ctx,
                    enforce_step_limit,
                    &mut diffs,
                    &mut collector,
                ))
            }
        };

        match next_config.canonical_json_and_digest() {
            Ok((new_json, new_digest_hex)) => {
                mutations.push(ValidatedScopeMutation {
                    scope_kind: patch.scope_kind,
                    scope_id: patch.scope_id.clone(),
                    prev_revision: ctx.current_revision,
                    new_revision: ctx.current_revision.saturating_add(1),
                    prev_config,
                    new_config: next_config,
                    new_json,
                    new_digest_hex,
                });
            }
            Err(msg) => {
                collector.push(TuningValidationIssue {
                    scope: scope_label,
                    field_path: "$".to_owned(),
                    actual: "<oversized>".to_owned(),
                    allowed_min: None,
                    allowed_max: Some(jsonc::MAX_TUNING_SCOPE_JSON_BYTES.to_string()),
                    constraint_source: ConstraintSource::KernelHard,
                    fix_hint: msg.to_owned(),
                });
            }
        }
    }

    if !collector.is_empty() {
        return Err(TuningValidationReport {
            valid: false,
            issues: collector.issues,
            truncated_issues: collector.truncated,
            diffs,
        });
    }

    Ok((
        mutations,
        TuningValidationReport {
            valid: true,
            issues: Vec::new(),
            truncated_issues: 0,
            diffs,
        },
    ))
}

fn reject_unknown_or_sealed(
    scope: &str,
    key: &str,
    allowed: &[&str],
    collector: &mut IssueCollector,
) {
    let is_sealed = is_hard_sealed_field(key);
    if is_sealed {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: key.to_owned(),
            actual: key.to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::HardSealed,
            fix_hint: format!(
                "[{key}] is HARD_SEALED and permanently forbidden from autonomous AI tuning; remove it from the patch"
            ),
        });
    } else {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: key.to_owned(),
            actual: key.to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!(
                "unknown field [{key}] for this scope; allowed Tier-1 fields: {}",
                allowed.join(", ")
            ),
        });
    }
}

enum ParsedPatchValue<T> {
    Invalid,
    Reset,
    Set(T),
}

fn parse_opt_u64_patch(
    scope: &str,
    field: &str,
    raw: &Value,
    collector: &mut IssueCollector,
) -> ParsedPatchValue<u64> {
    if raw.is_null() {
        return ParsedPatchValue::Reset;
    }
    if let Some(n) = raw.as_u64() {
        ParsedPatchValue::Set(n)
    } else {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: raw.to_string(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!("set [{field}] to a non-negative integer or null"),
        });
        ParsedPatchValue::Invalid
    }
}

fn parse_opt_u32_patch(
    scope: &str,
    field: &str,
    raw: &Value,
    collector: &mut IssueCollector,
) -> ParsedPatchValue<u32> {
    if raw.is_null() {
        return ParsedPatchValue::Reset;
    }
    if let Some(n) = raw.as_u64().and_then(|n| u32::try_from(n).ok()) {
        ParsedPatchValue::Set(n)
    } else {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: raw.to_string(),
            allowed_min: None,
            allowed_max: Some(u32::MAX.to_string()),
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!("set [{field}] to an integer or null"),
        });
        ParsedPatchValue::Invalid
    }
}

fn parse_opt_u16_patch(
    scope: &str,
    field: &str,
    raw: &Value,
    collector: &mut IssueCollector,
) -> ParsedPatchValue<u16> {
    if raw.is_null() {
        return ParsedPatchValue::Reset;
    }
    if let Some(n) = raw.as_u64().and_then(|n| u16::try_from(n).ok()) {
        ParsedPatchValue::Set(n)
    } else {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: raw.to_string(),
            allowed_min: None,
            allowed_max: Some(u16::MAX.to_string()),
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!("set [{field}] to a small integer or null"),
        });
        ParsedPatchValue::Invalid
    }
}

fn check_u64_bound(
    scope: &str,
    field: &str,
    val: Option<u64>,
    min: u64,
    max: u64,
    alignment: Option<u64>,
    collector: &mut IssueCollector,
) {
    let Some(v) = val else { return };
    if v < min || v > max {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: v.to_string(),
            allowed_min: Some(min.to_string()),
            allowed_max: Some(max.to_string()),
            constraint_source: ConstraintSource::KernelHard,
            fix_hint: format!("set [{field}] within Tier-1 safe range [{min}, {max}]"),
        });
    }
    if let Some(align) = alignment
        && align > 0
        && v % align != 0
    {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: v.to_string(),
            allowed_min: Some(min.to_string()),
            allowed_max: Some(max.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: format!("set [{field}] to an exact multiple of {align} bytes"),
        });
    }
}

fn push_opt_diff<T: Serialize + PartialEq>(
    diffs: &mut Vec<TuningFieldDiff>,
    scope: &str,
    field: &str,
    before: Option<&T>,
    after: Option<&T>,
) {
    if before != after {
        diffs.push(TuningFieldDiff {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            before: serde_json::to_value(before).unwrap_or(Value::Null),
            after: serde_json::to_value(after).unwrap_or(Value::Null),
        });
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "validates all 7 dataset Tier-1 fields, cross-field pack bounds, and context bounds"
)]
fn apply_and_validate_dataset(
    scope: &str,
    prev: &DatasetTier1Tunables,
    patch: &serde_json::Map<String, Value>,
    ctx: &ScopeValidationContext,
    enforce_step_limit: bool,
    diffs: &mut Vec<TuningFieldDiff>,
    collector: &mut IssueCollector,
) -> DatasetTier1Tunables {
    const ALLOWED: &[&str] = &[
        "ingest_target_bytes",
        "ingest_max_members",
        "compaction_min_pack_bytes",
        "compaction_target_pack_bytes",
        "compaction_max_members",
        "cf_proxy_max_concurrent_shards",
        "read_preference",
    ];
    let mut next = prev.clone();
    for (k, v) in patch {
        match k.as_str() {
            "ingest_target_bytes" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.ingest_target_bytes = None,
                ParsedPatchValue::Set(val) => next.ingest_target_bytes = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "ingest_max_members" => match parse_opt_u32_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.ingest_max_members = None,
                ParsedPatchValue::Set(val) => next.ingest_max_members = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "compaction_min_pack_bytes" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.compaction_min_pack_bytes = None,
                ParsedPatchValue::Set(val) => next.compaction_min_pack_bytes = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "compaction_target_pack_bytes" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.compaction_target_pack_bytes = None,
                ParsedPatchValue::Set(val) => next.compaction_target_pack_bytes = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "compaction_max_members" => match parse_opt_u32_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.compaction_max_members = None,
                ParsedPatchValue::Set(val) => next.compaction_max_members = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "cf_proxy_max_concurrent_shards" => {
                if v.is_null() {
                    next.cf_proxy_max_concurrent_shards.clear();
                } else if let Some(map) = v.as_object() {
                    for (leg_id, leg_val) in map {
                        if !valid_scope_id(leg_id) {
                            collector.push(TuningValidationIssue {
                                scope: scope.to_owned(),
                                field_path: format!("cf_proxy_max_concurrent_shards.{leg_id}"),
                                actual: leg_id.clone(),
                                allowed_min: None,
                                allowed_max: None,
                                constraint_source: ConstraintSource::Schema,
                                fix_hint: "use a valid ASCII leg_id".to_owned(),
                            });
                            continue;
                        }
                        if leg_val.is_null() {
                            next.cf_proxy_max_concurrent_shards.remove(leg_id);
                        } else if let Some(n) = leg_val.as_u64().and_then(|x| u16::try_from(x).ok())
                        {
                            next.cf_proxy_max_concurrent_shards
                                .insert(leg_id.clone(), n);
                        } else {
                            collector.push(TuningValidationIssue {
                                scope: scope.to_owned(),
                                field_path: format!("cf_proxy_max_concurrent_shards.{leg_id}"),
                                actual: leg_val.to_string(),
                                allowed_min: Some(TIER1_CF_PROXY_SHARDS_MIN.to_string()),
                                allowed_max: Some(TIER1_CF_PROXY_SHARDS_MAX.to_string()),
                                constraint_source: ConstraintSource::Schema,
                                fix_hint: "provide an integer 1..=8 or null to clear".to_owned(),
                            });
                        }
                    }
                } else {
                    collector.push(TuningValidationIssue {
                        scope: scope.to_owned(),
                        field_path: k.clone(),
                        actual: v.to_string(),
                        allowed_min: None,
                        allowed_max: None,
                        constraint_source: ConstraintSource::Schema,
                        fix_hint: "provide a map of {leg_id: shards} or null".to_owned(),
                    });
                }
            }
            "read_preference" => {
                if v.is_null() {
                    next.read_preference = None;
                } else if let Some(arr) = v.as_array() {
                    let mut sinks = Vec::with_capacity(arr.len());
                    let mut seen = BTreeSet::new();
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            collector.push(TuningValidationIssue {
                                scope: scope.to_owned(),
                                field_path: "read_preference".to_owned(),
                                actual: item.to_string(),
                                allowed_min: None,
                                allowed_max: None,
                                constraint_source: ConstraintSource::Schema,
                                fix_hint: "read_preference entries must be sink ID strings"
                                    .to_owned(),
                            });
                            continue;
                        };
                        if !valid_scope_id(s) || !seen.insert(s.to_owned()) {
                            collector.push(TuningValidationIssue {
                                scope: scope.to_owned(),
                                field_path: "read_preference".to_owned(),
                                actual: s.to_owned(),
                                allowed_min: None,
                                allowed_max: None,
                                constraint_source: ConstraintSource::Schema,
                                fix_hint: "read_preference must contain unique valid sink IDs"
                                    .to_owned(),
                            });
                            continue;
                        }
                        sinks.push(s.to_owned());
                    }
                    next.read_preference = Some(sinks);
                } else {
                    collector.push(TuningValidationIssue {
                        scope: scope.to_owned(),
                        field_path: k.clone(),
                        actual: v.to_string(),
                        allowed_min: None,
                        allowed_max: None,
                        constraint_source: ConstraintSource::Schema,
                        fix_hint: "set read_preference to an array of sink IDs or null".to_owned(),
                    });
                }
            }
            other => reject_unknown_or_sealed(scope, other, ALLOWED, collector),
        }
    }

    let dp = ctx.dataset_policy.as_ref();
    let ingest_min = dp.map_or(TIER1_INGEST_TARGET_BYTES_MIN, |d| {
        TIER1_INGEST_TARGET_BYTES_MIN.max(d.bounds.ingest_target_bytes.min)
    });
    let ingest_max = ctx
        .max_plaintext_pack_bytes
        .map_or(TIER1_INGEST_TARGET_BYTES_MAX, |m| {
            m.min(TIER1_INGEST_TARGET_BYTES_MAX)
        });
    let ingest_max = dp.map_or(ingest_max, |d| {
        ingest_max.min(d.bounds.ingest_target_bytes.max)
    });

    let compact_min_floor = dp.map_or(TIER1_COMPACTION_MIN_PACK_BYTES_MIN, |d| {
        TIER1_COMPACTION_MIN_PACK_BYTES_MIN.max(d.bounds.compaction_min_pack_bytes.min)
    });
    let compact_max_ceil = ctx
        .max_plaintext_pack_bytes
        .map_or(TIER1_COMPACTION_TARGET_PACK_BYTES_MAX, |m| {
            m.min(TIER1_COMPACTION_TARGET_PACK_BYTES_MAX)
        });
    let compact_min_ceil = dp.map_or(
        compact_max_ceil.min(TIER1_COMPACTION_MIN_PACK_BYTES_MAX),
        |d| {
            compact_max_ceil
                .min(TIER1_COMPACTION_MIN_PACK_BYTES_MAX)
                .min(d.bounds.compaction_min_pack_bytes.max)
        },
    );
    let compact_target_floor = dp.map_or(TIER1_COMPACTION_TARGET_PACK_BYTES_MIN, |d| {
        TIER1_COMPACTION_TARGET_PACK_BYTES_MIN.max(d.bounds.compaction_target_pack_bytes.min)
    });
    let compact_target_ceil = dp.map_or(compact_max_ceil, |d| {
        compact_max_ceil.min(d.bounds.compaction_target_pack_bytes.max)
    });

    let eff_ingest_target = next.ingest_target_bytes.or_else(|| {
        patch
            .contains_key("ingest_target_bytes")
            .then(|| dp.map(|d| d.default_ingest_target_bytes))
            .flatten()
    });
    check_u64_bound(
        scope,
        "ingest_target_bytes",
        eff_ingest_target,
        ingest_min,
        ingest_max,
        None,
        collector,
    );
    let ingest_mem_min = dp.map_or(TIER1_INGEST_MAX_MEMBERS_MIN, |d| {
        TIER1_INGEST_MAX_MEMBERS_MIN.max(d.bounds.ingest_max_members.min)
    });
    let ingest_mem_max = dp.map_or(TIER1_INGEST_MAX_MEMBERS_MAX, |d| {
        TIER1_INGEST_MAX_MEMBERS_MAX.min(d.bounds.ingest_max_members.max)
    });
    let eff_ingest_mem = next.ingest_max_members.or_else(|| {
        patch
            .contains_key("ingest_max_members")
            .then(|| dp.map(|d| d.default_ingest_max_members))
            .flatten()
    });
    if let Some(m) = eff_ingest_mem
        && (ingest_mem_min > ingest_mem_max || !(ingest_mem_min..=ingest_mem_max).contains(&m))
    {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "ingest_max_members".to_owned(),
            actual: m.to_string(),
            allowed_min: Some(ingest_mem_min.to_string()),
            allowed_max: Some(ingest_mem_max.to_string()),
            constraint_source: ConstraintSource::ContextBound,
            fix_hint: format!("set ingest_max_members within [{ingest_mem_min}, {ingest_mem_max}]"),
        });
    }
    let eff_cmin_checked = next.compaction_min_pack_bytes.or_else(|| {
        patch
            .contains_key("compaction_min_pack_bytes")
            .then(|| dp.map(|d| d.default_compaction_min_pack_bytes))
            .flatten()
    });
    check_u64_bound(
        scope,
        "compaction_min_pack_bytes",
        eff_cmin_checked,
        compact_min_floor,
        compact_min_ceil,
        None,
        collector,
    );
    let eff_ctarget_checked = next.compaction_target_pack_bytes.or_else(|| {
        patch
            .contains_key("compaction_target_pack_bytes")
            .then(|| dp.map(|d| d.default_compaction_target_pack_bytes))
            .flatten()
    });
    check_u64_bound(
        scope,
        "compaction_target_pack_bytes",
        eff_ctarget_checked,
        compact_target_floor,
        compact_target_ceil,
        None,
        collector,
    );
    let eff_cmin = next
        .compaction_min_pack_bytes
        .or_else(|| dp.map(|d| d.default_compaction_min_pack_bytes));
    let eff_ctarget = next
        .compaction_target_pack_bytes
        .or_else(|| dp.map(|d| d.default_compaction_target_pack_bytes));
    if let (Some(cmin), Some(ctarget)) = (eff_cmin, eff_ctarget)
        && cmin > ctarget
    {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "compaction_min_pack_bytes".to_owned(),
            actual: cmin.to_string(),
            allowed_min: Some(compact_min_floor.to_string()),
            allowed_max: Some(ctarget.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: format!(
                "effective compaction_min_pack_bytes ({cmin}) must be <= effective compaction_target_pack_bytes ({ctarget})"
            ),
        });
    }
    let compact_mem_min = dp.map_or(TIER1_COMPACTION_MAX_MEMBERS_MIN, |d| {
        TIER1_COMPACTION_MAX_MEMBERS_MIN.max(d.bounds.compaction_max_members.min)
    });
    let compact_mem_max = dp.map_or(TIER1_COMPACTION_MAX_MEMBERS_MAX, |d| {
        TIER1_COMPACTION_MAX_MEMBERS_MAX.min(d.bounds.compaction_max_members.max)
    });
    let eff_compact_mem = next.compaction_max_members.or_else(|| {
        patch
            .contains_key("compaction_max_members")
            .then(|| dp.map(|d| d.default_compaction_max_members))
            .flatten()
    });
    if let Some(m) = eff_compact_mem
        && (compact_mem_min > compact_mem_max || !(compact_mem_min..=compact_mem_max).contains(&m))
    {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "compaction_max_members".to_owned(),
            actual: m.to_string(),
            allowed_min: Some(compact_mem_min.to_string()),
            allowed_max: Some(compact_mem_max.to_string()),
            constraint_source: ConstraintSource::ContextBound,
            fix_hint: format!(
                "set compaction_max_members within [{compact_mem_min}, {compact_mem_max}]"
            ),
        });
    }

    let shards_min = dp.map_or(TIER1_CF_PROXY_SHARDS_MIN, |d| {
        TIER1_CF_PROXY_SHARDS_MIN.max(d.bounds.cf_proxy_max_concurrent_shards.min)
    });
    let shards_max = dp.map_or(TIER1_CF_PROXY_SHARDS_MAX, |d| {
        TIER1_CF_PROXY_SHARDS_MAX.min(d.bounds.cf_proxy_max_concurrent_shards.max)
    });
    let patched_shard_legs: BTreeSet<&str> = patch
        .get("cf_proxy_max_concurrent_shards")
        .and_then(Value::as_object)
        .map(|obj| obj.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let shards_whole_reset = matches!(
        patch.get("cf_proxy_max_concurrent_shards"),
        Some(Value::Null)
    );
    let mut all_legs: BTreeSet<&str> = next
        .cf_proxy_max_concurrent_shards
        .keys()
        .map(String::as_str)
        .collect();
    for k in prev.cf_proxy_max_concurrent_shards.keys() {
        all_legs.insert(k.as_str());
    }
    for &k in &patched_shard_legs {
        all_legs.insert(k);
    }
    for leg_id in all_legs {
        let prev_shards = prev.cf_proxy_max_concurrent_shards.get(leg_id).copied();
        let next_shards = next.cf_proxy_max_concurrent_shards.get(leg_id).copied();
        let explicitly_patched = shards_whole_reset || patched_shard_legs.contains(leg_id);
        let effectively_changed = prev_shards != next_shards;
        // R3-M7: Preserve untouched operator-set shard overrides when tuning unrelated
        // dataset fields (e.g. `read_preference`), while validating EVERY explicitly
        // patched leg (including per-leg `null` resets) and EVERY effective shard change.
        if !explicitly_patched && !effectively_changed {
            continue;
        }
        let was_reset = next_shards.is_none() && explicitly_patched;
        let eff_shards = next_shards.or_else(|| {
            was_reset
                .then(|| dp.and_then(|d| d.default_cf_proxy_shards.get(leg_id).copied()))
                .flatten()
        });
        let leg_shards_max = if let Some(ref caps) = ctx.cf_proxy_leg_account_caps {
            if let Some(&acct_cap) = caps.get(leg_id) {
                shards_max.min(acct_cap)
            } else {
                collector.push(TuningValidationIssue {
                    scope: scope.to_owned(),
                    field_path: format!("cf_proxy_max_concurrent_shards.{leg_id}"),
                    actual: eff_shards.map_or_else(|| "null".to_owned(), |v| v.to_string()),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::ContextBound,
                    fix_hint: format!(
                        "sealed target-account concurrency cap is unavailable for CfProxy leg [{leg_id}]; live shard tuning is disabled"
                    ),
                });
                shards_max
            }
        } else {
            shards_max
        };
        if let Some(shards) = eff_shards
            && (shards_min > leg_shards_max || !(shards_min..=leg_shards_max).contains(&shards))
        {
            collector.push(TuningValidationIssue {
                scope: scope.to_owned(),
                field_path: format!("cf_proxy_max_concurrent_shards.{leg_id}"),
                actual: shards.to_string(),
                allowed_min: Some(shards_min.to_string()),
                allowed_max: Some(leg_shards_max.to_string()),
                constraint_source: ConstraintSource::ContextBound,
                fix_hint: format!("set shards within [{shards_min}, {leg_shards_max}]"),
            });
        }
        if (next_shards.is_some() || explicitly_patched)
            && let Some(ref legs) = ctx.approved_cf_proxy_legs
            && !legs.contains(leg_id)
        {
            collector.push(TuningValidationIssue {
                scope: scope.to_owned(),
                field_path: format!("cf_proxy_max_concurrent_shards.{leg_id}"),
                actual: leg_id.to_owned(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::ContextBound,
                fix_hint: format!("leg [{leg_id}] is not an approved CfProxy leg for {scope}"),
            });
        }
        let leg_default = dp
            .and_then(|d| d.default_cf_proxy_shards.get(leg_id).copied())
            .map(u64::from);
        check_step_ratio_u64(
            prev.cf_proxy_max_concurrent_shards
                .get(leg_id)
                .copied()
                .map(u64::from),
            next_shards.map(u64::from),
            leg_default,
            scope,
            &format!("cf_proxy_max_concurrent_shards.{leg_id}"),
            enforce_step_limit,
            collector,
        );
    }

    if let (Some(pref), Some(approved)) = (&next.read_preference, &ctx.approved_archive_sinks) {
        if approved.is_empty() && !pref.is_empty() {
            collector.push(TuningValidationIssue {
                scope: scope.to_owned(),
                field_path: "read_preference".to_owned(),
                actual: format!("{pref:?}"),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::ContextBound,
                fix_hint: "dataset has zero archive sinks; set read_preference to [] or null"
                    .to_owned(),
            });
        }
        for s in pref {
            if !approved.contains(s) {
                collector.push(TuningValidationIssue {
                    scope: scope.to_owned(),
                    field_path: "read_preference".to_owned(),
                    actual: s.clone(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::ContextBound,
                    fix_hint: format!("sink [{s}] is not an approved archive sink for {scope}"),
                });
            }
        }
    }

    check_step_ratio_u64(
        prev.ingest_target_bytes,
        next.ingest_target_bytes,
        dp.map(|d| d.default_ingest_target_bytes),
        scope,
        "ingest_target_bytes",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.ingest_max_members.map(u64::from),
        next.ingest_max_members.map(u64::from),
        dp.map(|d| u64::from(d.default_ingest_max_members)),
        scope,
        "ingest_max_members",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.compaction_min_pack_bytes,
        next.compaction_min_pack_bytes,
        dp.map(|d| d.default_compaction_min_pack_bytes),
        scope,
        "compaction_min_pack_bytes",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.compaction_target_pack_bytes,
        next.compaction_target_pack_bytes,
        dp.map(|d| d.default_compaction_target_pack_bytes),
        scope,
        "compaction_target_pack_bytes",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.compaction_max_members.map(u64::from),
        next.compaction_max_members.map(u64::from),
        dp.map(|d| u64::from(d.default_compaction_max_members)),
        scope,
        "compaction_max_members",
        enforce_step_limit,
        collector,
    );

    push_opt_diff(
        diffs,
        scope,
        "ingest_target_bytes",
        prev.ingest_target_bytes.as_ref(),
        next.ingest_target_bytes.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "ingest_max_members",
        prev.ingest_max_members.as_ref(),
        next.ingest_max_members.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "compaction_min_pack_bytes",
        prev.compaction_min_pack_bytes.as_ref(),
        next.compaction_min_pack_bytes.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "compaction_target_pack_bytes",
        prev.compaction_target_pack_bytes.as_ref(),
        next.compaction_target_pack_bytes.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "compaction_max_members",
        prev.compaction_max_members.as_ref(),
        next.compaction_max_members.as_ref(),
    );
    if prev.cf_proxy_max_concurrent_shards != next.cf_proxy_max_concurrent_shards {
        diffs.push(TuningFieldDiff {
            scope: scope.to_owned(),
            field_path: "cf_proxy_max_concurrent_shards".to_owned(),
            before: serde_json::to_value(&prev.cf_proxy_max_concurrent_shards)
                .unwrap_or(Value::Null),
            after: serde_json::to_value(&next.cf_proxy_max_concurrent_shards)
                .unwrap_or(Value::Null),
        });
    }
    push_opt_diff(
        diffs,
        scope,
        "read_preference",
        prev.read_preference.as_ref(),
        next.read_preference.as_ref(),
    );

    next
}

#[expect(
    clippy::too_many_lines,
    reason = "validates all 5 sink Tier-1 fields, alignment, cross-field, and step limits"
)]
fn apply_and_validate_sink(
    scope: &str,
    prev: &SinkTier1Tunables,
    patch: &serde_json::Map<String, Value>,
    provider_kind: Option<Tier1SinkProviderKind>,
    enforce_step_limit: bool,
    diffs: &mut Vec<TuningFieldDiff>,
    collector: &mut IssueCollector,
) -> SinkTier1Tunables {
    const ALLOWED: &[&str] = &[
        "aliyun_part_bytes",
        "aliyun_part_stall_timeout_ms",
        "gdrive_resumable_chunk_bytes",
        "retry_backoff_base_ms",
        "retry_backoff_max_ms",
    ];
    let mut next = prev.clone();
    for (k, v) in patch {
        match k.as_str() {
            "aliyun_part_bytes" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.aliyun_part_bytes = None,
                ParsedPatchValue::Set(val) => next.aliyun_part_bytes = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "aliyun_part_stall_timeout_ms" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.aliyun_part_stall_timeout_ms = None,
                ParsedPatchValue::Set(val) => next.aliyun_part_stall_timeout_ms = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "gdrive_resumable_chunk_bytes" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.gdrive_resumable_chunk_bytes = None,
                ParsedPatchValue::Set(val) => next.gdrive_resumable_chunk_bytes = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "retry_backoff_base_ms" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.retry_backoff_base_ms = None,
                ParsedPatchValue::Set(val) => next.retry_backoff_base_ms = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "retry_backoff_max_ms" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.retry_backoff_max_ms = None,
                ParsedPatchValue::Set(val) => next.retry_backoff_max_ms = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            other => reject_unknown_or_sealed(scope, other, ALLOWED, collector),
        }
    }

    if let Some(prov) = provider_kind {
        match prov {
            Tier1SinkProviderKind::AliyunDrive => {
                if next.gdrive_resumable_chunk_bytes.is_some()
                    || patch.contains_key("gdrive_resumable_chunk_bytes")
                {
                    collector.push(TuningValidationIssue {
                        scope: scope.to_owned(),
                        field_path: "gdrive_resumable_chunk_bytes".to_owned(),
                        actual: patch
                            .get("gdrive_resumable_chunk_bytes")
                            .map_or_else(|| "set".to_owned(), Value::to_string),
                        allowed_min: None,
                        allowed_max: None,
                        constraint_source: ConstraintSource::ContextBound,
                        fix_hint:
                            "gdrive_resumable_chunk_bytes is not valid on an Aliyun Drive sink"
                                .to_owned(),
                    });
                }
            }
            Tier1SinkProviderKind::GoogleDrive => {
                for field in ["aliyun_part_bytes", "aliyun_part_stall_timeout_ms"] {
                    let is_set = match field {
                        "aliyun_part_bytes" => next.aliyun_part_bytes.is_some(),
                        _ => next.aliyun_part_stall_timeout_ms.is_some(),
                    };
                    if is_set || patch.contains_key(field) {
                        collector.push(TuningValidationIssue {
                            scope: scope.to_owned(),
                            field_path: field.to_owned(),
                            actual: patch
                                .get(field)
                                .map_or_else(|| "set".to_owned(), Value::to_string),
                            allowed_min: None,
                            allowed_max: None,
                            constraint_source: ConstraintSource::ContextBound,
                            fix_hint: format!("{field} is not valid on a Google Drive sink"),
                        });
                    }
                }
            }
        }
    }
    check_u64_bound(
        scope,
        "aliyun_part_bytes",
        next.aliyun_part_bytes,
        TIER1_ALIYUN_PART_BYTES_MIN,
        TIER1_ALIYUN_PART_BYTES_MAX,
        Some(TIER1_TRANSPORT_PART_ALIGNMENT_BYTES),
        collector,
    );
    check_u64_bound(
        scope,
        "aliyun_part_stall_timeout_ms",
        next.aliyun_part_stall_timeout_ms,
        TIER1_ALIYUN_STALL_TIMEOUT_MS_MIN,
        TIER1_ALIYUN_STALL_TIMEOUT_MS_MAX,
        None,
        collector,
    );
    check_u64_bound(
        scope,
        "gdrive_resumable_chunk_bytes",
        next.gdrive_resumable_chunk_bytes,
        TIER1_GDRIVE_CHUNK_BYTES_MIN,
        TIER1_GDRIVE_CHUNK_BYTES_MAX,
        Some(TIER1_TRANSPORT_PART_ALIGNMENT_BYTES),
        collector,
    );
    check_u64_bound(
        scope,
        "retry_backoff_base_ms",
        next.retry_backoff_base_ms,
        TIER1_RETRY_BACKOFF_BASE_MS_MIN,
        TIER1_RETRY_BACKOFF_BASE_MS_MAX,
        None,
        collector,
    );
    check_u64_bound(
        scope,
        "retry_backoff_max_ms",
        next.retry_backoff_max_ms,
        TIER1_RETRY_BACKOFF_MAX_MS_MIN,
        TIER1_RETRY_BACKOFF_MAX_MS_MAX,
        None,
        collector,
    );
    if let (Some(base), Some(max)) = (next.retry_backoff_base_ms, next.retry_backoff_max_ms)
        && base > max
    {
        collector.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "retry_backoff_base_ms".to_owned(),
            actual: base.to_string(),
            allowed_min: Some(TIER1_RETRY_BACKOFF_BASE_MS_MIN.to_string()),
            allowed_max: Some(max.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: format!(
                "retry_backoff_base_ms ({base}) must be <= retry_backoff_max_ms ({max})"
            ),
        });
    }

    check_step_ratio_u64(
        prev.aliyun_part_bytes,
        next.aliyun_part_bytes,
        Some(TIER1_DEFAULT_ALIYUN_PART_BYTES),
        scope,
        "aliyun_part_bytes",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.aliyun_part_stall_timeout_ms,
        next.aliyun_part_stall_timeout_ms,
        Some(TIER1_DEFAULT_ALIYUN_STALL_TIMEOUT_MS),
        scope,
        "aliyun_part_stall_timeout_ms",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.gdrive_resumable_chunk_bytes,
        next.gdrive_resumable_chunk_bytes,
        Some(TIER1_DEFAULT_GDRIVE_CHUNK_BYTES),
        scope,
        "gdrive_resumable_chunk_bytes",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.retry_backoff_base_ms,
        next.retry_backoff_base_ms,
        Some(TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS),
        scope,
        "retry_backoff_base_ms",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.retry_backoff_max_ms,
        next.retry_backoff_max_ms,
        Some(TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS),
        scope,
        "retry_backoff_max_ms",
        enforce_step_limit,
        collector,
    );

    push_opt_diff(
        diffs,
        scope,
        "aliyun_part_bytes",
        prev.aliyun_part_bytes.as_ref(),
        next.aliyun_part_bytes.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "aliyun_part_stall_timeout_ms",
        prev.aliyun_part_stall_timeout_ms.as_ref(),
        next.aliyun_part_stall_timeout_ms.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "gdrive_resumable_chunk_bytes",
        prev.gdrive_resumable_chunk_bytes.as_ref(),
        next.gdrive_resumable_chunk_bytes.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "retry_backoff_base_ms",
        prev.retry_backoff_base_ms.as_ref(),
        next.retry_backoff_base_ms.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "retry_backoff_max_ms",
        prev.retry_backoff_max_ms.as_ref(),
        next.retry_backoff_max_ms.as_ref(),
    );

    next
}

fn apply_and_validate_data_plane(
    scope: &str,
    prev: &DataPlaneTier1Tunables,
    patch: &serde_json::Map<String, Value>,
    enforce_step_limit: bool,
    diffs: &mut Vec<TuningFieldDiff>,
    collector: &mut IssueCollector,
) -> DataPlaneTier1Tunables {
    const ALLOWED: &[&str] = &["crypto_ciphertext_part_bytes"];
    let mut next = prev.clone();
    for (k, v) in patch {
        match k.as_str() {
            "crypto_ciphertext_part_bytes" => match parse_opt_u64_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.crypto_ciphertext_part_bytes = None,
                ParsedPatchValue::Set(val) => next.crypto_ciphertext_part_bytes = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            other => reject_unknown_or_sealed(scope, other, ALLOWED, collector),
        }
    }
    check_u64_bound(
        scope,
        "crypto_ciphertext_part_bytes",
        next.crypto_ciphertext_part_bytes,
        TIER1_CRYPTO_PART_BYTES_MIN,
        TIER1_GLOBAL_CRYPTO_PART_BYTES_MAX,
        Some(TIER1_TRANSPORT_PART_ALIGNMENT_BYTES),
        collector,
    );
    check_step_ratio_u64(
        prev.crypto_ciphertext_part_bytes,
        next.crypto_ciphertext_part_bytes,
        Some(TIER1_DEFAULT_CRYPTO_PART_BYTES),
        scope,
        "crypto_ciphertext_part_bytes",
        enforce_step_limit,
        collector,
    );
    push_opt_diff(
        diffs,
        scope,
        "crypto_ciphertext_part_bytes",
        prev.crypto_ciphertext_part_bytes.as_ref(),
        next.crypto_ciphertext_part_bytes.as_ref(),
    );
    next
}

#[expect(
    clippy::too_many_lines,
    reason = "validates static executor concurrency against kernel and host-profile intersections"
)]
fn apply_and_validate_executor(
    scope: &str,
    prev: &ExecutorTier1Tunables,
    patch: &serde_json::Map<String, Value>,
    ctx: &ScopeValidationContext,
    enforce_step_limit: bool,
    diffs: &mut Vec<TuningFieldDiff>,
    collector: &mut IssueCollector,
) -> ExecutorTier1Tunables {
    const ALLOWED: &[&str] = &["object_concurrency", "read_concurrency"];
    let mut next = prev.clone();
    for (k, v) in patch {
        match k.as_str() {
            "object_concurrency" => match parse_opt_u16_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.object_concurrency = None,
                ParsedPatchValue::Set(val) => next.object_concurrency = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            "read_concurrency" => match parse_opt_u16_patch(scope, k, v, collector) {
                ParsedPatchValue::Reset => next.read_concurrency = None,
                ParsedPatchValue::Set(val) => next.read_concurrency = Some(val),
                ParsedPatchValue::Invalid => {}
            },
            other => reject_unknown_or_sealed(scope, other, ALLOWED, collector),
        }
    }

    if let Some(oc) = next.object_concurrency {
        if let Some(host) = ctx.host_profile_bounds {
            if let Err(issue) = intersect_executor_concurrency(
                scope,
                "object_concurrency",
                oc,
                TIER1_EXECUTOR_OBJECT_CONCURRENCY_MIN,
                TIER1_EXECUTOR_OBJECT_CONCURRENCY_MAX,
                host.object_concurrency_min,
                host.object_concurrency_max,
            ) {
                collector.push(*issue);
            }
        } else if !(TIER1_EXECUTOR_OBJECT_CONCURRENCY_MIN..=TIER1_EXECUTOR_OBJECT_CONCURRENCY_MAX)
            .contains(&oc)
        {
            collector.push(TuningValidationIssue {
                scope: scope.to_owned(),
                field_path: "object_concurrency".to_owned(),
                actual: oc.to_string(),
                allowed_min: Some(TIER1_EXECUTOR_OBJECT_CONCURRENCY_MIN.to_string()),
                allowed_max: Some(TIER1_EXECUTOR_OBJECT_CONCURRENCY_MAX.to_string()),
                constraint_source: ConstraintSource::KernelHard,
                fix_hint: format!(
                    "set object_concurrency within [{TIER1_EXECUTOR_OBJECT_CONCURRENCY_MIN}, {TIER1_EXECUTOR_OBJECT_CONCURRENCY_MAX}]"
                ),
            });
        }
    }

    if let Some(rc) = next.read_concurrency {
        if let Some(host) = ctx.host_profile_bounds {
            if let Err(issue) = intersect_executor_concurrency(
                scope,
                "read_concurrency",
                rc,
                TIER1_EXECUTOR_READ_CONCURRENCY_MIN,
                TIER1_EXECUTOR_READ_CONCURRENCY_MAX,
                host.read_concurrency_min,
                host.read_concurrency_max,
            ) {
                collector.push(*issue);
            }
        } else if !(TIER1_EXECUTOR_READ_CONCURRENCY_MIN..=TIER1_EXECUTOR_READ_CONCURRENCY_MAX)
            .contains(&rc)
        {
            collector.push(TuningValidationIssue {
                scope: scope.to_owned(),
                field_path: "read_concurrency".to_owned(),
                actual: rc.to_string(),
                allowed_min: Some(TIER1_EXECUTOR_READ_CONCURRENCY_MIN.to_string()),
                allowed_max: Some(TIER1_EXECUTOR_READ_CONCURRENCY_MAX.to_string()),
                constraint_source: ConstraintSource::KernelHard,
                fix_hint: format!(
                    "set read_concurrency within [{TIER1_EXECUTOR_READ_CONCURRENCY_MIN}, {TIER1_EXECUTOR_READ_CONCURRENCY_MAX}]"
                ),
            });
        }
    }

    check_step_ratio_u64(
        prev.object_concurrency.map(u64::from),
        next.object_concurrency.map(u64::from),
        Some(u64::from(TIER1_DEFAULT_EXECUTOR_OBJECT_CONCURRENCY)),
        scope,
        "object_concurrency",
        enforce_step_limit,
        collector,
    );
    check_step_ratio_u64(
        prev.read_concurrency.map(u64::from),
        next.read_concurrency.map(u64::from),
        Some(u64::from(TIER1_DEFAULT_EXECUTOR_READ_CONCURRENCY)),
        scope,
        "read_concurrency",
        enforce_step_limit,
        collector,
    );

    push_opt_diff(
        diffs,
        scope,
        "object_concurrency",
        prev.object_concurrency.as_ref(),
        next.object_concurrency.as_ref(),
    );
    push_opt_diff(
        diffs,
        scope,
        "read_concurrency",
        prev.read_concurrency.as_ref(),
        next.read_concurrency.as_ref(),
    );

    next
}

/// Computes a canonical SHA-256 hex digest over one parsed [`ParsedTier1Bundle`]
/// (excluding comments/formatting) for exact idempotency-key conflict detection.
#[must_use]
pub fn canonical_bundle_digest_hex(bundle: &ParsedTier1Bundle) -> String {
    let mut scopes_json = Vec::with_capacity(bundle.scopes.len());
    for s in &bundle.scopes {
        scopes_json.push(serde_json::json!({
            "scope_kind": s.scope_kind.as_str(),
            "scope_id": s.scope_id,
            "expected_revision": s.expected_revision,
            "patch": s.patch_fields,
        }));
    }
    let canonical = serde_json::json!({
        "apply_request_id": bundle.apply_request_id,
        "reason": bundle.reason,
        "evidence_ref": bundle.evidence_ref,
        "expected_freeze_epoch": bundle.expected_freeze_epoch,
        "scopes": scopes_json,
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"carrack-tier1-apply-request/v1\0");
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

/// Returns a JSON summary of all compiled-in Tier-1 kernel bounds and
/// `HARD_SEALED` exclusions for AI diagnostic views.
#[must_use]
pub fn tier1_kernel_bounds_descriptor() -> Value {
    serde_json::json!({
        "schema": TIER1_TUNING_BUNDLE_SCHEMA,
        "cooldown_ms": TIER1_AUTONOMOUS_COOLDOWN_MS,
        "max_step_ratio": "0.5x..=2.0x",
        "max_bundle_scopes": MAX_TIER1_BUNDLE_SCOPES,
        "dataset": {
            "ingest_target_bytes": [TIER1_INGEST_TARGET_BYTES_MIN, TIER1_INGEST_TARGET_BYTES_MAX],
            "ingest_max_members": [TIER1_INGEST_MAX_MEMBERS_MIN, TIER1_INGEST_MAX_MEMBERS_MAX],
            "compaction_min_pack_bytes": [TIER1_COMPACTION_MIN_PACK_BYTES_MIN, TIER1_COMPACTION_MIN_PACK_BYTES_MAX],
            "compaction_target_pack_bytes": [TIER1_COMPACTION_TARGET_PACK_BYTES_MIN, TIER1_COMPACTION_TARGET_PACK_BYTES_MAX],
            "compaction_max_members": [TIER1_COMPACTION_MAX_MEMBERS_MIN, TIER1_COMPACTION_MAX_MEMBERS_MAX],
            "cf_proxy_max_concurrent_shards": [TIER1_CF_PROXY_SHARDS_MIN, TIER1_CF_PROXY_SHARDS_MAX],
            "read_preference": "ordered unique subset of approved archive sinks ([] valid for 0-archive datasets)"
        },
        "sink": {
            "aliyun_part_bytes": [TIER1_ALIYUN_PART_BYTES_MIN, TIER1_ALIYUN_PART_BYTES_MAX, "1 MiB aligned"],
            "aliyun_part_stall_timeout_ms": [TIER1_ALIYUN_STALL_TIMEOUT_MS_MIN, TIER1_ALIYUN_STALL_TIMEOUT_MS_MAX],
            "gdrive_resumable_chunk_bytes": [TIER1_GDRIVE_CHUNK_BYTES_MIN, TIER1_GDRIVE_CHUNK_BYTES_MAX, "1 MiB aligned"],
            "retry_backoff_base_ms": [TIER1_RETRY_BACKOFF_BASE_MS_MIN, TIER1_RETRY_BACKOFF_BASE_MS_MAX],
            "retry_backoff_max_ms": [TIER1_RETRY_BACKOFF_MAX_MS_MIN, TIER1_RETRY_BACKOFF_MAX_MS_MAX]
        },
        "data_plane": {
            "crypto_ciphertext_part_bytes": [TIER1_CRYPTO_PART_BYTES_MIN, TIER1_GLOBAL_CRYPTO_PART_BYTES_MAX, "1 MiB aligned"],
            "scoped_streaming_profile": {
                "crypto_ciphertext_part_bytes": [TIER1_CRYPTO_STREAMING_PART_BYTES_MIN, TIER1_CRYPTO_PART_BYTES_MAX, "1 MiB aligned"],
                "global_override": false,
                "requires_budgeted_dataset_grant": true
            }
        },
        "executor_profile": {
            "object_concurrency": [TIER1_EXECUTOR_OBJECT_CONCURRENCY_MIN, TIER1_EXECUTOR_OBJECT_CONCURRENCY_MAX],
            "read_concurrency": [TIER1_EXECUTOR_READ_CONCURRENCY_MIN, TIER1_EXECUTOR_READ_CONCURRENCY_MAX]
        },
        "hard_sealed_fields": HARD_SEALED_FIELD_NAMES,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_multi_scope_jsonc_bundle_and_collects_all_errors() {
        let valid_jsonc = r#"{
            // AI tuning bundle after observing Aliyun 429 burst
            "schema": "carrack-tier1-tuning-apply/v1",
            "apply_request_id": "req-tune-001",
            "reason": "Increase Aliyun part size to 32 MiB and adjust stall timeout",
            "evidence_ref": "clio://v2-cf-rollups/2026-12-02T10:00Z",
            "expected_freeze_epoch": 0,
            "scopes": [
                {
                    "scope_kind": "sink",
                    "scope_id": "aliyun-main",
                    "expected_revision": 0,
                    "patch": {
                        "aliyun_part_bytes": 33554432,
                        "aliyun_part_stall_timeout_ms": 60000,
                        "retry_backoff_base_ms": 4000,
                        "retry_backoff_max_ms": 45000
                    }
                },
                {
                    "scope_kind": "data_plane",
                    "scope_id": "global",
                    "expected_revision": 0,
                    "patch": {
                        "crypto_ciphertext_part_bytes": 16777216
                    }
                }
            ]
        }"#;
        let parsed = parse_tier1_bundle_jsonc(valid_jsonc).expect("parse ok");
        let (mutations, report) = validate_tier1_bundle(
            &parsed,
            &BTreeMap::new(),
            1_700_000_000_000,
            true,
            true,
            true,
        )
        .expect("valid bundle");
        assert!(report.valid);
        assert_eq!(mutations.len(), 2);
        assert_eq!(report.diffs.len(), 5);
    }

    #[test]
    fn rejects_hard_sealed_and_out_of_bounds_together_all_or_nothing() {
        let bad_jsonc = r#"{
            "schema": "carrack-tier1-tuning-apply/v1",
            "apply_request_id": "req-bad-001",
            "reason": "Attempting forbidden hard_sealed and out-of-bounds edits",
            "scopes": [
                {
                    "scope_kind": "dataset",
                    "scope_id": "hl-main",
                    "expected_revision": 0,
                    "patch": {
                        "warm_cache_ttl_ms": 0,
                        "monthly_staging_budget_cents": 999999,
                        "ingest_target_bytes": 1024
                    }
                },
                {
                    "scope_kind": "sink",
                    "scope_id": "aliyun-main",
                    "expected_revision": 0,
                    "patch": {
                        "aliyun_part_bytes": 4194304,
                        "gdrive_resumable_chunk_bytes": 17039360
                    }
                }
            ]
        }"#;
        let parsed = parse_tier1_bundle_jsonc(bad_jsonc).expect("structure valid");
        let report = validate_tier1_bundle(
            &parsed,
            &BTreeMap::new(),
            1_700_000_000_000,
            true,
            true,
            true,
        )
        .unwrap_err();
        assert!(!report.valid);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "warm_cache_ttl_ms"
                    && i.constraint_source == ConstraintSource::HardSealed)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "monthly_staging_budget_cents"
                    && i.constraint_source == ConstraintSource::HardSealed)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "ingest_target_bytes"
                    && i.constraint_source == ConstraintSource::KernelHard)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "aliyun_part_bytes"
                    && i.constraint_source == ConstraintSource::KernelHard)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "gdrive_resumable_chunk_bytes"
                    && i.constraint_source == ConstraintSource::CrossField)
        );
    }

    #[test]
    fn enforces_step_limit_cooldown_and_empty_host_intersection() {
        let mut contexts = BTreeMap::new();
        contexts.insert(
            (Tier1ScopeKind::Sink, "aliyun-main".to_owned()),
            ScopeValidationContext {
                current: Some(Tier1ScopeConfig::Sink(SinkTier1Tunables {
                    aliyun_part_bytes: Some(16 * MIB),
                    ..Default::default()
                })),
                current_revision: 1,
                last_applied_at_ms: Some(1_000_000),
                ..Default::default()
            },
        );
        contexts.insert(
            (Tier1ScopeKind::ExecutorProfile, "tiny-vps".to_owned()),
            ScopeValidationContext {
                host_profile_bounds: Some(HostProfileBounds {
                    object_concurrency_min: 10, // > kernel max 8 -> empty intersection!
                    object_concurrency_max: 12,
                    read_concurrency_min: 1,
                    read_concurrency_max: 4,
                }),
                ..Default::default()
            },
        );
        let jsonc = r#"{
            "schema": "carrack-tier1-tuning-apply/v1",
            "apply_request_id": "req-step-001",
            "reason": "Jump 4x during cooldown and violate host intersection",
            "scopes": [
                {
                    "scope_kind": "sink",
                    "scope_id": "aliyun-main",
                    "expected_revision": 1,
                    "patch": { "aliyun_part_bytes": 67108864 }
                },
                {
                    "scope_kind": "executor_profile",
                    "scope_id": "tiny-vps",
                    "expected_revision": 0,
                    "patch": { "object_concurrency": 4 }
                }
            ]
        }"#;
        let parsed = parse_tier1_bundle_jsonc(jsonc).expect("parse ok");
        let report =
            validate_tier1_bundle(&parsed, &contexts, 1_060_000, true, true, true).unwrap_err();
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::StepLimit)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::Cooldown)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "object_concurrency"
                    && i.constraint_source == ConstraintSource::ContextBound)
        );
    }

    #[test]
    fn first_assignment_and_null_reset_obey_step_limit_against_effective_defaults() {
        // Aliyun default is 16 MiB: jumping straight to 64 MiB on rev=0 is 4x -> rejected!
        let jump_jsonc = r#"{
            "schema": "carrack-tier1-tuning-apply/v1",
            "apply_request_id": "req-first-4x",
            "reason": "First assignment jumping 4x over 16 MiB default",
            "scopes": [
                {
                    "scope_kind": "sink",
                    "scope_id": "aliyun-main",
                    "expected_revision": 0,
                    "patch": { "aliyun_part_bytes": 67108864 }
                }
            ]
        }"#;
        let parsed = parse_tier1_bundle_jsonc(jump_jsonc).expect("parse ok");
        let err = validate_tier1_bundle(
            &parsed,
            &BTreeMap::new(),
            1_700_000_000_000,
            true,
            false,
            true,
        )
        .unwrap_err();
        assert!(
            err.issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::StepLimit)
        );

        // Resetting 64 MiB -> null (effective 16 MiB) is 0.25x -> rejected!
        let mut contexts = BTreeMap::new();
        contexts.insert(
            (Tier1ScopeKind::Sink, "aliyun-main".to_owned()),
            ScopeValidationContext {
                current: Some(Tier1ScopeConfig::Sink(SinkTier1Tunables {
                    aliyun_part_bytes: Some(64 * MIB),
                    ..Default::default()
                })),
                current_revision: 2,
                ..Default::default()
            },
        );
        let reset_jsonc = r#"{
            "schema": "carrack-tier1-tuning-apply/v1",
            "apply_request_id": "req-reset-quarter",
            "reason": "Resetting 64 MiB directly back to 16 MiB default",
            "scopes": [
                {
                    "scope_kind": "sink",
                    "scope_id": "aliyun-main",
                    "expected_revision": 2,
                    "patch": { "aliyun_part_bytes": null }
                }
            ]
        }"#;
        let parsed_reset = parse_tier1_bundle_jsonc(reset_jsonc).expect("parse ok");
        let err2 = validate_tier1_bundle(
            &parsed_reset,
            &contexts,
            1_700_000_000_000,
            true,
            false,
            true,
        )
        .unwrap_err();
        assert!(
            err2.issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::StepLimit)
        );
    }

    #[test]
    fn envelope_error_still_surfaces_scope_hard_sealed_errors() {
        let bad = r#"{
            "schema": "carrack-tier1-tuning-apply/v1",
            "unexpected_top_key": 1,
            "apply_request_id": "req-combined-1",
            "reason": "Envelope error plus sealed field in scope",
            "scopes": [
                {
                    "scope_kind": "data_plane",
                    "scope_id": "global",
                    "expected_revision": 0,
                    "patch": { "CARRACK_V2_GC_EXTERNAL_ENABLED": 1 }
                }
            ]
        }"#;
        let report = parse_tier1_bundle_jsonc(bad).unwrap_err();
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "unexpected_top_key")
        );
        assert!(report.issues.iter().any(|i| {
            i.field_path == "CARRACK_V2_GC_EXTERNAL_ENABLED"
                && i.constraint_source == ConstraintSource::HardSealed
        }));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers R2 contract fixes for sealed families, reset bounds, account caps, and sink providers"
    )]
    fn r2_fixes_reset_bounds_account_caps_sink_provider_and_sealed_families() {
        let malformed = r#"{
            "schema": "carrack-tier1-tuning-apply/v1",
            "apply_request_id": "r2-sealed-1",
            "reason": "Missing expected_revision with sealed fields",
            "scopes": [
                {
                    "scope_kind": "dataset",
                    "scope_id": "ds-1",
                    "patch": {
                        "scrub": {},
                        "encryption_mode": "none",
                        "adaptive_mode": true
                    }
                }
            ]
        }"#;
        let err = parse_tier1_bundle_jsonc(malformed).unwrap_err();
        let hs_fields: BTreeSet<&str> = err
            .issues
            .iter()
            .filter(|i| i.constraint_source == ConstraintSource::HardSealed)
            .map(|i| i.field_path.as_str())
            .collect();
        assert!(hs_fields.contains("scrub"), "missing scrub: {hs_fields:?}");
        assert!(
            hs_fields.contains("encryption_mode"),
            "missing encryption_mode: {hs_fields:?}"
        );
        assert!(
            hs_fields.contains("adaptive_mode"),
            "missing adaptive_mode: {hs_fields:?}"
        );

        let reset_bundle = parse_tier1_bundle_jsonc(
            r#"{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "r2-reset-1",
                "reason": "Resetting ingest_max_members to out-of-kernel default",
                "scopes": [
                    {
                        "scope_kind": "dataset",
                        "scope_id": "ds-1",
                        "expected_revision": 1,
                        "patch": { "ingest_max_members": null }
                    }
                ]
            }"#,
        )
        .expect("parse reset");
        let mut ctxs = BTreeMap::new();
        let bounds = crate::dataset_policy::TunableEnvelopeBounds {
            ingest_max_flush_age_ms: crate::dataset_policy::TunableRangeU64 {
                min: 60_000,
                max: 300_000,
            },
            ingest_target_bytes: crate::dataset_policy::TunableRangeU64 {
                min: 16 * MIB,
                max: 128 * MIB,
            },
            ingest_max_members: crate::dataset_policy::TunableRangeU32 { min: 64, max: 4096 },
            compaction_min_pack_bytes: crate::dataset_policy::TunableRangeU64 {
                min: 16 * MIB,
                max: 128 * MIB,
            },
            compaction_target_pack_bytes: crate::dataset_policy::TunableRangeU64 {
                min: 16 * MIB,
                max: 128 * MIB,
            },
            compaction_max_flush_age_ms: crate::dataset_policy::TunableRangeU64 {
                min: 60_000,
                max: 300_000,
            },
            compaction_max_members: crate::dataset_policy::TunableRangeU32 { min: 64, max: 2048 },
            cf_proxy_max_concurrent_shards: crate::dataset_policy::TunableRangeU16 {
                min: 1,
                max: 8,
            },
            allowed_priority_classes: BTreeSet::new(),
            quota_weight: crate::dataset_policy::TunableRangeU16 { min: 1, max: 10 },
            warm_cache_ttl_ms: crate::dataset_policy::TunableRangeU64 { min: 0, max: 0 },
            max_staging_bytes: crate::dataset_policy::TunableRangeU64 { min: 0, max: 0 },
            scrub_inventory_cadence_days: crate::dataset_policy::TunableRangeU16 { min: 1, max: 7 },
            scrub_full_cycle_days: crate::dataset_policy::TunableRangeU16 { min: 1, max: 30 },
            monthly_staging_budget_cents: crate::dataset_policy::TunableRangeU64 { min: 0, max: 0 },
            monthly_transfer_budget_cents: crate::dataset_policy::TunableRangeU64 {
                min: 0,
                max: 0,
            },
        };
        ctxs.insert(
            (Tier1ScopeKind::Dataset, "ds-1".to_owned()),
            ScopeValidationContext {
                current: Some(Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
                    ingest_max_members: Some(2048),
                    ..Default::default()
                })),
                current_revision: 1,
                dataset_policy: Some(DatasetPolicyEnvelopeContext {
                    activation_seq: 1,
                    allowed_envelope_digest_hex: "aa".repeat(32),
                    bounds: bounds.clone(),
                    default_ingest_target_bytes: 32 * MIB,
                    default_ingest_max_members: 8192,
                    default_compaction_min_pack_bytes: 32 * MIB,
                    default_compaction_target_pack_bytes: 64 * MIB,
                    default_compaction_max_members: 512,
                    default_cf_proxy_shards: BTreeMap::from([("leg-cf".to_owned(), 2)]),
                }),
                ..Default::default()
            },
        );
        let reset_err =
            validate_tier1_bundle(&reset_bundle, &ctxs, 1_000_000, true, false, true).unwrap_err();
        assert!(
            reset_err
                .issues
                .iter()
                .any(|i| i.field_path == "ingest_max_members"
                    && i.constraint_source == ConstraintSource::ContextBound),
            "expected reset bound error, got: {:?}",
            reset_err.issues
        );

        let shard_bundle = parse_tier1_bundle_jsonc(
            r#"{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "r2-shard-1",
                "reason": "Exceeding target account cap on cf_proxy leg",
                "scopes": [
                    {
                        "scope_kind": "dataset",
                        "scope_id": "ds-1",
                        "expected_revision": 0,
                        "patch": { "cf_proxy_max_concurrent_shards": { "leg-cf": 4 } }
                    }
                ]
            }"#,
        )
        .expect("parse shard");
        let mut shard_ctxs = BTreeMap::new();
        shard_ctxs.insert(
            (Tier1ScopeKind::Dataset, "ds-1".to_owned()),
            ScopeValidationContext {
                approved_cf_proxy_legs: Some(BTreeSet::from(["leg-cf".to_owned()])),
                cf_proxy_leg_account_caps: Some(BTreeMap::from([("leg-cf".to_owned(), 2)])),
                dataset_policy: Some(DatasetPolicyEnvelopeContext {
                    activation_seq: 1,
                    allowed_envelope_digest_hex: "aa".repeat(32),
                    bounds,
                    default_ingest_target_bytes: 32 * MIB,
                    default_ingest_max_members: 512,
                    default_compaction_min_pack_bytes: 32 * MIB,
                    default_compaction_target_pack_bytes: 64 * MIB,
                    default_compaction_max_members: 512,
                    default_cf_proxy_shards: BTreeMap::from([("leg-cf".to_owned(), 2)]),
                }),
                ..Default::default()
            },
        );
        let shard_err =
            validate_tier1_bundle(&shard_bundle, &shard_ctxs, 1_000_000, true, false, true)
                .unwrap_err();
        assert!(
            shard_err
                .issues
                .iter()
                .any(|i| i.field_path == "cf_proxy_max_concurrent_shards.leg-cf"),
            "expected account cap error, got: {:?}",
            shard_err.issues
        );

        let cross_sink = parse_tier1_bundle_jsonc(
            r#"{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "r2-sink-1",
                "reason": "Cross-provider sink setting must fail",
                "scopes": [
                    {
                        "scope_kind": "sink",
                        "scope_id": "aliyun-1",
                        "expected_revision": 0,
                        "patch": { "gdrive_resumable_chunk_bytes": 33554432 }
                    }
                ]
            }"#,
        )
        .expect("parse cross sink");
        let mut sink_ctxs = BTreeMap::new();
        sink_ctxs.insert(
            (Tier1ScopeKind::Sink, "aliyun-1".to_owned()),
            ScopeValidationContext {
                sink_provider_kind: Some(Tier1SinkProviderKind::AliyunDrive),
                ..Default::default()
            },
        );
        assert!(
            validate_tier1_bundle(&cross_sink, &sink_ctxs, 1_000_000, true, false, true).is_err()
        );
    }

    #[test]
    fn untouched_operator_shard_override_allows_unrelated_dataset_tuning_while_patched_resets_fail_closed()
     {
        let mut prev_shards = BTreeMap::new();
        prev_shards.insert("leg-cf".to_owned(), 2_u16);
        let mut ctx = ScopeValidationContext {
            current: Some(Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
                cf_proxy_max_concurrent_shards: prev_shards,
                ..Default::default()
            })),
            current_revision: 1,
            approved_cf_proxy_legs: Some(BTreeSet::from(["leg-cf".to_owned()])),
            cf_proxy_leg_account_caps: Some(BTreeMap::new()),
            approved_archive_sinks: Some(BTreeSet::from(["sink-a".to_owned()])),
            ..Default::default()
        };
        let mut contexts = BTreeMap::new();
        contexts.insert((Tier1ScopeKind::Dataset, "ds-1".to_owned()), ctx.clone());

        // Changing unrelated read_preference MUST succeed and preserve the operator's shard override!
        let ok_bundle = parse_tier1_bundle_jsonc(
            r#"{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "r3-m7-ok",
                "reason": "Change read_preference without touching operator shard cap",
                "scopes": [{
                    "scope_kind": "dataset",
                    "scope_id": "ds-1",
                    "expected_revision": 1,
                    "patch": { "read_preference": ["sink-a"] }
                }]
            }"#,
        )
        .expect("parse ok");
        let (muts, _) = validate_tier1_bundle(&ok_bundle, &contexts, 10_000, true, false, true)
            .expect("unrelated change allowed");
        let Tier1ScopeConfig::Dataset(ref ds) = muts[0].new_config else {
            panic!("expected dataset");
        };
        assert_eq!(ds.cf_proxy_max_concurrent_shards.get("leg-cf"), Some(&2));
        assert_eq!(
            ds.read_preference.as_deref(),
            Some(&["sink-a".to_owned()][..])
        );

        // Explicit per-leg null reset on an absent leg MUST still enter validation and fail closed!
        ctx.current = None;
        ctx.current_revision = 0;
        contexts.insert((Tier1ScopeKind::Dataset, "ds-1".to_owned()), ctx);
        let null_absent_bundle = parse_tier1_bundle_jsonc(
            r#"{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "r3-m7-null",
                "reason": "Reset absent CfProxy leg without account cap",
                "scopes": [{
                    "scope_kind": "dataset",
                    "scope_id": "ds-1",
                    "expected_revision": 0,
                    "patch": { "cf_proxy_max_concurrent_shards": { "leg-cf": null } }
                }]
            }"#,
        )
        .expect("parse null");
        assert!(
            validate_tier1_bundle(&null_absent_bundle, &contexts, 10_000, true, false, true)
                .is_err()
        );
    }

    #[test]
    fn raw_jsonc_per_scope_16kib_cap_rejects_oversized_and_padded_scopes() {
        // R5-L1: A bundle < 32 KiB with a single scope entry > 16 KiB MUST fail at parse time!
        let mut big_legs = Vec::new();
        for i in 0..1_200 {
            big_legs.push(format!("\"leg-{i:04}\": null"));
        }
        let oversized_scope_bundle = format!(
            r#"{{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "r5-l1-oversized-scope",
                "reason": "Single scope patch exceeding 16 KiB input ceiling",
                "scopes": [{{
                    "scope_kind": "dataset",
                    "scope_id": "ds-1",
                    "expected_revision": 0,
                    "patch": {{ "cf_proxy_max_concurrent_shards": {{ {} }} }}
                }}]
            }}"#,
            big_legs.join(",")
        );
        assert!(oversized_scope_bundle.len() < jsonc::MAX_TUNING_BUNDLE_JSONC_BYTES);
        let err = parse_tier1_bundle_jsonc(&oversized_scope_bundle).unwrap_err();
        assert!(
            err.issues
                .iter()
                .any(|i| i.field_path == "patch" && i.fix_hint.contains("16384")),
            "expected 16 KiB per-scope parse rejection, got: {:?}",
            err.issues
        );

        // R6-L1: Even when compact JSON is tiny (<200 bytes), a single scope entry padded
        // beyond 16 KiB with comments/whitespace/escapes inside a <32 KiB bundle MUST fail!
        let padded_comment = "x".repeat(16_400);
        let padded_scope_bundle = format!(
            r#"{{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "r6-l1-padded-scope",
                "reason": "Raw JSONC scope entry over 16 KiB via comments and whitespace",
                "sc\u006fpes": [{{
                    /* {padded_comment} */
                    "scope_kind": "data_plane",
                    "scope_id": "global",
                    "expected_revision": 0,
                    "patch": {{ "crypto_ciphertext_part_bytes": 33554432 }}
                }}]
            }}"#
        );
        assert!(padded_scope_bundle.len() < jsonc::MAX_TUNING_BUNDLE_JSONC_BYTES);
        let pad_err = parse_tier1_bundle_jsonc(&padded_scope_bundle).unwrap_err();
        assert!(
            pad_err
                .issues
                .iter()
                .any(|i| i.field_path == "patch" && i.fix_hint.contains("16384")),
            "expected R6-L1 raw JSONC byte-span rejection, got: {:?}",
            pad_err.issues
        );

        // Multi-scope bundle where each scope is ~10 KiB (< 16 KiB) and total is ~21 KiB (< 32 KiB) succeeds.
        let pad_10k = " ".repeat(10_000);
        let two_scope_ok = format!(
            r#"{{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "r6-l1-two-ok",
                "reason": "Two scopes each under 16 KiB summing to 21 KiB under 32 KiB",
                "scopes": [
                    {{ {pad_10k} "scope_kind": "data_plane", "scope_id": "global", "expected_revision": 0, "patch": {{ "crypto_ciphertext_part_bytes": 33554432 }} }},
                    {{ {pad_10k} "scope_kind": "sink", "scope_id": "aliyun-1", "expected_revision": 0, "patch": {{ "aliyun_part_bytes": 33554432 }} }}
                ]
            }}"#
        );
        assert!(two_scope_ok.len() < jsonc::MAX_TUNING_BUNDLE_JSONC_BYTES);
        assert!(parse_tier1_bundle_jsonc(&two_scope_ok).is_ok());
    }
}
