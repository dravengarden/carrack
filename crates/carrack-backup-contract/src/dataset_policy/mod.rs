//! First-Class `Dataset` policy model, publish-time compiler, constraint-first
//! feasibility solver, exhaustive fail-closed change classifier, bounded
//! tunable envelopes, closed `RetrospectiveScope`, `TopologySpec`, and
//! `plan_envelope/v2` outer binding (Carrack Architecture V2 Revision 12, §4.3).
//!
//! Pure-Rust, zero-I/O, and `wasm32-unknown-unknown` portable.

mod bounds;
mod compile;
mod diff;
mod shadow;
mod shadow_capacity;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use bounds::{
    compile_retrospective_scope_digest, compile_topology_spec_digest,
    validate_applied_tunables_against_policy, validate_retrospective_scope,
    validate_topology_legs_against_specs,
};
pub use compile::{
    compile_effective_dataset_policy, compile_plan_envelope_v2, compile_preset_digest,
    compute_approved_destinations_digest, resolve_generation_placement,
};
pub use diff::{PolicyChangeClass, PolicyDiffReport, classify_effective_policy_diff};

pub use shadow::{
    CompiledShadowPolicy, SHADOW_POLICY_SCHEMA, ShadowArchiveIdentity, ShadowDatasetPolicySpec,
    ShadowDestination, ShadowPolicyMode, ShadowSourceIdentity, compile_shadow_dataset_policy,
};
pub use shadow_capacity::{
    SHADOW_CAPACITY_BYTES, SHADOW_MAX_GENERATION_OBJECTS, SHADOW_MAX_STORED_BYTES,
    shadow_generation_ceiling, shadow_shared_capacity_fits,
};

/// Schema identity for an immutable `DatasetPolicyPreset`.
pub const DATASET_POLICY_PRESET_SCHEMA: &str = "carrack-dataset-policy-preset/v1";
/// Schema identity for a declarative per-dataset `DatasetSpec`.
pub const DATASET_SPEC_SCHEMA: &str = "carrack-dataset-spec/v1";
/// Schema identity for a compiled immutable `EffectiveDatasetPolicy`.
pub const EFFECTIVE_DATASET_POLICY_SCHEMA: &str = "carrack-effective-dataset-policy/v1";
/// Schema identity for an immutable `TopologySpec` revision.
pub const TOPOLOGY_SPEC_SCHEMA: &str = "carrack-topology-spec/v1";
/// Schema identity for a closed `RetrospectiveScope` payload.
pub const RETROSPECTIVE_SCOPE_SCHEMA: &str = "carrack-retrospective-policy-scope/v1";
/// Schema identity for commit-confirmed routine scalar tuning state.
pub const APPLIED_TUNABLE_SCALARS_SCHEMA: &str = "carrack-dataset-tunables/v1";
/// Schema identity for an outer Phase 2a control-plane plan envelope compatible
/// with `transfer-binding/v1`.
pub const PLAN_ENVELOPE_V2_SCHEMA: &str = "carrack-plan-envelope/v2";

/// Hard ceiling on compiled `EffectiveDatasetPolicy` canonical JSON bytes.
pub const MAX_EFFECTIVE_POLICY_BYTES: usize = 64 * 1024;
/// Maximum inline `catalog_ids` bound to one dataset policy.
pub const MAX_CATALOG_IDS: usize = 32;
/// Maximum `required_sinks` or resolved `approved_sink_principals` per dataset.
pub const MAX_GATING_SINKS: usize = 8;
/// Maximum `async_mirrors` per dataset.
pub const MAX_ASYNC_MIRRORS: usize = 8;
/// Maximum `delivery_subscriptions` per dataset.
pub const MAX_DELIVERY_SUBSCRIPTIONS: usize = 16;
/// Maximum `topology_legs` per dataset.
pub const MAX_TOPOLOGY_LEGS: usize = 16;
/// Maximum explicit generation IDs in one `RetrospectiveScope`.
pub const MAX_RETROSPECTIVE_GENERATION_IDS: usize = 64;
/// Maximum allowed rolling full-inventory scrub cycle (days).
pub const MAX_SCRUB_CYCLE_DAYS: u16 = 30;
/// Maximum allowed metadata inventory interval (days).
pub const MAX_INVENTORY_CADENCE_DAYS: u16 = 7;
/// Maximum encoded pack ceiling (`1 GiB`, honoring Aliyun & `CARRENC1` framing).
pub const MAX_CARRENC1_ENCODED_PACK_BYTES: u64 = 1_073_741_824;
/// Minimum valid encoded pack ceiling (`2 MiB`, strictly exceeding `CARRENC1` framing overhead).
pub const MIN_CARRENC1_ENCODED_PACK_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum D1 JavaScript safe integer.
pub const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Validation, compilation, and feasibility errors for Dataset policies.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DatasetPolicyError {
    /// Schema identifier does not match the expected contract.
    #[error("invalid schema: expected {expected}, got {actual}")]
    InvalidSchema {
        /// Expected schema string.
        expected: &'static str,
        /// Supplied schema string.
        actual: String,
    },
    /// Identifier or bounded string failed strict validation.
    #[error("invalid field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Human-readable reason.
        reason: String,
    },
    /// Compiled policy exceeded cardinality or byte limits.
    #[error("policy bound exceeded for {field}: {actual} > {limit}")]
    BoundExceeded {
        /// Bounded collection or payload name.
        field: &'static str,
        /// Observed size.
        actual: usize,
        /// Maximum permitted size.
        limit: usize,
    },
    /// Pinned preset reference did not match the supplied preset object.
    #[error("pinned preset mismatch: {0}")]
    PresetMismatch(String),
    /// Placement or quorum constraints cannot be satisfied by the sink inventory.
    #[error("unsatisfiable placement or quorum policy: {0}")]
    UnsatisfiableQuorum(String),
    /// Internal canonical serialization error.
    #[error("canonical serialization error: {0}")]
    Serialization(String),
}

/// Explicit tri-state override for nullable policy fields so JSON callers can
/// unambiguously distinguish keeping an inherited value, clearing it to `None`,
/// or replacing it with a new value.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum NullableOverride<T> {
    /// Preserve the inherited preset value (default when omitted).
    #[default]
    Keep,
    /// Explicitly clear the inherited nullable field to `None`.
    Clear,
    /// Explicitly replace the field with `Some(value)`.
    Set {
        /// Replacement value.
        value: T,
    },
}

impl<T> NullableOverride<T> {
    /// Returns `true` iff this override is `Keep` (used by `skip_serializing_if`).
    #[must_use]
    pub const fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }
}

/// Inclusive bounded `u64` scalar range inside a `TunableEnvelopeBounds`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunableRangeU64 {
    /// Inclusive lower bound.
    pub min: u64,
    /// Inclusive upper bound (`>= min`).
    pub max: u64,
}

impl TunableRangeU64 {
    /// Creates an exact pinned range `[value, value]`.
    #[must_use]
    pub const fn exact(value: u64) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    /// Returns `true` iff `value` lies within `[self.min, self.max]`.
    #[must_use]
    pub const fn contains(self, value: u64) -> bool {
        value >= self.min && value <= self.max
    }
}

/// Inclusive bounded `u32` scalar range inside a `TunableEnvelopeBounds`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunableRangeU32 {
    /// Inclusive lower bound.
    pub min: u32,
    /// Inclusive upper bound (`>= min`).
    pub max: u32,
}

impl TunableRangeU32 {
    /// Creates an exact pinned range `[value, value]`.
    #[must_use]
    pub const fn exact(value: u32) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    /// Returns `true` iff `value` lies within `[self.min, self.max]`.
    #[must_use]
    pub const fn contains(self, value: u32) -> bool {
        value >= self.min && value <= self.max
    }
}

/// Inclusive bounded `u16` scalar range inside a `TunableEnvelopeBounds`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunableRangeU16 {
    /// Inclusive lower bound.
    pub min: u16,
    /// Inclusive upper bound (`>= min`).
    pub max: u16,
}

impl TunableRangeU16 {
    /// Creates an exact pinned range `[value, value]`.
    #[must_use]
    pub const fn exact(value: u16) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    /// Returns `true` iff `value` lies within `[self.min, self.max]`.
    #[must_use]
    pub const fn contains(self, value: u16) -> bool {
        value >= self.min && value <= self.max
    }
}

/// Explicit approved scalar tuning bounds hashed into `allowed_envelope_digest_hex`.
///
/// Routine scalar updates that stay inside `TunableEnvelopeBounds` preserve BOTH
/// `hard_policy_digest_hex` AND `allowed_envelope_digest_hex` verbatim across
/// commit-confirmed config updates and rollbacks.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunableEnvelopeBounds {
    /// Permitted range for `packing.ingest_flush.max_flush_age_ms`.
    pub ingest_max_flush_age_ms: TunableRangeU64,
    /// Permitted range for `packing.ingest_flush.target_ingest_bytes`.
    pub ingest_target_bytes: TunableRangeU64,
    /// Permitted range for `packing.ingest_flush.max_members`.
    pub ingest_max_members: TunableRangeU32,
    /// Permitted range for `packing.compaction_target.min_pack_bytes`.
    pub compaction_min_pack_bytes: TunableRangeU64,
    /// Permitted range for `packing.compaction_target.target_pack_bytes`.
    pub compaction_target_pack_bytes: TunableRangeU64,
    /// Permitted range for `packing.compaction_target.max_flush_age_ms`.
    pub compaction_max_flush_age_ms: TunableRangeU64,
    /// Permitted range for `packing.compaction_target.max_members`.
    pub compaction_max_members: TunableRangeU32,
    /// Permitted range for `CfProxy.max_concurrent_shards`.
    pub cf_proxy_max_concurrent_shards: TunableRangeU16,
    /// Permitted dispatch priority classes.
    pub allowed_priority_classes: BTreeSet<PriorityClass>,
    /// Permitted range for `scheduling.quota_share.weight`.
    pub quota_weight: TunableRangeU16,
    /// Permitted range for `retention.warm_cache_ttl_ms`.
    pub warm_cache_ttl_ms: TunableRangeU64,
    /// Permitted range for `retention.max_staging_bytes`.
    pub max_staging_bytes: TunableRangeU64,
    /// Permitted range for `scrub.inventory_cadence_days` (`1..=7`).
    pub scrub_inventory_cadence_days: TunableRangeU16,
    /// Permitted range for `scrub.full_scrub_cycle_days` (`1..=30`).
    pub scrub_full_cycle_days: TunableRangeU16,
    /// Permitted range for `slo_cost.cost_guardrails.monthly_staging_budget_cents`.
    pub monthly_staging_budget_cents: TunableRangeU64,
    /// Permitted range for `slo_cost.cost_guardrails.monthly_transfer_budget_cents`.
    pub monthly_transfer_budget_cents: TunableRangeU64,
}

/// Commit-confirmed routine scalar tuning document stored in
/// `dataset_tunable_configs` without growing `dataset_policy_activations`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedTunableScalars {
    /// Must equal [`APPLIED_TUNABLE_SCALARS_SCHEMA`].
    pub schema: String,
    /// Optional tuned ingest flush cadence within bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_flush: Option<IngestFlushPolicy>,
    /// Optional tuned `compaction_target.min_pack_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_min_pack_bytes: Option<u64>,
    /// Optional tuned `compaction_target.target_pack_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_target_pack_bytes: Option<u64>,
    /// Optional tuned `compaction_target.max_flush_age_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_max_flush_age_ms: Option<u64>,
    /// Optional tuned `compaction_target.max_members`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_max_members: Option<u32>,
    /// Optional per-`leg_id` tuned `CfProxy.max_concurrent_shards`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cf_proxy_max_concurrent_shards: BTreeMap<String, u16>,
    /// Optional tuned `priority_class` within `allowed_priority_classes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_class: Option<PriorityClass>,
    /// Optional tuned `quota_share.weight` within bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_weight: Option<u16>,
    /// Optional tuned `warm_cache_ttl_ms` within bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_cache_ttl_ms: Option<u64>,
    /// Optional tuned `max_staging_bytes` within bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_staging_bytes: Option<u64>,
    /// Optional tuned `read_preference` subset of approved archive sinks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_preference: Option<Vec<String>>,
    /// Optional tuned scrub cadence within bounds and global ceilings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub: Option<ScrubPolicy>,
    /// Optional tuned monthly staging budget cents within bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_staging_budget_cents: Option<u64>,
    /// Optional tuned monthly transfer budget cents within bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_transfer_budget_cents: Option<u64>,
}

/// Closed, bounded retrospective scope for explicit approval-gated policy changes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrospectiveScope {
    /// Must equal [`RETROSPECTIVE_SCOPE_SCHEMA`].
    pub schema: String,
    /// Optional inclusive lower generation bound (must be paired with `max_generation_number`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_generation_number: Option<u64>,
    /// Optional inclusive upper generation bound (must be paired with `min_generation_number`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_generation_number: Option<u64>,
    /// Optional explicit list of generation identifiers (`<= 64`, unique).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub explicit_generation_ids: Vec<String>,
    /// Optional inclusive upper bound on copy creation timestamp (`1..=MAX_D1_SAFE_INTEGER`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_copy_created_at_ms: Option<u64>,
}

/// Role of one endpoint inside an authoritative `TopologySpec`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyEndpointRole {
    /// Cloudflare R2 staging pool.
    StagingPool,
    /// External cloud `ArchiveSink` (e.g., Google Drive, Aliyun Drive, S3).
    CloudArchiveSink,
    /// Hawk local-independent `ArchiveSink` (e.g., local ZFS archive).
    LocalHawkArchive,
    /// Hawk local-independent `DeliverySink` (e.g., POSIX research tree).
    LocalHawkDelivery,
    /// External downstream `DeliverySink`.
    ExternalDelivery,
}

/// Endpoint descriptor inside an immutable `TopologySpec`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyEndpoint {
    /// Stable sink or staging pool identifier.
    pub endpoint_id: String,
    /// Authoritative endpoint role used to enforce R2-to-Hawk direct routing.
    pub role: TopologyEndpointRole,
    /// Failure domain identifier.
    pub failure_domain: String,
}

/// Measured transfer strategy entry inside an immutable `TopologySpec`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyTransferStrategy {
    /// Strategy profile reference (referenced by `TopologyLegPolicy::Direct`).
    pub strategy_ref: String,
    /// Whether this strategy strictly prohibits ambient proxies/relays.
    pub direct_only: bool,
    /// Maximum single-request payload or chunk size (bytes).
    pub max_chunk_bytes: u64,
}

/// Immutable authoritative `TopologySpec` revision persisted in
/// `policy_and_topology_revisions` (`record_kind = 'topology_spec'`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TopologySpec {
    /// Must equal [`TOPOLOGY_SPEC_SCHEMA`].
    pub schema: String,
    /// Stable topology specification identifier.
    pub spec_id: String,
    /// Monotonic revision (`>= 1`).
    pub spec_revision: u64,
    /// Authoritative endpoint roles for pools, archive sinks, and delivery sinks.
    pub endpoints: Vec<TopologyEndpoint>,
    /// Measured direct-transfer strategies approved by this topology revision.
    pub transfer_strategies: Vec<TopologyTransferStrategy>,
}

/// Data recoverability class setting mandatory safety floors (Dimension 1).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Replayability {
    /// Live capture that cannot be re-fetched if lost; highest safety floor.
    UnreplayableRealtime,
    /// Upstream external source that can be re-fetched if still retained.
    ReplayableUpstream,
    /// Deterministic derived output recomputable from pinned inputs and transform.
    DerivedRecomputable,
}

/// Primary ingestion pipeline mode (Dimension 1).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestMode {
    /// Edge recorder/collector stream flushing packs into R2 staging.
    StreamCollector,
    /// Incremental catalog-driven raw mirror transfer.
    CatalogMirror,
    /// Bounded batch/backfill import.
    BatchImport,
}

/// Supported physical pack wire format (Dimension 2 — unified on `CARRPKV2`).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackFormat {
    /// Raw un-recompressed `CARRPKV2` container (`carrack-raw-pack-footer/v2`).
    #[default]
    Carrpkv2,
    /// CARRPKV2 wire version 3 with explicit raw or zstd members.
    Carrpkv2MemberCodecs,
    /// CARRPKV2 wire version 4 with a frozen explicit version, stored-frame
    /// digests, and a larger logical-byte ceiling.
    Carrpkv2MemberCodecsV4,
}

/// Edge collector flush cadence bounds (`TUNABLE_ENVELOPE`, Dimension 2).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IngestFlushPolicy {
    /// Maximum age before flushing an open ingest pack (milliseconds).
    pub max_flush_age_ms: u64,
    /// Soft target ingest pack size in bytes.
    pub target_ingest_bytes: u64,
    /// Maximum member count per ingest pack (`<= 65_536`).
    pub max_members: u32,
}

/// Tiered compaction target sizing bounds (Dimension 2).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionTargetPolicy {
    /// Minimum compacted pack size before emitting early (`TUNABLE_ENVELOPE`).
    pub min_pack_bytes: u64,
    /// Soft target compacted pack size (`TUNABLE_ENVELOPE`).
    pub target_pack_bytes: u64,
    /// Hard dataset ceiling on encoded pack wire bytes (`HARD_SEALED`, `<= 1 GiB`).
    pub max_encoded_pack_bytes: u64,
    /// Maximum age before flushing a partial compacted pack (`TUNABLE_ENVELOPE`).
    pub max_flush_age_ms: u64,
    /// Maximum members per compacted pack (`<= 65_536`).
    pub max_members: u32,
}

/// Packing and compaction policy (Dimension 2).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackingPolicy {
    /// Physical pack container format and member codec policy.
    pub pack_format: PackFormat,
    /// Explicit v4 member zstd level (1 or 3). Absent in legacy policies so
    /// their canonical bytes and digests remain unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_zstd_level: Option<u8>,
    /// Explicit v4 logical file extent size (64 through 512 MiB). Absent in
    /// legacy policies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extent_bytes: Option<u64>,
    /// Whether `pack_compactor` merges ingest packs (`false` uses verified
    /// direct-ingest promotion tracked in Class B `ingest_copy_deletions`).
    pub compaction_enabled: bool,
    /// Edge ingest flush cadence bounds.
    pub ingest_flush: IngestFlushPolicy,
    /// Compaction sizing parameters.
    pub compaction_target: CompactionTargetPolicy,
}

/// Encryption policy (Dimension 3 — unified `CARRENC1` on ALL V2 `ArchiveSink`s).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionMode {
    /// Mandatory `CARRENC1` framed encryption on every `ArchiveSink` (cloud & local).
    #[default]
    Carrenc1Required,
}

/// Sink authority axis (Section 4 Axis 2).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkAuthorityClass {
    /// `ArchiveSink` emitting complete-generation `ReplicaProof`s for quorum.
    AuthoritativeBackup,
    /// `DeliverySink` strictly excluded from quorum and staging retirement.
    ConsumerOnly,
}

/// Sink transport class determining positive restore & health evidence (Dimension 8).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkTransportClass {
    /// Cloud-drive OAuth API (`gdrive`, `aliyun`): `api_clean_restore` + `local_dir_restore` + OAuth health.
    CloudApi,
    /// Protected local pack archive (`carrack-sink-local-archive`): `local_dir_restore` + mounted ZFS UUID probe.
    LocalArchive,
    /// S3/GCS/MinIO static or IAM archive: `api_clean_restore` + `local_dir_restore` + probe + expiry check.
    S3IamOrStatic,
}

/// Authoritative control-plane sink inventory record used at activation and placement freeze time.
#[expect(
    clippy::struct_excessive_bools,
    reason = "sink inventory captures four independent boolean capability and lifecycle facts"
)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SinkInventoryEntry {
    /// Stable logical sink identifier (e.g., `gdrive-main`, `aliyun-main`, `local-zfs-archive`).
    pub sink_id: String,
    /// Underlying provider account / ZFS pool identity.
    pub account_id: String,
    /// Canonical deduplicated physical destination identity (account + drive/bucket + root or ZFS pool UUID).
    pub physical_destination_key: String,
    /// Frozen endpoint or capability generation identifier.
    pub endpoint_generation: String,
    /// Immutable SHA-256 capability revision digest.
    pub capability_revision: String,
    /// Authority class (`AuthoritativeBackup` vs `ConsumerOnly`).
    pub authority_class: SinkAuthorityClass,
    /// Transport class governing restore and health verification.
    pub transport_class: SinkTransportClass,
    /// Failure domain identifier (e.g., `cloud:google`, `cloud:aliyun`, `local:hawk-zfs`).
    pub failure_domain: String,
    /// True iff this sink provides `verified_worm` or `local_independent` isolation.
    pub is_non_deletable_or_local: bool,
    /// True iff this sink relies on a managed third-party OAuth refresh issuer.
    pub uses_managed_third_party_issuer: bool,
    /// True iff the pinned `capability_revision` positively verified `CARRENC1` support.
    pub carrenc1_supported: bool,
    /// Maximum encoded object/pack bytes supported by this sink (`<= 1 GiB`).
    pub max_encoded_pack_bytes: u64,
    /// Whether this sink is currently active and eligible for admission.
    pub active: bool,
    /// Arbitrary `key=value` selector labels on this sink.
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

/// Concrete resolved sink principal frozen in `EffectiveDatasetPolicy` at
/// activation time so selector drift can never silently authorize new targets.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedSinkPrincipal {
    /// Logical sink identifier.
    pub sink_id: String,
    /// Bound provider account / ZFS pool identity.
    pub account_id: String,
    /// Canonical deduplicated physical destination identity.
    pub physical_destination_key: String,
    /// Bound endpoint generation.
    pub endpoint_generation: String,
    /// Bound physical root path (`datasets/<physical_root_slug>`).
    pub root_path: String,
    /// Bound capability revision SHA-256 hex.
    pub capability_revision: String,
    /// Bound transport class.
    pub transport_class: SinkTransportClass,
    /// Bound failure domain.
    pub failure_domain: String,
    /// Bound `verified_worm` or `local_independent` isolation status.
    pub is_non_deletable_or_local: bool,
    /// Bound managed third-party OAuth issuer status.
    pub uses_managed_third_party_issuer: bool,
    /// Bound encoded pack byte ceiling for this sink.
    pub max_encoded_pack_bytes: u64,
}

/// Optional candidate selector resolved at activation time into concrete
/// `approved_sink_principals[]`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateSelector {
    /// Required label key/value pairs (AND semantics).
    #[serde(default)]
    pub match_labels: BTreeMap<String, String>,
    /// Optional allowlist of transport classes.
    #[serde(default)]
    pub transport_classes: Vec<SinkTransportClass>,
    /// Explicit exclusions by `sink_id`.
    #[serde(default)]
    pub exclude_sinks: BTreeSet<String>,
}

/// Authorized discard mode when `min_authoritative_replicas == 0`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscardPolicyMode {
    /// Discard only after staging TTL expires (e.g., ephemeral scratch / staging-only).
    StagingTtlDiscard,
    /// Discard only after a verified `DeliverySink` acks the generation (`DerivedRecomputable`).
    DeliveryAckThenDiscard,
    /// Discard after either TTL expiry or verified delivery ack.
    DeliveryAckOrTtlDiscard,
}

/// Explicit zero-backup discard contract (valid ONLY when `min_authoritative_replicas == 0`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiscardPolicy {
    /// Authorized discard trigger mode.
    pub mode: DiscardPolicyMode,
    /// Mandatory recomputation manifest digest for `DerivedRecomputable` datasets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recompute_spec_digest_hex: Option<String>,
    /// Required downstream `DeliverySink` IDs whose acks authorize discard (when mode needs ack).
    #[serde(default)]
    pub required_delivery_ack_sinks: Vec<String>,
}

/// Mandatory recovery behavior for single-replica datasets (`min_authoritative_replicas == 1`).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SingleSinkBackupRepairMode {
    /// Anomaly triggers replay from a verified upstream source + mandatory `L3` alert.
    VerifiedUpstreamReplay,
    /// No peer exists after staging retires; anomaly triggers manual recovery + `L3` alert.
    UnavailableManualRecovery,
}

/// Mandatory single-sink recovery contract (`effective_min_replicas == 1`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SingleSinkRecoveryPolicy {
    /// Checkpoint anti-rollback anchor (e.g., `external_trusted_head` or `explicit_operator_selection`).
    pub checkpoint_anchor: String,
    /// Defined anomaly routing mode after staging retires.
    pub backup_repair_mode: SingleSinkBackupRepairMode,
    /// Required when `backup_repair_mode == VerifiedUpstreamReplay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_replay_source: Option<String>,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires &T"
)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Backup placement and quorum policy (Dimension 4).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupPlacementPolicy {
    /// Sinks that MUST ALL emit verified `ReplicaProof`s (AND semantics).
    #[serde(default)]
    pub required_sinks: Vec<String>,
    /// Optional selector resolved at activation into `approved_sink_principals[]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_selector: Option<CandidateSelector>,
    /// Minimum total distinct authoritative replicas (`0` requires `discard_policy`).
    pub min_authoritative_replicas: u8,
    /// Minimum distinct failure domains across counted replicas.
    pub min_distinct_failure_domains: u8,
    /// Minimum distinct non-deletable (`verified_worm`) or `local_independent` domains.
    pub min_non_deletable_or_local_domains: u8,
    /// Explicit opt-in for managed third-party OAuth refresh issuers (default `false`).
    #[serde(default)]
    pub allow_managed_third_party_issuer: bool,
    /// Explicit opt-in permitting Google Drive checksum + envelope-range lookup verification
    /// instead of full BYOB ciphertext read-back (default `false`, `HARD_SEALED`, `R11-M6`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub drive_checksum_plus_envelope_verify: bool,
    /// Required iff `min_authoritative_replicas == 0`; forbidden when `>= 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discard_policy: Option<DiscardPolicy>,
    /// Required iff effective minimum replica count `== 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_sink_recovery: Option<SingleSinkRecoveryPolicy>,
    /// Best-effort secondary mirrors (disjoint from gating sinks; never gate retirement).
    #[serde(default)]
    pub async_mirrors: Vec<String>,
    /// Preferred region-aware restore read ordering (non-safety routing hint).
    #[serde(default)]
    pub read_preference: Vec<String>,
}

/// Transfer direction for a topology leg.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LegDirection {
    /// Staging or source to sink upload.
    Upload,
    /// Sink or staging download / restore.
    Download,
    /// Bidirectional leg.
    Bidirectional,
}

/// Mode-specific topology leg configuration (Dimension 5).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum TopologyLegPolicy {
    /// Direct network transport requiring a measured static `TransferStrategy` profile.
    Direct {
        /// Stable leg identifier within the dataset.
        leg_id: String,
        /// Source staging pool or logical endpoint.
        source_pool: String,
        /// Target sink or executor destination.
        target_sink: String,
        /// Transfer direction.
        direction: LegDirection,
        /// Immutable `TopologySpec` revision digest.
        topology_revision_digest_hex: String,
        /// Measured direct-path `TransferStrategy` profile reference.
        transfer_strategy_ref: String,
        /// Whether ambient proxies/relays are strictly forbidden (`true` required for `R2 -> Hawk`).
        direct_only: bool,
    },
    /// Cloudflare Durable Object / Worker streaming proxy (ONLY `R2 -> external cloud ArchiveSink` uploads!).
    CfProxy {
        /// Stable leg identifier within the dataset.
        leg_id: String,
        /// Source R2 staging pool.
        source_pool: String,
        /// Target external cloud `ArchiveSink`.
        target_sink: String,
        /// Transfer direction (strictly `Upload`).
        direction: LegDirection,
        /// Immutable `TopologySpec` revision digest.
        topology_revision_digest_hex: String,
        /// Ciphertext-aligned upload chunk granularity (multiple of 256 KiB).
        chunk_alignment_bytes: u64,
        /// Maximum concurrent streaming shards (`TUNABLE_ENVELOPE`).
        max_concurrent_shards: u16,
    },
    /// Host-local archive/filesystem path (NO HTTP transfer strategy!).
    LocalOnly {
        /// Stable leg identifier within the dataset.
        leg_id: String,
        /// Target local archive or delivery sink.
        target_sink: String,
        /// Immutable `TopologySpec` revision digest.
        topology_revision_digest_hex: String,
        /// Require mounted filesystem/ZFS pool UUID identity verification.
        verify_volume_uuid: bool,
    },
}

impl TopologyLegPolicy {
    /// Returns the stable `leg_id` for keyed merges and validation.
    #[must_use]
    pub fn leg_id(&self) -> &str {
        match self {
            Self::Direct { leg_id, .. }
            | Self::CfProxy { leg_id, .. }
            | Self::LocalOnly { leg_id, .. } => leg_id,
        }
    }

    /// Returns the `topology_revision_digest_hex` referenced by this leg.
    #[must_use]
    pub fn topology_revision_digest_hex(&self) -> &str {
        match self {
            Self::Direct {
                topology_revision_digest_hex,
                ..
            }
            | Self::CfProxy {
                topology_revision_digest_hex,
                ..
            }
            | Self::LocalOnly {
                topology_revision_digest_hex,
                ..
            } => topology_revision_digest_hex,
        }
    }
}

/// Dispatch ordering priority for unreserved work (Dimension 5 — never reclaims
/// unsettled quota reservations).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityClass {
    /// Highest dispatch priority for live unreplayable streams.
    CriticalRealtime,
    /// Standard operational datasets.
    Normal,
    /// Discretionary historical backfill.
    BackgroundBackfill,
}

/// Per-dataset quota share nested strictly inside sink `AccountSafetyPolicy` (Dimension 5).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaSharePolicy {
    /// Relative dispatch scheduling weight (`1..=1000`).
    pub weight: u16,
    /// Optional stricter daily file-create cap (cannot exceed sink ceiling).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_daily_file_creates: Option<u32>,
    /// Optional stricter daily upload bytes cap (cannot exceed sink ceiling).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_daily_upload_bytes: Option<u64>,
}

/// Topology, scheduling, and quota share configuration (Dimension 5).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulingPolicy {
    /// Mode-specific topology legs (`<= 16`).
    pub topology_legs: Vec<TopologyLegPolicy>,
    /// Executor pool identifier or selector for worker dispatch.
    pub executor_pool_id: String,
    /// Unreserved dispatch ordering class.
    pub priority_class: PriorityClass,
    /// Per-dataset quota weights and sub-caps.
    pub quota_share: QuotaSharePolicy,
}

/// Overflow behavior when a `DeliverySink` consumer lease hits age or byte caps (Dimension 6).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerLeaseOverflowPolicy {
    /// Drop the staging lease and fall back to reading from an authoritative `ArchiveSink`
    /// (valid ONLY when `min_authoritative_replicas >= 1`).
    DropLeaseFallbackToBackup,
    /// Drop the staging lease and recompute from pinned inputs (for `DerivedRecomputable`).
    DropLeaseRecomputeFromInputs,
}

/// Bounded copy-level consumer lease configuration (Dimension 6 — `HARD_SEALED` caps).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerLeasePolicy {
    /// Hard maximum hold age per copy lease (milliseconds, `<= 7d`).
    pub max_hold_age_ms: u64,
    /// Hard maximum aggregate held bytes across this subscription.
    pub max_hold_bytes: u64,
    /// Behavior when age or byte caps are exceeded.
    pub overflow_policy: ConsumerLeaseOverflowPolicy,
}

/// One downstream `DeliverySink` subscription (Dimension 6 — strictly `consumer_only`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliverySubscriptionPolicy {
    /// Target `DeliverySink` identifier (e.g., `carrack-sink-posix-fs`, `ClickHouse`).
    pub delivery_sink_id: String,
    /// Must always be `ConsumerOnly` (`DeliverySink`s NEVER count toward quorum).
    pub authority_class: SinkAuthorityClass,
    /// Requires sink-persisted `(subscription_generation, batch_idempotency_key)` acks.
    pub require_sink_idempotency_ack: bool,
    /// Bounded copy-level consumer lease parameters.
    pub consumer_lease: ConsumerLeasePolicy,
}

/// Archive presentation lifecycle (Dimension 7 — physical archive GC is deferred/forbidden!).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArchiveLifecycleMode {
    /// Retain permanently in default listings and checkpoints.
    #[default]
    Permanent,
    /// Hide older generations from default presentation after `ttl_ms` while
    /// NEVER deleting physical archive objects or breaking signed-checkpoint recovery.
    LogicalExpiryOnly {
        /// Presentation TTL in milliseconds (`> 0`).
        ttl_ms: u64,
    },
}

/// Staging retention and archive presentation lifecycle (Dimension 7).
///
/// `retention_owner` is intentionally ABSENT because it is strictly read-only
/// from canonical `dataset_retention_owners` (never writable via policy publish).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StagingRetentionPolicy {
    /// Minimum safety delay after `last_prerequisite_accepted_at_ms` before deletion.
    pub safety_delay_ms: u64,
    /// Optional warm R2 cache duration (`TUNABLE_ENVELOPE`, evictable early under pressure).
    pub warm_cache_ttl_ms: u64,
    /// Soft staging byte budget triggering warm eviction or discretionary backpressure.
    pub max_staging_bytes: u64,
    /// Presentation-only archive lifecycle (no physical archive GC).
    pub archive_lifecycle: ArchiveLifecycleMode,
    /// Explicit dataset-level deletion protection flag (`HARD_SEALED`).
    pub deletion_protection: bool,
}

/// Mandatory integrity scrub schedule (Dimension 8 — covers cloud + local ZFS + checkpoints).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScrubPolicy {
    /// Weekly or faster metadata inventory cadence (`1..=7` days).
    pub inventory_cadence_days: u16,
    /// Rolling full-inventory Range-decryption scrub cycle (`1..=30` days;
    /// covers packs, blobs, VFS indexes, signed checkpoints, and commit attestations).
    pub full_scrub_cycle_days: u16,
}

/// Configurable lag/freshness alert tier (Dimension 9 — NEVER suppresses `L3` integrity paging!).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessAlertTier {
    /// Page immediately on freshness/RPO lag breach.
    L3Page,
    /// Record in UI/CLI and periodic digest.
    L2Digest,
    /// Log only.
    L1Log,
}

/// Dataset freshness / RPO lag SLO thresholds (Dimension 9).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FreshnessSloPolicy {
    /// Maximum acceptable ingest lag in milliseconds.
    pub max_ingest_lag_ms: u64,
    /// Maximum acceptable backup quorum RPO lag in milliseconds.
    pub max_backup_rpo_lag_ms: u64,
    /// Maximum acceptable downstream consumer lag in milliseconds.
    pub max_consumer_lag_ms: u64,
}

/// Over-budget action (Dimension 9 — never pauses `unreplayable_realtime` capture).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CostOverBudgetAction {
    /// Emit budget alert only.
    AlertOnly,
    /// Throttle only discretionary work (`background_backfill`, `async_mirrors`, warm cache).
    ThrottleDiscretionary,
}

/// Monthly budget guardrail thresholds (Dimension 9).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CostGuardrailsPolicy {
    /// Monthly R2 staging budget alert threshold (USD cents).
    pub monthly_staging_budget_cents: u64,
    /// Monthly Durable Object / egress budget alert threshold (USD cents).
    pub monthly_transfer_budget_cents: u64,
    /// Action taken when budget threshold is exceeded.
    pub over_budget_action: CostOverBudgetAction,
}

/// SLO, freshness alerting, and cost guardrails (Dimension 9).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SloCostPolicy {
    /// Freshness/lag alert tier (integrity failures ALWAYS page `L3`).
    pub freshness_alert_tier: FreshnessAlertTier,
    /// Freshness and RPO lag SLOs.
    pub freshness_slo: FreshnessSloPolicy,
    /// Monthly budget guardrails.
    pub cost_guardrails: CostGuardrailsPolicy,
}

/// Complete reusable policy template inside a `DatasetPolicyPreset`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetPolicyTemplate {
    /// Data recoverability class (Dimension 1).
    pub replayability: Replayability,
    /// Primary ingestion pipeline mode (Dimension 1).
    pub ingest_mode: IngestMode,
    /// Signed provider `LayoutSpec` reference owning `standalone_threshold_bytes` (Dimension 1).
    pub layout_spec_ref: String,
    /// Packing & compaction profile (Dimension 2).
    pub packing: PackingPolicy,
    /// Encryption mode (Dimension 3 — strictly `carrenc1_required`).
    pub encryption_mode: EncryptionMode,
    /// Backup placement & quorum / discard rules (Dimension 4).
    pub backup: BackupPlacementPolicy,
    /// Mode-specific topology legs, scheduling & quota share (Dimension 5).
    pub scheduling: SchedulingPolicy,
    /// Downstream `consumer_only` delivery subscriptions (Dimension 6).
    #[serde(default)]
    pub delivery_subscriptions: Vec<DeliverySubscriptionPolicy>,
    /// Staging retention & presentation-only archive lifecycle (Dimension 7).
    pub retention: StagingRetentionPolicy,
    /// Mandatory rolling integrity scrub floor (Dimension 8).
    pub scrub: ScrubPolicy,
    /// Freshness SLO, lag alerting, and cost guardrails (Dimension 9).
    pub slo_cost: SloCostPolicy,
    /// Optional explicit bounded tuning envelope (`None` = exact-locked `[v, v]` bounds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunable_bounds: Option<TunableEnvelopeBounds>,
}

/// Immutable versioned preset template published to `policy_and_topology_revisions`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetPolicyPreset {
    /// Must equal [`DATASET_POLICY_PRESET_SCHEMA`].
    pub schema: String,
    /// Stable preset identifier (e.g., `gold-unreplayable`).
    pub preset_id: String,
    /// Monotonic preset revision (`>= 1`).
    pub preset_revision: u64,
    /// Complete default policy template.
    pub template: DatasetPolicyTemplate,
}

/// Exact immutable preset reference pinned by a `DatasetSpec`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedPresetRef {
    /// Referenced preset identifier.
    pub preset_id: String,
    /// Exact pinned preset revision (`>= 1`).
    pub preset_revision: u64,
    /// Expected canonical SHA-256 digest of the pinned preset revision.
    pub preset_digest_hex: String,
}

/// Deterministic per-dataset overrides merged onto a pinned `DatasetPolicyPreset`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetPolicyOverrides {
    /// Override `replayability`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayability: Option<Replayability>,
    /// Override `ingest_mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_mode: Option<IngestMode>,
    /// Override `layout_spec_ref`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout_spec_ref: Option<String>,
    /// Override entire `packing` policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packing: Option<PackingPolicy>,
    /// Explicit full-list replacement of `backup.required_sinks`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_sinks: Option<Vec<String>>,
    /// Tri-state override for `backup.candidate_selector` (`Keep` / `Clear` / `Set`).
    #[serde(default, skip_serializing_if = "NullableOverride::is_keep")]
    pub candidate_selector: NullableOverride<CandidateSelector>,
    /// Override `backup.min_authoritative_replicas`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_authoritative_replicas: Option<u8>,
    /// Override `backup.min_distinct_failure_domains`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_distinct_failure_domains: Option<u8>,
    /// Override `backup.min_non_deletable_or_local_domains`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_non_deletable_or_local_domains: Option<u8>,
    /// Override `backup.allow_managed_third_party_issuer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_managed_third_party_issuer: Option<bool>,
    /// Override `backup.drive_checksum_plus_envelope_verify` (`R11-M6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_checksum_plus_envelope_verify: Option<bool>,
    /// Tri-state override for `backup.discard_policy` (`Keep` / `Clear` / `Set`).
    #[serde(default, skip_serializing_if = "NullableOverride::is_keep")]
    pub discard_policy: NullableOverride<DiscardPolicy>,
    /// Tri-state override for `backup.single_sink_recovery` (`Keep` / `Clear` / `Set`).
    #[serde(default, skip_serializing_if = "NullableOverride::is_keep")]
    pub single_sink_recovery: NullableOverride<SingleSinkRecoveryPolicy>,
    /// Explicit full-list replacement of `backup.async_mirrors`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub async_mirrors: Option<Vec<String>>,
    /// Explicit full-list replacement of `backup.read_preference`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_preference: Option<Vec<String>>,
    /// Keyed upserts into `scheduling.topology_legs` (matched by `leg_id`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topology_legs_upsert: Vec<TopologyLegPolicy>,
    /// Keyed removals from `scheduling.topology_legs` (by `leg_id`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topology_legs_remove: Vec<String>,
    /// Override `scheduling.executor_pool_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor_pool_id: Option<String>,
    /// Override `scheduling.priority_class`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_class: Option<PriorityClass>,
    /// Override `scheduling.quota_share`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_share: Option<QuotaSharePolicy>,
    /// Keyed upserts into `delivery_subscriptions` (matched by `delivery_sink_id`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivery_subscriptions_upsert: Vec<DeliverySubscriptionPolicy>,
    /// Keyed removals from `delivery_subscriptions` (by `delivery_sink_id`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivery_subscriptions_remove: Vec<String>,
    /// Override `retention` policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<StagingRetentionPolicy>,
    /// Override `scrub` policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub: Option<ScrubPolicy>,
    /// Override `slo_cost` policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slo_cost: Option<SloCostPolicy>,
    /// Tri-state override for `tunable_bounds` (`Keep` / `Clear` / `Set`).
    #[serde(default, skip_serializing_if = "NullableOverride::is_keep")]
    pub tunable_bounds: NullableOverride<TunableEnvelopeBounds>,
}

/// Declarative per-dataset specification pinning one preset revision + overrides.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetSpec {
    /// Must equal [`DATASET_SPEC_SCHEMA`].
    pub schema: String,
    /// Canonical top-level logical dataset identifier (`<= 128` ASCII bytes).
    pub dataset_id: String,
    /// Exclusive 1:1 cryptographic `archive_id` (`<= 128` UTF-8 bytes; defaults to `dataset_id`).
    pub archive_id: String,
    /// Exclusive single-segment ASCII physical root slug (`^[a-z0-9][a-z0-9._-]{0,62}$`).
    pub physical_root_slug: String,
    /// Participating catalog IDs owned by this dataset (1:N preserved; `<= 32`).
    #[serde(default)]
    pub catalog_ids: Vec<String>,
    /// Exact pinned `DatasetPolicyPreset` reference.
    pub pinned_preset: PinnedPresetRef,
    /// Explicit per-dataset overrides.
    #[serde(default)]
    pub overrides: DatasetPolicyOverrides,
}

/// Materialized, self-contained, immutable `EffectiveDatasetPolicy` stored in
/// `policy_and_topology_revisions` and deduplicated by `policy_content_digest_hex`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveDatasetPolicy {
    /// Must equal [`EFFECTIVE_DATASET_POLICY_SCHEMA`].
    pub schema: String,
    /// Canonical dataset identifier.
    pub dataset_id: String,
    /// Exclusive cryptographic `archive_id`.
    pub archive_id: String,
    /// Exclusive single-segment ASCII physical root slug.
    pub physical_root_slug: String,
    /// Sorted participating catalog IDs (`<= 32`).
    pub catalog_ids: Vec<String>,
    /// Provenance reference to the immutable preset revision compiled from.
    pub source_preset_ref: PinnedPresetRef,
    /// Canonical SHA-256 digest of the applied `DatasetPolicyOverrides`.
    pub override_digest_hex: String,
    /// Complete materialized policy across all 9 dimensions.
    pub policy: DatasetPolicyTemplate,
    /// Resolved bounded tunable envelope hashed into `allowed_envelope_digest_hex`.
    pub resolved_tunable_bounds: TunableEnvelopeBounds,
    /// Concrete resolved approved gating `ArchiveSink` principals frozen at activation.
    pub approved_sink_principals: Vec<ApprovedSinkPrincipal>,
    /// Frozen placement subset chosen by the constraint-first solver (`<= 8`).
    pub selected_placement_sinks: Vec<String>,
    /// Effective encoded pack ceiling derived strictly from `selected_placement_sinks`
    /// (NEVER from unselected candidates or `async_mirrors`).
    pub effective_max_encoded_pack_bytes: u64,
    /// Digest over all `HARD_SEALED` fields (identity, placement, quorum, encryption, delays, caps).
    pub hard_policy_digest_hex: String,
    /// Digest strictly over `resolved_tunable_bounds` (invariant across routine in-envelope tuning).
    pub allowed_envelope_digest_hex: String,
    /// Content-addressed deduplication digest over the complete effective policy.
    pub policy_content_digest_hex: String,
}

/// Outer Phase 2a control-plane plan envelope binding a `transfer-binding/v1`
/// digest to one exact monotonic `(dataset_id, activation_seq)` and policy digests.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanEnvelopeV2 {
    /// Must equal [`PLAN_ENVELOPE_V2_SCHEMA`].
    pub schema: String,
    /// Bound dataset identifier.
    pub dataset_id: String,
    /// Bound monotonic activation sequence (`>= 1`).
    pub activation_seq: u64,
    /// Bound `HARD_SEALED` policy digest.
    pub hard_policy_digest_hex: String,
    /// Bound `TUNABLE_ENVELOPE` bounds digest.
    pub allowed_envelope_digest_hex: String,
    /// Embedded inner transfer binding schema (e.g., `carrack-transfer-binding/v1`).
    pub transfer_binding_schema: String,
    /// Embedded inner transfer binding SHA-256 digest.
    pub transfer_binding_digest_hex: String,
    /// Canonical SHA-256 digest of this outer envelope.
    pub envelope_digest_hex: String,
}
