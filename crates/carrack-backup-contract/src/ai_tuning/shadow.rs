//! Closed Wave 2 shadow tuning wire and validation. Shadow configs persist as
//! flat scalar objects so the isolated D1 scalar guard can inspect every field.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use super::{
    ConstraintSource, DatasetPolicyEnvelopeContext, DatasetTier1Tunables, IssueCollector,
    ScopeValidationContext, SinkTier1Tunables, Tier1SinkProviderKind, TuningValidationIssue,
    TuningValidationReport, apply_and_validate_dataset, apply_and_validate_sink, jsonc,
    redacted_hard_sealed_actual, reject_unknown_or_sealed, valid_printable_ascii, valid_scope_id,
};
use crate::dataset_policy::{CompiledShadowPolicy, MAX_D1_SAFE_INTEGER, TopologyLegPolicy};

/// Minimum qualifying observation window and scope apply cooldown.
pub const SHADOW_TUNING_WEEK_MS: u64 = 7 * 86_400_000;
/// Maximum size of a single shadow tuning request or config.
pub const MAX_SHADOW_TUNING_BYTES: usize = jsonc::MAX_TUNING_SCOPE_JSON_BYTES;

/// Scope kinds distinct from the legacy Tier-1 dataset and sink scopes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowTuningKind {
    /// Enrolled shadow dataset only.
    ShadowDataset,
    /// Sink proven exclusive to a single shadow enrollment.
    DedicatedSink,
}

impl ShadowTuningKind {
    /// Canonical D1 scope kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ShadowDataset => "shadow_dataset",
            Self::DedicatedSink => "dedicated_sink",
        }
    }

    const fn fields(self) -> &'static [&'static str] {
        match self {
            Self::ShadowDataset => &[
                "ingest_target_bytes",
                "ingest_max_members",
                "compaction_min_pack_bytes",
                "compaction_target_pack_bytes",
                "compaction_max_members",
                "cf_proxy_max_concurrent_shards",
            ],
            Self::DedicatedSink => &["retry_backoff_base_ms", "retry_backoff_max_ms"],
        }
    }
}

/// Exact scope identity. The enrollment, activation and envelope are pinned
/// independently of the requested revision or the caller's bearer identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTuningTarget {
    /// Isolated scope kind.
    pub scope_kind: ShadowTuningKind,
    /// Actual dataset ID or sink ID.
    pub scope_id: String,
    /// Shadow enrollment ID.
    pub enrollment_id: String,
    /// Current activation sequence.
    pub activation_seq: u64,
    /// SHA-256 of the activation's frozen envelope.
    pub allowed_envelope_digest_hex: String,
}

impl ShadowTuningTarget {
    /// Check identifier shape and D1-safe sequence bounds.
    #[must_use]
    pub fn valid(&self) -> bool {
        valid_scope_id(&self.scope_id)
            && !self.enrollment_id.is_empty()
            && self.enrollment_id.len() <= 128
            && !matches!(self.enrollment_id.as_str(), "." | "..")
            && self
                .enrollment_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
            && (1..=MAX_D1_SAFE_INTEGER).contains(&self.activation_seq)
            && valid_digest(&self.allowed_envelope_digest_hex)
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Closed HTTP actions (all use POST with a bounded, exact scope body).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShadowTuningAction {
    /// Read the active and LKG snapshots and the independent freeze epoch.
    Status,
    /// Validate a proposed candidate and select its reference observation.
    Preview,
    /// Start a scoped candidate trial.
    Apply,
    /// Promote a measured improvement to LKG.
    Promote,
    /// Restore the current LKG snapshot.
    Rollback,
    /// Stop new candidate applies and promotions.
    Freeze,
    /// Resume candidate applies and promotions.
    Unfreeze,
}

impl ShadowTuningAction {
    /// Canonical action label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Preview => "preview",
            Self::Apply => "apply",
            Self::Promote => "promote",
            Self::Rollback => "rollback",
            Self::Freeze => "freeze",
            Self::Unfreeze => "unfreeze",
        }
    }

    /// Exact authenticated Control endpoint.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Status => "/api/v1/v2-cf-data-plane/shadow-tuning:status",
            Self::Preview => "/api/v1/v2-cf-data-plane/shadow-tuning:preview",
            Self::Apply => "/api/v1/v2-cf-data-plane/shadow-tuning:apply",
            Self::Promote => "/api/v1/v2-cf-data-plane/shadow-tuning:promote",
            Self::Rollback => "/api/v1/v2-cf-data-plane/shadow-tuning:rollback",
            Self::Freeze => "/api/v1/v2-cf-data-plane/shadow-tuning:freeze",
            Self::Unfreeze => "/api/v1/v2-cf-data-plane/shadow-tuning:unfreeze",
        }
    }

    /// Parse only the exact shadow endpoint.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        [
            Self::Status,
            Self::Preview,
            Self::Apply,
            Self::Promote,
            Self::Rollback,
            Self::Freeze,
            Self::Unfreeze,
        ]
        .into_iter()
        .find(|action| action.path() == path)
    }
}

/// Exact preview or revision CAS mutation. Evidence is selected by Control
/// from attributed D1 rollups. This wire has no bytes, metrics or evidence override.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTuningChange {
    /// Exact live scope binding.
    pub target: ShadowTuningTarget,
    /// Stable idempotency key for this operation.
    pub operation_id: String,
    /// Expected scope revision (0 for the initial configuration).
    pub expected_revision: u64,
    /// Expected epoch of the independent shadow freeze.
    pub expected_freeze_epoch: u64,
    /// Secret-free audit reason.
    pub reason: String,
    /// Candidate fields. Omit for promotion or rollback.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub patch: Map<String, Value>,
}

/// Operation ID prefix reserved for Control's automatic rollbacks.
pub const SHADOW_AUTO_OPERATION_PREFIX: &str = "shadow-auto-";

impl ShadowTuningChange {
    /// Validate action-specific request metadata.
    #[must_use]
    pub fn valid(&self, action: ShadowTuningAction) -> bool {
        self.target.valid()
            && valid_scope_id(&self.operation_id)
            && !self.operation_id.starts_with(SHADOW_AUTO_OPERATION_PREFIX)
            && self.expected_revision < MAX_D1_SAFE_INTEGER
            && self.expected_freeze_epoch <= MAX_D1_SAFE_INTEGER
            && valid_printable_ascii(&self.reason, 8, 512)
            && match action {
                ShadowTuningAction::Preview | ShadowTuningAction::Apply => {
                    // Leave a D1-safe revision for emergency rollback.
                    self.expected_revision < MAX_D1_SAFE_INTEGER - 1 && !self.patch.is_empty()
                }
                ShadowTuningAction::Promote | ShadowTuningAction::Rollback => self.patch.is_empty(),
                _ => false,
            }
    }
}

/// Operator-only mutation of the independent shadow tuning freeze.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTuningFreezeChange {
    /// Exact enabled shadow scope authorizing the emergency operation.
    pub target: ShadowTuningTarget,
    /// Compare-and-swap against the independent freeze epoch.
    pub expected_freeze_epoch: u64,
    /// Secret-free audit reason.
    pub reason: String,
}

impl ShadowTuningFreezeChange {
    /// Check the target and freeze CAS metadata.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.target.valid()
            && self.expected_freeze_epoch < MAX_D1_SAFE_INTEGER
            && valid_printable_ascii(&self.reason, 8, 512)
    }
}

/// Shadow candidate or LKG values. The separate tag is used on the wire only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "scope_kind",
    content = "values",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ShadowTunables {
    /// In-envelope packing and per-leg shard scalars.
    ShadowDataset(DatasetTier1Tunables),
    /// Bounded Google retry-delay scalars.
    DedicatedSink(SinkTier1Tunables),
}

impl ShadowTunables {
    /// Frozen policy defaults for a scope with no overrides.
    #[must_use]
    pub fn empty(kind: ShadowTuningKind) -> Self {
        match kind {
            ShadowTuningKind::ShadowDataset => Self::ShadowDataset(DatasetTier1Tunables::default()),
            ShadowTuningKind::DedicatedSink => Self::DedicatedSink(SinkTier1Tunables::default()),
        }
    }

    /// Isolated scope kind for these values.
    #[must_use]
    pub const fn kind(&self) -> ShadowTuningKind {
        match self {
            Self::ShadowDataset(_) => ShadowTuningKind::ShadowDataset,
            Self::DedicatedSink(_) => ShadowTuningKind::DedicatedSink,
        }
    }

    fn flat_values(&self) -> Result<Map<String, Value>, serde_json::Error> {
        match self {
            Self::ShadowDataset(values) => serde_json::to_value(values),
            Self::DedicatedSink(values) => serde_json::to_value(values),
        }
        .and_then(serde_json::from_value)
    }

    /// Flat canonical D1 JSON and kind-domain-separated SHA-256.
    ///
    /// # Errors
    ///
    /// Rejects fields outside the shadow allowlist and oversized configs.
    pub fn canonical_json_and_digest(&self) -> Result<(String, String), &'static str> {
        let values = self.flat_values().map_err(|_| "invalid shadow tunables")?;
        if values
            .keys()
            .any(|key| !self.kind().fields().contains(&key.as_str()))
        {
            return Err("shadow tunables contain a sealed field");
        }
        let sorted: BTreeMap<_, _> = values.into_iter().collect();
        let json = serde_json::to_string(&sorted).map_err(|_| "invalid shadow tunables")?;
        if json.len() > MAX_SHADOW_TUNING_BYTES {
            return Err("shadow tunables exceed the size limit");
        }
        let mut hash = Sha256::new();
        hash.update(b"carrack-shadow-tier1-tunables/v1\0");
        hash.update(self.kind().as_str());
        hash.update(b"\0");
        hash.update(json.as_bytes());
        Ok((json, hex::encode(hash.finalize())))
    }

    /// Decode and verify a flat, canonical persisted snapshot.
    ///
    /// # Errors
    ///
    /// Rejects invalid shape, sealed fields, and digest or canonical encoding mismatches.
    pub fn decode(kind: ShadowTuningKind, raw: &str, digest: &str) -> Result<Self, &'static str> {
        let values: Value = jsonc::parse_strict_jsonc_value(raw, MAX_SHADOW_TUNING_BYTES)
            .map_err(|_| "invalid persisted shadow config")?;
        let config = match kind {
            ShadowTuningKind::ShadowDataset => {
                serde_json::from_value(values).map(Self::ShadowDataset)
            }
            ShadowTuningKind::DedicatedSink => {
                serde_json::from_value(values).map(Self::DedicatedSink)
            }
        }
        .map_err(|_| "invalid persisted shadow config")?;
        let (canonical, calculated) = config.canonical_json_and_digest()?;
        if raw != canonical || digest != calculated {
            return Err("shadow config encoding or digest differs");
        }
        Ok(config)
    }

    /// Validate all materialized overrides against the current exact constraints.
    ///
    /// # Errors
    ///
    /// Returns a report if any persisted override is invalid.
    pub fn validate_snapshot(
        &self,
        scope_id: &str,
        context: &ScopeValidationContext,
    ) -> Result<(), TuningValidationReport> {
        let patch = self.flat_values().map_err(|_| TuningValidationReport {
            valid: false,
            issues: vec![TuningValidationIssue {
                scope: scope_id.to_owned(),
                field_path: "$".to_owned(),
                actual: "<invalid>".to_owned(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: "restore a valid shadow scalar snapshot".to_owned(),
            }],
            truncated_issues: 0,
            diffs: Vec::new(),
        })?;
        self.validate_patch(scope_id, &patch, context, false)
            .map(|_| ())
    }

    /// Validate a single candidate atomically using the shared Tier-1 validators.
    ///
    /// # Errors
    ///
    /// Returns all collected issues on a hard field, unsafe value, invalid
    /// resulting config or step limit. No partial candidate is returned.
    pub fn validate_candidate(
        &self,
        scope_id: &str,
        patch: &Map<String, Value>,
        context: &ScopeValidationContext,
    ) -> Result<Self, TuningValidationReport> {
        self.validate_patch(scope_id, patch, context, true)
    }

    fn validate_patch(
        &self,
        scope_id: &str,
        patch: &Map<String, Value>,
        context: &ScopeValidationContext,
        enforce_steps: bool,
    ) -> Result<Self, TuningValidationReport> {
        let allowed = self.kind().fields();
        let scope = format!("{}:{scope_id}", self.kind().as_str());
        let mut collector = IssueCollector::new();
        let mut scalars = Map::new();
        for (key, value) in patch {
            if allowed.contains(&key.as_str()) {
                scalars.insert(key.clone(), value.clone());
            } else if matches!(
                key.as_str(),
                "gdrive_resumable_chunk_bytes" | "read_preference"
            ) {
                collector.push(TuningValidationIssue {
                    scope: scope.clone(),
                    field_path: key.clone(),
                    actual: redacted_hard_sealed_actual(key, value),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::HardSealed,
                    fix_hint: "preserve the shadow destination and transfer geometry".into(),
                });
            } else {
                reject_unknown_or_sealed(&scope, key, allowed, &mut collector);
            }
        }
        let mut diffs = Vec::new();
        let next = match self {
            Self::ShadowDataset(prev) => Self::ShadowDataset(apply_and_validate_dataset(
                &scope,
                prev,
                &scalars,
                context,
                enforce_steps,
                &mut diffs,
                &mut collector,
            )),
            Self::DedicatedSink(prev) => Self::DedicatedSink(apply_and_validate_sink(
                &scope,
                prev,
                &scalars,
                Some(Tier1SinkProviderKind::GoogleDrive),
                enforce_steps,
                &mut diffs,
                &mut collector,
            )),
        };
        if collector.is_empty() {
            Ok(next)
        } else {
            Err(TuningValidationReport {
                valid: false,
                issues: collector.issues,
                truncated_issues: collector.truncated,
                diffs,
            })
        }
    }
}

/// Derive live dataset validation defaults from the compiled shadow activation.
/// Only approved proxy legs with an authoritative intersecting cap can be tuned.
///
/// # Errors
///
/// Rejects an invalid frozen CARRENC1 ceiling.
pub fn shadow_dataset_context(
    policy: &CompiledShadowPolicy,
    activation_seq: u64,
    live_account_cap: Option<u16>,
) -> Result<ScopeValidationContext, &'static str> {
    let default_cf_proxy_shards: BTreeMap<_, _> = policy
        .spec
        .scheduling
        .topology_legs
        .iter()
        .filter_map(|leg| match leg {
            TopologyLegPolicy::CfProxy {
                leg_id,
                target_sink,
                max_concurrent_shards,
                ..
            } if target_sink == &policy.destination.sink_id => {
                Some((leg_id.clone(), *max_concurrent_shards))
            }
            _ => None,
        })
        .collect();
    let ingest = &policy.spec.packing.ingest_flush;
    let compaction = &policy.spec.packing.compaction_target;
    let max_plaintext = carrack_backup_pack::carrenc1_max_plaintext_for_encoded_ceiling(
        policy.effective_max_encoded_pack_bytes,
    )
    .map_err(|_| "invalid shadow CARRENC1 ceiling")?;
    Ok(ScopeValidationContext {
        approved_cf_proxy_legs: Some(default_cf_proxy_shards.keys().cloned().collect()),
        cf_proxy_leg_account_caps: Some(
            default_cf_proxy_shards
                .keys()
                .filter_map(|leg| live_account_cap.map(|cap| (leg.clone(), cap)))
                .collect(),
        ),
        max_plaintext_pack_bytes: Some(max_plaintext.min(policy.spec.max_generation_stored_bytes)),
        dataset_policy: Some(DatasetPolicyEnvelopeContext {
            activation_seq,
            allowed_envelope_digest_hex: policy.allowed_envelope_digest_hex.clone(),
            bounds: policy.resolved_tunable_bounds.clone(),
            default_ingest_target_bytes: ingest.target_ingest_bytes,
            default_ingest_max_members: ingest.max_members,
            default_compaction_min_pack_bytes: compaction.min_pack_bytes,
            default_compaction_target_pack_bytes: compaction.target_pack_bytes,
            default_compaction_max_members: compaction.max_members,
            default_cf_proxy_shards,
        }),
        ..Default::default()
    })
}

/// Active/LKG configuration and CAS state as of a single Control read.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTuningStatus {
    /// Exact scope identity.
    pub target: ShadowTuningTarget,
    /// Monotonic active revision.
    pub config_revision: u64,
    /// Active scalar overrides.
    pub active: ShadowTunables,
    /// Canonical active digest.
    pub active_digest_hex: String,
    /// Source revision of the LKG snapshot.
    pub lkg_revision: u64,
    /// Last-known-good scalar overrides.
    pub lkg: ShadowTunables,
    /// Canonical LKG digest.
    pub lkg_digest_hex: String,
    /// Current independent freeze epoch.
    pub freeze_epoch: u64,
    /// Apply and promotion are frozen at this epoch.
    pub frozen: bool,
}

impl ShadowTuningStatus {
    /// Verify the binding, bounds on revisions, shape and digests of the status.
    #[must_use]
    pub fn binds(&self, target: &ShadowTuningTarget) -> bool {
        self.target == *target
            && target.valid()
            && self.lkg_revision <= self.config_revision
            && self.config_revision <= MAX_D1_SAFE_INTEGER
            && self.freeze_epoch <= MAX_D1_SAFE_INTEGER
            && [
                (&self.active, &self.active_digest_hex),
                (&self.lkg, &self.lkg_digest_hex),
            ]
            .into_iter()
            .all(|(config, digest)| {
                config.kind() == target.scope_kind
                    && config
                        .canonical_json_and_digest()
                        .is_ok_and(|(_, computed)| computed == *digest)
            })
    }
}

/// Successful preview or mutation receipt for one exact request.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTuningReceipt {
    /// Exact scope identity.
    pub target: ShadowTuningTarget,
    /// Stable operation ID from the request.
    pub operation_id: String,
    /// Canonical route action.
    pub action: String,
    /// Scope revision used for CAS.
    pub previous_revision: u64,
    /// Revision after the mutation, or hypothetical result in preview.
    pub config_revision: u64,
    /// Freeze epoch used in the mutation or preview.
    pub freeze_epoch: u64,
    /// SHA-256 of the candidate or restored active values.
    pub active_digest_hex: String,
    /// Exact reference/evaluation rollup recorded with the audit.
    pub rollup_id: Option<String>,
    /// SHA-256 of the corresponding D1 rollup.
    pub rollup_sha256_hex: Option<String>,
}

impl ShadowTuningReceipt {
    /// Match a receipt to the request without trusting any echoed scope or revision.
    #[must_use]
    pub fn binds(&self, action: ShadowTuningAction, request: &ShadowTuningChange) -> bool {
        request.valid(action)
            && self.target == request.target
            && self.operation_id == request.operation_id
            && self.action == action.as_str()
            && self.previous_revision == request.expected_revision
            && self.config_revision == request.expected_revision + 1
            && self.freeze_epoch == request.expected_freeze_epoch
            && valid_digest(&self.active_digest_hex)
            && match (&self.rollup_id, &self.rollup_sha256_hex) {
                (Some(id), Some(digest)) => {
                    id.strip_prefix("shadow-rollup:").is_some_and(valid_digest)
                        && valid_digest(digest)
                }
                (None, None) => action == ShadowTuningAction::Rollback,
                _ => false,
            }
    }
}

/// Candidate values alongside the exact authoritative reference rollup.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTuningPreview {
    /// Hypothetical mutation receipt.
    pub receipt: ShadowTuningReceipt,
    /// Fully materialized candidate.
    pub candidate: ShadowTunables,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::*;

    fn patch(value: Value) -> Map<String, Value> {
        let Value::Object(fields) = value else {
            panic!("expected patch object")
        };
        fields
    }

    #[test]
    fn dedicated_sink_is_all_or_nothing_and_fixes_geometry() {
        let old = ShadowTunables::empty(ShadowTuningKind::DedicatedSink);
        let context = ScopeValidationContext::default();
        let report = old
            .validate_candidate(
                "sink",
                &patch(json!({
                    "retry_backoff_base_ms": 20_000,
                    "retry_backoff_max_ms": 30_000,
                    "gdrive_resumable_chunk_bytes": 67_108_864,
                    "encryption_mode": "must not be reflected"
                })),
                &context,
            )
            .unwrap_err();
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::KernelHard)
        );
        assert_eq!(
            report
                .issues
                .iter()
                .filter(|i| i.constraint_source == ConstraintSource::HardSealed)
                .count(),
            2
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::StepLimit)
        );
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("must not be reflected")
        );
        let candidate = old
            .validate_candidate(
                "sink",
                &patch(json!({"retry_backoff_base_ms": 4000})),
                &context,
            )
            .unwrap();
        let (raw, digest) = candidate.canonical_json_and_digest().unwrap();
        assert_eq!(
            ShadowTunables::decode(candidate.kind(), &raw, &digest).unwrap(),
            candidate
        );
        assert!(ShadowTunables::decode(ShadowTuningKind::ShadowDataset, &raw, &digest).is_err());
    }

    #[test]
    fn dataset_shards_reject_empty_effective_intersection() {
        let old = ShadowTunables::empty(ShadowTuningKind::ShadowDataset);
        let context = ScopeValidationContext {
            approved_cf_proxy_legs: Some(BTreeSet::from(["upload".to_owned()])),
            cf_proxy_leg_account_caps: Some(BTreeMap::from([("upload".to_owned(), 0)])),
            ..Default::default()
        };
        let result = old.validate_candidate(
            "shadow",
            &patch(json!({"cf_proxy_max_concurrent_shards":{"upload":1}})),
            &context,
        );
        assert!(
            result
                .unwrap_err()
                .issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::ContextBound)
        );
    }
}
