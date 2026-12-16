//! Source-neutral control-plane contracts for recurring raw synchronization.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current schema for a rebuildable raw-sync projection.
pub const RAW_SYNC_PROJECTION_SCHEMA: &str = "carrack-raw-sync-projection/v1";
/// Current source-neutral transfer projection schema.
pub const TRANSFER_PROJECTION_SCHEMA: &str = "carrack-transfer-projection/v2";

/// One exact independently auditable boundary in a generic transfer pipeline.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferAuditBoundary {
    /// Source evidence versus the optional intermediate storage pool.
    SourceToIntermediate,
    /// Intermediate evidence versus the final sink.
    IntermediateToSink,
    /// Source evidence versus the final sink, including every configured leg.
    EndToEnd,
}

/// Monotonic source-neutral phase for one frozen transfer observation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPhase {
    /// A complete source observation was frozen.
    Observed,
    /// Connector, drivers, pools, batches, and budgets were frozen.
    Planned,
    /// Required quota, allowance, and cost budgets were reserved.
    Reserved,
    /// Source bytes are moving to the next configured endpoint.
    TransferRunning,
    /// Every expected intermediate identity is verified.
    IntermediateVerified,
    /// Verified intermediate bytes are moving to the final sink.
    Materializing,
    /// Compatible exact object-set roots prove every configured leg.
    EndToEndVerified,
    /// The accepted observation was committed to catalog authority.
    Committed,
    /// New work is blocked by the approved cost envelope.
    BlockedCost,
    /// New work is blocked by quota or allowance evidence.
    BlockedQuota,
    /// Source replacement, removal, or inconsistent identity blocked automation.
    BlockedSourceChanged,
    /// Verification found missing, extra, truncated, or corrupt bytes.
    BlockedIntegrity,
    /// Required credentials are absent, stale, or rejected.
    BlockedCredentials,
    /// Required driver or connector capability evidence is unavailable.
    BlockedCapability,
}

impl TransferPhase {
    /// Returns whether this phase can advance directly to the next phase.
    #[must_use]
    pub const fn can_advance_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Observed, Self::Planned)
                | (Self::Planned, Self::Reserved)
                | (Self::Reserved, Self::TransferRunning)
                | (
                    Self::TransferRunning,
                    Self::IntermediateVerified | Self::EndToEndVerified,
                )
                | (Self::IntermediateVerified, Self::Materializing)
                | (Self::Materializing, Self::EndToEndVerified)
                | (Self::EndToEndVerified, Self::Committed)
        )
    }

    /// Returns whether this phase intentionally blocks new work.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(
            self,
            Self::BlockedCost
                | Self::BlockedQuota
                | Self::BlockedSourceChanged
                | Self::BlockedIntegrity
                | Self::BlockedCredentials
                | Self::BlockedCapability
        )
    }
}

/// Verified counters at one source-neutral pipeline endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointProgress {
    /// Stable connector, storage-pool, or local-sink identity.
    pub endpoint_id: String,
    /// Objects with accepted identity and byte evidence at this endpoint.
    pub verified_objects: u64,
    /// Bytes with accepted identity and byte evidence at this endpoint.
    pub verified_bytes: u64,
}

/// Rebuildable status for one connector/driver/pool composition.
///
/// Immutable manifests, receipts, and catalog events remain authoritative.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferProjection {
    /// Schema identity.
    pub schema: String,
    /// Stable dataset identity.
    pub dataset: String,
    /// Frozen complete source-observation identity.
    pub observation_id: String,
    /// Exact connector kind.
    pub connector_kind: String,
    /// Exact connector revision.
    pub connector_version: String,
    /// Exact frozen multi-leg composition identity.
    pub composition_id: String,
    /// SHA-256 of the complete transfer composition.
    pub composition_sha256: String,
    /// Exact source byte-driver kind.
    pub source_driver_kind: String,
    /// Exact source byte-driver revision.
    pub source_driver_version: String,
    /// SHA-256 of the source driver descriptor frozen into the task.
    pub source_driver_descriptor_sha256: String,
    /// Current monotonic or blocked phase.
    pub phase: TransferPhase,
    /// Frozen source totals.
    pub source: EndpointProgress,
    /// Optional staging, relay, or backup pool totals.
    pub intermediate: Option<EndpointProgress>,
    /// Final local or remote sink totals.
    pub sink: EndpointProgress,
    /// Human-readable reason required only in a blocked phase.
    pub blocked_reason: Option<String>,
}

impl TransferProjection {
    /// Validates identities, evidence ordering, and blocked-state diagnostics.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported schema, malformed descriptor digest,
    /// impossible endpoint counters, or inconsistent blocked state.
    pub fn validate(&self) -> Result<(), ProjectionError> {
        if self.schema != TRANSFER_PROJECTION_SCHEMA {
            return Err(ProjectionError::UnsupportedSchema(self.schema.clone()));
        }
        for (name, value) in [
            ("dataset", self.dataset.as_str()),
            ("observation_id", self.observation_id.as_str()),
            ("connector_kind", self.connector_kind.as_str()),
            ("connector_version", self.connector_version.as_str()),
            ("composition_id", self.composition_id.as_str()),
            ("source_driver_kind", self.source_driver_kind.as_str()),
            ("source_driver_version", self.source_driver_version.as_str()),
            ("source.endpoint_id", self.source.endpoint_id.as_str()),
            ("sink.endpoint_id", self.sink.endpoint_id.as_str()),
        ] {
            if value.is_empty() {
                return Err(ProjectionError::EmptyField(name));
            }
        }
        if !valid_sha256(&self.composition_sha256)
            || !valid_sha256(&self.source_driver_descriptor_sha256)
        {
            return Err(ProjectionError::InvalidContractDigest);
        }
        if self.source.verified_objects == 0 || self.source.verified_bytes == 0 {
            return Err(ProjectionError::EmptySource);
        }
        let preceding = if let Some(intermediate) = &self.intermediate {
            if intermediate.endpoint_id.is_empty() {
                return Err(ProjectionError::EmptyField("intermediate.endpoint_id"));
            }
            if intermediate.verified_objects > self.source.verified_objects
                || intermediate.verified_bytes > self.source.verified_bytes
            {
                return Err(ProjectionError::IntermediateExceedsSource);
            }
            intermediate
        } else {
            &self.source
        };
        if self.sink.verified_objects > preceding.verified_objects
            || self.sink.verified_bytes > preceding.verified_bytes
        {
            return Err(ProjectionError::SinkExceedsPrecedingEndpoint);
        }
        if matches!(
            self.phase,
            TransferPhase::IntermediateVerified | TransferPhase::Materializing
        ) {
            let Some(intermediate) = &self.intermediate else {
                return Err(ProjectionError::MissingIntermediate);
            };
            if intermediate.verified_objects != self.source.verified_objects
                || intermediate.verified_bytes != self.source.verified_bytes
            {
                return Err(ProjectionError::IncompleteIntermediateEvidence);
            }
        }
        if matches!(
            self.phase,
            TransferPhase::EndToEndVerified | TransferPhase::Committed
        ) {
            if self.sink.verified_objects != self.source.verified_objects
                || self.sink.verified_bytes != self.source.verified_bytes
            {
                return Err(ProjectionError::IncompleteSinkEvidence);
            }
            if self.intermediate.as_ref().is_some_and(|intermediate| {
                intermediate.verified_objects != self.source.verified_objects
                    || intermediate.verified_bytes != self.source.verified_bytes
            }) {
                return Err(ProjectionError::IncompleteIntermediateEvidence);
            }
        }
        match (self.phase.is_blocked(), self.blocked_reason.as_deref()) {
            (true, None | Some("")) => Err(ProjectionError::MissingBlockedReason),
            (false, Some(_)) => Err(ProjectionError::UnexpectedBlockedReason),
            _ => Ok(()),
        }
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A correctness boundary that can be audited independently.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditBoundary {
    /// Frozen source S3 observation versus the R2 mirror.
    S3R2,
    /// Frozen R2 mirror versus the final Hawk tree.
    R2Hawk,
    /// Both boundaries, including compatible object-set root equality.
    EndToEnd,
}

/// Strength of evidence requested from an audit.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditLevel {
    /// Exact key and immutable identity membership only.
    Identity,
    /// Identity plus size and available remote checksum evidence.
    Metadata,
    /// Read and hash every body covered by the frozen observation.
    FullContent,
}

/// Monotonic phase of one frozen source observation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawSyncPhase {
    /// A complete source listing was canonicalized.
    Observed,
    /// An append-safe finite delta and windows were frozen.
    Planned,
    /// Lightsail allowance was durably reserved.
    AllowanceReserved,
    /// At least one finite S3-to-R2 window is active.
    S3R2Running,
    /// Every expected R2 identity is present and worker body evidence is valid.
    R2IdentityVerified,
    /// The cumulative frozen R2 manifest is being materialized.
    R2HawkRunning,
    /// Both boundaries have compatible exact object-set roots.
    EndToEndVerified,
    /// The observation and its evidence were committed to the catalog.
    Committed,
    /// Dispatch is stopped by the approved cost envelope.
    BlockedCost,
    /// Dispatch is stopped because safe Lightsail allowance is insufficient.
    BlockedAllowance,
    /// Automatic append processing stopped after a replacement or removal.
    BlockedSourceChanged,
    /// Verification found missing, extra, truncated, or corrupt data.
    BlockedIntegrity,
    /// Required credentials are absent or expired.
    BlockedCredentials,
}

impl RawSyncPhase {
    /// Returns whether a direct normal-path transition is valid.
    #[must_use]
    pub const fn can_advance_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Observed, Self::Planned)
                | (Self::Planned, Self::AllowanceReserved)
                | (Self::AllowanceReserved, Self::S3R2Running)
                | (Self::S3R2Running, Self::R2IdentityVerified)
                | (Self::R2IdentityVerified, Self::R2HawkRunning)
                | (Self::R2HawkRunning, Self::EndToEndVerified)
                | (Self::EndToEndVerified, Self::Committed)
        )
    }

    /// Returns whether this phase intentionally prevents new transfer work.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(
            self,
            Self::BlockedCost
                | Self::BlockedAllowance
                | Self::BlockedSourceChanged
                | Self::BlockedIntegrity
                | Self::BlockedCredentials
        )
    }
}

/// Small rebuildable status projection for operators and agents.
///
/// Immutable events and frozen manifests remain authoritative. This document
/// is deliberately insufficient to authorize network I/O.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawSyncProjection {
    /// Stable schema discriminator.
    pub schema: String,
    /// Stable dataset identity.
    pub dataset: String,
    /// Frozen source observation identifier.
    pub observation_id: String,
    /// Current projected phase.
    pub phase: RawSyncPhase,
    /// Objects in the complete frozen observation.
    pub source_objects: u64,
    /// Bytes in the complete frozen observation.
    pub source_bytes: u64,
    /// Objects with accepted S3-to-R2 evidence.
    pub r2_verified_objects: u64,
    /// Bytes with accepted S3-to-R2 evidence.
    pub r2_verified_bytes: u64,
    /// Objects independently rehashed in the final Hawk tree.
    pub hawk_verified_objects: u64,
    /// Bytes independently rehashed in the final Hawk tree.
    pub hawk_verified_bytes: u64,
    /// Human-readable reason for a blocked phase.
    pub blocked_reason: Option<String>,
}

impl RawSyncProjection {
    /// Checks projection invariants without using it as transfer authority.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported schema, empty identity, impossible
    /// counters, or inconsistent blocked-state diagnostics.
    pub fn validate(&self) -> Result<(), ProjectionError> {
        if self.schema != RAW_SYNC_PROJECTION_SCHEMA {
            return Err(ProjectionError::UnsupportedSchema(self.schema.clone()));
        }
        if self.dataset.is_empty() {
            return Err(ProjectionError::EmptyField("dataset"));
        }
        if self.observation_id.is_empty() {
            return Err(ProjectionError::EmptyField("observation_id"));
        }
        if self.r2_verified_objects > self.source_objects
            || self.r2_verified_bytes > self.source_bytes
        {
            return Err(ProjectionError::R2ExceedsSource);
        }
        if self.hawk_verified_objects > self.r2_verified_objects
            || self.hawk_verified_bytes > self.r2_verified_bytes
        {
            return Err(ProjectionError::HawkExceedsR2);
        }
        match (self.phase.is_blocked(), self.blocked_reason.as_deref()) {
            (true, None | Some("")) => Err(ProjectionError::MissingBlockedReason),
            (false, Some(_)) => Err(ProjectionError::UnexpectedBlockedReason),
            _ => Ok(()),
        }
    }
}

/// Invalid rebuildable raw-sync projection.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum ProjectionError {
    /// Projection schema is unknown.
    #[error("unsupported raw-sync projection schema {0:?}")]
    UnsupportedSchema(String),
    /// Required identity field is empty.
    #[error("raw-sync projection field {0} must not be empty")]
    EmptyField(&'static str),
    /// Source totals must be positive for a frozen complete observation.
    #[error("transfer projection source totals must be positive")]
    EmptySource,
    /// Composition and driver identities must be lowercase SHA-256.
    #[error("transfer projection contract digest is invalid")]
    InvalidContractDigest,
    /// Intermediate evidence cannot exceed the source observation.
    #[error("intermediate verified counters exceed the frozen source observation")]
    IntermediateExceedsSource,
    /// Final sink evidence cannot exceed its immediately preceding endpoint.
    #[error("sink verified counters exceed the preceding endpoint")]
    SinkExceedsPrecedingEndpoint,
    /// Intermediate-only phases require an intermediate endpoint.
    #[error("transfer phase requires an intermediate endpoint")]
    MissingIntermediate,
    /// An intermediate-verified phase requires complete source-equivalent evidence.
    #[error("verified intermediate counters do not equal the frozen source observation")]
    IncompleteIntermediateEvidence,
    /// An end-to-end-verified phase requires complete source-equivalent sink evidence.
    #[error("verified sink counters do not equal the frozen source observation")]
    IncompleteSinkEvidence,
    /// R2 counters cannot exceed the source observation.
    #[error("R2 verified counters exceed the frozen source observation")]
    R2ExceedsSource,
    /// Hawk counters cannot exceed accepted R2 evidence.
    #[error("Hawk verified counters exceed accepted R2 evidence")]
    HawkExceedsR2,
    /// A blocked projection needs a reason.
    #[error("blocked raw-sync projection must include blocked_reason")]
    MissingBlockedReason,
    /// A normal phase must not retain a stale blocked reason.
    #[error("non-blocked raw-sync projection must not include blocked_reason")]
    UnexpectedBlockedReason,
}

#[cfg(test)]
mod tests {
    use super::{
        EndpointProgress, ProjectionError, RAW_SYNC_PROJECTION_SCHEMA, RawSyncPhase,
        RawSyncProjection, TRANSFER_PROJECTION_SCHEMA, TransferPhase, TransferProjection,
    };

    fn projection() -> RawSyncProjection {
        RawSyncProjection {
            schema: RAW_SYNC_PROJECTION_SCHEMA.to_owned(),
            dataset: "hyperliquid-hydromancer".to_owned(),
            observation_id: "2026-07-18T00:00:00Z".to_owned(),
            phase: RawSyncPhase::R2HawkRunning,
            source_objects: 10,
            source_bytes: 1_600_000_000_000,
            r2_verified_objects: 10,
            r2_verified_bytes: 1_600_000_000_000,
            hawk_verified_objects: 4,
            hawk_verified_bytes: 600_000_000_000,
            blocked_reason: None,
        }
    }

    #[test]
    fn normal_path_is_strictly_monotonic() {
        assert!(RawSyncPhase::Observed.can_advance_to(RawSyncPhase::Planned));
        assert!(!RawSyncPhase::Observed.can_advance_to(RawSyncPhase::Committed));
        assert!(!RawSyncPhase::Committed.can_advance_to(RawSyncPhase::Observed));
    }

    #[test]
    fn counters_support_multi_terabyte_datasets() {
        projection().validate().expect("valid projection");
    }

    #[test]
    fn rejects_hawk_progress_beyond_r2_evidence() {
        let mut value = projection();
        value.hawk_verified_bytes = value.r2_verified_bytes + 1;
        assert!(value.validate().is_err());
    }

    #[test]
    fn blocked_phase_requires_a_reason() {
        let mut value = projection();
        value.phase = RawSyncPhase::BlockedIntegrity;
        assert!(value.validate().is_err());
        value.blocked_reason = Some("digest mismatch".to_owned());
        value.validate().expect("blocked projection with reason");
    }

    #[test]
    fn generic_projection_supports_direct_and_staged_pipelines() {
        let mut projection = TransferProjection {
            schema: TRANSFER_PROJECTION_SCHEMA.to_owned(),
            dataset: "synthetic-finite-range".to_owned(),
            observation_id: "range-100-200".to_owned(),
            connector_kind: "synthetic-finite-range-archive".to_owned(),
            connector_version: "synthetic-finite-range-archive/v1".to_owned(),
            composition_id: "synthetic-backfill/v1".to_owned(),
            composition_sha256: "c".repeat(64),
            source_driver_kind: "synthetic-archive-https".to_owned(),
            source_driver_version: "synthetic-archive-https/v1".to_owned(),
            source_driver_descriptor_sha256: "a".repeat(64),
            phase: TransferPhase::Materializing,
            source: EndpointProgress {
                endpoint_id: "synthetic-archive".to_owned(),
                verified_objects: 100,
                verified_bytes: 1_000,
            },
            intermediate: Some(EndpointProgress {
                endpoint_id: "r2-synthetic-staging".to_owned(),
                verified_objects: 100,
                verified_bytes: 1_000,
            }),
            sink: EndpointProgress {
                endpoint_id: "hawk-synthetic-raw".to_owned(),
                verified_objects: 40,
                verified_bytes: 400,
            },
            blocked_reason: None,
        };
        projection.validate().expect("valid staged projection");

        projection.phase = TransferPhase::IntermediateVerified;
        projection
            .intermediate
            .as_mut()
            .expect("intermediate endpoint")
            .verified_bytes -= 1;
        assert_eq!(
            projection.validate(),
            Err(ProjectionError::IncompleteIntermediateEvidence)
        );
        projection
            .intermediate
            .as_mut()
            .expect("intermediate endpoint")
            .verified_bytes += 1;

        projection.phase = TransferPhase::EndToEndVerified;
        assert_eq!(
            projection.validate(),
            Err(ProjectionError::IncompleteSinkEvidence)
        );
        projection.sink.verified_objects = projection.source.verified_objects;
        projection.sink.verified_bytes = projection.source.verified_bytes;
        projection
            .validate()
            .expect("complete end-to-end projection");

        projection.intermediate = None;
        projection.phase = TransferPhase::TransferRunning;
        projection.validate().expect("valid direct projection");
        assert!(TransferPhase::TransferRunning.can_advance_to(TransferPhase::EndToEndVerified));
    }

    #[test]
    fn generic_projection_rejects_sink_progress_beyond_staging() {
        let projection = TransferProjection {
            schema: TRANSFER_PROJECTION_SCHEMA.to_owned(),
            dataset: "dataset".to_owned(),
            observation_id: "observation".to_owned(),
            connector_kind: "connector".to_owned(),
            connector_version: "connector/v1".to_owned(),
            composition_id: "composition/v1".to_owned(),
            composition_sha256: "c".repeat(64),
            source_driver_kind: "driver".to_owned(),
            source_driver_version: "driver/v1".to_owned(),
            source_driver_descriptor_sha256: "b".repeat(64),
            phase: TransferPhase::Materializing,
            source: EndpointProgress {
                endpoint_id: "source".to_owned(),
                verified_objects: 10,
                verified_bytes: 100,
            },
            intermediate: Some(EndpointProgress {
                endpoint_id: "pool".to_owned(),
                verified_objects: 5,
                verified_bytes: 50,
            }),
            sink: EndpointProgress {
                endpoint_id: "sink".to_owned(),
                verified_objects: 6,
                verified_bytes: 60,
            },
            blocked_reason: None,
        };
        assert!(projection.validate().is_err());
    }
}
