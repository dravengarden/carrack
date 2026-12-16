//! Immutable automation-preset schema.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_SCHEDULES: usize = 64;
const MIN_INTERVAL_SECONDS: u32 = 300;
const MAX_INTERVAL_SECONDS: u32 = 2_592_000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Typed configuration for a deterministic scheduled program.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", content = "spec", rename_all = "snake_case")]
pub enum ProgramConfiguration {
    /// Immutable catalog discovery bounds.
    #[serde(rename = "catalog.scan")]
    CatalogScan(CatalogScanConfiguration),
}

/// Complete policy inputs required to compile one catalog scan.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogScanConfiguration {
    /// Exact configured catalog.
    pub catalog_id: String,
    /// Catalog policy generation accepted by this preset.
    pub expected_policy_generation: u64,
    /// Reviewed scanner build digest.
    pub generator_release_digest_hex: String,
    /// Executor pool whose active members may run the scan.
    pub executor_pool_id: String,
    /// Recovery behavior used to decide whether paid fallback is permitted.
    #[serde(default)]
    pub recovery_class: CatalogRecoveryClass,
    /// Remaining deadline window in which paid fallback may be selected.
    #[serde(default)]
    pub paid_fallback_window_ms: u64,
    /// Maximum accepted age of an executor capability observation.
    pub maximum_observation_age_ms: u64,
    /// Lifetime of the deterministic placement decision.
    pub placement_ttl_ms: u64,
    /// Hard task runtime limit.
    pub runtime_limit_ms: u64,
    /// Exclusive deadline relative to the due slot.
    pub deadline_offset_ms: u64,
    /// Maximum complete source listing pages.
    pub maximum_listed_pages: u64,
    /// Maximum complete source object count.
    pub maximum_listed_objects: u64,
    /// Maximum working memory available to the scanner process.
    pub maximum_memory_bytes: u64,
    /// Maximum temporary filesystem bytes available to listing and external sort.
    pub maximum_temporary_bytes: u64,
    /// Maximum compressed catalog artifact bytes.
    pub maximum_artifact_bytes: u64,
    /// Maximum total task network bytes.
    pub maximum_network_bytes: u64,
}

/// Data-loss behavior of one scheduled catalog scan.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogRecoveryClass {
    /// The source can be listed later without losing data; never pay for fallback.
    #[default]
    Replayable,
    /// Delay can cross a finite recovery boundary; paid fallback is deadline-gated.
    BoundedReplayWindow,
}

/// Deterministic program implemented by the control plane.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramKind {
    /// Discover one configured source catalog.
    #[serde(rename = "catalog.scan")]
    CatalogScan,
    /// Reconcile desired executor-pool state.
    #[serde(rename = "executor.reconcile")]
    ExecutorReconcile,
    /// Re-evaluate staging retention evidence.
    #[serde(rename = "retention.evaluate")]
    RetentionEvaluate,
    /// Reconcile telemetry receipt watermarks.
    #[serde(rename = "telemetry.reconcile")]
    TelemetryReconcile,
}

impl ProgramKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::CatalogScan => "catalog.scan",
            Self::ExecutorReconcile => "executor.reconcile",
            Self::RetentionEvaluate => "retention.evaluate",
            Self::TelemetryReconcile => "telemetry.reconcile",
        }
    }
}

/// One bounded interval schedule.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// Stable identifier within a preset revision.
    pub schedule_id: String,
    /// Deterministic compiler selected for each due run.
    pub program_kind: ProgramKind,
    /// Program-specific immutable compiler inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<ProgramConfiguration>,
    /// Fixed cadence; five minutes through thirty days.
    pub interval_seconds: u32,
    /// Disabled schedules do not receive cursors at activation.
    pub enabled: bool,
}

/// Schema-one immutable preset body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationPresetDocument {
    /// Bounded schedules owned by this revision.
    pub schedules: Vec<Schedule>,
}

/// Audited publication request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublishPresetRequest {
    /// Exact supported schema.
    pub preset_schema: u32,
    /// Current maximum revision, or zero for the first revision.
    pub expected_revision: u64,
    /// Immutable typed body.
    pub document: AutomationPresetDocument,
    /// Human audit reason.
    pub audit_reason: String,
}

/// Exact active predecessor required by an activation compare-and-swap.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivePresetRef {
    /// Stable preset identifier.
    pub preset_id: String,
    /// Exact immutable revision.
    pub revision: u64,
}

/// Audited activation request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivatePresetRequest {
    /// Current active revision, or null when no preset has ever been active.
    pub expected_active: Option<ActivePresetRef>,
    /// Human audit reason.
    pub audit_reason: String,
}

/// Strict preset validation failure.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ValidationError {
    /// Only schema one is accepted.
    #[error("unsupported preset schema")]
    UnsupportedSchema,
    /// The audit reason is outside the accepted bounds.
    #[error("audit reason must contain 8 through 512 characters")]
    InvalidAuditReason,
    /// More schedules were supplied than one revision permits.
    #[error("preset contains too many schedules")]
    TooManySchedules,
    /// A schedule identifier is malformed.
    #[error("invalid schedule identifier")]
    InvalidScheduleId,
    /// A schedule identifier occurs more than once.
    #[error("duplicate schedule identifier")]
    DuplicateScheduleId,
    /// A fixed interval is outside the supported bounds.
    #[error("schedule interval is outside supported bounds")]
    InvalidInterval,
    /// Program kind and configuration disagree.
    #[error("schedule program configuration does not match its kind")]
    InvalidProgramConfiguration,
}

impl PublishPresetRequest {
    /// Validate all schema-one invariants before hashing or persistence.
    ///
    /// # Errors
    ///
    /// Returns the exact bounded-schema violation without changing state.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.preset_schema != 1 {
            return Err(ValidationError::UnsupportedSchema);
        }
        if !(8..=512).contains(&self.audit_reason.chars().count()) {
            return Err(ValidationError::InvalidAuditReason);
        }
        if self.document.schedules.len() > MAX_SCHEDULES {
            return Err(ValidationError::TooManySchedules);
        }
        let mut identifiers = BTreeSet::new();
        for schedule in &self.document.schedules {
            if !valid_identifier(&schedule.schedule_id) {
                return Err(ValidationError::InvalidScheduleId);
            }
            if !identifiers.insert(schedule.schedule_id.as_str()) {
                return Err(ValidationError::DuplicateScheduleId);
            }
            if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&schedule.interval_seconds) {
                return Err(ValidationError::InvalidInterval);
            }
            if !valid_program_configuration(schedule) {
                return Err(ValidationError::InvalidProgramConfiguration);
            }
        }
        Ok(())
    }
}

fn valid_program_configuration(schedule: &Schedule) -> bool {
    if schedule.program_kind == ProgramKind::CatalogScan {
        match &schedule.configuration {
            Some(ProgramConfiguration::CatalogScan(configuration)) => {
                valid_identifier(&configuration.catalog_id)
                    && valid_identifier(&configuration.executor_pool_id)
                    && configuration.expected_policy_generation > 0
                    && configuration.expected_policy_generation <= MAX_D1_SAFE_INTEGER
                    && valid_sha256(&configuration.generator_release_digest_hex)
                    && (30_000..=900_000).contains(&configuration.maximum_observation_age_ms)
                    && (30_000..=900_000).contains(&configuration.placement_ttl_ms)
                    && (60_000..=3_600_000).contains(&configuration.runtime_limit_ms)
                    && configuration.deadline_offset_ms >= configuration.runtime_limit_ms
                    && configuration.deadline_offset_ms <= 86_400_000
                    && (1..=MAX_D1_SAFE_INTEGER).contains(&configuration.maximum_listed_pages)
                    && (1..=MAX_D1_SAFE_INTEGER).contains(&configuration.maximum_listed_objects)
                    && (16 * 1_024 * 1_024..=MAX_D1_SAFE_INTEGER)
                        .contains(&configuration.maximum_memory_bytes)
                    && configuration.maximum_temporary_bytes >= configuration.maximum_memory_bytes
                    && configuration.maximum_temporary_bytes >= configuration.maximum_artifact_bytes
                    && configuration.maximum_temporary_bytes <= MAX_D1_SAFE_INTEGER
                    && (1..=MAX_D1_SAFE_INTEGER).contains(&configuration.maximum_artifact_bytes)
                    && configuration.maximum_network_bytes >= configuration.maximum_artifact_bytes
                    && configuration.maximum_network_bytes <= MAX_D1_SAFE_INTEGER
            }
            None => true,
        }
    } else {
        schedule.configuration.is_none()
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

impl ActivatePresetRequest {
    /// Validate the predecessor and audit boundary.
    ///
    /// # Errors
    ///
    /// Returns a schema violation without changing state.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(8..=512).contains(&self.audit_reason.chars().count()) {
            return Err(ValidationError::InvalidAuditReason);
        }
        if self
            .expected_active
            .as_ref()
            .is_some_and(|active| !valid_identifier(&active.preset_id) || active.revision == 0)
        {
            return Err(ValidationError::InvalidScheduleId);
        }
        Ok(())
    }
}

pub(crate) fn valid_identifier(value: &str) -> bool {
    (3..=64).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b'-' => index > 0,
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> PublishPresetRequest {
        PublishPresetRequest {
            preset_schema: 1,
            expected_revision: 0,
            document: AutomationPresetDocument {
                schedules: vec![Schedule {
                    schedule_id: "catalog-hydromancer".into(),
                    program_kind: ProgramKind::CatalogScan,
                    configuration: Some(ProgramConfiguration::CatalogScan(
                        CatalogScanConfiguration {
                            catalog_id: "hydromancer".into(),
                            expected_policy_generation: 1,
                            generator_release_digest_hex: "ab".repeat(32),
                            executor_pool_id: "catalog-scanners".into(),
                            recovery_class: CatalogRecoveryClass::Replayable,
                            paid_fallback_window_ms: 0,
                            maximum_observation_age_ms: 60_000,
                            placement_ttl_ms: 300_000,
                            runtime_limit_ms: 3_600_000,
                            deadline_offset_ms: 7_200_000,
                            maximum_listed_pages: 1_000_000,
                            maximum_listed_objects: 20_000_000,
                            maximum_memory_bytes: 268_435_456,
                            maximum_temporary_bytes: 4_294_967_296,
                            maximum_artifact_bytes: 1_073_741_824,
                            maximum_network_bytes: 2_147_483_648,
                        },
                    )),
                    interval_seconds: 7_200,
                    enabled: true,
                }],
            },
            audit_reason: "Publish the initial reviewed preset".into(),
        }
    }

    #[test]
    fn accepts_bounded_schema_one_preset() {
        assert_eq!(request().validate(), Ok(()));
    }

    #[test]
    fn rejects_duplicate_identifiers_and_short_intervals() {
        let mut duplicate = request();
        duplicate
            .document
            .schedules
            .push(duplicate.document.schedules[0].clone());
        assert_eq!(
            duplicate.validate(),
            Err(ValidationError::DuplicateScheduleId)
        );

        let mut too_frequent = request();
        too_frequent.document.schedules[0].interval_seconds = 60;
        assert_eq!(
            too_frequent.validate(),
            Err(ValidationError::InvalidInterval)
        );

        let mut legacy_configuration = request();
        legacy_configuration.document.schedules[0].configuration = None;
        assert_eq!(legacy_configuration.validate(), Ok(()));
    }

    #[test]
    fn serde_rejects_unknown_fields_and_programs() {
        let unknown_field = r#"{
          "preset_schema":1,
          "expected_revision":0,
          "document":{"schedules":[]},
          "audit_reason":"Publish an empty reviewed preset",
          "direct_d1":true
        }"#;
        assert!(serde_json::from_str::<PublishPresetRequest>(unknown_field).is_err());

        let unknown_program = r#"{
          "preset_schema":1,
          "expected_revision":0,
          "document":{"schedules":[{
            "schedule_id":"unsafe-shell",
            "program_kind":"executor.run_shell",
            "interval_seconds":300,
            "enabled":true
          }]},
          "audit_reason":"Never permit arbitrary remote shell"
        }"#;
        assert!(serde_json::from_str::<PublishPresetRequest>(unknown_program).is_err());
    }

    #[test]
    fn activation_requires_an_exact_valid_predecessor() {
        let initial = ActivatePresetRequest {
            expected_active: None,
            audit_reason: "Activate the initial reviewed preset".into(),
        };
        assert_eq!(initial.validate(), Ok(()));

        let invalid = ActivatePresetRequest {
            expected_active: Some(ActivePresetRef {
                preset_id: "../escape".into(),
                revision: 1,
            }),
            audit_reason: "Reject an unsafe predecessor identity".into(),
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn program_kind_wire_names_are_exact() {
        assert_eq!(ProgramKind::CatalogScan.as_str(), "catalog.scan");
        assert_eq!(
            ProgramKind::ExecutorReconcile.as_str(),
            "executor.reconcile"
        );
        assert_eq!(
            ProgramKind::RetentionEvaluate.as_str(),
            "retention.evaluate"
        );
        assert_eq!(
            ProgramKind::TelemetryReconcile.as_str(),
            "telemetry.reconcile"
        );
    }
}
