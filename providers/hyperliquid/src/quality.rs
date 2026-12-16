//! Fail-closed Hyperliquid generation quality evaluation.

use carrack_core::generation::{
    GenerationManifest, GenerationStatus, QualificationDecision, QualificationDocuments,
    QualifiedGenerationPublication, publish_generation_qualification,
};
use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Schema identity for scanner-produced Hyperliquid quality evidence.
pub const QUALITY_EVIDENCE_SCHEMA: &str = "carrack-hyperliquid-quality-evidence/v1";

/// Strict content observation for one exact manifest artifact.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactQualityObservation {
    /// Exact portable manifest path.
    pub relative_path: String,
    /// Exact manifest SHA-256 identity.
    pub sha256: String,
    /// Decoder/schema identity used by the scanner.
    pub schema_id: String,
    /// Successfully decoded logical rows.
    pub row_count: u64,
    /// Rows rejected by the provider decoder or semantic checks.
    pub invalid_row_count: u64,
    /// Duplicate provider-primary-key rows.
    pub duplicate_primary_key_count: u64,
    /// Earliest decoded event timestamp.
    pub observed_event_start: String,
    /// Latest decoded event timestamp.
    pub observed_event_end: String,
}

/// Complete scanner evidence for one immutable generation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HyperliquidQualityEvidence {
    /// Evidence schema identity.
    pub schema: String,
    /// Exact generation identity.
    pub generation_id: String,
    /// Strictly path-ordered one-to-one artifact observations.
    pub observations: Vec<ArtifactQualityObservation>,
}

/// Deterministic provider assessment used as the publication decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyperliquidQualityAssessment {
    /// Derived provider decision.
    pub decision: QualificationDecision,
    /// Canonically sorted unique failure reasons.
    pub reason_codes: Vec<String>,
}

/// Hyperliquid quality evidence or generation mismatch.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum QualityError {
    /// Evidence cannot be evaluated against the generation.
    #[error("invalid Hyperliquid quality evidence: {0}")]
    Invalid(String),
    /// Source-neutral publication rejected the derived decision.
    #[error("publish Hyperliquid qualification: {0}")]
    Publication(String),
}

/// Evaluates exact scanner evidence without trusting a caller-supplied decision.
///
/// # Errors
///
/// Returns an error when the evidence schema, identity, membership, ordering,
/// or timestamps are malformed. Well-formed observations that expose data
/// defects produce a deterministic rejected assessment instead.
pub fn assess_generation_quality(
    manifest: &GenerationManifest,
    evidence: &HyperliquidQualityEvidence,
) -> Result<HyperliquidQualityAssessment, QualityError> {
    validate_coordinates(manifest, evidence)?;
    let mut reasons = BTreeSet::new();
    if manifest.code_dirty {
        reasons.insert("dirty-provider-code".to_owned());
    }
    let mut coverage = BTreeMap::<&str, BTreeSet<(&str, &str)>>::new();
    for (artifact, observation) in manifest.artifacts.iter().zip(&evidence.observations) {
        if artifact.bytes == 0 || observation.row_count == 0 {
            reasons.insert("empty-artifact".to_owned());
        }
        if artifact.schema_id == "hydromancer-hyperliquid-perp-orderbook-1m/v1"
            && observation.row_count != 1_440
        {
            reasons.insert("incomplete-orderbook-minute-grid".to_owned());
        }
        if artifact.sha256 != observation.sha256 {
            reasons.insert("artifact-digest-mismatch".to_owned());
        }
        if artifact.schema_id != observation.schema_id {
            reasons.insert("schema-mismatch".to_owned());
        }
        if observation.invalid_row_count != 0 {
            reasons.insert("invalid-rows".to_owned());
        }
        if observation.duplicate_primary_key_count != 0 {
            reasons.insert("duplicate-primary-keys".to_owned());
        }
        let declared_start = parse_timestamp("artifact event_start", &artifact.event_start)?;
        let declared_end = parse_timestamp("artifact event_end", &artifact.event_end)?;
        let observed_start = parse_timestamp(
            "observation observed_event_start",
            &observation.observed_event_start,
        )?;
        let observed_end = parse_timestamp(
            "observation observed_event_end",
            &observation.observed_event_end,
        )?;
        if observed_start < declared_start
            || observed_end >= declared_end
            || observed_start > observed_end
        {
            reasons.insert("event-time-out-of-bounds".to_owned());
        }
        coverage
            .entry(&artifact.dataset)
            .or_default()
            .insert((&artifact.event_start, &artifact.event_end));
    }
    if has_coverage_gap(&coverage)? {
        reasons.insert("coverage-gap".to_owned());
    }
    let reason_codes = reasons.into_iter().collect::<Vec<_>>();
    Ok(HyperliquidQualityAssessment {
        decision: if reason_codes.is_empty() {
            QualificationDecision::Qualified
        } else {
            QualificationDecision::Rejected
        },
        reason_codes,
    })
}

/// Evaluates provider evidence and publishes the resulting bound artifacts.
///
/// # Errors
///
/// Returns an error when evaluation coordinates are malformed or the
/// source-neutral publisher rejects the derived decision.
pub fn publish_hyperliquid_qualification(
    manifest: &GenerationManifest,
    evidence: &HyperliquidQualityEvidence,
    generation_published_at: String,
    documents: QualificationDocuments<'_>,
) -> Result<QualifiedGenerationPublication, QualityError> {
    let assessment = assess_generation_quality(manifest, evidence)?;
    publish_generation_qualification(
        manifest,
        assessment.decision,
        assessment.reason_codes,
        generation_published_at,
        documents,
    )
    .map_err(|error| QualityError::Publication(error.to_string()))
}

fn validate_coordinates(
    manifest: &GenerationManifest,
    evidence: &HyperliquidQualityEvidence,
) -> Result<(), QualityError> {
    if manifest.provider != "hyperliquid" || manifest.status != GenerationStatus::Exploratory {
        return Err(QualityError::Invalid(
            "expected an exploratory Hyperliquid generation".to_owned(),
        ));
    }
    if evidence.schema != QUALITY_EVIDENCE_SCHEMA
        || evidence.generation_id != manifest.generation_id
    {
        return Err(QualityError::Invalid(
            "evidence schema or generation identity differs".to_owned(),
        ));
    }
    if evidence.observations.len() != manifest.artifacts.len() {
        return Err(QualityError::Invalid(
            "evidence must contain exactly one observation per artifact".to_owned(),
        ));
    }
    for (artifact, observation) in manifest.artifacts.iter().zip(&evidence.observations) {
        if artifact.relative_path != observation.relative_path {
            return Err(QualityError::Invalid(
                "observations must match manifest path order exactly".to_owned(),
            ));
        }
    }
    Ok(())
}

fn has_coverage_gap(
    coverage: &BTreeMap<&str, BTreeSet<(&str, &str)>>,
) -> Result<bool, QualityError> {
    let mut common_bounds = None;
    for intervals in coverage.values() {
        let mut previous_end = None;
        for (start, end) in intervals {
            let start_time = parse_timestamp("coverage start", start)?;
            let end_time = parse_timestamp("coverage end", end)?;
            if previous_end.is_some_and(|previous| previous != start_time) {
                return Ok(true);
            }
            previous_end = Some(end_time);
        }
        let bounds = intervals
            .first()
            .zip(intervals.last())
            .map(|(first, last)| (first.0, last.1));
        if common_bounds.is_some_and(|common| Some(common) != bounds) {
            return Ok(true);
        }
        common_bounds = bounds;
    }
    Ok(coverage.is_empty())
}

fn parse_timestamp(field: &str, value: &str) -> Result<DateTime<FixedOffset>, QualityError> {
    if !value.ends_with('Z') {
        return Err(QualityError::Invalid(format!(
            "{field} must be UTC RFC 3339"
        )));
    }
    DateTime::parse_from_rfc3339(value)
        .map_err(|error| QualityError::Invalid(format!("{field} is invalid: {error}")))
}

#[cfg(test)]
mod tests {
    use super::{
        ArtifactQualityObservation, HyperliquidQualityEvidence, QUALITY_EVIDENCE_SCHEMA,
        QualificationDecision, assess_generation_quality,
    };
    use carrack_core::generation::{
        GenerationArtifact, GenerationManifest, GenerationStatus, GenerationVerification,
    };

    fn manifest() -> GenerationManifest {
        let artifacts = ["2026-05-01", "2026-05-02"]
            .into_iter()
            .map(|date| GenerationArtifact {
                dataset: "hyperliquid_perp_fills_all".to_owned(),
                relative_path: format!("{date}/fills.parquet"),
                format: "parquet".to_owned(),
                schema_id: "hydromancer-hyperliquid-perp-fills/v1".to_owned(),
                event_start: format!("{date}T00:00:00Z"),
                event_end: if date == "2026-05-01" {
                    "2026-05-02T00:00:00Z".to_owned()
                } else {
                    "2026-05-03T00:00:00Z".to_owned()
                },
                bytes: 100,
                sha256: "a".repeat(64),
            })
            .collect();
        GenerationManifest {
            schema: "carrack-generation-manifest/v1".to_owned(),
            generation_id: "hyperliquid-may-2026".to_owned(),
            provider: "hyperliquid".to_owned(),
            status: GenerationStatus::Exploratory,
            code_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            code_dirty: false,
            knowledge_cutoff: "2026-06-01T00:00:00Z".to_owned(),
            artifacts,
            verification: GenerationVerification {
                digest_algorithm: "sha256".to_owned(),
                artifact_count: 2,
                total_bytes: 200,
            },
        }
    }

    fn evidence(manifest: &GenerationManifest) -> HyperliquidQualityEvidence {
        HyperliquidQualityEvidence {
            schema: QUALITY_EVIDENCE_SCHEMA.to_owned(),
            generation_id: manifest.generation_id.clone(),
            observations: manifest
                .artifacts
                .iter()
                .map(|artifact| ArtifactQualityObservation {
                    relative_path: artifact.relative_path.clone(),
                    sha256: artifact.sha256.clone(),
                    schema_id: artifact.schema_id.clone(),
                    row_count: 10,
                    invalid_row_count: 0,
                    duplicate_primary_key_count: 0,
                    observed_event_start: artifact.event_start.clone(),
                    observed_event_end: artifact.event_start.replacen("00:00:00Z", "23:59:59Z", 1),
                })
                .collect(),
        }
    }

    #[test]
    fn complete_clean_evidence_is_qualified() {
        let manifest = manifest();
        let assessment =
            assess_generation_quality(&manifest, &evidence(&manifest)).expect("assessment");
        assert_eq!(assessment.decision, QualificationDecision::Qualified);
        assert!(assessment.reason_codes.is_empty());
    }

    #[test]
    fn defects_derive_one_canonical_rejection() {
        let mut manifest = manifest();
        manifest.code_dirty = true;
        let mut evidence = evidence(&manifest);
        evidence.observations[0].duplicate_primary_key_count = 1;
        evidence.observations[1].schema_id = "wrong/v1".to_owned();
        let assessment = assess_generation_quality(&manifest, &evidence).expect("assessment");
        assert_eq!(assessment.decision, QualificationDecision::Rejected);
        assert_eq!(
            assessment.reason_codes,
            [
                "dirty-provider-code",
                "duplicate-primary-keys",
                "schema-mismatch"
            ]
        );
    }

    #[test]
    fn partial_orderbook_day_requires_lifecycle_evidence() {
        let mut manifest = manifest();
        manifest.artifacts.truncate(1);
        manifest.verification.artifact_count = 1;
        manifest.verification.total_bytes = 100;
        manifest.artifacts[0].schema_id = "hydromancer-hyperliquid-perp-orderbook-1m/v1".to_owned();
        let mut evidence = evidence(&manifest);
        evidence.observations[0].row_count = 1_430;
        let assessment = assess_generation_quality(&manifest, &evidence).expect("assessment");
        assert_eq!(assessment.decision, QualificationDecision::Rejected);
        assert_eq!(
            assessment.reason_codes,
            ["incomplete-orderbook-minute-grid"]
        );
    }
}
