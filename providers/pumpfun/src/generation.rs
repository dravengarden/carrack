//! Provider-owned expansion of finite Pump capture sets into immutable generations.

use crate::artifact::{sha256_file, validate_input_file};
use crate::capture::{
    CAPTURE_RECEIPT_SCHEMA, CaptureReceipt, DecodeReceipt, SOLANA_LOG_RECORD_SCHEMA,
};
use crate::realtime::Commitment;
use crate::source::Program;
use carrack_core::generation::{ArtifactBuildSpec, BUILD_SPEC_SCHEMA, GenerationBuildSpec};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Schema identity for an explicit processed/confirmed/finalized capture plan.
pub const CAPTURE_GENERATION_PLAN_SCHEMA: &str = "pumpfun-capture-generation-plan/v1";
const MAX_PLAN_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RECEIPT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CAPTURE_SETS: usize = 1_024;
const MAX_CAPTURE_START_SKEW_NS: u64 = 1_000_000_000;
const MAX_CAPTURE_FINISH_SKEW_NS: u64 = 5_000_000_000;

/// Explicit finite-capture membership expanded into a generic generation build.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CaptureGenerationPlan {
    /// Plan schema identity.
    pub schema: String,
    /// Stable immutable generation identity.
    pub generation_id: String,
    /// Git revision that captured and decoded every member.
    pub code_revision: String,
    /// Whether uncommitted code affected any member.
    pub code_dirty: bool,
    /// Latest information admitted to the generation.
    pub knowledge_cutoff: String,
    /// Absolute root containing every explicitly selected artifact.
    pub source_root: PathBuf,
    /// Exactly three commitment members for each finite capture set.
    pub segments: Vec<CaptureSegmentArtifacts>,
}

/// Exact raw, capture-receipt, decoded, and decode-receipt paths for one commitment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CaptureSegmentArtifacts {
    /// Stable identifier shared by the three commitment members of one interval.
    pub segment_id: String,
    /// Explicit Solana observation commitment.
    pub commitment: Commitment,
    /// Raw Zstd JSONL path below the source root.
    pub raw_relative_path: PathBuf,
    /// Capture receipt path below the source root.
    pub capture_receipt_relative_path: PathBuf,
    /// Decoded-event Zstd JSONL path below the source root.
    pub events_relative_path: PathBuf,
    /// Decode receipt path below the source root.
    pub decode_receipt_relative_path: PathBuf,
}

/// Failure to expand and verify an explicit Pump capture generation.
#[derive(Debug, Error)]
pub enum CaptureGenerationError {
    /// Plan membership or receipt semantics are invalid.
    #[error("invalid Pump.fun capture generation: {0}")]
    Invalid(String),
    /// One planned artifact could not be read completely.
    #[error("inspect Pump.fun generation artifact {path}: {source}")]
    Io {
        /// Exact path being inspected.
        path: PathBuf,
        /// Underlying filesystem error.
        source: std::io::Error,
    },
}

#[derive(Clone, Debug)]
struct VerifiedSegment {
    commitment: Commitment,
    started_at_ns: u64,
    finished_at_ns: u64,
    maximum_runtime_seconds: u64,
    endpoint: String,
}

/// Reads one bounded JSON capture-generation plan.
///
/// # Errors
///
/// Returns an error for a symlink, oversized body, I/O failure, or invalid JSON.
pub fn read_capture_generation_plan(
    path: &Path,
) -> Result<CaptureGenerationPlan, CaptureGenerationError> {
    read_bounded_json(path, MAX_PLAN_BYTES, "capture generation plan")
}

/// Verifies every receipt and artifact before producing generic explicit membership.
///
/// # Errors
///
/// Returns an error for unsafe paths, incomplete commitment triples, artifact drift,
/// receipt drift, overlapping intervals, excessive peer skew, or a stale cutoff.
pub fn expand_capture_generation_plan(
    plan: &CaptureGenerationPlan,
) -> Result<GenerationBuildSpec, CaptureGenerationError> {
    validate_plan_header(plan)?;
    let mut seen_paths = BTreeSet::new();
    let mut members = BTreeMap::<String, Vec<VerifiedSegment>>::new();
    let mut artifacts = Vec::with_capacity(plan.segments.len().saturating_mul(4));

    for segment in &plan.segments {
        validate_token("segment_id", &segment.segment_id)?;
        let paths = [
            &segment.raw_relative_path,
            &segment.capture_receipt_relative_path,
            &segment.events_relative_path,
            &segment.decode_receipt_relative_path,
        ];
        for path in paths {
            validate_relative_path(path)?;
            if !seen_paths.insert(path.clone()) {
                return Err(CaptureGenerationError::Invalid(format!(
                    "duplicate artifact path {}",
                    path.display()
                )));
            }
        }

        let verified = verify_segment(plan, segment, &mut artifacts)?;
        members
            .entry(segment.segment_id.clone())
            .or_default()
            .push(verified);
    }

    validate_capture_sets(&members)?;
    validate_non_overlapping_commitments(&members)?;
    validate_knowledge_cutoff(&plan.knowledge_cutoff, &members)?;

    Ok(GenerationBuildSpec {
        schema: BUILD_SPEC_SCHEMA.to_owned(),
        generation_id: plan.generation_id.clone(),
        provider: "pumpfun".to_owned(),
        code_revision: plan.code_revision.clone(),
        code_dirty: plan.code_dirty,
        knowledge_cutoff: plan.knowledge_cutoff.clone(),
        source_root: plan.source_root.clone(),
        artifacts,
    })
}

fn validate_plan_header(plan: &CaptureGenerationPlan) -> Result<(), CaptureGenerationError> {
    if plan.schema != CAPTURE_GENERATION_PLAN_SCHEMA {
        return Err(CaptureGenerationError::Invalid(format!(
            "unsupported schema {:?}; expected {CAPTURE_GENERATION_PLAN_SCHEMA:?}",
            plan.schema
        )));
    }
    if !plan.source_root.is_absolute() {
        return Err(CaptureGenerationError::Invalid(
            "source_root must be absolute".to_owned(),
        ));
    }
    let maximum_members = MAX_CAPTURE_SETS.saturating_mul(3);
    if plan.segments.len() < 3
        || plan.segments.len() > maximum_members
        || !plan.segments.len().is_multiple_of(3)
    {
        return Err(CaptureGenerationError::Invalid(format!(
            "segments must contain between 1 and {MAX_CAPTURE_SETS} commitment triples"
        )));
    }
    Ok(())
}

fn verify_segment(
    plan: &CaptureGenerationPlan,
    segment: &CaptureSegmentArtifacts,
    artifacts: &mut Vec<ArtifactBuildSpec>,
) -> Result<VerifiedSegment, CaptureGenerationError> {
    let raw_path = plan.source_root.join(&segment.raw_relative_path);
    let capture_receipt_path = plan
        .source_root
        .join(&segment.capture_receipt_relative_path);
    let events_path = plan.source_root.join(&segment.events_relative_path);
    let decode_receipt_path = plan.source_root.join(&segment.decode_receipt_relative_path);
    for path in [
        &raw_path,
        &capture_receipt_path,
        &events_path,
        &decode_receipt_path,
    ] {
        validate_input_file(path)
            .map_err(|error| CaptureGenerationError::Invalid(error.to_string()))?;
    }

    let capture_receipt: CaptureReceipt =
        read_bounded_json(&capture_receipt_path, MAX_RECEIPT_BYTES, "capture receipt")?;
    if capture_receipt.selection.commitment != segment.commitment
        || capture_receipt.selection.programs.len() != 1
        || capture_receipt.selection.programs[0].program != Program::Pump
    {
        return Err(CaptureGenerationError::Invalid(format!(
            "segment {:?} commitment or Pump-only membership differs",
            segment.segment_id
        )));
    }
    let raw_bytes = metadata_len(&raw_path)?;
    let raw_sha256 = sha256_file(&raw_path)
        .map_err(|error| CaptureGenerationError::Invalid(error.to_string()))?;
    capture_receipt
        .validate_source(&raw_path, raw_bytes, &raw_sha256)
        .map_err(|error| CaptureGenerationError::Invalid(error.to_string()))?;

    let capture_receipt_sha256 = sha256_file(&capture_receipt_path)
        .map_err(|error| CaptureGenerationError::Invalid(error.to_string()))?;
    let decode_receipt: DecodeReceipt =
        read_bounded_json(&decode_receipt_path, MAX_RECEIPT_BYTES, "decode receipt")?;
    decode_receipt
        .validate(
            &capture_receipt,
            &capture_receipt_path,
            &capture_receipt_sha256,
        )
        .map_err(|error| CaptureGenerationError::Invalid(error.to_string()))?;
    let events_bytes = metadata_len(&events_path)?;
    let events_sha256 = sha256_file(&events_path)
        .map_err(|error| CaptureGenerationError::Invalid(error.to_string()))?;
    decode_receipt
        .validate_output(&events_path, events_bytes, &events_sha256)
        .map_err(|error| CaptureGenerationError::Invalid(error.to_string()))?;

    let event_start = timestamp_from_ns(capture_receipt.started_at_ns)?;
    let event_end = timestamp_from_ns(capture_receipt.finished_at_ns)?;
    let commitment = commitment_name(segment.commitment);
    artifacts.extend([
        ArtifactBuildSpec {
            dataset: format!("pumpfun_sol_log_notifications_{commitment}"),
            relative_path: segment.raw_relative_path.clone(),
            format: "jsonl.zst".to_owned(),
            schema_id: SOLANA_LOG_RECORD_SCHEMA.to_owned(),
            event_start: event_start.clone(),
            event_end: event_end.clone(),
        },
        ArtifactBuildSpec {
            dataset: format!("pumpfun_capture_receipts_{commitment}"),
            relative_path: segment.capture_receipt_relative_path.clone(),
            format: "json".to_owned(),
            schema_id: CAPTURE_RECEIPT_SCHEMA.to_owned(),
            event_start: event_start.clone(),
            event_end: event_end.clone(),
        },
        ArtifactBuildSpec {
            dataset: format!("pumpfun_economic_events_{commitment}"),
            relative_path: segment.events_relative_path.clone(),
            format: "jsonl.zst".to_owned(),
            schema_id: decode_receipt.transform_contract.clone(),
            event_start: event_start.clone(),
            event_end: event_end.clone(),
        },
        ArtifactBuildSpec {
            dataset: format!("pumpfun_decode_receipts_{commitment}"),
            relative_path: segment.decode_receipt_relative_path.clone(),
            format: "json".to_owned(),
            schema_id: decode_receipt.schema.clone(),
            event_start,
            event_end,
        },
    ]);

    Ok(VerifiedSegment {
        commitment: segment.commitment,
        started_at_ns: capture_receipt.started_at_ns,
        finished_at_ns: capture_receipt.finished_at_ns,
        maximum_runtime_seconds: capture_receipt.maximum_runtime_seconds,
        endpoint: capture_receipt.selection.endpoint,
    })
}

fn validate_capture_sets(
    members: &BTreeMap<String, Vec<VerifiedSegment>>,
) -> Result<(), CaptureGenerationError> {
    let expected = BTreeSet::from(["processed", "confirmed", "finalized"]);
    for (segment_id, segments) in members {
        let commitments = segments
            .iter()
            .map(|segment| commitment_name(segment.commitment))
            .collect::<BTreeSet<_>>();
        let minimum_start = segments
            .iter()
            .map(|segment| segment.started_at_ns)
            .min()
            .expect("capture set is non-empty");
        let maximum_start = segments
            .iter()
            .map(|segment| segment.started_at_ns)
            .max()
            .expect("capture set is non-empty");
        let minimum_finish = segments
            .iter()
            .map(|segment| segment.finished_at_ns)
            .min()
            .expect("capture set is non-empty");
        let maximum_finish = segments
            .iter()
            .map(|segment| segment.finished_at_ns)
            .max()
            .expect("capture set is non-empty");
        let runtimes = segments
            .iter()
            .map(|segment| segment.maximum_runtime_seconds)
            .collect::<BTreeSet<_>>();
        let endpoints = segments
            .iter()
            .map(|segment| segment.endpoint.as_str())
            .collect::<BTreeSet<_>>();
        if segments.len() != 3
            || commitments != expected
            || runtimes.len() != 1
            || endpoints.len() != 1
            || maximum_start - minimum_start > MAX_CAPTURE_START_SKEW_NS
            || maximum_finish - minimum_finish > MAX_CAPTURE_FINISH_SKEW_NS
        {
            return Err(CaptureGenerationError::Invalid(format!(
                "capture set {segment_id:?} is not one aligned commitment triple"
            )));
        }
    }
    Ok(())
}

fn validate_non_overlapping_commitments(
    members: &BTreeMap<String, Vec<VerifiedSegment>>,
) -> Result<(), CaptureGenerationError> {
    for commitment in [
        Commitment::Processed,
        Commitment::Confirmed,
        Commitment::Finalized,
    ] {
        let mut intervals = members
            .values()
            .flatten()
            .filter(|segment| segment.commitment == commitment)
            .collect::<Vec<_>>();
        intervals.sort_by_key(|segment| segment.started_at_ns);
        if intervals
            .windows(2)
            .any(|pair| pair[1].started_at_ns < pair[0].finished_at_ns)
        {
            return Err(CaptureGenerationError::Invalid(format!(
                "{} capture intervals overlap",
                commitment_name(commitment)
            )));
        }
    }
    Ok(())
}

fn validate_knowledge_cutoff(
    knowledge_cutoff: &str,
    members: &BTreeMap<String, Vec<VerifiedSegment>>,
) -> Result<(), CaptureGenerationError> {
    let cutoff = DateTime::parse_from_rfc3339(knowledge_cutoff).map_err(|error| {
        CaptureGenerationError::Invalid(format!("knowledge_cutoff is invalid: {error}"))
    })?;
    let latest_finish = members
        .values()
        .flatten()
        .map(|segment| segment.finished_at_ns)
        .max()
        .expect("generation membership is non-empty");
    let latest_finish = DateTime::parse_from_rfc3339(&timestamp_from_ns(latest_finish)?)
        .expect("generated timestamp is valid");
    if cutoff < latest_finish {
        return Err(CaptureGenerationError::Invalid(
            "knowledge_cutoff predates a capture finish".to_owned(),
        ));
    }
    Ok(())
}

fn read_bounded_json<T: for<'de> Deserialize<'de>>(
    path: &Path,
    maximum_bytes: u64,
    role: &str,
) -> Result<T, CaptureGenerationError> {
    validate_input_file(path)
        .map_err(|error| CaptureGenerationError::Invalid(error.to_string()))?;
    let file = File::open(path).map_err(|source| CaptureGenerationError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(maximum_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CaptureGenerationError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.is_empty() || u64::try_from(bytes.len()).expect("usize fits u64") > maximum_bytes {
        return Err(CaptureGenerationError::Invalid(format!(
            "{role} must contain between 1 and {maximum_bytes} bytes"
        )));
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        CaptureGenerationError::Invalid(format!("decode {role} {}: {error}", path.display()))
    })
}

fn metadata_len(path: &Path) -> Result<u64, CaptureGenerationError> {
    fs::metadata(path)
        .map(|metadata| metadata.len())
        .map_err(|source| CaptureGenerationError::Io {
            path: path.to_path_buf(),
            source,
        })
}

fn timestamp_from_ns(timestamp_ns: u64) -> Result<String, CaptureGenerationError> {
    let seconds = i64::try_from(timestamp_ns / 1_000_000_000).map_err(|_| {
        CaptureGenerationError::Invalid("capture timestamp seconds exceed i64".to_owned())
    })?;
    let nanoseconds =
        u32::try_from(timestamp_ns % 1_000_000_000).expect("nanosecond remainder fits u32");
    DateTime::<Utc>::from_timestamp(seconds, nanoseconds)
        .map(|timestamp| timestamp.to_rfc3339_opts(SecondsFormat::Nanos, true))
        .ok_or_else(|| CaptureGenerationError::Invalid("capture timestamp is invalid".to_owned()))
}

fn commitment_name(commitment: Commitment) -> &'static str {
    match commitment {
        Commitment::Processed => "processed",
        Commitment::Confirmed => "confirmed",
        Commitment::Finalized => "finalized",
    }
}

fn validate_relative_path(path: &Path) -> Result<(), CaptureGenerationError> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(CaptureGenerationError::Invalid(format!(
            "artifact path must be a normalized relative path: {}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_token(name: &str, value: &str) -> Result<(), CaptureGenerationError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(CaptureGenerationError::Invalid(format!(
            "{name} must be a portable non-empty token"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CAPTURE_GENERATION_PLAN_SCHEMA, CaptureGenerationPlan, CaptureSegmentArtifacts,
        expand_capture_generation_plan,
    };
    use crate::TRANSFORM_CONTRACT;
    use crate::artifact::sha256_file;
    use crate::capture::{
        CAPTURE_RECEIPT_SCHEMA, CaptureCounters, CaptureReceipt, DECODE_RECEIPT_SCHEMA,
        DecodeCounters, DecodeReceipt,
    };
    use crate::realtime::{Commitment, RealtimeSelection};
    use crate::source::{OFFICIAL_DOCS_REVISION, PUMP_IDL_SHA256, Program};
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn expands_one_exact_commitment_triple() {
        let directory = temporary_directory();
        let mut segments = Vec::new();
        for (offset, commitment) in [
            Commitment::Processed,
            Commitment::Confirmed,
            Commitment::Finalized,
        ]
        .into_iter()
        .enumerate()
        {
            segments.push(write_segment(&directory, commitment, offset as u64));
        }
        let plan = CaptureGenerationPlan {
            schema: CAPTURE_GENERATION_PLAN_SCHEMA.to_owned(),
            generation_id: "pumpfun-test-v1".to_owned(),
            code_revision: "a".repeat(40),
            code_dirty: false,
            knowledge_cutoff: "2026-08-11T00:01:00Z".to_owned(),
            source_root: directory.clone(),
            segments,
        };

        let build = expand_capture_generation_plan(&plan).expect("valid generation plan");
        assert_eq!(build.provider, "pumpfun");
        assert_eq!(build.artifacts.len(), 12);
        assert!(
            build
                .artifacts
                .iter()
                .any(|artifact| artifact.dataset == "pumpfun_economic_events_finalized")
        );
        fs::remove_dir_all(directory).expect("remove temporary directory");
    }

    #[test]
    fn rejects_a_missing_commitment_peer() {
        let directory = temporary_directory();
        let mut segments = Vec::new();
        for (offset, commitment) in [
            Commitment::Processed,
            Commitment::Confirmed,
            Commitment::Confirmed,
        ]
        .into_iter()
        .enumerate()
        {
            segments.push(write_segment(&directory, commitment, offset as u64));
        }
        let plan = CaptureGenerationPlan {
            schema: CAPTURE_GENERATION_PLAN_SCHEMA.to_owned(),
            generation_id: "pumpfun-test-v1".to_owned(),
            code_revision: "a".repeat(40),
            code_dirty: false,
            knowledge_cutoff: "2026-08-11T00:01:00Z".to_owned(),
            source_root: directory.clone(),
            segments,
        };

        assert!(expand_capture_generation_plan(&plan).is_err());
        fs::remove_dir_all(directory).expect("remove temporary directory");
    }

    #[test]
    fn rejects_decoded_artifact_drift_after_receipt_creation() {
        let directory = temporary_directory();
        let mut segments = Vec::new();
        for (offset, commitment) in [
            Commitment::Processed,
            Commitment::Confirmed,
            Commitment::Finalized,
        ]
        .into_iter()
        .enumerate()
        {
            segments.push(write_segment(&directory, commitment, offset as u64));
        }
        fs::write(
            directory.join(&segments[0].events_relative_path),
            b"events changed\n",
        )
        .expect("tamper decoded events");
        let plan = CaptureGenerationPlan {
            schema: CAPTURE_GENERATION_PLAN_SCHEMA.to_owned(),
            generation_id: "pumpfun-test-v1".to_owned(),
            code_revision: "a".repeat(40),
            code_dirty: false,
            knowledge_cutoff: "2026-08-11T00:01:00Z".to_owned(),
            source_root: directory.clone(),
            segments,
        };

        assert!(expand_capture_generation_plan(&plan).is_err());
        fs::remove_dir_all(directory).expect("remove temporary directory");
    }

    fn temporary_directory() -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "carrack-pumpfun-generation-test-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("create temporary directory");
        directory
    }

    fn write_segment(
        root: &std::path::Path,
        commitment: Commitment,
        offset_ns: u64,
    ) -> CaptureSegmentArtifacts {
        let name = match commitment {
            Commitment::Processed => "processed",
            Commitment::Confirmed => "confirmed",
            Commitment::Finalized => "finalized",
        };
        let suffix = format!("{name}-{offset_ns}");
        let raw_relative_path = PathBuf::from(format!("{suffix}.raw.zst"));
        let capture_receipt_relative_path = PathBuf::from(format!("{suffix}.capture.json"));
        let events_relative_path = PathBuf::from(format!("{suffix}.events.zst"));
        let decode_receipt_relative_path = PathBuf::from(format!("{suffix}.decode.json"));
        let raw_path = root.join(&raw_relative_path);
        let capture_receipt_path = root.join(&capture_receipt_relative_path);
        let events_path = root.join(&events_relative_path);
        let decode_receipt_path = root.join(&decode_receipt_relative_path);
        fs::write(&raw_path, b"raw\n").expect("write raw");
        fs::write(&events_path, b"events\n").expect("write events");

        let selection = RealtimeSelection::exploratory(
            "wss://api.mainnet.solana.com".to_owned(),
            false,
            commitment,
        )
        .expect("selection");
        let raw_sha256 = sha256_file(&raw_path).expect("raw digest");
        let capture = CaptureReceipt {
            schema: CAPTURE_RECEIPT_SCHEMA.to_owned(),
            exploratory_only: true,
            started_at_ns: 1_786_406_400_000_000_000 + offset_ns,
            finished_at_ns: 1_786_406_430_000_000_000 + offset_ns,
            maximum_runtime_seconds: 30,
            selection_sha256: selection.semantic_digest().expect("selection digest"),
            selection,
            output_path: raw_path.display().to_string(),
            output_format: "jsonl.zst".to_owned(),
            output_bytes: fs::metadata(&raw_path).expect("raw metadata").len(),
            output_sha256: raw_sha256.clone(),
            counters: CaptureCounters {
                connection_attempts: 1,
                input_text_messages: 1,
                input_text_bytes: 4,
                accepted_notifications: 1,
                accepted_payload_bytes: 4,
                program_data_lines: 1,
                accepted_by_program: BTreeMap::from([(Program::Pump, 1)]),
                ..CaptureCounters::default()
            },
        };
        fs::write(
            &capture_receipt_path,
            serde_json::to_vec_pretty(&capture).expect("capture receipt"),
        )
        .expect("write capture receipt");
        let capture_receipt_sha256 =
            sha256_file(&capture_receipt_path).expect("capture receipt digest");
        let decode = DecodeReceipt {
            schema: DECODE_RECEIPT_SCHEMA.to_owned(),
            exploratory_only: true,
            qualification_blocked: false,
            transform_contract: TRANSFORM_CONTRACT.to_owned(),
            official_docs_revision: OFFICIAL_DOCS_REVISION.to_owned(),
            pump_idl_sha256: PUMP_IDL_SHA256.to_owned(),
            source_capture_receipt_path: capture_receipt_path.display().to_string(),
            source_capture_receipt_sha256: capture_receipt_sha256,
            source_selection_sha256: capture.selection_sha256.clone(),
            source_commitment: commitment,
            source_path: raw_path.display().to_string(),
            source_bytes: capture.output_bytes,
            source_sha256: raw_sha256,
            output_path: events_path.display().to_string(),
            output_format: "jsonl.zst".to_owned(),
            output_bytes: fs::metadata(&events_path).expect("events metadata").len(),
            output_sha256: sha256_file(&events_path).expect("events digest"),
            counters: DecodeCounters {
                source_records: 1,
                unique_source_transactions: 1,
                emitted_transactions: 1,
                economic_events: 1,
                event_type_counts: BTreeMap::from([("trade".to_owned(), 1)]),
                pump_program_data_lines: 1,
                ..DecodeCounters::default()
            },
        };
        fs::write(
            &decode_receipt_path,
            serde_json::to_vec_pretty(&decode).expect("decode receipt"),
        )
        .expect("write decode receipt");

        CaptureSegmentArtifacts {
            segment_id: "segment-0001".to_owned(),
            commitment,
            raw_relative_path,
            capture_receipt_relative_path,
            events_relative_path,
            decode_receipt_relative_path,
        }
    }
}
