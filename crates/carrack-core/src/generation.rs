//! Immutable dataset-generation manifests shared across providers.

use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Schema identity for generation build specifications.
pub const BUILD_SPEC_SCHEMA: &str = "carrack-generation-build/v1";
/// Schema identity for published generation manifests.
pub const MANIFEST_SCHEMA: &str = "carrack-generation-manifest/v1";
/// Historical generation schema accepted only for immutable read compatibility.
pub const LEGACY_MANIFEST_SCHEMA_V1: &str = "data-provider-generation-manifest/v1";
/// Schema identity for provider-owned generation quality reports.
pub const QUALITY_REPORT_SCHEMA: &str = "carrack-quality-report/v1";
const MAX_QUALIFICATION_DOCUMENT_BYTES: usize = 4 * 1024 * 1024;

/// Operator input for freezing an explicitly enumerated exploratory generation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenerationBuildSpec {
    /// Build-spec schema identity.
    pub schema: String,
    /// Stable immutable generation identity.
    pub generation_id: String,
    /// Provider owning the source semantics.
    pub provider: String,
    /// Git revision of the provider pipeline or audit code.
    pub code_revision: String,
    /// Whether uncommitted code affected generation construction.
    pub code_dirty: bool,
    /// Latest information allowed into this generation, in RFC 3339 form.
    pub knowledge_cutoff: String,
    /// Local materialization root; it is deliberately excluded from the manifest.
    pub source_root: PathBuf,
    /// Explicit artifact membership. Directory discovery is not accepted.
    pub artifacts: Vec<ArtifactBuildSpec>,
}

/// One explicitly selected artifact before its bytes are frozen.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactBuildSpec {
    /// Logical dataset identity.
    pub dataset: String,
    /// Normalized path relative to the supplied materialization root.
    pub relative_path: PathBuf,
    /// Stable physical encoding, such as `parquet` or `csv.lz4`.
    pub format: String,
    /// Provider-owned schema or decoder identity.
    pub schema_id: String,
    /// Inclusive event-time coverage start, in RFC 3339 form.
    pub event_start: String,
    /// Exclusive event-time coverage end, in RFC 3339 form.
    pub event_end: String,
}

/// Maturity of a generation.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GenerationStatus {
    /// Byte-pinned input suitable only for explicitly opted-in exploration.
    Exploratory,
    /// Provider-validated data eligible for normal research consumption.
    Qualified,
}

/// Portable immutable generation manifest.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenerationManifest {
    /// Manifest schema identity.
    pub schema: String,
    /// Stable immutable generation identity.
    pub generation_id: String,
    /// Provider owning the source semantics.
    pub provider: String,
    /// Maturity enforced by downstream consumers.
    pub status: GenerationStatus,
    /// Git revision used to construct the generation.
    pub code_revision: String,
    /// Whether generation construction used uncommitted code.
    pub code_dirty: bool,
    /// Latest information allowed into the generation.
    pub knowledge_cutoff: String,
    /// Sorted, explicit artifact membership.
    pub artifacts: Vec<GenerationArtifact>,
    /// Mechanical checks performed while freezing the generation.
    pub verification: GenerationVerification,
}

/// One byte-pinned generation artifact.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenerationArtifact {
    /// Logical dataset identity.
    pub dataset: String,
    /// Portable normalized path below a separately supplied materialization root.
    pub relative_path: String,
    /// Stable physical encoding.
    pub format: String,
    /// Provider-owned schema or decoder identity.
    pub schema_id: String,
    /// Inclusive event-time coverage start.
    pub event_start: String,
    /// Exclusive event-time coverage end.
    pub event_end: String,
    /// File length in bytes.
    pub bytes: u64,
    /// Lowercase SHA-256 digest of the exact file bytes.
    pub sha256: String,
}

/// Mechanical evidence emitted by the builder.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenerationVerification {
    /// Digest algorithm used for all artifacts.
    pub digest_algorithm: String,
    /// Number of artifacts successfully inspected and hashed.
    pub artifact_count: u64,
    /// Sum of artifact byte lengths.
    pub total_bytes: u64,
}

/// Provider-owned qualification decision for one exact generation.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QualificationDecision {
    /// Provider semantic and quality rules accepted the generation.
    Qualified,
    /// Provider semantic or quality rules rejected the generation.
    Rejected,
}

/// Exact semantic documents bound by one provider quality report.
#[derive(Clone, Copy, Debug)]
pub struct QualificationDocuments<'a> {
    /// Provider schema contract bytes.
    pub provider_schema: &'a [u8],
    /// Upstream lineage evidence bytes.
    pub lineage: &'a [u8],
    /// Information-availability policy bytes.
    pub availability_policy: &'a [u8],
    /// Cross-runtime economic-event schema bytes.
    pub economic_event_schema: &'a [u8],
}

/// Portable provider quality report consumed by Corsair.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QualityReport {
    /// Quality-report schema identity.
    pub schema: String,
    /// Exact generation identity.
    pub generation_id: String,
    /// SHA-256 identity of the published generation manifest bytes.
    pub dataset_manifest_digest: String,
    /// SHA-256 identity of the provider schema contract.
    pub provider_schema_digest: String,
    /// SHA-256 identity of upstream lineage evidence.
    pub lineage_digest: String,
    /// SHA-256 identity of the information-availability policy.
    pub availability_policy_digest: String,
    /// SHA-256 identity of the economic-event schema.
    pub economic_event_schema_digest: String,
    /// Provider-owned decision.
    pub decision: QualificationDecision,
    /// Canonically sorted unique warnings or rejection reasons.
    pub reason_codes: Vec<String>,
    /// Atomic publication time in UTC RFC 3339 form.
    pub generation_published_at: String,
}

/// Exact canonical bytes for one manifest and its bound provider quality report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QualifiedGenerationPublication {
    /// Manifest with status derived from the provider decision.
    pub manifest: GenerationManifest,
    /// Provider quality report bound to the exact manifest bytes.
    pub quality_report: QualityReport,
    /// Compact deterministic manifest JSON bytes.
    pub manifest_bytes: Vec<u8>,
    /// Compact deterministic quality-report JSON bytes.
    pub quality_report_bytes: Vec<u8>,
}

/// Failure to freeze an exploratory generation.
#[derive(Debug, Error)]
pub enum GenerationError {
    /// The build specification violates the contract.
    #[error("invalid generation build specification: {0}")]
    Invalid(String),
    /// An artifact could not be inspected or hashed.
    #[error("inspect generation artifact {path}: {source}")]
    Io {
        /// Artifact path involved in the failure.
        path: PathBuf,
        /// Underlying filesystem error.
        source: std::io::Error,
    },
}

/// Freezes an explicitly enumerated generation as exploratory.
///
/// This generic builder proves byte identity and membership only. It cannot emit a
/// qualified generation because source-specific decoding and quality rules belong
/// to the provider crate.
///
/// # Errors
///
/// Returns an error for unsafe or duplicate paths, invalid identities or intervals,
/// non-regular files, symlinks, I/O failures, and size overflow.
pub fn build_exploratory_generation(
    spec: &GenerationBuildSpec,
) -> Result<GenerationManifest, GenerationError> {
    validate_build_spec(spec)?;
    let mut seen = HashSet::new();
    let mut artifacts = Vec::with_capacity(spec.artifacts.len());
    let mut total_bytes = 0_u64;

    for requested in &spec.artifacts {
        let relative_path = normalized_relative_path(&requested.relative_path)?;
        if !seen.insert(relative_path.clone()) {
            return Err(GenerationError::Invalid(format!(
                "duplicate artifact path {relative_path:?}"
            )));
        }
        let path = spec.source_root.join(&requested.relative_path);
        let metadata = fs::symlink_metadata(&path).map_err(|source| GenerationError::Io {
            path: path.clone(),
            source,
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(GenerationError::Invalid(format!(
                "artifact {relative_path:?} must be a regular file, not a symlink"
            )));
        }
        let bytes = metadata.len();
        total_bytes = total_bytes.checked_add(bytes).ok_or_else(|| {
            GenerationError::Invalid("total artifact byte length overflowed u64".to_owned())
        })?;
        artifacts.push(GenerationArtifact {
            dataset: requested.dataset.clone(),
            relative_path,
            format: requested.format.clone(),
            schema_id: requested.schema_id.clone(),
            event_start: requested.event_start.clone(),
            event_end: requested.event_end.clone(),
            bytes,
            sha256: sha256_file(&path)?,
        });
    }
    artifacts.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    let artifact_count = u64::try_from(artifacts.len()).map_err(|_| {
        GenerationError::Invalid("artifact count cannot be represented as u64".to_owned())
    })?;

    Ok(GenerationManifest {
        schema: MANIFEST_SCHEMA.to_owned(),
        generation_id: spec.generation_id.clone(),
        provider: spec.provider.clone(),
        status: GenerationStatus::Exploratory,
        code_revision: spec.code_revision.clone(),
        code_dirty: spec.code_dirty,
        knowledge_cutoff: spec.knowledge_cutoff.clone(),
        artifacts,
        verification: GenerationVerification {
            digest_algorithm: "sha256".to_owned(),
            artifact_count,
            total_bytes,
        },
    })
}

/// Publishes deterministic generation and provider-quality-report bytes.
///
/// Source-specific provider code must complete its semantic and quality checks
/// before choosing the decision. This source-neutral function only enforces
/// publication invariants and binds the exact semantic document bytes.
///
/// # Errors
///
/// Returns an error for a non-exploratory input, dirty qualified input,
/// malformed reasons or publication time, empty or oversized semantic
/// documents, and serialization failure.
pub fn publish_generation_qualification(
    exploratory: &GenerationManifest,
    decision: QualificationDecision,
    mut reason_codes: Vec<String>,
    generation_published_at: String,
    documents: QualificationDocuments<'_>,
) -> Result<QualifiedGenerationPublication, GenerationError> {
    if exploratory.status != GenerationStatus::Exploratory {
        return Err(GenerationError::Invalid(
            "qualification input must be an exploratory generation".to_owned(),
        ));
    }
    if decision == QualificationDecision::Qualified && exploratory.code_dirty {
        return Err(GenerationError::Invalid(
            "dirty provider code cannot publish a qualified generation".to_owned(),
        ));
    }
    validate_timestamp("generation_published_at", &generation_published_at)?;
    validate_qualification_documents(documents)?;
    for reason in &reason_codes {
        validate_token("quality reason code", reason)?;
    }
    reason_codes.sort();
    if reason_codes.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(GenerationError::Invalid(
            "quality reason codes must be unique".to_owned(),
        ));
    }
    if decision == QualificationDecision::Rejected && reason_codes.is_empty() {
        return Err(GenerationError::Invalid(
            "rejected generation requires at least one reason code".to_owned(),
        ));
    }

    let mut manifest = exploratory.clone();
    manifest.status = match decision {
        QualificationDecision::Qualified => GenerationStatus::Qualified,
        QualificationDecision::Rejected => GenerationStatus::Exploratory,
    };
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|error| GenerationError::Invalid(format!("serialize manifest: {error}")))?;
    let quality_report = QualityReport {
        schema: QUALITY_REPORT_SCHEMA.to_owned(),
        generation_id: manifest.generation_id.clone(),
        dataset_manifest_digest: typed_sha256(&manifest_bytes),
        provider_schema_digest: typed_sha256(documents.provider_schema),
        lineage_digest: typed_sha256(documents.lineage),
        availability_policy_digest: typed_sha256(documents.availability_policy),
        economic_event_schema_digest: typed_sha256(documents.economic_event_schema),
        decision,
        reason_codes,
        generation_published_at,
    };
    let quality_report_bytes = serde_json::to_vec(&quality_report)
        .map_err(|error| GenerationError::Invalid(format!("serialize quality report: {error}")))?;
    Ok(QualifiedGenerationPublication {
        manifest,
        quality_report,
        manifest_bytes,
        quality_report_bytes,
    })
}

fn validate_qualification_documents(
    documents: QualificationDocuments<'_>,
) -> Result<(), GenerationError> {
    for (name, bytes) in [
        ("provider schema", documents.provider_schema),
        ("lineage", documents.lineage),
        ("availability policy", documents.availability_policy),
        ("economic event schema", documents.economic_event_schema),
    ] {
        if bytes.is_empty() {
            return Err(GenerationError::Invalid(format!(
                "{name} document must not be empty"
            )));
        }
        if bytes.len() > MAX_QUALIFICATION_DOCUMENT_BYTES {
            return Err(GenerationError::Invalid(format!(
                "{name} document exceeds {MAX_QUALIFICATION_DOCUMENT_BYTES} bytes"
            )));
        }
    }
    Ok(())
}

fn typed_sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn validate_build_spec(spec: &GenerationBuildSpec) -> Result<(), GenerationError> {
    if spec.schema != BUILD_SPEC_SCHEMA {
        return Err(GenerationError::Invalid(format!(
            "unsupported schema {:?}; expected {BUILD_SPEC_SCHEMA:?}",
            spec.schema
        )));
    }
    validate_token("generation_id", &spec.generation_id)?;
    validate_token("provider", &spec.provider)?;
    if spec.code_revision.len() != 40
        || !spec
            .code_revision
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(GenerationError::Invalid(
            "code_revision must be a 40-character hexadecimal Git revision".to_owned(),
        ));
    }
    validate_timestamp("knowledge_cutoff", &spec.knowledge_cutoff)?;
    if !spec.source_root.is_absolute() {
        return Err(GenerationError::Invalid(
            "source_root must be absolute".to_owned(),
        ));
    }
    if spec.artifacts.is_empty() {
        return Err(GenerationError::Invalid(
            "at least one artifact is required".to_owned(),
        ));
    }
    for artifact in &spec.artifacts {
        validate_token("dataset", &artifact.dataset)?;
        validate_token("format", &artifact.format)?;
        validate_token("schema_id", &artifact.schema_id)?;
        let event_start = validate_timestamp("event_start", &artifact.event_start)?;
        let event_end = validate_timestamp("event_end", &artifact.event_end)?;
        if event_start >= event_end {
            return Err(GenerationError::Invalid(format!(
                "artifact {} event_start must precede event_end",
                artifact.relative_path.display()
            )));
        }
    }
    Ok(())
}

fn validate_token(field: &str, value: &str) -> Result<(), GenerationError> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(GenerationError::Invalid(format!(
            "{field} must be a non-empty portable identifier"
        )));
    }
    Ok(())
}

fn validate_timestamp(field: &str, value: &str) -> Result<DateTime<FixedOffset>, GenerationError> {
    if !value.ends_with('Z') {
        return Err(GenerationError::Invalid(format!(
            "{field} must be a UTC RFC 3339 timestamp ending in Z"
        )));
    }
    DateTime::parse_from_rfc3339(value)
        .map_err(|error| GenerationError::Invalid(format!("{field} must be RFC 3339: {error}")))
}

fn normalized_relative_path(path: &Path) -> Result<String, GenerationError> {
    super::validate_relative_path(path)
        .map_err(|error| GenerationError::Invalid(error.to_string()))?;
    super::slash_path(path).map_err(|error| GenerationError::Invalid(error.to_string()))
}

fn sha256_file(path: &Path) -> Result<String, GenerationError> {
    let file = File::open(path).map_err(|source| GenerationError::Io {
        path: path.to_owned(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024].into_boxed_slice();
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|source| GenerationError::Io {
                path: path.to_owned(),
                source,
            })?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
mod tests {
    use super::{
        ArtifactBuildSpec, BUILD_SPEC_SCHEMA, GenerationBuildSpec, GenerationStatus,
        QualificationDecision, QualificationDocuments, QualityReport, build_exploratory_generation,
        publish_generation_qualification,
    };
    use std::fs;
    use std::path::PathBuf;

    fn spec(root: PathBuf, relative_path: PathBuf) -> GenerationBuildSpec {
        GenerationBuildSpec {
            schema: BUILD_SPEC_SCHEMA.to_owned(),
            generation_id: "hyperliquid-may-2026".to_owned(),
            provider: "hyperliquid".to_owned(),
            code_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            code_dirty: true,
            knowledge_cutoff: "2026-06-01T00:00:00Z".to_owned(),
            source_root: root,
            artifacts: vec![ArtifactBuildSpec {
                dataset: "perp_fills".to_owned(),
                relative_path,
                format: "parquet".to_owned(),
                schema_id: "hydromancer-perp-fills/v2".to_owned(),
                event_start: "2026-05-01T00:00:00Z".to_owned(),
                event_end: "2026-05-02T00:00:00Z".to_owned(),
            }],
        }
    }

    #[test]
    fn freezes_sorted_byte_identity_without_local_root() {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::create_dir(directory.path().join("fills")).expect("dataset directory");
        fs::write(directory.path().join("fills/day.parquet"), b"fixture")
            .expect("fixture artifact");
        let manifest = build_exploratory_generation(&spec(
            directory.path().to_owned(),
            PathBuf::from("fills/day.parquet"),
        ))
        .expect("valid manifest");

        assert_eq!(manifest.status, GenerationStatus::Exploratory);
        assert_eq!(manifest.verification.artifact_count, 1);
        assert_eq!(manifest.verification.total_bytes, 7);
        assert_eq!(manifest.artifacts[0].sha256.len(), 64);
        let json = serde_json::to_string(&manifest).expect("serialize manifest");
        assert!(!json.contains(directory.path().to_string_lossy().as_ref()));
    }

    #[test]
    fn publishes_corsair_compatible_quality_evidence_from_exact_bytes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::write(directory.path().join("day.parquet"), b"fixture").expect("fixture artifact");
        let mut build_spec = spec(directory.path().to_owned(), PathBuf::from("day.parquet"));
        build_spec.code_dirty = false;
        let exploratory =
            build_exploratory_generation(&build_spec).expect("exploratory generation");
        let documents = QualificationDocuments {
            provider_schema: br#"{"schema":"hyperliquid/v1"}"#,
            lineage: br#"{"source":"official-archive"}"#,
            availability_policy: br#"{"available_at":"received_at"}"#,
            economic_event_schema: br#"{"event":"trade"}"#,
        };
        let publication = publish_generation_qualification(
            &exploratory,
            QualificationDecision::Qualified,
            vec!["coverage-warning".to_owned()],
            "2026-06-02T00:00:00Z".to_owned(),
            documents,
        )
        .expect("qualified publication");

        assert_eq!(publication.manifest.status, GenerationStatus::Qualified);
        assert_eq!(
            publication.quality_report.schema,
            "carrack-quality-report/v1"
        );
        assert_eq!(
            publication.quality_report.dataset_manifest_digest,
            super::typed_sha256(&publication.manifest_bytes)
        );
        assert_eq!(
            serde_json::from_slice::<QualityReport>(&publication.quality_report_bytes)
                .expect("strict report round trip"),
            publication.quality_report
        );
    }

    #[test]
    fn rejection_stays_exploratory_and_canonicalizes_reason_order() {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::write(directory.path().join("day.parquet"), b"fixture").expect("fixture artifact");
        let exploratory = build_exploratory_generation(&spec(
            directory.path().to_owned(),
            PathBuf::from("day.parquet"),
        ))
        .expect("exploratory generation");
        let documents = QualificationDocuments {
            provider_schema: b"schema",
            lineage: b"lineage",
            availability_policy: b"availability",
            economic_event_schema: b"event",
        };
        let publication = publish_generation_qualification(
            &exploratory,
            QualificationDecision::Rejected,
            vec!["z-gap".to_owned(), "a-coverage".to_owned()],
            "2026-06-02T00:00:00Z".to_owned(),
            documents,
        )
        .expect("rejected publication");
        assert_eq!(publication.manifest.status, GenerationStatus::Exploratory);
        assert_eq!(
            publication.quality_report.reason_codes,
            ["a-coverage", "z-gap"]
        );
    }

    #[test]
    fn rejects_parent_relative_and_symlink_membership() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let error = build_exploratory_generation(&spec(
            directory.path().to_owned(),
            PathBuf::from("../escape"),
        ))
        .expect_err("unsafe path must fail");
        assert!(error.to_string().contains("normalized relative"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::write(directory.path().join("target"), b"fixture").expect("target");
            symlink(
                directory.path().join("target"),
                directory.path().join("link"),
            )
            .expect("symlink");
            let error = build_exploratory_generation(&spec(
                directory.path().to_owned(),
                PathBuf::from("link"),
            ))
            .expect_err("symlink must fail");
            assert!(error.to_string().contains("regular file"));
        }
    }
}
