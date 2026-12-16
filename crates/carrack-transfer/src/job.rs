//! Strict validation for immutable finite Lightsail transfer assignments.

use crate::sharding::WorkerSourceObject;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::io::{BufRead as _, BufReader};
use std::path::{Component, Path};
use std::sync::LazyLock;
use thiserror::Error;
use url::Url;

/// Stable schema retained across finite-worker generations.
pub const TRANSFER_JOB_SCHEMA: &str = "carrack-lightsail-transfer-job/v1";

static RUN_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]{2,127}$").expect("static run ID regex"));

/// One immutable, finite assignment compiled by the control plane.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferJob {
    /// Stable schema discriminator.
    pub schema: String,
    /// Filesystem-safe finite assignment identity.
    pub job_id: String,
    /// Parent campaign identity.
    pub campaign_id: String,
    /// Control-plane creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Earliest permitted execution timestamp.
    pub not_before: DateTime<Utc>,
    /// Exclusive execution deadline.
    pub deadline: DateTime<Utc>,
    /// Fixed executor manifest path.
    pub manifest_path: String,
    /// Lowercase SHA-256 of the exact manifest bytes.
    pub manifest_sha256: String,
    /// Fixed durable ledger path.
    pub ledger_path: String,
    /// Fixed private staging directory.
    pub work_directory: String,
    /// AWS source region.
    pub source_region: String,
    /// Whether source requests must acknowledge Requester Pays.
    pub requester_pays: bool,
    /// Plain HTTPS destination S3 origin.
    pub destination_endpoint: String,
    /// Destination R2 bucket.
    pub destination_bucket: String,
    /// Relative destination object prefix.
    pub destination_prefix: String,
    /// Relative durable checkpoint object key.
    pub checkpoint_key: String,
    /// Completed object interval between checkpoints.
    pub checkpoint_every: u64,
    /// Exact assigned object count.
    pub expected_objects: u64,
    /// Exact assigned source byte count.
    pub expected_bytes: u64,
    /// Maximum attempted source bytes.
    pub maximum_source_bytes: u64,
    /// Maximum attempted destination bytes.
    pub maximum_destination_bytes: u64,
    /// Maximum selected objects.
    pub maximum_objects: u64,
    /// Maximum size of any selected object.
    pub maximum_object_bytes: u64,
}

/// Credential-free proof emitted after validating a job and its exact manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct JobValidation {
    /// Stable validation schema.
    pub schema: &'static str,
    /// Validated assignment identity.
    pub job_id: String,
    /// Validated exact manifest digest.
    pub manifest_sha256: String,
    /// Validated exact object count.
    pub expected_objects: u64,
    /// Validated exact byte count.
    pub expected_bytes: u64,
    /// Confirms validation happens before constructing credentialed clients.
    pub requires_no_credentials: bool,
}

/// Loads a remote job whose manifest is already at the fixed executor path.
///
/// # Errors
///
/// Returns an error for malformed assignments, unsafe fields, inactive time
/// windows, manifest disagreement, exceeded limits, or I/O failure.
pub fn load_transfer_job(path: &Path, now: DateTime<Utc>) -> Result<TransferJob, Error> {
    load(path, None, now)
}

/// Validates a final remote job using the controller's local immutable manifest.
///
/// # Errors
///
/// Returns the same errors as [`load_transfer_job`] and rejects an empty
/// controller manifest path.
pub fn load_transfer_job_for_manifest(
    path: &Path,
    manifest_path: &Path,
    now: DateTime<Utc>,
) -> Result<TransferJob, Error> {
    if manifest_path.as_os_str().is_empty() {
        return Err(Error::Invalid(
            "controller-local job manifest path is required".to_owned(),
        ));
    }
    load(path, Some(manifest_path), now)
}

impl TransferJob {
    /// Produces the stable, credential-free validation response.
    #[must_use]
    pub fn validation(&self) -> JobValidation {
        JobValidation {
            schema: "carrack-transfer-job-validation/v1",
            job_id: self.job_id.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            expected_objects: self.expected_objects,
            expected_bytes: self.expected_bytes,
            requires_no_credentials: true,
        }
    }

    fn validate(&self, now: DateTime<Utc>) -> Result<(), Error> {
        if self.schema != TRANSFER_JOB_SCHEMA {
            return invalid(format!("unsupported transfer job schema {:?}", self.schema));
        }
        if !RUN_ID.is_match(&self.job_id) || !RUN_ID.is_match(&self.campaign_id) {
            return invalid("transfer job and campaign IDs must be filesystem-safe run IDs");
        }
        let required = [
            ("job_id", self.job_id.as_str()),
            ("campaign_id", self.campaign_id.as_str()),
            ("manifest_path", self.manifest_path.as_str()),
            ("manifest_sha256", self.manifest_sha256.as_str()),
            ("ledger_path", self.ledger_path.as_str()),
            ("work_directory", self.work_directory.as_str()),
            ("source_region", self.source_region.as_str()),
            ("destination_endpoint", self.destination_endpoint.as_str()),
            ("destination_bucket", self.destination_bucket.as_str()),
            ("destination_prefix", self.destination_prefix.as_str()),
        ];
        if let Some((field, _)) = required.iter().find(|(_, value)| value.is_empty()) {
            return invalid(format!("transfer job {field} is required"));
        }
        let manifest = format!("/etc/carrack/jobs/{}/manifest.jsonl", self.job_id);
        let state = format!("/var/lib/carrack/jobs/{}", self.job_id);
        if self.manifest_path != manifest
            || self.ledger_path != format!("{state}/ledger.jsonl")
            || self.work_directory != format!("{state}/work")
        {
            return invalid("transfer job paths must remain inside the fixed job directories");
        }
        validate_origin(&self.destination_endpoint)?;
        if !is_clean_relative(&self.destination_prefix, false) {
            return invalid("transfer job destination_prefix is invalid");
        }
        if !is_clean_relative(&self.checkpoint_key, true) {
            return invalid("transfer job checkpoint_key is invalid");
        }
        if self.manifest_sha256.len() != 64
            || !self
                .manifest_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return invalid("transfer job manifest_sha256 must be lowercase SHA-256");
        }
        if self.not_before < self.created_at || self.deadline <= self.not_before {
            return invalid("transfer job timestamp order is invalid");
        }
        if now < self.not_before {
            return invalid("transfer job is not active yet");
        }
        if now >= self.deadline {
            return invalid("transfer job deadline has passed");
        }
        if self.checkpoint_every == 0
            || self.expected_objects == 0
            || self.expected_bytes == 0
            || self.maximum_source_bytes == 0
            || self.maximum_destination_bytes == 0
            || self.maximum_objects == 0
            || self.maximum_object_bytes == 0
        {
            return invalid("transfer job limits must be positive");
        }
        if self.expected_objects > self.maximum_objects
            || self.expected_bytes > self.maximum_source_bytes
            || self.expected_bytes > self.maximum_destination_bytes
        {
            return invalid("transfer job exact assignment exceeds its circuit breakers");
        }
        Ok(())
    }
}

fn load(
    job_path: &Path,
    controller_manifest: Option<&Path>,
    now: DateTime<Utc>,
) -> Result<TransferJob, Error> {
    let content = std::fs::read(job_path)?;
    let mut deserializer = serde_json::Deserializer::from_slice(&content);
    let job = TransferJob::deserialize(&mut deserializer)?;
    deserializer.end()?;
    job.validate(now)?;
    let manifest_path = controller_manifest.unwrap_or_else(|| Path::new(&job.manifest_path));
    let content = std::fs::read(manifest_path)?;
    let digest = hex::encode(Sha256::digest(&content));
    if digest != job.manifest_sha256 {
        return invalid("job manifest SHA-256 mismatch before credentials");
    }
    let objects = read_manifest(&content)?;
    let object_count = u64::try_from(objects.len())
        .map_err(|_| Error::Invalid("job manifest object count overflows u64".to_owned()))?;
    if object_count != job.expected_objects {
        return invalid(format!(
            "job manifest contains {object_count} objects, expected {}",
            job.expected_objects
        ));
    }
    let mut identities = HashSet::with_capacity(objects.len());
    let mut bytes = 0_u64;
    for object in &objects {
        let identity = format!(
            "{}\0{}\0{}",
            object.bucket,
            object.key,
            object.version_id.as_deref().unwrap_or_default()
        );
        if !identities.insert(identity) {
            return invalid("job manifest contains duplicate source identity");
        }
        if object.size > i64::MAX as u64 {
            return invalid("job manifest byte total overflows int64");
        }
        bytes = bytes
            .checked_add(object.size)
            .filter(|total| i64::try_from(*total).is_ok())
            .ok_or_else(|| Error::Invalid("job manifest byte total overflows int64".to_owned()))?;
        if object.size > job.maximum_object_bytes {
            return invalid(
                "validate job limits before credentials: selected object exceeds maximum-object-bytes",
            );
        }
    }
    if bytes != job.expected_bytes {
        return invalid(format!(
            "job manifest contains {bytes} bytes, expected {}",
            job.expected_bytes
        ));
    }
    if object_count > job.maximum_objects
        || bytes > job.maximum_source_bytes
        || bytes > job.maximum_destination_bytes
    {
        return invalid("validate job limits before credentials: selected manifest exceeds limits");
    }
    Ok(job)
}

fn read_manifest(content: &[u8]) -> Result<Vec<WorkerSourceObject>, Error> {
    let mut objects = Vec::new();
    for line in BufReader::new(content).lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let object: WorkerSourceObject = serde_json::from_str(&line)?;
        if object.bucket.is_empty() || object.key.is_empty() {
            return invalid("invalid manifest object");
        }
        objects.push(object);
    }
    if objects.is_empty() {
        return invalid("manifest is empty");
    }
    Ok(objects)
}

fn validate_origin(value: &str) -> Result<(), Error> {
    let url = Url::parse(value).map_err(|_| {
        Error::Invalid("transfer job destination_endpoint must be a plain HTTPS origin".to_owned())
    })?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return invalid("transfer job destination_endpoint must be a plain HTTPS origin");
    }
    Ok(())
}

fn is_clean_relative(value: &str, allow_leading_underscore: bool) -> bool {
    if value.is_empty() || value.starts_with('/') || value.ends_with('/') || value.contains("//") {
        return false;
    }
    let clean = Path::new(value)
        .components()
        .all(|component| matches!(component, Component::Normal(_)));
    clean && (allow_leading_underscore || value != ".")
}

fn invalid<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::Invalid(message.into()))
}

/// Finite assignment validation failure.
#[derive(Debug, Error)]
pub enum Error {
    /// The assignment or manifest violates its immutable contract.
    #[error("{0}")]
    Invalid(String),
    /// Reading the assignment or manifest failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Strict JSON decoding failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::load_transfer_job_for_manifest;
    use chrono::{TimeZone as _, Utc};
    use sha2::{Digest as _, Sha256};

    #[test]
    fn validates_exact_job_without_credentials() {
        let directory = tempfile::tempdir().expect("tempdir");
        let manifest = directory.path().join("manifest.jsonl");
        let content = b"{\"bucket\":\"source\",\"key\":\"key\",\"size\":1}\n";
        std::fs::write(&manifest, content).expect("manifest");
        let digest = hex::encode(Sha256::digest(content));
        let job = directory.path().join("job.json");
        std::fs::write(
            &job,
            format!(
                r#"{{"schema":"carrack-lightsail-transfer-job/v1","job_id":"job-1","campaign_id":"campaign-1","created_at":"2026-07-22T00:00:00Z","not_before":"2026-07-22T00:30:00Z","deadline":"2026-07-24T00:00:00Z","manifest_path":"/etc/carrack/jobs/job-1/manifest.jsonl","manifest_sha256":"{digest}","ledger_path":"/var/lib/carrack/jobs/job-1/ledger.jsonl","work_directory":"/var/lib/carrack/jobs/job-1/work","source_region":"ap-northeast-1","requester_pays":false,"destination_endpoint":"https://example.invalid","destination_bucket":"raw","destination_prefix":"sources","checkpoint_key":"_control/job/ledger.jsonl","checkpoint_every":25,"expected_objects":1,"expected_bytes":1,"maximum_source_bytes":100,"maximum_destination_bytes":100,"maximum_objects":1,"maximum_object_bytes":100}}"#
            ),
        )
        .expect("job");
        let now = Utc
            .with_ymd_and_hms(2026, 7, 23, 0, 0, 0)
            .single()
            .expect("time");
        let loaded = load_transfer_job_for_manifest(&job, &manifest, now).expect("valid job");
        assert!(loaded.validation().requires_no_credentials);

        let unknown =
            std::fs::read_to_string(&job)
                .expect("read")
                .replacen('{', "{\"unknown\":true,", 1);
        std::fs::write(&job, unknown).expect("unknown job");
        assert!(load_transfer_job_for_manifest(&job, &manifest, now).is_err());
    }
}
