//! Credential-free validation of finite-worker restart state.

use crate::ledger::{ObjectRecord, source_identity};
use crate::sharding::WorkerSourceObject;
use regex::Regex;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use thiserror::Error;

/// Circuit breakers applied before a resumed worker constructs network clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResumeLimits {
    /// Maximum source bytes assigned to this worker.
    pub maximum_source_bytes: u64,
    /// Maximum destination bytes assigned to this worker.
    pub maximum_destination_bytes: u64,
    /// Maximum selected object count.
    pub maximum_objects: u64,
    /// Maximum single-object size.
    pub maximum_object_bytes: u64,
}

/// Local state and deterministic selection required for resume validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResumeConfig {
    /// Immutable finite run identity.
    pub run_id: String,
    /// Immutable source manifest.
    pub manifest_path: PathBuf,
    /// Optional expected digest compiled into a finite job.
    pub expected_manifest_sha256: Option<String>,
    /// Append-only local worker ledger.
    pub ledger_path: PathBuf,
    /// Expected destination bucket.
    pub destination_bucket: String,
    /// Expected normalized destination prefix.
    pub destination_prefix: String,
    /// Newest-first object limit; zero selects all.
    pub newest: usize,
    /// Zero-based deterministic shard index.
    pub shard_index: usize,
    /// Deterministic shard count.
    pub shard_count: usize,
    /// Pre-network circuit breakers.
    pub limits: ResumeLimits,
}

/// Exact local state accepted for a network-free worker restart.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ResumeVerification {
    /// Stable verification schema.
    pub schema: &'static str,
    /// Validated finite run identity.
    pub run_id: String,
    /// SHA-256 of the exact manifest bytes.
    pub manifest_sha256: String,
    /// Selected shard index.
    pub shard_index: usize,
    /// Deterministic shard count.
    pub shard_count: usize,
    /// Objects selected for this worker.
    pub selected_objects: usize,
    /// Objects already represented by valid ledger records.
    pub completed_objects: usize,
    /// Source bytes already consumed by accepted records.
    pub prior_source_bytes: u64,
    /// Destination bytes already sent by accepted records.
    pub prior_destination_bytes: u64,
    /// Confirms no network client was needed for the proof.
    pub requires_no_network_clients: bool,
}

/// Validates exactly the local manifest and ledger state trusted on restart.
///
/// # Errors
///
/// Returns an error for incomplete configuration, manifest or digest drift,
/// invalid deterministic selection, exceeded limits, malformed ledgers,
/// duplicate records, destination disagreement, or accounting overflow.
pub fn verify_resume(config: &ResumeConfig) -> Result<ResumeVerification, Error> {
    validate_config(config)?;
    let (manifest_sha256, objects) = selected_objects(config)?;
    if config
        .expected_manifest_sha256
        .as_deref()
        .is_some_and(|expected| expected != manifest_sha256)
    {
        return invalid("manifest SHA-256 mismatch");
    }
    validate_selection(&objects, config.limits)?;
    let records = crate::ledger::read(&config.ledger_path)
        .map_err(|error| Error::Ledger(error.to_string()))?;
    let expected = objects
        .iter()
        .map(|object| (source_identity(object), object))
        .collect::<HashMap<_, _>>();
    let mut completed = HashSet::with_capacity(records.len());
    let mut source_bytes = 0_u64;
    let mut destination_bytes = 0_u64;
    for record in records {
        let identity = source_identity(&record.source);
        if expected.get(&identity).copied() != Some(&record.source) {
            return invalid(format!(
                "ledger contains an object outside the selected manifest: {identity}"
            ));
        }
        if !completed.insert(identity.clone()) {
            return invalid(format!("duplicate completed ledger record for {identity}"));
        }
        crate::ledger::validate(&record, &config.run_id, &manifest_sha256)
            .map_err(|error| Error::Ledger(error.to_string()))?;
        validate_destination(config, &record, &identity)?;
        source_bytes = checked_add(source_bytes, record.source_bytes_read, "source bytes")?;
        destination_bytes = checked_add(
            destination_bytes,
            record.destination_bytes_sent,
            "destination bytes",
        )?;
    }
    Ok(ResumeVerification {
        schema: "carrack-resume-verification/v1",
        run_id: config.run_id.clone(),
        manifest_sha256,
        shard_index: config.shard_index,
        shard_count: config.shard_count,
        selected_objects: objects.len(),
        completed_objects: completed.len(),
        prior_source_bytes: source_bytes,
        prior_destination_bytes: destination_bytes,
        requires_no_network_clients: true,
    })
}

pub(crate) fn selected_objects(
    config: &ResumeConfig,
) -> Result<(String, Vec<WorkerSourceObject>), Error> {
    let (manifest_sha256, mut objects) = read_manifest(&config.manifest_path)?;
    sort_newest_first(&mut objects);
    if config.newest > 0 && config.newest < objects.len() {
        objects.truncate(config.newest);
    }
    let objects = select_shard(objects, config.shard_index, config.shard_count)?;
    Ok((manifest_sha256, objects))
}

fn validate_config(config: &ResumeConfig) -> Result<(), Error> {
    if config.run_id.is_empty()
        || config.manifest_path.as_os_str().is_empty()
        || config.ledger_path.as_os_str().is_empty()
    {
        return invalid("run ID, manifest, and ledger are required");
    }
    if config.destination_bucket.is_empty()
        || config.destination_prefix.trim_matches('/').is_empty()
    {
        return invalid("destination bucket and prefix are required");
    }
    if config.shard_count == 0 || config.shard_index >= config.shard_count {
        return invalid("shard-count must be positive and shard-index must be in [0, shard-count)");
    }
    Ok(())
}

fn read_manifest(path: &Path) -> Result<(String, Vec<WorkerSourceObject>), Error> {
    let content = std::fs::read(path)?;
    let digest = hex::encode(Sha256::digest(&content));
    let mut objects = Vec::new();
    for line in BufReader::new(content.as_slice()).lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let object: WorkerSourceObject = serde_json::from_str(&line)?;
        if object.bucket.is_empty() || object.key.is_empty() || object.size > i64::MAX as u64 {
            return invalid("invalid manifest object");
        }
        objects.push(object);
    }
    if objects.is_empty() {
        return invalid("manifest is empty");
    }
    Ok((digest, objects))
}

fn validate_selection(objects: &[WorkerSourceObject], limits: ResumeLimits) -> Result<(), Error> {
    if limits.maximum_source_bytes == 0
        || limits.maximum_destination_bytes == 0
        || limits.maximum_objects == 0
        || limits.maximum_object_bytes == 0
    {
        return invalid("all circuit-breaker limits must be positive");
    }
    let count = u64::try_from(objects.len())
        .map_err(|_| Error::Invalid("object count overflows u64".to_owned()))?;
    if count > limits.maximum_objects {
        return invalid("object circuit breaker exceeded");
    }
    let mut bytes = 0_u64;
    for object in objects {
        if object.size > limits.maximum_object_bytes {
            return invalid(format!("object-size circuit breaker for {}", object.key));
        }
        bytes = checked_add(bytes, object.size, "selected object bytes")?;
    }
    if bytes > limits.maximum_source_bytes || bytes > limits.maximum_destination_bytes {
        return invalid(format!("byte circuit breaker: selected {bytes} bytes"));
    }
    Ok(())
}

fn validate_destination(
    config: &ResumeConfig,
    record: &ObjectRecord,
    identity: &str,
) -> Result<(), Error> {
    let prefix = config.destination_prefix.trim_matches('/');
    let expected_key = format!("{prefix}/{}/{}", record.source.bucket, record.source.key);
    if record.destination_bucket != config.destination_bucket
        || record.destination_key != expected_key
    {
        return invalid(format!(
            "completed ledger destination mismatch for {identity}"
        ));
    }
    Ok(())
}

fn sort_newest_first(objects: &mut [WorkerSourceObject]) {
    objects.sort_by(|left, right| {
        priority_time(right)
            .cmp(&priority_time(left))
            .then_with(|| right.key.cmp(&left.key))
    });
}

fn priority_time(object: &WorkerSourceObject) -> Option<chrono::DateTime<chrono::Utc>> {
    static DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:^|[/=_-])(20[0-9]{2})-?([01][0-9])-?([0-3][0-9])(?:[T/_.-]|$)")
            .expect("valid date regex")
    });
    DATE.captures(&object.key)
        .and_then(|captures| {
            chrono::NaiveDate::parse_from_str(
                &format!("{}{}{}", &captures[1], &captures[2], &captures[3]),
                "%Y%m%d",
            )
            .ok()
            .and_then(|date| date.and_hms_opt(0, 0, 0))
            .map(|value| value.and_utc())
        })
        .or_else(|| {
            object
                .last_modified
                .as_deref()
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                .map(|value| value.with_timezone(&chrono::Utc))
        })
}

fn select_shard(
    objects: Vec<WorkerSourceObject>,
    shard_index: usize,
    shard_count: usize,
) -> Result<Vec<WorkerSourceObject>, Error> {
    if shard_count == 1 {
        return Ok(objects);
    }
    let mut shards = vec![Vec::new(); shard_count];
    let mut bytes = vec![0_u64; shard_count];
    for object in objects {
        let selected = bytes
            .iter()
            .enumerate()
            .min_by_key(|(_, size)| *size)
            .map_or(0, |(index, _)| index);
        bytes[selected] = checked_add(bytes[selected], object.size, "shard bytes")?;
        shards[selected].push(object);
    }
    Ok(std::mem::take(&mut shards[shard_index]))
}

fn checked_add(total: u64, value: u64, field: &str) -> Result<u64, Error> {
    let sum = total
        .checked_add(value)
        .filter(|sum| i64::try_from(*sum).is_ok())
        .ok_or_else(|| Error::Invalid(format!("{field} overflow int64")))?;
    Ok(sum)
}

fn invalid<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::Invalid(message.into()))
}

/// Resume-state verification failure.
#[derive(Debug, Error)]
pub enum Error {
    /// Local state or deterministic selection violated the worker contract.
    #[error("resume verification rejected: {0}")]
    Invalid(String),
    /// Reading the manifest or ledger failed.
    #[error("resume verification I/O: {0}")]
    Io(#[from] std::io::Error),
    /// A manifest record could not be decoded.
    #[error("resume verification JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// A shared ledger invariant was violated.
    #[error("resume verification ledger: {0}")]
    Ledger(String),
}

#[cfg(test)]
mod tests {
    use super::{ResumeConfig, ResumeLimits, verify_resume};
    use sha2::{Digest as _, Sha256};

    #[test]
    fn accepts_valid_completed_state_without_network_clients() {
        let directory = tempfile::tempdir().expect("tempdir");
        let manifest = directory.path().join("manifest.jsonl");
        let content = b"{\"bucket\":\"b\",\"key\":\"k\",\"size\":1}\n";
        std::fs::write(&manifest, content).expect("manifest");
        let digest = hex::encode(Sha256::digest(content));
        let ledger = directory.path().join("ledger.jsonl");
        std::fs::write(&ledger, format!("{{\"schema\":\"carrack-raw-mirror-object/v1\",\"run_id\":\"run\",\"source_manifest_sha256\":\"{digest}\",\"source\":{{\"bucket\":\"b\",\"key\":\"k\",\"size\":1}},\"destination_bucket\":\"destination\",\"destination_key\":\"sources/b/k\",\"destination_etag\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"destination_action\":\"uploaded\",\"size\":1,\"md5\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"source_bytes_read\":1,\"destination_bytes_sent\":1}}\n")).expect("ledger");
        let verification = verify_resume(&ResumeConfig {
            run_id: "run".to_owned(),
            manifest_path: manifest,
            expected_manifest_sha256: Some(digest),
            ledger_path: ledger,
            destination_bucket: "destination".to_owned(),
            destination_prefix: "sources".to_owned(),
            newest: 0,
            shard_index: 0,
            shard_count: 1,
            limits: ResumeLimits {
                maximum_source_bytes: 2,
                maximum_destination_bytes: 2,
                maximum_objects: 1,
                maximum_object_bytes: 1,
            },
        })
        .expect("valid resume");
        assert_eq!(verification.completed_objects, 1);
        assert!(verification.requires_no_network_clients);
    }
}
