//! Shared parser and invariant checks for deployed finite-worker ledgers.

use crate::sharding::WorkerSourceObject;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::LazyLock;
use thiserror::Error;

pub(crate) const LEDGER_SCHEMA: &str = "carrack-raw-mirror-object/v1";
const MAX_JSONL_LINE_BYTES: usize = 4 * 1024 * 1024;

static MD5_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{32}$").expect("valid MD5 regex"));
static SHA256_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("valid SHA-256 regex"));

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ObjectRecord {
    pub(crate) schema: String,
    pub(crate) run_id: String,
    pub(crate) source_manifest_sha256: String,
    pub(crate) source: WorkerSourceObject,
    pub(crate) destination_bucket: String,
    pub(crate) destination_key: String,
    pub(crate) destination_etag: String,
    pub(crate) destination_action: String,
    pub(crate) size: u64,
    pub(crate) md5: String,
    pub(crate) sha256: String,
    pub(crate) source_bytes_read: u64,
    pub(crate) destination_bytes_sent: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) completed_at: Option<DateTime<Utc>>,
}

pub(crate) struct NewRecord<'a> {
    pub(crate) run_id: &'a str,
    pub(crate) manifest_sha256: &'a str,
    pub(crate) source: WorkerSourceObject,
    pub(crate) destination_bucket: &'a str,
    pub(crate) destination_key: String,
    pub(crate) destination_etag: String,
    pub(crate) destination_action: String,
    pub(crate) md5: String,
    pub(crate) sha256: String,
    pub(crate) source_bytes_read: u64,
    pub(crate) destination_bytes_sent: u64,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) completed_at: DateTime<Utc>,
}

impl ObjectRecord {
    pub(crate) fn new(value: NewRecord<'_>) -> Self {
        Self {
            schema: LEDGER_SCHEMA.to_owned(),
            run_id: value.run_id.to_owned(),
            source_manifest_sha256: value.manifest_sha256.to_owned(),
            size: value.source.size,
            source: value.source,
            destination_bucket: value.destination_bucket.to_owned(),
            destination_key: value.destination_key,
            destination_etag: value.destination_etag,
            destination_action: value.destination_action,
            md5: value.md5,
            sha256: value.sha256,
            source_bytes_read: value.source_bytes_read,
            destination_bytes_sent: value.destination_bytes_sent,
            started_at: Some(value.started_at),
            completed_at: Some(value.completed_at),
        }
    }
}

pub(crate) fn read(path: &Path) -> Result<Vec<ObjectRecord>, Error> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path)?;
    let mut records = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_JSONL_LINE_BYTES {
            return invalid("ledger record exceeds 4 MiB");
        }
        let record: ObjectRecord = serde_json::from_str(&line)?;
        if record.schema != LEDGER_SCHEMA {
            return invalid(format!("unsupported ledger schema {:?}", record.schema));
        }
        records.push(record);
    }
    Ok(records)
}

pub(crate) fn append(path: &Path, record: &ObjectRecord) -> Result<(), Error> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::Invalid("ledger path has no parent".to_owned()))?;
    std::fs::create_dir_all(parent)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    serde_json::to_writer(&mut file, record)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) fn validate(record: &ObjectRecord, run_id: &str, digest: &str) -> Result<(), Error> {
    if record.schema != LEDGER_SCHEMA
        || record.run_id != run_id
        || record.source_manifest_sha256 != digest
    {
        return invalid("record identity or manifest digest mismatch");
    }
    if record.size != record.source.size || record.size != record.source_bytes_read {
        return invalid(format!(
            "source byte accounting mismatch for {}",
            record.source.key
        ));
    }
    if record.size > i64::MAX as u64
        || record.destination_bytes_sent > i64::MAX as u64
        || !MD5_PATTERN.is_match(&record.md5)
        || !SHA256_PATTERN.is_match(&record.sha256)
    {
        return invalid(format!(
            "invalid checksum or size for {}",
            record.source.key
        ));
    }
    match record.destination_action.as_str() {
        "uploaded" | "raced-existing" if record.destination_bytes_sent == record.size => {}
        "adopted" if record.destination_bytes_sent == 0 => {}
        "uploaded" | "raced-existing" => {
            return invalid(format!(
                "destination byte accounting mismatch for {}",
                record.source.key
            ));
        }
        "adopted" => {
            return invalid(format!(
                "adopted record claims destination bytes for {}",
                record.source.key
            ));
        }
        other => return invalid(format!("unsupported destination action {other:?}")),
    }
    if record.destination_bucket.is_empty()
        || record.destination_key.is_empty()
        || record.destination_etag != record.md5
    {
        return invalid(format!(
            "destination identity mismatch for {}",
            record.source.key
        ));
    }
    Ok(())
}

pub(crate) fn source_identity(object: &WorkerSourceObject) -> String {
    format!(
        "{}\0{}\0{}",
        object.bucket,
        object.key,
        object.version_id.as_deref().unwrap_or_default()
    )
}

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

fn invalid<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::Invalid(message.into()))
}

#[cfg(test)]
mod tests {
    use super::{NewRecord, ObjectRecord, append, read, validate};
    use crate::sharding::WorkerSourceObject;
    use chrono::{TimeZone as _, Utc};

    #[test]
    fn append_is_immediately_readable_and_valid() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("state/ledger.jsonl");
        let now = Utc
            .with_ymd_and_hms(2026, 7, 23, 1, 2, 3)
            .single()
            .expect("time");
        let record = ObjectRecord::new(NewRecord {
            run_id: "run",
            manifest_sha256: &"a".repeat(64),
            source: WorkerSourceObject {
                bucket: "source".to_owned(),
                key: "key".to_owned(),
                size: 3,
                etag: None,
                last_modified: None,
                version_id: None,
                observed_at: String::new(),
            },
            destination_bucket: "destination",
            destination_key: "sources/source/key".to_owned(),
            destination_etag: "b".repeat(32),
            destination_action: "uploaded".to_owned(),
            md5: "b".repeat(32),
            sha256: "c".repeat(64),
            source_bytes_read: 3,
            destination_bytes_sent: 3,
            started_at: now,
            completed_at: now,
        });
        append(&path, &record).expect("append");
        let records = read(&path).expect("read");
        assert_eq!(records.len(), 1);
        validate(&records[0], "run", &"a".repeat(64)).expect("valid record");
        assert_eq!(records[0].completed_at, Some(now));
    }
}
