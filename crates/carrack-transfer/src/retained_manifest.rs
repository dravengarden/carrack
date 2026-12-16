//! Exact manifest recovery from a completed finite-worker ledger.

use crate::sharding::WorkerSourceObject;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, BufWriter, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

const CURRENT_LEDGER_SCHEMA: &str = "carrack-raw-mirror-object/v1";
const LEGACY_LEDGER_SCHEMA: &str = "data-provider-raw-mirror-object/v1";
const MAX_LEDGER_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct RetainedRecord {
    schema: String,
    run_id: String,
    source_manifest_sha256: String,
    source: WorkerSourceObject,
    size: u64,
    source_bytes_read: u64,
}

/// Exact recovery evidence for one immutable manifest.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct RecoverySummary {
    /// Stable report schema.
    pub schema: &'static str,
    /// Finite run whose ledger was consumed.
    pub run_id: String,
    /// Recovered exact manifest digest.
    pub manifest_sha256: String,
    /// Recovered source object count.
    pub objects: u64,
    /// Recovered aggregate source bytes.
    pub bytes: u64,
}

/// Reconstructs exact canonical manifest bytes from a complete retained ledger.
///
/// The output must not already exist. Both the historical and current sealed
/// ledger schemas are accepted, but every record must bind the same run and
/// expected manifest digest. The completed ledger must contain every manifest
/// member in its original order for the final SHA-256 check to pass.
///
/// # Errors
///
/// Returns an error without publishing `output` when the ledger is malformed,
/// incomplete, duplicated, inconsistent, or does not reconstruct the expected
/// byte identity.
pub fn recover(
    ledger: &Path,
    output: &Path,
    expected_run_id: &str,
    expected_manifest_sha256: &str,
) -> Result<RecoverySummary, Error> {
    validate_inputs(output, expected_run_id, expected_manifest_sha256)?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::ClockBeforeEpoch)?
        .as_nanos();
    let partial = output.with_extension(format!("partial-{}-{nonce}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let result = recover_to_writer(
        ledger,
        BufWriter::new(options.open(&partial)?),
        expected_run_id,
        expected_manifest_sha256,
    );
    let summary = match result {
        Ok((summary, mut writer)) => {
            writer.flush()?;
            writer.get_ref().sync_all()?;
            summary
        }
        Err(error) => {
            let _ = std::fs::remove_file(&partial);
            return Err(error);
        }
    };
    if output.exists() {
        let _ = std::fs::remove_file(&partial);
        return Err(Error::OutputExists);
    }
    if let Err(error) = std::fs::hard_link(&partial, output) {
        let _ = std::fs::remove_file(&partial);
        return if error.kind() == std::io::ErrorKind::AlreadyExists {
            Err(Error::OutputExists)
        } else {
            Err(Error::Io(error))
        };
    }
    std::fs::remove_file(&partial)?;
    File::open(parent)?.sync_all()?;
    Ok(summary)
}

fn recover_to_writer<W: Write>(
    ledger: &Path,
    mut writer: W,
    expected_run_id: &str,
    expected_manifest_sha256: &str,
) -> Result<(RecoverySummary, W), Error> {
    let mut digest = Sha256::new();
    let mut identities = HashSet::new();
    let mut objects = 0_u64;
    let mut bytes = 0_u64;
    for line in BufReader::new(File::open(ledger)?).lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_LEDGER_LINE_BYTES {
            return Err(Error::Invalid("ledger record exceeds 4 MiB"));
        }
        let record: RetainedRecord = serde_json::from_str(&line)?;
        if !matches!(
            record.schema.as_str(),
            CURRENT_LEDGER_SCHEMA | LEGACY_LEDGER_SCHEMA
        ) || record.run_id != expected_run_id
            || record.source_manifest_sha256 != expected_manifest_sha256
        {
            return Err(Error::Invalid("ledger identity or manifest mismatch"));
        }
        if record.size != record.source.size || record.source_bytes_read != record.source.size {
            return Err(Error::Invalid("ledger source byte accounting mismatch"));
        }
        let identity = format!(
            "{}\0{}\0{}",
            record.source.bucket,
            record.source.key,
            record.source.version_id.as_deref().unwrap_or_default()
        );
        if !identities.insert(identity) {
            return Err(Error::Invalid("duplicate source identity"));
        }
        let mut encoded = serde_json::to_vec(&record.source)?;
        encoded.push(b'\n');
        writer.write_all(&encoded)?;
        digest.update(&encoded);
        objects = objects.checked_add(1).ok_or(Error::CounterOverflow)?;
        bytes = bytes
            .checked_add(record.source.size)
            .ok_or(Error::CounterOverflow)?;
    }
    if objects == 0 {
        return Err(Error::Invalid("ledger contains no completed objects"));
    }
    let actual = hex::encode(digest.finalize());
    if actual != expected_manifest_sha256 {
        return Err(Error::ManifestDigestMismatch {
            expected: expected_manifest_sha256.to_owned(),
            actual,
        });
    }
    Ok((
        RecoverySummary {
            schema: "carrack-retained-manifest-recovery/v1",
            run_id: expected_run_id.to_owned(),
            manifest_sha256: expected_manifest_sha256.to_owned(),
            objects,
            bytes,
        },
        writer,
    ))
}

fn validate_inputs(output: &Path, run_id: &str, digest: &str) -> Result<(), Error> {
    if output.as_os_str().is_empty() || output.exists() {
        return Err(Error::OutputExists);
    }
    if run_id.is_empty()
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Invalid("invalid expected identity"));
    }
    Ok(())
}

/// Retained manifest recovery failure.
#[derive(Debug, Error)]
pub enum Error {
    /// A closed recovery invariant was rejected.
    #[error("{0}")]
    Invalid(&'static str),
    /// Recovery never overwrites an existing output.
    #[error("output already exists")]
    OutputExists,
    /// Reconstructed bytes did not match the sealed digest.
    #[error("recovered manifest digest mismatch: expected {expected}, actual {actual}")]
    ManifestDigestMismatch {
        /// Sealed expected digest.
        expected: String,
        /// Reconstructed digest.
        actual: String,
    },
    /// An object or byte counter overflowed.
    #[error("recovery counter overflow")]
    CounterOverflow,
    /// The host clock cannot produce a unique private partial name.
    #[error("system clock is before the Unix epoch")]
    ClockBeforeEpoch,
    /// Local file operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Ledger JSON could not be decoded.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::recover;
    use crate::sharding::WorkerSourceObject;
    use sha2::{Digest as _, Sha256};

    #[test]
    fn recovers_exact_legacy_manifest_and_rejects_incomplete_ledger() {
        let directory = tempfile::tempdir().expect("tempdir");
        let source = WorkerSourceObject {
            bucket: "source".to_owned(),
            key: "数据/a.parquet".to_owned(),
            size: 3,
            etag: Some("\"abc\"".to_owned()),
            last_modified: Some("2026-07-21T00:00:00Z".to_owned()),
            version_id: None,
            observed_at: "2026-07-21T01:00:00Z".to_owned(),
        };
        let manifest = format!("{}\n", serde_json::to_string(&source).expect("source"));
        let digest = hex::encode(Sha256::digest(manifest.as_bytes()));
        let record = serde_json::json!({
            "schema": "data-provider-raw-mirror-object/v1",
            "run_id": "retained-run",
            "source_manifest_sha256": digest,
            "source": source,
            "size": 3,
            "source_bytes_read": 3
        });
        let ledger = directory.path().join("ledger.jsonl");
        std::fs::write(
            &ledger,
            format!("{}\n", serde_json::to_string(&record).expect("record")),
        )
        .expect("ledger");
        let output = directory.path().join("manifest.jsonl");
        let summary = recover(&ledger, &output, "retained-run", &digest).expect("recovery");
        assert_eq!(summary.objects, 1);
        assert_eq!(summary.bytes, 3);
        assert_eq!(std::fs::read_to_string(output).expect("manifest"), manifest);
        assert!(
            recover(
                &ledger,
                &directory.path().join("manifest.jsonl"),
                "retained-run",
                &digest
            )
            .is_err()
        );

        let bad_output = directory.path().join("bad.jsonl");
        assert!(recover(&ledger, &bad_output, "retained-run", &"a".repeat(64)).is_err());
        assert!(!bad_output.exists());
    }
}
