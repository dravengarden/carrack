//! Bounded, atomic filesystem spool for immutable OTLP batches.

use std::{
    fs::{self, File, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use flate2::{Compression, write::GzEncoder};
use sha2::{Digest as _, Sha256};

/// Maximum size and age retained in a local telemetry spool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpoolPolicy {
    /// Maximum total sealed bytes.
    pub maximum_bytes: u64,
    /// Maximum age of a sealed file.
    pub maximum_age: Duration,
    /// Maximum encoded OTLP body accepted for one batch.
    pub maximum_batch_bytes: usize,
}

/// Identity encoded into an immutable batch name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchIdentity {
    /// Bounded host identifier.
    pub host: String,
    /// OTLP signal, currently `metrics` or `logs`.
    pub signal: String,
    /// First observation timestamp in Unix nanoseconds.
    pub start_unix_nano: u64,
    /// Last observation timestamp in Unix nanoseconds.
    pub end_unix_nano: u64,
}

/// One sealed immutable batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedBatch {
    /// Final local path.
    pub path: PathBuf,
    /// SHA-256 of the compressed bytes.
    pub sha256: String,
    /// Compressed byte length.
    pub bytes: u64,
}

/// Best-effort records removed to maintain the configured spool bound.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EvictionReport {
    /// Number of files removed.
    pub files: u64,
    /// Number of bytes removed.
    pub bytes: u64,
}

/// Atomic local spool.
pub struct BatchSpool {
    directory: PathBuf,
    policy: SpoolPolicy,
}

impl BatchSpool {
    /// Opens or creates a spool directory.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid policy or inaccessible directory.
    pub fn open(directory: PathBuf, policy: SpoolPolicy) -> Result<Self, Error> {
        if policy.maximum_bytes == 0 || policy.maximum_batch_bytes == 0 {
            return Err(Error::InvalidPolicy);
        }
        fs::create_dir_all(&directory)?;
        Ok(Self { directory, policy })
    }

    /// Gzip-compresses and atomically seals an OTLP protobuf body.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe identity fields, an oversized body, or I/O.
    pub fn seal(&self, identity: &BatchIdentity, body: &[u8]) -> Result<SealedBatch, Error> {
        validate_identity(identity)?;
        if body.len() > self.policy.maximum_batch_bytes {
            return Err(Error::BatchTooLarge {
                actual: body.len(),
                maximum: self.policy.maximum_batch_bytes,
            });
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(body)?;
        let compressed = encoder.finish()?;
        let bytes = u64::try_from(compressed.len()).map_err(|_| Error::LengthOverflow)?;
        if bytes > self.policy.maximum_bytes {
            return Err(Error::BatchExceedsSpool { bytes });
        }
        let sha256 = hex::encode(Sha256::digest(&compressed));
        let name = format!(
            "{}-{}-{}-{}-{}.otlp.pb.gz.sealed",
            identity.host,
            identity.signal,
            identity.start_unix_nano,
            identity.end_unix_nano,
            sha256
        );
        let path = self.directory.join(name);
        if path.exists() {
            return Ok(SealedBatch {
                path,
                sha256,
                bytes,
            });
        }
        let partial = self.directory.join(format!(".{sha256}.partial"));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&partial)?;
        file.write_all(&compressed)?;
        file.sync_all()?;
        fs::rename(&partial, &path)?;
        File::open(&self.directory)?.sync_all()?;
        Ok(SealedBatch {
            path,
            sha256,
            bytes,
        })
    }

    /// Removes oldest sealed batches until byte and age limits are satisfied.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory cannot be inspected or changed.
    pub fn enforce_bounds(&self, now: SystemTime) -> Result<EvictionReport, Error> {
        let mut files = sealed_files(&self.directory)?;
        files.sort_by_key(|entry| entry.modified);
        let mut total = files.iter().map(|entry| entry.bytes).sum::<u64>();
        let mut report = EvictionReport::default();
        for entry in files {
            let expired = now
                .duration_since(entry.modified)
                .is_ok_and(|age| age > self.policy.maximum_age);
            if !expired && total <= self.policy.maximum_bytes {
                continue;
            }
            fs::remove_file(entry.path)?;
            total = total.saturating_sub(entry.bytes);
            report.files = report.files.saturating_add(1);
            report.bytes = report.bytes.saturating_add(entry.bytes);
        }
        if report.files != 0 {
            File::open(&self.directory)?.sync_all()?;
        }
        Ok(report)
    }

    /// Lists sealed batches in oldest-first order.
    ///
    /// # Errors
    ///
    /// Returns an error when the spool cannot be read.
    pub fn sealed(&self) -> Result<Vec<PathBuf>, Error> {
        let mut files = sealed_files(&self.directory)?;
        files.sort_by_key(|entry| entry.modified);
        Ok(files.into_iter().map(|entry| entry.path).collect())
    }

    /// Recovers files claimed by an interrupted uploader.
    ///
    /// # Errors
    ///
    /// Returns an error when the spool cannot be inspected or renamed durably.
    pub fn recover_uploads(&self) -> Result<u64, Error> {
        let mut recovered = 0_u64;
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(sealed_name) = name.strip_suffix(".uploading") else {
                continue;
            };
            if !sealed_name.ends_with(".otlp.pb.gz.sealed") {
                continue;
            }
            fs::rename(path, self.directory.join(sealed_name))?;
            recovered = recovered.saturating_add(1);
        }
        if recovered != 0 {
            File::open(&self.directory)?.sync_all()?;
        }
        Ok(recovered)
    }

    /// Atomically claims the oldest sealed batch for one uploader.
    ///
    /// # Errors
    ///
    /// Returns an error when the queue cannot be inspected or renamed durably.
    pub fn claim_oldest(&self) -> Result<Option<PathBuf>, Error> {
        let Some(path) = self.sealed()?.into_iter().next() else {
            return Ok(None);
        };
        let uploading = path.with_file_name(format!(
            "{}.uploading",
            path.file_name()
                .and_then(|name| name.to_str())
                .ok_or(Error::InvalidIdentity)?
        ));
        fs::rename(&path, &uploading)?;
        File::open(&self.directory)?.sync_all()?;
        Ok(Some(uploading))
    }

    /// Returns a failed upload claim to the sealed queue.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid claim or failed durable rename.
    pub fn release_upload(&self, path: &Path) -> Result<(), Error> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".uploading"))
            .filter(|name| name.ends_with(".otlp.pb.gz.sealed"))
            .ok_or(Error::InvalidIdentity)?;
        fs::rename(path, self.directory.join(name))?;
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}

struct FileEntry {
    path: PathBuf,
    bytes: u64,
    modified: SystemTime,
}

fn sealed_files(directory: &Path) -> Result<Vec<FileEntry>, std::io::Error> {
    fs::read_dir(directory)?
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".otlp.pb.gz.sealed"))
        })
        .map(|entry| {
            let metadata = entry.metadata()?;
            Ok(FileEntry {
                path: entry.path(),
                bytes: metadata.len(),
                modified: metadata.modified()?,
            })
        })
        .collect()
}

fn validate_identity(identity: &BatchIdentity) -> Result<(), Error> {
    if identity.start_unix_nano > identity.end_unix_nano
        || !safe_component(&identity.host)
        || !matches!(identity.signal.as_str(), "metrics" | "logs")
    {
        return Err(Error::InvalidIdentity);
    }
    Ok(())
}

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Spool failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Policy has a zero bound.
    #[error("spool policy bounds must be non-zero")]
    InvalidPolicy,
    /// Batch identity is unsafe or temporally invalid.
    #[error("invalid batch identity")]
    InvalidIdentity,
    /// Encoded OTLP body exceeds its bound.
    #[error("OTLP body is {actual} bytes, above the {maximum} byte limit")]
    BatchTooLarge {
        /// Actual bytes.
        actual: usize,
        /// Configured maximum.
        maximum: usize,
    },
    /// One compressed batch cannot fit in the entire spool.
    #[error("compressed batch of {bytes} bytes exceeds the spool limit")]
    BatchExceedsSpool {
        /// Compressed bytes.
        bytes: u64,
    },
    /// Platform length cannot be represented by the durable format.
    #[error("batch length overflows u64")]
    LengthOverflow,
    /// Filesystem operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(maximum_bytes: u64) -> SpoolPolicy {
        SpoolPolicy {
            maximum_bytes,
            maximum_age: Duration::from_hours(24),
            maximum_batch_bytes: 256 * 1024,
        }
    }

    #[test]
    fn seals_a_decodable_gzip_batch_atomically() {
        let directory = tempfile::tempdir().unwrap();
        let spool = BatchSpool::open(directory.path().to_path_buf(), policy(1024)).unwrap();
        let sealed = spool
            .seal(
                &BatchIdentity {
                    host: "host-1".to_owned(),
                    signal: "metrics".to_owned(),
                    start_unix_nano: 1,
                    end_unix_nano: 2,
                },
                b"otlp",
            )
            .unwrap();
        assert!(sealed.path.exists());
        assert_eq!(spool.sealed().unwrap(), vec![sealed.path]);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn rejects_unsafe_identity() {
        let directory = tempfile::tempdir().unwrap();
        let spool = BatchSpool::open(directory.path().to_path_buf(), policy(1024)).unwrap();
        assert!(matches!(
            spool.seal(
                &BatchIdentity {
                    host: "../host".to_owned(),
                    signal: "metrics".to_owned(),
                    start_unix_nano: 1,
                    end_unix_nano: 2,
                },
                b"x"
            ),
            Err(Error::InvalidIdentity)
        ));
    }

    #[test]
    fn upload_claim_is_recoverable_after_interruption() {
        let directory = tempfile::tempdir().unwrap();
        let spool = BatchSpool::open(directory.path().to_path_buf(), policy(1024)).unwrap();
        let sealed = spool
            .seal(
                &BatchIdentity {
                    host: "host-1".to_owned(),
                    signal: "metrics".to_owned(),
                    start_unix_nano: 1,
                    end_unix_nano: 2,
                },
                b"otlp",
            )
            .unwrap();
        let claimed = spool.claim_oldest().unwrap().unwrap();
        assert!(!sealed.path.exists());
        assert!(claimed.exists());
        assert!(spool.sealed().unwrap().is_empty());
        assert_eq!(spool.recover_uploads().unwrap(), 1);
        assert_eq!(spool.sealed().unwrap(), vec![sealed.path]);
    }
}
