//! Exact, resumable Hawk materialization of immutable recorder upload sets.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    time::Duration,
};

use futures_util::{StreamExt as _, stream};
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::{
    s3::{Credentials, object_url, signed_request},
    segment_upload::{UploadReceipt, UploadSetManifest},
};

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_MEMBER_DOWNLOADS: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Inputs frozen by the control-plane materialization assignment.
#[derive(Clone)]
pub struct Config {
    /// R2 S3-compatible endpoint.
    pub endpoint: Url,
    /// Exact staging bucket.
    pub bucket: String,
    /// Immutable upload-set manifest key.
    pub manifest_key: String,
    /// Expected SHA-256 of the exact manifest bytes.
    pub manifest_sha256: String,
    /// Expected exact manifest byte count.
    pub manifest_bytes: u64,
    /// Final local raw directory.
    pub output_directory: PathBuf,
    /// Private directory for recovery metadata and the terminal receipt.
    pub state_directory: PathBuf,
}

/// Durable proof of exact local upload-set materialization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MaterializationReceipt {
    /// Receipt schema identity.
    pub schema: String,
    /// Staging bucket.
    pub bucket: String,
    /// Immutable upload-set key.
    pub manifest_key: String,
    /// Verified upload-set SHA-256.
    pub manifest_sha256: String,
    /// Verified upload-set byte count.
    pub manifest_bytes: u64,
    /// Number of exact members.
    pub segments: u64,
    /// Total verified uncompressed bytes.
    pub bytes: u64,
}

/// Downloads and verifies every exact upload-set member.
///
/// Existing final files are reused only after a complete size and SHA-256
/// verification. New files are decoded into a hidden sibling directory on the
/// destination filesystem, synced, and atomically renamed. Recovery metadata
/// and the terminal receipt remain in the private state directory.
///
/// # Errors
///
/// Returns an error for invalid membership, any remote or local integrity
/// mismatch, unsafe names, I/O failure, or a conflicting terminal receipt.
pub async fn materialize(
    config: &Config,
    credentials: &Credentials,
) -> Result<MaterializationReceipt, Error> {
    validate_sha256(&config.manifest_sha256)?;
    fs::create_dir_all(&config.output_directory)?;
    fs::create_dir_all(&config.state_directory)?;

    // Recorder segments are deliberately small and numerous. Keep enough
    // requests in flight to amortize the proxied R2 round trip, while bounding
    // memory to one streaming buffer per member. A single lossy connection
    // must not hold an exact upload set indefinitely; the daemon safely resumes
    // already verified members after a bounded transport failure.
    let client = Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_IDLE_TIMEOUT)
        .pool_idle_timeout(IDLE_CONNECTION_TIMEOUT)
        .tcp_keepalive(IDLE_CONNECTION_TIMEOUT)
        .build()?;
    let manifest_url = object_url(&config.endpoint, &config.bucket, &config.manifest_key)?;
    let response = signed_request(&client, credentials, Method::GET, manifest_url, "auto")?
        .send()
        .await?
        .error_for_status()?;
    let mut manifest_bytes = Vec::new();
    let mut manifest_stream = response.bytes_stream();
    while let Some(chunk) = manifest_stream.next().await {
        let chunk = chunk?;
        let next_length = manifest_bytes
            .len()
            .checked_add(chunk.len())
            .ok_or(Error::SizeOverflow)?;
        if next_length > MAX_MANIFEST_BYTES {
            return Err(Error::ManifestTooLarge(next_length));
        }
        manifest_bytes.extend_from_slice(&chunk);
    }
    verify_bytes(
        &manifest_bytes,
        config.manifest_bytes,
        &config.manifest_sha256,
        "manifest",
    )?;
    let manifest: UploadSetManifest = serde_json::from_slice(&manifest_bytes)?;
    validate_manifest(&manifest, &config.bucket)?;

    // Atomic promotion requires the decoded partial and final file to live on
    // the same filesystem. Hawk intentionally keeps private recovery metadata
    // on its system disk while raw data lives on a separate XFS volume.
    let partial_directory = partial_directory(config);
    fs::create_dir_all(&partial_directory)?;
    let mut total_bytes = 0_u64;
    for receipt in &manifest.receipts {
        total_bytes = total_bytes
            .checked_add(receipt.uncompressed_bytes)
            .ok_or(Error::SizeOverflow)?;
    }
    let results = stream::iter(&manifest.receipts)
        .map(|receipt| {
            materialize_member(
                &client,
                credentials,
                &config.endpoint,
                receipt,
                &config.output_directory,
                &partial_directory,
            )
        })
        .buffer_unordered(MAX_CONCURRENT_MEMBER_DOWNLOADS)
        .collect::<Vec<_>>()
        .await;
    for result in results {
        result?;
    }

    let receipt = MaterializationReceipt {
        schema: "carrack-segment-materialization/v1".to_owned(),
        bucket: config.bucket.clone(),
        manifest_key: config.manifest_key.clone(),
        manifest_sha256: config.manifest_sha256.clone(),
        manifest_bytes: config.manifest_bytes,
        segments: u64::try_from(manifest.receipts.len()).map_err(|_| Error::SizeOverflow)?,
        bytes: total_bytes,
    };
    persist_receipt(
        &config.state_directory.join("materialization.json"),
        &receipt,
    )?;
    Ok(receipt)
}

fn partial_directory(config: &Config) -> PathBuf {
    config.output_directory.join(".partial")
}

async fn materialize_member(
    client: &Client,
    credentials: &Credentials,
    endpoint: &Url,
    receipt: &UploadReceipt,
    output_directory: &Path,
    partial_directory: &Path,
) -> Result<(), Error> {
    let file_name = safe_relative_path(&receipt.segment)?;
    let final_path = output_directory.join(file_name);
    if final_path.exists() {
        return verify_file(
            &final_path,
            receipt.uncompressed_bytes,
            &receipt.uncompressed_sha256,
        );
    }

    let compressed_path = partial_directory.join(format!("{file_name}.zst.partial"));
    let decoded_path = partial_directory.join(format!("{file_name}.partial"));
    if let Some(parent) = compressed_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = final_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let response = signed_request(
        client,
        credentials,
        Method::GET,
        object_url(endpoint, &receipt.bucket, &receipt.object_key)?,
        "auto",
    )?
    .send()
    .await?
    .error_for_status()?;
    let mut compressed = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&compressed_path)?;
    let mut compressed_hash = Sha256::new();
    let mut compressed_bytes = 0_u64;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        compressed_bytes = compressed_bytes
            .checked_add(u64::try_from(chunk.len()).map_err(|_| Error::SizeOverflow)?)
            .ok_or(Error::SizeOverflow)?;
        compressed_hash.update(&chunk);
        compressed.write_all(&chunk)?;
    }
    compressed.sync_all()?;
    let compressed_sha256 = hex::encode(compressed_hash.finalize());
    verify_digest(
        compressed_bytes,
        &compressed_sha256,
        receipt.compressed_bytes,
        &receipt.compressed_sha256,
        "compressed member",
    )?;

    if receipt.encoding == "identity" {
        verify_digest(
            compressed_bytes,
            &compressed_sha256,
            receipt.uncompressed_bytes,
            &receipt.uncompressed_sha256,
            "identity member",
        )?;
        fs::rename(&compressed_path, &final_path)?;
        sync_directory(final_path.parent().ok_or(Error::InvalidManifest)?)?;
        return Ok(());
    }
    let mut decoder = zstd::stream::read::Decoder::new(File::open(&compressed_path)?)?;
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&decoded_path)?;
    let mut hash = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = decoder.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        bytes = bytes
            .checked_add(u64::try_from(read).map_err(|_| Error::SizeOverflow)?)
            .ok_or(Error::SizeOverflow)?;
        hash.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
    }
    output.sync_all()?;
    verify_digest(
        bytes,
        &hex::encode(hash.finalize()),
        receipt.uncompressed_bytes,
        &receipt.uncompressed_sha256,
        "uncompressed member",
    )?;
    fs::rename(&decoded_path, &final_path)?;
    sync_directory(final_path.parent().ok_or(Error::InvalidManifest)?)?;
    fs::remove_file(compressed_path)?;
    Ok(())
}

fn validate_manifest(manifest: &UploadSetManifest, bucket: &str) -> Result<(), Error> {
    if manifest.schema != "carrack-segment-upload-set/v1" || manifest.receipts.is_empty() {
        return Err(Error::InvalidManifest);
    }
    let mut previous: Option<&str> = None;
    for receipt in &manifest.receipts {
        if receipt.schema != "carrack-segment-upload-receipt/v1"
            || receipt.bucket != bucket
            || previous.is_some_and(|value| value >= receipt.segment.as_str())
        {
            return Err(Error::InvalidManifest);
        }
        safe_relative_path(&receipt.segment)?;
        if !matches!(receipt.encoding.as_str(), "zstd" | "identity")
            || (receipt.encoding == "identity"
                && (receipt.compressed_bytes != receipt.uncompressed_bytes
                    || receipt.compressed_sha256 != receipt.uncompressed_sha256))
        {
            return Err(Error::InvalidManifest);
        }
        validate_sha256(&receipt.compressed_sha256)?;
        validate_sha256(&receipt.uncompressed_sha256)?;
        previous = Some(&receipt.segment);
    }
    Ok(())
}

fn safe_relative_path(value: &str) -> Result<&str, Error> {
    let path = Path::new(value);
    if value.is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(Error::UnsafeSegment(value.to_owned()));
    }
    Ok(value)
}

fn validate_sha256(value: &str) -> Result<(), Error> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::InvalidSha256(value.to_owned()));
    }
    Ok(())
}

fn verify_file(path: &Path, expected_bytes: u64, expected_sha256: &str) -> Result<(), Error> {
    let mut input = File::open(path)?;
    let mut hash = Sha256::new();
    let bytes = std::io::copy(&mut input, &mut hash)?;
    verify_digest(
        bytes,
        &hex::encode(hash.finalize()),
        expected_bytes,
        expected_sha256,
        "existing member",
    )
}

fn verify_bytes(
    bytes: &[u8],
    expected_bytes: u64,
    expected_sha256: &str,
    label: &'static str,
) -> Result<(), Error> {
    verify_digest(
        u64::try_from(bytes.len()).map_err(|_| Error::SizeOverflow)?,
        &hex::encode(Sha256::digest(bytes)),
        expected_bytes,
        expected_sha256,
        label,
    )
}

fn verify_digest(
    actual_bytes: u64,
    actual_sha256: &str,
    expected_bytes: u64,
    expected_sha256: &str,
    label: &'static str,
) -> Result<(), Error> {
    if actual_bytes != expected_bytes || actual_sha256 != expected_sha256 {
        return Err(Error::Integrity {
            label,
            expected_bytes,
            actual_bytes,
            expected_sha256: expected_sha256.to_owned(),
            actual_sha256: actual_sha256.to_owned(),
        });
    }
    Ok(())
}

fn persist_receipt(path: &Path, receipt: &MaterializationReceipt) -> Result<(), Error> {
    let bytes = serde_json::to_vec(receipt)?;
    if path.exists() {
        let existing: MaterializationReceipt = serde_json::from_slice(&fs::read(path)?)?;
        return if existing == *receipt {
            Ok(())
        } else {
            Err(Error::ConflictingReceipt)
        };
    }
    let temporary = path.with_extension("json.partial");
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temporary)?;
    output.write_all(&bytes)?;
    output.sync_all()?;
    fs::rename(temporary, path)?;
    sync_directory(path.parent().ok_or(Error::InvalidStatePath)?)?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), Error> {
    File::open(path)?.sync_all()?;
    Ok(())
}

/// Materialization failure.
#[derive(Debug, Error)]
pub enum Error {
    /// Local I/O failed.
    #[error("I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// HTTP request failed.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// S3 request construction failed.
    #[error("S3 request failed: {0}")]
    S3(#[from] crate::s3::Error),
    /// JSON was malformed.
    #[error("JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    /// Manifest exceeds the bounded parser input.
    #[error("upload-set manifest is too large: {0} bytes")]
    ManifestTooLarge(usize),
    /// Manifest schema, ordering, or membership is invalid.
    #[error("upload-set manifest is invalid")]
    InvalidManifest,
    /// Segment name could escape or alias the output directory.
    #[error("unsafe segment name: {0}")]
    UnsafeSegment(String),
    /// Digest is not lowercase/uppercase hexadecimal SHA-256 text.
    #[error("invalid SHA-256: {0}")]
    InvalidSha256(String),
    /// Size arithmetic exceeded its representation.
    #[error("byte count overflow")]
    SizeOverflow,
    /// Exact bytes or digest did not match.
    #[error(
        "{label} integrity mismatch: expected {expected_bytes}/{expected_sha256}, got {actual_bytes}/{actual_sha256}"
    )]
    Integrity {
        /// Checked body class.
        label: &'static str,
        /// Expected bytes.
        expected_bytes: u64,
        /// Actual bytes.
        actual_bytes: u64,
        /// Expected digest.
        expected_sha256: String,
        /// Actual digest.
        actual_sha256: String,
    },
    /// A different terminal receipt already occupies the state path.
    #[error("a conflicting materialization receipt already exists")]
    ConflictingReceipt,
    /// State receipt has no parent directory.
    #[error("invalid state receipt path")]
    InvalidStatePath,
}

#[cfg(test)]
mod tests {
    use reqwest::Url;
    use sha2::Digest as _;

    use super::{
        Config, MaterializationReceipt, partial_directory, persist_receipt, safe_relative_path,
        verify_bytes,
    };

    #[test]
    fn decoded_partial_is_a_destination_sibling_not_state_metadata() {
        let config = Config {
            endpoint: Url::parse("https://example.invalid").expect("endpoint"),
            bucket: "bucket".to_owned(),
            manifest_key: "manifest.json".to_owned(),
            manifest_sha256: "a".repeat(64),
            manifest_bytes: 128,
            output_directory: "/srv/carrack/tasks/task-1".into(),
            state_directory: "/var/lib/carrack-hawk-materializer/task-1".into(),
        };

        assert_eq!(
            partial_directory(&config),
            config.output_directory.join(".partial")
        );
        assert!(!partial_directory(&config).starts_with(&config.state_directory));
    }

    #[test]
    fn rejects_segment_path_traversal_and_aliases() {
        assert!(safe_relative_path("segment.sealed").is_ok());
        assert!(safe_relative_path("../segment.sealed").is_err());
        assert!(safe_relative_path("nested/segment.sealed").is_ok());
        assert!(safe_relative_path(".").is_err());
        assert!(safe_relative_path("").is_err());
    }

    #[test]
    fn verifies_exact_manifest_size_and_digest() {
        let bytes = b"manifest";
        let digest = hex::encode(sha2::Sha256::digest(bytes));
        assert!(verify_bytes(bytes, 8, &digest, "manifest").is_ok());
        assert!(verify_bytes(bytes, 7, &digest, "manifest").is_err());
    }

    #[test]
    fn terminal_receipt_is_idempotent_but_not_replaceable() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("materialization.json");
        let receipt = MaterializationReceipt {
            schema: "carrack-segment-materialization/v1".to_owned(),
            bucket: "bucket".to_owned(),
            manifest_key: "set.json".to_owned(),
            manifest_sha256: "a".repeat(64),
            manifest_bytes: 128,
            segments: 1,
            bytes: 8,
        };
        persist_receipt(&path, &receipt).expect("first receipt");
        persist_receipt(&path, &receipt).expect("same receipt");
        let mut conflict = receipt;
        conflict.bytes = 9;
        assert!(persist_receipt(&path, &conflict).is_err());
    }
}
