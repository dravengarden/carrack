//! Source-neutral upload of immutable, checksummed recorder segments.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_UPLOAD_RECEIPT_BYTES: usize = 64 * 1024;
static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

use chrono::Utc;
use futures_util::StreamExt as _;
use reqwest::{Client, Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub use crate::s3::Credentials;
use crate::s3::{
    file_body, object_url, signed_request, signed_request_with_body,
    signed_request_with_payload_hash,
};

/// Generic immutable artifact receipt emitted by a recorder.
#[derive(Clone, Debug, Deserialize)]
pub struct ArtifactReceipt {
    /// Receipt schema identity.
    pub schema: String,
    /// File name of the sealed artifact.
    pub segment: String,
    /// SHA-256 of the exact uncompressed artifact.
    pub sha256: String,
    /// Exact uncompressed artifact bytes.
    pub bytes: u64,
    /// Number of records represented by the artifact.
    pub records: u64,
    /// Source opening timestamp in Unix nanoseconds.
    pub opened_at_ns: u64,
    /// Source sealing timestamp in Unix nanoseconds.
    pub sealed_at_ns: u64,
}

/// Durable proof that one immutable artifact and its receipt exist in R2.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UploadReceipt {
    /// Upload receipt schema identity.
    pub schema: String,
    /// Local sealed artifact file name.
    pub segment: String,
    /// Remote body encoding. Historical receipts omit this and therefore use zstd.
    #[serde(default = "default_zstd_encoding")]
    pub encoding: String,
    /// Exact uncompressed SHA-256.
    pub uncompressed_sha256: String,
    /// Exact uncompressed byte count.
    pub uncompressed_bytes: u64,
    /// Zstandard object SHA-256 proven by a full remote readback.
    pub compressed_sha256: String,
    /// Zstandard object byte count.
    pub compressed_bytes: u64,
    /// Number of source records.
    pub records: u64,
    /// Source opening timestamp in Unix nanoseconds.
    pub opened_at_ns: u64,
    /// Source sealing timestamp in Unix nanoseconds.
    pub sealed_at_ns: u64,
    /// Destination bucket.
    pub bucket: String,
    /// Immutable compressed object key.
    pub object_key: String,
    /// Immutable remote receipt key. Byte-faithful raw-transfer manifests may
    /// intentionally share one task-level ledger receipt across members; the
    /// retention controller deduplicates its deletion after all bodies are
    /// gone.
    pub receipt_key: String,
    /// Destination `ETag` returned for the compressed object.
    pub destination_etag: Option<String>,
    /// UTC completion timestamp after remote readback verification.
    pub completed_at: String,
}

fn default_zstd_encoding() -> String {
    "zstd".to_owned()
}

/// Immutable exact membership document for one completed finite relay pass.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UploadSetManifest {
    /// Manifest schema identity.
    pub schema: String,
    /// Exact receipts sorted by segment identity.
    pub receipts: Vec<UploadReceipt>,
}

/// Durable local and remote identity of one upload-set manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UploadSetReceipt {
    /// Receipt schema identity.
    pub schema: String,
    /// Destination bucket.
    pub bucket: String,
    /// Immutable manifest object key.
    pub object_key: String,
    /// Exact manifest bytes.
    pub bytes: u64,
    /// SHA-256 of the exact manifest bytes.
    pub sha256: String,
    /// Number of covered segment receipts.
    pub segments: u64,
    /// Total uncompressed segment bytes.
    pub uncompressed_bytes: u64,
    /// Total compressed segment bytes.
    pub compressed_bytes: u64,
}

/// Runtime configuration for an idempotent upload pass.
#[derive(Clone)]
pub struct Config {
    /// Directory containing sealed artifacts and source receipts.
    pub input_directory: PathBuf,
    /// Directory containing compressed staging files and upload receipts.
    pub state_directory: PathBuf,
    /// R2 S3-compatible endpoint.
    pub endpoint: Url,
    /// Destination bucket.
    pub bucket: String,
    /// Destination prefix without a leading slash.
    pub prefix: String,
    /// Zstandard compression level.
    pub compression_level: i32,
}

/// One source receipt that a continuous upload pass isolated without stopping
/// later immutable segments from progressing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UploadFailure {
    /// Source receipt file name, without its local directory.
    pub source_receipt: String,
    /// Stable credential-free failure classification.
    pub code: &'static str,
    /// Bounded credential-free operator explanation.
    pub message: &'static str,
}

/// Result of one poison-isolating continuous upload pass.
#[derive(Debug)]
pub struct ContinuousUploadPass {
    /// Newly completed durable uploads.
    pub completed: Vec<UploadReceipt>,
    /// Source-specific failures retained locally for a later retry or repair.
    pub failures: Vec<UploadFailure>,
}

/// Result of one poison-isolating continuous prune pass.
#[derive(Debug)]
pub struct ContinuousPrunePass {
    /// Number of sealed source files removed.
    pub files: u64,
    /// Number of sealed source bytes removed.
    pub bytes: u64,
    /// Malformed or conflicting durable receipts retained for operator repair.
    pub failures: Vec<UploadFailure>,
}

/// Uploads every source receipt not already covered by a durable upload receipt.
///
/// Existing local artifacts are never deleted or modified.
///
/// # Errors
///
/// Returns an error on malformed receipts, local integrity failure, compression,
/// remote upload/readback failure, or receipt persistence failure.
pub async fn upload_pending(
    config: &Config,
    credentials: &Credentials,
) -> Result<Vec<UploadReceipt>, Error> {
    let (source_receipts, client) = prepare_upload_pass(config)?;
    let mut completed = Vec::new();
    for source_receipt_path in source_receipts {
        if let Some(receipt) =
            upload_source_receipt(config, credentials, &client, &source_receipt_path).await?
        {
            completed.push(receipt);
        }
    }
    Ok(completed)
}

/// Uploads pending segments while isolating malformed or conflicting source
/// receipts so one poison artifact cannot block every later segment.
///
/// Transport, credential, filesystem, and destination-wide failures still
/// stop the pass immediately. The caller may prune uploads whose durable local
/// receipts were completed before that failure and then retry with backoff.
///
/// # Errors
///
/// Returns an error when the pass cannot safely continue beyond one source,
/// or when its input/state directories and HTTP client cannot be prepared.
pub async fn upload_pending_continuous(
    config: &Config,
    credentials: &Credentials,
) -> Result<ContinuousUploadPass, Error> {
    let (source_receipts, client) = prepare_upload_pass(config)?;
    let mut completed = Vec::new();
    let mut failures = Vec::new();
    for source_receipt_path in source_receipts {
        match upload_source_receipt(config, credentials, &client, &source_receipt_path).await {
            Ok(Some(receipt)) => completed.push(receipt),
            Ok(None) => {}
            Err(error) if error.is_source_specific() => {
                failures.push(upload_failure(&source_receipt_path, &error));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(ContinuousUploadPass {
        completed,
        failures,
    })
}

fn prepare_upload_pass(config: &Config) -> Result<(Vec<PathBuf>, Client), Error> {
    validate_config(config)?;
    fs::create_dir_all(&config.state_directory)?;
    let mut source_receipts = receipt_paths(&config.input_directory, ".receipt.json")?;
    source_receipts.sort();
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_mins(2))
        .tcp_keepalive(Duration::from_secs(30))
        .tcp_nodelay(true)
        .build()?;
    Ok((source_receipts, client))
}

async fn upload_source_receipt(
    config: &Config,
    credentials: &Credentials,
    client: &Client,
    source_receipt_path: &Path,
) -> Result<Option<UploadReceipt>, Error> {
    let source_receipt: ArtifactReceipt =
        serde_json::from_reader(File::open(source_receipt_path)?)?;
    validate_source_receipt(&source_receipt)?;
    let local_receipt_path = config
        .state_directory
        .join(format!("{}.upload.json", source_receipt.segment));
    if local_receipt_path.exists() {
        let existing: UploadReceipt = serde_json::from_reader(File::open(local_receipt_path)?)?;
        validate_existing_receipt(config, &source_receipt, &existing)?;
        return Ok(None);
    }
    upload_one(
        config,
        credentials,
        client,
        &source_receipt,
        &local_receipt_path,
    )
    .await
    .map(Some)
}

/// Deletes local sealed artifacts already covered by durable upload receipts.
///
/// Upload receipts are persisted only after both the compressed object and its
/// remote receipt have been read back exactly. The durable upload receipt
/// remains local after pruning, so the uploader never forgets the accepted
/// transfer. Source receipts are removed before segments; an interruption can
/// therefore leave only a harmless sealed orphan, which a later pass prunes
/// from the durable upload receipt.
///
/// # Errors
///
/// Returns an error if a durable receipt is malformed, names an unsafe source
/// path, conflicts with the destination bucket, or a filesystem mutation
/// fails.
pub fn prune_uploaded_sources(config: &Config) -> Result<(u64, u64), Error> {
    validate_config(config)?;
    let mut receipt_paths = receipt_paths(&config.state_directory, ".upload.json")?;
    receipt_paths.sort();
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    for receipt_path in receipt_paths {
        let (pruned_files, pruned_bytes) = prune_source_receipt(config, &receipt_path)?;
        files = files
            .checked_add(pruned_files)
            .ok_or(Error::CounterOverflow)?;
        bytes = bytes
            .checked_add(pruned_bytes)
            .ok_or(Error::CounterOverflow)?;
    }
    File::open(&config.input_directory)?.sync_all()?;
    Ok((files, bytes))
}

/// Prunes verified sources while isolating a malformed local upload receipt so
/// it cannot prevent later independently verified sources from being removed.
///
/// # Errors
///
/// Returns an error for destination-wide or filesystem-wide failures. Isolated
/// receipt failures are retained in the returned pass for operator repair.
pub fn prune_uploaded_sources_continuous(config: &Config) -> Result<ContinuousPrunePass, Error> {
    validate_config(config)?;
    let mut receipt_paths = receipt_paths(&config.state_directory, ".upload.json")?;
    receipt_paths.sort();
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    let mut failures = Vec::new();
    for receipt_path in receipt_paths {
        match prune_source_receipt(config, &receipt_path) {
            Ok((pruned_files, pruned_bytes)) => {
                files = files
                    .checked_add(pruned_files)
                    .ok_or(Error::CounterOverflow)?;
                bytes = bytes
                    .checked_add(pruned_bytes)
                    .ok_or(Error::CounterOverflow)?;
            }
            Err(error) if error.is_source_specific() => {
                failures.push(upload_failure(&receipt_path, &error));
            }
            Err(error) => return Err(error),
        }
    }
    File::open(&config.input_directory)?.sync_all()?;
    Ok(ContinuousPrunePass {
        files,
        bytes,
        failures,
    })
}

fn prune_source_receipt(config: &Config, receipt_path: &Path) -> Result<(u64, u64), Error> {
    let receipt: UploadReceipt = serde_json::from_reader(File::open(receipt_path)?)?;
    let source = ArtifactReceipt {
        schema: "carrack-recorder-artifact/v1".to_owned(),
        segment: receipt.segment.clone(),
        sha256: receipt.uncompressed_sha256.clone(),
        bytes: receipt.uncompressed_bytes,
        records: receipt.records,
        opened_at_ns: receipt.opened_at_ns,
        sealed_at_ns: receipt.sealed_at_ns,
    };
    validate_source_receipt(&source)?;
    validate_existing_receipt(config, &source, &receipt)?;
    let segment_stem = receipt
        .segment
        .strip_suffix(".sealed")
        .ok_or_else(|| Error::InvalidSegmentName(receipt.segment.clone()))?;
    let source_receipt_path = config
        .input_directory
        .join(format!("{segment_stem}.receipt.json"));
    match fs::remove_file(&source_receipt_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let segment_path = config.input_directory.join(&receipt.segment);
    match fs::metadata(&segment_path) {
        Ok(metadata) => {
            fs::remove_file(&segment_path)?;
            Ok((1, metadata.len()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((0, 0)),
        Err(error) => Err(error.into()),
    }
}

fn receipt_paths(directory: &Path, suffix: &str) -> Result<Vec<PathBuf>, Error> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(suffix))
        {
            paths.push(path);
        }
    }
    Ok(paths)
}

fn upload_failure(path: &Path, error: &Error) -> UploadFailure {
    UploadFailure {
        source_receipt: path.file_name().map_or_else(
            || path.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        ),
        code: error.code(),
        message: error.safe_message(),
    }
}

/// Seals and uploads the exact complete local upload-receipt set.
///
/// The manifest is sorted, content-addressed, uploaded once, fully read back,
/// and persisted locally only after remote byte equality is proven.
///
/// # Errors
///
/// Returns an error for an empty, conflicting, oversized, or remotely
/// unverifiable receipt set.
pub async fn seal_upload_set(
    config: &Config,
    credentials: &Credentials,
) -> Result<UploadSetReceipt, Error> {
    validate_config(config)?;
    let mut receipts = fs::read_dir(&config.state_directory)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".upload.json"))
        })
        .map(|path| {
            serde_json::from_reader::<_, UploadReceipt>(File::open(path)?).map_err(Error::from)
        })
        .collect::<Result<Vec<_>, _>>()?;
    receipts.sort_by(|left, right| left.segment.cmp(&right.segment));
    if receipts.is_empty()
        || receipts
            .windows(2)
            .any(|pair| pair[0].segment == pair[1].segment)
    {
        return Err(Error::InvalidUploadSet);
    }
    seal_receipt_set(config, credentials, receipts).await
}

/// Seals an already verified receipt set into the same immutable upload-set
/// contract used by recorder segments.
///
/// This is used by byte-faithful raw transfers whose R2 objects are identity
/// encoded. The caller must supply exact body hashes and immutable R2 keys.
///
/// # Errors
///
/// Returns an error for invalid membership, conflicting local state, or a
/// remotely unverifiable content-addressed manifest.
pub async fn seal_receipt_set(
    config: &Config,
    credentials: &Credentials,
    mut receipts: Vec<UploadReceipt>,
) -> Result<UploadSetReceipt, Error> {
    validate_config(config)?;
    receipts.sort_by(|left, right| left.segment.cmp(&right.segment));
    if receipts.is_empty()
        || receipts
            .windows(2)
            .any(|pair| pair[0].segment == pair[1].segment)
        || receipts.iter().any(|receipt| {
            !matches!(receipt.encoding.as_str(), "zstd" | "identity")
                || receipt.bucket != config.bucket
                || receipt.segment.is_empty()
        })
    {
        return Err(Error::InvalidUploadSet);
    }
    let manifest = UploadSetManifest {
        schema: "carrack-segment-upload-set/v1".to_owned(),
        receipts,
    };
    let bytes = serde_json::to_vec(&manifest)?;
    if bytes.len() > 1024 * 1024 {
        return Err(Error::UploadSetTooLarge(bytes.len()));
    }
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let prefix = config.prefix.trim_matches('/');
    let object_key = format!("{prefix}/manifests/{sha256}.upload-set.json");
    let manifest_bytes = u64::try_from(bytes.len()).map_err(|_| Error::CounterOverflow)?;
    let segments = u64::try_from(manifest.receipts.len()).map_err(|_| Error::CounterOverflow)?;
    let receipt = UploadSetReceipt {
        schema: "carrack-segment-upload-set-receipt/v1".to_owned(),
        bucket: config.bucket.clone(),
        object_key: object_key.clone(),
        bytes: manifest_bytes,
        sha256,
        segments,
        uncompressed_bytes: manifest
            .receipts
            .iter()
            .try_fold(0_u64, |total, receipt| {
                total.checked_add(receipt.uncompressed_bytes)
            })
            .ok_or(Error::CounterOverflow)?,
        compressed_bytes: manifest
            .receipts
            .iter()
            .try_fold(0_u64, |total, receipt| {
                total.checked_add(receipt.compressed_bytes)
            })
            .ok_or(Error::CounterOverflow)?,
    };
    let local = config.state_directory.join("upload-set.json");
    if local.exists() {
        let existing: UploadSetReceipt = serde_json::from_reader(File::open(&local)?)?;
        if existing != receipt {
            return Err(Error::ConflictingUploadSet);
        }
    }
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_mins(2))
        .build()?;
    let url = object_url(&config.endpoint, &config.bucket, &object_key)?;
    let response = signed_request_with_body(
        &client,
        credentials,
        Method::PUT,
        url.clone(),
        "auto",
        &bytes,
        &[
            ("content-type".to_owned(), "application/json".to_owned()),
            ("if-none-match".to_owned(), "*".to_owned()),
        ],
    )?
    .body(bytes.clone())
    .send()
    .await?;
    if !response.status().is_success() && response.status() != StatusCode::PRECONDITION_FAILED {
        return Err(Error::RemoteStatus {
            operation: "PUT upload set",
            status: response.status(),
        });
    }
    let readback = signed_request(&client, credentials, Method::GET, url, "auto")?
        .send()
        .await?;
    if readback.status() != StatusCode::OK {
        return Err(Error::RemoteUploadSetIntegrity);
    }
    let remote_bytes = read_response_bounded(readback, bytes.len())
        .await
        .map_err(|_| Error::RemoteUploadSetIntegrity)?;
    if remote_bytes != bytes {
        return Err(Error::RemoteUploadSetIntegrity);
    }
    persist_json(&local, &receipt)?;
    Ok(receipt)
}

async fn upload_one(
    config: &Config,
    credentials: &Credentials,
    client: &Client,
    source: &ArtifactReceipt,
    local_receipt_path: &Path,
) -> Result<UploadReceipt, Error> {
    let source_path = config.input_directory.join(&source.segment);
    let (source_bytes, source_sha256) = hash_file(&source_path)?;
    if source_bytes != source.bytes || source_sha256 != source.sha256 {
        return Err(Error::SourceIntegrity {
            segment: source.segment.clone(),
            expected_bytes: source.bytes,
            actual_bytes: source_bytes,
            expected_sha256: source.sha256.clone(),
            actual_sha256: source_sha256,
        });
    }
    let staging_path = config
        .state_directory
        .join(format!("{}.zst.partial", source.segment));
    compress(&source_path, &staging_path, config.compression_level)?;
    verify_encoding(&staging_path, source)?;
    let (compressed_bytes, compressed_sha256) = hash_file(&staging_path)?;
    let shard = source
        .segment
        .split_once('-')
        .and_then(|(_, rest)| rest.split_once('-'))
        .map(|(shard, _)| shard)
        .ok_or_else(|| Error::InvalidSegmentName(source.segment.clone()))?;
    let prefix = config.prefix.trim_matches('/');
    let object_key = format!(
        "{prefix}/shard-{shard}/segments/{}.carrack-segment.zst",
        source.sha256
    );
    let receipt_key = format!(
        "{prefix}/shard-{shard}/receipts/{}.upload.json",
        source.segment
    );
    let compressed = CompressedArtifact {
        path: &staging_path,
        bytes: compressed_bytes,
        sha256: &compressed_sha256,
    };
    let destination_etag = upload_compressed_and_readback(
        config,
        credentials,
        client,
        source,
        &object_key,
        &compressed,
    )
    .await?;
    let receipt = UploadReceipt {
        schema: "carrack-segment-upload-receipt/v1".to_owned(),
        segment: source.segment.clone(),
        encoding: "zstd".to_owned(),
        uncompressed_sha256: source.sha256.clone(),
        uncompressed_bytes: source.bytes,
        compressed_sha256,
        compressed_bytes,
        records: source.records,
        opened_at_ns: source.opened_at_ns,
        sealed_at_ns: source.sealed_at_ns,
        bucket: config.bucket.clone(),
        object_key,
        receipt_key,
        destination_etag,
        completed_at: Utc::now().to_rfc3339(),
    };
    let receipt = upload_receipt_and_readback(config, credentials, client, &receipt).await?;
    persist_receipt(local_receipt_path, &receipt)?;
    fs::remove_file(staging_path)?;
    Ok(receipt)
}

struct CompressedArtifact<'a> {
    path: &'a Path,
    bytes: u64,
    sha256: &'a str,
}

async fn upload_compressed_and_readback(
    config: &Config,
    credentials: &Credentials,
    client: &Client,
    source: &ArtifactReceipt,
    object_key: &str,
    compressed: &CompressedArtifact<'_>,
) -> Result<Option<String>, Error> {
    let segment_url = object_url(&config.endpoint, &config.bucket, object_key)?;
    let headers = [
        ("content-type".to_owned(), "application/zstd".to_owned()),
        ("content-length".to_owned(), compressed.bytes.to_string()),
        ("if-none-match".to_owned(), "*".to_owned()),
        (
            "x-amz-meta-carrack-uncompressed-sha256".to_owned(),
            source.sha256.clone(),
        ),
        (
            "x-amz-meta-carrack-compressed-sha256".to_owned(),
            compressed.sha256.to_owned(),
        ),
    ];
    let (body, body_bytes) = file_body(compressed.path).await?;
    if body_bytes != compressed.bytes {
        return Err(Error::CompressedFileChanged);
    }
    let response = signed_request_with_payload_hash(
        client,
        credentials,
        Method::PUT,
        segment_url.clone(),
        "auto",
        compressed.sha256,
        &headers,
    )?
    .body(body)
    .send()
    .await?;
    let precondition_failed = response.status() == StatusCode::PRECONDITION_FAILED;
    if !response.status().is_success() && !precondition_failed {
        return Err(Error::RemoteStatus {
            operation: "PUT segment",
            status: response.status(),
        });
    }
    let put_etag = if precondition_failed {
        None
    } else {
        response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let readback = signed_request(client, credentials, Method::GET, segment_url, "auto")?
        .send()
        .await?;
    if readback.status() != StatusCode::OK {
        return Err(Error::RemoteStatus {
            operation: "GET segment readback",
            status: readback.status(),
        });
    }
    let destination_etag = put_etag.or_else(|| {
        readback
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    });
    let mut remote_stream = readback.bytes_stream();
    let mut remote_hasher = Sha256::new();
    let mut remote_bytes = 0_u64;
    while let Some(chunk) = remote_stream.next().await {
        let chunk = chunk?;
        remote_bytes = remote_bytes
            .checked_add(u64::try_from(chunk.len()).expect("usize fits u64"))
            .ok_or(Error::CounterOverflow)?;
        remote_hasher.update(&chunk);
    }
    let remote_sha256 = hex::encode(remote_hasher.finalize());
    if remote_bytes != compressed.bytes || remote_sha256 != compressed.sha256 {
        if precondition_failed {
            return Err(Error::RemoteKeyConflict {
                operation: "segment body",
            });
        }
        return Err(Error::RemoteIntegrity {
            expected_bytes: compressed.bytes,
            actual_bytes: remote_bytes,
            expected_sha256: compressed.sha256.to_owned(),
            actual_sha256: remote_sha256,
        });
    }
    Ok(destination_etag)
}

async fn read_response_bounded(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, Error> {
    if response
        .content_length()
        .is_some_and(|length| !usize::try_from(length).is_ok_and(|size| size <= max_bytes))
    {
        return Err(Error::RemoteReceiptIntegrity);
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(Error::RemoteReceiptIntegrity);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn same_immutable_receipt(expected: &UploadReceipt, actual: &UploadReceipt) -> bool {
    let etag_compatible = match (&expected.destination_etag, &actual.destination_etag) {
        (Some(expected_etag), Some(actual_etag)) => expected_etag == actual_etag,
        // Historical uploads could omit destination_etag when PUT omitted ETag.
        (_, None) => true,
        (None, Some(_)) => false,
    };
    expected.schema == actual.schema
        && expected.segment == actual.segment
        && expected.encoding == actual.encoding
        && expected.uncompressed_sha256 == actual.uncompressed_sha256
        && expected.uncompressed_bytes == actual.uncompressed_bytes
        && expected.compressed_sha256 == actual.compressed_sha256
        && expected.compressed_bytes == actual.compressed_bytes
        && expected.records == actual.records
        && expected.opened_at_ns == actual.opened_at_ns
        && expected.sealed_at_ns == actual.sealed_at_ns
        && expected.bucket == actual.bucket
        && expected.object_key == actual.object_key
        && expected.receipt_key == actual.receipt_key
        && etag_compatible
}

async fn upload_receipt_and_readback(
    config: &Config,
    credentials: &Credentials,
    client: &Client,
    receipt: &UploadReceipt,
) -> Result<UploadReceipt, Error> {
    let receipt_bytes = serde_json::to_vec(receipt)?;
    let receipt_url = object_url(&config.endpoint, &config.bucket, &receipt.receipt_key)?;
    let response = signed_request_with_body(
        client,
        credentials,
        Method::PUT,
        receipt_url.clone(),
        "auto",
        &receipt_bytes,
        &[
            ("content-type".to_owned(), "application/json".to_owned()),
            ("if-none-match".to_owned(), "*".to_owned()),
        ],
    )?
    .body(receipt_bytes.clone())
    .send()
    .await?;
    let existed = response.status() == StatusCode::PRECONDITION_FAILED;
    if !response.status().is_success() && !existed {
        return Err(Error::RemoteStatus {
            operation: "PUT upload receipt",
            status: response.status(),
        });
    }
    let remote_receipt = signed_request(client, credentials, Method::GET, receipt_url, "auto")?
        .send()
        .await?;
    if remote_receipt.status() != StatusCode::OK {
        return Err(Error::RemoteReceiptIntegrity);
    }
    let remote_bytes = match read_response_bounded(remote_receipt, MAX_UPLOAD_RECEIPT_BYTES).await {
        Ok(bytes) => bytes,
        Err(Error::RemoteReceiptIntegrity) if existed => {
            return Err(Error::RemoteKeyConflict {
                operation: "upload receipt",
            });
        }
        Err(error) => return Err(error),
    };
    if !existed {
        if remote_bytes != receipt_bytes {
            return Err(Error::RemoteReceiptIntegrity);
        }
        return Ok(receipt.clone());
    }
    let existing: UploadReceipt =
        serde_json::from_slice(&remote_bytes).map_err(|_| Error::RemoteKeyConflict {
            operation: "upload receipt",
        })?;
    if !same_immutable_receipt(receipt, &existing) {
        return Err(Error::RemoteKeyConflict {
            operation: "upload receipt",
        });
    }
    Ok(existing)
}

fn validate_config(config: &Config) -> Result<(), Error> {
    if config.prefix.trim_matches('/').is_empty() {
        return Err(Error::InvalidPrefix);
    }
    if config.compression_level < 1 || config.compression_level > 19 {
        return Err(Error::InvalidCompressionLevel(config.compression_level));
    }
    Ok(())
}

fn validate_source_receipt(receipt: &ArtifactReceipt) -> Result<(), Error> {
    if receipt.segment.contains('/')
        || receipt.segment.contains("..")
        || !receipt.segment.ends_with(".sealed")
    {
        return Err(Error::InvalidSegmentName(receipt.segment.clone()));
    }
    if receipt.sha256.len() != 64 || !receipt.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::InvalidSourceDigest(receipt.sha256.clone()));
    }
    Ok(())
}

fn validate_existing_receipt(
    config: &Config,
    source: &ArtifactReceipt,
    existing: &UploadReceipt,
) -> Result<(), Error> {
    if existing.schema != "carrack-segment-upload-receipt/v1"
        || existing.segment != source.segment
        || existing.uncompressed_sha256 != source.sha256
        || existing.uncompressed_bytes != source.bytes
        || existing.records != source.records
        || existing.bucket != config.bucket
    {
        return Err(Error::ConflictingUploadReceipt(source.segment.clone()));
    }
    Ok(())
}

fn compress(source: &Path, destination: &Path, level: i32) -> Result<(), Error> {
    let temporary = destination.with_extension("partial.new");
    if temporary.exists() {
        fs::remove_file(&temporary)?;
    }
    if destination.exists() {
        fs::remove_file(destination)?;
    }
    let input = File::open(source)?;
    let output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)?;
    let mut encoder = zstd::stream::Encoder::new(output, level)?;
    std::io::copy(&mut std::io::BufReader::new(input), &mut encoder)?;
    let output = encoder.finish()?;
    output.sync_all()?;
    fs::rename(temporary, destination)?;
    Ok(())
}

/// Decodes the staged file and compares it with the original size and SHA-256.
///
/// Later checks only compare stored bytes, so a bad encoding must be found here,
/// while the original still exists. A wrong staging file is removed.
fn verify_encoding(staged: &Path, source: &ArtifactReceipt) -> Result<(), Error> {
    let decoded = zstd::stream::Decoder::new(File::open(staged)?)
        .and_then(|decoder| hash_reader(decoder.take(source.bytes.saturating_add(1))));
    if matches!(&decoded, Ok((bytes, sha256)) if *bytes == source.bytes && *sha256 == source.sha256)
    {
        return Ok(());
    }
    fs::remove_file(staged)?;
    Err(Error::EncodingMismatch(source.segment.clone()))
}

fn hash_file(path: &Path) -> Result<(u64, String), Error> {
    Ok(hash_reader(File::open(path)?)?)
}

fn hash_reader(mut file: impl std::io::Read) -> std::io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes += u64::try_from(read).expect("usize fits u64");
    }
    Ok((bytes, hex::encode(hasher.finalize())))
}

fn persist_receipt(path: &Path, receipt: &UploadReceipt) -> Result<(), Error> {
    persist_json(path, receipt)
}

fn persist_json(path: &Path, value: &impl Serialize) -> Result<(), Error> {
    let parent = path.parent().ok_or(Error::InvalidReceiptPath)?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or(Error::InvalidReceiptPath)?;
    let nonce = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let temporary = parent.join(format!(
        ".{name}.{}.{nanos}.{nonce}.partial",
        std::process::id()
    ));
    let write_result = (|| -> Result<(), Error> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        serde_json::to_writer(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

/// Segment upload failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Filesystem operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// HTTP request failed.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    /// Shared S3 request construction failed.
    #[error(transparent)]
    S3(#[from] crate::s3::Error),
    /// Destination prefix is empty.
    #[error("destination prefix must not be empty")]
    InvalidPrefix,
    /// Compression level is unsupported.
    #[error("zstd compression level {0} must be between 1 and 19")]
    InvalidCompressionLevel(i32),
    /// Source segment file name is unsafe or malformed.
    #[error("invalid sealed segment name {0}")]
    InvalidSegmentName(String),
    /// Source SHA-256 is malformed.
    #[error("invalid source SHA-256 {0}")]
    InvalidSourceDigest(String),
    /// Source artifact did not match its recorder receipt.
    #[error(
        "source integrity failed for {segment}: expected {expected_bytes} bytes/{expected_sha256}, got {actual_bytes} bytes/{actual_sha256}"
    )]
    SourceIntegrity {
        /// Artifact name.
        segment: String,
        /// Receipt byte count.
        expected_bytes: u64,
        /// Observed byte count.
        actual_bytes: u64,
        /// Receipt digest.
        expected_sha256: String,
        /// Observed digest.
        actual_sha256: String,
    },
    /// Remote operation returned a non-success status.
    #[error("{operation} returned {status}")]
    RemoteStatus {
        /// Operation identity.
        operation: &'static str,
        /// HTTP status.
        status: StatusCode,
    },
    /// Full remote readback did not reproduce uploaded compressed bytes.
    #[error(
        "remote integrity failed: expected {expected_bytes} bytes/{expected_sha256}, got {actual_bytes} bytes/{actual_sha256}"
    )]
    RemoteIntegrity {
        /// Expected bytes.
        expected_bytes: u64,
        /// Observed bytes.
        actual_bytes: u64,
        /// Expected digest.
        expected_sha256: String,
        /// Observed digest.
        actual_sha256: String,
    },
    /// Remote upload receipt did not round-trip exactly.
    #[error("remote upload receipt did not round-trip exactly")]
    RemoteReceiptIntegrity,
    /// Conditional PUT observed a conflicting pre-existing remote object.
    #[error("remote {operation} already exists with conflicting content")]
    RemoteKeyConflict {
        /// Object kind that conflicted.
        operation: &'static str,
    },
    /// Existing durable upload receipt conflicts with the source artifact.
    #[error("conflicting upload receipt for {0}")]
    ConflictingUploadReceipt(String),
    /// Receipt path has no parent directory.
    #[error("upload receipt path has no parent")]
    InvalidReceiptPath,
    /// Byte counter overflowed.
    #[error("byte counter overflow")]
    CounterOverflow,
    /// Compressed staging changed between hashing and streaming.
    #[error("compressed staging file changed before upload")]
    CompressedFileChanged,
    /// Upload receipt set was empty or non-unique.
    #[error("upload receipt set is empty or non-unique")]
    InvalidUploadSet,
    /// Upload receipt set exceeded the bounded manifest size.
    #[error("upload receipt set has {0} bytes and exceeds 1 MiB")]
    UploadSetTooLarge(usize),
    /// Existing local upload-set receipt conflicts with the current set.
    #[error("existing upload-set receipt conflicts with current membership")]
    ConflictingUploadSet,
    /// The encoded segment does not decode to the original bytes.
    #[error("encoded segment {0} does not decode to the original")]
    EncodingMismatch(String),
    /// Remote upload-set manifest did not read back byte-identically.
    #[error("remote upload-set manifest failed exact readback verification")]
    RemoteUploadSetIntegrity,
}

impl Error {
    fn is_source_specific(&self) -> bool {
        matches!(
            self,
            Self::Json(_)
                | Self::SourceIntegrity { .. }
                | Self::InvalidSegmentName(_)
                | Self::InvalidSourceDigest(_)
                | Self::ConflictingUploadReceipt(_)
                | Self::CompressedFileChanged
                | Self::EncodingMismatch(_)
                | Self::RemoteKeyConflict { .. }
        ) || matches!(self, Self::Io(error) if error.kind() == std::io::ErrorKind::NotFound)
    }

    /// Stable credential-free classification suitable for control-plane reports.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::UploadSetTooLarge(_) => "upload_set_too_large",
            Self::InvalidUploadSet => "upload_set_invalid",
            Self::ConflictingUploadSet => "upload_set_conflict",
            Self::RemoteUploadSetIntegrity => "upload_set_integrity_failed",
            Self::RemoteStatus { operation, .. } if *operation == "PUT upload set" => {
                "upload_set_put_rejected"
            }
            Self::RemoteStatus { .. } => "segment_upload_remote_rejected",
            Self::RemoteKeyConflict { .. } => "segment_upload_remote_conflict",
            Self::RemoteIntegrity { .. }
            | Self::RemoteReceiptIntegrity
            | Self::SourceIntegrity { .. } => "segment_upload_integrity_failed",
            Self::InvalidPrefix
            | Self::InvalidCompressionLevel(_)
            | Self::InvalidSegmentName(_)
            | Self::InvalidSourceDigest(_)
            | Self::InvalidReceiptPath
            | Self::Json(_) => "segment_upload_contract_invalid",
            Self::ConflictingUploadReceipt(_) => "segment_upload_receipt_conflict",
            Self::CounterOverflow => "segment_upload_counter_overflow",
            Self::CompressedFileChanged => "segment_upload_staging_changed",
            Self::EncodingMismatch(_) => "segment_upload_encoding_mismatch",
            Self::Io(_) | Self::Http(_) | Self::S3(_) => "segment_upload_io_failed",
        }
    }

    /// Bounded credential-free explanation suitable for control-plane reports.
    #[must_use]
    pub fn safe_message(&self) -> &'static str {
        match self {
            Self::UploadSetTooLarge(_) => {
                "the exact upload-set membership exceeded its bounded manifest size"
            }
            Self::InvalidUploadSet => "the exact upload-set membership was invalid",
            Self::ConflictingUploadSet => {
                "local upload-set evidence conflicted with the completed membership"
            }
            Self::RemoteUploadSetIntegrity => {
                "the upload-set manifest failed exact remote readback"
            }
            Self::RemoteStatus { .. } => "the destination rejected a segment upload operation",
            Self::RemoteKeyConflict { .. } => {
                "a remote object already existed at the immutable key with different content"
            }
            Self::RemoteIntegrity { .. }
            | Self::RemoteReceiptIntegrity
            | Self::SourceIntegrity { .. } => "segment upload integrity verification failed",
            Self::InvalidPrefix
            | Self::InvalidCompressionLevel(_)
            | Self::InvalidSegmentName(_)
            | Self::InvalidSourceDigest(_)
            | Self::InvalidReceiptPath => "the segment upload contract was invalid",
            Self::Json(_) => "a segment upload receipt was not valid JSON",
            Self::ConflictingUploadReceipt(_) => {
                "an existing segment upload receipt conflicted with the source"
            }
            Self::CounterOverflow => "segment upload accounting overflowed",
            Self::CompressedFileChanged => "compressed staging changed before upload",
            Self::EncodingMismatch(_) => {
                "the encoded segment does not decode to the original; nothing was published"
            }
            Self::Io(_) | Self::Http(_) | Self::S3(_) => "segment upload I/O failed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_url_encodes_each_key_segment() {
        let endpoint = Url::parse("https://example.invalid").expect("URL");
        let actual = object_url(&endpoint, "bucket", "a b/c+d").expect("object URL");
        assert_eq!(actual.as_str(), "https://example.invalid/bucket/a%20b/c+d");
    }

    #[test]
    fn invalid_source_names_fail_closed() {
        let receipt = ArtifactReceipt {
            schema: "test".to_owned(),
            segment: "../escape.sealed".to_owned(),
            sha256: "0".repeat(64),
            bytes: 1,
            records: 1,
            opened_at_ns: 1,
            sealed_at_ns: 2,
        };
        assert!(matches!(
            validate_source_receipt(&receipt),
            Err(Error::InvalidSegmentName(_))
        ));
    }

    #[test]
    fn compression_round_trips_exact_bytes() {
        let directory = tempfile::tempdir().expect("tempdir");
        let source = directory.path().join("source");
        let compressed = directory.path().join("source.zst.partial");
        fs::write(&source, b"exact bytes\n".repeat(1024)).expect("write source");
        compress(&source, &compressed, 3).expect("compress");
        let decoded = zstd::stream::decode_all(File::open(compressed).expect("open compressed"))
            .expect("decode");
        assert_eq!(decoded, b"exact bytes\n".repeat(1024));
    }

    #[test]
    fn a_bad_encoding_or_a_changed_source_is_not_published() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let staged = temporary.path().join("staged");
        let original = b"exact bytes\n".repeat(1024);
        let receipt = |bytes: &[u8]| ArtifactReceipt {
            schema: "test/v1".to_owned(),
            segment: "segment".to_owned(),
            sha256: hex::encode(Sha256::digest(bytes)),
            bytes: bytes.len() as u64,
            records: 1,
            opened_at_ns: 1,
            sealed_at_ns: 2,
        };
        let encoded = zstd::stream::encode_all(original.as_slice(), 3).expect("encode");
        fs::write(&staged, &encoded).expect("write");
        verify_encoding(&staged, &receipt(&original)).expect("valid");
        assert!(staged.exists());
        // The source changed between hashing and encoding.
        let mut other = original.clone();
        other[5] ^= 1;
        let error = verify_encoding(&staged, &receipt(&other)).expect_err("changed");
        assert!(error.is_source_specific());
        assert_eq!(error.code(), "segment_upload_encoding_mismatch");
        assert!(!staged.exists());
        // The encoder wrote a truncated frame, or more than the original.
        for stored in [
            encoded[..encoded.len() - 4].to_vec(),
            zstd::stream::encode_all([original.as_slice(), b"x"].concat().as_slice(), 3)
                .expect("encode"),
        ] {
            fs::write(&staged, stored).expect("write");
            assert!(verify_encoding(&staged, &receipt(&original)).is_err());
        }
    }

    #[test]
    fn pruning_requires_and_retains_the_durable_upload_receipt() {
        let directory = tempfile::tempdir().expect("tempdir");
        let input = directory.path().join("input");
        let state = directory.path().join("state");
        fs::create_dir_all(&input).expect("input");
        fs::create_dir_all(&state).expect("state");
        let segment = "shard-0-1.sealed";
        fs::write(input.join(segment), b"exact").expect("segment");
        fs::write(input.join("shard-0-1.receipt.json"), b"{\"source\":true}\n")
            .expect("source receipt");
        let receipt = UploadReceipt {
            schema: "carrack-segment-upload-receipt/v1".to_owned(),
            segment: segment.to_owned(),
            encoding: "zstd".to_owned(),
            uncompressed_sha256: "0".repeat(64),
            uncompressed_bytes: 5,
            compressed_sha256: "1".repeat(64),
            compressed_bytes: 3,
            records: 1,
            opened_at_ns: 1,
            sealed_at_ns: 2,
            bucket: "bucket".to_owned(),
            object_key: "prefix/shard-0/segments/object".to_owned(),
            receipt_key: "prefix/shard-0/receipts/receipt".to_owned(),
            destination_etag: None,
            completed_at: "2026-07-27T00:00:00Z".to_owned(),
        };
        persist_receipt(&state.join(format!("{segment}.upload.json")), &receipt)
            .expect("upload receipt");
        let config = Config {
            input_directory: input.clone(),
            state_directory: state.clone(),
            endpoint: Url::parse("https://example.invalid").expect("endpoint"),
            bucket: "bucket".to_owned(),
            prefix: "prefix".to_owned(),
            compression_level: 3,
        };

        assert_eq!(prune_uploaded_sources(&config).expect("prune"), (1, 5));
        assert!(!input.join(segment).exists());
        assert!(!input.join("shard-0-1.receipt.json").exists());
        assert!(state.join(format!("{segment}.upload.json")).exists());
        assert_eq!(prune_uploaded_sources(&config).expect("idempotent"), (0, 0));
    }

    #[tokio::test]
    async fn continuous_passes_isolate_poison_receipts_without_blocking_later_sources() {
        let directory = tempfile::tempdir().expect("tempdir");
        let input = directory.path().join("input");
        let state = directory.path().join("state");
        fs::create_dir_all(&input).expect("input");
        fs::create_dir_all(&state).expect("state");
        fs::write(input.join("a.receipt.json"), b"{not-json\n").expect("poison source");

        let segment = "shard-0-2.sealed";
        let source_receipt = serde_json::json!({
            "schema":"carrack-hyperliquid-segment-receipt/v1",
            "segment":segment,
            "sha256":"0".repeat(64),
            "bytes":5,
            "records":1,
            "opened_at_ns":1,
            "sealed_at_ns":2
        });
        fs::write(
            input.join("shard-0-2.receipt.json"),
            serde_json::to_vec(&source_receipt).expect("source receipt"),
        )
        .expect("write source receipt");
        fs::write(input.join(segment), b"exact").expect("segment");
        let receipt = UploadReceipt {
            schema: "carrack-segment-upload-receipt/v1".to_owned(),
            segment: segment.to_owned(),
            encoding: "zstd".to_owned(),
            uncompressed_sha256: "0".repeat(64),
            uncompressed_bytes: 5,
            compressed_sha256: "1".repeat(64),
            compressed_bytes: 3,
            records: 1,
            opened_at_ns: 1,
            sealed_at_ns: 2,
            bucket: "bucket".to_owned(),
            object_key: "prefix/shard-0/segments/object".to_owned(),
            receipt_key: "prefix/shard-0/receipts/receipt".to_owned(),
            destination_etag: None,
            completed_at: "2026-08-09T00:00:00Z".to_owned(),
        };
        persist_receipt(&state.join(format!("{segment}.upload.json")), &receipt)
            .expect("upload receipt");
        let config = Config {
            input_directory: input.clone(),
            state_directory: state.clone(),
            endpoint: Url::parse("https://example.invalid").expect("endpoint"),
            bucket: "bucket".to_owned(),
            prefix: "prefix".to_owned(),
            compression_level: 3,
        };
        let credentials = Credentials::test("access", "secret", None);

        let upload = upload_pending_continuous(&config, &credentials)
            .await
            .expect("continuous upload");
        assert!(upload.completed.is_empty());
        assert_eq!(upload.failures.len(), 1);
        assert_eq!(upload.failures[0].source_receipt, "a.receipt.json");

        fs::write(state.join("a.upload.json"), b"{not-json\n").expect("poison upload");
        let prune = prune_uploaded_sources_continuous(&config).expect("continuous prune");
        assert_eq!((prune.files, prune.bytes), (1, 5));
        assert_eq!(prune.failures.len(), 1);
        assert_eq!(prune.failures[0].source_receipt, "a.upload.json");
        assert!(input.join("a.receipt.json").exists());
        assert!(!input.join(segment).exists());
        assert!(!input.join("shard-0-2.receipt.json").exists());
    }

    struct MockS3Step {
        method: &'static str,
        path: String,
        require_if_none_match: bool,
        status: u16,
        etag: Option<&'static str>,
        body: Vec<u8>,
    }

    async fn spawn_mock_s3(steps: Vec<MockS3Step>) -> (Url, tokio::task::JoinHandle<()>) {
        use std::fmt::Write as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock s3");
        let addr = listener.local_addr().expect("mock addr");
        let handle = tokio::spawn(async move {
            for step in steps {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 4096];
                let header_end = loop {
                    let n = socket.read(&mut tmp).await.expect("read");
                    assert!(n > 0, "unexpected EOF waiting for headers");
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let mut lines = head.lines();
                let mut parts = lines.next().expect("request line").split_whitespace();
                assert_eq!(parts.next(), Some(step.method), "method mismatch");
                assert_eq!(parts.next(), Some(step.path.as_str()), "path mismatch");
                let mut content_length = 0_usize;
                let mut saw_if_none_match = false;
                for line in lines {
                    if let Some((name, val)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = val.trim().parse().unwrap_or(0);
                        }
                        if name.eq_ignore_ascii_case("if-none-match") && val.trim() == "*" {
                            saw_if_none_match = true;
                        }
                    }
                }
                if step.require_if_none_match {
                    assert!(saw_if_none_match, "missing If-None-Match: * header");
                }
                while buf.len() < header_end + content_length {
                    let n = socket.read(&mut tmp).await.expect("read body");
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let reason = if step.status == 200 {
                    "OK"
                } else {
                    "Precondition Failed"
                };
                let mut resp = format!(
                    "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    step.status,
                    step.body.len()
                );
                if let Some(etag) = step.etag {
                    let _ = write!(resp, "ETag: {etag}\r\n");
                }
                resp.push_str("\r\n");
                socket.write_all(resp.as_bytes()).await.expect("write head");
                socket.write_all(&step.body).await.expect("write body");
                socket.shutdown().await.expect("shutdown");
            }
        });
        (
            Url::parse(&format!("http://{addr}")).expect("mock url"),
            handle,
        )
    }

    fn write_test_segment(directory: &Path) -> (PathBuf, String, u64, Vec<u8>, String) {
        let input = directory.join("input");
        fs::create_dir_all(&input).expect("input");
        let segment = "shard-0-100.sealed";
        let source_path = input.join(segment);
        fs::write(&source_path, b"immutable recorder payload\n").expect("write segment");
        let (source_bytes, source_sha256) = hash_file(&source_path).expect("hash source");
        let compressed_tmp = directory.join("expected.zst");
        compress(&source_path, &compressed_tmp, 3).expect("compress expected");
        let compressed_bytes = fs::read(&compressed_tmp).expect("read compressed");
        let compressed_sha256 = hex::encode(Sha256::digest(&compressed_bytes));
        let source_receipt = serde_json::json!({
            "schema":"carrack-hyperliquid-segment-receipt/v1",
            "segment":segment,
            "sha256":source_sha256,
            "bytes":source_bytes,
            "records":1,
            "opened_at_ns":1,
            "sealed_at_ns":2
        });
        fs::write(
            input.join("shard-0-100.receipt.json"),
            serde_json::to_vec(&source_receipt).expect("source receipt"),
        )
        .expect("write source receipt");
        (
            input,
            source_sha256,
            source_bytes,
            compressed_bytes,
            compressed_sha256,
        )
    }

    #[tokio::test]
    async fn conditional_put_verifies_existing_match_on_412() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (input, source_sha256, source_bytes, compressed_bytes, compressed_sha256) =
            write_test_segment(directory.path());
        let state = directory.path().join("state");
        fs::create_dir_all(&state).expect("state");

        let seg_path =
            format!("/bucket/prefix/shard-0/segments/{source_sha256}.carrack-segment.zst");
        let rcpt_path = "/bucket/prefix/shard-0/receipts/shard-0-100.sealed.upload.json".to_owned();
        let existing_receipt = UploadReceipt {
            schema: "carrack-segment-upload-receipt/v1".to_owned(),
            segment: "shard-0-100.sealed".to_owned(),
            encoding: "zstd".to_owned(),
            uncompressed_sha256: source_sha256.clone(),
            uncompressed_bytes: source_bytes,
            compressed_sha256,
            compressed_bytes: u64::try_from(compressed_bytes.len()).unwrap(),
            records: 1,
            opened_at_ns: 1,
            sealed_at_ns: 2,
            bucket: "bucket".to_owned(),
            object_key: format!("prefix/shard-0/segments/{source_sha256}.carrack-segment.zst"),
            receipt_key: "prefix/shard-0/receipts/shard-0-100.sealed.upload.json".to_owned(),
            destination_etag: Some("\"etag-existing\"".to_owned()),
            completed_at: "2026-08-01T00:00:00Z".to_owned(),
        };

        let (endpoint, handle) = spawn_mock_s3(vec![
            MockS3Step {
                method: "PUT",
                path: seg_path.clone(),
                require_if_none_match: true,
                status: 412,
                etag: Some("\"etag-stale-on-412\""),
                body: Vec::new(),
            },
            MockS3Step {
                method: "GET",
                path: seg_path,
                require_if_none_match: false,
                status: 200,
                etag: Some("\"etag-existing\""),
                body: compressed_bytes,
            },
            MockS3Step {
                method: "PUT",
                path: rcpt_path.clone(),
                require_if_none_match: true,
                status: 412,
                etag: None,
                body: Vec::new(),
            },
            MockS3Step {
                method: "GET",
                path: rcpt_path,
                require_if_none_match: false,
                status: 200,
                etag: None,
                body: serde_json::to_vec(&existing_receipt).expect("serialize receipt"),
            },
        ])
        .await;

        let config = Config {
            input_directory: input,
            state_directory: state,
            endpoint,
            bucket: "bucket".to_owned(),
            prefix: "prefix".to_owned(),
            compression_level: 3,
        };
        let credentials = Credentials::test("access", "secret", None);
        let uploaded = upload_pending(&config, &credentials)
            .await
            .expect("idempotent 412");
        assert_eq!(uploaded, vec![existing_receipt]);
        handle.await.expect("mock finished");
    }

    #[tokio::test]
    async fn conditional_put_rejects_conflicting_existing_object_on_412() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (input, source_sha256, _, _, _) = write_test_segment(directory.path());
        let state = directory.path().join("state");
        fs::create_dir_all(&state).expect("state");
        let seg_path =
            format!("/bucket/prefix/shard-0/segments/{source_sha256}.carrack-segment.zst");
        let (endpoint, handle) = spawn_mock_s3(vec![
            MockS3Step {
                method: "PUT",
                path: seg_path.clone(),
                require_if_none_match: true,
                status: 412,
                etag: None,
                body: Vec::new(),
            },
            MockS3Step {
                method: "GET",
                path: seg_path,
                require_if_none_match: false,
                status: 200,
                etag: None,
                body: b"different-compressed-bytes".to_vec(),
            },
        ])
        .await;
        let config = Config {
            input_directory: input,
            state_directory: state,
            endpoint,
            bucket: "bucket".to_owned(),
            prefix: "prefix".to_owned(),
            compression_level: 3,
        };
        let credentials = Credentials::test("access", "secret", None);
        let err = upload_pending(&config, &credentials)
            .await
            .expect_err("must reject conflicting existing object");
        assert!(matches!(err, Error::RemoteKeyConflict { .. }));
        assert!(err.is_source_specific());
        handle.await.expect("conflict mock finished");
    }

    #[test]
    fn historical_receipt_without_etag_remains_compatible_and_leftover_partial_does_not_block() {
        let expected = UploadReceipt {
            schema: "carrack-segment-upload-receipt/v1".to_owned(),
            segment: "shard-0-1.sealed".to_owned(),
            encoding: "zstd".to_owned(),
            uncompressed_sha256: "0".repeat(64),
            uncompressed_bytes: 5,
            compressed_sha256: "1".repeat(64),
            compressed_bytes: 3,
            records: 1,
            opened_at_ns: 1,
            sealed_at_ns: 2,
            bucket: "bucket".to_owned(),
            object_key: "obj".to_owned(),
            receipt_key: "rcpt".to_owned(),
            destination_etag: Some("\"etag\"".to_owned()),
            completed_at: "2026-08-02T00:00:00Z".to_owned(),
        };
        let mut historical = expected.clone();
        historical.destination_etag = None;
        historical.completed_at = "2026-08-01T00:00:00Z".to_owned();
        assert!(same_immutable_receipt(&expected, &historical));
        historical.destination_etag = Some("\"other\"".to_owned());
        assert!(!same_immutable_receipt(&expected, &historical));

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("shard-0-1.sealed.upload.json");
        fs::write(target.with_extension("json.partial"), b"stale crash").expect("stale");
        persist_receipt(&target, &expected).expect("unique temp file recovers cleanly");
        assert!(target.exists());
    }
}
