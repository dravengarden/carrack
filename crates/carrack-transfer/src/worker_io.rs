//! Bounded-memory source staging for the finite Rust transfer worker.

use crate::s3::{
    Credentials, file_body, object_url, signed_request, signed_request_with_payload_hash,
    signed_request_with_unsigned_payload,
};
use crate::sharding::WorkerSourceObject;
use base64::Engine as _;
use futures_util::{Stream, StreamExt as _};
use md5::Md5;
use reqwest::{Client, Method, StatusCode, Url, header::HeaderMap};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use tokio::io::AsyncWriteExt as _;
use tokio::time::{Duration, sleep};

static PARTIAL_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const MAX_SERVICE_ERROR_BYTES: usize = 16 * 1024;

/// Source request and private staging settings.
#[derive(Clone, Debug)]
pub struct StageConfig {
    /// Regional source S3 origin.
    pub source_endpoint: Url,
    /// AWS region used in the source `SigV4` scope.
    pub source_region: String,
    /// Whether to send the Requester Pays acknowledgement.
    pub requester_pays: bool,
    /// Private per-job staging directory.
    pub work_directory: PathBuf,
}

/// A source object synchronized to disk with complete body digests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedObject {
    /// Private temporary file containing the exact source body.
    pub path: PathBuf,
    /// Exact staged byte count.
    pub bytes: u64,
    /// Lowercase whole-body MD5.
    pub md5: String,
    /// Lowercase whole-body SHA-256.
    pub sha256: String,
}

/// Immutable destination identity used by one finite assignment.
#[derive(Clone, Debug)]
pub struct DestinationConfig {
    /// S3-compatible destination origin.
    pub endpoint: Url,
    /// Destination bucket.
    pub bucket: String,
    /// Normalized destination prefix.
    pub prefix: String,
}

/// Destination evidence produced before appending the durable worker ledger.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DestinationResult {
    /// Exact destination object key.
    pub key: String,
    /// Destination `ETag` observed after verification.
    pub etag: String,
    /// `adopted`, `uploaded`, or `raced-existing`.
    pub action: String,
    /// Attempted destination body bytes attributed to this operation.
    pub bytes_sent: u64,
}

/// Downloads and synchronizes one immutable source object before upload.
///
/// The caller must reserve `object.size` source bytes before invoking this
/// function. The response is rejected on source identity or length drift.
///
/// # Errors
///
/// Returns an error for unsafe configuration, request/signing failure, source
/// status or identity drift, body read failure, size disagreement, or local I/O
/// failure. A failed attempt removes its partial file.
pub async fn stage_source(
    client: &Client,
    credentials: &Credentials,
    config: &StageConfig,
    object: &WorkerSourceObject,
) -> Result<StagedObject, Error> {
    stage_source_with_progress(client, credentials, config, object, &|_| {}).await
}

/// Downloads and synchronizes one source object while reporting exact body
/// byte increments to a bounded observer.
///
/// # Errors
///
/// Returns the same bounded failures as [`stage_source`].
pub async fn stage_source_with_progress(
    client: &Client,
    credentials: &Credentials,
    config: &StageConfig,
    object: &WorkerSourceObject,
    progress: &(dyn Fn(u64) + Sync),
) -> Result<StagedObject, Error> {
    validate(config, object)?;
    std::fs::create_dir_all(&config.work_directory)?;
    #[cfg(unix)]
    std::fs::set_permissions(
        &config.work_directory,
        std::fs::Permissions::from_mode(0o700),
    )?;
    let mut url = object_url(&config.source_endpoint, &object.bucket, &object.key)?;
    if let Some(version_id) = object
        .version_id
        .as_deref()
        .filter(|value| !value.is_empty() && *value != "null")
    {
        url.query_pairs_mut().append_pair("versionId", version_id);
    }
    let mut headers = Vec::with_capacity(2);
    if let Some(etag) = object
        .etag
        .as_deref()
        .filter(|value| !value.is_empty() && *value != "null")
    {
        headers.push(("if-match".to_owned(), quoted_etag(etag)));
    }
    if config.requester_pays {
        headers.push(("x-amz-request-payer".to_owned(), "requester".to_owned()));
    }
    let empty_hash = hex::encode(Sha256::digest([]));
    let response = signed_request_with_payload_hash(
        client,
        credentials,
        Method::GET,
        url,
        &config.source_region,
        &empty_hash,
        &headers,
    )?
    .send()
    .await?;
    if !response.status().is_success() {
        return Err(classify_source_error(response).await);
    }
    if response.content_length() != Some(object.size) {
        return Err(Error::SourceLength {
            expected: object.size,
            actual: response.content_length(),
        });
    }
    if let Some(expected) = object.etag.as_deref().filter(|value| !value.is_empty()) {
        let expected = trim_etag(expected);
        let actual = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(trim_etag);
        if actual.as_deref() != Some(expected.as_str()) {
            return Err(Error::SourceEtag);
        }
    }
    let path = partial_path(&config.work_directory);
    let result =
        stage_stream_with_progress(response.bytes_stream(), &path, object.size, progress).await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&path).await;
    }
    result
}

#[derive(Deserialize)]
struct ServiceError {
    #[serde(rename = "Code")]
    code: String,
}

async fn classify_source_error(response: reqwest::Response) -> Error {
    let status = response.status();
    if status == StatusCode::FORBIDDEN {
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                return Error::SourceStatus(status);
            };
            if body.len().saturating_add(chunk.len()) > MAX_SERVICE_ERROR_BYTES {
                return Error::SourceStatus(status);
            }
            body.extend_from_slice(&chunk);
        }
        if is_expired_source_error(&body) {
            return Error::SourceCredentialExpired;
        }
        if let Some(error) = source_authorization_error(&body) {
            return error;
        }
    }
    Error::SourceStatus(status)
}

fn is_expired_source_error(body: &[u8]) -> bool {
    quick_xml::de::from_reader::<_, ServiceError>(body)
        .ok()
        .is_some_and(|error| matches!(error.code.as_str(), "ExpiredToken" | "RequestExpired"))
}

fn source_authorization_error(body: &[u8]) -> Option<Error> {
    let error = quick_xml::de::from_reader::<_, ServiceError>(body).ok()?;
    match error.code.as_str() {
        "InvalidAccessKeyId" | "InvalidToken" => Some(Error::SourceCredentialRejected),
        "SignatureDoesNotMatch" => Some(Error::SourceSignatureRejected),
        _ => None,
    }
}

/// Publishes one fully synchronized staged object and verifies the destination.
///
/// The caller must reserve `staged.bytes` destination bytes before invoking
/// this function. The first request is an idempotent conditional PUT. A prior
/// successful write whose ledger append was interrupted is reconciled by an
/// independent one-byte GET probe after the conditional conflict.
///
/// # Errors
///
/// Returns an error for incomplete destination configuration, staged length
/// drift, signing/HTTP failure, conflicting destination content, failed
/// conditional reconciliation, or missing post-upload checksum metadata.
#[expect(
    clippy::too_many_lines,
    reason = "keep conditional PUT outcomes and their exact readback requirements together"
)]
pub async fn upload_staged(
    client: &Client,
    credentials: &Credentials,
    config: &DestinationConfig,
    object: &WorkerSourceObject,
    staged: &StagedObject,
    manifest_sha256: &str,
) -> Result<DestinationResult, Error> {
    validate_destination_config(config, staged, manifest_sha256)?;
    let prefix = config.prefix.trim_matches('/');
    let key = format!("{prefix}/{}/{}", object.bucket, object.key);
    let url = object_url(&config.endpoint, &config.bucket, &key)?;
    let put_response = match put_staged(
        client,
        credentials,
        object,
        staged,
        manifest_sha256,
        url.clone(),
    )
    .await
    {
        Ok(response) if response.status().is_server_error() => {
            // A server error can arrive after the object was committed. Check
            // exact content and provenance before declaring the task failed.
            // Do not retransmit: the finite assignment reserves one body only.
            return reconcile_server_error(
                client,
                credentials,
                &url,
                staged,
                key,
                manifest_sha256,
                response,
            )
            .await;
        }
        Ok(response) => response,
        Err(Error::Http(_)) => {
            // A transport failure after sending a conditional PUT is
            // ambiguous: R2 may already have committed the complete body.
            // Reconcile with a bounded read before spending retry bytes. The
            // immutable conditional request makes one retry safe only when
            // the destination still reports the key as absent.
            let probe = destination_probe_with_retry(client, credentials, &url).await?;
            if probe.status().is_success() {
                return validate_destination_probe(
                    probe.headers(),
                    staged,
                    key,
                    "uploaded",
                    staged.bytes,
                    true,
                    manifest_sha256,
                );
            }
            if probe.status() != StatusCode::NOT_FOUND {
                return Err(Error::DestinationStatus {
                    operation: "GET probe after ambiguous PUT",
                    status: probe.status(),
                    service_code: None,
                });
            }
            put_staged(
                client,
                credentials,
                object,
                staged,
                manifest_sha256,
                url.clone(),
            )
            .await?
        }
        Err(error) => return Err(error),
    };
    let put_status = put_response.status();
    if put_status == StatusCode::PRECONDITION_FAILED {
        let probe = destination_probe_with_retry(client, credentials, &url).await?;
        if !probe.status().is_success() {
            return Err(Error::DestinationStatus {
                operation: "GET probe after conditional race",
                status: probe.status(),
                service_code: None,
            });
        }
        return validate_destination_probe(
            probe.headers(),
            staged,
            key,
            "raced-existing",
            staged.bytes,
            false,
            manifest_sha256,
        );
    }
    if !put_status.is_success() {
        return Err(classify_destination_error(put_response, "PUT").await);
    }
    let probe = destination_probe_with_retry(client, credentials, &url).await?;
    if !probe.status().is_success() {
        return Err(Error::DestinationStatus {
            operation: "GET probe after PUT",
            status: probe.status(),
            service_code: None,
        });
    }
    validate_destination_probe(
        probe.headers(),
        staged,
        key,
        "uploaded",
        staged.bytes,
        true,
        manifest_sha256,
    )
}

async fn reconcile_server_error(
    client: &Client,
    credentials: &Credentials,
    url: &Url,
    staged: &StagedObject,
    key: String,
    manifest_sha256: &str,
    response: reqwest::Response,
) -> Result<DestinationResult, Error> {
    let probe = destination_probe_with_retry(client, credentials, url).await?;
    if probe.status().is_success() {
        return validate_destination_probe(
            probe.headers(),
            staged,
            key,
            "uploaded",
            staged.bytes,
            true,
            manifest_sha256,
        );
    }
    Err(classify_destination_error(response, "PUT").await)
}

async fn destination_probe_with_retry(
    client: &Client,
    credentials: &Credentials,
    url: &Url,
) -> Result<reqwest::Response, Error> {
    let mut attempt = 0_u32;
    loop {
        attempt += 1;
        let response = signed_request(client, credentials, Method::GET, url.clone(), "auto")?
            .header(reqwest::header::RANGE, "bytes=0-0")
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(_) if attempt < 3 => {
                sleep(Duration::from_millis(250_u64 << (attempt - 1))).await;
                continue;
            }
            Err(error) => return Err(Error::Http(error)),
        };
        if attempt >= 3 || !retryable_probe_status(response.status()) {
            return Ok(response);
        }
        sleep(Duration::from_millis(250_u64 << (attempt - 1))).await;
    }
}

fn retryable_probe_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

/// Publishes the complete synchronized ledger as a resumable checkpoint.
///
/// The checkpoint is mutable by design and always represents the complete
/// local append-only ledger at one synchronized boundary.
///
/// # Errors
///
/// Returns an error for an unsafe key, local ledger read/hash failure,
/// signing/streaming failure, or a non-success destination response.
pub async fn publish_ledger_checkpoint(
    client: &Client,
    credentials: &Credentials,
    config: &DestinationConfig,
    ledger_path: &Path,
    checkpoint_key: &str,
    run_id: &str,
) -> Result<(), Error> {
    publish_checkpoint_file(
        client,
        credentials,
        config,
        ledger_path,
        checkpoint_key,
        run_id,
        "ledger",
    )
    .await
}

/// Publishes the complete synchronized worker event stream beside its ledger.
///
/// # Errors
///
/// Returns an error for an unsafe ledger checkpoint key, local event-stream
/// read/hash failure, signing/streaming failure, or a non-success response.
pub async fn publish_worker_events_checkpoint(
    client: &Client,
    credentials: &Credentials,
    config: &DestinationConfig,
    events_path: &Path,
    ledger_checkpoint_key: &str,
    run_id: &str,
) -> Result<(), Error> {
    let events_key = worker_events_checkpoint_key(ledger_checkpoint_key)?;
    publish_checkpoint_file(
        client,
        credentials,
        config,
        events_path,
        &events_key,
        run_id,
        "worker-events",
    )
    .await
}

fn worker_events_checkpoint_key(ledger_checkpoint_key: &str) -> Result<String, Error> {
    if ledger_checkpoint_key.is_empty() || ledger_checkpoint_key.ends_with('/') {
        return Err(Error::InvalidCheckpoint);
    }
    Ok(ledger_checkpoint_key.rsplit_once('/').map_or_else(
        || "events.jsonl".to_owned(),
        |(parent, _)| format!("{parent}/events.jsonl"),
    ))
}

async fn publish_checkpoint_file(
    client: &Client,
    credentials: &Credentials,
    config: &DestinationConfig,
    path: &Path,
    checkpoint_key: &str,
    run_id: &str,
    checkpoint_kind: &'static str,
) -> Result<(), Error> {
    if checkpoint_key.is_empty()
        || checkpoint_key.starts_with('/')
        || checkpoint_key
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        || run_id.is_empty()
    {
        return Err(Error::InvalidCheckpoint);
    }
    let (bytes, md5, _sha256) = hash_file(path)?;
    let content_md5 = base64::engine::general_purpose::STANDARD
        .encode(hex::decode(md5).map_err(|_| Error::InvalidDigest)?);
    let headers = vec![
        ("content-md5".to_owned(), content_md5),
        ("x-amz-meta-run-id".to_owned(), run_id.to_owned()),
        (
            "x-amz-meta-carrack-checkpoint-kind".to_owned(),
            checkpoint_kind.to_owned(),
        ),
    ];
    let url = object_url(&config.endpoint, &config.bucket, checkpoint_key)?;
    let (body, body_length) = file_body(path).await?;
    if body_length != bytes {
        return Err(Error::StagedLength {
            expected: bytes,
            actual: body_length,
        });
    }
    let response = signed_request_with_unsigned_payload(
        client,
        credentials,
        Method::PUT,
        url,
        "auto",
        &headers,
    )?
    .header(reqwest::header::CONTENT_LENGTH, bytes)
    .body(body)
    .send()
    .await?;
    if !response.status().is_success() {
        return Err(Error::DestinationStatus {
            operation: "PUT worker checkpoint",
            status: response.status(),
            service_code: None,
        });
    }
    Ok(())
}

async fn put_staged(
    client: &Client,
    credentials: &Credentials,
    object: &WorkerSourceObject,
    staged: &StagedObject,
    manifest_sha256: &str,
    url: Url,
) -> Result<reqwest::Response, Error> {
    let content_md5 = base64::engine::general_purpose::STANDARD
        .encode(hex::decode(&staged.md5).map_err(|_| Error::InvalidDigest)?);
    let headers = vec![
        ("content-md5".to_owned(), content_md5),
        ("if-none-match".to_owned(), "*".to_owned()),
        ("x-amz-meta-source-bucket".to_owned(), object.bucket.clone()),
        ("x-amz-meta-source-key".to_owned(), object.key.clone()),
        (
            "x-amz-meta-source-etag".to_owned(),
            object.etag.clone().unwrap_or_default(),
        ),
        (
            "x-amz-meta-source-manifest-sha256".to_owned(),
            manifest_sha256.to_owned(),
        ),
        ("x-amz-meta-source-md5".to_owned(), staged.md5.clone()),
        ("x-amz-meta-source-sha256".to_owned(), staged.sha256.clone()),
    ];
    let (body, body_length) = file_body(&staged.path).await?;
    if body_length != staged.bytes {
        return Err(Error::StagedLength {
            expected: staged.bytes,
            actual: body_length,
        });
    }
    let response = signed_request_with_unsigned_payload(
        client,
        credentials,
        Method::PUT,
        url,
        "auto",
        &headers,
    )?
    .header(reqwest::header::CONTENT_LENGTH, staged.bytes)
    .body(body)
    .send()
    .await?;
    Ok(response)
}

async fn classify_destination_error(response: reqwest::Response, operation: &'static str) -> Error {
    let status = response.status();
    let header_service_code = destination_header_service_code(response.headers());
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            return Error::DestinationStatus {
                operation,
                status,
                service_code: None,
            };
        };
        if body.len().saturating_add(chunk.len()) > MAX_SERVICE_ERROR_BYTES {
            return Error::DestinationStatus {
                operation,
                status,
                service_code: None,
            };
        }
        body.extend_from_slice(&chunk);
    }
    let service_code = header_service_code.or_else(|| {
        quick_xml::de::from_reader::<_, ServiceError>(body.as_slice())
            .ok()
            .and_then(|error| DestinationServiceCode::from_s3_code(&error.code))
    });
    Error::DestinationStatus {
        operation,
        status,
        service_code,
    }
}

fn destination_header_service_code(headers: &HeaderMap) -> Option<DestinationServiceCode> {
    headers
        .get("x-amz-error-code")
        .and_then(|value| value.to_str().ok())
        .and_then(DestinationServiceCode::from_s3_code)
}

#[cfg(test)]
async fn stage_stream<S, B, E>(
    stream: S,
    path: &Path,
    expected_bytes: u64,
) -> Result<StagedObject, Error>
where
    S: Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
    E: std::fmt::Display,
{
    stage_stream_with_progress(stream, path, expected_bytes, &|_| {}).await
}

async fn stage_stream_with_progress<S, B, E>(
    mut stream: S,
    path: &Path,
    expected_bytes: u64,
    progress: &(dyn Fn(u64) + Sync),
) -> Result<StagedObject, Error>
where
    S: Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
    E: std::fmt::Display,
{
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let standard = options.open(path)?;
    let mut file = tokio::fs::File::from_std(standard);
    let mut md5 = Md5::new();
    let mut sha256 = Sha256::new();
    let mut bytes = 0_u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| Error::Body(error.to_string()))?;
        let chunk = chunk.as_ref();
        let chunk_bytes = u64::try_from(chunk.len())
            .map_err(|_| Error::Size("source chunk length overflows u64".to_owned()))?;
        bytes = bytes
            .checked_add(chunk_bytes)
            .ok_or_else(|| Error::Size("source byte count overflows u64".to_owned()))?;
        if bytes > expected_bytes {
            return Err(Error::Size(format!(
                "source body exceeded expected {expected_bytes} bytes"
            )));
        }
        file.write_all(chunk).await?;
        progress(chunk_bytes);
        md5.update(chunk);
        sha256.update(chunk);
    }
    if bytes != expected_bytes {
        return Err(Error::Size(format!(
            "source body contained {bytes} bytes, expected {expected_bytes}"
        )));
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    Ok(StagedObject {
        path: path.to_owned(),
        bytes,
        md5: hex::encode(md5.finalize()),
        sha256: hex::encode(sha256.finalize()),
    })
}

fn validate(config: &StageConfig, object: &WorkerSourceObject) -> Result<(), Error> {
    if config.source_region.is_empty()
        || config.work_directory.as_os_str().is_empty()
        || object.bucket.is_empty()
        || object.key.is_empty()
    {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

fn validate_destination_config(
    config: &DestinationConfig,
    staged: &StagedObject,
    manifest_sha256: &str,
) -> Result<(), Error> {
    if config.bucket.is_empty()
        || config.prefix.trim_matches('/').is_empty()
        || staged.bytes == 0
        || staged.md5.len() != 32
        || staged.sha256.len() != 64
        || manifest_sha256.len() != 64
    {
        return Err(Error::InvalidDestinationConfig);
    }
    Ok(())
}

fn validate_destination_probe(
    headers: &HeaderMap,
    staged: &StagedObject,
    key: String,
    action: &str,
    bytes_sent: u64,
    require_metadata: bool,
    manifest_sha256: &str,
) -> Result<DestinationResult, Error> {
    let length = destination_object_length(headers);
    let etag = header_text(headers, reqwest::header::ETAG).map(trim_etag);
    if length != Some(staged.bytes) || etag.as_deref() != Some(staged.md5.as_str()) {
        return Err(Error::DestinationIntegrity);
    }
    if require_metadata
        && (header_text_name(headers, "x-amz-meta-source-md5") != Some(staged.md5.as_str())
            || header_text_name(headers, "x-amz-meta-source-sha256")
                != Some(staged.sha256.as_str())
            || header_text_name(headers, "x-amz-meta-source-manifest-sha256")
                != Some(manifest_sha256))
    {
        return Err(Error::DestinationMetadata);
    }
    Ok(DestinationResult {
        key,
        etag: etag.expect("validated ETag"),
        action: action.to_owned(),
        bytes_sent,
    })
}

fn destination_object_length(headers: &HeaderMap) -> Option<u64> {
    header_text(headers, reqwest::header::CONTENT_RANGE)
        .and_then(|value| value.rsplit_once('/'))
        .and_then(|(_, length)| length.parse::<u64>().ok())
        .or_else(|| {
            header_text(headers, reqwest::header::CONTENT_LENGTH)
                .and_then(|value| value.parse::<u64>().ok())
        })
}

fn header_text(headers: &HeaderMap, name: reqwest::header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn header_text_name<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn partial_path(directory: &Path) -> PathBuf {
    let sequence = PARTIAL_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    directory.join(format!(".source-{}-{sequence}.partial", std::process::id()))
}

fn trim_etag(value: &str) -> String {
    value.trim_matches('"').to_owned()
}

fn quoted_etag(value: &str) -> String {
    format!("\"{}\"", trim_etag(value))
}

fn hash_file(path: &Path) -> Result<(u64, String, String), Error> {
    let mut file = std::fs::File::open(path)?;
    let mut buffer = vec![0_u8; 256 * 1024];
    let mut md5 = Md5::new();
    let mut sha256 = Sha256::new();
    let mut bytes = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        bytes = bytes
            .checked_add(u64::try_from(read).map_err(|_| Error::InvalidDigest)?)
            .ok_or(Error::InvalidDigest)?;
        md5.update(&buffer[..read]);
        sha256.update(&buffer[..read]);
    }
    Ok((
        bytes,
        hex::encode(md5.finalize()),
        hex::encode(sha256.finalize()),
    ))
}

/// Source staging failure.
#[derive(Debug, Error)]
pub enum Error {
    /// Required source or staging configuration is absent.
    #[error("source staging configuration is incomplete")]
    InvalidConfig,
    /// Shared S3 request construction failed.
    #[error(transparent)]
    S3(#[from] crate::s3::Error),
    /// HTTP request or response body failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// Source returned a non-success status.
    #[error("source GET returned {0}")]
    SourceStatus(reqwest::StatusCode),
    /// AWS rejected the finite source session because it expired.
    #[error("source credential session expired")]
    SourceCredentialExpired,
    /// The service rejected the protected source credential identity.
    #[error("source credential identity was rejected")]
    SourceCredentialRejected,
    /// The service rejected the source request signature.
    #[error("source request signature was rejected")]
    SourceSignatureRejected,
    /// Source response length disagreed with the immutable manifest.
    #[error("source Content-Length changed: expected {expected}, got {actual:?}")]
    SourceLength {
        /// Manifest byte count.
        expected: u64,
        /// HTTP response byte count, when advertised.
        actual: Option<u64>,
    },
    /// Source response `ETag` disagreed with the immutable manifest.
    #[error("source ETag changed")]
    SourceEtag,
    /// Destination configuration or digest identity is incomplete.
    #[error("destination upload configuration is incomplete")]
    InvalidDestinationConfig,
    /// A staged file changed after source verification.
    #[error("staged file length changed: expected {expected}, got {actual}")]
    StagedLength {
        /// Verified source length.
        expected: u64,
        /// Length observed when opening the upload body.
        actual: u64,
    },
    /// A staged or manifest digest was malformed.
    #[error("invalid staged digest")]
    InvalidDigest,
    /// Destination operation returned an unexpected status.
    #[error("destination {operation} returned {status}")]
    DestinationStatus {
        /// Exact operation being checked.
        operation: &'static str,
        /// Returned HTTP status.
        status: StatusCode,
        /// Whitelisted S3 error class, when the response body was bounded and
        /// parseable. Raw provider text is never retained.
        service_code: Option<DestinationServiceCode>,
    },
    /// Destination length or `ETag` disagreed with staged bytes.
    #[error("destination size or ETag mismatch")]
    DestinationIntegrity,
    /// A newly uploaded destination lacked pinned checksum metadata.
    #[error("destination checksum metadata mismatch")]
    DestinationMetadata,
    /// Checkpoint key or run identity is unsafe or absent.
    #[error("ledger checkpoint identity is invalid")]
    InvalidCheckpoint,
    /// Streaming response failed after request construction.
    #[error("source body failed: {0}")]
    Body(String),
    /// Source body byte accounting failed.
    #[error("source size mismatch: {0}")]
    Size(String),
    /// Private staging file operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Bounded S3 failure classes safe to retain in control-plane evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DestinationServiceCode {
    /// The temporary or parent credential cannot perform the operation.
    AccessDenied,
    /// The supplied access-key identity is not valid.
    InvalidAccessKeyId,
    /// The temporary session token is invalid.
    InvalidToken,
    /// The temporary session has expired.
    ExpiredToken,
    /// The signed request timestamp is outside the accepted window.
    RequestExpired,
    /// The authorization header could not be interpreted for this endpoint.
    AuthorizationHeaderMalformed,
    /// The supplied checksum disagreed with the uploaded body.
    BadDigest,
    /// A checksum header was malformed.
    InvalidDigest,
    /// The request body ended before its declared length.
    IncompleteBody,
    /// The service did not observe a required content length.
    MissingContentLength,
    /// The S3 request shape was rejected.
    InvalidRequest,
    /// The service could not verify the bounded request signature.
    SignatureDoesNotMatch,
    /// The object key is not accepted by the destination.
    InvalidObjectName,
    /// Custom metadata exceeded the destination limit.
    MetadataTooLarge,
    /// The single object exceeded the destination limit.
    EntityTooLarge,
    /// The service observed a client disconnect before completion.
    ClientDisconnect,
}

impl DestinationServiceCode {
    fn from_s3_code(code: &str) -> Option<Self> {
        match code {
            "AccessDenied" => Some(Self::AccessDenied),
            "InvalidAccessKeyId" => Some(Self::InvalidAccessKeyId),
            "InvalidToken" => Some(Self::InvalidToken),
            "ExpiredToken" => Some(Self::ExpiredToken),
            "RequestExpired" => Some(Self::RequestExpired),
            "AuthorizationHeaderMalformed" => Some(Self::AuthorizationHeaderMalformed),
            "BadDigest" => Some(Self::BadDigest),
            "InvalidDigest" => Some(Self::InvalidDigest),
            "IncompleteBody" => Some(Self::IncompleteBody),
            "MissingContentLength" => Some(Self::MissingContentLength),
            "InvalidRequest" => Some(Self::InvalidRequest),
            "SignatureDoesNotMatch" => Some(Self::SignatureDoesNotMatch),
            "InvalidObjectName" => Some(Self::InvalidObjectName),
            "MetadataTooLarge" => Some(Self::MetadataTooLarge),
            "EntityTooLarge" => Some(Self::EntityTooLarge),
            "ClientDisconnect" => Some(Self::ClientDisconnect),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DestinationServiceCode, StagedObject, destination_header_service_code,
        destination_object_length, is_expired_source_error, quoted_etag, retryable_probe_status,
        stage_stream, validate_destination_probe, worker_events_checkpoint_key,
    };
    use futures_util::stream;
    use reqwest::StatusCode;
    use reqwest::header::HeaderMap;

    fn accept_test_socket(listener: &std::net::TcpListener) -> std::net::TcpStream {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((socket, _)) => return socket,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("expected destination request before deadline: {error}"),
            }
        }
    }

    #[tokio::test]
    async fn server_error_reconciles_committed_put_without_retransmission() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::time::Duration;

        for committed in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("body");
            std::fs::write(&path, b"abcdef").unwrap();
            let staged = StagedObject {
                path,
                bytes: 6,
                md5: "e80b5017098950fc58aad83c8c14978e".to_owned(),
                sha256: "bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721"
                    .to_owned(),
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let manifest = "a".repeat(64);
            let readback = if committed {
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: 1\r\nContent-Range: bytes 0-0/6\r\nETag: \"{}\"\r\nx-amz-meta-source-md5: {}\r\nx-amz-meta-source-sha256: {}\r\nx-amz-meta-source-manifest-sha256: {manifest}\r\nConnection: close\r\n\r\na",
                    staged.md5, staged.md5, staged.sha256
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            };
            let server = std::thread::spawn(move || {
                for (method, response) in [
                    ("PUT", "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()),
                    ("GET", readback),
                ] {
                    let mut socket = accept_test_socket(&listener);
                    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0];
                    while !request.ends_with(b"\r\n\r\n") {
                        socket.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                    }
                    let headers = String::from_utf8(request).unwrap();
                    assert!(headers.starts_with(method));
                    if method == "PUT" {
                        let mut body = [0; 6];
                        socket.read_exact(&mut body).unwrap();
                        assert_eq!(&body, b"abcdef");
                    } else {
                        assert!(headers.to_ascii_lowercase().contains("range: bytes=0-0"));
                    }
                    socket.write_all(response.as_bytes()).unwrap();
                }
            });
            let result = super::upload_staged(
                &reqwest::Client::builder()
                    .no_proxy()
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap(),
                &crate::s3::Credentials::test("test-access", "test-secret", None),
                &super::DestinationConfig {
                    endpoint: endpoint.parse().unwrap(),
                    bucket: "destination".to_owned(),
                    prefix: "raw".to_owned(),
                },
                &crate::sharding::WorkerSourceObject {
                    bucket: "source".to_owned(),
                    key: "key".to_owned(),
                    size: 6,
                    etag: None,
                    last_modified: None,
                    version_id: None,
                    observed_at: String::new(),
                },
                &staged,
                &manifest,
            )
            .await;
            server.join().unwrap();
            if committed {
                assert_eq!(result.unwrap().bytes_sent, 6);
            } else {
                assert!(matches!(
                    result,
                    Err(super::Error::DestinationStatus {
                        status: StatusCode::SERVICE_UNAVAILABLE,
                        ..
                    })
                ));
            }
        }
    }

    #[test]
    fn only_transient_readback_statuses_are_retried() {
        assert!(retryable_probe_status(StatusCode::TOO_MANY_REQUESTS));
        assert!(retryable_probe_status(StatusCode::BAD_GATEWAY));
        assert!(!retryable_probe_status(StatusCode::FORBIDDEN));
        assert!(!retryable_probe_status(StatusCode::PRECONDITION_FAILED));
    }

    #[tokio::test]
    async fn stages_exact_chunks_and_rejects_length_drift() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("good.partial");
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
            vec![Ok(b"abc".to_vec()), Ok(b"def".to_vec())];
        let staged = stage_stream(stream::iter(chunks), &path, 6)
            .await
            .expect("stage");
        assert_eq!(staged.bytes, 6);
        assert_eq!(staged.md5, "e80b5017098950fc58aad83c8c14978e");
        assert_eq!(
            staged.sha256,
            "bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721"
        );
        assert_eq!(std::fs::read(path).expect("read"), b"abcdef");

        let short = directory.path().join("short.partial");
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> = vec![Ok(b"abc".to_vec())];
        assert!(stage_stream(stream::iter(chunks), &short, 4).await.is_err());
    }

    #[test]
    fn recognizes_only_exact_bounded_expiry_codes() {
        for code in ["ExpiredToken", "RequestExpired"] {
            assert!(is_expired_source_error(
                format!("<Error><Code>{code}</Code></Error>").as_bytes()
            ));
        }
        assert!(!is_expired_source_error(
            b"<Error><Code>AccessDenied</Code></Error>"
        ));
        assert!(!is_expired_source_error(b"ExpiredToken"));
    }

    #[test]
    fn source_authorization_classification_does_not_retain_service_details() {
        let body =
            b"<Error><Code>InvalidAccessKeyId</Code><Message>private-source-key</Message></Error>";
        let error = super::source_authorization_error(body).unwrap();
        assert!(matches!(error, super::Error::SourceCredentialRejected));
        assert!(!error.to_string().contains("private-source-key"));
        assert!(matches!(
            super::source_authorization_error(b"<Error><Code>SignatureDoesNotMatch</Code></Error>"),
            Some(super::Error::SourceSignatureRejected)
        ));
        assert!(
            super::source_authorization_error(b"<Error><Code>private-code</Code></Error>")
                .is_none()
        );
    }

    #[test]
    fn source_precondition_uses_http_entity_tag_syntax() {
        assert_eq!(quoted_etag("abc-5"), "\"abc-5\"");
        assert_eq!(quoted_etag("\"abc-5\""), "\"abc-5\"");
    }

    #[test]
    fn destination_probe_distinguishes_adoption_and_metadata_proof() {
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "1".parse().expect("length"));
        headers.insert("content-range", "bytes 0-0/6".parse().expect("range"));
        headers.insert(
            "etag",
            "\"e80b5017098950fc58aad83c8c14978e\""
                .parse()
                .expect("etag"),
        );
        let staged = StagedObject {
            path: "body".into(),
            bytes: 6,
            md5: "e80b5017098950fc58aad83c8c14978e".to_owned(),
            sha256: "bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721".to_owned(),
        };
        let adopted = validate_destination_probe(
            &headers,
            &staged,
            "sources/b/k".to_owned(),
            "adopted",
            0,
            false,
            &"a".repeat(64),
        )
        .expect("adopted");
        assert_eq!(adopted.bytes_sent, 0);
        assert!(
            validate_destination_probe(
                &headers,
                &staged,
                "sources/b/k".to_owned(),
                "uploaded",
                6,
                true,
                &"a".repeat(64),
            )
            .is_err()
        );
    }

    #[test]
    fn destination_probe_prefers_complete_length_from_content_range() {
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "1".parse().expect("length"));
        headers.insert(
            "content-range",
            "bytes 0-0/35552098".parse().expect("range"),
        );
        assert_eq!(destination_object_length(&headers), Some(35_552_098));

        headers.remove("content-range");
        assert_eq!(destination_object_length(&headers), Some(1));
    }

    #[test]
    fn worker_event_checkpoint_is_an_exact_ledger_sidecar() {
        assert_eq!(
            worker_events_checkpoint_key("_control/raw-mirror/campaign/shards/2/ledger.jsonl")
                .expect("events key"),
            "_control/raw-mirror/campaign/shards/2/events.jsonl"
        );
        assert_eq!(
            worker_events_checkpoint_key("_control/run/checkpoint.jsonl")
                .expect("generic checkpoint sidecar"),
            "_control/run/events.jsonl"
        );
        assert_eq!(
            worker_events_checkpoint_key("ledger.jsonl").expect("root sidecar"),
            "events.jsonl"
        );
    }

    #[test]
    fn destination_service_codes_are_strictly_whitelisted() {
        assert_eq!(
            DestinationServiceCode::from_s3_code("BadDigest"),
            Some(DestinationServiceCode::BadDigest)
        );
        assert_eq!(
            DestinationServiceCode::from_s3_code("IncompleteBody"),
            Some(DestinationServiceCode::IncompleteBody)
        );
        assert_eq!(
            DestinationServiceCode::from_s3_code("SignatureDoesNotMatch"),
            Some(DestinationServiceCode::SignatureDoesNotMatch)
        );
        assert_eq!(
            DestinationServiceCode::from_s3_code("AccessDenied"),
            Some(DestinationServiceCode::AccessDenied)
        );
        assert_eq!(
            DestinationServiceCode::from_s3_code("AuthorizationHeaderMalformed"),
            Some(DestinationServiceCode::AuthorizationHeaderMalformed)
        );
        assert_eq!(DestinationServiceCode::from_s3_code("Unknown"), None);
    }

    #[test]
    fn destination_head_retains_only_a_whitelisted_error_header() {
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-error-code", "InvalidToken".parse().expect("header"));
        assert_eq!(
            destination_header_service_code(&headers),
            Some(DestinationServiceCode::InvalidToken)
        );
        headers.insert(
            "x-amz-error-code",
            "ProviderInternalDetail".parse().expect("header"),
        );
        assert_eq!(destination_header_service_code(&headers), None);
    }
}
