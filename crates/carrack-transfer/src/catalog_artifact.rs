//! Bounded streaming publication of immutable catalog artifacts.

use crate::s3::{Credentials, object_url, signed_request, signed_request_with_payload_hash};
use futures_util::StreamExt as _;
use reqwest::{Client, Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;
use thiserror::Error;

const COPY_BUFFER_BYTES: usize = 256 * 1_024;
const MAX_BUFFERED_SINGLE_PUT_BYTES: u64 = 64 * 1_024 * 1_024;
const MULTIPART_PART_BYTES: usize = 16 * 1_024 * 1_024;
const IMMUTABLE_PUT_ATTEMPTS: u32 = 3;
const ERROR_EXCERPT_BYTES: usize = 4 * 1_024;

/// Frozen publication target and resource ceilings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishConfig {
    /// R2 S3-compatible endpoint.
    pub endpoint: Url,
    /// Signing Region, normally `auto` for R2.
    pub region: String,
    /// Control-plane-selected regional bucket.
    pub bucket: String,
    /// Exact immutable object key.
    pub object_key: String,
    /// Versioned logical artifact schema.
    pub schema_id: String,
    /// Zstandard compression level.
    pub compression_level: i32,
    /// Maximum compressed artifact bytes.
    pub maximum_artifact_bytes: u64,
    /// Maximum aggregate PUT plus readback body bytes.
    pub maximum_network_bytes: u64,
}

/// Dispatch-scoped Worker endpoint for regional R2 binding publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyPublishConfig {
    /// Exact dispatch artifact endpoint. The object key is added as a query.
    pub endpoint: Url,
    /// Control-plane-selected regional bucket recorded in the receipt.
    pub bucket: String,
    /// Exact immutable object key.
    pub object_key: String,
    /// Versioned logical artifact schema.
    pub schema_id: String,
    /// Zstandard compression level.
    pub compression_level: i32,
    /// Maximum compressed artifact bytes.
    pub maximum_artifact_bytes: u64,
    /// Maximum aggregate PUT plus readback body bytes.
    pub maximum_network_bytes: u64,
}

/// Durable evidence for one verified immutable R2 catalog artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublishReceipt {
    /// Exact destination bucket.
    pub bucket: String,
    /// Exact immutable destination key.
    pub object_key: String,
    /// Versioned logical artifact schema.
    pub schema_id: String,
    /// Exact uncompressed source bytes.
    pub uncompressed_bytes: u64,
    /// SHA-256 of the exact uncompressed source bytes.
    pub uncompressed_sha256_hex: String,
    /// Exact compressed bytes stored and read back.
    pub compressed_bytes: u64,
    /// SHA-256 of the exact compressed bytes stored and read back.
    pub compressed_sha256_hex: String,
    /// Exact body bytes charged to the publication network ceiling.
    pub network_bytes: u64,
    /// Destination `ETag` when returned.
    pub destination_etag: Option<String>,
}

/// Frozen predecessor download target and byte ceilings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchConfig {
    /// R2 S3-compatible endpoint.
    pub endpoint: Url,
    /// Signing Region, normally `auto` for R2.
    pub region: String,
    /// Exact regional bucket containing the predecessor.
    pub bucket: String,
    /// Exact immutable predecessor key.
    pub object_key: String,
    /// Exact compressed predecessor length.
    pub compressed_bytes: u64,
    /// SHA-256 of the exact compressed predecessor bytes.
    pub compressed_sha256_hex: String,
    /// Maximum decoded snapshot bytes.
    pub maximum_decoded_bytes: u64,
    /// Maximum body bytes consumed from R2.
    pub maximum_network_bytes: u64,
}

/// Dispatch-scoped Worker endpoint for one exact predecessor download.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyFetchConfig {
    /// Exact dispatch artifact endpoint. The object key is added as a query.
    pub endpoint: Url,
    /// Exact regional bucket containing the predecessor.
    pub bucket: String,
    /// Exact immutable predecessor key.
    pub object_key: String,
    /// Versioned predecessor artifact schema.
    pub schema_id: String,
    /// Exact compressed predecessor length.
    pub compressed_bytes: u64,
    /// SHA-256 of the exact compressed predecessor bytes.
    pub compressed_sha256_hex: String,
    /// Maximum decoded snapshot bytes.
    pub maximum_decoded_bytes: u64,
    /// Maximum body bytes consumed from the proxy.
    pub maximum_network_bytes: u64,
}

/// Exact accounting for a verified and decoded predecessor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FetchReceipt {
    /// Exact compressed body bytes received.
    pub network_bytes: u64,
    /// Exact decoded snapshot bytes committed locally.
    pub decoded_bytes: u64,
    /// SHA-256 of the decoded canonical snapshot bytes.
    pub decoded_sha256_hex: String,
}

/// Frozen download target for one already compressed catalog artifact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompressedFetchConfig {
    /// R2 S3-compatible endpoint.
    pub endpoint: Url,
    /// Signing Region, normally `auto` for R2.
    pub region: String,
    /// Exact regional bucket containing the artifact.
    pub bucket: String,
    /// Exact immutable artifact key.
    pub object_key: String,
    /// Exact compressed artifact length.
    pub compressed_bytes: u64,
    /// SHA-256 of the exact compressed artifact bytes.
    pub compressed_sha256_hex: String,
}

/// Exact accounting for one verified compressed artifact download.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompressedFetchReceipt {
    /// Exact compressed body bytes received and durably committed.
    pub network_bytes: u64,
    /// SHA-256 of the committed compressed body.
    pub compressed_sha256_hex: String,
}

#[derive(Debug)]
struct FileIdentity {
    bytes: u64,
    sha256_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MultipartInitiatedResponse {
    upload_id: String,
    part_size_bytes: u64,
    total_bytes: u64,
    completed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MultipartPartResponse {
    part_number: u16,
    etag: String,
}

fn valid_config(config: &PublishConfig) -> bool {
    !config.region.is_empty()
        && !config.bucket.is_empty()
        && !config.object_key.is_empty()
        && !config.object_key.starts_with('/')
        && config
            .object_key
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        && !config.schema_id.is_empty()
        && config.maximum_artifact_bytes > 0
        && config.maximum_network_bytes > 0
}

fn valid_proxy_config(config: &ProxyPublishConfig) -> bool {
    config.endpoint.scheme() == "https"
        && config.endpoint.query().is_none()
        && !config.bucket.is_empty()
        && !config.object_key.is_empty()
        && !config.object_key.starts_with('/')
        && config
            .object_key
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        && !config.schema_id.is_empty()
        && config.maximum_artifact_bytes > 0
        && config.maximum_network_bytes > 0
}

fn hash_file(path: &Path) -> Result<FileIdentity, Error> {
    let mut file = File::open(path)?;
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut bytes = 0_u64;
    let mut digest = Sha256::new();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
        bytes = bytes
            .checked_add(u64::try_from(read).map_err(|_| Error::ByteCountOverflow)?)
            .ok_or(Error::ByteCountOverflow)?;
    }
    Ok(FileIdentity {
        bytes,
        sha256_hex: hex::encode(digest.finalize()),
    })
}

fn compress(
    source: &Path,
    output: &Path,
    level: i32,
    maximum_bytes: u64,
) -> Result<FileIdentity, Error> {
    if output.exists() {
        return Err(Error::OutputAlreadyExists(output.display().to_string()));
    }
    let parent = output
        .parent()
        .ok_or_else(|| Error::InvalidPath(output.display().to_string()))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.compress-tmp-{}",
        output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("catalog"),
        std::process::id()
    ));
    let result = (|| {
        let mut input = File::open(source)?;
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        let mut encoder = zstd::stream::write::Encoder::new(file, level)?;
        let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            encoder.write_all(&buffer[..read])?;
            if encoder.get_ref().metadata()?.len() > maximum_bytes {
                return Err(Error::LimitExceeded("maximum_artifact_bytes"));
            }
        }
        let file = encoder.finish()?;
        file.sync_all()?;
        if file.metadata()?.len() > maximum_bytes {
            return Err(Error::LimitExceeded("maximum_artifact_bytes"));
        }
        std::fs::rename(&temporary, output)?;
        File::open(parent)?.sync_all()?;
        hash_file(output)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn validate_compressed_source(
    compressed_path: &Path,
    source: &FileIdentity,
    maximum_bytes: u64,
) -> Result<FileIdentity, Error> {
    let compressed = hash_file(compressed_path)?;
    if compressed.bytes > maximum_bytes {
        return Err(Error::LimitExceeded("maximum_artifact_bytes"));
    }
    let mut decoder = zstd::stream::read::Decoder::new(File::open(compressed_path)?)?;
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut bytes = 0_u64;
    let mut digest = Sha256::new();
    loop {
        let read = decoder.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        bytes = bytes
            .checked_add(u64::try_from(read).map_err(|_| Error::ByteCountOverflow)?)
            .ok_or(Error::ByteCountOverflow)?;
        if bytes > source.bytes {
            return Err(Error::CompressedSourceMismatch);
        }
        digest.update(&buffer[..read]);
    }
    if bytes != source.bytes || hex::encode(digest.finalize()) != source.sha256_hex {
        return Err(Error::CompressedSourceMismatch);
    }
    Ok(compressed)
}

fn prepare_compressed(
    source_path: &Path,
    compressed_path: &Path,
    source: &FileIdentity,
    config: &PublishConfig,
) -> Result<FileIdentity, Error> {
    if compressed_path.exists() {
        validate_compressed_source(compressed_path, source, config.maximum_artifact_bytes)
    } else {
        compress(
            source_path,
            compressed_path,
            config.compression_level,
            config.maximum_artifact_bytes,
        )
    }
}

async fn readback(
    client: &Client,
    credentials: &Credentials,
    config: &PublishConfig,
    expected: &FileIdentity,
) -> Result<u64, Error> {
    let url = object_url(&config.endpoint, &config.bucket, &config.object_key)?;
    let response = signed_request(client, credentials, Method::GET, url, &config.region)?
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(Error::DestinationStatus {
            operation: "GET readback",
            status: response.status(),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length != expected.bytes)
    {
        return Err(Error::ReadbackMismatch);
    }
    let mut stream = response.bytes_stream();
    let mut bytes = 0_u64;
    let mut digest = Sha256::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        bytes = bytes
            .checked_add(u64::try_from(chunk.len()).map_err(|_| Error::ByteCountOverflow)?)
            .ok_or(Error::ByteCountOverflow)?;
        if bytes > expected.bytes {
            return Err(Error::ReadbackMismatch);
        }
        digest.update(&chunk);
    }
    if bytes != expected.bytes || hex::encode(digest.finalize()) != expected.sha256_hex {
        return Err(Error::ReadbackMismatch);
    }
    Ok(bytes)
}

async fn put(
    client: &Client,
    credentials: &Credentials,
    config: &PublishConfig,
    compressed_path: &Path,
    compressed: &FileIdentity,
) -> Result<Option<String>, Error> {
    let url = object_url(&config.endpoint, &config.bucket, &config.object_key)?;
    let headers = vec![
        ("if-none-match".to_owned(), "*".to_owned()),
        (
            "x-amz-meta-carrack-artifact-schema".to_owned(),
            config.schema_id.clone(),
        ),
        (
            "x-amz-meta-carrack-sha256".to_owned(),
            compressed.sha256_hex.clone(),
        ),
    ];
    for attempt in 1..=IMMUTABLE_PUT_ATTEMPTS {
        if compressed.bytes > MAX_BUFFERED_SINGLE_PUT_BYTES {
            return Err(Error::LimitExceeded(
                "maximum_buffered_single_put_bytes; multipart upload required",
            ));
        }
        // Cloudflare Containers' outbound proxy can indefinitely backpressure
        // an unknown-size streaming request body even when Content-Length is
        // supplied separately. Keep the small-object PUT deterministic by
        // buffering only under a hard ceiling, then revalidate the exact bytes
        // before handing the fixed-size body to reqwest. Larger artifacts fail
        // closed until the bounded multipart publication path is implemented.
        let body = tokio::fs::read(compressed_path).await?;
        let body_length = u64::try_from(body.len()).map_err(|_| Error::ByteCountOverflow)?;
        if body_length != compressed.bytes {
            return Err(Error::LocalArtifactChanged);
        }
        if hex::encode(Sha256::digest(&body)) != compressed.sha256_hex {
            return Err(Error::LocalArtifactChanged);
        }
        let response = signed_request_with_payload_hash(
            client,
            credentials,
            Method::PUT,
            url.clone(),
            &config.region,
            &compressed.sha256_hex,
            &headers,
        )?
        .header(reqwest::header::CONTENT_LENGTH, compressed.bytes)
        .body(body)
        .send()
        .await;
        match response {
            Ok(response) if response.status() == StatusCode::PRECONDITION_FAILED => {
                return Ok(None);
            }
            Ok(response) if response.status().is_success() => {
                return Ok(response
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned));
            }
            Ok(response) => {
                let status = response.status();
                let detail = response_error_excerpt(response).await;
                return Err(Error::ImmutablePutStatus { status, detail });
            }
            Err(error) if attempt < IMMUTABLE_PUT_ATTEMPTS => {
                tokio::time::sleep(std::time::Duration::from_millis(100 * u64::from(attempt)))
                    .await;
                drop(error);
            }
            Err(error) => return Err(Error::Http(error)),
        }
    }
    unreachable!("the immutable PUT retry loop always returns")
}

async fn response_error_excerpt(response: reqwest::Response) -> String {
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while bytes.len() < ERROR_EXCERPT_BYTES {
        let Some(chunk) = stream.next().await else {
            break;
        };
        let Ok(chunk) = chunk else {
            break;
        };
        let remaining = ERROR_EXCERPT_BYTES - bytes.len();
        bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn checked_proxy_response(
    response: reqwest::Response,
    accepted: &[StatusCode],
) -> Result<reqwest::Response, Error> {
    if accepted.contains(&response.status()) {
        return Ok(response);
    }
    let status = response.status();
    let detail = response_error_excerpt(response).await;
    Err(Error::ImmutablePutStatus { status, detail })
}

fn proxy_artifact_url(config: &ProxyPublishConfig) -> Url {
    let mut url = config.endpoint.clone();
    url.query_pairs_mut().append_pair("key", &config.object_key);
    url
}

async fn initiate_proxy_multipart(
    client: &Client,
    bearer: &str,
    config: &ProxyPublishConfig,
    compressed: &FileIdentity,
) -> Result<MultipartInitiatedResponse, Error> {
    let response = client
        .put(proxy_artifact_url(config))
        .bearer_auth(bearer)
        .header("x-carrack-artifact-schema", &config.schema_id)
        .header("x-carrack-multipart-action", "initiate")
        .header("x-carrack-artifact-bytes", compressed.bytes)
        .header("x-carrack-sha256", &compressed.sha256_hex)
        .header(reqwest::header::CONTENT_LENGTH, 0)
        .send()
        .await?;
    checked_proxy_response(response, &[StatusCode::OK])
        .await?
        .json::<MultipartInitiatedResponse>()
        .await
        .map_err(Error::Http)
}

async fn upload_proxy_part(
    client: &Client,
    bearer: &str,
    config: &ProxyPublishConfig,
    upload_id: &str,
    part_number: u16,
    body: Vec<u8>,
) -> Result<(), Error> {
    let length = body.len();
    for attempt in 1..=IMMUTABLE_PUT_ATTEMPTS {
        let response = client
            .put(proxy_artifact_url(config))
            .bearer_auth(bearer)
            .header("x-carrack-artifact-schema", &config.schema_id)
            .header("x-carrack-multipart-action", "part")
            .header("x-carrack-upload-id", upload_id)
            .header("x-carrack-part-number", part_number)
            .header(reqwest::header::CONTENT_LENGTH, length)
            .body(body.clone())
            .send()
            .await;
        match response {
            Ok(response) if response.status() == StatusCode::OK => {
                let accepted = response.json::<MultipartPartResponse>().await?;
                if accepted.part_number != part_number || accepted.etag.is_empty() {
                    return Err(Error::MultipartProtocolMismatch);
                }
                return Ok(());
            }
            Ok(response) => {
                return checked_proxy_response(response, &[StatusCode::OK])
                    .await
                    .map(drop);
            }
            Err(error) if attempt < IMMUTABLE_PUT_ATTEMPTS => {
                tokio::time::sleep(std::time::Duration::from_millis(100 * u64::from(attempt)))
                    .await;
                drop(error);
            }
            Err(error) => return Err(Error::Http(error)),
        }
    }
    unreachable!("the multipart part retry loop always returns")
}

async fn complete_proxy_multipart(
    client: &Client,
    bearer: &str,
    config: &ProxyPublishConfig,
    upload_id: &str,
) -> Result<(), Error> {
    let response = client
        .put(proxy_artifact_url(config))
        .bearer_auth(bearer)
        .header("x-carrack-artifact-schema", &config.schema_id)
        .header("x-carrack-multipart-action", "complete")
        .header("x-carrack-upload-id", upload_id)
        .header(reqwest::header::CONTENT_LENGTH, 0)
        .send()
        .await?;
    checked_proxy_response(response, &[StatusCode::NO_CONTENT])
        .await
        .map(drop)
}

async fn publish_proxy_multipart(
    client: &Client,
    bearer: &str,
    config: &ProxyPublishConfig,
    compressed_path: &Path,
    compressed: &FileIdentity,
) -> Result<(), Error> {
    use tokio::io::AsyncReadExt as _;

    let initiated = initiate_proxy_multipart(client, bearer, config, compressed).await?;
    if initiated.total_bytes != compressed.bytes
        || initiated.part_size_bytes
            != u64::try_from(MULTIPART_PART_BYTES).map_err(|_| Error::ByteCountOverflow)?
        || (!initiated.completed && initiated.upload_id.is_empty())
    {
        return Err(Error::MultipartProtocolMismatch);
    }
    if initiated.completed {
        return Ok(());
    }
    let mut file = tokio::fs::File::open(compressed_path).await?;
    let mut remaining = compressed.bytes;
    let mut part_number = 1_u16;
    while remaining > 0 {
        let expected = remaining.min(initiated.part_size_bytes);
        let expected_usize = usize::try_from(expected).map_err(|_| Error::ByteCountOverflow)?;
        let mut body = vec![0_u8; expected_usize];
        file.read_exact(&mut body).await?;
        upload_proxy_part(
            client,
            bearer,
            config,
            &initiated.upload_id,
            part_number,
            body,
        )
        .await?;
        remaining -= expected;
        part_number = part_number.checked_add(1).ok_or(Error::ByteCountOverflow)?;
    }
    let mut trailing = [0_u8; 1];
    if file.read(&mut trailing).await? != 0 {
        return Err(Error::LocalArtifactChanged);
    }
    let current = hash_file(compressed_path)?;
    if current.bytes != compressed.bytes || current.sha256_hex != compressed.sha256_hex {
        return Err(Error::LocalArtifactChanged);
    }
    complete_proxy_multipart(client, bearer, config, &initiated.upload_id).await
}

/// Compresses, immutably uploads, and fully reads back one catalog artifact.
///
/// The compressed file is retained as local evidence. Both compression and
/// network transfer use fixed-size streaming buffers.
///
/// # Errors
///
/// Returns an error for invalid configuration, local races, ceiling
/// exhaustion, destination conflicts, or readback mismatch.
pub async fn publish(
    client: &Client,
    credentials: &Credentials,
    config: &PublishConfig,
    source_path: &Path,
    compressed_path: &Path,
) -> Result<PublishReceipt, Error> {
    if !valid_config(config) {
        return Err(Error::InvalidConfig);
    }
    let source = hash_file(source_path)?;
    let compressed = prepare_compressed(source_path, compressed_path, &source, config)?;
    let network_bytes = compressed
        .bytes
        .checked_mul(2)
        .ok_or(Error::ByteCountOverflow)?;
    if network_bytes > config.maximum_network_bytes {
        return Err(Error::LimitExceeded("maximum_network_bytes"));
    }
    let destination_etag = put(client, credentials, config, compressed_path, &compressed).await?;
    let readback_bytes = readback(client, credentials, config, &compressed).await?;
    if compressed.bytes.checked_add(readback_bytes) != Some(network_bytes) {
        return Err(Error::ByteCountOverflow);
    }
    Ok(PublishReceipt {
        bucket: config.bucket.clone(),
        object_key: config.object_key.clone(),
        schema_id: config.schema_id.clone(),
        uncompressed_bytes: source.bytes,
        uncompressed_sha256_hex: source.sha256_hex,
        compressed_bytes: compressed.bytes,
        compressed_sha256_hex: compressed.sha256_hex,
        network_bytes,
        destination_etag,
    })
}

/// Compresses and publishes one immutable artifact through a dispatch-scoped
/// Worker R2 binding, then fully reads it back and verifies its SHA-256.
///
/// The bearer is accepted separately so it is never retained in a debuggable
/// configuration or URL.
///
/// # Errors
///
/// Returns an error for invalid configuration, local races, ceiling
/// exhaustion, destination rejection, or readback mismatch.
#[expect(
    clippy::too_many_lines,
    reason = "publication keeps compression, immutable PUT, and full readback verification visibly ordered"
)]
pub async fn publish_via_proxy(
    client: &Client,
    bearer: &str,
    config: &ProxyPublishConfig,
    source_path: &Path,
    compressed_path: &Path,
) -> Result<PublishReceipt, Error> {
    if bearer.is_empty() || !valid_proxy_config(config) {
        return Err(Error::InvalidConfig);
    }
    let source = hash_file(source_path)?;
    let publish_config = PublishConfig {
        endpoint: config.endpoint.clone(),
        region: "proxy".to_owned(),
        bucket: config.bucket.clone(),
        object_key: config.object_key.clone(),
        schema_id: config.schema_id.clone(),
        compression_level: config.compression_level,
        maximum_artifact_bytes: config.maximum_artifact_bytes,
        maximum_network_bytes: config.maximum_network_bytes,
    };
    let compressed = prepare_compressed(source_path, compressed_path, &source, &publish_config)?;
    let network_bytes = compressed
        .bytes
        .checked_mul(2)
        .ok_or(Error::ByteCountOverflow)?;
    if network_bytes > config.maximum_network_bytes {
        return Err(Error::LimitExceeded("maximum_network_bytes"));
    }
    let url = proxy_artifact_url(config);
    let mut destination_etag = None;
    if compressed.bytes > MAX_BUFFERED_SINGLE_PUT_BYTES {
        publish_proxy_multipart(client, bearer, config, compressed_path, &compressed).await?;
    } else {
        let body = tokio::fs::read(compressed_path).await?;
        if u64::try_from(body.len()).map_err(|_| Error::ByteCountOverflow)? != compressed.bytes
            || hex::encode(Sha256::digest(&body)) != compressed.sha256_hex
        {
            return Err(Error::LocalArtifactChanged);
        }
        for attempt in 1..=IMMUTABLE_PUT_ATTEMPTS {
            let response = client
                .put(url.clone())
                .bearer_auth(bearer)
                .header("x-carrack-artifact-schema", &config.schema_id)
                .header("x-carrack-sha256", &compressed.sha256_hex)
                .header(reqwest::header::CONTENT_LENGTH, compressed.bytes)
                .body(body.clone())
                .send()
                .await;
            match response {
                Ok(response)
                    if response.status() == StatusCode::CREATED
                        || response.status() == StatusCode::NO_CONTENT =>
                {
                    destination_etag = response
                        .headers()
                        .get(reqwest::header::ETAG)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned);
                    break;
                }
                Ok(response) => {
                    let status = response.status();
                    let detail = response_error_excerpt(response).await;
                    return Err(Error::ImmutablePutStatus { status, detail });
                }
                Err(error) if attempt < IMMUTABLE_PUT_ATTEMPTS => {
                    tokio::time::sleep(std::time::Duration::from_millis(100 * u64::from(attempt)))
                        .await;
                    drop(error);
                }
                Err(error) => return Err(Error::Http(error)),
            }
        }
    }
    let response = client
        .get(url)
        .bearer_auth(bearer)
        .header("x-carrack-artifact-schema", &config.schema_id)
        .send()
        .await?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|length| length != compressed.bytes)
    {
        return Err(Error::ReadbackMismatch);
    }
    let mut stream = response.bytes_stream();
    let mut readback_bytes = 0_u64;
    let mut digest = Sha256::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        readback_bytes = readback_bytes
            .checked_add(u64::try_from(chunk.len()).map_err(|_| Error::ByteCountOverflow)?)
            .ok_or(Error::ByteCountOverflow)?;
        if readback_bytes > compressed.bytes {
            return Err(Error::ReadbackMismatch);
        }
        digest.update(&chunk);
    }
    if readback_bytes != compressed.bytes || hex::encode(digest.finalize()) != compressed.sha256_hex
    {
        return Err(Error::ReadbackMismatch);
    }
    Ok(PublishReceipt {
        bucket: config.bucket.clone(),
        object_key: config.object_key.clone(),
        schema_id: config.schema_id.clone(),
        uncompressed_bytes: source.bytes,
        uncompressed_sha256_hex: source.sha256_hex,
        compressed_bytes: compressed.bytes,
        compressed_sha256_hex: compressed.sha256_hex,
        network_bytes,
        destination_etag,
    })
}

/// Downloads and decodes one immutable predecessor with full compressed-byte verification.
///
/// Both local outputs are committed with atomic rename. Any interrupted or
/// mismatched transfer leaves neither final path visible.
///
/// # Errors
///
/// Returns an error for invalid evidence, exceeded ceilings, remote failure,
/// compressed-byte mismatch, decode failure, or a local output collision.
pub async fn fetch_predecessor(
    client: &Client,
    credentials: &Credentials,
    config: &FetchConfig,
    compressed_output: &Path,
    decoded_output: &Path,
) -> Result<FetchReceipt, Error> {
    if config.region.is_empty()
        || config.bucket.is_empty()
        || config.object_key.is_empty()
        || config.compressed_bytes == 0
        || config.compressed_bytes > config.maximum_network_bytes
        || config.maximum_decoded_bytes == 0
        || !valid_sha256(&config.compressed_sha256_hex)
        || compressed_output.exists()
        || decoded_output.exists()
    {
        return Err(Error::InvalidConfig);
    }
    let compressed_parent = compressed_output
        .parent()
        .ok_or_else(|| Error::InvalidPath(compressed_output.display().to_string()))?;
    let decoded_parent = decoded_output
        .parent()
        .ok_or_else(|| Error::InvalidPath(decoded_output.display().to_string()))?;
    std::fs::create_dir_all(compressed_parent)?;
    std::fs::create_dir_all(decoded_parent)?;
    let compressed_temporary = temporary_path(compressed_output, "fetch");
    let decoded_temporary = temporary_path(decoded_output, "decode");
    let result = async {
        let url = object_url(&config.endpoint, &config.bucket, &config.object_key)?;
        let response = signed_request(client, credentials, Method::GET, url, &config.region)?
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(Error::DestinationStatus {
                operation: "GET predecessor",
                status: response.status(),
            });
        }
        if response
            .content_length()
            .is_some_and(|length| length != config.compressed_bytes)
        {
            return Err(Error::PredecessorMismatch);
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&compressed_temporary)?;
        let mut bytes = 0_u64;
        let mut digest = Sha256::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            bytes = bytes
                .checked_add(u64::try_from(chunk.len()).map_err(|_| Error::ByteCountOverflow)?)
                .ok_or(Error::ByteCountOverflow)?;
            if bytes > config.compressed_bytes || bytes > config.maximum_network_bytes {
                return Err(Error::LimitExceeded("maximum_network_bytes"));
            }
            digest.update(&chunk);
            file.write_all(&chunk)?;
        }
        file.sync_all()?;
        if bytes != config.compressed_bytes
            || hex::encode(digest.finalize()) != config.compressed_sha256_hex
        {
            return Err(Error::PredecessorMismatch);
        }

        let decoded = decode_bounded(
            &compressed_temporary,
            &decoded_temporary,
            config.maximum_decoded_bytes,
        )?;
        std::fs::rename(&compressed_temporary, compressed_output)?;
        std::fs::rename(&decoded_temporary, decoded_output)?;
        File::open(compressed_parent)?.sync_all()?;
        if decoded_parent != compressed_parent {
            File::open(decoded_parent)?.sync_all()?;
        }
        Ok(FetchReceipt {
            network_bytes: bytes,
            decoded_bytes: decoded.bytes,
            decoded_sha256_hex: decoded.sha256_hex,
        })
    }
    .await;
    if result.is_err() {
        let _ = std::fs::remove_file(&compressed_temporary);
        let _ = std::fs::remove_file(&decoded_temporary);
    }
    result
}

/// Fetches one exact predecessor through the dispatch-scoped Worker R2 bridge.
///
/// # Errors
///
/// Returns an error for invalid evidence, exceeded ceilings, proxy failure,
/// compressed-byte mismatch, decode failure, or a local output collision.
pub async fn fetch_predecessor_via_proxy(
    client: &Client,
    bearer: &str,
    config: &ProxyFetchConfig,
    compressed_output: &Path,
    decoded_output: &Path,
) -> Result<FetchReceipt, Error> {
    if bearer.is_empty()
        || config.bucket.is_empty()
        || config.object_key.is_empty()
        || config.schema_id.is_empty()
        || config.compressed_bytes == 0
        || config.compressed_bytes > config.maximum_network_bytes
        || config.maximum_decoded_bytes == 0
        || !valid_sha256(&config.compressed_sha256_hex)
        || compressed_output.exists()
        || decoded_output.exists()
    {
        return Err(Error::InvalidConfig);
    }
    let compressed_parent = compressed_output
        .parent()
        .ok_or_else(|| Error::InvalidPath(compressed_output.display().to_string()))?;
    let decoded_parent = decoded_output
        .parent()
        .ok_or_else(|| Error::InvalidPath(decoded_output.display().to_string()))?;
    std::fs::create_dir_all(compressed_parent)?;
    std::fs::create_dir_all(decoded_parent)?;
    let compressed_temporary = temporary_path(compressed_output, "fetch");
    let decoded_temporary = temporary_path(decoded_output, "decode");
    let result = async {
        let mut url = config.endpoint.clone();
        url.query_pairs_mut().append_pair("key", &config.object_key);
        let response = client
            .get(url)
            .bearer_auth(bearer)
            .header("x-carrack-artifact-schema", &config.schema_id)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(Error::DestinationStatus {
                operation: "GET predecessor proxy",
                status: response.status(),
            });
        }
        if response
            .content_length()
            .is_some_and(|length| length != config.compressed_bytes)
        {
            return Err(Error::PredecessorMismatch);
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&compressed_temporary)?;
        let mut bytes = 0_u64;
        let mut digest = Sha256::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            bytes = bytes
                .checked_add(u64::try_from(chunk.len()).map_err(|_| Error::ByteCountOverflow)?)
                .ok_or(Error::ByteCountOverflow)?;
            if bytes > config.compressed_bytes || bytes > config.maximum_network_bytes {
                return Err(Error::LimitExceeded("maximum_network_bytes"));
            }
            digest.update(&chunk);
            file.write_all(&chunk)?;
        }
        file.sync_all()?;
        if bytes != config.compressed_bytes
            || hex::encode(digest.finalize()) != config.compressed_sha256_hex
        {
            return Err(Error::PredecessorMismatch);
        }
        let decoded = decode_bounded(
            &compressed_temporary,
            &decoded_temporary,
            config.maximum_decoded_bytes,
        )?;
        std::fs::rename(&compressed_temporary, compressed_output)?;
        std::fs::rename(&decoded_temporary, decoded_output)?;
        File::open(compressed_parent)?.sync_all()?;
        if decoded_parent != compressed_parent {
            File::open(decoded_parent)?.sync_all()?;
        }
        Ok(FetchReceipt {
            network_bytes: bytes,
            decoded_bytes: decoded.bytes,
            decoded_sha256_hex: decoded.sha256_hex,
        })
    }
    .await;
    if result.is_err() {
        let _ = std::fs::remove_file(&compressed_temporary);
        let _ = std::fs::remove_file(&decoded_temporary);
    }
    result
}

/// Stream one exact compressed artifact to a durable local file.
///
/// The final path becomes visible only after the advertised byte length and
/// SHA-256 both match. An interrupted or invalid transfer removes its owned
/// temporary file and never replaces an existing final artifact.
///
/// # Errors
///
/// Returns an error for invalid evidence, remote failure, a byte or digest
/// mismatch, or a local output collision.
pub async fn fetch_compressed(
    client: &Client,
    credentials: &Credentials,
    config: &CompressedFetchConfig,
    output: &Path,
) -> Result<CompressedFetchReceipt, Error> {
    if config.region.is_empty()
        || config.bucket.is_empty()
        || config.object_key.is_empty()
        || config.object_key.starts_with('/')
        || config
            .object_key
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        || config.compressed_bytes == 0
        || !valid_sha256(&config.compressed_sha256_hex)
        || output.exists()
    {
        return Err(Error::InvalidConfig);
    }
    let parent = output
        .parent()
        .ok_or_else(|| Error::InvalidPath(output.display().to_string()))?;
    std::fs::create_dir_all(parent)?;
    let file_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::InvalidPath(output.display().to_string()))?;
    let temporary = output.with_file_name(format!(".{file_name}.fetch-partial"));
    if temporary.exists() {
        std::fs::remove_file(&temporary)?;
        File::open(parent)?.sync_all()?;
    }
    let result = async {
        let url = object_url(&config.endpoint, &config.bucket, &config.object_key)?;
        let response = signed_request(client, credentials, Method::GET, url, &config.region)?
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(Error::DestinationStatus {
                operation: "GET compressed artifact",
                status: response.status(),
            });
        }
        if response
            .content_length()
            .is_some_and(|length| length != config.compressed_bytes)
        {
            return Err(Error::PredecessorMismatch);
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        let mut bytes = 0_u64;
        let mut digest = Sha256::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            bytes = bytes
                .checked_add(u64::try_from(chunk.len()).map_err(|_| Error::ByteCountOverflow)?)
                .ok_or(Error::ByteCountOverflow)?;
            if bytes > config.compressed_bytes {
                return Err(Error::PredecessorMismatch);
            }
            digest.update(&chunk);
            file.write_all(&chunk)?;
        }
        file.sync_all()?;
        let sha256 = hex::encode(digest.finalize());
        if bytes != config.compressed_bytes || sha256 != config.compressed_sha256_hex {
            return Err(Error::PredecessorMismatch);
        }
        std::fs::rename(&temporary, output)?;
        File::open(parent)?.sync_all()?;
        Ok(CompressedFetchReceipt {
            network_bytes: bytes,
            compressed_sha256_hex: sha256,
        })
    }
    .await;
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn decode_bounded(source: &Path, output: &Path, maximum_bytes: u64) -> Result<FileIdentity, Error> {
    let mut decoder = zstd::stream::read::Decoder::new(File::open(source)?)?;
    let mut output_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)?;
    let mut bytes = 0_u64;
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    loop {
        let read = decoder.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        bytes = bytes
            .checked_add(u64::try_from(read).map_err(|_| Error::ByteCountOverflow)?)
            .ok_or(Error::ByteCountOverflow)?;
        if bytes > maximum_bytes {
            return Err(Error::LimitExceeded("maximum_decoded_bytes"));
        }
        digest.update(&buffer[..read]);
        output_file.write_all(&buffer[..read])?;
    }
    output_file.sync_all()?;
    Ok(FileIdentity {
        bytes,
        sha256_hex: hex::encode(digest.finalize()),
    })
}

fn temporary_path(path: &Path, operation: &str) -> std::path::PathBuf {
    path.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(
            ".{}.{}-tmp-{}",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("catalog"),
            operation,
            std::process::id()
        ))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Catalog artifact publication failure.
#[derive(Debug, Error)]
pub enum Error {
    /// Local filesystem operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// S3 URL, signing, or streaming failed.
    #[error(transparent)]
    S3(#[from] crate::s3::Error),
    /// HTTP request or response stream failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// Frozen publication configuration is invalid.
    #[error("invalid catalog artifact publication configuration")]
    InvalidConfig,
    /// Output path has no usable parent.
    #[error("invalid catalog artifact path: {0}")]
    InvalidPath(String),
    /// Immutable compressed output already exists.
    #[error("catalog artifact output already exists: {0}")]
    OutputAlreadyExists(String),
    /// A configured resource ceiling was exceeded.
    #[error("catalog artifact publication exceeded {0}")]
    LimitExceeded(&'static str),
    /// Byte accounting overflowed.
    #[error("catalog artifact byte count overflow")]
    ByteCountOverflow,
    /// Compressed file length changed after hashing.
    #[error("local compressed catalog artifact changed before upload")]
    LocalArtifactChanged,
    /// Existing compressed evidence did not decode to the exact source bytes.
    #[error("compressed catalog artifact does not match its source")]
    CompressedSourceMismatch,
    /// Destination returned an unexpected status.
    #[error("catalog artifact {operation} returned {status}")]
    DestinationStatus {
        /// Operation that failed.
        operation: &'static str,
        /// Exact HTTP status.
        status: StatusCode,
    },
    /// Immutable PUT returned an error with one bounded provider diagnostic.
    #[error("catalog artifact immutable PUT returned {status}: {detail}")]
    ImmutablePutStatus {
        /// Exact HTTP status.
        status: StatusCode,
        /// At most 4 KiB of provider response text.
        detail: String,
    },
    /// Full remote bytes did not match the locally compressed artifact.
    #[error("catalog artifact full readback did not match local bytes")]
    ReadbackMismatch,
    /// Multipart proxy response disagreed with the requested upload.
    #[error("catalog artifact multipart proxy response did not match the request")]
    MultipartProtocolMismatch,
    /// Downloaded predecessor length or digest disagreed with frozen evidence.
    #[error("catalog predecessor compressed bytes did not match frozen evidence")]
    PredecessorMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    #[test]
    fn compression_is_streaming_bounded_and_round_trips() {
        let directory = tempfile::tempdir().expect("tempdir");
        let source = directory.path().join("snapshot.jsonl");
        let compressed = directory.path().join("snapshot.jsonl.zst");
        let bytes = vec![b'x'; COPY_BUFFER_BYTES * 3 + 17];
        std::fs::write(&source, &bytes).expect("source");
        let identity = compress(&source, &compressed, 3, 1_024 * 1_024).expect("compress");
        assert_eq!(
            identity.bytes,
            std::fs::metadata(&compressed).unwrap().len()
        );
        assert_eq!(
            zstd::stream::decode_all(File::open(compressed).expect("compressed")).unwrap(),
            bytes
        );
    }

    #[test]
    fn artifact_ceiling_cleans_partial_and_never_publishes() {
        let directory = tempfile::tempdir().expect("tempdir");
        let source = directory.path().join("snapshot.jsonl");
        let compressed = directory.path().join("snapshot.jsonl.zst");
        let bytes = (0..65_536_u32)
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        std::fs::write(&source, bytes).expect("source");
        let error = compress(&source, &compressed, 3, 1).expect_err("limit");
        assert!(matches!(
            error,
            Error::LimitExceeded("maximum_artifact_bytes")
        ));
        assert!(!compressed.exists());
        assert_eq!(
            std::fs::read_dir(directory.path())
                .expect("dir")
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().contains("compress-tmp"))
                .count(),
            0
        );
    }

    #[test]
    fn verified_compressed_file_is_reusable_after_interruption() {
        let directory = tempfile::tempdir().expect("tempdir");
        let source_path = directory.path().join("snapshot.jsonl");
        let compressed_path = directory.path().join("snapshot.jsonl.zst");
        std::fs::write(&source_path, b"one\ntwo\n").expect("source");
        let source = hash_file(&source_path).expect("source identity");
        compress(&source_path, &compressed_path, 3, 1_024).expect("compress");
        assert_eq!(
            validate_compressed_source(&compressed_path, &source, 1_024)
                .expect("resume")
                .bytes,
            std::fs::metadata(compressed_path).expect("metadata").len()
        );
    }

    fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut request = String::new();
        let mut content_length = 0_usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("header");
            if line == "\r\n" {
                break;
            }
            if let Some(length) = line
                .to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|value| value.trim().parse::<usize>().ok())
            {
                content_length = length;
            }
            request.push_str(&line);
        }
        let mut body = vec![0_u8; content_length];
        reader.read_exact(&mut body).expect("body");
        (request, body)
    }

    #[tokio::test]
    async fn precondition_conflict_is_adopted_only_after_full_readback() {
        let directory = tempfile::tempdir().expect("tempdir");
        let source_path = directory.path().join("snapshot.jsonl");
        let compressed_path = directory.path().join("snapshot.jsonl.zst");
        std::fs::write(&source_path, b"one\ntwo\n").expect("source");
        let compressed = compress(&source_path, &compressed_path, 3, 1_024).expect("compress");
        let compressed_body = std::fs::read(&compressed_path).expect("compressed body");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let endpoint = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = thread::spawn(move || {
            let (mut put_stream, _) = listener.accept().expect("put accept");
            let (put_request, put_body) = read_request(&mut put_stream);
            assert!(put_request.starts_with("PUT "));
            assert_eq!(put_body, compressed_body);
            write!(
                put_stream,
                "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .expect("put response");

            let (mut get_stream, _) = listener.accept().expect("get accept");
            let (get_request, get_body) = read_request(&mut get_stream);
            assert!(get_request.starts_with("GET "));
            assert!(get_body.is_empty());
            write!(
                get_stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                compressed_body.len()
            )
            .expect("get response");
            get_stream
                .write_all(&compressed_body)
                .expect("get response body");
        });
        let config = PublishConfig {
            endpoint,
            region: "auto".to_owned(),
            bucket: "bucket".to_owned(),
            object_key: "catalog/snapshot.zst".to_owned(),
            schema_id: "carrack-source-catalog-snapshot/v1".to_owned(),
            compression_level: 3,
            maximum_artifact_bytes: 1_024,
            maximum_network_bytes: 2_048,
        };
        let receipt = publish(
            &Client::new(),
            &Credentials::test("access", "secret", None),
            &config,
            &source_path,
            &compressed_path,
        )
        .await
        .expect("adopt");
        assert_eq!(receipt.compressed_sha256_hex, compressed.sha256_hex);
        assert_eq!(receipt.destination_etag, None);
        server.join().expect("server");
    }

    #[tokio::test]
    async fn interrupted_immutable_put_reopens_file_and_retries() {
        let directory = tempfile::tempdir().expect("tempdir");
        let source_path = directory.path().join("snapshot.jsonl");
        let compressed_path = directory.path().join("snapshot.jsonl.zst");
        std::fs::write(&source_path, b"one\ntwo\n").expect("source");
        compress(&source_path, &compressed_path, 3, 1_024).expect("compress");
        let compressed_body = std::fs::read(&compressed_path).expect("compressed body");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let endpoint = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = thread::spawn(move || {
            let (mut interrupted, _) = listener.accept().expect("interrupted accept");
            let (request, body) = read_request(&mut interrupted);
            assert!(request.starts_with("PUT "));
            assert_eq!(body, compressed_body);
            drop(interrupted);

            let (mut retry, _) = listener.accept().expect("retry accept");
            let (request, body) = read_request(&mut retry);
            assert!(request.starts_with("PUT "));
            assert_eq!(body, compressed_body);
            write!(
                retry,
                "HTTP/1.1 200 OK\r\nETag: \"retry\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .expect("retry response");

            let (mut readback, _) = listener.accept().expect("readback accept");
            let (request, body) = read_request(&mut readback);
            assert!(request.starts_with("GET "));
            assert!(body.is_empty());
            write!(
                readback,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                compressed_body.len()
            )
            .expect("readback response");
            readback.write_all(&compressed_body).expect("readback body");
        });
        let config = PublishConfig {
            endpoint,
            region: "auto".to_owned(),
            bucket: "bucket".to_owned(),
            object_key: "catalog/snapshot.zst".to_owned(),
            schema_id: "carrack-source-catalog-snapshot/v1".to_owned(),
            compression_level: 3,
            maximum_artifact_bytes: 1_024,
            maximum_network_bytes: 2_048,
        };
        let receipt = publish(
            &Client::new(),
            &Credentials::test("access", "secret", None),
            &config,
            &source_path,
            &compressed_path,
        )
        .await
        .expect("retry");
        assert_eq!(receipt.destination_etag.as_deref(), Some("\"retry\""));
        server.join().expect("server");
    }

    #[tokio::test]
    async fn multipart_proxy_uploads_exact_bounded_parts() {
        let directory = tempfile::tempdir().expect("tempdir");
        let compressed_path = directory.path().join("snapshot.jsonl.zst");
        let bytes = vec![b'x'; MULTIPART_PART_BYTES + 7];
        std::fs::write(&compressed_path, &bytes).expect("compressed");
        let compressed = hash_file(&compressed_path).expect("identity");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let endpoint = Url::parse(&format!(
            "http://{}/internal/v1/catalog-container-dispatches/test:artifact",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let server = thread::spawn(move || {
            let (mut initiate, _) = listener.accept().expect("initiate accept");
            let (request, body) = read_request(&mut initiate);
            assert!(request.contains("x-carrack-multipart-action: initiate\r\n"));
            assert!(body.is_empty());
            let response = format!(
                "{{\"upload_id\":\"upload_1\",\"part_size_bytes\":{},\"total_bytes\":{},\"completed\":false}}",
                MULTIPART_PART_BYTES,
                MULTIPART_PART_BYTES + 7
            );
            write!(
                initiate,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response.len(),
                response
            )
            .expect("initiate response");

            for (part_number, expected_bytes) in [(1_u16, MULTIPART_PART_BYTES), (2, 7)] {
                let (mut part, _) = listener.accept().expect("part accept");
                let (request, body) = read_request(&mut part);
                assert!(request.contains("x-carrack-multipart-action: part\r\n"));
                assert!(request.contains(&format!("x-carrack-part-number: {part_number}\r\n")));
                assert_eq!(body.len(), expected_bytes);
                assert!(body.iter().all(|byte| *byte == b'x'));
                let response =
                    format!("{{\"part_number\":{part_number},\"etag\":\"etag-{part_number}\"}}");
                write!(
                    part,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                )
                .expect("part response");
            }

            let (mut complete, _) = listener.accept().expect("complete accept");
            let (request, body) = read_request(&mut complete);
            assert!(request.contains("x-carrack-multipart-action: complete\r\n"));
            assert!(body.is_empty());
            write!(
                complete,
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .expect("complete response");
        });
        let config = ProxyPublishConfig {
            endpoint,
            bucket: "bucket".to_owned(),
            object_key: "catalog/snapshot.zst".to_owned(),
            schema_id: "carrack-source-catalog-snapshot/v1".to_owned(),
            compression_level: 3,
            maximum_artifact_bytes: 64 * 1_024 * 1_024,
            maximum_network_bytes: 128 * 1_024 * 1_024,
        };
        publish_proxy_multipart(
            &Client::new(),
            "dispatch-bearer",
            &config,
            &compressed_path,
            &compressed,
        )
        .await
        .expect("multipart");
        server.join().expect("server");
    }

    #[tokio::test]
    async fn predecessor_is_committed_only_after_compressed_verification_and_decode() {
        let directory = tempfile::tempdir().expect("tempdir");
        let body = zstd::stream::encode_all(&b"{\"key\":\"a\"}\n"[..], 3).expect("encode");
        let digest = hex::encode(Sha256::digest(&body));
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let endpoint = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let response_body = body.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let (request, request_body) = read_request(&mut stream);
            assert!(request.starts_with("GET "));
            assert!(request_body.is_empty());
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            )
            .expect("headers");
            stream.write_all(&response_body).expect("body");
        });
        let compressed = directory.path().join("predecessor.zst");
        let decoded = directory.path().join("predecessor.jsonl");
        let receipt = fetch_predecessor(
            &Client::new(),
            &Credentials::test("access", "secret", None),
            &FetchConfig {
                endpoint,
                region: "auto".to_owned(),
                bucket: "bucket".to_owned(),
                object_key: "catalog/predecessor.zst".to_owned(),
                compressed_bytes: u64::try_from(body.len()).unwrap(),
                compressed_sha256_hex: digest,
                maximum_decoded_bytes: 1_024,
                maximum_network_bytes: 1_024,
            },
            &compressed,
            &decoded,
        )
        .await
        .expect("fetch");
        assert_eq!(receipt.network_bytes, u64::try_from(body.len()).unwrap());
        assert_eq!(std::fs::read(decoded).unwrap(), b"{\"key\":\"a\"}\n");
        assert_eq!(std::fs::read(compressed).unwrap(), body);
        server.join().expect("server");
    }
}
