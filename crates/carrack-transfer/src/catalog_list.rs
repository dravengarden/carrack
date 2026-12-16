//! Complete, bounded S3 `ListObjectsV2` inventory acquisition.

use crate::SourceObject;
use crate::s3::{Credentials, bucket_url, signed_request_with_payload_hash};
use chrono::{SecondsFormat, Utc};
use futures_util::StreamExt as _;
use reqwest::{Client, Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

const SCOPE_SCHEMA: &str = "carrack-s3-list-scope/v1";
const MAX_KEYS_PER_PAGE: u64 = 1_000;
const MAX_PAGE_RESPONSE_BYTES: u64 = 8 * 1_024 * 1_024;
const MAX_PAGE_ATTEMPTS: u32 = 5;
const PAGE_RETRY_BASE_DELAY_MILLIS: u64 = 100;

/// Immutable source scope and resource ceilings for one complete listing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListConfig {
    /// Path-style S3 API origin without bucket or query components.
    pub endpoint: Url,
    /// Exact `SigV4` Region.
    pub region: String,
    /// Exact general-purpose bucket.
    pub bucket: String,
    /// Exact key prefix, or empty for the whole bucket.
    pub prefix: String,
    /// Optional expected 12-digit AWS account owner.
    pub expected_bucket_owner: Option<String>,
    /// Whether every request acknowledges Requester Pays.
    pub requester_pays: bool,
    /// Control-plane-frozen digest of this exact scope.
    pub expected_scope_digest_hex: String,
    /// Maximum pages that may be requested.
    pub maximum_pages: u64,
    /// Maximum objects that may be emitted.
    pub maximum_objects: u64,
    /// Maximum response-body bytes across all LIST pages.
    pub maximum_network_bytes: u64,
    /// Maximum exact raw inventory JSONL bytes.
    pub maximum_inventory_bytes: u64,
}

/// Exact non-secret accounting from one complete listing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListSummary {
    /// Stable listing-scope schema.
    pub scope_schema: &'static str,
    /// Recomputed exact source-scope digest.
    pub scope_digest_hex: String,
    /// UTC timestamp copied into every emitted inventory record.
    pub observed_at: String,
    /// Successful LIST requests.
    pub list_requests: u64,
    /// Objects emitted to the inventory.
    pub objects: u64,
    /// Sum of advertised source object bytes.
    pub source_bytes: u64,
    /// Exact successful XML response bytes read.
    pub network_bytes: u64,
    /// Exact JSONL inventory bytes written.
    pub inventory_bytes: u64,
}

#[derive(Debug, Deserialize)]
struct ListBucketResult {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Prefix", default)]
    prefix: String,
    #[serde(rename = "EncodingType", default)]
    encoding_type: String,
    #[serde(rename = "KeyCount")]
    key_count: u64,
    #[serde(rename = "MaxKeys")]
    max_keys: u64,
    #[serde(rename = "IsTruncated")]
    is_truncated: bool,
    #[serde(rename = "ContinuationToken")]
    continuation_token: Option<String>,
    #[serde(rename = "NextContinuationToken")]
    next_continuation_token: Option<String>,
    #[serde(rename = "Contents", default)]
    contents: Vec<ListedObject>,
    #[serde(rename = "CommonPrefixes", default)]
    common_prefixes: Vec<CommonPrefix>,
}

#[derive(Debug, Deserialize)]
struct ListedObject {
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "LastModified")]
    last_modified: String,
    #[serde(rename = "ETag")]
    etag: Option<String>,
    #[serde(rename = "Size")]
    size: u64,
}

#[derive(Debug, Deserialize)]
struct CommonPrefix {
    #[serde(rename = "Prefix")]
    prefix: String,
}

struct ParsedPage {
    objects: Vec<SourceObject>,
    next_continuation_token: Option<String>,
}

/// Recomputes the versioned digest that binds a catalog's exact source scope.
#[must_use]
pub fn scope_digest(config: &ListConfig) -> String {
    let expected_owner = config.expected_bucket_owner.as_deref().unwrap_or("");
    hex::encode(Sha256::digest(format!(
        "{SCOPE_SCHEMA}\0{}\0{}\0{}\0{}\0{}\0{}\0list-objects-v2\0metadata=key,size,etag,last_modified",
        config.endpoint.as_str(),
        config.region,
        config.bucket,
        config.prefix,
        expected_owner,
        config.requester_pays
    )))
}

/// Lists one complete S3 scope into an immutable raw JSONL inventory.
///
/// Credentials are optional only for public non-Requester-Pays buckets. The
/// listing is committed by atomic rename after an untruncated final page.
///
/// # Errors
///
/// Returns an error for invalid scope, digest drift, request or response
/// failure, malformed pagination, exceeded limits, duplicate or unordered
/// keys, or filesystem failure.
pub async fn list_to_inventory(
    client: &Client,
    credentials: Option<&Credentials>,
    config: &ListConfig,
    output: &Path,
) -> Result<ListSummary, Error> {
    validate_config(config, credentials.is_some())?;
    let actual_scope_digest = scope_digest(config);
    if config.expected_scope_digest_hex != actual_scope_digest {
        return Err(Error::ScopeDigestMismatch);
    }
    let (temporary, file) = create_output(output)?;
    let observed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let result = list_into_file(
        client,
        credentials,
        config,
        &observed_at,
        file,
        &actual_scope_digest,
    )
    .await;
    match result {
        Ok(summary) => {
            std::fs::rename(&temporary, output)?;
            File::open(
                output
                    .parent()
                    .ok_or_else(|| Error::InvalidOutputPath(output.display().to_string()))?,
            )?
            .sync_all()?;
            Ok(summary)
        }
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error)
        }
    }
}

fn validate_config(config: &ListConfig, has_credentials: bool) -> Result<(), Error> {
    if config.endpoint.cannot_be_a_base()
        || (config.endpoint.scheme() != "https"
            && !(config.endpoint.scheme() == "http"
                && config
                    .endpoint
                    .host_str()
                    .is_some_and(|host| matches!(host, "127.0.0.1" | "::1" | "localhost"))))
        || config.endpoint.query().is_some()
        || config.endpoint.fragment().is_some()
        || !config.endpoint.username().is_empty()
        || config.endpoint.password().is_some()
        || !matches!(config.endpoint.path(), "" | "/")
    {
        return Err(Error::InvalidEndpoint);
    }
    if config.region.is_empty()
        || config.bucket.is_empty()
        || config.bucket.ends_with("--x-s3")
        || config.prefix.len() > 1_024
        || config.maximum_pages == 0
        || config.maximum_objects == 0
        || config.maximum_network_bytes == 0
        || config.maximum_inventory_bytes == 0
    {
        return Err(Error::InvalidScope);
    }
    if config
        .expected_bucket_owner
        .as_ref()
        .is_some_and(|owner| owner.len() != 12 || !owner.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(Error::InvalidExpectedOwner);
    }
    if config.requester_pays && !has_credentials {
        return Err(Error::RequesterPaysRequiresCredentials);
    }
    if !valid_digest(&config.expected_scope_digest_hex) {
        return Err(Error::InvalidScopeDigest);
    }
    Ok(())
}

fn create_output(output: &Path) -> Result<(PathBuf, File), Error> {
    let parent = output
        .parent()
        .ok_or_else(|| Error::InvalidOutputPath(output.display().to_string()))?;
    std::fs::create_dir_all(parent)?;
    if output.exists() {
        return Err(Error::OutputAlreadyExists(output.display().to_string()));
    }
    let temporary = parent.join(format!(
        ".{}.list-tmp-{}",
        output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("inventory"),
        std::process::id()
    ));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::AlreadyExists {
                Error::OutputAlreadyExists(temporary.display().to_string())
            } else {
                Error::Io(source)
            }
        })?;
    Ok((temporary, file))
}

async fn list_into_file(
    client: &Client,
    credentials: Option<&Credentials>,
    config: &ListConfig,
    observed_at: &str,
    file: File,
    scope_digest_hex: &str,
) -> Result<ListSummary, Error> {
    let mut writer = BufWriter::new(file);
    let mut continuation_token = None;
    let mut consumed_tokens = BTreeSet::new();
    let mut previous_key = None;
    let mut list_requests = 0_u64;
    let mut objects = 0_u64;
    let mut source_bytes = 0_u64;
    let mut network_bytes = 0_u64;
    let mut inventory_bytes = 0_u64;
    loop {
        list_requests = list_requests
            .checked_add(1)
            .ok_or(Error::LimitExceeded("maximum_listed_pages"))?;
        if list_requests > config.maximum_pages {
            return Err(Error::LimitExceeded("maximum_listed_pages"));
        }
        let response_bytes = fetch_page_bytes(
            client,
            credentials,
            config,
            continuation_token.as_deref(),
            network_bytes,
        )
        .await?;
        network_bytes = network_bytes
            .checked_add(
                u64::try_from(response_bytes.len())
                    .map_err(|_| Error::LimitExceeded("maximum_network_bytes"))?,
            )
            .ok_or(Error::LimitExceeded("maximum_network_bytes"))?;
        let page = parse_page(
            &response_bytes,
            config,
            continuation_token.as_deref(),
            observed_at,
        )?;
        for object in page.objects {
            if previous_key.as_ref().is_some_and(|key| key >= &object.key) {
                return Err(Error::NonIncreasingKey);
            }
            objects = objects
                .checked_add(1)
                .ok_or(Error::LimitExceeded("maximum_listed_objects"))?;
            if objects > config.maximum_objects {
                return Err(Error::LimitExceeded("maximum_listed_objects"));
            }
            source_bytes = source_bytes
                .checked_add(object.size)
                .ok_or(Error::SourceByteOverflow)?;
            let encoded = serde_json::to_vec(&object)?;
            let next_inventory_bytes = inventory_bytes
                .checked_add(
                    u64::try_from(encoded.len().saturating_add(1))
                        .map_err(|_| Error::InventoryByteOverflow)?,
                )
                .ok_or(Error::InventoryByteOverflow)?;
            if next_inventory_bytes > config.maximum_inventory_bytes {
                return Err(Error::LimitExceeded("maximum_inventory_bytes"));
            }
            writer.write_all(&encoded)?;
            writer.write_all(b"\n")?;
            inventory_bytes = next_inventory_bytes;
            previous_key = Some(object.key.clone());
        }
        let Some(next) = page.next_continuation_token else {
            break;
        };
        if !consumed_tokens.insert(next.clone()) {
            return Err(Error::RepeatedContinuationToken);
        }
        continuation_token = Some(next);
    }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(ListSummary {
        scope_schema: SCOPE_SCHEMA,
        scope_digest_hex: scope_digest_hex.to_owned(),
        observed_at: observed_at.to_owned(),
        list_requests,
        objects,
        source_bytes,
        network_bytes,
        inventory_bytes,
    })
}

async fn fetch_page_bytes(
    client: &Client,
    credentials: Option<&Credentials>,
    config: &ListConfig,
    continuation_token: Option<&str>,
    consumed_network_bytes: u64,
) -> Result<Vec<u8>, Error> {
    for attempt in 0..MAX_PAGE_ATTEMPTS {
        let result = async {
            let response = request_page(client, credentials, config, continuation_token).await?;
            read_bounded_response(response, config, consumed_network_bytes).await
        }
        .await;
        match result {
            Ok(bytes) => return Ok(bytes),
            Err(error) if retryable_page_error(&error) => {
                if attempt + 1 == MAX_PAGE_ATTEMPTS {
                    return Err(Error::PageRetriesExhausted);
                }
                tokio::time::sleep(page_retry_delay(config, continuation_token, attempt)).await;
            }
            Err(error) => return Err(error),
        }
    }
    Err(Error::PageRetriesExhausted)
}

fn retryable_page_error(error: &Error) -> bool {
    match error {
        Error::Http(_) => true,
        Error::SourceStatus(status) => matches!(
            *status,
            StatusCode::REQUEST_TIMEOUT
                | StatusCode::TOO_MANY_REQUESTS
                | StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        ),
        _ => false,
    }
}

fn page_retry_delay(
    config: &ListConfig,
    continuation_token: Option<&str>,
    attempt: u32,
) -> Duration {
    let exponent = attempt.min(MAX_PAGE_ATTEMPTS - 1);
    let base = PAGE_RETRY_BASE_DELAY_MILLIS.saturating_mul(1_u64 << exponent);
    let mut hasher = Sha256::new();
    hasher.update(config.bucket.as_bytes());
    hasher.update(b"\0");
    hasher.update(continuation_token.unwrap_or_default().as_bytes());
    hasher.update(attempt.to_be_bytes());
    let digest = hasher.finalize();
    let jitter = u64::from(digest[0]) % PAGE_RETRY_BASE_DELAY_MILLIS;
    Duration::from_millis(base.saturating_add(jitter))
}

async fn request_page(
    client: &Client,
    credentials: Option<&Credentials>,
    config: &ListConfig,
    continuation_token: Option<&str>,
) -> Result<reqwest::Response, Error> {
    let mut url = bucket_url(&config.endpoint, &config.bucket)?;
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("list-type", "2")
            .append_pair("encoding-type", "url")
            .append_pair("max-keys", &MAX_KEYS_PER_PAGE.to_string());
        if !config.prefix.is_empty() {
            query.append_pair("prefix", &config.prefix);
        }
        if let Some(token) = continuation_token {
            query.append_pair("continuation-token", token);
        }
    }
    let mut headers = Vec::with_capacity(2);
    if config.requester_pays {
        headers.push(("x-amz-request-payer".to_owned(), "requester".to_owned()));
    }
    if let Some(owner) = &config.expected_bucket_owner {
        headers.push(("x-amz-expected-bucket-owner".to_owned(), owner.clone()));
    }
    let builder = if let Some(credentials) = credentials {
        signed_request_with_payload_hash(
            client,
            credentials,
            Method::GET,
            url,
            &config.region,
            &hex::encode(Sha256::digest([])),
            &headers,
        )?
    } else {
        let mut builder = client.get(url);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        builder
    };
    let response = builder.send().await?;
    if response.status() != StatusCode::OK {
        return Err(Error::SourceStatus(response.status()));
    }
    if config.requester_pays
        && response
            .headers()
            .get("x-amz-request-charged")
            .and_then(|value| value.to_str().ok())
            != Some("requester")
    {
        return Err(Error::RequesterChargeMissing);
    }
    Ok(response)
}

async fn read_bounded_response(
    response: reqwest::Response,
    config: &ListConfig,
    consumed_network_bytes: u64,
) -> Result<Vec<u8>, Error> {
    let remaining = config
        .maximum_network_bytes
        .checked_sub(consumed_network_bytes)
        .ok_or(Error::LimitExceeded("maximum_network_bytes"))?;
    let page_limit = remaining.min(MAX_PAGE_RESPONSE_BYTES);
    if response
        .content_length()
        .is_some_and(|length| length > page_limit)
    {
        return Err(Error::LimitExceeded("maximum_network_bytes"));
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let next_length = body
            .len()
            .checked_add(chunk.len())
            .and_then(|length| u64::try_from(length).ok())
            .ok_or(Error::LimitExceeded("maximum_network_bytes"))?;
        if next_length > page_limit {
            return Err(Error::LimitExceeded("maximum_network_bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse_page(
    bytes: &[u8],
    config: &ListConfig,
    requested_continuation_token: Option<&str>,
    observed_at: &str,
) -> Result<ParsedPage, Error> {
    let page: ListBucketResult = quick_xml::de::from_reader(bytes)?;
    let decoded_prefix = percent_decode(&page.prefix)?;
    if page.name != config.bucket
        || decoded_prefix != config.prefix
        || page.encoding_type != "url"
        || page.max_keys != MAX_KEYS_PER_PAGE
        || page.key_count != u64::try_from(page.contents.len()).map_err(|_| Error::MalformedPage)?
        || page.key_count > MAX_KEYS_PER_PAGE
        || !page.common_prefixes.is_empty()
        || page
            .common_prefixes
            .iter()
            .any(|prefix| !prefix.prefix.is_empty())
        || page.continuation_token.as_deref() != requested_continuation_token
    {
        return Err(Error::MalformedPage);
    }
    let next_continuation_token = match (
        page.is_truncated,
        page.next_continuation_token
            .filter(|token| !token.is_empty()),
    ) {
        (true, Some(token)) => Some(token),
        (false, None) => None,
        _ => return Err(Error::MalformedPagination),
    };
    let mut objects = Vec::with_capacity(page.contents.len());
    let mut previous_key = None;
    for object in page.contents {
        let key = percent_decode(&object.key)?;
        if key.len() > 1_024
            || (!config.prefix.is_empty() && !key.starts_with(&config.prefix))
            || previous_key
                .as_ref()
                .is_some_and(|previous| previous >= &key)
        {
            return Err(Error::NonIncreasingKey);
        }
        previous_key = Some(key.clone());
        objects.push(SourceObject {
            bucket: config.bucket.clone(),
            key,
            size: object.size,
            etag: object.etag,
            last_modified: Some(object.last_modified),
            version_id: None,
            observed_at: observed_at.to_owned(),
        });
    }
    Ok(ParsedPage {
        objects,
        next_continuation_token,
    })
}

fn percent_decode(value: &str) -> Result<String, Error> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = bytes.get(index + 1).and_then(|byte| hex_nibble(*byte));
            let low = bytes.get(index + 2).and_then(|byte| hex_nibble(*byte));
            let (Some(high), Some(low)) = (high, low) else {
                return Err(Error::InvalidPercentEncoding);
            };
            decoded.push(high << 4 | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| Error::InvalidUtf8Key)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Complete-list acquisition failure.
#[derive(Debug, Error)]
pub enum Error {
    /// S3 request signing or URL construction failed.
    #[error(transparent)]
    S3(#[from] crate::s3::Error),
    /// HTTP request or body stream failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// XML response did not decode.
    #[error(transparent)]
    Xml(#[from] quick_xml::DeError),
    /// Inventory JSON serialization failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Local inventory operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Endpoint contains unsupported authority, path, query, or fragment data.
    #[error("invalid S3 listing endpoint")]
    InvalidEndpoint,
    /// Bucket, Region, prefix, or resource ceiling is invalid.
    #[error("invalid S3 listing scope")]
    InvalidScope,
    /// Expected owner is not one exact AWS account ID.
    #[error("invalid expected S3 bucket owner")]
    InvalidExpectedOwner,
    /// Frozen source-scope digest is malformed.
    #[error("invalid source-scope digest")]
    InvalidScopeDigest,
    /// Recomputed source-scope digest disagrees with the task.
    #[error("source-scope digest does not match the listing configuration")]
    ScopeDigestMismatch,
    /// Requester Pays cannot use an unsigned request.
    #[error("Requester Pays listing requires source credentials")]
    RequesterPaysRequiresCredentials,
    /// Successful Requester Pays response omitted its charge evidence.
    #[error("Requester Pays response omitted x-amz-request-charged")]
    RequesterChargeMissing,
    /// Source returned a non-success status.
    #[error("S3 listing returned {0}")]
    SourceStatus(StatusCode),
    /// One LIST page exhausted its bounded transient retry allowance.
    #[error("S3 listing page exhausted transient retries")]
    PageRetriesExhausted,
    /// Response scope or counts disagree with the request.
    #[error("malformed S3 listing page")]
    MalformedPage,
    /// Truncation and continuation-token evidence disagree.
    #[error("malformed S3 listing pagination")]
    MalformedPagination,
    /// A continuation token repeated.
    #[error("S3 listing repeated a continuation token")]
    RepeatedContinuationToken,
    /// Decoded keys were duplicated or not strictly increasing.
    #[error("S3 listing keys are not strictly increasing")]
    NonIncreasingKey,
    /// URL-encoded key or prefix is malformed.
    #[error("invalid S3 URL encoding")]
    InvalidPercentEncoding,
    /// URL-decoded key or prefix is not UTF-8.
    #[error("S3 key is not valid UTF-8")]
    InvalidUtf8Key,
    /// One frozen resource ceiling was exceeded.
    #[error("S3 listing exceeded {0}")]
    LimitExceeded(&'static str),
    /// Aggregate source bytes overflowed.
    #[error("S3 listing source byte count overflow")]
    SourceByteOverflow,
    /// Inventory byte count overflowed.
    #[error("S3 listing inventory byte count overflow")]
    InventoryByteOverflow,
    /// Output path has no usable parent.
    #[error("invalid inventory output path: {0}")]
    InvalidOutputPath(String),
    /// Immutable output or owned partial already exists.
    #[error("inventory output already exists: {0}")]
    OutputAlreadyExists(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::thread;

    fn config() -> ListConfig {
        let mut config = ListConfig {
            endpoint: Url::parse("https://s3.ap-northeast-1.amazonaws.com").expect("endpoint"),
            region: "ap-northeast-1".to_owned(),
            bucket: "source-bucket".to_owned(),
            prefix: "history/東京".to_owned(),
            expected_bucket_owner: Some("123456789012".to_owned()),
            requester_pays: true,
            expected_scope_digest_hex: String::new(),
            maximum_pages: 10,
            maximum_objects: 10_000,
            maximum_network_bytes: 8 * 1_024 * 1_024,
            maximum_inventory_bytes: 8 * 1_024 * 1_024,
        };
        config.expected_scope_digest_hex = scope_digest(&config);
        config
    }

    fn local_config(endpoint: Url) -> ListConfig {
        let mut config = ListConfig {
            endpoint,
            region: "ap-northeast-1".to_owned(),
            bucket: "source-bucket".to_owned(),
            prefix: "history".to_owned(),
            expected_bucket_owner: None,
            requester_pays: false,
            expected_scope_digest_hex: String::new(),
            maximum_pages: 4,
            maximum_objects: 10,
            maximum_network_bytes: 64 * 1_024,
            maximum_inventory_bytes: 64 * 1_024,
        };
        config.expected_scope_digest_hex = scope_digest(&config);
        config
    }

    fn serve_pages(pages: Vec<String>) -> (Url, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for body in pages {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4_096];
                loop {
                    let read = stream.read(&mut buffer).expect("request read");
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                requests.push(String::from_utf8(request).expect("request text"));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .expect("response");
            }
            requests
        });
        (
            Url::parse(&format!("http://{address}")).expect("endpoint"),
            handle,
        )
    }

    fn serve_reset_then_page(body: String) -> (Url, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4_096];
                loop {
                    let read = stream.read(&mut buffer).expect("request read");
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                requests.push(String::from_utf8(request).expect("request text"));
                if attempt == 0 {
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\npartial",
                        body.len()
                    )
                    .expect("partial response");
                } else {
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .expect("complete response");
                }
            }
            requests
        });
        (
            Url::parse(&format!("http://{address}")).expect("endpoint"),
            handle,
        )
    }

    fn page(continuation: Option<&str>, next: Option<&str>, key: &str, size: u64) -> String {
        let continuation = continuation.map_or_else(String::new, |token| {
            format!("<ContinuationToken>{token}</ContinuationToken>")
        });
        let next = next.map_or_else(String::new, |token| {
            format!("<NextContinuationToken>{token}</NextContinuationToken>")
        });
        format!(
            "<ListBucketResult><Name>source-bucket</Name><Prefix>history</Prefix><EncodingType>url</EncodingType><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>{}</IsTruncated>{continuation}{next}<Contents><Key>{key}</Key><LastModified>2026-07-01T00:00:00.000Z</LastModified><ETag>&quot;etag&quot;</ETag><Size>{size}</Size></Contents></ListBucketResult>",
            !next.is_empty()
        )
    }

    #[test]
    fn scope_digest_binds_every_listing_semantic() {
        let base = config();
        let mut changed = base.clone();
        changed.requester_pays = false;
        changed.expected_scope_digest_hex = scope_digest(&changed);
        assert_ne!(scope_digest(&base), scope_digest(&changed));
        assert!(validate_config(&base, true).is_ok());
        assert!(matches!(
            validate_config(&base, false),
            Err(Error::RequesterPaysRequiresCredentials)
        ));
    }

    #[test]
    fn parses_url_encoded_complete_page() {
        let config = config();
        let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>source-bucket</Name>
  <Prefix>history%2F%E6%9D%B1%E4%BA%AC</Prefix>
  <EncodingType>url</EncodingType>
  <KeyCount>2</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>history%2F%E6%9D%B1%E4%BA%AC%2Fa%2Bb</Key><LastModified>2026-07-01T00:00:00.000Z</LastModified><ETag>&quot;aaa&quot;</ETag><Size>3</Size></Contents>
  <Contents><Key>history%2F%E6%9D%B1%E4%BA%AC%2Fc</Key><LastModified>2026-07-01T00:00:01.000Z</LastModified><ETag>&quot;bbb&quot;</ETag><Size>5</Size></Contents>
</ListBucketResult>"#;
        let page = parse_page(body.as_bytes(), &config, None, "observed").expect("page");
        assert_eq!(page.next_continuation_token, None);
        assert_eq!(page.objects[0].key, "history/東京/a+b");
        assert_eq!(page.objects[1].size, 5);
    }

    #[test]
    fn truncated_page_requires_one_fresh_token_and_exact_echo() {
        let config = config();
        let body = r"<ListBucketResult>
  <Name>source-bucket</Name><Prefix>history%2F%E6%9D%B1%E4%BA%AC</Prefix>
  <EncodingType>url</EncodingType><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys>
  <IsTruncated>true</IsTruncated><ContinuationToken>prior</ContinuationToken>
  <NextContinuationToken>next</NextContinuationToken>
</ListBucketResult>";
        let page = parse_page(body.as_bytes(), &config, Some("prior"), "observed").expect("page");
        assert_eq!(page.next_continuation_token.as_deref(), Some("next"));
        assert!(matches!(
            parse_page(body.as_bytes(), &config, Some("other"), "observed"),
            Err(Error::MalformedPage)
        ));
    }

    #[test]
    fn rejects_counts_order_scope_and_pagination_drift() {
        let config = config();
        for body in [
            r"<ListBucketResult><Name>wrong</Name><Prefix>history%2F%E6%9D%B1%E4%BA%AC</Prefix><EncodingType>url</EncodingType><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>",
            r"<ListBucketResult><Name>source-bucket</Name><Prefix>history%2F%E6%9D%B1%E4%BA%AC</Prefix><EncodingType>url</EncodingType><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>",
            r"<ListBucketResult><Name>source-bucket</Name><Prefix>history%2F%E6%9D%B1%E4%BA%AC</Prefix><EncodingType>url</EncodingType><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated><NextContinuationToken>unexpected</NextContinuationToken></ListBucketResult>",
        ] {
            assert!(parse_page(body.as_bytes(), &config, None, "observed").is_err());
        }
    }

    #[tokio::test]
    async fn lists_every_page_and_atomically_commits_inventory() {
        let pages = vec![
            page(None, Some("next/token"), "history%2Fa", 3),
            page(Some("next/token"), None, "history%2Fb", 5),
        ];
        let expected_network_bytes = pages.iter().map(String::len).sum::<usize>();
        let (endpoint, server) = serve_pages(pages);
        let config = local_config(endpoint);
        let directory = tempfile::tempdir().expect("tempdir");
        let output = directory.path().join("inventory/objects.jsonl");
        let summary = list_to_inventory(&Client::new(), None, &config, &output)
            .await
            .expect("complete listing");
        assert_eq!(summary.list_requests, 2);
        assert_eq!(summary.objects, 2);
        assert_eq!(summary.source_bytes, 8);
        assert_eq!(
            summary.network_bytes,
            u64::try_from(expected_network_bytes).expect("network bytes")
        );
        let objects = std::fs::read_to_string(&output)
            .expect("inventory")
            .lines()
            .map(|line| serde_json::from_str::<SourceObject>(line).expect("object"))
            .collect::<Vec<_>>();
        assert_eq!(
            objects
                .iter()
                .map(|object| object.key.as_str())
                .collect::<Vec<_>>(),
            ["history/a", "history/b"]
        );
        let requests = server.join().expect("server");
        assert!(requests[0].contains("list-type=2"));
        assert!(requests[0].contains("encoding-type=url"));
        assert!(requests[1].contains("continuation-token=next%2Ftoken"));
    }

    #[tokio::test]
    async fn retries_one_page_without_restarting_the_inventory() {
        let body = page(None, None, "history%2Fa", 3);
        let expected_network_bytes = body.len();
        let (endpoint, server) = serve_reset_then_page(body);
        let config = local_config(endpoint);
        let directory = tempfile::tempdir().expect("tempdir");
        let output = directory.path().join("inventory.jsonl");

        let summary = list_to_inventory(&Client::new(), None, &config, &output)
            .await
            .expect("retry completes listing");

        assert_eq!(summary.list_requests, 1);
        assert_eq!(summary.objects, 1);
        assert_eq!(
            summary.network_bytes,
            u64::try_from(expected_network_bytes).expect("network bytes")
        );
        assert_eq!(server.join().expect("server").len(), 2);
        assert!(output.exists());
    }

    #[tokio::test]
    async fn repeated_token_removes_owned_partial_and_never_commits() {
        let pages = vec![
            page(None, Some("repeat"), "history%2Fa", 3),
            page(Some("repeat"), Some("repeat"), "history%2Fb", 5),
        ];
        let (endpoint, server) = serve_pages(pages);
        let config = local_config(endpoint);
        let directory = tempfile::tempdir().expect("tempdir");
        let output = directory.path().join("inventory.jsonl");
        let error = list_to_inventory(&Client::new(), None, &config, &output)
            .await
            .expect_err("repeated token");
        assert!(matches!(error, Error::RepeatedContinuationToken));
        assert!(!output.exists());
        assert_eq!(std::fs::read_dir(directory.path()).expect("dir").count(), 0);
        server.join().expect("server");
    }

    #[tokio::test]
    async fn object_ceiling_removes_owned_partial_and_never_commits() {
        let pages = vec![
            page(None, Some("next"), "history%2Fa", 3),
            page(Some("next"), None, "history%2Fb", 5),
        ];
        let (endpoint, server) = serve_pages(pages);
        let mut config = local_config(endpoint);
        config.maximum_objects = 1;
        config.expected_scope_digest_hex = scope_digest(&config);
        let directory = tempfile::tempdir().expect("tempdir");
        let output = directory.path().join("inventory.jsonl");
        let error = list_to_inventory(&Client::new(), None, &config, &output)
            .await
            .expect_err("object ceiling");
        assert!(matches!(
            error,
            Error::LimitExceeded("maximum_listed_objects")
        ));
        assert!(!output.exists());
        assert_eq!(std::fs::read_dir(directory.path()).expect("dir").count(), 0);
        server.join().expect("server");
    }

    #[tokio::test]
    async fn inventory_byte_ceiling_removes_owned_partial_and_never_commits() {
        let (endpoint, server) = serve_pages(vec![page(None, None, "history%2Fa", 3)]);
        let mut config = local_config(endpoint);
        config.maximum_inventory_bytes = 1;
        config.expected_scope_digest_hex = scope_digest(&config);
        let directory = tempfile::tempdir().expect("tempdir");
        let output = directory.path().join("inventory.jsonl");
        let error = list_to_inventory(&Client::new(), None, &config, &output)
            .await
            .expect_err("inventory ceiling");
        assert!(matches!(
            error,
            Error::LimitExceeded("maximum_inventory_bytes")
        ));
        assert!(!output.exists());
        assert_eq!(std::fs::read_dir(directory.path()).expect("dir").count(), 0);
        server.join().expect("server");
    }
}
