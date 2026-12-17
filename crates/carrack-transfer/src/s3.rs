//! Minimal S3-compatible `SigV4` requests shared by Carrack transfer paths.

use chrono::{DateTime, Utc};
use futures_util::TryStreamExt as _;
use futures_util::stream::{self, TryStream};
use hmac::{Hmac, Mac as _};
use reqwest::{Client, Method, Url};
use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;
use std::path::Path;
use thiserror::Error;
use tokio::io::AsyncReadExt as _;

type HmacSha256 = Hmac<Sha256>;
const FILE_BODY_CHUNK_BYTES: usize = 256 * 1024;
const MAXIMUM_ERROR_BODY_BYTES: usize = 1024;
const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Static or temporary `SigV4` credentials held only in process memory.
#[derive(Clone)]
pub struct Credentials {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
}

impl Credentials {
    /// Constructs credentials already obtained through a protected runtime
    /// channel such as systemd credentials.
    ///
    /// # Errors
    ///
    /// Returns an error when either required value is empty.
    pub fn from_values(
        access_key: String,
        secret_key: String,
        session_token: Option<String>,
    ) -> Result<Self, Error> {
        if access_key.is_empty() {
            return Err(Error::MissingCredential("AWS_ACCESS_KEY_ID"));
        }
        if secret_key.is_empty() {
            return Err(Error::MissingCredential("AWS_SECRET_ACCESS_KEY"));
        }
        Ok(Self {
            access_key,
            secret_key,
            session_token: session_token.filter(|value| !value.is_empty()),
        })
    }

    /// Reads standard AWS credential variables without logging their values.
    ///
    /// # Errors
    ///
    /// Returns an error when the access or secret key is absent.
    pub fn from_env() -> Result<Self, Error> {
        Self::from_named_env(
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
        )
    }

    /// Reads the isolated source credential contract used by finite workers.
    ///
    /// # Errors
    ///
    /// Returns an error when the source access or secret key is absent.
    pub fn from_source_env() -> Result<Self, Error> {
        Self::from_named_env(
            "CARRACK_SOURCE_ACCESS_KEY_ID",
            "CARRACK_SOURCE_SECRET_ACCESS_KEY",
            "CARRACK_SOURCE_SESSION_TOKEN",
        )
    }

    fn from_named_env(
        access: &'static str,
        secret: &'static str,
        token: &'static str,
    ) -> Result<Self, Error> {
        Self::from_values(
            std::env::var(access).map_err(|_| Error::MissingCredential(access))?,
            std::env::var(secret).map_err(|_| Error::MissingCredential(secret))?,
            std::env::var(token).ok(),
        )
    }

    #[cfg(test)]
    pub(crate) fn test(access_key: &str, secret_key: &str, session_token: Option<&str>) -> Self {
        Self {
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
            session_token: session_token.map(str::to_owned),
        }
    }
}

/// One exact bounded S3-compatible object request.
///
/// This is intended for small immutable control artifacts such as transfer
/// manifests, never source payload bodies. The response must advertise and
/// deliver the exact expected length.
///
/// # Errors
///
/// Returns an error for signing, transport, HTTP status, length disagreement,
/// or an object larger than the caller's bound.
pub struct BoundedObjectRequest<'a> {
    /// S3-compatible endpoint.
    pub endpoint: &'a Url,
    /// `SigV4` region.
    pub region: &'a str,
    /// Exact bucket.
    pub bucket: &'a str,
    /// Exact object key.
    pub key: &'a str,
    /// Required response length.
    pub expected_bytes: u64,
    /// Hard in-memory ceiling.
    pub maximum_bytes: u64,
}

/// Read one bounded request.
///
/// # Errors
///
/// Returns [`GetObjectError`] when the signed request or exact length fails.
pub async fn get_object_bounded(
    client: &Client,
    credentials: &Credentials,
    request: &BoundedObjectRequest<'_>,
) -> Result<Vec<u8>, GetObjectError> {
    if request.expected_bytes == 0 || request.expected_bytes > request.maximum_bytes {
        return Err(GetObjectError::SizeLimit);
    }
    let url = object_url(request.endpoint, request.bucket, request.key)?;
    let response = signed_request(client, credentials, Method::GET, url, request.region)?
        .send()
        .await?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let detail = bounded_error_detail(response).await?;
        return Err(GetObjectError::Status { status, detail });
    }
    if response.content_length() != Some(request.expected_bytes) {
        return Err(GetObjectError::Length);
    }
    let capacity =
        usize::try_from(request.expected_bytes).map_err(|_| GetObjectError::SizeLimit)?;
    let mut body = Vec::with_capacity(capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.try_next().await? {
        let next = u64::try_from(body.len())
            .ok()
            .and_then(|length| length.checked_add(u64::try_from(chunk.len()).ok()?))
            .ok_or(GetObjectError::SizeLimit)?;
        if next > request.expected_bytes || next > request.maximum_bytes {
            return Err(GetObjectError::SizeLimit);
        }
        body.extend_from_slice(&chunk);
    }
    if u64::try_from(body.len()).ok() != Some(request.expected_bytes) {
        return Err(GetObjectError::Length);
    }
    Ok(body)
}

/// Read the exact advertised length of one immutable object without fetching its body.
///
/// # Errors
///
/// Returns an error when signing, transport, status, or the `Content-Length` header fails.
pub async fn head_object_length(
    client: &Client,
    credentials: &Credentials,
    endpoint: &Url,
    region: &str,
    bucket: &str,
    key: &str,
) -> Result<u64, GetObjectError> {
    let url = object_url(endpoint, bucket, key)?;
    let response = signed_request(client, credentials, Method::HEAD, url, region)?
        .send()
        .await?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let detail = bounded_error_detail(response).await?;
        return Err(GetObjectError::Status { status, detail });
    }
    response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|length| *length > 0)
        .ok_or(GetObjectError::Length)
}

/// Create one small object with a single signed request. Never replaces an
/// existing object: returns `false` if the key already exists.
///
/// # Errors
///
/// Returns an error when signing, transport, or the HTTP status fails.
#[expect(
    clippy::too_many_arguments,
    reason = "an exact S3 request needs its full address and body identity"
)]
pub async fn put_object_if_absent(
    client: &Client,
    credentials: &Credentials,
    endpoint: &Url,
    region: &str,
    bucket: &str,
    key: &str,
    body: Vec<u8>,
    body_sha256: &str,
) -> Result<bool, GetObjectError> {
    let url = object_url(endpoint, bucket, key)?;
    let response = signed_request_with_payload_hash(
        client,
        credentials,
        Method::PUT,
        url,
        region,
        body_sha256,
        &[("if-none-match".to_owned(), "*".to_owned())],
    )?
    .body(body)
    .send()
    .await?;
    match response.status().as_u16() {
        200 => Ok(true),
        412 => Ok(false),
        status => {
            let detail = bounded_error_detail(response).await?;
            Err(GetObjectError::Status { status, detail })
        }
    }
}

/// Failure while reading one bounded immutable S3 object.
#[derive(Debug, Error)]
pub enum GetObjectError {
    /// Request construction or signing failed.
    #[error(transparent)]
    S3(#[from] Error),
    /// HTTP transport failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// The origin rejected the request.
    #[error("S3 object request failed with HTTP {status}: {detail}")]
    Status {
        /// Numeric HTTP status.
        status: u16,
        /// Bounded, control-character-free origin error body.
        detail: String,
    },
    /// The declared or delivered body length disagreed.
    #[error("S3 object length disagrees with the exact assignment")]
    Length,
    /// The object exceeds the caller's in-memory limit.
    #[error("S3 object exceeds the bounded download limit")]
    SizeLimit,
}

async fn bounded_error_detail(response: reqwest::Response) -> Result<String, reqwest::Error> {
    let mut detail = Vec::with_capacity(MAXIMUM_ERROR_BODY_BYTES);
    let mut stream = response.bytes_stream();
    while detail.len() < MAXIMUM_ERROR_BODY_BYTES {
        let Some(chunk) = stream.try_next().await? else {
            break;
        };
        let remaining = MAXIMUM_ERROR_BODY_BYTES - detail.len();
        detail.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
    }
    Ok(String::from_utf8_lossy(&detail)
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect())
}

/// Builds a path-style S3 object URL with each key segment encoded separately.
///
/// # Errors
///
/// Returns an error when the endpoint cannot be used as a base URL.
pub fn object_url(endpoint: &Url, bucket: &str, key: &str) -> Result<Url, Error> {
    let mut url = bucket_url(endpoint, bucket)?;
    if key.is_empty() {
        return Ok(url);
    }
    let mut segments = url
        .path_segments_mut()
        .map_err(|()| Error::EndpointCannotBeBase)?;
    for segment in key.split('/') {
        segments.push(segment);
    }
    drop(segments);
    Ok(url)
}

/// Builds a path-style S3 bucket URL without accepting an object key.
///
/// # Errors
///
/// Returns an error when the endpoint cannot be used as a base URL.
pub fn bucket_url(endpoint: &Url, bucket: &str) -> Result<Url, Error> {
    let mut url = endpoint.clone();
    let mut segments = url
        .path_segments_mut()
        .map_err(|()| Error::EndpointCannotBeBase)?;
    segments.pop_if_empty().push(bucket);
    drop(segments);
    Ok(url)
}

pub(crate) fn signed_request(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    region: &str,
) -> Result<reqwest::RequestBuilder, Error> {
    signed_request_at(
        client,
        credentials,
        method,
        url,
        SigningInput {
            region,
            additional_headers: &[],
            payload_hash: EMPTY_PAYLOAD_SHA256.to_owned(),
            now: Utc::now(),
        },
    )
}

pub(crate) fn signed_request_with_body(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    region: &str,
    body: &[u8],
    headers: &[(String, String)],
) -> Result<reqwest::RequestBuilder, Error> {
    signed_request_with_payload_hash(
        client,
        credentials,
        method,
        url,
        region,
        &hex::encode(Sha256::digest(body)),
        headers,
    )
}

pub(crate) fn signed_request_with_unsigned_payload(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    region: &str,
    headers: &[(String, String)],
) -> Result<reqwest::RequestBuilder, Error> {
    signed_request_at(
        client,
        credentials,
        method,
        url,
        SigningInput {
            region,
            additional_headers: headers,
            payload_hash: UNSIGNED_PAYLOAD.to_owned(),
            now: Utc::now(),
        },
    )
}

pub(crate) fn signed_request_with_payload_hash(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    region: &str,
    payload_hash: &str,
    headers: &[(String, String)],
) -> Result<reqwest::RequestBuilder, Error> {
    if payload_hash.len() != 64
        || !payload_hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::InvalidPayloadHash);
    }
    signed_request_at(
        client,
        credentials,
        method,
        url,
        SigningInput {
            region,
            additional_headers: headers,
            payload_hash: payload_hash.to_owned(),
            now: Utc::now(),
        },
    )
}

/// Opens a file as a bounded-memory streaming HTTP body.
///
/// The body allocates at most one 256 KiB data chunk at a time. Its exact
/// content length is returned separately so callers can bind it into the
/// signed request.
///
/// # Errors
///
/// Returns an error when the file cannot be opened or inspected.
pub async fn file_body(path: &Path) -> Result<(reqwest::Body, u64), Error> {
    let file = tokio::fs::File::open(path).await?;
    let length = file.metadata().await?.len();
    Ok((reqwest::Body::wrap_stream(file_stream(file)), length))
}

fn file_stream(
    file: tokio::fs::File,
) -> impl TryStream<Ok = Vec<u8>, Error = std::io::Error> + Send + 'static {
    stream::try_unfold(file, |mut file| async move {
        let mut chunk = vec![0_u8; FILE_BODY_CHUNK_BYTES];
        let read = file.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        chunk.truncate(read);
        Ok(Some((chunk, file)))
    })
}

struct SigningInput<'a> {
    region: &'a str,
    additional_headers: &'a [(String, String)],
    payload_hash: String,
    now: DateTime<Utc>,
}

fn signed_request_at(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    input: SigningInput<'_>,
) -> Result<reqwest::RequestBuilder, Error> {
    if input.region.is_empty() {
        return Err(Error::InvalidRegion);
    }
    let date = input.now.format("%Y%m%d").to_string();
    let amz_date = input.now.format("%Y%m%dT%H%M%SZ").to_string();
    let payload_hash = input.payload_hash;
    let host = canonical_host(&url)?;
    let mut signed = vec![
        ("host".to_owned(), host),
        ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ];
    if let Some(token) = &credentials.session_token {
        signed.push(("x-amz-security-token".to_owned(), token.clone()));
    }
    signed.extend(input.additional_headers.iter().cloned());
    signed.sort_by(|left, right| left.0.cmp(&right.0));
    let signed_headers = signed
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_headers = signed
        .iter()
        .fold(String::new(), |mut output, (name, value)| {
            let _ = writeln!(output, "{name}:{}", normalize_header(value));
            output
        });
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri(&url),
        canonical_query(&url),
        canonical_headers,
        signed_headers,
        payload_hash
    );
    let scope = format!("{date}/{}/s3/aws4_request", input.region);
    let canonical_hash = hex::encode(Sha256::digest(canonical.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");
    let k_date = hmac(
        format!("AWS4{}", credentials.secret_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac(&k_date, input.region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        credentials.access_key, scope, signed_headers, signature
    );
    let mut builder = client
        .request(method, url)
        .header("x-amz-content-sha256", payload_hash)
        .header("x-amz-date", amz_date)
        .header("authorization", authorization);
    if let Some(token) = &credentials.session_token {
        builder = builder.header("x-amz-security-token", token);
    }
    for (name, value) in input.additional_headers {
        builder = builder.header(name, value);
    }
    Ok(builder)
}

fn canonical_host(url: &Url) -> Result<String, Error> {
    let host = url.host_str().ok_or(Error::EndpointHost)?;
    let default_port = match url.scheme() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    Ok(match url.port() {
        Some(port) if Some(port) != default_port => format!("{host}:{port}"),
        _ => host.to_owned(),
    })
}

fn normalize_header(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn canonical_query(url: &Url) -> String {
    let mut pairs = url
        .query_pairs()
        .map(|(key, value)| (aws_encode(&key), aws_encode(&value)))
        .collect::<Vec<_>>();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn canonical_uri(url: &Url) -> String {
    let path = url.path().as_bytes();
    let mut encoded = String::with_capacity(path.len());
    let mut index = 0;
    while index < path.len() {
        let byte = path[index];
        if byte == b'/' || byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
        {
            encoded.push(char::from(byte));
            index += 1;
        } else if byte == b'%'
            && index + 2 < path.len()
            && path[index + 1].is_ascii_hexdigit()
            && path[index + 2].is_ascii_hexdigit()
        {
            encoded.push('%');
            encoded.push(char::from(path[index + 1]).to_ascii_uppercase());
            encoded.push(char::from(path[index + 2]).to_ascii_uppercase());
            index += 3;
        } else {
            push_percent_encoded(&mut encoded, byte);
            index += 1;
        }
    }
    encoded
}

fn aws_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            push_percent_encoded(&mut encoded, byte);
        }
    }
    encoded
}

fn push_percent_encoded(output: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    output.push('%');
    output.push(char::from(HEX[usize::from(byte >> 4)]));
    output.push(char::from(HEX[usize::from(byte & 0x0f)]));
}

fn hmac(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts arbitrary key lengths");
    mac.update(value);
    mac.finalize().into_bytes().to_vec()
}

/// Shared S3 request construction failure.
#[derive(Debug, Error)]
pub enum Error {
    /// A required credential environment variable is absent.
    #[error("missing credential {0}")]
    MissingCredential(&'static str),
    /// Endpoint URL has no host.
    #[error("endpoint URL has no host")]
    EndpointHost,
    /// Endpoint cannot accept path segments.
    #[error("endpoint URL cannot be a base URL")]
    EndpointCannotBeBase,
    /// `SigV4` requires a non-empty region.
    #[error("SigV4 region must not be empty")]
    InvalidRegion,
    /// Payload hash is not one lowercase SHA-256 value.
    #[error("S3 payload hash must be lowercase SHA-256")]
    InvalidPayloadHash,
    /// Streaming body file operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::{
        BoundedObjectRequest, Credentials, EMPTY_PAYLOAD_SHA256, SigningInput, canonical_host,
        canonical_uri, file_body, file_stream, get_object_bounded, object_url, signed_request,
        signed_request_at, signed_request_with_payload_hash,
    };
    use chrono::{TimeZone as _, Utc};
    use futures_util::TryStreamExt as _;
    use reqwest::{Client, Method, Url};
    use sha2::{Digest as _, Sha256};
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    #[test]
    fn preserves_existing_r2_signature_vector() {
        let url = object_url(
            &Url::parse("https://account.r2.cloudflarestorage.com").expect("URL"),
            "bucket",
            "a b/c+d",
        )
        .expect("object URL");
        assert_eq!(url.path(), "/bucket/a%20b/c+d");
        let request = signed_request_at(
            &Client::new(),
            &Credentials::test("AKID", "secret", Some("token")),
            Method::GET,
            url,
            SigningInput {
                region: "auto",
                additional_headers: &[],
                payload_hash: hex::encode(Sha256::digest([])),
                now: Utc
                    .with_ymd_and_hms(2026, 7, 23, 1, 2, 3)
                    .single()
                    .expect("time"),
            },
        )
        .expect("signed request")
        .build()
        .expect("request");
        assert!(
            request
                .headers()
                .get("authorization")
                .expect("authorization")
                .to_str()
                .expect("header")
                .contains("Credential=AKID/20260723/auto/s3/aws4_request")
        );
    }

    #[test]
    fn canonical_uri_encodes_reserved_path_bytes_once() {
        let url = object_url(
            &Url::parse("https://s3.ap-northeast-1.amazonaws.com").expect("URL"),
            "hydromancer-reservoir",
            "global/candles/1s/date=2025-07-31/a b+c.parquet",
        )
        .expect("object URL");
        assert_eq!(
            canonical_uri(&url),
            "/hydromancer-reservoir/global/candles/1s/date%3D2025-07-31/a%20b%2Bc.parquet"
        );
    }

    #[test]
    fn bodyless_s3_requests_match_standard_sigv4() {
        let request = signed_request(
            &Client::new(),
            &Credentials::test("AKID", "secret", Some("token")),
            Method::GET,
            Url::parse("https://account.r2.cloudflarestorage.com/bucket/object").expect("URL"),
            "auto",
        )
        .expect("signed request")
        .build()
        .expect("request");
        assert_eq!(
            request
                .headers()
                .get("x-amz-content-sha256")
                .expect("payload hash"),
            EMPTY_PAYLOAD_SHA256
        );
    }

    #[test]
    fn canonical_host_includes_only_non_default_ports() {
        assert_eq!(
            canonical_host(&Url::parse("http://127.0.0.1:19002").expect("URL")).expect("host"),
            "127.0.0.1:19002"
        );
        assert_eq!(
            canonical_host(&Url::parse("https://example.com:443").expect("URL")).expect("host"),
            "example.com"
        );
    }

    #[tokio::test]
    async fn file_stream_is_exact_across_chunk_boundaries() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("body");
        let expected = (0..(super::FILE_BODY_CHUNK_BYTES * 2 + 17))
            .map(|index| u8::try_from(index % 251).expect("bounded byte"))
            .collect::<Vec<_>>();
        std::fs::write(&path, &expected).expect("body");
        let file = tokio::fs::File::open(path).await.expect("open");
        let chunks = file_stream(file)
            .try_collect::<Vec<_>>()
            .await
            .expect("stream");
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks.concat(), expected);
    }

    #[tokio::test]
    async fn declared_streaming_body_uses_fixed_length_http_framing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("body");
        let body = b"exact streaming body";
        std::fs::write(&path, body).expect("body");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut received = Vec::new();
            let mut buffer = [0_u8; 4_096];
            let header_end = loop {
                let read = stream.read(&mut buffer).expect("read headers");
                assert_ne!(read, 0);
                received.extend_from_slice(&buffer[..read]);
                if let Some(index) = received.windows(4).position(|part| part == b"\r\n\r\n") {
                    break index + 4;
                }
            };
            let headers =
                String::from_utf8(received[..header_end].to_vec()).expect("request headers");
            while received.len() < header_end + body.len() {
                let read = stream.read(&mut buffer).expect("read body");
                assert_ne!(read, 0);
                received.extend_from_slice(&buffer[..read]);
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .expect("response");
            (
                headers,
                received[header_end..header_end + body.len()].to_vec(),
            )
        });
        let (request_body, length) = file_body(&path).await.expect("streaming body");
        let response = signed_request_with_payload_hash(
            &Client::new(),
            &Credentials::test("AKID", "secret", Some("session")),
            Method::PUT,
            Url::parse(&format!("http://{address}/bucket/object")).expect("URL"),
            "auto",
            &hex::encode(Sha256::digest(body)),
            &[],
        )
        .expect("signed request")
        .header(reqwest::header::CONTENT_LENGTH, length)
        .body(request_body)
        .send()
        .await
        .expect("send");
        assert!(response.status().is_success());
        let (headers, received_body) = server.join().expect("server");
        assert!(headers.contains(&format!("content-length: {}", body.len())));
        assert!(!headers.to_ascii_lowercase().contains("transfer-encoding"));
        assert_eq!(received_body, body);
    }

    #[tokio::test]
    async fn bounded_object_get_rejects_invalid_size_before_network_io() {
        let error = super::get_object_bounded(
            &Client::new(),
            &Credentials::test("AKID", "secret", None),
            &super::BoundedObjectRequest {
                endpoint: &Url::parse("https://example.invalid").expect("URL"),
                region: "auto",
                bucket: "bucket",
                key: "manifest.jsonl",
                expected_bytes: 17,
                maximum_bytes: 16,
            },
        )
        .await
        .expect_err("oversized manifest");
        assert!(matches!(error, super::GetObjectError::SizeLimit));
    }

    #[tokio::test]
    async fn bounded_object_get_retains_only_safe_bounded_origin_error_detail() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let body = format!("<Code>InvalidToken</Code>\n{}", "x".repeat(2_048));
        let body_bytes = body.len();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = [0_u8; 8_192];
            let _ = stream.read(&mut request).expect("read request");
            write!(
                stream,
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {body_bytes}\r\n\
                 Connection: close\r\n\r\n{body}"
            )
            .expect("write response");
        });
        let endpoint = Url::parse(&format!("http://{address}")).expect("endpoint");
        let error = get_object_bounded(
            &Client::new(),
            &Credentials::test("AKID", "secret", Some("session")),
            &BoundedObjectRequest {
                endpoint: &endpoint,
                region: "auto",
                bucket: "bucket",
                key: "manifest.jsonl",
                expected_bytes: 17,
                maximum_bytes: 32,
            },
        )
        .await
        .expect_err("origin rejection");
        server.join().expect("server");
        let message = error.to_string();
        assert!(message.contains("HTTP 400: <Code>InvalidToken</Code> "));
        assert!(!message.contains('\n'));
        assert!(message.len() < 1_100);
    }
}
