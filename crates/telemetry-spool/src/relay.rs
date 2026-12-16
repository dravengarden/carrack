//! Minimal, rate-limited S3-compatible relay for sealed telemetry files.

use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use carrack_transfer_contract::DriverOperation::{Stat, Write};
use chrono::Utc;
use futures_util::{StreamExt as _, stream};
use hmac::{Hmac, Mac as _};
use reqwest::{Body, Client, Method, StatusCode, Url, header::CONTENT_LENGTH};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::transport::{
    direct_r2_maximum_object_bytes, supports_direct_r2, valid_direct_object_endpoint,
};

type HmacSha256 = Hmac<Sha256>;

/// AWS `SigV4` credentials, normally sourced from a bucket-scoped token.
#[derive(Clone)]
pub struct Credentials {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
}

impl Credentials {
    /// Construct a short-lived session returned by the signed control plane.
    #[must_use]
    pub fn temporary(access_key: String, secret_key: String, session_token: String) -> Self {
        Self {
            access_key,
            secret_key,
            session_token: Some(session_token),
        }
    }

    /// Reads standard AWS environment variables or systemd credentials.
    ///
    /// # Errors
    ///
    /// Returns an error when a required variable is absent.
    pub fn from_env() -> Result<Self, Error> {
        Ok(Self {
            access_key: credential("AWS_ACCESS_KEY_ID", "aws-access-key-id")?,
            secret_key: credential("AWS_SECRET_ACCESS_KEY", "aws-secret-access-key")?,
            session_token: optional_credential("AWS_SESSION_TOKEN", "aws-session-token")?,
        })
    }

    #[cfg(test)]
    fn test() -> Self {
        Self {
            access_key: "test".to_owned(),
            secret_key: "secret".to_owned(),
            session_token: None,
        }
    }
}

fn optional_credential(
    environment: &'static str,
    systemd_name: &str,
) -> Result<Option<String>, Error> {
    if let Ok(value) = std::env::var(environment) {
        return Ok((!value.is_empty()).then_some(value));
    }
    let Some(directory) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
        return Ok(None);
    };
    let path = Path::new(&directory).join(systemd_name);
    match fs::read_to_string(path) {
        Ok(value) => {
            let value = value.trim().to_owned();
            Ok((!value.is_empty()).then_some(value))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn credential(environment: &'static str, systemd_name: &str) -> Result<String, Error> {
    if let Ok(value) = std::env::var(environment) {
        return Ok(value);
    }
    let directory =
        std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(Error::MissingCredential(environment))?;
    let value = fs::read_to_string(Path::new(&directory).join(systemd_name))?;
    let value = value.trim().to_owned();
    if value.is_empty() {
        return Err(Error::MissingCredential(environment));
    }
    Ok(value)
}

/// One low-bandwidth object destination.
#[derive(Clone)]
pub struct RelayConfig {
    /// S3-compatible endpoint.
    pub endpoint: Url,
    /// Bucket name.
    pub bucket: String,
    /// Object prefix.
    pub prefix: String,
    /// Maximum application payload bytes per second.
    pub bytes_per_second: u64,
    /// Streaming chunk bytes.
    pub chunk_bytes: usize,
    /// Durable metadata receipt outbox.
    pub receipt_directory: PathBuf,
    /// Registered regional telemetry pool.
    pub telemetry_pool_id: String,
    /// Maximum metadata receipts awaiting delivery.
    pub maximum_receipt_files: usize,
}

/// Result of one sealed-file relay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayResult {
    /// Immutable destination object key.
    pub object_key: String,
    /// Exact uploaded bytes.
    pub bytes: u64,
    /// Exact uploaded SHA-256.
    pub sha256: String,
}

/// Single-concurrency rate-limited object relay.
pub struct ObjectRelay {
    config: RelayConfig,
    client: Client,
}

impl ObjectRelay {
    /// Creates a relay with bounded connection and response timeouts.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe configuration or HTTP client setup.
    pub fn new(config: RelayConfig) -> Result<Self, Error> {
        if config.bucket.is_empty()
            || config.prefix.trim_matches('/').is_empty()
            || !valid_direct_object_endpoint(&config.endpoint)
            || !supports_direct_r2(&[Stat, Write])
            || config.bytes_per_second == 0
            || config.chunk_bytes == 0
            || config.chunk_bytes > 64 * 1024
            || config.telemetry_pool_id.is_empty()
            || config.maximum_receipt_files == 0
        {
            return Err(Error::InvalidConfig);
        }
        fs::create_dir_all(&config.receipt_directory)?;
        Ok(Self {
            config,
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(30))
                .build()?,
        })
    }

    /// Uploads and HEAD-verifies one sealed file, then removes it locally.
    ///
    /// # Errors
    ///
    /// Returns an error without deleting the local file if any step fails.
    #[allow(
        clippy::too_many_lines,
        reason = "upload, remote verification, receipt durability, and local deletion ordering stays visible"
    )]
    pub async fn relay(
        &self,
        path: &Path,
        credentials: &Credentials,
    ) -> Result<RelayResult, Error> {
        let disk_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::InvalidFileName)?;
        let name = disk_name.strip_suffix(".uploading").unwrap_or(disk_name);
        if !name.ends_with(".otlp.pb.gz.sealed") || name.contains('/') {
            return Err(Error::InvalidFileName);
        }
        let bytes = fs::read(path)?;
        let byte_count = u64::try_from(bytes.len()).map_err(|_| Error::LengthOverflow)?;
        if direct_r2_maximum_object_bytes().is_none_or(|maximum| byte_count > maximum) {
            return Err(Error::ObjectTooLarge);
        }
        let sha256 = hex::encode(Sha256::digest(&bytes));
        if !name.contains(&sha256) {
            return Err(Error::LocalIntegrity);
        }
        let key = format!("{}/{}", self.config.prefix.trim_matches('/'), name);
        let url = object_url(&self.config.endpoint, &self.config.bucket, &key)?;
        let headers = vec![
            ("content-length".to_owned(), byte_count.to_string()),
            (
                "content-type".to_owned(),
                "application/x-protobuf".to_owned(),
            ),
            ("content-encoding".to_owned(), "gzip".to_owned()),
            ("x-amz-meta-sha256".to_owned(), sha256.clone()),
        ];
        let request = signed_request(
            &self.client,
            credentials,
            Method::PUT,
            url.clone(),
            &headers,
            hex::encode(Sha256::digest(&bytes)),
        )?;
        let chunk_bytes = self.config.chunk_bytes;
        let bytes_per_second = self.config.bytes_per_second;
        let chunks = bytes
            .chunks(chunk_bytes)
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>();
        let body = Body::wrap_stream(stream::iter(chunks).then(move |chunk| async move {
            let nanos = u64::try_from(chunk.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(1_000_000_000)
                / bytes_per_second;
            tokio::time::sleep(Duration::from_nanos(nanos)).await;
            Ok::<_, std::io::Error>(chunk)
        }));
        let response = request.body(body).send().await?;
        if !response.status().is_success() {
            return Err(Error::RemoteStatus(response.status()));
        }
        let head = signed_request(
            &self.client,
            credentials,
            Method::HEAD,
            url,
            &[],
            hex::encode(Sha256::digest([])),
        )?
        .send()
        .await?;
        let status = head.status();
        let actual_bytes = head
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        let metadata_matches = head
            .headers()
            .get("x-amz-meta-sha256")
            .and_then(|value| value.to_str().ok())
            == Some(sha256.as_str());
        if status != StatusCode::OK || actual_bytes != Some(byte_count) || !metadata_matches {
            return Err(Error::RemoteIntegrity {
                status,
                expected_bytes: byte_count,
                actual_bytes,
                metadata_matches,
            });
        }
        let identity = parse_batch_name(name)?;
        let receipt = UploadReceipt {
            telemetry_pool_id: self.config.telemetry_pool_id.clone(),
            signal_kind: identity.signal,
            encoding: "otlp-protobuf-gzip".to_owned(),
            object_key: key.clone(),
            stored_bytes: byte_count,
            stored_sha256_hex: sha256.clone(),
            sample_started_at_ms: identity.start_unix_nano / 1_000_000,
            sample_ended_at_ms: identity.end_unix_nano / 1_000_000,
            sequence_start: identity.start_unix_nano / 1_000_000,
            sequence_end: identity.end_unix_nano / 1_000_000,
            uploaded_at_ms: Utc::now().timestamp_millis(),
        };
        persist_receipt(
            &self.config.receipt_directory,
            &receipt,
            self.config.maximum_receipt_files,
        )?;
        fs::remove_file(path)?;
        if let Some(parent) = path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(RelayResult {
            object_key: key,
            bytes: byte_count,
            sha256,
        })
    }
}

#[derive(Debug)]
struct BatchName {
    signal: String,
    start_unix_nano: u64,
    end_unix_nano: u64,
}

/// Metadata-only receipt durably retained after successful R2 verification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UploadReceipt {
    /// Registered regional telemetry pool.
    pub telemetry_pool_id: String,
    /// OTLP signal kind.
    pub signal_kind: String,
    /// Stored OTLP envelope encoding.
    pub encoding: String,
    /// Immutable R2 object key.
    pub object_key: String,
    /// Exact compressed byte length.
    pub stored_bytes: u64,
    /// SHA-256 of the stored compressed body.
    pub stored_sha256_hex: String,
    /// First sample time in Unix milliseconds.
    pub sample_started_at_ms: u64,
    /// Last sample time in Unix milliseconds.
    pub sample_ended_at_ms: u64,
    /// First source position for gap detection.
    pub sequence_start: u64,
    /// Last source position for gap detection.
    pub sequence_end: u64,
    /// Successful R2 verification time in Unix milliseconds.
    pub uploaded_at_ms: i64,
}

fn parse_batch_name(name: &str) -> Result<BatchName, Error> {
    let stem = name
        .strip_suffix(".otlp.pb.gz.sealed")
        .ok_or(Error::InvalidFileName)?;
    let mut fields = stem.rsplitn(5, '-');
    let _sha256 = fields.next().ok_or(Error::InvalidFileName)?;
    let end_unix_nano = fields
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or(Error::InvalidFileName)?;
    let start_unix_nano = fields
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or(Error::InvalidFileName)?;
    let signal = fields
        .next()
        .filter(|value| matches!(*value, "metrics" | "logs"))
        .ok_or(Error::InvalidFileName)?
        .to_owned();
    let _host = fields
        .next()
        .filter(|value| !value.is_empty())
        .ok_or(Error::InvalidFileName)?;
    Ok(BatchName {
        signal,
        start_unix_nano,
        end_unix_nano,
    })
}

fn persist_receipt(
    directory: &Path,
    receipt: &UploadReceipt,
    maximum_files: usize,
) -> Result<(), Error> {
    let body = serde_json::to_vec(receipt)?;
    let identity = hex::encode(Sha256::digest(&body));
    let final_path = directory.join(format!("{identity}.receipt.json"));
    if final_path.exists() {
        if fs::read(&final_path)? == body {
            return Ok(());
        }
        return Err(Error::LocalReceiptConflict);
    }
    if fs::read_dir(directory)?.count() >= maximum_files {
        return Err(Error::ReceiptOutboxFull);
    }
    let partial = directory.join(format!(".{identity}.partial"));
    fs::write(&partial, &body)?;
    fs::File::open(&partial)?.sync_all()?;
    fs::rename(partial, final_path)?;
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

pub(crate) fn object_url(endpoint: &Url, bucket: &str, key: &str) -> Result<Url, Error> {
    let mut url = endpoint.clone();
    let mut segments = url
        .path_segments_mut()
        .map_err(|()| Error::InvalidEndpoint)?;
    segments.pop_if_empty().push(bucket);
    for segment in key.split('/') {
        segments.push(segment);
    }
    drop(segments);
    Ok(url)
}

pub(crate) fn signed_request(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    additional_headers: &[(String, String)],
    payload_hash: String,
) -> Result<reqwest::RequestBuilder, Error> {
    let now = Utc::now();
    let date = now.format("%Y%m%d").to_string();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let host = url.host_str().ok_or(Error::InvalidEndpoint)?;
    let mut signed = vec![
        ("host".to_owned(), host.to_owned()),
        ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ];
    if let Some(token) = &credentials.session_token {
        signed.push(("x-amz-security-token".to_owned(), token.clone()));
    }
    signed.extend(additional_headers.iter().cloned());
    signed.sort_by(|left, right| left.0.cmp(&right.0));
    let signed_headers = signed
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_headers = signed
        .iter()
        .fold(String::new(), |mut output, (name, value)| {
            let _ = writeln!(
                output,
                "{name}:{}",
                value.split_whitespace().collect::<Vec<_>>().join(" ")
            );
            output
        });
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        url.path(),
        canonical_query(&url),
        canonical_headers,
        signed_headers,
        payload_hash
    );
    let scope = format!("{date}/auto/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let k_date = hmac(
        format!("AWS4{}", credentials.secret_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac(&k_date, b"auto");
    let k_service = hmac(&k_region, b"s3");
    let signature = hex::encode(hmac(
        &hmac(&k_service, b"aws4_request"),
        string_to_sign.as_bytes(),
    ));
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
    for (name, value) in additional_headers {
        builder = builder.header(name, value);
    }
    Ok(builder)
}

fn canonical_query(url: &Url) -> String {
    let mut pairs = url
        .query()
        .unwrap_or_default()
        .split('&')
        .collect::<Vec<_>>();
    pairs.sort_unstable();
    pairs.join("&")
}

fn hmac(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts arbitrary key lengths");
    mac.update(value);
    mac.finalize().into_bytes().to_vec()
}

/// Relay failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Configuration is unsafe or unbounded.
    #[error("invalid relay configuration")]
    InvalidConfig,
    /// A credential variable is missing.
    #[error("missing credential {0}")]
    MissingCredential(&'static str),
    /// Endpoint is not a hierarchical URL with a host.
    #[error("invalid S3 endpoint")]
    InvalidEndpoint,
    /// Local file name is unsafe or not sealed telemetry.
    #[error("invalid sealed telemetry file name")]
    InvalidFileName,
    /// Local content does not match its content-addressed name.
    #[error("local telemetry hash does not match its name")]
    LocalIntegrity,
    /// Existing receipt differs from its content-addressed identity.
    #[error("local telemetry receipt conflict")]
    LocalReceiptConflict,
    /// Receipt metadata outbox reached its configured bound.
    #[error("telemetry receipt outbox is full")]
    ReceiptOutboxFull,
    /// Platform length cannot fit the object contract.
    #[error("object length overflows u64")]
    LengthOverflow,
    /// Sealed telemetry exceeds the active driver generation's hard limit.
    #[error("sealed telemetry exceeds the active R2 driver object limit")]
    ObjectTooLarge,
    /// Remote request returned a failure status.
    #[error("remote object request returned {0}")]
    RemoteStatus(StatusCode),
    /// HEAD metadata did not match the uploaded object.
    #[error(
        "remote object metadata verification failed: status={status}, expected_bytes={expected_bytes}, actual_bytes={actual_bytes:?}, metadata_matches={metadata_matches}"
    )]
    RemoteIntegrity {
        /// HEAD status.
        status: StatusCode,
        /// Uploaded byte count.
        expected_bytes: u64,
        /// HEAD content length.
        actual_bytes: Option<u64>,
        /// Whether SHA-256 metadata matched.
        metadata_matches: bool,
    },
    /// Local I/O failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// HTTP transport failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// Receipt JSON serialization failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_paths_encode_each_segment() {
        let url = object_url(
            &Url::parse("https://account.example").unwrap(),
            "bucket",
            "prefix/a b",
        )
        .unwrap();
        assert_eq!(url.as_str(), "https://account.example/bucket/prefix/a%20b");
    }

    #[test]
    fn signer_accepts_minimal_credentials() {
        let client = Client::new();
        let request = signed_request(
            &client,
            &Credentials::test(),
            Method::GET,
            Url::parse("https://account.example/bucket/key").unwrap(),
            &[],
            hex::encode(Sha256::digest([])),
        );
        assert!(request.is_ok());
    }

    #[test]
    fn parses_batch_identity_and_persists_receipt_idempotently() {
        let identity = parse_batch_name(
            "host-a-metrics-1000000-2000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.otlp.pb.gz.sealed",
        )
        .unwrap();
        assert_eq!(identity.signal, "metrics");
        assert_eq!(identity.start_unix_nano, 1_000_000);
        let directory = tempfile::tempdir().unwrap();
        let receipt = UploadReceipt {
            telemetry_pool_id: "tokyo".to_owned(),
            signal_kind: "metrics".to_owned(),
            encoding: "otlp-protobuf-gzip".to_owned(),
            object_key: "otlp/v1/object".to_owned(),
            stored_bytes: 10,
            stored_sha256_hex: "ab".repeat(32),
            sample_started_at_ms: 1,
            sample_ended_at_ms: 2,
            sequence_start: 1_000_000,
            sequence_end: 2_000_000,
            uploaded_at_ms: 3,
        };
        persist_receipt(directory.path(), &receipt, 1).unwrap();
        persist_receipt(directory.path(), &receipt, 1).unwrap();
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
