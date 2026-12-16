//! Token-free Aliyun Drive Open API v1 models and create-only protocol checks.
//!
//! Shared native and Worker callers own authentication, HTTP transport,
//! journals, retry scheduling, caches and authorization of exact locations.

#![forbid(unsafe_code)]

mod identity;
mod model;
pub use identity::*;
pub use model::*;

use std::{fmt, time::Duration};
use thiserror::Error;
use url::Url;

/// Official Aliyun Open API origin (not an OAuth issuer or OSS data URL).
pub const API_ORIGIN: &str = "https://openapi.alipan.com";
/// Discovery endpoint.
pub const DRIVE_INFO_PATH: &str = "/adrive/v1.0/user/getDriveInfo";
/// Read-only exact folder listing.
pub const LIST_PATH: &str = "/adrive/v1.0/openFile/list";
/// Create-only openFile request.
pub const CREATE_PATH: &str = "/adrive/v1.0/openFile/create";
/// Multipart completion.
pub const COMPLETE_PATH: &str = "/adrive/v1.0/openFile/complete";
/// Refresh one or more part PUT URLs.
pub const UPLOAD_URL_PATH: &str = "/adrive/v1.0/openFile/getUploadUrl";
/// Exact metadata GET (HTTP POST to the Open API).
pub const GET_PATH: &str = "/adrive/v1.0/openFile/get";
/// Mint a temporary OSS read URL.
pub const DOWNLOAD_URL_PATH: &str = "/adrive/v1.0/openFile/getDownloadUrl";
/// Proven production upload host suffix.
pub const UPLOAD_HOST_SUFFIX: &str = "aliyundrive.net";
/// Proven production download host suffix.
pub const DOWNLOAD_HOST_SUFFIX: &str = "aliyundrive.cloud";
/// Provider multipart part ceiling.
pub const MAX_PARTS: u32 = 10_000;

/// Protocol failures with no bearer or provider exception details.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AliyunError {
    /// Malformed or disallowed API origin.
    #[error("invalid Aliyun Open API origin")]
    Origin,
    /// Wrong scheme, userinfo, or host for the data operation.
    #[error("invalid or disallowed Aliyun data URL")]
    DataUrl,
    /// Oversized or malformed provider JSON.
    #[error("invalid Aliyun create response body")]
    Response,
    /// Missing or malformed identity.
    #[error("invalid Aliyun file or upload identity")]
    Identity,
    /// Invalid sequential part geometry.
    #[error("invalid Aliyun part sequence or byte length")]
    Part,
    /// Rapid upload is forbidden.
    #[error("Aliyun rapid upload is forbidden")]
    RapidUpload,
    /// More than one listed candidate has the exact requested name.
    #[error("duplicate Aliyun listing name")]
    DuplicateName,
    /// File is outside the pinned active scope.
    #[error("Aliyun file scope mismatch")]
    Scope,
    /// Provider metadata does not match the pinned observation.
    #[error("Aliyun metadata drift")]
    Drift,
    /// Full SHA-256 readback differs from intended bytes.
    #[error("Aliyun readback SHA-256 mismatch")]
    Sha256,
    /// Full SHA-1 readback differs from provider identity.
    #[error("Aliyun readback SHA-1 mismatch")]
    Sha1,
}
type Result<T> = std::result::Result<T, AliyunError>;

fn loopback(url: &Url, allow: bool) -> bool {
    allow
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
}

/// Validate the exact production Open API origin; HTTP loopback is test-only.
/// # Errors
/// Nonofficial origin, path/query/fragment/userinfo or unsupported scheme.
pub fn validate_aliyun_api_origin(raw: &str, allow_loopback: bool) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| AliyunError::Origin)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || (!loopback(&url, allow_loopback) && url.origin().ascii_serialization() != API_ORIGIN)
        || raw.contains(['\\', '@'])
    {
        return Err(AliyunError::Origin);
    }
    let origin = url.origin().ascii_serialization();
    if raw != origin && raw != format!("{origin}/") {
        return Err(AliyunError::Origin);
    }
    Ok(url)
}

fn data_url(raw: &str, suffix: &str, allow_loopback: bool) -> Result<Url> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) || raw.contains('\\') {
        return Err(AliyunError::DataUrl);
    }
    let url = Url::parse(raw).map_err(|_| AliyunError::DataUrl)?;
    if raw.split_once("://").is_some_and(|(_, authority)| {
        authority
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|s| s.contains('@'))
    }) || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(AliyunError::DataUrl);
    }
    if loopback(&url, allow_loopback) {
        return Ok(url);
    }
    let host = url.host_str().ok_or(AliyunError::DataUrl)?;
    if url.scheme() != "https"
        || url.port().is_some()
        || host
            .strip_suffix(&format!(".{suffix}"))
            .is_none_or(str::is_empty)
    {
        return Err(AliyunError::DataUrl);
    }
    Ok(url)
}

/// Validated part PUT capability, never a general OSS/download URL.
#[derive(Clone, PartialEq, Eq)]
pub struct AliyunUploadPartUrl(Url);
impl fmt::Debug for AliyunUploadPartUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AliyunUploadPartUrl([REDACTED])")
    }
}
impl AliyunUploadPartUrl {
    /// Only a canary-proven upload host (or explicit loopback test) is allowed.
    /// # Errors
    /// Invalid scheme, credentials, host, fragment or URL.
    pub fn parse(raw: &str, allow_loopback: bool) -> Result<Self> {
        data_url(raw, UPLOAD_HOST_SUFFIX, allow_loopback).map(Self)
    }
    /// Borrow the validated capability for one authorized HTTP request.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
    /// Consume into the caller's HTTP URL type.
    #[must_use]
    pub fn into_url(self) -> Url {
        self.0
    }
}

/// Validated read-only OSS download capability.
#[derive(Clone, PartialEq, Eq)]
pub struct AliyunDownloadUrl(Url);
impl fmt::Debug for AliyunDownloadUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AliyunDownloadUrl([REDACTED])")
    }
}
impl AliyunDownloadUrl {
    /// Only a canary-proven download host (or explicit loopback test) is allowed.
    /// # Errors
    /// Invalid scheme, credentials, host, fragment or URL.
    pub fn parse(raw: &str, allow_loopback: bool) -> Result<Self> {
        data_url(raw, DOWNLOAD_HOST_SUFFIX, allow_loopback).map(Self)
    }
    /// Borrow the validated capability for one authorized read.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
    /// Consume into the caller's HTTP URL type.
    #[must_use]
    pub fn into_url(self) -> Url {
        self.0
    }
}

/// Capability allowlist; optional trash GC is a caller-owned lifecycle decision.
/// Permanent openFile/delete is never allowed.
/// # Errors
/// Unsupported endpoint or disabled trash operation.
pub fn validate_aliyun_endpoint_allowed(
    endpoint_path: &str,
    trash_gc_enabled: bool,
) -> std::result::Result<(), &'static str> {
    let path = endpoint_path.trim_start_matches('/');
    match path {
        "adrive/v1.0/user/getDriveInfo"
        | "adrive/v1.0/openFile/list"
        | "adrive/v1.0/openFile/get"
        | "adrive/v1.0/openFile/create"
        | "adrive/v1.0/openFile/complete"
        | "adrive/v1.0/openFile/getUploadUrl"
        | "adrive/v1.0/openFile/getDownloadUrl" => Ok(()),
        "adrive/v1.0/openFile/recyclebin/trash" if trash_gc_enabled => Ok(()),
        "adrive/v1.0/openFile/recyclebin/trash" => {
            Err("Aliyun recyclebin/trash is disabled until G2-G5 trash GC is enabled")
        }
        _ => Err("Aliyun endpoint forbidden by G5 capability isolation (permanent delete blocked)"),
    }
}

/// Validate a bounded, nonempty opaque provider identity.
/// # Errors
/// Empty, excessively long, control characters or embedded URL.
pub fn validate_provider_id(value: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.len() > 512
        || value.contains("://")
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return Err(AliyunError::Identity);
    }
    Ok(())
}

/// How to interpret create-time part URLs. Some native clients always mint
/// fresh URLs immediately before PUT rather than relying on create-time ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreatePartUrls {
    /// Validate every provider-issued part URL.
    Required,
    /// Validate sequential part numbers but ignore unused URLs.
    Ignored,
}

/// One classified create-time part; URL is absent only under Ignored policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedPart {
    /// Sequential part number.
    pub part_number: u32,
    /// Typed upload capability, redacted in Debug.
    pub upload_url: Option<AliyunUploadPartUrl>,
}

/// Distinguishes a genuinely new session from an existing finalized object.
/// The parser never returns `RapidUpload` successfully.
#[derive(Clone, PartialEq, Eq)]
pub enum AliyunCreateOutcome {
    /// A new session with exact part inventory.
    NewSession {
        /// Exact provider file identifier.
        file_id: String,
        /// Provider multipart upload capability; never log it.
        upload_id: String,
        /// Exact numbered part inventory.
        part_info_list: Vec<CreatedPart>,
    },
    /// A finalized candidate; only a caller's exact re-resolution may adopt it.
    ExistingFinalized {
        /// Exact candidate ID requiring independent re-resolution.
        file_id: String,
    },
    /// Forbidden rapid upload (classification returns an error for this case).
    RapidUpload,
}
impl fmt::Debug for AliyunCreateOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NewSession { .. } => "AliyunCreateOutcome::NewSession([REDACTED])",
            Self::ExistingFinalized { .. } => "AliyunCreateOutcome::ExistingFinalized([REDACTED])",
            Self::RapidUpload => "AliyunCreateOutcome::RapidUpload",
        })
    }
}

/// Classify a bounded decoded create response. Always reject rapid upload or
/// missing identity; under Required, validate every exact part capability.
/// # Errors
/// Invalid identity, rapid upload, part count/order or unsafe URL.
pub fn classify_create_response(
    response: &CreateFileResponse,
    total_parts: u32,
    policy: CreatePartUrls,
    allow_loopback: bool,
) -> Result<AliyunCreateOutcome> {
    if response.rapid_upload {
        return Err(AliyunError::RapidUpload);
    }
    validate_provider_id(&response.file_id)?;
    if response.exist {
        return Ok(AliyunCreateOutcome::ExistingFinalized {
            file_id: response.file_id.clone(),
        });
    }
    validate_provider_id(&response.upload_id)?;
    if !(1..=MAX_PARTS).contains(&total_parts)
        || response.part_info_list.len() != total_parts as usize
    {
        return Err(AliyunError::Part);
    }
    let mut part_info_list = Vec::with_capacity(response.part_info_list.len());
    for (index, part) in response.part_info_list.iter().enumerate() {
        if usize::try_from(part.part_number).ok() != Some(index + 1) {
            return Err(AliyunError::Part);
        }
        let upload_url = match policy {
            CreatePartUrls::Required => Some(AliyunUploadPartUrl::parse(
                &part.upload_url,
                allow_loopback,
            )?),
            CreatePartUrls::Ignored => None,
        };
        part_info_list.push(CreatedPart {
            part_number: part.part_number,
            upload_url,
        });
    }
    Ok(AliyunCreateOutcome::NewSession {
        file_id: response.file_id.clone(),
        upload_id: response.upload_id.clone(),
        part_info_list,
    })
}

/// Parse and classify an exact bounded provider create response. HTTP callers
/// must bound their body before buffering it as well.
/// # Errors
/// Oversized/malformed JSON, invalid session/parts/URLs or forbidden rapid upload.
pub fn parse_create_response(
    body: &[u8],
    max_response_bytes: usize,
    total_parts: u32,
    policy: CreatePartUrls,
    allow_loopback: bool,
) -> Result<AliyunCreateOutcome> {
    if body.len() > max_response_bytes {
        return Err(AliyunError::Response);
    }
    let response: CreateFileResponse =
        serde_json::from_slice(body).map_err(|_| AliyunError::Response)?;
    classify_create_response(&response, total_parts, policy, allow_loopback)
}

/// Verify a getUploadUrl response is scoped to the requested file/session.
/// When actual PUT requires a URL, use `upload_part_url` below.
/// # Errors
/// Any mismatching provider identity.
pub fn validate_upload_url_binding(
    response: &GetUploadUrlResponse,
    file_id: &str,
    upload_id: &str,
) -> Result<()> {
    if (!response.file_id.is_empty() && response.file_id != file_id)
        || (!response.upload_id.is_empty() && response.upload_id != upload_id)
    {
        return Err(AliyunError::Identity);
    }
    Ok(())
}

/// Validate one exact requested part from a getUploadUrl response.
/// # Errors
/// Missing/additional/wrong part or unsafe capability.
pub fn upload_part_url(
    response: &GetUploadUrlResponse,
    part_number: u32,
    allow_loopback: bool,
) -> Result<AliyunUploadPartUrl> {
    let [part] = response.part_info_list.as_slice() else {
        return Err(AliyunError::Part);
    };
    if part.part_number != part_number {
        return Err(AliyunError::Part);
    }
    AliyunUploadPartUrl::parse(&part.upload_url, allow_loopback)
}

/// A complete exact-name scan accumulator, across listing pages. Duplicate
/// siblings are ambiguous; callers must consume every page before using it.
#[derive(Default)]
pub struct ExactNameCandidate(Option<FileRecord>);
impl ExactNameCandidate {
    /// Consume one page, retaining at most one exact matching name.
    /// # Errors
    /// Duplicate exact physical name, including across pages.
    pub fn push_page(&mut self, name: &str, items: Vec<FileRecord>) -> Result<()> {
        for item in items {
            if item.effective_name() == name {
                if self.0.is_some() {
                    return Err(AliyunError::DuplicateName);
                }
                self.0 = Some(item);
            }
        }
        Ok(())
    }

    /// Return the unique candidate after the caller has consumed all pages.
    #[must_use]
    pub fn finish(self) -> Option<FileRecord> {
        self.0
    }
}

/// Classification applies only to idempotent OSS reads/ranges, never creates,
/// completes or other mutations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliyunReadErrorClassifier {
    /// Provider concurrency/download throttle. Drop the connection and wait
    /// across the 60-second distinct-file window before any caller retry.
    RateLimited {
        /// Whether the caller should close the read connection.
        connection_close: bool,
        /// Minimum cross-window delay before an idempotent retry.
        retry_delay: Duration,
    },
    /// All other HTTP 403s remain an authentication rejection.
    AuthRejected,
    /// No special OSS classification; caller applies normal read policy.
    Other,
}

impl AliyunReadErrorClassifier {
    /// Classify a bounded provider error body for an idempotent read only.
    #[must_use]
    pub fn classify(status: u16, body: &[u8]) -> Self {
        let body = String::from_utf8_lossy(body);
        if status == 429
            || status == 403
                && (body.contains("ExceedMaxConcurrency")
                    || body.contains("RequestDeniedByCallback"))
        {
            Self::RateLimited {
                connection_close: true,
                retry_delay: Duration::from_secs(65),
            }
        } else if status == 403 {
            Self::AuthRejected
        } else {
            Self::Other
        }
    }
    /// OSS idempotent reads should not retain pooled connections across the
    /// distinct-file concurrency window.
    pub const CONNECTION_HEADER: &'static str = "close";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_typed_capabilities_and_request_models() {
        let url = AliyunUploadPartUrl::parse(
            "https://cn.aliyundrive.net/part?signature=opaque-test",
            false,
        )
        .unwrap();
        let request = GetUploadUrlRequest {
            drive_id: "drive-1",
            file_id: "file-1",
            upload_id: "opaque-test",
            part_info_list: vec![PartRequest { part_number: 1 }],
        };
        for debug in [format!("{url:?}"), format!("{request:?}")] {
            assert!(debug.contains("REDACTED"));
            assert!(!debug.contains("opaque-test"));
        }
    }
}
