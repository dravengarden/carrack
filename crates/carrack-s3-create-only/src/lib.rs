//! Closed create-only S3 query/header signing and bounded XML parsing.
//!
//! Adapted from Carrack revision `fa2f1b06`:
//! - `apps/control-worker/src/r2_presigned_staging.rs` (`SigV4` presigning).
//! - `crates/carrack-cf-data-plane/src/s3_create_only.rs` (conditional multipart).
//!
//! Native R2 binding multipart completion cannot enforce `If-None-Match: *`.
//! Every object creation/completion here signs that condition. Only the
//! incomplete-upload subresource can be aborted; no object deletion or generic
//! method/query signer is exposed. These are request-start expiries, not
//! proof that an in-flight request has terminated. Use manual HTTP redirects.

#![forbid(unsafe_code)]

use std::fmt;
use std::fmt::Write as _;

use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use url::Url;

const MIB: u64 = 1024 * 1024;
mod checksum;
mod xml;
pub use checksum::{
    decode_checksum_md5_b64, decode_checksum_sha256_b64, encode_checksum_md5_b64,
    encode_s3_checksum_sha256_b64,
};
pub use xml::*;

/// Default Pika request-start lifetime ceiling.
pub const MAX_PRESIGN_TTL_SECONDS: u64 = 600;
/// Protocol request-start ceiling, never exceeded by configured bounds.
pub const MAX_PROTOCOL_PRESIGN_TTL_SECONDS: u64 = 86_400;
/// Maximum single PUT or multipart part size.
pub const MAX_PROTOCOL_PUT_BYTES: u64 = 5 * 1024 * MIB;
/// Maximum S3 multipart object size.
pub const MAX_PROTOCOL_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * MIB;
/// Default single PUT/part size ceiling.
pub const MAX_SINGLE_PUT_BYTES: u64 = 64 * MIB;
/// Default conservative object byte ceiling.
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 128 * MIB;
/// Compatibility name for the default object ceiling.
pub const MAX_OBJECT_BYTES: u64 = DEFAULT_MAX_OBJECT_BYTES;
/// Default multipart part size.
pub const DEFAULT_MULTIPART_PART_BYTES: u64 = 32 * MIB;
/// Compiled-in maximum part number.
pub const MAX_MULTIPART_PART_NUMBER: u16 = 10_000;
/// Maximum entries per inventory page.
pub const MAX_LIST_KEYS: u16 = 1_000;
/// Bound on a buffered `ListObjectsV2` page. Callers must bound the HTTP body
/// *before* buffering it as well as passing it through the parser.
pub const MAX_LIST_XML_BYTES: usize = 4 * 1024 * 1024;
/// Maximum buffered non-list XML result size.
pub const MAX_RESULT_XML_BYTES: usize = 64 * 1024;

const MIN_NONFINAL_PART_BYTES: u64 = 5 * MIB;
const MAX_UPLOAD_ID_BYTES: usize = 2_048;
const MAX_CURSOR_BYTES: usize = 4_096;
const R2_REGION: &str = "auto";

/// Closed protocol failures with secret-free diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum S3Error {
    /// Invalid https r2 s3 origin.
    #[error("invalid HTTPS R2 S3 origin")]
    Endpoint,
    /// Invalid or relaxed s3 protocol bounds.
    #[error("invalid or relaxed S3 protocol bounds")]
    Bounds,
    /// Invalid s3 conditional create policy.
    #[error("invalid S3 conditional create policy")]
    ConditionalCreate,
    /// Invalid s3 payload checksum.
    #[error("invalid S3 payload checksum")]
    Checksum,
    /// Invalid r2 bucket.
    #[error("invalid R2 bucket")]
    Bucket,
    /// Invalid r2 signing credentials.
    #[error("invalid R2 signing credentials")]
    Credentials,
    /// Invalid r2 object key or prefix.
    #[error("invalid R2 object key or prefix")]
    Key,
    /// Invalid presigned request lifetime.
    #[error("invalid presigned request lifetime")]
    Lifetime,
    /// Invalid upload content length.
    #[error("invalid upload content length")]
    Length,
    /// Invalid multipart part or dimensions.
    #[error("invalid multipart part or dimensions")]
    Part,
    /// Invalid content-md5.
    #[error("invalid Content-MD5")]
    Md5,
    /// Invalid multipart upload id or bucket binding.
    #[error("invalid multipart upload ID or bucket binding")]
    UploadId,
    /// Invalid multipart completion manifest.
    #[error("invalid multipart completion manifest")]
    Manifest,
    /// Invalid etag.
    #[error("invalid ETag")]
    Etag,
    /// Invalid bounded byte range.
    #[error("invalid bounded byte range")]
    Range,
    /// Invalid s3 continuation token or page size.
    #[error("invalid S3 continuation token or page size")]
    Pagination,
    /// S3 xml response too large.
    #[error("S3 XML response too large")]
    ResponseTooLarge,
    /// Invalid or unexpected s3 xml response.
    #[error("invalid or unexpected S3 XML response")]
    Xml,
    /// Invalid or inconsistent listobjectsv2 page.
    #[error("invalid or inconsistent ListObjectsV2 page")]
    ListPage,
}

type Result<T> = std::result::Result<T, S3Error>;

/// A whole-second UTC signing instant and bounded request-start lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresignTime {
    issued_at_secs: u64,
    ttl_seconds: u64,
}

impl PresignTime {
    /// Construct a request-start expiry under the default lifetime ceiling.
    ///
    /// # Errors
    /// Invalid timestamp or request-start lifetime.
    pub fn new(issued_at_secs: u64, ttl_seconds: u64) -> Result<Self> {
        Self::with_bounds(issued_at_secs, ttl_seconds, S3Bounds::default())
    }

    /// Construct a request-start expiry within explicit tightened protocol bounds.
    ///
    /// # Errors
    /// Invalid timestamp or request-start lifetime.
    pub fn with_bounds(issued_at_secs: u64, ttl_seconds: u64, bounds: S3Bounds) -> Result<Self> {
        let end = issued_at_secs
            .checked_add(ttl_seconds)
            .ok_or(S3Error::Lifetime)?;
        if !(1..=bounds.max_presign_ttl_seconds).contains(&ttl_seconds) {
            return Err(S3Error::Lifetime);
        }
        // Check both date conversion and the representable expiry.
        amz_timestamps(issued_at_secs)?;
        amz_timestamps(end)?;
        Ok(Self {
            issued_at_secs,
            ttl_seconds,
        })
    }

    /// The last request-start instant in Unix milliseconds.
    #[must_use]
    pub fn expires_at_ms(self) -> u64 {
        (self.issued_at_secs + self.ttl_seconds) * 1_000
    }
}

/// A capability for exactly one signed HTTP operation. Send all required
/// headers verbatim; HTTP clients supply Host from the URL. Never follow a
/// redirect or log the URL.
#[derive(Clone, PartialEq, Eq)]
pub struct PresignedS3Request {
    /// Fixed HTTP operation verb.
    pub method: &'static str,
    /// Sensitive request or signed data URL; never log it.
    pub url: String,
    /// Signed headers the caller must transmit verbatim.
    pub required_headers: Vec<(String, String)>,
    /// Whole-second request-start expiry in Unix milliseconds.
    pub expires_at_ms: u64,
}

impl fmt::Debug for PresignedS3Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresignedS3Request")
            .field("method", &self.method)
            .field("url", &"[REDACTED]")
            .field("required_headers", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// A finite inclusive HTTP Range, constructed from an offset and a positive
/// length. No suffix, open-ended or multiple-range requests are supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    start: u64,
    end: u64,
}

impl ByteRange {
    /// Construct a finite inclusive range under the default object ceiling.
    ///
    /// # Errors
    /// Zero, overflowing or oversized byte range.
    pub fn new(start: u64, length: u64) -> Result<Self> {
        Self::with_bounds(start, length, S3Bounds::default())
    }

    /// Construct a range constrained by the caller's object ceiling.
    ///
    /// # Errors
    /// Zero, overflowing or oversized byte range.
    pub fn with_bounds(start: u64, length: u64, bounds: S3Bounds) -> Result<Self> {
        if !(1..=bounds.max_object_bytes).contains(&length) {
            return Err(S3Error::Range);
        }
        let end = start.checked_add(length - 1).ok_or(S3Error::Range)?;
        Ok(Self { start, end })
    }

    /// Format this exact range as an HTTP Range header value.
    #[must_use]
    pub fn header_value(self) -> String {
        format!("bytes={}-{}", self.start, self.end)
    }
}

/// Provider session identity for an *incomplete* multipart upload. Reconstruct
/// only from a successful init or a reconciled incomplete-session inventory.
/// This value does not track provider state; callers must confirm the session
/// is still incomplete before executing an abort.
#[derive(Clone, PartialEq, Eq)]
pub struct IncompleteMultipartUpload {
    bucket: String,
    key: String,
    upload_id: String,
}

impl IncompleteMultipartUpload {
    /// Reconstruct a previously initiated, still-incomplete upload.
    ///
    /// # Errors
    /// Invalid bucket, key or upload identity.
    pub fn new(bucket: &str, key: &str, upload_id: &str) -> Result<Self> {
        validate_bucket(bucket)?;
        validate_key(key)?;
        validate_upload_id(upload_id)?;
        Ok(Self {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            upload_id: upload_id.to_owned(),
        })
    }

    /// Bucket bound to this unfinished multipart session.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Physical key bound to this unfinished multipart session.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Expose the opaque session ID only to the intended request builder.
    #[must_use]
    pub fn upload_id(&self) -> &str {
        &self.upload_id
    }
}

impl fmt::Debug for IncompleteMultipartUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncompleteMultipartUpload")
            .field("upload_id", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Exact multipart geometry. Non-final parts have equal lengths, at least
/// 5 MiB; the final part may be shorter. The measured default is 32 MiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartLayout {
    total_bytes: u64,
    part_bytes: u64,
    part_count: u16,
}

impl MultipartLayout {
    /// Plan exact multipart geometry with the default part size.
    ///
    /// # Errors
    /// Invalid total, part size or part count.
    pub fn new(total_bytes: u64) -> Result<Self> {
        Self::with_part_size(total_bytes, DEFAULT_MULTIPART_PART_BYTES)
    }

    /// Plan multipart geometry with an explicit bounded part size.
    ///
    /// # Errors
    /// Invalid total, part size or part count.
    pub fn with_part_size(total_bytes: u64, part_bytes: u64) -> Result<Self> {
        Self::with_bounds(total_bytes, part_bytes, S3Bounds::default())
    }

    /// Construct exact multipart geometry within caller-specific protocol ceilings.
    ///
    /// # Errors
    /// Invalid total, part size or part count.
    pub fn with_bounds(total_bytes: u64, part_bytes: u64, bounds: S3Bounds) -> Result<Self> {
        if !(1..=bounds.max_object_bytes).contains(&total_bytes)
            || !(MIN_NONFINAL_PART_BYTES..=bounds.max_part_bytes).contains(&part_bytes)
            || total_bytes.div_ceil(part_bytes) > u64::from(bounds.max_parts)
        {
            return Err(S3Error::Part);
        }
        Ok(Self {
            total_bytes,
            part_bytes,
            part_count: u16::try_from(total_bytes.div_ceil(part_bytes))
                .map_err(|_| S3Error::Part)?,
        })
    }

    /// Exact number of parts in the frozen geometry.
    #[must_use]
    pub const fn part_count(self) -> u16 {
        self.part_count
    }

    /// Exact length of the specified one-based part.
    ///
    /// # Errors
    /// The part number is outside the frozen geometry.
    pub fn part_length(self, part_number: u16) -> Result<u64> {
        if !(1..=self.part_count()).contains(&part_number) {
            return Err(S3Error::Part);
        }
        let offset = u64::from(part_number - 1) * self.part_bytes;
        Ok(self.part_bytes.min(self.total_bytes - offset))
    }
}

/// One acknowledged multipart part and its normalized `ETag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedPart {
    /// One-based ordered part number.
    pub number: u16,
    /// Provider entity tag.
    pub etag: String,
}

/// Completion is a conditional POST, with the exact serialized manifest to
/// send as its body. The manifest's length and content type are also signed.
/// The trusted executor must send this manifest, not arbitrary same-length XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartCompletion {
    /// Typed signed completion request.
    pub request: PresignedS3Request,
    /// Exact request body, when applicable.
    pub body: String,
}

/// Tighten-only limits. Construction is the only way to set non-default bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_field_names,
    reason = "the fields are explicit tightening-only maximum ceilings"
)]
pub struct S3Bounds {
    max_object_bytes: u64,
    max_part_bytes: u64,
    max_parts: u16,
    max_presign_ttl_seconds: u64,
}

impl Default for S3Bounds {
    fn default() -> Self {
        Self {
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_part_bytes: MAX_SINGLE_PUT_BYTES,
            max_parts: MAX_MULTIPART_PART_NUMBER,
            max_presign_ttl_seconds: MAX_PRESIGN_TTL_SECONDS,
        }
    }
}

impl S3Bounds {
    /// Compiled-in S3 ceilings; callers can only tighten these.
    #[must_use]
    pub const fn protocol_maximum() -> Self {
        Self {
            max_object_bytes: MAX_PROTOCOL_OBJECT_BYTES,
            max_part_bytes: MAX_PROTOCOL_PUT_BYTES,
            max_parts: MAX_MULTIPART_PART_NUMBER,
            max_presign_ttl_seconds: MAX_PROTOCOL_PRESIGN_TTL_SECONDS,
        }
    }

    /// Restrict object, single PUT/part, part count and request-start lifetime.
    ///
    /// # Errors
    /// A zero or above-protocol ceiling.
    pub fn new(
        max_object_bytes: u64,
        max_part_bytes: u64,
        max_parts: u16,
        max_presign_ttl_seconds: u64,
    ) -> Result<Self> {
        if !(1..=MAX_PROTOCOL_OBJECT_BYTES).contains(&max_object_bytes)
            || !(1..=MAX_PROTOCOL_PUT_BYTES).contains(&max_part_bytes)
            || !(1..=MAX_MULTIPART_PART_NUMBER).contains(&max_parts)
            || !(1..=MAX_PROTOCOL_PRESIGN_TTL_SECONDS).contains(&max_presign_ttl_seconds)
        {
            return Err(S3Error::Bounds);
        }
        Ok(Self {
            max_object_bytes,
            max_part_bytes,
            max_parts,
            max_presign_ttl_seconds,
        })
    }
}

/// Validated path-style S3 origin and `SigV4` signing region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3Endpoint {
    origin: String,
    host: String,
    region: String,
}

impl S3Endpoint {
    /// Validate the origin and a nonempty ASCII signing region; HTTP requires
    /// an explicit loopback test opt-in.
    ///
    /// # Errors
    /// Invalid endpoint origin or signing region.
    pub fn new(raw: &str, region: &str, allow_local_loopback_http: bool) -> Result<Self> {
        let origin = validate_s3_endpoint(raw, allow_local_loopback_http)?;
        if region.is_empty()
            || region.len() > 128
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(S3Error::Endpoint);
        }
        let parsed = Url::parse(&origin).map_err(|_| S3Error::Endpoint)?;
        let host = parsed.host_str().ok_or(S3Error::Endpoint)?;
        let host = parsed
            .port()
            .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
        Ok(Self {
            origin,
            host,
            region: region.to_owned(),
        })
    }

    /// Convenience for R2's auto region.
    ///
    /// # Errors
    /// Invalid endpoint origin.
    pub fn r2(raw: &str, allow_local_loopback_http: bool) -> Result<Self> {
        Self::new(raw, R2_REGION, allow_local_loopback_http)
    }
}

/// Validate an exact HTTPS origin (no userinfo, path, query or fragment).
/// Only explicit loopback tests can use HTTP.
///
/// # Errors
/// Malformed or non-HTTPS origin, except explicit HTTP loopback tests.
pub fn validate_s3_endpoint(raw: &str, allow_local_loopback_http: bool) -> Result<String> {
    let raw = raw.trim();
    let url = Url::parse(raw).map_err(|_| S3Error::Endpoint)?;
    let host = url.host_str().ok_or(S3Error::Endpoint)?;
    if (url.scheme() != "https"
        && !(allow_local_loopback_http
            && url.scheme() == "http"
            && matches!(host, "127.0.0.1" | "localhost" | "[::1]")))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || raw.contains(['\\', '@'])
    {
        return Err(S3Error::Endpoint);
    }
    let origin = url.origin().ascii_serialization();
    // Reject normalized dot segments, extra slashes, default-port aliases,
    // and other text which a client could interpret differently.
    if !raw.eq_ignore_ascii_case(&origin) && !raw.eq_ignore_ascii_case(&format!("{origin}/")) {
        return Err(S3Error::Endpoint);
    }
    Ok(origin)
}

/// Explicit multipart initiation policy. Query grants always require the
/// conditional header; trusted header-signed callers may defer to completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionalCreate {
    /// Sign the mandatory `If-None-Match` create condition at initiation.
    RequireIfNoneMatch,
    /// Defer the condition to completion for explicit trusted header signing only.
    DeferredToComplete,
}

/// Closed storage operations. No generic HTTP method, arbitrary query/headers,
/// or completed object deletion is expressible.
#[derive(Clone, PartialEq, Eq)]
pub enum S3Operation {
    /// Read object headers without creating or mutating it.
    HeadObject,
    /// Read one exact object without an `If-Match` precondition (for example
    /// content-addressed immutable objects verified by SHA-256 on readback).
    GetObject {
        /// Optional finite inclusive read range.
        range: Option<ByteRange>,
    },
    /// Read an exact object pinned to a strong `ETag`.
    GetObjectIfMatch {
        /// Provider entity tag.
        etag: String,
        /// Optional finite inclusive read range.
        range: Option<ByteRange>,
    },
    /// Read a bounded flat object inventory.
    ListObjectsV2 {
        /// Exact physical key prefix.
        prefix: String,
        /// Opaque cursor for the next list page.
        continuation_token: Option<String>,
        /// Maximum physical objects per page.
        max_keys: u16,
    },
    /// Read a bounded incomplete-upload inventory.
    ListMultipartUploads {
        /// Exact physical key prefix.
        prefix: String,
        /// Exact next-key marker.
        key_marker: Option<String>,
        /// Opaque upload marker for the next page.
        upload_id_marker: Option<String>,
        /// Maximum unfinished uploads per page.
        max_uploads: u16,
    },
    /// Create one new object with the required conditional header.
    PutObjectCreateOnly {
        /// Exact positive upload byte length.
        content_length: u64,
        /// Optional fixed-width SHA-256 checksum.
        checksum_sha256: Option<[u8; 32]>,
        /// Optional fixed-width MD5 transport checksum.
        content_md5: Option<[u8; 16]>,
    },
    /// Initiate an incomplete multipart session using an explicit policy.
    CreateMultipartUpload {
        /// Explicit initiation condition policy.
        conditional_create: ConditionalCreate,
    },
    /// Upload one exact part of an incomplete multipart session.
    UploadPart {
        /// Provider multipart upload capability; never log it.
        upload_id: String,
        /// One-based multipart part number.
        part_number: u16,
        /// Exact positive upload byte length.
        content_length: u64,
        /// Optional fixed-width SHA-256 checksum.
        checksum_sha256: Option<[u8; 32]>,
        /// Optional fixed-width MD5 transport checksum.
        content_md5: Option<[u8; 16]>,
    },
    /// Conditionally publish the ordered multipart object.
    CompleteMultipartUpload {
        /// Provider multipart upload capability; never log it.
        upload_id: String,
        /// Exact XML body SHA-256 for header signing; query grants may omit it.
        body_sha256: Option<[u8; 32]>,
    },
    /// Abort only an incomplete multipart session.
    AbortMultipartUpload {
        /// Provider multipart upload capability; never log it.
        upload_id: String,
    },
}

impl fmt::Debug for S3Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("S3Operation([REDACTED])")
    }
}

impl S3Operation {
    /// The exact HTTP verb fixed by the operation.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        match self {
            Self::HeadObject => "HEAD",
            Self::GetObject { .. }
            | Self::GetObjectIfMatch { .. }
            | Self::ListObjectsV2 { .. }
            | Self::ListMultipartUploads { .. } => "GET",
            Self::PutObjectCreateOnly { .. } | Self::UploadPart { .. } => "PUT",
            Self::CreateMultipartUpload { .. } | Self::CompleteMultipartUpload { .. } => "POST",
            Self::AbortMultipartUpload { .. } => "DELETE",
        }
    }
}

/// Ephemeral caller-supplied credentials. No refresh/persistence state.
#[derive(Clone)]
pub struct S3Credentials {
    endpoint: S3Endpoint,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
}

impl S3Credentials {
    /// Bind validated endpoint and credentials to a single path-style bucket.
    ///
    /// # Errors
    /// Invalid bucket or signing credentials.
    pub fn new(
        endpoint: S3Endpoint,
        bucket: &str,
        access_key_id: &str,
        secret_access_key: &str,
    ) -> Result<Self> {
        validate_bucket(bucket)?;
        validate_credentials(access_key_id, secret_access_key)?;
        Ok(Self {
            endpoint,
            bucket: bucket.to_owned(),
            access_key_id: access_key_id.to_owned(),
            secret_access_key: secret_access_key.to_owned(),
        })
    }
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("S3Credentials([REDACTED])")
    }
}

/// Header-signed request capability. Never log its URL or headers.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedS3Request {
    /// Sensitive request or signed data URL; never log it.
    pub url: String,
    /// Exact request headers, redacted in Debug.
    pub headers: Vec<(String, String)>,
}

impl fmt::Debug for SignedS3Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedS3Request([REDACTED])")
    }
}

fn validate_credentials(access_key_id: &str, secret_access_key: &str) -> Result<()> {
    if !valid_visible_ascii(access_key_id, 256)
        || access_key_id.contains('/')
        || !valid_visible_ascii(secret_access_key, 256)
    {
        return Err(S3Error::Credentials);
    }
    Ok(())
}

/// Validated query signer scoped to one path-style bucket.
pub struct R2Signer<'a> {
    endpoint: S3Endpoint,
    bucket: &'a str,
    access_key_id: &'a str,
    secret_access_key: &'a str,
    bounds: S3Bounds,
}

impl fmt::Debug for R2Signer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("R2Signer([REDACTED])")
    }
}

impl<'a> R2Signer<'a> {
    /// Pika's conservative R2 defaults; validates the R2 account origin.
    ///
    /// # Errors
    /// Invalid R2 account origin, bucket or signing credentials.
    pub fn new(
        endpoint: &str,
        bucket: &'a str,
        access_key_id: &'a str,
        secret_access_key: &'a str,
    ) -> Result<Self> {
        validate_endpoint(endpoint)?;
        Self::with_endpoint(
            S3Endpoint::r2(endpoint, false)?,
            bucket,
            access_key_id,
            secret_access_key,
            S3Bounds::default(),
        )
    }

    /// Construct a signer for a validated S3 endpoint and tightened bounds.
    ///
    /// # Errors
    /// Malformed bucket or signing credentials.
    pub fn with_endpoint(
        endpoint: S3Endpoint,
        bucket: &'a str,
        access_key_id: &'a str,
        secret_access_key: &'a str,
        bounds: S3Bounds,
    ) -> Result<Self> {
        validate_bucket(bucket)?;
        validate_credentials(access_key_id, secret_access_key)?;
        Ok(Self {
            endpoint,
            bucket,
            access_key_id,
            secret_access_key,
            bounds,
        })
    }

    /// Query-presign one typed S3 operation. The caller still owns authorization
    /// of the exact namespace and HTTP execution.
    ///
    /// # Errors
    /// Invalid operation parameters, target, bounds or lifetime.
    pub fn presign_operation(
        &self,
        key: &str,
        operation: &S3Operation,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        let request = operation_parts(operation, self.bounds, SigningStyle::Query)?;
        let uri = operation_uri(self.bucket, key, operation)?;
        let query: Vec<_> = request
            .query
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        self.sign(operation.method(), &uri, &query, request.headers, time)
    }

    /// Bind the exact length, SHA-256 checksum and create-only condition.
    ///
    /// # Errors
    /// Invalid key, length or request-start lifetime.
    pub fn presign_create_only_put(
        &self,
        key: &str,
        content_length: u64,
        sha256: &[u8; 32],
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        self.presign_operation(
            key,
            &S3Operation::PutObjectCreateOnly {
                content_length,
                checksum_sha256: Some(*sha256),
                content_md5: None,
            },
            time,
        )
    }

    /// Query-presign a conditional multipart initiation.
    ///
    /// # Errors
    /// Invalid key or request-start lifetime.
    pub fn presign_create_multipart_upload(
        &self,
        key: &str,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        self.presign_operation(
            key,
            &S3Operation::CreateMultipartUpload {
                conditional_create: ConditionalCreate::RequireIfNoneMatch,
            },
            time,
        )
    }

    /// Bind the recorded upload ID, part number, exact length and canonical
    /// base64 MD5 of the intended part bytes.
    ///
    /// # Errors
    /// Invalid session binding, layout, part number, checksum or lifetime.
    pub fn presign_upload_part(
        &self,
        upload: &IncompleteMultipartUpload,
        layout: MultipartLayout,
        part_number: u16,
        content_md5: &str,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        self.check_upload(upload)?;
        MultipartLayout::with_bounds(layout.total_bytes, layout.part_bytes, self.bounds)?;
        let length = layout.part_length(part_number)?;
        let content_md5 = decode_checksum_md5_b64(content_md5)?;
        self.presign_operation(
            upload.key(),
            &S3Operation::UploadPart {
                upload_id: upload.upload_id().to_owned(),
                part_number,
                content_length: length,
                checksum_sha256: None,
                content_md5: Some(content_md5),
            },
            time,
        )
    }

    /// Sign only a complete, ordered part inventory, with the create-only
    /// precondition. This request is for the trusted multipart executor.
    ///
    /// # Errors
    /// Invalid session, ordered completion manifest or lifetime.
    pub fn presign_complete_multipart_upload(
        &self,
        upload: &IncompleteMultipartUpload,
        layout: MultipartLayout,
        parts: &[CompletedPart],
        time: PresignTime,
    ) -> Result<MultipartCompletion> {
        self.check_upload(upload)?;
        MultipartLayout::with_bounds(layout.total_bytes, layout.part_bytes, self.bounds)?;
        let body = build_complete_multipart_xml(layout, parts)?;
        let request = self.sign_object(
            "POST",
            upload.key(),
            &[("uploadId", upload.upload_id())],
            vec![
                ("content-length", body.len().to_string()),
                ("content-type", "application/xml".to_owned()),
                ("if-none-match", "*".to_owned()),
            ],
            time,
        )?;
        Ok(MultipartCompletion { request, body })
    }

    /// Abort only the specified incomplete upload subresource. S3 cannot
    /// delete a completed object through this operation. The executor must
    /// reconcile uncertain completion before requesting an abort.
    ///
    /// # Errors
    /// Invalid session binding or request-start lifetime.
    pub fn presign_abort_multipart_upload(
        &self,
        upload: &IncompleteMultipartUpload,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        self.check_upload(upload)?;
        self.presign_operation(
            upload.key(),
            &S3Operation::AbortMultipartUpload {
                upload_id: upload.upload_id().to_owned(),
            },
            time,
        )
    }

    /// Read one exact key without an `If-Match` precondition, with an optional finite range.
    ///
    /// # Errors
    /// Invalid key, range or lifetime.
    pub fn presign_get(
        &self,
        key: &str,
        range: Option<ByteRange>,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        self.presign_operation(key, &S3Operation::GetObject { range }, time)
    }

    /// Read one exact key pinned to a strong `ETag`, with an optional finite range.
    ///
    /// # Errors
    /// Invalid key, strong `ETag`, range or lifetime.
    pub fn presign_get_if_match(
        &self,
        key: &str,
        etag: &str,
        range: Option<ByteRange>,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        self.presign_operation(
            key,
            &S3Operation::GetObjectIfMatch {
                etag: etag.to_owned(),
                range,
            },
            time,
        )
    }

    /// Read-only flat listing under an exact prefix, at most 1,000 keys per
    /// page. Feed the opaque continuation token from the previous parsed page
    /// back unchanged. Consumers must check the returned keys against the
    /// requested prefix and consume all pages before inferring absence.
    ///
    /// # Errors
    /// Invalid prefix, cursor, page size or lifetime.
    pub fn presign_list_objects_v2(
        &self,
        prefix: &str,
        continuation_token: Option<&str>,
        max_keys: u16,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        self.presign_operation(
            "",
            &S3Operation::ListObjectsV2 {
                prefix: prefix.to_owned(),
                continuation_token: continuation_token.map(str::to_owned),
                max_keys,
            },
            time,
        )
    }

    fn check_upload(&self, upload: &IncompleteMultipartUpload) -> Result<()> {
        if upload.bucket != self.bucket {
            return Err(S3Error::UploadId);
        }
        Ok(())
    }

    fn sign_object(
        &self,
        method: &'static str,
        key: &str,
        query: &[(&str, &str)],
        headers: Vec<(&str, String)>,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        validate_key(key)?;
        let uri = format!("/{}/{}", self.bucket, uri_encode(key, true));
        self.sign(method, &uri, query, headers, time)
    }

    // Private on purpose: no caller-specified method or headers enter the signer.
    fn sign(
        &self,
        method: &'static str,
        uri: &str,
        query: &[(&str, &str)],
        mut headers: Vec<(&str, String)>,
        time: PresignTime,
    ) -> Result<PresignedS3Request> {
        if time.ttl_seconds > self.bounds.max_presign_ttl_seconds {
            return Err(S3Error::Lifetime);
        }
        headers.sort_by_key(|(name, _)| *name);
        let (date, amz_date) = amz_timestamps(time.issued_at_secs)?;
        let scope = format!("{date}/{}/s3/aws4_request", self.endpoint.region);
        let mut canonical_headers = headers.clone();
        canonical_headers.push(("host", self.endpoint.host.clone()));
        canonical_headers.sort_by_key(|(name, _)| *name);

        let canonical = canonical_request(
            method,
            uri,
            query,
            &canonical_headers,
            &format!("{}/{scope}", self.access_key_id),
            &amz_date,
            time.ttl_seconds,
        );
        let signature = sigv4_signature(
            self.secret_access_key,
            &date,
            &amz_date,
            &self.endpoint.region,
            &canonical.request,
        );
        Ok(PresignedS3Request {
            method,
            url: format!(
                "{}{uri}?{}&X-Amz-Signature={signature}",
                self.endpoint.origin, canonical.query
            ),
            required_headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
            expires_at_ms: time.expires_at_ms(),
        })
    }
}

struct Canonical {
    query: String,
    request: String,
}

/// RFC 3986 encoding and strict byte-order canonical query/header sorting.
/// Private so generic test vectors cannot introduce an unrestricted signer.
fn canonical_request(
    method: &str,
    uri: &str,
    query: &[(&str, &str)],
    sorted_headers: &[(&str, String)],
    credential: &str,
    amz_date: &str,
    ttl_seconds: u64,
) -> Canonical {
    let signed_headers = sorted_headers
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical_headers = String::new();
    for (name, value) in sorted_headers {
        let _ = writeln!(canonical_headers, "{name}:{value}");
    }
    let ttl = ttl_seconds.to_string();
    let params = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", ttl.as_str()),
        ("X-Amz-SignedHeaders", signed_headers.as_str()),
    ];
    let mut encoded: Vec<_> = params
        .iter()
        .chain(query)
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    encoded.sort_unstable();
    let query = encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let request = format!(
        "{method}\n{uri}\n{query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
    );
    Canonical { query, request }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sigv4_signature(
    secret: &str,
    date: &str,
    amz_date: &str,
    region: &str,
    canonical_request: &str,
) -> String {
    let hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date}/{region}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hash}");
    let date_key = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let region_key = hmac_sha256(&date_key, region.as_bytes());
    let service_key = hmac_sha256(&region_key, b"s3");
    let signing_key = hmac_sha256(&service_key, b"aws4_request");
    hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()))
}

fn uri_encode(value: &str, preserve_slash: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (preserve_slash && b == b'/')
        {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn amz_timestamps(secs: u64) -> Result<(String, String)> {
    // Restrict to UTC years 1970..=9999 before date arithmetic.
    if secs > 253_402_300_799 {
        return Err(S3Error::Lifetime);
    }
    let secs = i64::try_from(secs).map_err(|_| S3Error::Lifetime)?;
    // Howard Hinnant's civil-from-days inverse, for the Unix era.
    let z = secs / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(month <= 2);
    let date = format!("{year:04}{month:02}{day:02}");
    let sod = secs % 86_400;
    let (hour, minute, second) = (sod / 3_600, sod / 60 % 60, sod % 60);
    let amz_date = format!("{date}T{hour:02}{minute:02}{second:02}Z");
    Ok((date, amz_date))
}

fn validate_endpoint(endpoint: &str) -> Result<String> {
    let url = Url::parse(endpoint).map_err(|_| S3Error::Endpoint)?;
    let host = url.host_str().ok_or(S3Error::Endpoint)?;
    let account = host
        .strip_suffix(".r2.cloudflarestorage.com")
        .ok_or(S3Error::Endpoint)?;
    // Known R2 jurisdiction endpoints use a second label after the account.
    let account = account
        .strip_suffix(".eu")
        .or_else(|| account.strip_suffix(".fedramp"))
        .unwrap_or(account);
    if account.is_empty()
        || !account.bytes().all(|b| b.is_ascii_hexdigit())
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !(endpoint == format!("https://{host}") || endpoint == format!("https://{host}/"))
    {
        return Err(S3Error::Endpoint);
    }
    Ok(host.to_owned())
}

fn validate_bucket(bucket: &str) -> Result<()> {
    if !(3..=63).contains(&bucket.len())
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || bucket.starts_with('-')
        || bucket.ends_with('-')
    {
        return Err(S3Error::Bucket);
    }
    Ok(())
}

fn validate_key(key: &str) -> Result<()> {
    // Dot segments may be normalized by HTTP clients. Never sign a path
    // whose interpretation can differ from the intended S3 object key.
    if key.len() > 1_024
        || key.chars().any(char::is_control)
        || key.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(S3Error::Key);
    }
    Ok(())
}

fn valid_visible_ascii(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn validate_upload_id(upload_id: &str) -> Result<()> {
    if !valid_visible_ascii(upload_id, MAX_UPLOAD_ID_BYTES) {
        return Err(S3Error::UploadId);
    }
    Ok(())
}

fn validate_cursor(token: &str) -> Result<()> {
    if !valid_visible_ascii(token, MAX_CURSOR_BYTES) {
        return Err(S3Error::Pagination);
    }
    Ok(())
}

/// Normalize one strong HTTP `ETag`, retaining its opaque bytes and case.
/// Reject malformed quotes, weak tags, whitespace and header injection.
///
/// # Errors
/// Missing, weak, malformed or non-ASCII `ETag`.
pub fn normalize_etag(value: &str) -> Result<String> {
    let value = value.trim_matches([' ', '\t']);
    let clean = if let Some(inner) = value.strip_prefix('"') {
        inner.strip_suffix('"').ok_or(S3Error::Etag)?
    } else {
        value
    };
    if !valid_visible_ascii(clean, 1_024) || clean.contains('"') || clean.starts_with("W/") {
        return Err(S3Error::Etag);
    }
    Ok(clean.to_owned())
}

/// Serialize all parts in strict consecutive order, escaping opaque `ETag`s.
///
/// # Errors
/// Incomplete, unordered or malformed part inventory.
pub fn build_complete_multipart_xml(
    layout: MultipartLayout,
    parts: &[CompletedPart],
) -> Result<String> {
    if parts.len() != usize::from(layout.part_count()) {
        return Err(S3Error::Manifest);
    }
    build_completion_xml(parts)
}

/// Serialize a nonempty ordered completion manifest (when the caller already
/// holds the exact part layout). All `ETags` are escaped.
///
/// # Errors
/// Empty, unordered or malformed part inventory.
pub fn build_completion_xml(parts: &[CompletedPart]) -> Result<String> {
    if parts.is_empty() || parts.len() > usize::from(MAX_MULTIPART_PART_NUMBER) {
        return Err(S3Error::Manifest);
    }
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (i, part) in parts.iter().enumerate() {
        if usize::from(part.number) != i + 1 {
            return Err(S3Error::Manifest);
        }
        let etag = normalize_etag(&part.etag)?;
        let escaped = quick_xml::escape::escape(etag);
        let _ = write!(
            xml,
            "<Part><PartNumber>{}</PartNumber><ETag>&quot;{escaped}&quot;</ETag></Part>",
            part.number
        );
    }
    xml.push_str("</CompleteMultipartUpload>");
    Ok(xml)
}

#[cfg(test)]
fn decode_sha256(value: &str) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    hex::decode_to_slice(value, &mut digest).ok()?;
    Some(digest)
}

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigningStyle {
    Query,
    Header,
}

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

struct OperationParts {
    query: Vec<(&'static str, String)>,
    headers: Vec<(&'static str, String)>,
    body_hash: String,
}

fn validate_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty() || prefix.len() > 1024 || prefix.chars().any(char::is_control) {
        return Err(S3Error::Key);
    }
    Ok(())
}

fn length_allowed(length: u64, bounds: S3Bounds) -> Result<()> {
    if !(1..=bounds.max_part_bytes.min(bounds.max_object_bytes)).contains(&length) {
        return Err(S3Error::Length);
    }
    Ok(())
}

fn add_checksums(
    headers: &mut Vec<(&'static str, String)>,
    sha: Option<&[u8; 32]>,
    md5: Option<&[u8; 16]>,
) {
    if let Some(sha) = sha {
        headers.push(("x-amz-checksum-sha256", encode_s3_checksum_sha256_b64(sha)));
    }
    if let Some(md5) = md5 {
        headers.push(("content-md5", encode_checksum_md5_b64(md5)));
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustively defines the closed S3 operation wire mapping"
)]
fn operation_parts(
    operation: &S3Operation,
    bounds: S3Bounds,
    style: SigningStyle,
) -> Result<OperationParts> {
    let mut query = Vec::new();
    let mut headers = Vec::new();
    let mut body_hash = EMPTY_SHA256.to_owned();
    match operation {
        S3Operation::HeadObject => {}
        S3Operation::GetObject { range } => {
            if let Some(range) = range {
                if range.end - range.start >= bounds.max_object_bytes {
                    return Err(S3Error::Range);
                }
                headers.push(("range", range.header_value()));
            }
        }
        S3Operation::GetObjectIfMatch { etag, range } => {
            headers.push(("if-match", format!("\"{}\"", normalize_etag(etag)?)));
            if let Some(range) = range {
                if range.end - range.start >= bounds.max_object_bytes {
                    return Err(S3Error::Range);
                }
                headers.push(("range", range.header_value()));
            }
        }
        S3Operation::ListObjectsV2 {
            prefix,
            continuation_token,
            max_keys,
        } => {
            validate_prefix(prefix)?;
            if !(1..=MAX_LIST_KEYS).contains(max_keys) {
                return Err(S3Error::Pagination);
            }
            query.extend([
                ("list-type", "2".to_owned()),
                ("prefix", prefix.clone()),
                ("max-keys", max_keys.to_string()),
            ]);
            if let Some(token) = continuation_token {
                validate_cursor(token)?;
                query.push(("continuation-token", token.clone()));
            }
        }
        S3Operation::ListMultipartUploads {
            prefix,
            key_marker,
            upload_id_marker,
            max_uploads,
        } => {
            validate_prefix(prefix)?;
            if !(1..=MAX_LIST_KEYS).contains(max_uploads)
                || (upload_id_marker.is_some() && key_marker.is_none())
            {
                return Err(S3Error::Pagination);
            }
            query.extend([
                ("uploads", String::new()),
                ("prefix", prefix.clone()),
                ("max-uploads", max_uploads.to_string()),
            ]);
            if let Some(key) = key_marker {
                validate_prefix(key)?;
                query.push(("key-marker", key.clone()));
            }
            if let Some(id) = upload_id_marker {
                validate_upload_id(id)?;
                query.push(("upload-id-marker", id.clone()));
            }
        }
        S3Operation::PutObjectCreateOnly {
            content_length,
            checksum_sha256,
            content_md5,
        } => {
            length_allowed(*content_length, bounds)?;
            headers.push(("if-none-match", "*".to_owned()));
            // The legacy header-signing path binds the body via its actual
            // SHA-256; query grants and unsigned PUTs also bind Content-Length.
            if style == SigningStyle::Query || checksum_sha256.is_none() {
                headers.push(("content-length", content_length.to_string()));
            }
            add_checksums(&mut headers, checksum_sha256.as_ref(), content_md5.as_ref());
            body_hash = checksum_sha256
                .as_ref()
                .map_or_else(|| "UNSIGNED-PAYLOAD".to_owned(), hex::encode);
        }
        S3Operation::CreateMultipartUpload { conditional_create } => {
            query.push(("uploads", String::new()));
            if *conditional_create == ConditionalCreate::RequireIfNoneMatch {
                headers.push(("if-none-match", "*".to_owned()));
            } else if style == SigningStyle::Query {
                return Err(S3Error::ConditionalCreate);
            }
        }
        S3Operation::UploadPart {
            upload_id,
            part_number,
            content_length,
            checksum_sha256,
            content_md5,
        } => {
            validate_upload_id(upload_id)?;
            if !(1..=bounds.max_parts).contains(part_number) {
                return Err(S3Error::Part);
            }
            length_allowed(*content_length, bounds)?;
            query.extend([
                ("partNumber", part_number.to_string()),
                ("uploadId", upload_id.clone()),
            ]);
            headers.push(("content-length", content_length.to_string()));
            add_checksums(&mut headers, checksum_sha256.as_ref(), content_md5.as_ref());
            body_hash = checksum_sha256
                .as_ref()
                .map_or_else(|| "UNSIGNED-PAYLOAD".to_owned(), hex::encode);
        }
        S3Operation::CompleteMultipartUpload {
            upload_id,
            body_sha256,
        } => {
            validate_upload_id(upload_id)?;
            query.push(("uploadId", upload_id.clone()));
            headers.push(("if-none-match", "*".to_owned()));
            if style == SigningStyle::Header {
                body_hash = hex::encode(body_sha256.ok_or(S3Error::Checksum)?);
                headers.push(("content-type", "application/xml".to_owned()));
            }
        }
        S3Operation::AbortMultipartUpload { upload_id } => {
            validate_upload_id(upload_id)?;
            query.push(("uploadId", upload_id.clone()));
        }
    }
    Ok(OperationParts {
        query,
        headers,
        body_hash,
    })
}

fn operation_uri(bucket: &str, key: &str, operation: &S3Operation) -> Result<String> {
    if matches!(
        operation,
        S3Operation::ListObjectsV2 { .. } | S3Operation::ListMultipartUploads { .. }
    ) {
        if !key.is_empty() {
            return Err(S3Error::Key);
        }
        return Ok(format!("/{bucket}"));
    }
    validate_key(key)?;
    Ok(format!("/{bucket}/{}", uri_encode(key, true)))
}

/// Sign an operation with an Authorization header and fixed operation-specific
/// query and headers. No arbitrary HTTP verb or object-delete capability.
///
/// # Errors
/// Invalid operation, object key, bounds or signing timestamp.
pub fn sign_s3_operation(
    creds: &S3Credentials,
    key: &str,
    operation: &S3Operation,
    now_ms: u64,
    bounds: S3Bounds,
) -> Result<SignedS3Request> {
    let OperationParts {
        query,
        mut headers,
        body_hash,
    } = operation_parts(operation, bounds, SigningStyle::Header)?;
    let uri = operation_uri(&creds.bucket, key, operation)?;
    let (date, amz_date) = amz_timestamps(now_ms / 1000)?;
    headers.push(("host", creds.endpoint.host.clone()));
    headers.push(("x-amz-content-sha256", body_hash.clone()));
    headers.push(("x-amz-date", amz_date.clone()));
    headers.sort_by_key(|(name, _)| *name);
    let signed = headers
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical_headers = String::new();
    for (name, value) in &headers {
        let _ = writeln!(canonical_headers, "{name}:{value}");
    }
    let mut query: Vec<_> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    query.sort_unstable();
    let query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical = format!(
        "{}\n{uri}\n{query}\n{canonical_headers}\n{signed}\n{body_hash}",
        operation.method()
    );
    let region = &creds.endpoint.region;
    let signature = sigv4_signature(
        &creds.secret_access_key,
        &date,
        &amz_date,
        region,
        &canonical,
    );
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{date}/{region}/s3/aws4_request, SignedHeaders={signed}, Signature={signature}",
        creds.access_key_id
    );
    let mut headers: Vec<_> = headers
        .into_iter()
        .filter(|(k, _)| *k != "host")
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    headers.push(("authorization".to_owned(), auth));
    let url = if query.is_empty() {
        format!("{}{uri}", creds.endpoint.origin)
    } else {
        format!("{}{uri}?{query}", creds.endpoint.origin)
    };
    Ok(SignedS3Request { url, headers })
}
