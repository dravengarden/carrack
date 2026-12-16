//! Token-free Drive v3 request construction, resumable response reconciliation,
//! and metadata validation.
//!
//! Adapted from Carrack revision `fa2f1b06`,
//! `apps/byte-mover-worker/src/google_drive.rs` (resumable PUTs, bounded
//! acknowledgement/status reconciliation, pre/post metadata checks).
//! The request shapes and alignment checks also follow the Phase 0 canary.
//!
//! Callers must journal the preallocated ID and session before dispatch,
//! stream pinned source ranges without buffering whole chunks, keep provider
//! authentication in the broker, and use manual HTTP redirects. This module
//! does not refresh tokens, dispatch HTTP requests, schedule retries, or
//! decide whether an expired session can be replaced. A completion response
//! is not a read-back result.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

mod identity;
pub use identity::*;
const MIB: u64 = 1024 * 1024;
fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}
fn decode_sha256(value: &str) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    hex::decode_to_slice(value, &mut digest).ok()?;
    Some(digest)
}

/// Required non-final Drive upload chunk alignment in bytes.
pub const DRIVE_CHUNK_ALIGNMENT: u64 = 256 * 1024;
/// Default bounded resumable chunk size.
pub const DEFAULT_DRIVE_CHUNK_BYTES: u64 = 64 * MIB;
/// Maximum exact-name siblings accepted across all pages.
pub const MAX_SIBLINGS: usize = 32;
/// Bounds for provider JSON, to be applied before buffering HTTP bodies too.
pub const MAX_METADATA_BYTES: usize = 64 * 1024;
/// Maximum buffered list-page response in bytes.
pub const MAX_LIST_PAGE_BYTES: usize = 1024 * 1024;
/// Google Drive folder metadata MIME type.
pub const FOLDER_MIME_TYPE: &str = "application/vnd.google-apps.folder";
/// Binary file MIME type used for full-projection creates.
pub const BINARY_MIME_TYPE: &str = "application/octet-stream";
const GOOGLE_NATIVE_PREFIX: &str = "application/vnd.google-apps.";

/// Exact full metadata field selector.
pub const FILE_FIELDS: &str =
    "id,name,parents,size,mimeType,trashed,version,sha256Checksum,headRevisionId,driveId";
const API: &str = "https://www.googleapis.com/drive/v3";
const UPLOAD: &str = "https://www.googleapis.com/upload/drive/v3/files";
const MAX_URI_BYTES: usize = 16 * 1024;
const MAX_CURSOR_BYTES: usize = 4_096;
const MAX_NAME_BYTES: usize = 1_024;
const MAX_ID_BYTES: usize = 512;
// Bound even an empty-page or cycling pagination response.
const MAX_SIBLING_PAGES: usize = 64;
const MAX_LIST_PAGE_FILES: usize = 1_000;
const MAX_FOLDER_DEPTH: usize = 128;

/// Closed protocol failures with secret-free diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DriveError {
    /// Invalid drive file or folder id.
    #[error("invalid Drive file or folder ID")]
    Id,
    /// Invalid drive file or folder name.
    #[error("invalid Drive file or folder name")]
    Name,
    /// Invalid drive resumable upload uri.
    #[error("invalid Drive resumable upload URI")]
    SessionUri,
    /// Invalid drive upload size, offset or chunk alignment.
    #[error("invalid Drive upload size, offset or chunk alignment")]
    Chunk,
    /// Invalid drive 308 range acknowledgement.
    #[error("invalid Drive 308 Range acknowledgement")]
    AckRange,
    /// Drive acknowledged offset outside attempted range.
    #[error("Drive acknowledged offset outside attempted range")]
    AckOffset,
    /// Drive response body too large.
    #[error("Drive response body too large")]
    ResponseTooLarge,
    /// Invalid drive json response.
    #[error("invalid Drive JSON response")]
    Json,
    /// Missing or malformed drive file metadata.
    #[error("missing or malformed Drive file metadata")]
    Metadata,
    /// Drive file identity, parent, name, size or type disagreed.
    #[error("Drive file identity, parent, name, size or type disagreed")]
    Identity,
    /// Drive identity disagreed with the pinned drive.
    #[error("Drive identity disagreed with the pinned drive")]
    DriveIdentity,
    /// Drive completion arrived before the entire upload was attempted.
    #[error("Drive completion arrived before the entire upload was attempted")]
    PrematureCompletion,
    /// Drive metadata has no content-bound version.
    #[error("Drive metadata has no content-bound version")]
    Version,
    /// Invalid or mismatching drive sha-256 checksum.
    #[error("invalid or mismatching Drive SHA-256 checksum")]
    Checksum,
    /// Drive metadata drifted during readback.
    #[error("Drive metadata drifted during readback")]
    MetadataDrift,
    /// Incomplete drive search.
    #[error("incomplete Drive search")]
    IncompleteSearch,
    /// Invalid, incomplete or unbounded drive pagination.
    #[error("invalid, incomplete or unbounded Drive pagination")]
    Pagination,
    /// Drive exact-name sibling cap exceeded.
    #[error("Drive exact-name sibling cap exceeded")]
    SiblingLimit,
    /// Duplicate physical drive file in list.
    #[error("duplicate physical Drive file in list")]
    DuplicateFile,
    /// Drive folder missing, ambiguous, or changed within rooted chain.
    #[error("Drive folder missing, ambiguous, or changed within rooted chain")]
    FolderChain,
    /// Unexpected drive resumable http status.
    #[error("unexpected Drive resumable HTTP status {0}")]
    HttpStatus(u16),
}

type Result<T> = std::result::Result<T, DriveError>;

/// All requests described by this module require manual redirects (308 is an
/// acknowledgement, not a redirect to a different endpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectPolicy {
    /// Never follow provider redirects automatically.
    Manual,
}

/// A request description, with no OAuth bearer or HTTP transport. The broker
/// may add authorization to metadata/init requests only. For data PUTs,
/// `body` is None: attach the native stream for the specified pinned range.
/// Status queries also have no body, but explicitly declare length zero.
#[derive(Clone, PartialEq, Eq)]
pub struct DriveRequest {
    /// Fixed HTTP operation verb.
    pub method: &'static str,
    /// Sensitive request or signed data URL; never log it.
    pub url: String,
    /// Exact request headers, redacted in Debug.
    pub headers: Vec<(&'static str, String)>,
    /// Exact request body, when applicable.
    pub body: Option<String>,
}

/// Request projection used by clients. A revision-pinned projection deliberately
/// omits MIME/version and requests retained head revisions and shared-drive support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileProjection {
    /// Full binary file metadata projection.
    Full,
    /// Immutable revision-pinned readback projection.
    RevisionPinned,
}

impl DriveRequest {
    /// Require manual HTTP redirects for every described operation.
    #[must_use]
    pub const fn redirect_policy(&self) -> RedirectPolicy {
        RedirectPolicy::Manual
    }
    /// Remap only a request built against the fixed Google API origin to a
    /// caller-validated base (e.g. an explicit local integration-test mock).
    #[must_use]
    pub fn api_path(&self) -> Option<&str> {
        self.url.strip_prefix("https://www.googleapis.com/")
    }
}

impl fmt::Debug for DriveRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriveRequest")
            .field("method", &self.method)
            .field("url", &"[REDACTED]")
            .field("headers", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

fn api_url(path: &str, query: &[(&str, &str)]) -> String {
    // Only fixed provider paths (and validated IDs) reach this constructor.
    let mut url = Url::parse(path).expect("constant Drive API origin");
    url.query_pairs_mut().extend_pairs(query.iter().copied());
    url.into()
}

fn get_request(url: String) -> DriveRequest {
    DriveRequest {
        method: "GET",
        url,
        headers: vec![],
        body: None,
    }
}

/// Generate exactly one preallocated file ID. Persist it before starting the
/// resumable create; a resumed/ambiguous create must use the reconciled ID.
#[must_use]
pub fn generate_id_request() -> DriveRequest {
    generate_id_request_with_projection(FileProjection::Full)
}

/// Generate one ID using the selected file projection's request shape.
#[must_use]
pub fn generate_id_request_with_projection(projection: FileProjection) -> DriveRequest {
    match projection {
        FileProjection::Full => get_request(api_url(
            &format!("{API}/files/generateIds"),
            &[("count", "1"), ("space", "drive"), ("type", "files")],
        )),
        FileProjection::RevisionPinned => {
            get_request(format!("{API}/files/generateIds?count=1&space=drive"))
        }
    }
}

#[derive(Deserialize)]
struct GeneratedIds {
    ids: Vec<String>,
}

/// Parse an exact single-ID generateIds response.
///
/// # Errors
/// Malformed/oversized JSON, a missing or non-single ID, or invalid ID.
pub fn parse_generated_id(body: &[u8]) -> Result<String> {
    let mut ids: GeneratedIds = parse_json(body, MAX_METADATA_BYTES)?;
    if ids.ids.len() != 1 {
        return Err(DriveError::Id);
    }
    let id = ids.ids.pop().ok_or(DriveError::Id)?;
    validate_id(&id)?;
    Ok(id)
}

/// Token-free description of a resumable *create* request using an already
/// generated, caller-journaled ID, a pinned parent and an exact filename.
/// Never uses PATCH or a URI that updates an existing ID.
///
/// # Errors
/// Invalid file/parent ID, name or total upload length.
pub fn create_session_request(
    file_id: &str,
    parent_id: &str,
    name: &str,
    total_bytes: u64,
) -> Result<DriveRequest> {
    create_session_request_with_projection(
        file_id,
        parent_id,
        name,
        total_bytes,
        FileProjection::Full,
    )
}

/// Build a preallocated create-only session request with an explicit response projection.
///
/// # Errors
/// Invalid file/parent ID, name or total upload length.
pub fn create_session_request_with_projection(
    file_id: &str,
    parent_id: &str,
    name: &str,
    total_bytes: u64,
    projection: FileProjection,
) -> Result<DriveRequest> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Body<'a> {
        id: &'a str,
        name: &'a str,
        parents: [&'a str; 1],
        #[serde(skip_serializing_if = "Option::is_none")]
        mime_type: Option<&'static str>,
    }

    validate_id(file_id)?;
    validate_id(parent_id)?;
    validate_name(name)?;
    if file_id == parent_id {
        return Err(DriveError::Id);
    }
    validate_total(total_bytes)?;

    let body = serde_json::to_string(&Body {
        id: file_id,
        name,
        parents: [parent_id],
        mime_type: (projection == FileProjection::Full).then_some(BINARY_MIME_TYPE),
    })
    .map_err(|_| DriveError::Json)?;
    Ok(DriveRequest {
        method: "POST",
        url: match projection {
            FileProjection::Full => api_url(
                UPLOAD,
                &[("uploadType", "resumable"), ("fields", FILE_FIELDS)],
            ),
            FileProjection::RevisionPinned => format!(
                "{UPLOAD}?uploadType=resumable&supportsAllDrives=true&keepRevisionForever=true&fields=id,name,parents,size,sha256Checksum,headRevisionId,driveId,trashed"
            ),
        },
        headers: vec![
            ("content-type", "application/json; charset=UTF-8".to_owned()),
            ("x-upload-content-type", BINARY_MIME_TYPE.to_owned()),
            ("x-upload-content-length", total_bytes.to_string()),
        ],
        body: Some(body),
    })
}

/// A validated Google resumable session capability. Its Debug representation
/// never includes the upload ID or URI. Send without authorization and never
/// follow redirects. Only the exact Drive v3 create-upload path is allowed.
#[derive(Clone, PartialEq, Eq)]
pub struct UploadSessionUri(String);

impl fmt::Debug for UploadSessionUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UploadSessionUri([REDACTED])")
    }
}

impl UploadSessionUri {
    /// Expose the validated session capability only to the intended transport.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Describe one exact resumable chunk PUT.
    #[must_use]
    pub fn chunk_request(&self, chunk: UploadChunk) -> DriveRequest {
        DriveRequest {
            method: "PUT",
            url: self.0.clone(),
            headers: vec![
                ("content-type", BINARY_MIME_TYPE.to_owned()),
                ("content-length", chunk.length.to_string()),
                ("content-range", chunk.content_range()),
            ],
            body: None,
        }
    }

    /// Query the session after any uncertain PUT outcome or after a 308
    /// acknowledges the final byte but has not returned final metadata.
    ///
    /// # Errors
    /// Zero or invalid total length.
    pub fn status_query_request(&self, total_bytes: u64) -> Result<DriveRequest> {
        validate_total(total_bytes)?;
        Ok(DriveRequest {
            method: "PUT",
            url: self.0.clone(),
            headers: vec![
                ("content-length", "0".to_owned()),
                ("content-range", format!("bytes */{total_bytes}")),
            ],
            body: None,
        })
    }
}

/// Validate a resumable Location without re-encoding its opaque capability.
/// Reject alternate hosts/paths/ports, userinfo, fragments, malformed query
/// escapes, duplicate parameters and credential-bearing query parameters.
///
/// # Errors
/// Malformed or disallowed origin, path or query capability.
pub fn validate_upload_uri(uri: &str) -> Result<UploadSessionUri> {
    validate_upload_uri_with_loopback(uri, false)
}

/// Validate a session URI, permitting plain HTTP only for an explicit local test.
///
/// # Errors
/// Malformed or disallowed origin, path or query capability.
pub fn validate_upload_uri_with_loopback(
    uri: &str,
    allow_loopback_http: bool,
) -> Result<UploadSessionUri> {
    if uri.len() > MAX_URI_BYTES
        || !uri.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || uri.contains(['#', '\\'])
    {
        return Err(DriveError::SessionUri);
    }
    let url = Url::parse(uri).map_err(|_| DriveError::SessionUri)?;
    let local = allow_loopback_http
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if (!local
        && (url.scheme() != "https"
            || url.host_str() != Some("www.googleapis.com")
            || url.port().is_some()))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/upload/drive/v3/files"
        || url.fragment().is_some()
    {
        return Err(DriveError::SessionUri);
    }
    let prefix = format!(
        "{}/upload/drive/v3/files?",
        url.origin().ascii_serialization()
    );
    let raw_query = uri.strip_prefix(&prefix).ok_or(DriveError::SessionUri)?;
    if !valid_percent_escapes(raw_query) || raw_query.split('&').any(|pair| !pair.contains('=')) {
        return Err(DriveError::SessionUri);
    }
    let mut seen = BTreeSet::new();
    for (key, value) in url.query_pairs() {
        if !seen.insert(key.to_string()) {
            return Err(DriveError::SessionUri);
        }
        match key.as_ref() {
            "uploadType" | "upload_protocol" if value == "resumable" => {}
            // Drive may echo the requested response fields/drive option and
            // include an opaque resumable session coordinate (`session_crd`).
            "upload_id" | "session_crd" if valid_opaque(&value, MAX_CURSOR_BYTES) => {}
            "fields"
                if !value.is_empty()
                    && value.len() <= MAX_CURSOR_BYTES
                    && value.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'_' | b',' | b'/' | b'(' | b')' | b'.' | b'*' | b'-')
                    }) => {}
            "supportsAllDrives" | "keepRevisionForever"
                if matches!(value.as_ref(), "true" | "false") => {}
            _ => return Err(DriveError::SessionUri),
        }
    }
    if !seen.contains("upload_id") {
        return Err(DriveError::SessionUri);
    }
    Ok(UploadSessionUri(uri.to_owned()))
}

/// Grant-bound read-only Drive media URL. Unlike a resumable upload session,
/// this capability is only intended for GET/readback and may identify a
/// provider media or revision path rather than the upload route.
#[derive(Clone, PartialEq, Eq)]
pub struct DriveDownloadUrl(Url);

impl fmt::Debug for DriveDownloadUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DriveDownloadUrl([REDACTED])")
    }
}

impl DriveDownloadUrl {
    /// Validate the pinned Google data origin. Do not treat a session URL
    /// as a download capability. Explicit local test HTTP is allowed.
    /// # Errors
    /// Invalid scheme, origin, userinfo, fragment or upload path.
    pub fn parse(raw: &str, allow_loopback_http: bool) -> Result<Self> {
        if raw.is_empty()
            || raw.len() > MAX_URI_BYTES
            || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || raw.contains('\\')
            || raw.split_once("://").is_some_and(|(_, authority)| {
                authority
                    .split(['/', '?', '#'])
                    .next()
                    .is_some_and(|s| s.contains('@'))
            })
        {
            return Err(DriveError::SessionUri);
        }
        let url = Url::parse(raw).map_err(|_| DriveError::SessionUri)?;
        let local = allow_loopback_http
            && url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if (!local
            && (url.scheme() != "https"
                || url.host_str() != Some("www.googleapis.com")
                || url.port().is_some()))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.path().starts_with("/upload/")
        {
            return Err(DriveError::SessionUri);
        }
        Ok(Self(url))
    }

    /// Expose only to the authorized read transport.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

fn valid_percent_escapes(query: &str) -> bool {
    let mut iter = query.bytes();
    while let Some(b) = iter.next() {
        if b == b'%'
            && !(iter.next().is_some_and(|b| b.is_ascii_hexdigit())
                && iter.next().is_some_and(|b| b.is_ascii_hexdigit()))
        {
            return false;
        }
    }
    true
}

fn valid_opaque(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// One finite sequential chunk. Offsets are exclusive for arithmetic and
/// inclusive only on the wire. A final short chunk need not be aligned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadChunk {
    offset: u64,
    length: u64,
    total: u64,
}

impl UploadChunk {
    /// Starting byte offset of this chunk.
    #[must_use]
    pub const fn offset(self) -> u64 {
        self.offset
    }

    /// Exact byte length of this chunk.
    #[must_use]
    pub const fn length(self) -> u64 {
        self.length
    }

    /// Exclusive end offset of this chunk.
    #[must_use]
    pub const fn end_exclusive(self) -> u64 {
        self.offset + self.length
    }

    /// Exact HTTP Content-Range value.
    #[must_use]
    pub fn content_range(self) -> String {
        format!(
            "bytes {}-{}/{}",
            self.offset,
            self.end_exclusive() - 1,
            self.total
        )
    }
}

/// Plan the next at-most-64 MiB range from the *confirmed* offset.
///
/// # Errors
/// Invalid total, offset or chunk alignment.
pub fn plan_chunk(total: u64, confirmed_offset: u64) -> Result<Option<UploadChunk>> {
    plan_chunk_with_size(total, confirmed_offset, DEFAULT_DRIVE_CHUNK_BYTES)
}

/// Plan the next aligned chunk with a caller-selected chunk ceiling.
///
/// # Errors
/// Invalid total, offset or chunk alignment.
pub fn plan_chunk_with_size(
    total: u64,
    confirmed_offset: u64,
    chunk_bytes: u64,
) -> Result<Option<UploadChunk>> {
    if !valid_offset(confirmed_offset, total) {
        return Err(DriveError::Chunk);
    }
    plan_chunk_from_confirmed_offset(total, confirmed_offset, chunk_bytes, MAX_DRIVE_TOTAL_BYTES)
}

/// Maximum representable total. Callers pin a tighter actual object ceiling.
pub const MAX_DRIVE_TOTAL_BYTES: u64 = u64::MAX;

/// Plan exact next bytes from an acknowledged offset. Non-final PUTs must be
/// aligned in length. After a partial acknowledgement, the next offset need
/// not be a chunk boundary; never round away confirmed bytes.
///
/// # Errors
/// Total exceeds the caller ceiling, offset is invalid or non-final chunk size is unaligned.
pub fn plan_chunk_from_confirmed_offset(
    total: u64,
    confirmed_offset: u64,
    chunk_bytes: u64,
    max_total_bytes: u64,
) -> Result<Option<UploadChunk>> {
    validate_total(total)?;
    if total > max_total_bytes
        || confirmed_offset > total
        || !(DRIVE_CHUNK_ALIGNMENT..=DEFAULT_DRIVE_CHUNK_BYTES).contains(&chunk_bytes)
        || !chunk_bytes.is_multiple_of(DRIVE_CHUNK_ALIGNMENT)
    {
        return Err(DriveError::Chunk);
    }
    if confirmed_offset == total {
        return Ok(None);
    }
    Ok(Some(UploadChunk {
        offset: confirmed_offset,
        length: (total - confirmed_offset).min(chunk_bytes),
        total,
    }))
}

fn validate_total(total: u64) -> Result<()> {
    if !(1..=MAX_DRIVE_TOTAL_BYTES).contains(&total) {
        return Err(DriveError::Chunk);
    }
    Ok(())
}

fn valid_offset(offset: u64, total: u64) -> bool {
    offset == total || (offset < total && offset.is_multiple_of(DRIVE_CHUNK_ALIGNMENT))
}

/// Parse a 308 Range into the next exclusive byte offset. A missing Range
/// means zero acknowledged bytes; a present but malformed/empty Range is
/// not evidence of zero progress.
///
/// # Errors
/// Malformed or overflowing Range acknowledgement.
pub fn parse_308_range(range: Option<&str>) -> Result<u64> {
    match range {
        None => Ok(0),
        Some(value) => value
            .trim_matches([' ', '\t'])
            .strip_prefix("bytes=0-")
            .and_then(decimal)
            .and_then(|end| end.checked_add(1))
            .ok_or(DriveError::AckRange),
    }
}

/// Reconcile a direct PUT or a status-query 308 against the durable
/// confirmed offset and highest exclusive end actually attempted. Never
/// round an acknowledgement, accept regression, or credit unattempted bytes.
///
/// # Errors
/// Malformed acknowledgement, regression, unattempted bytes or unaligned offset.
pub fn reconcile_308_offset(
    range: Option<&str>,
    confirmed_offset: u64,
    attempted_end: u64,
    total: u64,
) -> Result<u64> {
    validate_total(total)?;
    if confirmed_offset > attempted_end
        || !valid_offset(confirmed_offset, total)
        || !valid_offset(attempted_end, total)
    {
        return Err(DriveError::AckOffset);
    }
    let next = reconcile_308_bounded(range, confirmed_offset, attempted_end)?;
    if !valid_offset(next, total) {
        return Err(DriveError::AckOffset);
    }
    Ok(next)
}

/// Reconcile a 308 without rounding an exact partially acknowledged offset.
/// For consumers requiring aligned offsets, use `reconcile_308_offset`.
///
/// # Errors
/// Malformed acknowledgement, regression or unattempted bytes.
pub fn reconcile_308_bounded(
    range: Option<&str>,
    confirmed_offset: u64,
    attempted_end: u64,
) -> Result<u64> {
    let next = parse_308_range(range)?;
    if next < confirmed_offset || next > attempted_end {
        return Err(DriveError::AckOffset);
    }
    Ok(next)
}

/// Parsed file/folder metadata, with lossless numeric sizes and versions
/// (Drive's JSON string representation of int64s) and a normalized checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveFileMetadata {
    /// Exact provider file identifier.
    pub id: String,
    /// Exact provider-visible name.
    pub name: String,
    /// Observed parent folder IDs.
    pub parents: Vec<String>,
    /// Projected MIME type or explicit field expectation.
    pub mime_type: String,
    /// Observed trash state (explicit where projected).
    pub trashed: bool,
    /// Exact byte length in the projected wire type.
    pub size: Option<u64>,
    /// Projected file version or explicit field expectation.
    pub version: Option<u64>,
    /// Projected SHA-256 or explicit checksum expectation.
    pub sha256_checksum: Option<[u8; 32]>,
    /// Projected immutable head revision or explicit expectation.
    pub head_revision_id: Option<String>,
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: Option<String>,
}

impl DriveFileMetadata {
    /// Whether this metadata identifies a Drive folder.
    #[must_use]
    pub fn is_folder(&self) -> bool {
        self.mime_type.eq_ignore_ascii_case(FOLDER_MIME_TYPE)
    }
}

/// Raw projected Drive v3 metadata. Optional fields may be deliberately omitted
/// by a narrow query; callers must state a field expectation when validating.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectedFileMetadata {
    /// Exact provider file identifier.
    pub id: String,
    /// Exact provider-visible name.
    pub name: String,
    /// Observed parent folder IDs.
    #[serde(default)]
    pub parents: Vec<String>,
    /// Projected MIME type or explicit field expectation.
    pub mime_type: Option<String>,
    /// Observed trash state (explicit where projected).
    pub trashed: Option<bool>,
    /// Exact byte length in the projected wire type.
    pub size: Option<String>,
    /// Projected file version or explicit field expectation.
    pub version: Option<String>,
    /// Projected SHA-256 or explicit checksum expectation.
    pub sha256_checksum: Option<String>,
    /// Projected immutable head revision or explicit expectation.
    pub head_revision_id: Option<String>,
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: Option<String>,
}

type WireFile = ProjectedFileMetadata;

impl TryFrom<WireFile> for DriveFileMetadata {
    type Error = DriveError;

    fn try_from(file: WireFile) -> Result<Self> {
        validate_id(&file.id)?;
        validate_name(&file.name)?;
        for parent in &file.parents {
            validate_id(parent)?;
        }
        if file.parents.len() > 1 || file.parents.iter().any(|parent| parent == &file.id) {
            return Err(DriveError::Metadata);
        }
        let mime_type = file.mime_type.ok_or(DriveError::Metadata)?;
        let trashed = file.trashed.ok_or(DriveError::Metadata)?;
        if !valid_mime_type(&mime_type) {
            return Err(DriveError::Metadata);
        }
        if let Some(id) = &file.head_revision_id
            && !valid_opaque(id, MAX_ID_BYTES)
        {
            return Err(DriveError::Metadata);
        }
        if let Some(id) = &file.drive_id {
            validate_id(id)?;
        }
        let size = file
            .size
            .as_deref()
            .map(|s| decimal(s).ok_or(DriveError::Metadata))
            .transpose()?;
        let version = file
            .version
            .as_deref()
            .map(|s| decimal(s).filter(|v| *v != 0).ok_or(DriveError::Version))
            .transpose()?;
        let sha256_checksum = file
            .sha256_checksum
            .as_deref()
            .map(|s| decode_sha256(s).ok_or(DriveError::Checksum))
            .transpose()?;
        Ok(Self {
            id: file.id,
            name: file.name,
            parents: file.parents,
            mime_type,
            trashed,
            size,
            version,
            sha256_checksum,
            head_revision_id: file.head_revision_id,
            drive_id: file.drive_id,
        })
    }
}

/// Exact metadata GET; the caller adds authentication inside its broker.
///
/// # Errors
/// Invalid exact file ID.
pub fn metadata_request(file_id: &str) -> Result<DriveRequest> {
    validate_id(file_id)?;
    Ok(get_request(api_url(
        &format!("{API}/files/{file_id}"),
        &[("fields", FILE_FIELDS)],
    )))
}

/// Parse a bounded full-projection metadata response.
///
/// # Errors
/// Oversized/malformed JSON or invalid full metadata projection.
pub fn parse_file_metadata(body: &[u8]) -> Result<DriveFileMetadata> {
    let wire: WireFile = parse_json(body, MAX_METADATA_BYTES)?;
    wire.try_into()
}

fn parse_json<T: serde::de::DeserializeOwned>(body: &[u8], limit: usize) -> Result<T> {
    if body.len() > limit {
        return Err(DriveError::ResponseTooLarge);
    }
    serde_json::from_slice(body).map_err(|_| DriveError::Json)
}

fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || matches!(id, "." | "..")
        || id.len() > MAX_ID_BYTES
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DriveError::Id);
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(DriveError::Name);
    }
    Ok(())
}

fn valid_mime_type(value: &str) -> bool {
    // Drive returns a type/subtype, not a Content-Type with parameters.
    let token = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    value.len() <= 256
        && value
            .split_once('/')
            .is_some_and(|(major, minor)| token(major) && token(minor))
}

/// Check the exact intended binary file, not a folder, Google Workspace
/// document or shortcut, and not a trashed item. Require the sole pinned
/// parent and an explicit size.
///
/// # Errors
/// Any identity or explicit field mismatch.
pub fn validate_file_identity(meta: &DriveFileMetadata, expected: ExpectedFile<'_>) -> Result<()> {
    expected.validate_scope(
        &meta.id,
        &meta.name,
        &meta.parents,
        Some(meta.trashed),
        meta.drive_id.as_deref(),
    )?;
    if !valid_mime_type(&meta.mime_type)
        || meta
            .mime_type
            .get(..GOOGLE_NATIVE_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(GOOGLE_NATIVE_PREFIX))
        || meta.size != Some(expected.size)
        || !expected.mime_type.matches(Some(meta.mime_type.as_str()))
        || !expected.version.matches(meta.version)
        || !expected
            .head_revision_id
            .matches(meta.head_revision_id.as_deref())
    {
        return Err(DriveError::Identity);
    }
    if !expected.sha256_checksum.matches(meta.sha256_checksum) {
        return Err(DriveError::Checksum);
    }
    Ok(())
}

/// Creation-time metadata is distinct from stable full-readback metadata.
/// In particular the version may advance after successful upload, even
/// without another user write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateCompletion {
    /// Returned exact file metadata.
    pub metadata: DriveFileMetadata,
}

/// Typed outcome of one resumable operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumableStatus {
    /// Even offset == total is nonterminal until final metadata is returned.
    Incomplete {
        /// Next exclusive acknowledged offset.
        confirmed_offset: u64,
    },
    /// Final successful create metadata (not readback evidence).
    Complete(Box<CreateCompletion>),
    /// Reconcile the preallocated file ID and exact name before replacing a
    /// session. These statuses alone do not prove the file absent.
    SessionExpired,
    /// The caller owns retry/backoff/deadline accounting.
    Retryable {
        /// Provider status or HTTP code.
        status: u16,
    },
}

/// Parse either a resumable data-PUT response or a zero-body status-query
/// response. A 2xx cannot confirm unattempted bytes and must return the exact
/// preallocated file metadata. A 308 can only advance within the attempted
/// range, independently of the submitted chunk end.
///
/// # Errors
/// Unexpected HTTP status, invalid offset/metadata or premature completion.
pub fn parse_resumable_response(
    status: u16,
    range: Option<&str>,
    body: &[u8],
    expected: ExpectedFile<'_>,
    confirmed_offset: u64,
    attempted_end: u64,
) -> Result<ResumableStatus> {
    validate_total(expected.size)?;
    if confirmed_offset > attempted_end
        || !valid_offset(confirmed_offset, expected.size)
        || !valid_offset(attempted_end, expected.size)
    {
        return Err(DriveError::AckOffset);
    }
    if body.len() > MAX_METADATA_BYTES {
        return Err(DriveError::ResponseTooLarge);
    }
    match status {
        308 => Ok(ResumableStatus::Incomplete {
            confirmed_offset: reconcile_308_offset(
                range,
                confirmed_offset,
                attempted_end,
                expected.size,
            )?,
        }),
        200 | 201 => {
            if attempted_end != expected.size {
                return Err(DriveError::PrematureCompletion);
            }
            let metadata = parse_file_metadata(body)?;
            validate_file_identity(&metadata, expected)?;
            Ok(ResumableStatus::Complete(Box::new(CreateCompletion {
                metadata,
            })))
        }
        404 | 410 => Ok(ResumableStatus::SessionExpired),
        408 | 429 | 500..=599 => Ok(ResumableStatus::Retryable { status }),
        _ => Err(DriveError::HttpStatus(status)),
    }
}

/// Check the provider checksum against the actual full-readback SHA-256.
/// A missing checksum is acceptable only with a positive provider version;
/// a bare file ID or headRevisionId cannot bind the contents.
///
/// # Errors
/// Mismatching checksum or lack of a valid content-bound version/checksum.
pub fn validate_sha256_checksum(meta: &DriveFileMetadata, digest: &[u8; 32]) -> Result<()> {
    if meta.version == Some(0) {
        return Err(DriveError::Version);
    }
    match meta.sha256_checksum.as_ref() {
        Some(checksum) if checksum == digest => Ok(()),
        Some(_) => Err(DriveError::Checksum),
        None if meta.version.is_some_and(|version| version != 0) => Ok(()),
        None => Err(DriveError::Version),
    }
}

/// Metadata established around a full exact-length media read. This is
/// provider evidence, not a signature or an acknowledgement of any upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StableReadback<'a> {
    metadata: &'a DriveFileMetadata,
}

impl<'a> StableReadback<'a> {
    /// Return the metadata pinned by the stable readback window.
    #[must_use]
    pub const fn metadata(self) -> &'a DriveFileMetadata {
        self.metadata
    }

    /// Return the observed provider version.
    #[must_use]
    pub const fn version(self) -> Option<u64> {
        self.metadata.version
    }
}

/// Check both freshly fetched metadata snapshots around an exact media
/// read. No creation-time metadata is an input: the stable version comes
/// from the pre-read observation, and every projected field must agree with
/// the post-read observation. On drift the caller must start a fresh full
/// read, not relax the checks. Independently compare the readback digest
/// with intended content, and reverify the rooted folder chain.
///
/// # Errors
/// Mismatching location, metadata drift or checksum/version failure.
pub fn validate_stable_readback<'a>(
    expected: ExpectedFile<'_>,
    before: &'a DriveFileMetadata,
    after: &DriveFileMetadata,
    readback_sha256: &[u8; 32],
) -> Result<StableReadback<'a>> {
    validate_file_identity(before, expected)?;
    validate_file_identity(after, expected)?;
    if before != after {
        return Err(DriveError::MetadataDrift);
    }
    validate_sha256_checksum(before, readback_sha256)?;
    Ok(StableReadback { metadata: before })
}

/// One provider list page, retaining each physical ID even for repeated
/// names. An exact-name lookup must consume all pages using `ExactNameScan`.
#[derive(Clone, PartialEq, Eq)]
pub struct DriveListPage {
    /// Every physical file in this page.
    pub files: Vec<DriveFileMetadata>,
    /// Opaque pagination token (never log it).
    pub next_page_token: Option<String>,
}

impl fmt::Debug for DriveListPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriveListPage")
            .field("file_count", &self.files.len())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireListPage {
    files: Vec<WireFile>,
    next_page_token: Option<String>,
    // A missing incompleteSearch is not a complete search.
    incomplete_search: bool,
}

/// Parse a complete bounded list response with all physical siblings.
///
/// # Errors
/// Malformed/oversized JSON, invalid metadata, incomplete search or ambiguous page.
pub fn parse_file_list_page(body: &[u8]) -> Result<DriveListPage> {
    let page: WireListPage = parse_json(body, MAX_LIST_PAGE_BYTES)?;
    if page.incomplete_search {
        return Err(DriveError::IncompleteSearch);
    }
    if page.files.len() > MAX_LIST_PAGE_FILES
        || page
            .next_page_token
            .as_ref()
            .is_some_and(|token| !valid_opaque(token, MAX_CURSOR_BYTES))
    {
        return Err(DriveError::Pagination);
    }
    let files = page
        .files
        .into_iter()
        .map(DriveFileMetadata::try_from)
        .collect::<Result<Vec<_>>>()?;
    let mut ids = BTreeSet::new();
    for file in &files {
        if !ids.insert(&file.id) {
            return Err(DriveError::DuplicateFile);
        }
    }
    Ok(DriveListPage {
        files,
        next_page_token: page.next_page_token,
    })
}

/// Escape a Drive query literal (then the URL builder encodes the query).
fn query_literal(value: &str) -> String {
    let mut escaped = String::from("'");
    for c in value.chars() {
        if matches!(c, '\\' | '\'') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped.push('\'');
    escaped
}

/// Read-only, parent-scoped directory listing, without deduplicating names.
/// Use `ExactNameScan` for a complete bounded sibling lookup; directory scans
/// must account for every physical sibling across their own pages.
///
/// # Errors
/// Invalid parent ID, page size or cursor.
pub fn parent_list_request(
    parent_id: &str,
    page_size: u16,
    cursor: Option<&str>,
) -> Result<DriveRequest> {
    validate_id(parent_id)?;
    let query = format!(
        "{} in parents and trashed = false",
        query_literal(parent_id)
    );
    list_request(&query, page_size, cursor)
}

fn list_request(query: &str, page_size: u16, cursor: Option<&str>) -> Result<DriveRequest> {
    if page_size == 0 || usize::from(page_size) > MAX_LIST_PAGE_FILES {
        return Err(DriveError::Pagination);
    }
    let fields = format!("nextPageToken,incompleteSearch,files({FILE_FIELDS})");
    let page_size = page_size.to_string();
    let mut params = vec![
        ("q", query),
        ("fields", fields.as_str()),
        ("pageSize", page_size.as_str()),
    ];
    if let Some(token) = cursor {
        if !valid_opaque(token, MAX_CURSOR_BYTES) {
            return Err(DriveError::Pagination);
        }
        params.push(("pageToken", token));
    }
    Ok(get_request(api_url(&format!("{API}/files"), &params)))
}

/// A bounded, in-memory exact-name pagination helper, not a folder cache or
/// an authority over creates. Only a fully consumed lookup can produce
/// `ExactNameSiblings`. Page tokens are tied to the precise parent/name query.
pub struct ExactNameScan {
    parent_id: String,
    name: String,
    pages: usize,
    next_page_token: Option<String>,
    seen_tokens: BTreeSet<String>,
    files: Vec<DriveFileMetadata>,
}

impl ExactNameScan {
    /// Begin a bounded exact-name scan under the pinned parent.
    ///
    /// # Errors
    /// Invalid exact parent ID or name.
    pub fn new(parent_id: &str, name: &str) -> Result<Self> {
        validate_id(parent_id)?;
        validate_name(name)?;
        Ok(Self {
            parent_id: parent_id.to_owned(),
            name: name.to_owned(),
            pages: 0,
            next_page_token: None,
            seen_tokens: BTreeSet::new(),
            files: Vec::new(),
        })
    }

    /// None only before the first page or after a complete lookup.
    #[must_use]
    pub fn next_page_token(&self) -> Option<&str> {
        self.next_page_token.as_deref()
    }

    /// A first page with no token must still be fetched; until then this is
    /// false even if `next_page_token()` is None.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.pages != 0 && self.next_page_token.is_none()
    }

    /// Describe the next page in this exact-name scan.
    ///
    /// # Errors
    /// Scan is already complete or exceeds its page bound.
    pub fn next_request(&self) -> Result<DriveRequest> {
        if self.is_complete() || self.pages >= MAX_SIBLING_PAGES {
            return Err(DriveError::Pagination);
        }
        let query = format!(
            "{} in parents and name = {} and trashed = false",
            query_literal(&self.parent_id),
            query_literal(&self.name),
        );
        list_request(
            &query,
            u16::try_from(MAX_SIBLINGS).map_err(|_| DriveError::Pagination)?,
            self.next_page_token(),
        )
    }

    /// Consume the response to the exact requested page. Fail closed on
    /// missing fields, incompleteSearch, cycles, off-query results, duplicate
    /// file IDs or a cumulative 33rd sibling, before mutating the inventory.
    ///
    /// # Errors
    /// Incomplete/malformed page, invalid cursor, duplicate ID or sibling cap.
    pub fn push_page(&mut self, requested_token: Option<&str>, body: &[u8]) -> Result<()> {
        if self.is_complete()
            || self.pages >= MAX_SIBLING_PAGES
            || requested_token != self.next_page_token()
        {
            return Err(DriveError::Pagination);
        }
        let page = parse_file_list_page(body)?;
        if self.files.len() + page.files.len() > MAX_SIBLINGS {
            return Err(DriveError::SiblingLimit);
        }
        if let Some(next) = &page.next_page_token
            && (self.seen_tokens.contains(next) || self.pages + 1 == MAX_SIBLING_PAGES)
        {
            return Err(DriveError::Pagination);
        }
        // Drive resolves the special My Drive root alias in the query but
        // returns the real, opaque parent ID in metadata. Only that exact
        // root-scoped query may establish the first edge without knowing the
        // physical root ID in advance (files/root can be hidden by drive.file).
        let mut root_parent = self.files.first().and_then(|file| file.parents.first());
        for file in &page.files {
            if file.name != self.name
                || !matches_listed_parent(&self.parent_id, file)
                || file.trashed
                || file.id == "root"
            {
                return Err(DriveError::Identity);
            }
            if self.parent_id == "root" {
                let parent = &file.parents[0];
                if root_parent.is_some_and(|previous| previous != parent) {
                    return Err(DriveError::Identity);
                }
                root_parent = Some(parent);
            }
            if self.files.iter().any(|previous| previous.id == file.id) {
                return Err(DriveError::DuplicateFile);
            }
        }
        if let Some(next) = &page.next_page_token {
            self.seen_tokens.insert(next.clone());
        }
        self.pages += 1;
        self.next_page_token = page.next_page_token;
        self.files.extend(page.files);
        Ok(())
    }

    /// Return a completed exact-name scan, never partial evidence.
    ///
    /// # Errors
    /// The exact-name scan has not consumed all pages.
    pub fn finish(self) -> Result<ExactNameSiblings> {
        if !self.is_complete() {
            return Err(DriveError::Pagination);
        }
        Ok(ExactNameSiblings {
            parent_id: self.parent_id,
            name: self.name,
            files: self.files,
        })
    }
}

/// All physical siblings returned by one complete exact-name lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactNameSiblings {
    parent_id: String,
    name: String,
    files: Vec<DriveFileMetadata>,
}

impl ExactNameSiblings {
    /// All physical files returned by the exact-name lookup.
    #[must_use]
    pub fn files(&self) -> &[DriveFileMetadata] {
        &self.files
    }

    /// Resolve a directory only if the name is unambiguous. An empty fully
    /// paginated result is distinct from a wrong-typed or duplicate sibling.
    ///
    /// # Errors
    /// More than one sibling or a non-folder sibling.
    pub fn unique_folder(&self) -> Result<Option<&DriveFileMetadata>> {
        match self.files.as_slice() {
            [] => Ok(None),
            [file] if file.is_folder() => Ok(Some(file)),
            _ => Err(DriveError::FolderChain),
        }
    }
}

/// A pinned path segment and expected physical folder ID.
#[derive(Debug, Clone, Copy)]
pub struct FolderEdge<'a> {
    /// Exact provider-visible name.
    pub name: &'a str,
    /// Pinned physical folder identifier.
    pub folder_id: &'a str,
}

/// Validate the parent of an entry from an actual parent-scoped Drive list.
/// Only the My Drive root alias has an opaque returned parent ID. This is
/// not a substitute for querying the parent; do not use it to authorize a
/// standalone metadata GET or a create response.
#[must_use]
pub fn matches_listed_parent(parent_id: &str, file: &DriveFileMetadata) -> bool {
    if parent_id == "root" {
        file.drive_id.is_none() && file.parents.len() == 1
    } else {
        file.parents.as_slice() == [parent_id]
    }
}

/// Validate a freshly fetched metadata record for the enrolled root. The
/// root's own parent is outside this anchored chain.
///
/// # Errors
/// Invalid root identity, drive alias or folder/trash state.
pub fn validate_root_folder(root_id: &str, root: &DriveFileMetadata) -> Result<()> {
    validate_id(root_id)?;
    if (root_id == "root" && root.drive_id.is_some())
        || (root_id != "root" && root.id != root_id)
        || root.trashed
        || !root.is_folder()
    {
        return Err(DriveError::FolderChain);
    }
    Ok(())
}

/// Verify every edge of a pinned root-to-parent path by fresh, *complete*
/// exact-name sibling lookups, in order. Reject missing/duplicate/moved
/// folders, wrong root, wrong lookup/ID, cycles or a different shared-drive
/// identity. Return the verified parent ID; callers repeat these checks
/// after readback and never promote a cached path on partial observations.
///
/// # Errors
/// Missing, ambiguous, moved, cyclic or cross-drive folder chain.
pub fn verify_rooted_folder_chain<'a>(
    root_id: &'a str,
    root: &DriveFileMetadata,
    expected: &[FolderEdge<'a>],
    observed: &[ExactNameSiblings],
) -> Result<&'a str> {
    validate_root_folder(root_id, root)?;
    if expected.len() != observed.len() || expected.len() > MAX_FOLDER_DEPTH {
        return Err(DriveError::FolderChain);
    }
    let mut parent = root_id;
    let mut seen = BTreeSet::from([root_id, root.id.as_str()]);
    for (edge, siblings) in expected.iter().zip(observed) {
        validate_name(edge.name)?;
        validate_id(edge.folder_id)?;
        if siblings.parent_id != parent
            || siblings.name != edge.name
            || !seen.insert(edge.folder_id)
        {
            return Err(DriveError::FolderChain);
        }
        let folder = siblings.unique_folder()?.ok_or(DriveError::FolderChain)?;
        if folder.id != edge.folder_id
            || folder.drive_id != root.drive_id
            || (parent == "root" && root.id != "root" && folder.parents != [root.id.as_str()])
        {
            return Err(DriveError::FolderChain);
        }
        if parent == "root" {
            // When root metadata itself used the alias, the first successful
            // root query still supplies the physical parent for cycle checks.
            if folder.parents[0] == folder.id {
                return Err(DriveError::FolderChain);
            }
            seen.insert(folder.parents[0].as_str());
        }
        parent = edge.folder_id;
    }
    Ok(parent)
}

#[cfg(test)]
mod tests;

/// Check the explicit read-only metadata/revision and create-only operation
/// allowlist. Permanent deletion, arbitrary PATCH/replacement and other
/// mutation paths are never authorized by this helper.
/// # Errors
/// Method/path is outside the allowed Drive v3 operations.
pub fn validate_google_drive_operation_allowed(
    method: &str,
    path: &str,
) -> std::result::Result<(), &'static str> {
    let path = path.trim_start_matches('/');
    let (base, query) = path.split_once('?').unwrap_or((path, ""));
    if method.eq_ignore_ascii_case("DELETE") {
        return Err("Google Drive permanent DELETE is forbidden by G5 capability isolation");
    }
    let allowed = if method.eq_ignore_ascii_case("GET") {
        if base == "drive/v3/about" {
            matches!(query, "fields=storageQuota" | "fields=user(permissionId)")
        } else if let Some(suffix) = base.strip_prefix("drive/v3/files") {
            if suffix.is_empty() {
                true
            } else if let Some(suffix) = suffix.strip_prefix('/') {
                let parts: Vec<_> = suffix.split('/').collect();
                match parts.as_slice() {
                    [id] => validate_id(id).is_ok(),
                    [id, "revisions", rev] => validate_id(id).is_ok() && validate_id(rev).is_ok(),
                    _ => false,
                }
            } else {
                false
            }
        } else {
            false
        }
    } else if method.eq_ignore_ascii_case("POST") {
        base == "upload/drive/v3/files" && query.split('&').any(|q| q == "uploadType=resumable")
    } else {
        false
    };
    if allowed {
        Ok(())
    } else {
        Err("Google Drive endpoint path is outside the V2 byte-mover allowlist")
    }
}
