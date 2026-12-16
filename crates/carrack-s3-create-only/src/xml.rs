//! Bounded streaming XML fields for the closed S3 operations.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::{
    IncompleteMultipartUpload, MAX_LIST_KEYS, MAX_LIST_XML_BYTES, MAX_RESULT_XML_BYTES, Result,
    S3Error, normalize_etag, valid_visible_ascii, validate_cursor, validate_key,
    validate_upload_id,
};
use quick_xml::{Reader, events::Event};

type Fields = BTreeMap<&'static str, String>;

struct Inventory {
    fields: Fields,
    entries: Vec<Fields>,
}

fn field_name(names: &[&'static str], name: &[u8]) -> Option<&'static str> {
    names.iter().copied().find(|key| key.as_bytes() == name)
}

fn required<'a>(fields: &'a Fields, name: &str) -> Result<&'a str> {
    fields.get(name).map(String::as_str).ok_or(S3Error::Xml)
}

fn optional(fields: &Fields, name: &str) -> Option<String> {
    fields.get(name).cloned()
}

fn truncated(fields: &Fields) -> Result<bool> {
    match required(fields, "IsTruncated")? {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(S3Error::Xml),
    }
}

// Extract only direct fields belonging to the expected response or inventory
// entry, never an arbitrary descendant. No DOM, serde, DTD or unbounded
// expansion. The body length, nesting and number of records are all bounded.
#[expect(
    clippy::too_many_lines,
    reason = "one streaming pass validates XML framing and extracts selected fields"
)]
fn scan(
    xml: &[u8],
    root: &[u8],
    limit: usize,
    top: &[&'static str],
    record: Option<(&str, &[&'static str])>,
) -> Result<Inventory> {
    if xml.len() > limit {
        return Err(S3Error::ResponseTooLarge);
    }
    let xml = std::str::from_utf8(xml).map_err(|_| S3Error::Xml)?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut depth = 0_usize;
    let mut seen_root = false;
    let mut seen_decl = false;
    let mut fields = Fields::new();
    let mut entries = Vec::new();
    let mut entry = None::<Fields>;
    let mut capture = None::<(&'static str, String)>;
    loop {
        match reader.read_event().map_err(|_| S3Error::Xml)? {
            Event::Start(start) => {
                if capture.is_some() {
                    return Err(S3Error::Xml);
                }
                for attribute in start.attributes() {
                    attribute.map_err(|_| S3Error::Xml)?;
                }
                let local = start.local_name();
                let name = local.as_ref();
                if depth == 0 {
                    if seen_root || name != root {
                        return Err(S3Error::Xml);
                    }
                    seen_root = true;
                } else if name == b"Error" {
                    // Includes Error nested inside a nominal success document.
                    return Err(S3Error::Xml);
                } else if depth == 1 {
                    if record.is_some_and(|(tag, _)| tag.as_bytes() == name) {
                        if entries.len() == usize::from(MAX_LIST_KEYS) {
                            return Err(S3Error::ListPage);
                        }
                        entry = Some(Fields::new());
                    } else if let Some(field) = field_name(top, name) {
                        capture = Some((field, String::new()));
                    }
                } else if depth == 2
                    && entry.is_some()
                    && let Some((_, names)) = record
                    && let Some(field) = field_name(names, name)
                {
                    capture = Some((field, String::new()));
                }
                depth += 1;
                if depth > 32 {
                    return Err(S3Error::Xml);
                }
            }
            Event::End(_) => {
                if let Some((field, value)) = capture.take() {
                    let target = if depth == 2 {
                        &mut fields
                    } else {
                        entry.as_mut().ok_or(S3Error::Xml)?
                    };
                    if target.insert(field, value).is_some() {
                        return Err(S3Error::Xml);
                    }
                }
                if depth == 2
                    && let Some(item) = entry.take()
                {
                    entries.push(item);
                }
                depth = depth.checked_sub(1).ok_or(S3Error::Xml)?;
            }
            Event::Text(text) => {
                let text = text.decode().map_err(|_| S3Error::Xml)?;
                if let Some((_, value)) = &mut capture {
                    value.push_str(&text);
                } else if (depth <= 1 || (depth == 2 && entry.is_some()))
                    && !text.bytes().all(|b| b.is_ascii_whitespace())
                {
                    return Err(S3Error::Xml);
                }
            }
            Event::CData(text) => {
                if depth == 0 {
                    return Err(S3Error::Xml);
                }
                if let Some((_, value)) = &mut capture {
                    value.push_str(&text.decode().map_err(|_| S3Error::Xml)?);
                } else if depth == 1 || (depth == 2 && entry.is_some()) {
                    return Err(S3Error::Xml);
                }
            }
            Event::GeneralRef(reference) => {
                if depth == 0 {
                    return Err(S3Error::Xml);
                }
                let escaped = format!("&{};", reference.decode().map_err(|_| S3Error::Xml)?);
                let decoded = quick_xml::escape::unescape(&escaped).map_err(|_| S3Error::Xml)?;
                if let Some((_, value)) = &mut capture {
                    value.push_str(&decoded);
                } else if depth == 1 || (depth == 2 && entry.is_some()) {
                    return Err(S3Error::Xml);
                }
            }
            Event::Decl(_) if !seen_root && !seen_decl => seen_decl = true,
            Event::Comment(_) => {}
            Event::Eof => break,
            // Empty is expanded into Start/End. Reject DTDs, extra declarations
            // and unexpected processing instructions rather than interpreting them.
            _ => return Err(S3Error::Xml),
        }
    }
    if !seen_root || depth != 0 {
        return Err(S3Error::Xml);
    }
    Ok(Inventory { fields, entries })
}

fn multipart_fields(xml: &[u8], root: &[u8], field: &'static str) -> Result<Fields> {
    Ok(scan(
        xml,
        root,
        MAX_RESULT_XML_BYTES,
        &["Bucket", "Key", field],
        None,
    )?
    .fields)
}

/// Reject HTTP 200 Error documents and extract a validated multipart upload ID.
/// The R2-compatible minimal response may omit bucket/key.
/// # Errors
/// Unexpected XML framing, invalid/missing upload ID or oversized response.
pub fn parse_create_multipart_upload_id(xml: &[u8]) -> Result<String> {
    let fields = multipart_fields(xml, b"InitiateMultipartUploadResult", "UploadId")?;
    let upload_id = required(&fields, "UploadId")?;
    validate_upload_id(upload_id)?;
    Ok(upload_id.to_owned())
}

/// Parse init and require exact returned bucket/key binding (Pika).
/// # Errors
/// Invalid XML, upload identity, or mismatched bucket/key.
pub fn parse_create_multipart_upload_result(
    xml: &[u8],
    expected_bucket: &str,
    expected_key: &str,
) -> Result<IncompleteMultipartUpload> {
    let fields = multipart_fields(xml, b"InitiateMultipartUploadResult", "UploadId")?;
    if required(&fields, "Bucket")? != expected_bucket || required(&fields, "Key")? != expected_key
    {
        return Err(S3Error::UploadId);
    }
    IncompleteMultipartUpload::new(
        expected_bucket,
        expected_key,
        required(&fields, "UploadId")?,
    )
}

/// Extract the complete result `ETag` from a bounded success XML document.
/// A root or nested Error element is always rejected, even at HTTP 200.
/// # Errors
/// Unexpected/malformed XML, missing/invalid `ETag`, or oversized body.
pub fn parse_complete_multipart_etag(xml: &[u8]) -> Result<String> {
    parse_complete_multipart_etag_optional(xml)?.ok_or(S3Error::Etag)
}

/// Parse a well-formed success document with an optional `ETag`. A caller with
/// a separately validated HTTP `ETag` may accept an omitted XML `ETag`.
/// # Errors
/// Malformed/oversized XML, nested Error, or invalid `ETag`.
pub fn parse_complete_multipart_etag_optional(xml: &[u8]) -> Result<Option<String>> {
    let fields = multipart_fields(xml, b"CompleteMultipartUploadResult", "ETag")?;
    fields.get("ETag").map(|v| normalize_etag(v)).transpose()
}

/// Require complete result bucket/key to match the bound upload.
/// # Errors
/// Invalid XML or `ETag`, or a mismatching upload target.
pub fn parse_complete_multipart_upload_result(
    xml: &[u8],
    upload: &IncompleteMultipartUpload,
) -> Result<String> {
    let fields = multipart_fields(xml, b"CompleteMultipartUploadResult", "ETag")?;
    if required(&fields, "Bucket")? != upload.bucket() || required(&fields, "Key")? != upload.key()
    {
        return Err(S3Error::UploadId);
    }
    normalize_etag(required(&fields, "ETag")?)
}

/// Physical object metadata, including opaque provider checksums (which are
/// not necessarily whole-object proofs for multipart data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedObject {
    /// Exact decoded key.
    pub key: String,
    /// Strong unquoted `ETag`.
    pub etag: String,
    /// Exact byte count.
    pub size: u64,
    /// Optional provider version.
    pub version_id: Option<String>,
    /// Optional provider SHA-256 checksum.
    pub checksum_sha256: Option<String>,
}

/// One bounded flat object-list page.
#[derive(Clone, PartialEq, Eq)]
pub struct ListObjectsPage {
    /// Physical objects (no grouped prefixes).
    pub objects: Vec<ListedObject>,
    /// Whether additional pages are required.
    pub is_truncated: bool,
    /// Opaque continuation capability.
    pub next_continuation_token: Option<String>,
}

impl fmt::Debug for ListObjectsPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListObjectsPage")
            .field("object_count", &self.objects.len())
            .field("is_truncated", &self.is_truncated)
            .finish_non_exhaustive()
    }
}

/// Parse one complete flat listing, rejecting grouped or encoded keys,
/// missing flags, inconsistent cursor/count and duplicate physical keys.
/// # Errors
/// Invalid or oversized XML, ambiguous fields or inconsistent listing.
pub fn parse_list_objects_v2(xml: &[u8]) -> Result<ListObjectsPage> {
    let Inventory { fields, entries } = scan(
        xml,
        b"ListBucketResult",
        MAX_LIST_XML_BYTES,
        &[
            "IsTruncated",
            "NextContinuationToken",
            "KeyCount",
            "CommonPrefixes",
            "EncodingType",
        ],
        Some((
            "Contents",
            &["Key", "ETag", "Size", "VersionId", "ChecksumSHA256"],
        )),
    )?;
    let is_truncated = truncated(&fields)?;
    let next_continuation_token = optional(&fields, "NextContinuationToken");
    if fields
        .get("KeyCount")
        .is_some_and(|v| v.parse::<usize>().ok() != Some(entries.len()))
        || fields.contains_key("CommonPrefixes")
        || fields.contains_key("EncodingType")
        || is_truncated != next_continuation_token.is_some()
    {
        return Err(S3Error::ListPage);
    }
    if let Some(token) = &next_continuation_token {
        validate_cursor(token)?;
    }
    let mut objects = Vec::with_capacity(entries.len());
    let mut keys = BTreeSet::new();
    for entry in entries {
        let key = required(&entry, "Key")?.to_owned();
        let etag = normalize_etag(required(&entry, "ETag")?)?;
        let size = required(&entry, "Size")?;
        if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
            return Err(S3Error::ListPage);
        }
        let size = size.parse().map_err(|_| S3Error::ListPage)?;
        let version_id = optional(&entry, "VersionId");
        let checksum_sha256 = optional(&entry, "ChecksumSHA256");
        if key.is_empty()
            || key.len() > 1024
            || key.chars().any(char::is_control)
            || !keys.insert(key.clone())
            || version_id
                .as_ref()
                .is_some_and(|s| !valid_visible_ascii(s, 1024))
            || checksum_sha256
                .as_ref()
                .is_some_and(|s| !valid_visible_ascii(s, 256))
        {
            return Err(S3Error::ListPage);
        }
        objects.push(ListedObject {
            key,
            etag,
            size,
            version_id,
            checksum_sha256,
        });
    }
    Ok(ListObjectsPage {
        objects,
        is_truncated,
        next_continuation_token,
    })
}

/// Incomplete multipart listing entry; a session ID is sensitive.
#[derive(Clone, PartialEq, Eq)]
pub struct ListedMultipartUpload {
    /// Physical key of an unfinished upload.
    pub key: String,
    /// Provider multipart session ID.
    pub upload_id: String,
}
impl fmt::Debug for ListedMultipartUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListedMultipartUpload([REDACTED])")
    }
}

/// One bounded page of unfinished uploads, never object-deletion authority.
#[derive(Clone, PartialEq, Eq)]
pub struct ListMultipartUploadsPage {
    /// Explicitly returned requested prefix.
    pub prefix: String,
    /// Whether this page is incomplete.
    pub is_truncated: bool,
    /// Incomplete upload identities.
    pub uploads: Vec<ListedMultipartUpload>,
    /// Cursor for the next page's key.
    pub next_key_marker: Option<String>,
    /// Cursor for the next page's upload ID.
    pub next_upload_id_marker: Option<String>,
}

impl fmt::Debug for ListMultipartUploadsPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListMultipartUploadsPage")
            .field("upload_count", &self.uploads.len())
            .field("is_truncated", &self.is_truncated)
            .finish_non_exhaustive()
    }
}

/// Parse a bounded, explicit-prefix multipart inventory. A missing root,
/// prefix, truncation flag or malformed entry never proves absence.
/// # Errors
/// Malformed/ambiguous XML, invalid session, oversized or inconsistent page.
pub fn parse_list_multipart_uploads(xml: &[u8]) -> Result<ListMultipartUploadsPage> {
    let Inventory { fields, entries } = scan(
        xml,
        b"ListMultipartUploadsResult",
        MAX_LIST_XML_BYTES,
        &[
            "Prefix",
            "IsTruncated",
            "NextKeyMarker",
            "NextUploadIdMarker",
            "CommonPrefixes",
            "EncodingType",
        ],
        Some(("Upload", &["Key", "UploadId"])),
    )?;
    if fields.contains_key("CommonPrefixes") || fields.contains_key("EncodingType") {
        return Err(S3Error::ListPage);
    }
    let prefix = required(&fields, "Prefix")?.to_owned();
    let is_truncated = truncated(&fields)?;
    let next_key_marker = optional(&fields, "NextKeyMarker").filter(|s| !s.is_empty());
    let next_upload_id_marker = optional(&fields, "NextUploadIdMarker").filter(|s| !s.is_empty());
    if is_truncated && next_key_marker.is_none()
        || !is_truncated && (next_key_marker.is_some() || next_upload_id_marker.is_some())
    {
        return Err(S3Error::ListPage);
    }
    if let Some(marker) = &next_key_marker {
        validate_key(marker)?;
    }
    if let Some(id) = &next_upload_id_marker {
        validate_upload_id(id)?;
    }
    let mut uploads = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for entry in entries {
        let key = required(&entry, "Key")?.to_owned();
        let upload_id = required(&entry, "UploadId")?.to_owned();
        validate_key(&key)?;
        validate_upload_id(&upload_id)?;
        if !key.starts_with(&prefix) || !seen.insert((key.clone(), upload_id.clone())) {
            return Err(S3Error::ListPage);
        }
        uploads.push(ListedMultipartUpload { key, upload_id });
    }
    Ok(ListMultipartUploadsPage {
        prefix,
        is_truncated,
        uploads,
        next_key_marker,
        next_upload_id_marker,
    })
}

/// Reduces an S3 error response to its bounded provider code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ErrorResponse {
    /// Provider code only.
    pub code: String,
}

/// Parse only a well-formed S3 Error code; discard messages and echoed data.
/// # Errors
/// Invalid XML, missing/invalid code, or oversized response.
pub fn parse_s3_error(xml: &[u8]) -> Result<S3ErrorResponse> {
    let fields = scan(xml, b"Error", MAX_RESULT_XML_BYTES, &["Code"], None)?.fields;
    let code = required(&fields, "Code")?;
    if code.is_empty() || code.len() > 128 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(S3Error::Xml);
    }
    Ok(S3ErrorResponse {
        code: code.to_owned(),
    })
}

/// Narrow classification used to trigger caller-owned reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3FailureKind {
    /// Conditional creation did not win.
    CreateConflict,
    /// The request-start capability expired.
    ExpiredRequest,
    /// Any other or unproven failure.
    Other,
}

/// Classify only the exact typed HTTP/XML combination.
#[must_use]
pub fn classify_s3_failure(status: u16, xml: &[u8]) -> S3FailureKind {
    if status == 412 {
        return S3FailureKind::CreateConflict;
    }
    let Ok(error) = parse_s3_error(xml) else {
        return S3FailureKind::Other;
    };
    match (status, error.code.as_str()) {
        (
            409,
            "ObjectLockedByBucketPolicy" | "ConditionalRequestConflict" | "PreconditionFailed",
        ) => S3FailureKind::CreateConflict,
        (403, "ExpiredRequest") => S3FailureKind::ExpiredRequest,
        _ => S3FailureKind::Other,
    }
}
