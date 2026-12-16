//! Token-free Open API wire models shared by the native and Worker adapters.
use super::{AliyunError, MAX_PARTS, Result, validate_provider_id};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// Partial file record returned by list/complete operations.
#[derive(Clone, Debug, Deserialize)]
pub struct FileRecord {
    /// Exact provider file identifier.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub file_id: String,
    /// Exact provider-visible name.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    /// Alternate name returned by the provider.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub file_name: String,
    /// Exact byte length in the projected wire type.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub size: i64,
    /// Provider content identity/hash.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub content_hash: String,
    #[serde(
        rename = "type",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    /// Provider file or folder type.
    pub kind: String,
}

impl FileRecord {
    /// Choose the provider name or its alternate wire spelling.
    #[must_use]
    pub fn effective_name(&self) -> &str {
        if self.name.is_empty() {
            &self.file_name
        } else {
            &self.name
        }
    }
}

/// Token-free exact folder page request.
#[derive(Debug, Serialize)]
pub struct ListRequest<'a> {
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: &'a str,
    /// Exact parent folder identity.
    pub parent_file_id: &'a str,
    /// Maximum number of returned entries per page.
    pub limit: u16,
    /// Opaque listing cursor (empty on the first page).
    pub marker: &'a str,
    /// Provider list ordering field.
    pub order_by: &'static str,
    /// Provider list ordering direction.
    pub order_direction: &'static str,
}

/// One provider folder listing page.
#[derive(Debug, Deserialize)]
pub struct ListResponse {
    /// Physical listed records.
    #[serde(default)]
    pub items: Vec<FileRecord>,
    /// Opaque next-page cursor, empty at end.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub next_marker: String,
}

/// Create one exact folder name, always using refuse semantics.
#[derive(Debug, Serialize)]
pub struct CreateFolderRequest<'a> {
    drive_id: &'a str,
    parent_file_id: &'a str,
    name: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    check_name_mode: &'static str,
}

impl<'a> CreateFolderRequest<'a> {
    /// Construct a create-only folder request.
    /// # Errors
    /// Invalid drive, parent or name.
    pub fn new(drive_id: &'a str, parent_file_id: &'a str, name: &'a str) -> Result<Self> {
        validate_create_target(drive_id, parent_file_id, name)?;
        Ok(Self {
            drive_id,
            parent_file_id,
            name,
            kind: "folder",
            check_name_mode: "refuse",
        })
    }
}

fn validate_create_target(drive_id: &str, parent_file_id: &str, name: &str) -> Result<()> {
    validate_provider_id(drive_id)?;
    validate_provider_id(parent_file_id)?;
    if name.is_empty()
        || name.len() > 1024
        || matches!(name, "." | "..")
        || name.chars().any(char::is_control)
        || name.contains(['/', '\\'])
    {
        return Err(AliyunError::Identity);
    }
    Ok(())
}

/// Request one numbered multipart part.
#[derive(Clone, Debug, Serialize)]
pub struct PartRequest {
    /// One-based multipart part number.
    pub part_number: u32,
}

/// Exact multipart create-only file request. Neither rapid-upload hash
/// fields nor overwrite/auto-rename modes exist in this request model.
#[derive(Debug, Serialize)]
pub struct CreateFileRequest<'a> {
    drive_id: &'a str,
    parent_file_id: &'a str,
    name: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    check_name_mode: &'static str,
    size: u64,
    part_info_list: Vec<PartRequest>,
}

impl<'a> CreateFileRequest<'a> {
    /// Create exactly one file, with a sequential 1..=N provider part list.
    /// # Errors
    /// Invalid create target, size or part count.
    pub fn new(
        drive_id: &'a str,
        parent_file_id: &'a str,
        name: &'a str,
        size: u64,
        total_parts: u32,
    ) -> Result<Self> {
        validate_create_target(drive_id, parent_file_id, name)?;
        if !(1..=MAX_PARTS).contains(&total_parts) || (size == 0 && total_parts != 1) {
            return Err(AliyunError::Part);
        }
        Ok(Self {
            drive_id,
            parent_file_id,
            name,
            kind: "file",
            check_name_mode: "refuse",
            size,
            part_info_list: (1..=total_parts)
                .map(|part_number| PartRequest { part_number })
                .collect(),
        })
    }
}

/// Provider part information, possibly including a signed URL.
#[derive(Clone, Deserialize)]
pub struct PartInformation {
    /// One-based multipart part number.
    pub part_number: u32,
    /// Opaque signed PUT capability (redacted in Debug).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub upload_url: String,
    /// Provider entity tag.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub etag: String,
}

/// Raw create response; classify it before treating it as a new session.
#[derive(Deserialize)]
pub struct CreateFileResponse {
    /// Provider drive identity or explicit My Drive expectation.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub drive_id: String,
    /// Exact provider file identifier.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub file_id: String,
    /// Provider multipart upload capability; never log it.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub upload_id: String,
    /// Whether the provider attempted forbidden rapid upload.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rapid_upload: bool,
    /// Aliyun may return an existing file record with HTTP 200 rather than a
    /// conflict when `check_name_mode=refuse` finds the exact name.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub exist: bool,
    /// Exact numbered part inventory.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub part_info_list: Vec<PartInformation>,
}

/// Request fresh URLs for exact parts of one existing multipart session.
#[derive(Serialize)]
pub struct GetUploadUrlRequest<'a> {
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: &'a str,
    /// Exact provider file identifier.
    pub file_id: &'a str,
    /// Provider multipart upload capability; never log it.
    pub upload_id: &'a str,
    /// Exact numbered part inventory.
    pub part_info_list: Vec<PartRequest>,
}

/// Raw provider part URL refresh response.
#[derive(Deserialize)]
pub struct GetUploadUrlResponse {
    /// Exact provider file identifier.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub file_id: String,
    /// Provider multipart upload capability; never log it.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub upload_id: String,
    /// Exact numbered part inventory.
    #[serde(default)]
    pub part_info_list: Vec<PartInformation>,
}

/// Complete the exact previously created multipart session.
#[derive(Serialize)]
pub struct CompleteFileRequest<'a> {
    /// Exact drive ID.
    #[serde(rename = "drive_id")]
    pub drive: &'a str,
    /// Exact file ID.
    #[serde(rename = "file_id")]
    pub file: &'a str,
    /// Exact incomplete upload ID.
    #[serde(rename = "upload_id")]
    pub upload: &'a str,
}

/// Mint a download capability with an explicit requested lifetime.
#[derive(Debug, Serialize)]
pub struct DownloadUrlRequest<'a> {
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: &'a str,
    /// Exact provider file identifier.
    pub file_id: &'a str,
    /// Requested download URL lifetime in seconds (caller owns cache).
    pub expire_sec: u32,
}

/// Raw signed download response; validate direction and origin before use.
#[derive(Deserialize)]
pub struct DownloadUrlResponse {
    /// Sensitive request or signed data URL; never log it.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub url: String,
}

/// Provider error code projection, omitting arbitrary response messages.
#[derive(Debug, Deserialize)]
pub struct ProviderErrorResponse {
    /// Provider error code (not message text).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub code: String,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Token-free exact file metadata or implicit-TTL download URL request body.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct FileRequest<'a> {
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: &'a str,
    /// Exact provider file identifier.
    pub file_id: &'a str,
}

/// Empty request body for user/getDriveInfo.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct GetDriveInfoRequest {}

/// Logical drive partition identifiers, including null-as-absent fields.
#[derive(Clone, Debug, Deserialize)]
pub struct GetDriveInfoResponse {
    /// Resource drive identifier.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub resource_drive_id: String,
    /// Backup drive identifier.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub backup_drive_id: String,
    /// Default drive identifier.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub default_drive_id: String,
}

/// Full immutable openFile/get identity projection used by revision-pinned reads.
#[derive(Clone, Debug, Deserialize)]
pub struct AliyunFileMetadata {
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: String,
    /// Exact provider file identifier.
    pub file_id: String,
    /// Exact parent folder identity.
    pub parent_file_id: String,
    /// Exact provider-visible name.
    pub name: String,
    /// Immutable provider revision identifier.
    pub revision_id: String,
    /// Provider content identity/hash.
    pub content_hash: String,
    /// Exact byte length in the projected wire type.
    pub size: u64,
    /// Observed trash state (explicit where projected).
    #[serde(default)]
    pub trashed: Option<bool>,
    /// Provider status or HTTP code.
    #[serde(default)]
    pub status: Option<String>,
}

impl fmt::Debug for PartInformation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PartInformation([REDACTED])")
    }
}

impl fmt::Debug for CreateFileResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CreateFileResponse([REDACTED])")
    }
}

impl fmt::Debug for GetUploadUrlRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GetUploadUrlRequest([REDACTED])")
    }
}

impl fmt::Debug for GetUploadUrlResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GetUploadUrlResponse([REDACTED])")
    }
}

impl fmt::Debug for CompleteFileRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompleteFileRequest([REDACTED])")
    }
}

impl fmt::Debug for DownloadUrlResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DownloadUrlResponse([REDACTED])")
    }
}
