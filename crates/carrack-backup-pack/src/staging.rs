//! Per-dataset and per-collector V2 R2 staging and `ArchiveSink` key layout contracts.
//!
//! Enforces strict per-dataset `<physical_root_slug>` and per-`(executor_id,
//! executor_generation)` prefix isolation plus immutable `incarnation_id`
//! object keys so distinct datasets and collectors can never collide and
//! delayed R2 deletes can never wipe newly re-uploaded identical bytes.

use sha2::{Digest as _, Sha256};

use crate::PackError;
use crate::hash::validate_sha256;

const RESERVED_V2_ROOTS: [&str; 3] = ["v2/ingest/", "v2/packs/", "v2/blobs/"];
const RESERVED_V2_SUBPATHS: [&str; 3] = ["/v2/ingest/", "/v2/packs/", "/v2/blobs/"];
const RESERVED_V2_DATASET_CHILDREN: [&str; 3] = ["ingest/", "packs/", "blobs/"];
const MAX_ARCHIVE_ID_BYTES: usize = 128;
const MAX_PHYSICAL_ROOT_SLUG_BYTES: usize = 63;

/// Validates a single-segment ASCII physical root slug matching
/// `^[a-z0-9][a-z0-9._-]{0,62}$` (and rejecting reserved segment `v2`).
///
/// Decoupled from legacy Migration `0111` cryptographic `archive_id` values
/// (which permit UTF-8 and `/` up to 128 bytes) so physical R2 and `ArchiveSink`
/// paths can never contain path separators, traversal, or ambiguous aliasing.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `slug` is empty, exceeds 63 bytes,
/// starts with punctuation, contains disallowed characters, or equals `v2`.
pub fn validate_physical_root_slug(slug: &str) -> Result<(), PackError> {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PHYSICAL_ROOT_SLUG_BYTES {
        return Err(PackError::InvalidInput(
            "physical_root_slug must be 1..=63 ASCII bytes".to_owned(),
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(PackError::InvalidInput(
            "physical_root_slug must start with lowercase ASCII alphanumeric".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(PackError::InvalidInput(
            "physical_root_slug must contain only [a-z0-9._-]".to_owned(),
        ));
    }
    if slug == "v2" {
        return Err(PackError::InvalidInput(
            "physical_root_slug must not equal reserved segment v2".to_owned(),
        ));
    }
    Ok(())
}

/// Derives the canonical single-segment ASCII `physical_root_slug` for one
/// validated cryptographic `archive_id` (`<= 128` UTF-8 bytes, no NUL/control
/// characters).
///
/// Compliant archive IDs return verbatim; legacy archive IDs containing
/// uppercase letters, slashes, colons, non-ASCII text, or lengths `64..=128`
/// map deterministically to `arch-<sha256[..16]>`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `archive_id` violates the Migration
/// `0111` keyring identity bounds (`1..=128` UTF-8 bytes, non-blank, no NUL or
/// ASCII control characters).
pub fn canonical_physical_root_slug(archive_id: &str) -> Result<String, PackError> {
    if archive_id.trim().is_empty()
        || archive_id.len() > MAX_ARCHIVE_ID_BYTES
        || archive_id.bytes().any(|b| b <= 0x1f || b == 0x7f)
    {
        return Err(PackError::InvalidInput(
            "archive_id must be non-blank, <= 128 UTF-8 bytes, and contain no control characters"
                .to_owned(),
        ));
    }
    if validate_physical_root_slug(archive_id).is_ok() {
        return Ok(archive_id.to_owned());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"carrack-physical-root-slug/v1\0");
    hasher.update(archive_id.as_bytes());
    let digest = hex::encode(hasher.finalize());
    Ok(format!("arch-{}", &digest[..16]))
}

/// Builds the Phase 2a per-dataset, per-collector `PutObject`-only R2 ingest
/// prefix:
/// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any path component is invalid.
pub fn v2_dataset_collector_ingest_prefix(
    pool_prefix: Option<&str>,
    physical_root_slug: &str,
    executor_id: &str,
    executor_generation: u64,
) -> Result<String, PackError> {
    validate_physical_root_slug(physical_root_slug)?;
    validate_safe_segment("executor_id", executor_id)?;
    if executor_generation == 0 {
        return Err(PackError::InvalidInput(
            "executor_generation must be positive".to_owned(),
        ));
    }
    let base = normalize_pool_prefix(pool_prefix)?;
    Ok(format!(
        "{base}v2/datasets/{physical_root_slug}/ingest/{executor_id}/{executor_generation}/"
    ))
}

/// Builds the exact immutable Phase 2a per-dataset V2 ingest pack object key:
/// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/<sha256[0..2]>/<sha256>-<incarnation>.carrpk`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any component or digest is invalid.
pub fn v2_dataset_ingest_pack_key(
    pool_prefix: Option<&str>,
    physical_root_slug: &str,
    executor_id: &str,
    executor_generation: u64,
    pack_sha256: &str,
    incarnation_id: &str,
) -> Result<String, PackError> {
    validate_sha256("pack sha256", pack_sha256)?;
    validate_safe_segment("incarnation_id", incarnation_id)?;
    let prefix = v2_dataset_collector_ingest_prefix(
        pool_prefix,
        physical_root_slug,
        executor_id,
        executor_generation,
    )?;
    let shard = &pack_sha256[..2];
    Ok(format!(
        "{prefix}{shard}/{pack_sha256}-{incarnation_id}.carrpk"
    ))
}

/// Builds the per-dataset, per-collector prefix for attempt-unique V2 staging
/// uploads:
/// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/attempts/`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any path component is invalid.
pub fn v2_dataset_collector_staging_attempts_prefix(
    pool_prefix: Option<&str>,
    physical_root_slug: &str,
    executor_id: &str,
    executor_generation: u64,
) -> Result<String, PackError> {
    let prefix = v2_dataset_collector_ingest_prefix(
        pool_prefix,
        physical_root_slug,
        executor_id,
        executor_generation,
    )?;
    Ok(format!("{prefix}attempts/"))
}

/// Builds an attempt-unique client staging object key for create-only presigned
/// uploads (`R1`):
/// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/attempts/<attempt_id>/<object_name>`.
///
/// Each upload attempt MUST allocate a fresh `attempt_id` so late in-flight
/// writes can never collide with a successor attempt and unpublished attempts
/// remain unambiguously sweepable once fenced dead in D1.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any path component is invalid.
pub fn v2_dataset_staging_attempt_key(
    pool_prefix: Option<&str>,
    physical_root_slug: &str,
    executor_id: &str,
    executor_generation: u64,
    attempt_id: &str,
    object_name: &str,
) -> Result<String, PackError> {
    validate_safe_segment("attempt_id", attempt_id)?;
    validate_safe_segment("object_name", object_name)?;
    let prefix = v2_dataset_collector_staging_attempts_prefix(
        pool_prefix,
        physical_root_slug,
        executor_id,
        executor_generation,
    )?;
    Ok(format!("{prefix}{attempt_id}/{object_name}"))
}

/// Builds the per-dataset prefix for attempt-unique sealed `CARRENC1`
/// ciphertext uploads (`E1`):
/// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/packs/attempts/`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `pool_prefix` or
/// `physical_root_slug` is invalid.
pub fn v2_dataset_ciphertext_attempts_prefix(
    pool_prefix: Option<&str>,
    physical_root_slug: &str,
) -> Result<String, PackError> {
    validate_physical_root_slug(physical_root_slug)?;
    let base = normalize_pool_prefix(pool_prefix)?;
    Ok(format!(
        "{base}v2/datasets/{physical_root_slug}/packs/attempts/"
    ))
}

/// Builds a fresh per-physical-upload sealed `CARRENC1` ciphertext key (`E1`):
/// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/packs/attempts/<attempt_id>/<physical_upload_id>.carrenc1`.
///
/// Every physical multipart upload to R2 MUST use a fresh `physical_upload_id`
/// because R2 Worker binding `complete()` and unconditional S3
/// `CompleteMultipartUpload` silently replace existing keys.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any path component is invalid.
pub fn v2_dataset_ciphertext_attempt_key(
    pool_prefix: Option<&str>,
    physical_root_slug: &str,
    attempt_id: &str,
    physical_upload_id: &str,
) -> Result<String, PackError> {
    validate_safe_segment("attempt_id", attempt_id)?;
    validate_safe_segment("physical_upload_id", physical_upload_id)?;
    let prefix = v2_dataset_ciphertext_attempts_prefix(pool_prefix, physical_root_slug)?;
    Ok(format!(
        "{prefix}{attempt_id}/{physical_upload_id}.carrenc1"
    ))
}

/// Builds the exact immutable Phase 2a per-dataset V2 compacted pack key:
/// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/packs/<sha256[0..2]>/<sha256>-<incarnation>.carrpk`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any component or digest is invalid.
pub fn v2_dataset_compacted_pack_key(
    pool_prefix: Option<&str>,
    physical_root_slug: &str,
    pack_sha256: &str,
    incarnation_id: &str,
) -> Result<String, PackError> {
    validate_physical_root_slug(physical_root_slug)?;
    validate_sha256("pack sha256", pack_sha256)?;
    validate_safe_segment("incarnation_id", incarnation_id)?;
    let base = normalize_pool_prefix(pool_prefix)?;
    let shard = &pack_sha256[..2];
    Ok(format!(
        "{base}v2/datasets/{physical_root_slug}/packs/{shard}/{pack_sha256}-{incarnation_id}.carrpk"
    ))
}

/// Builds the exact immutable Phase 2a per-dataset V2 standalone blob key:
/// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/blobs/<sha256[0..2]>/<sha256>-<incarnation>`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any component or digest is invalid.
pub fn v2_dataset_standalone_blob_key(
    pool_prefix: Option<&str>,
    physical_root_slug: &str,
    blob_sha256: &str,
    incarnation_id: &str,
) -> Result<String, PackError> {
    validate_physical_root_slug(physical_root_slug)?;
    validate_sha256("blob sha256", blob_sha256)?;
    validate_safe_segment("incarnation_id", incarnation_id)?;
    let base = normalize_pool_prefix(pool_prefix)?;
    let shard = &blob_sha256[..2];
    Ok(format!(
        "{base}v2/datasets/{physical_root_slug}/blobs/{shard}/{blob_sha256}-{incarnation_id}"
    ))
}

/// Builds the canonical per-dataset `ArchiveSink` physical root prefix:
/// `<optional_sink_root/>v2/datasets/<physical_root_slug>/`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `sink_root` or `physical_root_slug`
/// is invalid.
pub fn v2_archive_sink_dataset_root(
    sink_root: Option<&str>,
    physical_root_slug: &str,
) -> Result<String, PackError> {
    validate_physical_root_slug(physical_root_slug)?;
    let base = normalize_pool_prefix(sink_root)?;
    Ok(format!("{base}v2/datasets/{physical_root_slug}/"))
}

/// Builds the legacy Phase 1 collector-isolated `PutObject`-only R2 ingest prefix:
/// `<optional_pool_prefix/>v2/ingest/<executor_id>/<executor_generation>/`.
///
/// New Phase 2a dispatch paths MUST use [`v2_dataset_collector_ingest_prefix`].
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any path component is empty,
/// unbounded, contains unsafe path characters, or embeds a reserved `v2`
/// segment inside `pool_prefix`.
pub fn v2_collector_ingest_prefix(
    pool_prefix: Option<&str>,
    executor_id: &str,
    executor_generation: u64,
) -> Result<String, PackError> {
    validate_safe_segment("executor_id", executor_id)?;
    if executor_generation == 0 {
        return Err(PackError::InvalidInput(
            "executor_generation must be positive".to_owned(),
        ));
    }
    let base = normalize_pool_prefix(pool_prefix)?;
    Ok(format!(
        "{base}v2/ingest/{executor_id}/{executor_generation}/"
    ))
}

/// Builds the legacy Phase 1 V2 ingest pack object key:
/// `<optional_pool_prefix/>v2/ingest/<executor_id>/<executor_generation>/<sha256[0..2]>/<sha256>-<incarnation>.carrpk`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any component or digest is invalid.
pub fn v2_ingest_pack_key(
    pool_prefix: Option<&str>,
    executor_id: &str,
    executor_generation: u64,
    pack_sha256: &str,
    incarnation_id: &str,
) -> Result<String, PackError> {
    validate_sha256("pack sha256", pack_sha256)?;
    validate_safe_segment("incarnation_id", incarnation_id)?;
    let prefix = v2_collector_ingest_prefix(pool_prefix, executor_id, executor_generation)?;
    let shard = &pack_sha256[..2];
    Ok(format!(
        "{prefix}{shard}/{pack_sha256}-{incarnation_id}.carrpk"
    ))
}

/// Builds the legacy Phase 1 V2 compacted pack object key:
/// `<optional_pool_prefix/>v2/packs/<sha256[0..2]>/<sha256>-<incarnation>.carrpk`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any component or digest is invalid.
pub fn v2_compacted_pack_key(
    pool_prefix: Option<&str>,
    pack_sha256: &str,
    incarnation_id: &str,
) -> Result<String, PackError> {
    validate_sha256("pack sha256", pack_sha256)?;
    validate_safe_segment("incarnation_id", incarnation_id)?;
    let base = normalize_pool_prefix(pool_prefix)?;
    let shard = &pack_sha256[..2];
    Ok(format!(
        "{base}v2/packs/{shard}/{pack_sha256}-{incarnation_id}.carrpk"
    ))
}

/// Builds the legacy Phase 1 V2 standalone blob object key:
/// `<optional_pool_prefix/>v2/blobs/<sha256[0..2]>/<sha256>-<incarnation>`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if any component or digest is invalid.
pub fn v2_standalone_blob_key(
    pool_prefix: Option<&str>,
    blob_sha256: &str,
    incarnation_id: &str,
) -> Result<String, PackError> {
    validate_sha256("blob sha256", blob_sha256)?;
    validate_safe_segment("incarnation_id", incarnation_id)?;
    let base = normalize_pool_prefix(pool_prefix)?;
    let shard = &blob_sha256[..2];
    Ok(format!(
        "{base}v2/blobs/{shard}/{blob_sha256}-{incarnation_id}"
    ))
}

/// Returns `true` iff `object_key` falls inside an exact, case-sensitive
/// reserved V2 staging root under EITHER layout that V1 retention MUST never
/// touch:
///
/// - Phase 1 layout: `v2/{ingest,packs,blobs}/` or `<pool_prefix>/v2/{ingest,packs,blobs}/`
/// - Phase 2a per-dataset layout: `v2/datasets/<slug>/{ingest,packs,blobs}/` or
///   `<pool_prefix>/v2/datasets/<slug>/{ingest,packs,blobs}/`
///
/// Source-relative V1 paths such as `raw/api/v2/events.zst`,
/// `raw/api/v2/datasets/info.json`, or uppercase `V2/datasets/hl/ingest/x.zst`
/// return `false`, matching the 12 case-sensitive `SQLite` `GLOB` fences in
/// `task_raw_retention.rs` and Migration `0112` identically.
#[must_use]
pub fn is_v2_staged_object_key(object_key: &str) -> bool {
    // Fail closed on embedded NUL bytes so no key can exploit C-string GLOB truncation in SQLite.
    if object_key.bytes().any(|b| b == 0) {
        return true;
    }
    let phase1_match = RESERVED_V2_ROOTS.iter().any(|prefix| {
        object_key
            .strip_prefix(prefix)
            .is_some_and(|t| !t.is_empty())
    }) || RESERVED_V2_SUBPATHS.iter().any(|subpath| {
        object_key
            .find(subpath)
            .is_some_and(|idx| idx > 0 && idx + subpath.len() < object_key.len())
    });
    if phase1_match {
        return true;
    }
    if let Some(rest) = object_key.strip_prefix("v2/datasets/")
        && has_exact_v2_dataset_tail(rest)
    {
        return true;
    }
    if let Some(idx) = object_key.find("/v2/datasets/")
        && idx > 0
        && has_exact_v2_dataset_tail(&object_key[idx + "/v2/datasets/".len()..])
    {
        return true;
    }
    false
}

fn has_exact_v2_dataset_tail(rest: &str) -> bool {
    let Some((slug, after_slug)) = rest.split_once('/') else {
        return false;
    };
    if validate_physical_root_slug(slug).is_err() {
        return false;
    }
    RESERVED_V2_DATASET_CHILDREN.iter().any(|child| {
        after_slug
            .strip_prefix(child)
            .is_some_and(|t| !t.is_empty())
    })
}

fn normalize_pool_prefix(pool_prefix: Option<&str>) -> Result<String, PackError> {
    let Some(raw) = pool_prefix else {
        return Ok(String::new());
    };
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.len() > 256 {
        return Err(PackError::InvalidInput(
            "pool_prefix must be non-empty relative path <= 256 bytes".to_owned(),
        ));
    }
    for segment in trimmed.split('/') {
        validate_safe_segment("pool_prefix segment", segment)?;
        if segment.eq_ignore_ascii_case("v2") {
            return Err(PackError::InvalidInput(
                "pool_prefix must not contain reserved v2 segment".to_owned(),
            ));
        }
    }
    Ok(format!("{trimmed}/"))
}

fn validate_safe_segment(name: &str, value: &str) -> Result<(), PackError> {
    if value.is_empty()
        || value.len() > 128
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PackError::InvalidInput(format!(
            "{name} must be 1..=128 safe ASCII path characters"
        )));
    }
    Ok(())
}
