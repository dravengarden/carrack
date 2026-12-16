//! AWS Signature Version 4 create-only presigned URLs for V2 R2 client staging (`R1`).
//!
//! Live R2 S3-API canary (`docs/experiments/r2-s3-write-canary-20261201.md`) proved
//! that:
//! - Presigned `PUT` and presigned `CompleteMultipartUpload` requests with
//!   `if-none-match: *` in `X-Amz-SignedHeaders` enforce storage-level
//!   create-only writes (`403 SignatureDoesNotMatch` if stripped or altered;
//!   `412 PreconditionFailed` on replay or concurrent race).
//! - Single-object presigned `PUT` can also bind exact `content-length` and
//!   optional `x-amz-checksum-sha256` (`400 BadDigest` on mismatched bytes).
//! - `X-Amz-Expires` is checked at request start, not commit, so presigned
//!   grants MUST always pair with attempt-unique keys, separate D1 deadlines
//!   (`R2`), and GC late-write rescans (`G4`).
//!
//! Only [`crate::V2StagingCredentialIssuer`] may construct a signer context,
//! preserving type-level isolation to dedicated `carrack-v2-staging-*` buckets.

use std::fmt;

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use carrack_s3_create_only::{
    ConditionalCreate, PresignTime, R2Signer, S3Bounds, S3Endpoint, S3Operation,
    decode_checksum_md5_b64,
};

/// Maximum allowed `X-Amz-Expires` lifetime for V2 client staging presigned URLs (24 hours / 1 day)
/// so clients can complete direct R2 staging uploads across temporary Control Worker disconnects.
pub const MAX_V2_PRESIGN_TTL_SECONDS: u64 =
    carrack_s3_create_only::MAX_PROTOCOL_PRESIGN_TTL_SECONDS;

/// Maximum allowed byte length for a single R2 `PutObject` or `UploadPart` request (5 GiB).
pub const MAX_R2_SINGLE_PUT_BYTES: u64 = carrack_s3_create_only::MAX_PROTOCOL_PUT_BYTES;

/// Maximum allowed S3/R2 multipart upload part number (`1..=10_000`).
pub const MAX_R2_MULTIPART_PART_NUMBER: u16 = carrack_s3_create_only::MAX_MULTIPART_PART_NUMBER;

/// D1 live-uploading attempt binding and deadline bounds required when minting
/// any client staging presigned URL (`R1`, `R2`, `G4`, `M5`).
///
/// Constructible outside this crate ONLY via
/// [`load_live_uploading_attempt_presign_bounds`], which queries D1
/// `v2_write_attempts` under the live D1 wall clock (`state = 'live_uploading'`
/// and `unixepoch('now','subsec') * 1000 <= upload_deadline_ms`) so callers
/// cannot fabricate attempt state or deadlines.
///
/// Because R2 checks `X-Amz-Expires` at request start (not commit), every
/// presigned URL MUST satisfy BOTH:
/// - `expires_at_ms <= upload_deadline_ms`, AND
/// - `expires_at_ms + max_in_flight_request_ms <= late_write_window_ends_at_ms`
///   so no presigned upload can start and commit after the `G4` late-write rescan
///   window has closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptPresignBounds {
    attempt_id: String,
    bucket: String,
    physical_key: String,
    upload_deadline_ms: u64,
    late_write_window_ends_at_ms: u64,
    max_in_flight_request_ms: u64,
}

impl AttemptPresignBounds {
    /// Validates and binds a live-uploading D1 `v2_write_attempts` row for
    /// presigned URL minting (`R1`, `R2`, `G4`, `M5`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if `attempt_state != "live_uploading"`,
    /// `physical_key` is not attempt-scoped to `attempt_id`, or the deadline
    /// bounds are malformed.
    pub(crate) fn from_d1_live_uploading_attempt(
        attempt_id: impl Into<String>,
        attempt_state: &str,
        bucket: impl Into<String>,
        physical_key: impl Into<String>,
        upload_deadline_ms: u64,
        late_write_window_ends_at_ms: u64,
        max_in_flight_request_ms: u64,
    ) -> Result<Self, &'static str> {
        if attempt_state != "live_uploading" {
            return Err("presigned URLs may only be minted for a live_uploading D1 attempt");
        }
        let attempt_id = attempt_id.into();
        let bucket = bucket.into();
        let physical_key = physical_key.into();
        if attempt_id.is_empty() || bucket.is_empty() || physical_key.is_empty() {
            return Err("attempt identity, bucket, and physical_key must be non-empty");
        }
        let expected_segment = format!("/attempts/{attempt_id}/");
        if !physical_key.contains(&expected_segment) {
            return Err("attempt physical_key is not scoped to attempt_id");
        }
        if max_in_flight_request_ms == 0 {
            return Err("max_in_flight_request_ms must be positive");
        }
        if late_write_window_ends_at_ms < upload_deadline_ms {
            return Err("attempt late_write_window_ends_at_ms precedes upload_deadline_ms");
        }
        if late_write_window_ends_at_ms < max_in_flight_request_ms {
            return Err("attempt late_write_window_ends_at_ms cannot fit max_in_flight_request_ms");
        }
        Ok(Self {
            attempt_id,
            bucket,
            physical_key,
            upload_deadline_ms,
            late_write_window_ends_at_ms,
            max_in_flight_request_ms,
        })
    }

    /// Construct shadow staging bounds only from the independently
    /// authenticated, currently tracked exact staging capability.
    pub(crate) fn from_shadow_stage(
        staging: &str,
        signed: &carrack_cf_data_plane::attempt_grant::SignedAttemptGrant,
        max_in_flight_request_ms: u64,
    ) -> Result<Self, &'static str> {
        use carrack_cf_data_plane::attempt_grant::AttemptGrantPayload;
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Err("shadow staging capability required");
        };
        grant.validate(signed.issued_at_ms, signed.expires_at_ms)?;
        let Some((target, lease)) = grant.work.staging() else {
            return Err("wrong shadow staging operation");
        };
        if target.bucket != staging
            || max_in_flight_request_ms == 0
            || grant.attempt.late_write_ends_at_ms < max_in_flight_request_ms
        {
            return Err("invalid shadow staging physical/deadline bounds");
        }
        Ok(Self {
            attempt_id: grant.attempt.attempt_id.clone(),
            bucket: target.bucket.clone(),
            physical_key: target.key.clone(),
            upload_deadline_ms: signed
                .expires_at_ms
                .min(grant.attempt.deadline_ms)
                .min(lease.lease_expires_at_ms),
            late_write_window_ends_at_ms: grant.attempt.late_write_ends_at_ms,
            max_in_flight_request_ms,
        })
    }

    /// Returns the bound D1 `attempt_id`.
    #[must_use]
    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    /// Verifies that `(bucket, object_key)` matches the bound D1 attempt row
    /// and clamps `requested_expires_at_ms` strictly inside this attempt's
    /// upload deadline and `G4` late-write rescan window.
    ///
    /// # Errors
    ///
    /// Returns a static error message if `(bucket, object_key)` disagrees with
    /// the D1 attempt row or the deadline window has already closed.
    pub fn verify_and_clamp_expires_at_ms(
        &self,
        bucket: &str,
        object_key: &str,
        now_ms: u64,
        requested_expires_at_ms: u64,
    ) -> Result<u64, &'static str> {
        if self.bucket != bucket || self.physical_key != object_key {
            return Err("presign target disagrees with bound D1 attempt bucket or physical_key");
        }
        let max_start_for_late_window = self
            .late_write_window_ends_at_ms
            .checked_sub(self.max_in_flight_request_ms)
            .ok_or("attempt late_write_window_ends_at_ms cannot fit max_in_flight_request_ms")?;
        let hard_cap = self.upload_deadline_ms.min(max_start_for_late_window);
        let clamped = requested_expires_at_ms.min(hard_cap);
        if clamped / 1_000 <= now_ms / 1_000 {
            return Err("attempt upload or late-write deadline window has expired");
        }
        Ok(clamped)
    }
}

/// Canonical D1 query that loads a live-uploading `v2_write_attempts` row ONLY
/// while the live D1 wall clock has not passed `upload_deadline_ms` (`R2`, `M5`).
pub const LIVE_UPLOADING_ATTEMPT_PRESIGN_BOUNDS_SQL: &str = "SELECT attempt_id, state, bucket, physical_key, upload_deadline_ms, late_write_window_ends_at_ms
  FROM v2_write_attempts
 WHERE attempt_id = ?1
   AND state = 'live_uploading'
   AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) <= upload_deadline_ms";

#[derive(Deserialize)]
struct LiveUploadingAttemptRow {
    attempt_id: String,
    state: String,
    bucket: String,
    physical_key: String,
    upload_deadline_ms: i64,
    late_write_window_ends_at_ms: i64,
}

/// Loads [`AttemptPresignBounds`] directly from D1 `v2_write_attempts` under
/// the live D1 wall clock (`R2`, `G4`, `M5`).
///
/// This is the ONLY public constructor for [`AttemptPresignBounds`], ensuring
/// presigned URLs can never be minted from caller-asserted attempt state or
/// unverified deadlines.
///
/// # Errors
///
/// Returns a static error message if D1 cannot be queried, the attempt is
/// missing, dead, uploaded, published, or past `upload_deadline_ms`, or
/// `max_in_flight_request_ms == 0`.
pub async fn load_live_uploading_attempt_presign_bounds(
    database: &D1Database,
    attempt_id: &str,
    max_in_flight_request_ms: u64,
) -> Result<AttemptPresignBounds, &'static str> {
    if attempt_id.is_empty() {
        return Err("attempt_id must be non-empty");
    }
    let row = database
        .prepare(LIVE_UPLOADING_ATTEMPT_PRESIGN_BOUNDS_SQL)
        .bind(&[JsValue::from_str(attempt_id)])
        .map_err(|_| "bind live-uploading attempt query")?
        .first::<LiveUploadingAttemptRow>(None)
        .await
        .map_err(|_| "query live-uploading attempt from D1")?
        .ok_or("no live_uploading D1 attempt found within upload_deadline_ms")?;
    let upload_deadline_ms = u64::try_from(row.upload_deadline_ms)
        .map_err(|_| "attempt upload_deadline_ms out of range")?;
    let late_write_window_ends_at_ms = u64::try_from(row.late_write_window_ends_at_ms)
        .map_err(|_| "attempt late_write_window_ends_at_ms out of range")?;
    AttemptPresignBounds::from_d1_live_uploading_attempt(
        row.attempt_id,
        &row.state,
        row.bucket,
        row.physical_key,
        upload_deadline_ms,
        late_write_window_ends_at_ms,
        max_in_flight_request_ms,
    )
}

/// Validated object-key target within one dedicated V2 staging bucket.
///
/// Keeps presigned URL minting strictly inside the per-dataset, per-collector
/// V2 staging namespace so callers can never pass an arbitrary unvalidated R2
/// object key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V2StagingTarget<'a> {
    /// Attempt-unique staging object:
    /// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/attempts/<attempt_id>/<object_name>`.
    AttemptObject {
        /// Validated single-segment dataset physical root slug.
        physical_root_slug: &'a str,
        /// Validated collector executor identity.
        executor_id: &'a str,
        /// Positive collector executor generation.
        executor_generation: u64,
        /// Fresh per-attempt identifier allocated in D1.
        attempt_id: &'a str,
        /// Safe single-segment object filename within the attempt directory.
        object_name: &'a str,
    },
    /// Immutable pack-digest-keyed ingest object:
    /// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/<sha256[0..2]>/<pack_sha256>-<incarnation_id>.carrpk`.
    IngestPack {
        /// Validated single-segment dataset physical root slug.
        physical_root_slug: &'a str,
        /// Validated collector executor identity.
        executor_id: &'a str,
        /// Positive collector executor generation.
        executor_generation: u64,
        /// Lowercase 64-character hex SHA-256 digest of the pack.
        pack_sha256: &'a str,
        /// Fresh per-upload incarnation identifier.
        incarnation_id: &'a str,
    },
}

/// One signed HTTP header that the client MUST transmit verbatim with a
/// [`PresignedS3Request`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PresignedHeader {
    /// Canonical HTTP header name to send.
    pub name: String,
    /// Exact signed header value bound into `X-Amz-SignedHeaders`.
    pub value: String,
}

/// Narrowly scoped, short-lived presigned S3 request for one V2 staging
/// operation.
///
/// Bearer material: serialize only into an authenticated claim response and
/// never log raw URLs. [`fmt::Debug`] redacts `X-Amz-Signature`.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct PresignedS3Request {
    /// HTTP method (`PUT` or `POST`).
    pub method: String,
    /// Full HTTPS presigned S3 request URL.
    pub url: String,
    /// Dedicated V2 staging bucket bound into the URL path.
    pub bucket: String,
    /// Validated V2 staging object key bound into the URL path.
    pub object_key: String,
    /// Non-`Host` signed headers that the client MUST send verbatim.
    pub required_headers: Vec<PresignedHeader>,
    /// Whole-second request-start expiry represented in Unix milliseconds.
    pub expires_at_ms: u64,
}

impl fmt::Debug for PresignedS3Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresignedS3Request")
            .field("method", &self.method)
            .field("url", &redact_presigned_url(&self.url))
            .field("bucket", &self.bucket)
            .field("object_key", &self.object_key)
            .field("required_headers", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Crate-internal signer material passed only from
/// [`crate::V2StagingCredentialIssuer`].
pub(crate) struct R2SigV4SignerContext<'a> {
    pub(crate) endpoint_host: &'a str,
    pub(crate) access_key_id: &'a str,
    pub(crate) secret_access_key: &'a str,
    pub(crate) bucket: &'a str,
    pub(crate) pool_prefix: Option<&'a str>,
}

/// Presign one create-only single-object `PUT` (`If-None-Match: *` and exact
/// `Content-Length` signed into `X-Amz-SignedHeaders`, plus optional
/// `x-amz-checksum-sha256`).
pub(crate) fn presign_create_only_put(
    ctx: &R2SigV4SignerContext<'_>,
    target: V2StagingTarget<'_>,
    content_length: u64,
    sha256_hex: Option<&str>,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<PresignedS3Request, &'static str> {
    let object_key = resolve_target_object_key(ctx.pool_prefix, target)?;
    if let (V2StagingTarget::IngestPack { pack_sha256, .. }, Some(checksum_hex)) =
        (target, sha256_hex)
        && checksum_hex != pack_sha256
    {
        return Err("presigned PUT checksum disagrees with ingest pack digest");
    }
    presign_r2_object_request(
        ctx,
        object_key,
        &S3Operation::PutObjectCreateOnly {
            content_length,
            checksum_sha256: sha256_hex.map(decode_sha256_hex).transpose()?,
            content_md5: None,
        },
        now_ms,
        expires_at_ms,
    )
}

/// Presign one create-only `CreateMultipartUpload` (`POST ?uploads=` with
/// `If-None-Match: *` signed into `X-Amz-SignedHeaders`).
pub(crate) fn presign_create_multipart_upload(
    ctx: &R2SigV4SignerContext<'_>,
    target: V2StagingTarget<'_>,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<PresignedS3Request, &'static str> {
    let object_key = resolve_target_object_key(ctx.pool_prefix, target)?;
    presign_r2_object_request(
        ctx,
        object_key,
        &S3Operation::CreateMultipartUpload {
            conditional_create: ConditionalCreate::RequireIfNoneMatch,
        },
        now_ms,
        expires_at_ms,
    )
}

/// Presign one `UploadPart` (`PUT ?partNumber=<N>&uploadId=<ID>` with exact
/// `Content-Length` and optional `x-amz-checksum-sha256` signed).
#[expect(
    clippy::too_many_arguments,
    reason = "presigned UploadPart binds explicit target, upload session, part index, length, checksum, and lifetime"
)]
pub(crate) fn presign_upload_part(
    ctx: &R2SigV4SignerContext<'_>,
    target: V2StagingTarget<'_>,
    upload_id: &str,
    part_number: u16,
    content_length: u64,
    sha256_hex: Option<&str>,
    content_md5: Option<&str>,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<PresignedS3Request, &'static str> {
    // Keep Carrack's narrower upload-id limit at the attempt boundary.
    if upload_id.len() > 1_024 {
        return Err("invalid multipart upload id");
    }
    let object_key = resolve_target_object_key(ctx.pool_prefix, target)?;
    presign_r2_object_request(
        ctx,
        object_key,
        &S3Operation::UploadPart {
            upload_id: upload_id.to_owned(),
            part_number,
            content_length,
            checksum_sha256: sha256_hex.map(decode_sha256_hex).transpose()?,
            content_md5: content_md5
                .map(decode_checksum_md5_b64)
                .transpose()
                .map_err(|_| "invalid UploadPart Content-MD5")?,
        },
        now_ms,
        expires_at_ms,
    )
}

/// Presign one create-only `CompleteMultipartUpload` (`POST ?uploadId=<ID>`
/// with `If-None-Match: *` signed into `X-Amz-SignedHeaders`).
pub(crate) fn presign_complete_multipart_upload(
    ctx: &R2SigV4SignerContext<'_>,
    target: V2StagingTarget<'_>,
    upload_id: &str,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<PresignedS3Request, &'static str> {
    if upload_id.len() > 1_024 {
        return Err("invalid multipart upload id");
    }
    let object_key = resolve_target_object_key(ctx.pool_prefix, target)?;
    presign_r2_object_request(
        ctx,
        object_key,
        &S3Operation::CompleteMultipartUpload {
            upload_id: upload_id.to_owned(),
            body_sha256: None,
        },
        now_ms,
        expires_at_ms,
    )
}

pub(crate) fn resolve_target_object_key(
    pool_prefix: Option<&str>,
    target: V2StagingTarget<'_>,
) -> Result<String, &'static str> {
    let key = match target {
        V2StagingTarget::AttemptObject {
            physical_root_slug,
            executor_id,
            executor_generation,
            attempt_id,
            object_name,
        } => carrack_backup_pack::v2_dataset_staging_attempt_key(
            pool_prefix,
            physical_root_slug,
            executor_id,
            executor_generation,
            attempt_id,
            object_name,
        )
        .map_err(|_| "invalid V2 staging attempt object key")?,
        V2StagingTarget::IngestPack {
            physical_root_slug,
            executor_id,
            executor_generation,
            pack_sha256,
            incarnation_id,
        } => carrack_backup_pack::v2_dataset_ingest_pack_key(
            pool_prefix,
            physical_root_slug,
            executor_id,
            executor_generation,
            pack_sha256,
            incarnation_id,
        )
        .map_err(|_| "invalid V2 ingest pack object key")?,
    };
    // Defense in depth: every presigned staging key MUST lie inside the V2 fence.
    if !carrack_backup_pack::is_v2_staged_object_key(&key) {
        return Err("resolved key escaped V2 staging fence");
    }
    Ok(key)
}

fn presign_r2_object_request(
    ctx: &R2SigV4SignerContext<'_>,
    object_key: String,
    operation: &S3Operation,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<PresignedS3Request, &'static str> {
    let endpoint = S3Endpoint::r2(&format!("https://{}", ctx.endpoint_host), false)
        .map_err(|_| "invalid R2 presigner configuration")?;
    // The D1 attempt/late-write bounds have already been enforced. Only
    // request-start protocol limits and SigV4 canonicalization are shared.
    let bounds = S3Bounds::protocol_maximum();
    let issued = now_ms / 1_000;
    let ttl = (expires_at_ms / 1_000)
        .checked_sub(issued)
        .ok_or("invalid R2 presigned URL lifetime")?;
    let time = PresignTime::with_bounds(issued, ttl, bounds)
        .map_err(|_| "invalid R2 presigned URL lifetime")?;
    let signer = R2Signer::with_endpoint(
        endpoint,
        ctx.bucket,
        ctx.access_key_id,
        ctx.secret_access_key,
        bounds,
    )
    .map_err(|_| "invalid R2 presigner configuration")?;
    let request = signer
        .presign_operation(&object_key, operation, time)
        .map_err(|_| "invalid typed R2 presigned request")?;
    // Carrack's serialized claim DTO retains the historic header ordering
    // and case. SigV4 canonicalizes header names independently.
    let mut required_headers: Vec<_> = request
        .required_headers
        .into_iter()
        .map(|(name, value)| {
            let name = match name.as_str() {
                "content-length" => "Content-Length".to_owned(),
                "if-none-match" => "If-None-Match".to_owned(),
                "content-md5" => "Content-MD5".to_owned(),
                _ => name,
            };
            PresignedHeader { name, value }
        })
        .collect();
    required_headers.sort_by_key(|h| match h.name.as_str() {
        "Content-Length" => 0,
        "If-None-Match" => 1,
        "x-amz-checksum-sha256" => 2,
        "Content-MD5" => 3,
        _ => 4,
    });
    Ok(PresignedS3Request {
        method: request.method.to_owned(),
        url: request.url,
        bucket: ctx.bucket.to_owned(),
        object_key,
        required_headers,
        expires_at_ms: request.expires_at_ms,
    })
}

fn decode_sha256_hex(hex_digest: &str) -> Result<[u8; 32], &'static str> {
    if hex_digest.len() != 64
        || !hex_digest
            .bytes()
            .all(|b| matches!(b,b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid lowercase sha256 hex digest");
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(hex_digest, &mut bytes)
        .map_err(|_| "invalid lowercase sha256 hex digest")?;
    Ok(bytes)
}

fn redact_presigned_url(_url: &str) -> &'static str {
    "[REDACTED_URL] X-Amz-Signature=[REDACTED]"
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose};
    use sha2::{Digest as _, Sha256};

    fn test_ctx(pool_prefix: Option<&str>) -> R2SigV4SignerContext<'_> {
        R2SigV4SignerContext {
            endpoint_host: "0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com",
            access_key_id: "test-access-key-id",
            secret_access_key: "test-secret-access-key-never-log",
            bucket: "carrack-example-v2-staging",
            pool_prefix,
        }
    }

    #[test]
    fn golden_claim_dto_wire_bytes() {
        let ctx = test_ctx(Some("hl-pool"));
        let target = V2StagingTarget::AttemptObject {
            physical_root_slug: "hl-main",
            executor_id: "collector-01",
            executor_generation: 7,
            attempt_id: "att-1",
            object_name: "pack.carrpk",
        };
        let now = 1_796_126_400_555;
        let expires = 1_796_127_000_999;
        let digest = hex::encode(Sha256::digest(b"abc"));
        let requests = [
            presign_create_only_put(&ctx, target, 3, Some(&digest), now, expires).unwrap(),
            presign_create_multipart_upload(&ctx, target, now, expires).unwrap(),
            presign_upload_part(
                &ctx,
                target,
                "upload+/=id",
                2,
                3,
                Some(&digest),
                Some("AAAAAAAAAAAAAAAAAAAAAA=="),
                now,
                expires,
            )
            .unwrap(),
            presign_complete_multipart_upload(&ctx, target, "upload+/=id", now, expires).unwrap(),
        ];
        let actual = requests
            .iter()
            .map(|r| serde_json::to_string(r).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            actual,
            include_str!("r2_presigned_staging/golden_claims.jsonl")
                .lines()
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn presigned_create_only_put_binds_if_none_match_length_and_optional_checksum() {
        let ctx = test_ctx(Some("apac-pool"));
        // 2026-12-01T12:00:00Z == 1_796_126_400
        let now_ms = 1_796_126_400_555;
        let expires_at_ms = 1_796_127_300_999; // 900s TTL
        let sha256_hex = hex::encode(Sha256::digest(b"hello carrack"));
        let expected_b64 = general_purpose::STANDARD.encode(Sha256::digest(b"hello carrack"));

        let req = presign_create_only_put(
            &ctx,
            V2StagingTarget::AttemptObject {
                physical_root_slug: "hl-main",
                executor_id: "collector-tokyo-01",
                executor_generation: 7,
                attempt_id: "att-01j9001",
                object_name: "pack-0001.carrpk",
            },
            13,
            Some(&sha256_hex),
            now_ms,
            expires_at_ms,
        )
        .expect("presigned PUT");

        assert_eq!(req.method, "PUT");
        assert_eq!(req.bucket, "carrack-example-v2-staging");
        assert_eq!(
            req.object_key,
            "apac-pool/v2/datasets/hl-main/ingest/collector-tokyo-01/7/attempts/att-01j9001/pack-0001.carrpk"
        );
        assert_eq!(req.expires_at_ms, 1_796_127_300_000);
        assert_eq!(
            req.required_headers,
            vec![
                PresignedHeader {
                    name: "Content-Length".to_owned(),
                    value: "13".to_owned(),
                },
                PresignedHeader {
                    name: "If-None-Match".to_owned(),
                    value: "*".to_owned(),
                },
                PresignedHeader {
                    name: "x-amz-checksum-sha256".to_owned(),
                    value: expected_b64,
                },
            ]
        );
        assert!(req.url.starts_with(
            "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/carrack-example-v2-staging/apac-pool/v2/datasets/hl-main/ingest/collector-tokyo-01/7/attempts/att-01j9001/pack-0001.carrpk?"
        ));
        assert!(req.url.contains(
            "X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match%3Bx-amz-checksum-sha256"
        ));
        assert!(req.url.contains("X-Amz-Expires=900"));
        assert!(req.url.contains("X-Amz-Date=20261201T120000Z"));
        assert!(req.url.contains("%2F20261201%2Fauto%2Fs3%2Faws4_request"));

        // Without checksum header, If-None-Match and Content-Length remain mandatory.
        let req_no_checksum = presign_create_only_put(
            &ctx,
            V2StagingTarget::IngestPack {
                physical_root_slug: "hl-main",
                executor_id: "collector-tokyo-01",
                executor_generation: 7,
                pack_sha256: &sha256_hex,
                incarnation_id: "inc-1",
            },
            1024,
            None,
            now_ms,
            expires_at_ms,
        )
        .expect("presigned ingest pack PUT");
        assert!(
            req_no_checksum
                .url
                .contains("X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match")
        );
        assert!(!req_no_checksum.url.contains("x-amz-checksum-sha256"));
        assert_eq!(req_no_checksum.required_headers.len(), 2);

        // Debug representation MUST redact signature and never expose secret.
        let debug_str = format!("{req:?}");
        assert!(debug_str.contains("X-Amz-Signature=[REDACTED]"));
        assert!(!debug_str.contains("test-secret-access-key-never-log"));
        let sig_value = req
            .url
            .split("X-Amz-Signature=")
            .nth(1)
            .expect("signature present");
        assert_eq!(sig_value.len(), 64);
        assert!(!debug_str.contains(sig_value));
    }

    #[test]
    fn multipart_presign_sorts_query_in_strict_ascii_order_and_signs_create_only() {
        let ctx = test_ctx(None);
        let now_ms = 1_796_126_400_000;
        let expires_at_ms = 1_796_127_000_000; // 600s
        let target = V2StagingTarget::AttemptObject {
            physical_root_slug: "hl-main",
            executor_id: "collector-01",
            executor_generation: 2,
            attempt_id: "att-mpu-1",
            object_name: "large.carrpk",
        };

        let create_req = presign_create_multipart_upload(&ctx, target, now_ms, expires_at_ms)
            .expect("create multipart");
        assert_eq!(create_req.method, "POST");
        assert_eq!(
            create_req.required_headers,
            vec![PresignedHeader {
                name: "If-None-Match".to_owned(),
                value: "*".to_owned(),
            }]
        );
        let create_query = create_req.url.split_once('?').expect("query").1;
        // 'X' (0x58) < 'u' (0x75): X-Amz-SignedHeaders sorts strictly before uploads=.
        let x_pos = create_query
            .find("X-Amz-SignedHeaders=")
            .expect("signed headers");
        let uploads_pos = create_query
            .find("&uploads=&X-Amz-Signature=")
            .expect("uploads param");
        assert!(x_pos < uploads_pos);
        assert!(create_query.contains("X-Amz-SignedHeaders=host%3Bif-none-match"));

        // UploadPart with characters that require RFC 3986 percent-encoding (+, /, =).
        let upload_id = "AB+CD/EF==";
        let part_req = presign_upload_part(
            &ctx,
            target,
            upload_id,
            12,
            64 * 1024 * 1024,
            None,
            None,
            now_ms,
            expires_at_ms,
        )
        .expect("upload part");
        assert_eq!(part_req.method, "PUT");
        assert_eq!(
            part_req.required_headers,
            vec![PresignedHeader {
                name: "Content-Length".to_owned(),
                value: (64 * 1024 * 1024).to_string(),
            }]
        );
        let part_query = part_req.url.split_once('?').expect("query").1;
        // Strict ASCII order: X-Amz-* < partNumber < uploadId
        let x_pos = part_query
            .find("X-Amz-SignedHeaders=")
            .expect("signed headers");
        let part_pos = part_query.find("&partNumber=12&").expect("partNumber");
        let upload_id_pos = part_query
            .find("uploadId=AB%2BCD%2FEF%3D%3D&X-Amz-Signature=")
            .expect("encoded uploadId");
        assert!(x_pos < part_pos && part_pos < upload_id_pos);
        assert!(part_query.contains("X-Amz-SignedHeaders=content-length%3Bhost"));

        let complete_req =
            presign_complete_multipart_upload(&ctx, target, upload_id, now_ms, expires_at_ms)
                .expect("complete multipart");
        assert_eq!(complete_req.method, "POST");
        assert_eq!(
            complete_req.required_headers,
            vec![PresignedHeader {
                name: "If-None-Match".to_owned(),
                value: "*".to_owned(),
            }]
        );
        let complete_query = complete_req.url.split_once('?').expect("query").1;
        assert!(complete_query.contains("X-Amz-SignedHeaders=host%3Bif-none-match"));
        assert!(complete_query.contains("&uploadId=AB%2BCD%2FEF%3D%3D&X-Amz-Signature="));
    }

    #[test]
    fn multipart_part_presign_binds_service_md5_and_carrack_sha256() {
        let now_ms = 1_796_126_400_000;
        let target = V2StagingTarget::AttemptObject {
            physical_root_slug: "hl-main",
            executor_id: "hawk",
            executor_generation: 1,
            attempt_id: "attempt",
            object_name: "pack.carrpk",
        };
        let signed = presign_upload_part(
            &test_ctx(None),
            target,
            "upload+id",
            1,
            128 << 20,
            Some(&"a".repeat(64)),
            Some("AAAAAAAAAAAAAAAAAAAAAA=="),
            now_ms,
            now_ms + 60_000,
        )
        .unwrap();
        assert!(signed.url.contains(
            "X-Amz-SignedHeaders=content-length%3Bcontent-md5%3Bhost%3Bx-amz-checksum-sha256"
        ));
        assert!(signed.url.contains("partNumber=1&uploadId=upload%2Bid"));
        assert!(
            signed
                .required_headers
                .iter()
                .any(|header| header.name == "Content-MD5")
        );
    }

    #[test]
    fn r2_multipart_part_presign_signs_only_content_md5() {
        // The production staging wave omits x-amz-checksum-sha256: R2
        // documents Content-MD5 as the UploadPart integrity header.
        let now_ms = 1_796_126_400_000;
        let target = V2StagingTarget::AttemptObject {
            physical_root_slug: "canary-v2-google-001",
            executor_id: "hawk",
            executor_generation: 1,
            attempt_id: "attempt",
            object_name: "pack.carrpk",
        };
        let signed = presign_upload_part(
            &test_ctx(None),
            target,
            "upload+id",
            2,
            128 << 20,
            None,
            Some("AAAAAAAAAAAAAAAAAAAAAA=="),
            now_ms,
            now_ms + 60_000,
        )
        .unwrap();
        let signed_headers = signed
            .url
            .split(['?', '&'])
            .find_map(|pair| pair.strip_prefix("X-Amz-SignedHeaders="))
            .unwrap();
        assert_eq!(signed_headers, "content-length%3Bcontent-md5%3Bhost");
        assert!(!signed.url.contains("x-amz-checksum"));
        let mut names: Vec<_> = signed
            .required_headers
            .iter()
            .map(|header| header.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["Content-Length", "Content-MD5"]);
    }

    #[test]
    fn rejects_invalid_lifetimes_lengths_and_checksums() {
        let ctx = test_ctx(None);
        let now_ms = 1_796_126_400_000;
        let ok_exp = now_ms + 60_000;
        let target = V2StagingTarget::AttemptObject {
            physical_root_slug: "hl-main",
            executor_id: "collector-01",
            executor_generation: 1,
            attempt_id: "att-1",
            object_name: "p.carrpk",
        };

        // Bad lifetimes (0s, past, > 1h).
        assert!(presign_create_only_put(&ctx, target, 128, None, now_ms, now_ms).is_err());
        assert!(presign_create_only_put(&ctx, target, 128, None, now_ms, now_ms - 1_000).is_err());
        assert!(
            presign_create_only_put(
                &ctx,
                target,
                128,
                None,
                now_ms,
                now_ms + (MAX_V2_PRESIGN_TTL_SECONDS + 1) * 1_000,
            )
            .is_err()
        );

        // Bad content lengths (0 and > 5 GiB).
        assert!(presign_create_only_put(&ctx, target, 0, None, now_ms, ok_exp).is_err());
        assert!(
            presign_create_only_put(
                &ctx,
                target,
                MAX_R2_SINGLE_PUT_BYTES + 1,
                None,
                now_ms,
                ok_exp,
            )
            .is_err()
        );

        // Bad SHA-256 hex (short, uppercase, non-hex) and mismatch against IngestPack digest.
        assert!(presign_create_only_put(&ctx, target, 128, Some("abcd"), now_ms, ok_exp).is_err());
        assert!(
            presign_create_only_put(&ctx, target, 128, Some(&"A".repeat(64)), now_ms, ok_exp)
                .is_err()
        );
        assert!(
            presign_create_only_put(&ctx, target, 128, Some(&"z".repeat(64)), now_ms, ok_exp)
                .is_err()
        );
        assert!(
            presign_create_only_put(
                &ctx,
                V2StagingTarget::IngestPack {
                    physical_root_slug: "hl-main",
                    executor_id: "collector-01",
                    executor_generation: 1,
                    pack_sha256: &"aa".repeat(32),
                    incarnation_id: "inc-1",
                },
                128,
                Some(&"bb".repeat(32)),
                now_ms,
                ok_exp,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_invalid_multipart_params_and_staging_targets() {
        let ctx = test_ctx(None);
        let now_ms = 1_796_126_400_000;
        let ok_exp = now_ms + 60_000;
        let target = V2StagingTarget::AttemptObject {
            physical_root_slug: "hl-main",
            executor_id: "collector-01",
            executor_generation: 1,
            attempt_id: "att-1",
            object_name: "p.carrpk",
        };

        // Bad part numbers and upload IDs.
        assert!(
            presign_upload_part(&ctx, target, "uid", 0, 128, None, None, now_ms, ok_exp).is_err()
        );
        assert!(
            presign_upload_part(
                &ctx,
                target,
                "uid",
                MAX_R2_MULTIPART_PART_NUMBER + 1,
                128,
                None,
                None,
                now_ms,
                ok_exp,
            )
            .is_err()
        );
        for bad_uid in ["", "has space", "has\nnewline", &"u".repeat(1_025)] {
            assert!(
                presign_upload_part(&ctx, target, bad_uid, 1, 128, None, None, now_ms, ok_exp)
                    .is_err()
            );
            assert!(
                presign_complete_multipart_upload(&ctx, target, bad_uid, now_ms, ok_exp).is_err()
            );
        }

        // Bad target segments (traversal / reserved slug / generation 0).
        let bad_targets = [
            V2StagingTarget::AttemptObject {
                physical_root_slug: "v2",
                executor_id: "collector-01",
                executor_generation: 1,
                attempt_id: "att-1",
                object_name: "p.carrpk",
            },
            V2StagingTarget::AttemptObject {
                physical_root_slug: "hl-main",
                executor_id: "../escape",
                executor_generation: 1,
                attempt_id: "att-1",
                object_name: "p.carrpk",
            },
            V2StagingTarget::AttemptObject {
                physical_root_slug: "hl-main",
                executor_id: "collector-01",
                executor_generation: 0,
                attempt_id: "att-1",
                object_name: "p.carrpk",
            },
            V2StagingTarget::AttemptObject {
                physical_root_slug: "hl-main",
                executor_id: "collector-01",
                executor_generation: 1,
                attempt_id: "att/1",
                object_name: "p.carrpk",
            },
        ];
        for bad_target in bad_targets {
            assert!(presign_create_only_put(&ctx, bad_target, 128, None, now_ms, ok_exp).is_err());
            assert!(presign_create_multipart_upload(&ctx, bad_target, now_ms, ok_exp).is_err());
        }
    }

    #[test]
    fn m5_attempt_presign_bounds_clamp_expiry_inside_upload_and_late_write_window() {
        let now_ms = 1_796_126_400_000;
        let key =
            "hl-pool/v2/datasets/hl-main/ingest/collector-tokyo-01/7/attempts/att-1/pack.carrpk";
        // Non-live_uploading attempt states MUST fail closed!
        for bad_state in ["live_uploaded", "published", "dead"] {
            assert!(
                AttemptPresignBounds::from_d1_live_uploading_attempt(
                    "att-1",
                    bad_state,
                    "carrack-example-v2-staging",
                    key,
                    now_ms + 300_000,
                    now_ms + 420_000,
                    180_000,
                )
                .is_err()
            );
        }
        let bounds = AttemptPresignBounds::from_d1_live_uploading_attempt(
            "att-1",
            "live_uploading",
            "carrack-example-v2-staging",
            key,
            now_ms + 300_000,
            now_ms + 420_000,
            180_000, // max start = now + 240_000 (< upload_deadline!)
        )
        .expect("live uploading attempt bounds");
        assert_eq!(bounds.attempt_id(), "att-1");
        // Requested 1h gets clamped strictly to now + 240_000!
        let clamped = bounds
            .verify_and_clamp_expires_at_ms(
                "carrack-example-v2-staging",
                key,
                now_ms,
                now_ms + 3_600_000,
            )
            .expect("clamped");
        assert_eq!(clamped, now_ms + 240_000);
        // Mismatched bucket or key MUST fail closed!
        assert!(
            bounds
                .verify_and_clamp_expires_at_ms("other-bucket", key, now_ms, now_ms + 60_000)
                .is_err()
        );
        assert!(
            bounds
                .verify_and_clamp_expires_at_ms(
                    "carrack-example-v2-staging",
                    "hl-pool/v2/datasets/hl-main/ingest/collector-tokyo-01/7/attempts/att-2/pack.carrpk",
                    now_ms,
                    now_ms + 60_000,
                )
                .is_err()
        );
        // Once now advances past max_start_for_late_window, presigning FAILS CLOSED!
        assert!(
            bounds
                .verify_and_clamp_expires_at_ms(
                    "carrack-example-v2-staging",
                    key,
                    now_ms + 240_000,
                    now_ms + 300_000,
                )
                .is_err()
        );
    }
}
