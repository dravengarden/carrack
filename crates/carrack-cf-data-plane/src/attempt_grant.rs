//! Control-signed short-lived P-256 capability grants (`D1`, `D4.6`, `H4`).
//!
//! Control Worker signs operation-specific grants using
//! `CARRACK_CF_DATA_PLANE_GRANT_SIGNING_KEY_HEX` (P-256 private scalar).
//! `carrack-crypto-worker` and `carrack-byte-mover-worker` hold ONLY the
//! corresponding compressed public key (`CARRACK_CF_DATA_PLANE_GRANT_VERIFIER_PUBKEY_HEX`)
//! so neither data-plane Worker can mint grants for itself or for another Worker.

use carrack_backup_pack::{
    R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX, R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX,
    R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN,
};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};

use crate::auth::{
    sign_p256_message_hex, valid_archive_id, valid_hex_sha256, valid_safe_id,
    verify_p256_signature_hex,
};
use crate::sink_byte_movers::SinkProviderKind;

/// Control Worker secret env binding holding the 64-hex P-256 grant signing key.
pub const ENV_CONTROL_GRANT_SIGNING_KEY_HEX: &str = "CARRACK_CF_DATA_PLANE_GRANT_SIGNING_KEY_HEX";

/// Data-plane Worker env binding holding the 66-hex compressed P-256 public key of Control.
pub const ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX: &str =
    "CARRACK_CF_DATA_PLANE_GRANT_VERIFIER_PUBKEY_HEX";

/// Optional data-plane Worker env flag (`true`) that fences stale pre-0122 Control
/// issuers by rejecting legacy grants lacking `require_grant_digest_in_receipt: Some(true)`
/// BEFORE external R2/provider mutations (`R10-H4`).
pub const ENV_REQUIRE_TRACKED_GRANT_V2: &str = "CARRACK_REQUIRE_TRACKED_GRANT_V2";

const ATTEMPT_GRANT_DOMAIN: &[u8] = b"carrack.cf-data-plane.attempt-grant.v1\0";
const ATTEMPT_GRANT_DOMAIN_V2: &[u8] = b"carrack.cf-data-plane.attempt-grant.v2\0";

const MIB: u64 = 1_048_576;
const TIER1_CRYPTO_PART_MIN: u64 = 8 * MIB;
const TIER1_SINK_PART_MIN: u64 = 16 * MIB;
const TIER1_SINK_PART_MAX: u64 = 64 * MIB;
const TIER1_STALL_MIN_MS: u64 = 20_000;
const TIER1_STALL_MAX_MS: u64 = 90_000;
const TIER1_BACKOFF_BASE_MIN_MS: u64 = 2_000;
const TIER1_BACKOFF_BASE_MAX_MS: u64 = 15_000;
const TIER1_BACKOFF_MAX_MIN_MS: u64 = 15_000;
const TIER1_BACKOFF_MAX_MAX_MS: u64 = 60_000;

/// Maximum lifetime of a read-only, pinned Google revision scrub grant.
pub const MAX_SINK_SCRUB_GRANT_TTL_MS: u64 = 3_600_000;

/// Verification operation authorized by a separate sink scrub grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkScrubMode {
    /// Check the current pinned file metadata, checksum and revision.
    Lookup,
    /// Read the exact pinned immutable revision and hash all ciphertext bytes.
    Full,
}

impl SinkScrubMode {
    /// Canonical signed wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lookup => "lookup",
            Self::Full => "full",
        }
    }
}

/// Exact capability payload authorized by Control Worker for one data-plane operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttemptGrantPayload {
    /// Fully scoped shadow capability, signed in its own domain.
    Shadow {
        /// Closed reservation-qualified authority.
        grant: Box<shadow::Grant>,
    },
    /// Authorizes one `crypto-worker` fused `CARRENC1` seal-encrypt operation (`D3`, `H4`, `E1`).
    CryptoSealEncrypt {
        /// Unique write attempt ID in Control D1.
        attempt_id: String,
        /// Dataset ID.
        dataset_id: String,
        /// Generation sequence.
        generation_seq: u64,
        /// Logical object ID.
        logical_object_id: String,
        /// Historical or new archive ID (Migration 0111 contract).
        archive_id: String,
        /// Exact 16-hex archive key ID authorized for encryption.
        key_id: String,
        /// Control D1 keyring cutover epoch at grant issuance.
        cutover_epoch: u64,
        /// Pinned staging R2 bucket name.
        staging_bucket: String,
        /// Exact staging R2 object key.
        staging_key: String,
        /// Exact staging R2 `ETag` snapshot validator.
        staging_etag: String,
        /// Pinned ciphertext R2 bucket name.
        ciphertext_bucket: String,
        /// Exact attempt-unique ciphertext R2 object key.
        ciphertext_key: String,
        /// Control-pinned plan binding digest (64 lowercase hex chars).
        plan_binding_digest_hex: String,
        /// Pinned plaintext SHA-256 hex matching the frozen manifest.
        expected_plaintext_sha256_hex: String,
        /// Pinned exact plaintext byte length matching the frozen manifest.
        expected_plaintext_bytes: u64,
        /// Pinned `CARRENC1` per-frame manifest digest (`H4`).
        expected_frame_manifest_digest_hex: String,
        /// Explicit expected pack wire version from the frozen object plan.
        /// Omitted on legacy grants to preserve their canonical signed bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_pack_wire_version: Option<u16>,
        /// Signed post-0122 marker requiring the executing Worker to bind its receipt
        /// to this exact grant's digest independently of Tier-1 tuning rollout (`R10-H2`, `R10-H4`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_grant_digest_in_receipt: Option<bool>,
        /// Optional frozen Tier-1 Crypto ciphertext multipart size (`8..=16 MiB`, `1 MiB` aligned).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_ciphertext_part_bytes: Option<u64>,
    },
    /// Authorizes one `crypto-worker` routine streaming restore decrypt (`D6`).
    CryptoDecryptStream {
        /// Archive ID owning `key_id`.
        archive_id: String,
        /// Exact 16-hex archive key ID.
        key_id: String,
        /// Ciphertext R2 bucket name (when restoring from R2).
        ciphertext_bucket: String,
        /// Exact ciphertext R2 object key (when restoring from R2).
        ciphertext_key: String,
        /// Exact committed ciphertext `ETag` / incarnation validator.
        ciphertext_etag: String,
        /// Optional authorized signed ciphertext HTTP URL when R2 copy has retired.
        #[serde(default)]
        source_ciphertext_url: Option<String>,
        /// Pinned expected whole-object plaintext SHA-256 hex.
        expected_plaintext_sha256_hex: String,
        /// Pinned expected whole-object plaintext byte length.
        expected_plaintext_total_bytes: u64,
        /// Optional inclusive start of permitted plaintext slice.
        #[serde(default)]
        allowed_range_start: Option<u64>,
        /// Optional exclusive end of permitted plaintext slice.
        #[serde(default)]
        allowed_range_end: Option<u64>,
    },
    /// Authorizes one `byte-mover-worker` cloud-drive copy-and-verify attempt (`D4.6`, `V1`, `V2`).
    SinkCopyVerify {
        /// Unique write attempt ID in Control D1.
        attempt_id: String,
        /// Dataset ID.
        dataset_id: String,
        /// Generation sequence.
        generation_seq: u64,
        /// Logical object ID.
        logical_object_id: String,
        /// Repair sequence (`0` primary, `>= 1` repair).
        repair_seq: u64,
        /// Authoritative sink ID from D1 `v2_archive_sink_inventory`.
        sink_id: String,
        /// Cloud-drive provider kind.
        provider_kind: SinkProviderKind,
        /// Authoritative account ID bound to the sink.
        account_id: String,
        /// Authoritative credential grant ID bound to the sink.
        grant_id: String,
        /// Authoritative endpoint generation bound to the sink.
        endpoint_generation: String,
        /// Pinned drive ID (`D4.6`).
        drive_id: String,
        /// Pinned dedicated root folder ID (`D4.6`).
        root_folder_id: String,
        /// Pinned explicit object-name prefix (`D4.6`).
        object_prefix: String,
        /// Exact attempt-unique remote object name inside `root_folder_id`.
        remote_object_name: String,
        /// Source ciphertext R2 bucket name.
        ciphertext_bucket: String,
        /// Source ciphertext R2 object key.
        ciphertext_key: String,
        /// Exact committed ciphertext R2 `ETag` incarnation.
        ciphertext_etag: String,
        /// Expected ciphertext SHA-256 hex.
        cipher_sha256_hex: String,
        /// Expected exact ciphertext byte length.
        encoded_bytes: u64,
        /// Whether the generation's frozen `EffectiveDatasetPolicy` + sink permit Google V2 lookup verify.
        policy_allows_lookup_verify: bool,
        /// Signed post-0122 marker requiring the executing Worker to bind its receipt
        /// to this exact grant's digest independently of Tier-1 tuning rollout (`R10-H2`, `R10-H4`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_grant_digest_in_receipt: Option<bool>,
        /// Control-authorized credential `grant_revision` (`>= 1`) verified in `credential_health`
        /// at issuance, enforced inside `SinkAccountDO` before credential use, and matched on
        /// receipt publication (`R12-H2`). Omitted only on legacy pre-0122 v1 grants.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_revision: Option<u64>,
        /// Optional frozen Tier-1 Aliyun multipart size (`16..=64 MiB`, `1 MiB` aligned).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_aliyun_part_bytes: Option<u64>,
        /// Optional frozen Tier-1 Aliyun per-part stall timeout (`20_000..=90_000` ms).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_aliyun_part_stall_timeout_ms: Option<u64>,
        /// Optional frozen Tier-1 Google Drive resumable chunk size (`16..=64 MiB`, `1 MiB` aligned).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_gdrive_resumable_chunk_bytes: Option<u64>,
        /// Optional frozen Tier-1 retry backoff base (`2_000..=15_000` ms).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_retry_backoff_base_ms: Option<u64>,
        /// Optional frozen Tier-1 retry backoff ceiling (`15_000..=60_000` ms).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_retry_backoff_max_ms: Option<u64>,
    },
    /// Authorizes one post-R2-retirement `backup_repair_copy` operation from a verified
    /// surviving cloud-sink replica (`source_sink_id`) to a target sink (`sink_id`) without
    /// requiring the original R2 ciphertext object to still exist (`R14-H1`).
    BackupRepairCopy {
        /// Unique repair write attempt ID in Control D1.
        attempt_id: String,
        /// Dataset ID.
        dataset_id: String,
        /// Generation sequence.
        generation_seq: u64,
        /// Logical object ID.
        logical_object_id: String,
        /// Monotonic repair sequence (`>= 1`).
        repair_seq: u64,
        /// Target sink ID receiving the replacement copy.
        sink_id: String,
        /// Target sink provider kind (`google_drive` or `aliyun_drive`).
        provider_kind: SinkProviderKind,
        /// Target sink account ID inside `SinkAccountDO`.
        account_id: String,
        /// Target sink enrolled OAuth credential grant ID.
        grant_id: String,
        /// Target sink endpoint generation.
        endpoint_generation: String,
        /// Target sink pinned Drive ID (`"my_drive"` or shared/Aliyun drive ID).
        drive_id: String,
        /// Target sink pinned dedicated root folder ID (`D4.6`).
        root_folder_id: String,
        /// Target sink pinned explicit object-name prefix (`D4.6`).
        object_prefix: String,
        /// Exact attempt-unique remote object name inside `root_folder_id`.
        remote_object_name: String,
        /// Authoritative surviving source sink ID holding the intact replica.
        source_sink_id: String,
        /// Surviving source sink provider kind.
        source_provider_kind: SinkProviderKind,
        /// Surviving source sink account ID.
        source_account_id: String,
        /// Surviving source sink enrolled OAuth credential grant ID (`R15-H1`).
        source_grant_id: String,
        /// Surviving source sink Control-authorized credential `grant_revision` (`>= 1`, `R15-H1`).
        source_grant_revision: u64,
        /// Surviving source sink endpoint generation.
        source_endpoint_generation: String,
        /// Surviving source replica remote Drive ID.
        source_remote_drive_id: String,
        /// Surviving source replica immutable remote file ID.
        source_remote_file_id: String,
        /// Surviving source replica immutable remote revision ID.
        source_remote_revision_id: String,
        /// Surviving source replica verified content hash.
        source_remote_content_hash: String,
        /// Expected ciphertext SHA-256 hex matching both surviving source and predecessor winner.
        cipher_sha256_hex: String,
        /// Expected exact ciphertext byte length matching both surviving source and predecessor winner.
        encoded_bytes: u64,
        /// Whether the generation's bound policy + target sink permit Google V2 lookup verify.
        policy_allows_lookup_verify: bool,
        /// Signed post-0122 marker (always `Some(true)` for tracked repair grants).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_grant_digest_in_receipt: Option<bool>,
        /// Target sink Control-authorized credential `grant_revision` (`>= 1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_revision: Option<u64>,
        /// Optional frozen Tier-1 Aliyun multipart size (`16..=64 MiB`, `1 MiB` aligned).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_aliyun_part_bytes: Option<u64>,
        /// Optional frozen Tier-1 Aliyun per-part stall timeout (`20_000..=90_000` ms).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_aliyun_part_stall_timeout_ms: Option<u64>,
        /// Optional frozen Tier-1 Google Drive resumable chunk size (`16..=64 MiB`, `1 MiB` aligned).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_gdrive_resumable_chunk_bytes: Option<u64>,
        /// Optional frozen Tier-1 retry backoff base (`2_000..=15_000` ms).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_retry_backoff_base_ms: Option<u64>,
        /// Optional frozen Tier-1 retry backoff ceiling (`15_000..=60_000` ms).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_retry_backoff_max_ms: Option<u64>,
    },
    /// Authorizes read-only verification of one exact pinned Google revision.
    /// This is not a copy, upload, repair, or key-unwrap capability.
    SinkScrubVerify {
        /// Control's unique scrub execution ID.
        scrub_id: String,
        /// Dataset owning the generation object plan.
        dataset_id: String,
        /// Generation sequence.
        generation_seq: u64,
        /// Frozen data or recovery object ordinal.
        ordinal: String,
        /// Pinned enrolled account ID.
        account_id: String,
        /// Authoritative sink ID.
        sink_id: String,
        /// Pinned endpoint generation.
        endpoint_generation: String,
        /// Current authorized credential grant ID.
        grant_id: String,
        /// Current credential revision (positive, never inferred).
        grant_revision: u64,
        /// Exact Google Drive immutable file identity.
        provider_file_id: String,
        /// Exact previously verified revision identity.
        head_revision_id: String,
        /// Pinned dedicated parent folder ID.
        remote_parent_id: String,
        /// Expected complete ciphertext length.
        encoded_bytes: u64,
        /// Expected complete ciphertext SHA-256.
        cipher_sha256_hex: String,
        /// Exact permitted read-only verification operation.
        mode: SinkScrubMode,
    },
}

/// P-256 signed short-lived capability grant minted by Control Worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAttemptGrant {
    /// Operation-specific capability payload.
    pub payload: AttemptGrantPayload,
    /// Unix epoch milliseconds when Control minted the grant.
    pub issued_at_ms: u64,
    /// Hard expiry Unix epoch milliseconds after which data-plane Workers MUST reject the grant.
    pub expires_at_ms: u64,
    /// Compressed SEC1 P-256 public key hex (66 lowercase hex chars) of Control.
    pub issuer_pubkey_hex: String,
    /// Raw 64-byte ECDSA P-256 signature hex (128 lowercase hex chars).
    pub signature_hex: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) -> Result<(), &'static str> {
    let len = u32::try_from(value.len()).map_err(|_| "grant field exceeds u32 length")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) -> Result<(), &'static str> {
    if let Some(v) = value {
        out.push(1);
        push_len_prefixed(out, v)
    } else {
        out.push(0);
        Ok(())
    }
}

fn push_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    if let Some(v) = value {
        out.push(1);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(0);
    }
}

fn push_opt_bool(out: &mut Vec<u8>, value: Option<bool>) {
    match value {
        None => out.push(0),
        Some(false) => out.push(1),
        Some(true) => out.push(2),
    }
}

impl AttemptGrantPayload {
    /// Returns `true` when this payload carries any Tier-1 frozen tuning field.
    #[must_use]
    pub const fn has_v2_frozen_tuning(&self) -> bool {
        match self {
            Self::CryptoSealEncrypt {
                frozen_ciphertext_part_bytes,
                ..
            } => frozen_ciphertext_part_bytes.is_some(),
            Self::CryptoDecryptStream { .. } | Self::SinkScrubVerify { .. } => false,
            Self::Shadow { .. } => true,
            Self::SinkCopyVerify {
                frozen_aliyun_part_bytes,
                frozen_aliyun_part_stall_timeout_ms,
                frozen_gdrive_resumable_chunk_bytes,
                frozen_retry_backoff_base_ms,
                frozen_retry_backoff_max_ms,
                ..
            }
            | Self::BackupRepairCopy {
                frozen_aliyun_part_bytes,
                frozen_aliyun_part_stall_timeout_ms,
                frozen_gdrive_resumable_chunk_bytes,
                frozen_retry_backoff_base_ms,
                frozen_retry_backoff_max_ms,
                ..
            } => {
                frozen_aliyun_part_bytes.is_some()
                    || frozen_aliyun_part_stall_timeout_ms.is_some()
                    || frozen_gdrive_resumable_chunk_bytes.is_some()
                    || frozen_retry_backoff_base_ms.is_some()
                    || frozen_retry_backoff_max_ms.is_some()
            }
        }
    }

    /// Returns `true` iff this write grant carries the explicit Control-signed
    /// `require_grant_digest_in_receipt: Some(true)` marker produced by post-0122
    /// tracked grant issuance (`R11-M3`).
    #[must_use]
    pub const fn has_explicit_tracked_grant_marker(&self) -> bool {
        match self {
            Self::CryptoSealEncrypt {
                require_grant_digest_in_receipt,
                ..
            }
            | Self::SinkCopyVerify {
                require_grant_digest_in_receipt,
                ..
            }
            | Self::BackupRepairCopy {
                require_grant_digest_in_receipt,
                ..
            } => matches!(require_grant_digest_in_receipt, Some(true)),
            Self::CryptoDecryptStream { .. } | Self::SinkScrubVerify { .. } => false,
            Self::Shadow { .. } => true,
        }
    }

    /// Returns `true` when this grant requires the executing Worker to sign
    /// `attempt_grant_digest_hex` into its verification/seal receipt (`R10-H2`, `R10-H4`).
    #[must_use]
    pub const fn requires_grant_digest_in_receipt(&self) -> bool {
        self.has_explicit_tracked_grant_marker()
            || self.has_v2_frozen_tuning()
            || matches!(self, Self::SinkScrubVerify { .. })
    }

    /// Returns `true` when this payload carries any v2 envelope extension
    /// (`require_grant_digest_in_receipt`, `grant_revision`, or Tier-1 frozen tuning fields)
    /// or uses a post-0122 v2-only variant (`BackupRepairCopy`), and therefore signs under
    /// `ATTEMPT_GRANT_DOMAIN_V2`.
    #[must_use]
    pub const fn uses_v2_grant_envelope(&self) -> bool {
        match self {
            Self::CryptoSealEncrypt {
                require_grant_digest_in_receipt,
                expected_pack_wire_version,
                ..
            } => {
                require_grant_digest_in_receipt.is_some()
                    || expected_pack_wire_version.is_some()
                    || self.has_v2_frozen_tuning()
            }
            Self::SinkCopyVerify {
                require_grant_digest_in_receipt,
                grant_revision,
                ..
            } => {
                require_grant_digest_in_receipt.is_some()
                    || grant_revision.is_some()
                    || self.has_v2_frozen_tuning()
            }
            Self::BackupRepairCopy { .. } | Self::SinkScrubVerify { .. } | Self::Shadow { .. } => {
                true
            }
            Self::CryptoDecryptStream { .. } => false,
        }
    }
}

/// Canonical length-prefixed, domain-separated bytes signed for [`SignedAttemptGrant`].
///
/// # Errors
///
/// Returns a static error message if any string exceeds `u32` byte length.
#[expect(
    clippy::too_many_lines,
    reason = "length-prefixed canonical framing of all grant variants"
)]
pub fn canonical_attempt_grant_message(
    payload: &AttemptGrantPayload,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Result<Vec<u8>, &'static str> {
    let uses_v2 = payload.uses_v2_grant_envelope();
    let mut out = Vec::with_capacity(560);
    out.extend_from_slice(if matches!(payload, AttemptGrantPayload::Shadow { .. }) {
        b"carrack.cf-data-plane.shadow-attempt-grant.v1\0"
    } else if uses_v2 {
        ATTEMPT_GRANT_DOMAIN_V2
    } else {
        ATTEMPT_GRANT_DOMAIN
    });
    out.extend_from_slice(&issued_at_ms.to_be_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    match payload {
        AttemptGrantPayload::Shadow { grant } => {
            let json =
                serde_json::to_string(grant).map_err(|_| "shadow grant serialization failed")?;
            push_len_prefixed(&mut out, &json)?;
        }
        AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id,
            dataset_id,
            generation_seq,
            logical_object_id,
            archive_id,
            key_id,
            cutover_epoch,
            staging_bucket,
            staging_key,
            staging_etag,
            ciphertext_bucket,
            ciphertext_key,
            plan_binding_digest_hex,
            expected_plaintext_sha256_hex,
            expected_plaintext_bytes,
            expected_frame_manifest_digest_hex,
            expected_pack_wire_version,
            require_grant_digest_in_receipt,
            frozen_ciphertext_part_bytes,
        } => {
            push_len_prefixed(&mut out, "crypto_seal_encrypt")?;
            push_len_prefixed(&mut out, attempt_id)?;
            push_len_prefixed(&mut out, dataset_id)?;
            out.extend_from_slice(&generation_seq.to_be_bytes());
            push_len_prefixed(&mut out, logical_object_id)?;
            push_len_prefixed(&mut out, archive_id)?;
            push_len_prefixed(&mut out, key_id)?;
            out.extend_from_slice(&cutover_epoch.to_be_bytes());
            push_len_prefixed(&mut out, staging_bucket)?;
            push_len_prefixed(&mut out, staging_key)?;
            push_len_prefixed(&mut out, staging_etag)?;
            push_len_prefixed(&mut out, ciphertext_bucket)?;
            push_len_prefixed(&mut out, ciphertext_key)?;
            push_len_prefixed(&mut out, plan_binding_digest_hex)?;
            push_len_prefixed(&mut out, expected_plaintext_sha256_hex)?;
            out.extend_from_slice(&expected_plaintext_bytes.to_be_bytes());
            push_len_prefixed(&mut out, expected_frame_manifest_digest_hex)?;
            if uses_v2 {
                push_opt_bool(&mut out, *require_grant_digest_in_receipt);
                push_opt_u64(&mut out, *frozen_ciphertext_part_bytes);
            }
            // An absent version leaves BOTH historical envelope encodings
            // byte-identical. The explicitly named extension has a fixed
            // two-byte integer payload.
            if let Some(version) = expected_pack_wire_version {
                push_len_prefixed(&mut out, "expected_pack_wire_version")?;
                out.extend_from_slice(&version.to_be_bytes());
            }
        }
        AttemptGrantPayload::CryptoDecryptStream {
            archive_id,
            key_id,
            ciphertext_bucket,
            ciphertext_key,
            ciphertext_etag,
            source_ciphertext_url,
            expected_plaintext_sha256_hex,
            expected_plaintext_total_bytes,
            allowed_range_start,
            allowed_range_end,
        } => {
            push_len_prefixed(&mut out, "crypto_decrypt_stream")?;
            push_len_prefixed(&mut out, archive_id)?;
            push_len_prefixed(&mut out, key_id)?;
            push_len_prefixed(&mut out, ciphertext_bucket)?;
            push_len_prefixed(&mut out, ciphertext_key)?;
            push_len_prefixed(&mut out, ciphertext_etag)?;
            push_opt_str(&mut out, source_ciphertext_url.as_deref())?;
            push_len_prefixed(&mut out, expected_plaintext_sha256_hex)?;
            out.extend_from_slice(&expected_plaintext_total_bytes.to_be_bytes());
            push_opt_u64(&mut out, *allowed_range_start);
            push_opt_u64(&mut out, *allowed_range_end);
        }
        AttemptGrantPayload::SinkCopyVerify {
            attempt_id,
            dataset_id,
            generation_seq,
            logical_object_id,
            repair_seq,
            sink_id,
            provider_kind,
            account_id,
            grant_id,
            endpoint_generation,
            drive_id,
            root_folder_id,
            object_prefix,
            remote_object_name,
            ciphertext_bucket,
            ciphertext_key,
            ciphertext_etag,
            cipher_sha256_hex,
            encoded_bytes,
            policy_allows_lookup_verify,
            require_grant_digest_in_receipt,
            grant_revision,
            frozen_aliyun_part_bytes,
            frozen_aliyun_part_stall_timeout_ms,
            frozen_gdrive_resumable_chunk_bytes,
            frozen_retry_backoff_base_ms,
            frozen_retry_backoff_max_ms,
        } => {
            push_len_prefixed(&mut out, "sink_copy_verify")?;
            push_len_prefixed(&mut out, attempt_id)?;
            push_len_prefixed(&mut out, dataset_id)?;
            out.extend_from_slice(&generation_seq.to_be_bytes());
            push_len_prefixed(&mut out, logical_object_id)?;
            out.extend_from_slice(&repair_seq.to_be_bytes());
            push_len_prefixed(&mut out, sink_id)?;
            push_len_prefixed(&mut out, provider_kind.as_str())?;
            push_len_prefixed(&mut out, account_id)?;
            push_len_prefixed(&mut out, grant_id)?;
            push_len_prefixed(&mut out, endpoint_generation)?;
            push_len_prefixed(&mut out, drive_id)?;
            push_len_prefixed(&mut out, root_folder_id)?;
            push_len_prefixed(&mut out, object_prefix)?;
            push_len_prefixed(&mut out, remote_object_name)?;
            push_len_prefixed(&mut out, ciphertext_bucket)?;
            push_len_prefixed(&mut out, ciphertext_key)?;
            push_len_prefixed(&mut out, ciphertext_etag)?;
            push_len_prefixed(&mut out, cipher_sha256_hex)?;
            out.extend_from_slice(&encoded_bytes.to_be_bytes());
            out.push(u8::from(*policy_allows_lookup_verify));
            if uses_v2 {
                push_opt_bool(&mut out, *require_grant_digest_in_receipt);
                push_opt_u64(&mut out, *grant_revision);
                push_opt_u64(&mut out, *frozen_aliyun_part_bytes);
                push_opt_u64(&mut out, *frozen_aliyun_part_stall_timeout_ms);
                push_opt_u64(&mut out, *frozen_gdrive_resumable_chunk_bytes);
                push_opt_u64(&mut out, *frozen_retry_backoff_base_ms);
                push_opt_u64(&mut out, *frozen_retry_backoff_max_ms);
            }
        }
        AttemptGrantPayload::BackupRepairCopy {
            attempt_id,
            dataset_id,
            generation_seq,
            logical_object_id,
            repair_seq,
            sink_id,
            provider_kind,
            account_id,
            grant_id,
            endpoint_generation,
            drive_id,
            root_folder_id,
            object_prefix,
            remote_object_name,
            source_sink_id,
            source_provider_kind,
            source_account_id,
            source_grant_id,
            source_grant_revision,
            source_endpoint_generation,
            source_remote_drive_id,
            source_remote_file_id,
            source_remote_revision_id,
            source_remote_content_hash,
            cipher_sha256_hex,
            encoded_bytes,
            policy_allows_lookup_verify,
            require_grant_digest_in_receipt,
            grant_revision,
            frozen_aliyun_part_bytes,
            frozen_aliyun_part_stall_timeout_ms,
            frozen_gdrive_resumable_chunk_bytes,
            frozen_retry_backoff_base_ms,
            frozen_retry_backoff_max_ms,
        } => {
            push_len_prefixed(&mut out, "backup_repair_copy")?;
            push_len_prefixed(&mut out, attempt_id)?;
            push_len_prefixed(&mut out, dataset_id)?;
            out.extend_from_slice(&generation_seq.to_be_bytes());
            push_len_prefixed(&mut out, logical_object_id)?;
            out.extend_from_slice(&repair_seq.to_be_bytes());
            push_len_prefixed(&mut out, sink_id)?;
            push_len_prefixed(&mut out, provider_kind.as_str())?;
            push_len_prefixed(&mut out, account_id)?;
            push_len_prefixed(&mut out, grant_id)?;
            push_len_prefixed(&mut out, endpoint_generation)?;
            push_len_prefixed(&mut out, drive_id)?;
            push_len_prefixed(&mut out, root_folder_id)?;
            push_len_prefixed(&mut out, object_prefix)?;
            push_len_prefixed(&mut out, remote_object_name)?;
            push_len_prefixed(&mut out, source_sink_id)?;
            push_len_prefixed(&mut out, source_provider_kind.as_str())?;
            push_len_prefixed(&mut out, source_account_id)?;
            push_len_prefixed(&mut out, source_grant_id)?;
            out.extend_from_slice(&source_grant_revision.to_be_bytes());
            push_len_prefixed(&mut out, source_endpoint_generation)?;
            push_len_prefixed(&mut out, source_remote_drive_id)?;
            push_len_prefixed(&mut out, source_remote_file_id)?;
            push_len_prefixed(&mut out, source_remote_revision_id)?;
            push_len_prefixed(&mut out, source_remote_content_hash)?;
            push_len_prefixed(&mut out, cipher_sha256_hex)?;
            out.extend_from_slice(&encoded_bytes.to_be_bytes());
            out.push(u8::from(*policy_allows_lookup_verify));
            push_opt_bool(&mut out, *require_grant_digest_in_receipt);
            push_opt_u64(&mut out, *grant_revision);
            push_opt_u64(&mut out, *frozen_aliyun_part_bytes);
            push_opt_u64(&mut out, *frozen_aliyun_part_stall_timeout_ms);
            push_opt_u64(&mut out, *frozen_gdrive_resumable_chunk_bytes);
            push_opt_u64(&mut out, *frozen_retry_backoff_base_ms);
            push_opt_u64(&mut out, *frozen_retry_backoff_max_ms);
        }
        AttemptGrantPayload::SinkScrubVerify {
            scrub_id,
            dataset_id,
            generation_seq,
            ordinal,
            account_id,
            sink_id,
            endpoint_generation,
            grant_id,
            grant_revision,
            provider_file_id,
            head_revision_id,
            remote_parent_id,
            encoded_bytes,
            cipher_sha256_hex,
            mode,
        } => {
            push_len_prefixed(&mut out, "sink_scrub_verify")?;
            push_len_prefixed(&mut out, scrub_id)?;
            push_len_prefixed(&mut out, dataset_id)?;
            out.extend_from_slice(&generation_seq.to_be_bytes());
            push_len_prefixed(&mut out, ordinal)?;
            push_len_prefixed(&mut out, account_id)?;
            push_len_prefixed(&mut out, sink_id)?;
            push_len_prefixed(&mut out, endpoint_generation)?;
            push_len_prefixed(&mut out, grant_id)?;
            out.extend_from_slice(&grant_revision.to_be_bytes());
            push_len_prefixed(&mut out, provider_file_id)?;
            push_len_prefixed(&mut out, head_revision_id)?;
            push_len_prefixed(&mut out, remote_parent_id)?;
            out.extend_from_slice(&encoded_bytes.to_be_bytes());
            push_len_prefixed(&mut out, cipher_sha256_hex)?;
            push_len_prefixed(&mut out, mode.as_str())?;
        }
    }
    Ok(out)
}

/// Validates structural invariants of [`AttemptGrantPayload`] before signing or after verification.
///
/// # Errors
///
/// Returns a static error message if any identifier or digest is malformed.
#[expect(
    clippy::too_many_lines,
    reason = "validates every field of all grant variants"
)]
pub fn validate_attempt_grant_payload(
    payload: &AttemptGrantPayload,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Result<(), &'static str> {
    match payload {
        AttemptGrantPayload::Shadow { grant } => grant.validate(issued_at_ms, expires_at_ms),
        AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id,
            dataset_id,
            logical_object_id,
            archive_id,
            key_id,
            staging_bucket,
            staging_key,
            staging_etag,
            ciphertext_bucket,
            ciphertext_key,
            plan_binding_digest_hex,
            expected_plaintext_sha256_hex,
            expected_frame_manifest_digest_hex,
            expected_pack_wire_version,
            require_grant_digest_in_receipt,
            frozen_ciphertext_part_bytes,
            ..
        } => {
            if !valid_safe_id(attempt_id, 128)
                || !valid_safe_id(dataset_id, 128)
                || !valid_safe_id(logical_object_id, 128)
                || !valid_archive_id(archive_id)
                || key_id.len() != 16
                || !key_id
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                || staging_bucket.trim().is_empty()
                || !valid_v2_staging_key(staging_key)
                || staging_etag.trim().is_empty()
                || ciphertext_bucket.trim().is_empty()
                || !valid_v2_attempt_key(ciphertext_key, attempt_id)
                || !valid_hex_sha256(plan_binding_digest_hex)
                || !valid_hex_sha256(expected_plaintext_sha256_hex)
                || !valid_hex_sha256(expected_frame_manifest_digest_hex)
            {
                return Err("crypto_seal_encrypt grant payload contains invalid fields");
            }
            if *require_grant_digest_in_receipt == Some(false) {
                return Err("require_grant_digest_in_receipt must be omitted or true");
            }
            if let Some(version) = expected_pack_wire_version
                && (!matches!(*version, 2..=4) || *require_grant_digest_in_receipt != Some(true))
            {
                return Err(
                    "explicit pack wire version requires a tracked v2 seal grant and a supported wire version",
                );
            }
            if let Some(part_bytes) = *frozen_ciphertext_part_bytes
                && (part_bytes % MIB != 0
                    || (!(TIER1_CRYPTO_PART_MIN..=R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX)
                        .contains(&part_bytes)
                        && (!(R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN
                            ..=R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX)
                            .contains(&part_bytes)
                            || *require_grant_digest_in_receipt != Some(true))))
            {
                return Err(
                    "crypto_seal_encrypt frozen_ciphertext_part_bytes violates signed multipart profile bounds",
                );
            }
            Ok(())
        }
        AttemptGrantPayload::CryptoDecryptStream {
            archive_id,
            key_id,
            ciphertext_etag,
            source_ciphertext_url,
            expected_plaintext_sha256_hex,
            expected_plaintext_total_bytes,
            allowed_range_start,
            allowed_range_end,
            ..
        } => {
            if !valid_archive_id(archive_id)
                || key_id.len() != 16
                || !key_id
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                || ciphertext_etag.trim().is_empty()
                || !valid_hex_sha256(expected_plaintext_sha256_hex)
            {
                return Err("crypto_decrypt_stream grant payload contains invalid fields");
            }
            if let Some(raw) = source_ciphertext_url {
                let url = url::Url::parse(raw).map_err(|_| "invalid ciphertext source URL")?;
                if !url.username().is_empty()
                    || url.password().is_some()
                    || url.query_pairs().any(|(name, _)| {
                        matches!(
                            name.to_ascii_lowercase().as_str(),
                            "access_token"
                                | "refresh_token"
                                | "oauth_token"
                                | "authorization"
                                | "key"
                        )
                    })
                {
                    return Err(
                        "ciphertext restore URL must not contain account OAuth credentials",
                    );
                }
            }
            if let (Some(s), Some(e)) = (*allowed_range_start, *allowed_range_end)
                && (s > e || e > *expected_plaintext_total_bytes)
            {
                return Err("crypto_decrypt_stream grant range is out of bounds");
            }
            Ok(())
        }
        AttemptGrantPayload::SinkCopyVerify {
            attempt_id,
            dataset_id,
            logical_object_id,
            sink_id,
            provider_kind,
            account_id,
            grant_id,
            endpoint_generation,
            drive_id,
            root_folder_id,
            object_prefix,
            remote_object_name,
            ciphertext_bucket,
            ciphertext_key,
            ciphertext_etag,
            cipher_sha256_hex,
            encoded_bytes,
            require_grant_digest_in_receipt,
            grant_revision,
            frozen_aliyun_part_bytes,
            frozen_aliyun_part_stall_timeout_ms,
            frozen_gdrive_resumable_chunk_bytes,
            frozen_retry_backoff_base_ms,
            frozen_retry_backoff_max_ms,
            ..
        } => {
            if !valid_safe_id(attempt_id, 128)
                || !valid_safe_id(dataset_id, 128)
                || !valid_safe_id(logical_object_id, 128)
                || !valid_safe_id(sink_id, 128)
                || account_id.trim().is_empty()
                || grant_id.trim().is_empty()
                || endpoint_generation.trim().is_empty()
                || drive_id.trim().is_empty()
                || root_folder_id.trim().is_empty()
                || object_prefix.trim().is_empty()
                || remote_object_name.trim().is_empty()
                || ciphertext_bucket.trim().is_empty()
                || ciphertext_key.trim().is_empty()
                || ciphertext_etag.trim().is_empty()
                || !valid_hex_sha256(cipher_sha256_hex)
                || *encoded_bytes == 0
            {
                return Err("sink_copy_verify grant payload contains invalid fields");
            }
            if *require_grant_digest_in_receipt == Some(false) {
                return Err("require_grant_digest_in_receipt must be omitted or true");
            }
            if *grant_revision == Some(0) {
                return Err("sink_copy_verify grant_revision must be >= 1");
            }
            if *require_grant_digest_in_receipt == Some(true) && grant_revision.is_none() {
                return Err("tracked sink_copy_verify grant must bind grant_revision >= 1");
            }
            validate_sink_frozen_tuning_fields(
                *provider_kind,
                payload.has_v2_frozen_tuning(),
                *frozen_aliyun_part_bytes,
                *frozen_aliyun_part_stall_timeout_ms,
                *frozen_gdrive_resumable_chunk_bytes,
                *frozen_retry_backoff_base_ms,
                *frozen_retry_backoff_max_ms,
                issued_at_ms,
                expires_at_ms,
            )
        }
        AttemptGrantPayload::BackupRepairCopy {
            attempt_id,
            dataset_id,
            logical_object_id,
            repair_seq,
            sink_id,
            provider_kind,
            account_id,
            grant_id,
            endpoint_generation,
            drive_id,
            root_folder_id,
            object_prefix,
            remote_object_name,
            source_sink_id,
            source_account_id,
            source_grant_id,
            source_grant_revision,
            source_endpoint_generation,
            source_remote_drive_id,
            source_remote_file_id,
            source_remote_revision_id,
            source_remote_content_hash,
            cipher_sha256_hex,
            encoded_bytes,
            require_grant_digest_in_receipt,
            grant_revision,
            frozen_aliyun_part_bytes,
            frozen_aliyun_part_stall_timeout_ms,
            frozen_gdrive_resumable_chunk_bytes,
            frozen_retry_backoff_base_ms,
            frozen_retry_backoff_max_ms,
            ..
        } => {
            if !valid_safe_id(attempt_id, 128)
                || !valid_safe_id(dataset_id, 128)
                || !valid_safe_id(logical_object_id, 128)
                || *repair_seq == 0
                || !valid_safe_id(sink_id, 128)
                || !valid_safe_id(source_sink_id, 128)
                || source_sink_id == sink_id
                || account_id.trim().is_empty()
                || grant_id.trim().is_empty()
                || endpoint_generation.trim().is_empty()
                || drive_id.trim().is_empty()
                || root_folder_id.trim().is_empty()
                || object_prefix.trim().is_empty()
                || remote_object_name.trim().is_empty()
                || source_account_id.trim().is_empty()
                || source_grant_id.trim().is_empty()
                || *source_grant_revision == 0
                || source_endpoint_generation.trim().is_empty()
                || source_remote_drive_id.trim().is_empty()
                || source_remote_file_id.trim().is_empty()
                || source_remote_revision_id.trim().is_empty()
                || source_remote_content_hash.trim().is_empty()
                || !valid_hex_sha256(cipher_sha256_hex)
                || *encoded_bytes == 0
            {
                return Err("backup_repair_copy grant payload contains invalid fields");
            }
            if *require_grant_digest_in_receipt != Some(true) {
                return Err("backup_repair_copy grant must require_grant_digest_in_receipt = true");
            }
            if !grant_revision.is_some_and(|rev| rev >= 1) {
                return Err("backup_repair_copy grant must bind grant_revision >= 1");
            }
            validate_sink_frozen_tuning_fields(
                *provider_kind,
                payload.has_v2_frozen_tuning(),
                *frozen_aliyun_part_bytes,
                *frozen_aliyun_part_stall_timeout_ms,
                *frozen_gdrive_resumable_chunk_bytes,
                *frozen_retry_backoff_base_ms,
                *frozen_retry_backoff_max_ms,
                issued_at_ms,
                expires_at_ms,
            )
        }
        AttemptGrantPayload::SinkScrubVerify {
            scrub_id,
            dataset_id,
            generation_seq,
            ordinal,
            account_id,
            sink_id,
            endpoint_generation,
            grant_id,
            grant_revision,
            provider_file_id,
            head_revision_id,
            remote_parent_id,
            encoded_bytes,
            cipher_sha256_hex,
            ..
        } => {
            if ![
                scrub_id,
                dataset_id,
                ordinal,
                account_id,
                sink_id,
                endpoint_generation,
                grant_id,
                provider_file_id,
                head_revision_id,
                remote_parent_id,
            ]
            .iter()
            .all(|id| valid_safe_id(id, 128))
                || *generation_seq == 0
                || *grant_revision == 0
                || *encoded_bytes == 0
                || !valid_hex_sha256(cipher_sha256_hex)
                || expires_at_ms <= issued_at_ms
                || expires_at_ms - issued_at_ms > MAX_SINK_SCRUB_GRANT_TTL_MS
            {
                return Err(
                    "sink_scrub_verify grant payload contains invalid fields or exceeds its one-hour lifetime",
                );
            }
            Ok(())
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "validates shared sink Tier-1 frozen tuning bounds for both SinkCopyVerify and BackupRepairCopy grants"
)]
fn validate_sink_frozen_tuning_fields(
    provider_kind: SinkProviderKind,
    has_v2_frozen_tuning: bool,
    frozen_aliyun_part_bytes: Option<u64>,
    frozen_aliyun_part_stall_timeout_ms: Option<u64>,
    frozen_gdrive_resumable_chunk_bytes: Option<u64>,
    frozen_retry_backoff_base_ms: Option<u64>,
    frozen_retry_backoff_max_ms: Option<u64>,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Result<(), &'static str> {
    if let Some(p) = frozen_aliyun_part_bytes
        && (!(TIER1_SINK_PART_MIN..=TIER1_SINK_PART_MAX).contains(&p) || p % MIB != 0)
    {
        return Err("sink_copy_verify frozen_aliyun_part_bytes violates Tier-1 bounds");
    }
    if let Some(t) = frozen_aliyun_part_stall_timeout_ms
        && !(TIER1_STALL_MIN_MS..=TIER1_STALL_MAX_MS).contains(&t)
    {
        return Err("sink_copy_verify frozen_aliyun_part_stall_timeout_ms violates Tier-1 bounds");
    }
    if let Some(c) = frozen_gdrive_resumable_chunk_bytes
        && (!(TIER1_SINK_PART_MIN..=TIER1_SINK_PART_MAX).contains(&c) || c % MIB != 0)
    {
        return Err("sink_copy_verify frozen_gdrive_resumable_chunk_bytes violates Tier-1 bounds");
    }
    if let Some(b) = frozen_retry_backoff_base_ms
        && !(TIER1_BACKOFF_BASE_MIN_MS..=TIER1_BACKOFF_BASE_MAX_MS).contains(&b)
    {
        return Err("sink_copy_verify frozen_retry_backoff_base_ms violates Tier-1 bounds");
    }
    if let Some(m) = frozen_retry_backoff_max_ms
        && !(TIER1_BACKOFF_MAX_MIN_MS..=TIER1_BACKOFF_MAX_MAX_MS).contains(&m)
    {
        return Err("sink_copy_verify frozen_retry_backoff_max_ms violates Tier-1 bounds");
    }
    if let (Some(b), Some(m)) = (frozen_retry_backoff_base_ms, frozen_retry_backoff_max_ms)
        && b > m
    {
        return Err("sink_copy_verify retry backoff base exceeds max");
    }
    if let Some(t) = frozen_aliyun_part_stall_timeout_ms {
        let grant_lifetime_ms = expires_at_ms.saturating_sub(issued_at_ms);
        if t > grant_lifetime_ms / 2 {
            return Err(
                "sink_copy_verify frozen_aliyun_part_stall_timeout_ms exceeds half of grant lifetime",
            );
        }
    }
    if has_v2_frozen_tuning {
        // R5-M3: Every v2 sink grant MUST explicitly freeze BOTH retry backoff
        // bounds so mixed-release Byte-Mover Workers never fall back to local defaults.
        if frozen_retry_backoff_base_ms.is_none() {
            return Err("sink_copy_verify v2 grant must freeze frozen_retry_backoff_base_ms");
        }
        if frozen_retry_backoff_max_ms.is_none() {
            return Err("sink_copy_verify v2 grant must freeze frozen_retry_backoff_max_ms");
        }
        match provider_kind {
            SinkProviderKind::AliyunDrive => {
                if frozen_gdrive_resumable_chunk_bytes.is_some() {
                    return Err(
                        "sink_copy_verify v2 Aliyun grant must not carry frozen_gdrive_resumable_chunk_bytes",
                    );
                }
                if frozen_aliyun_part_bytes.is_none() {
                    return Err(
                        "sink_copy_verify v2 Aliyun grant must freeze frozen_aliyun_part_bytes",
                    );
                }
                if frozen_aliyun_part_stall_timeout_ms.is_none() {
                    return Err(
                        "sink_copy_verify v2 Aliyun grant must freeze frozen_aliyun_part_stall_timeout_ms",
                    );
                }
            }
            SinkProviderKind::GoogleDrive => {
                if frozen_aliyun_part_bytes.is_some()
                    || frozen_aliyun_part_stall_timeout_ms.is_some()
                {
                    return Err(
                        "sink_copy_verify v2 Google Drive grant must not carry frozen_aliyun_* fields",
                    );
                }
                if frozen_gdrive_resumable_chunk_bytes.is_none() {
                    return Err(
                        "sink_copy_verify v2 Google Drive grant must freeze frozen_gdrive_resumable_chunk_bytes",
                    );
                }
            }
        }
    }
    Ok(())
}

/// Signs an [`AttemptGrantPayload`] with Control Worker's P-256 signing key.
///
/// # Errors
///
/// Returns a static error message if timestamps or payload fields are invalid.
pub fn sign_attempt_grant(
    signing_key: &SigningKey,
    payload: AttemptGrantPayload,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Result<SignedAttemptGrant, &'static str> {
    if issued_at_ms == 0 || expires_at_ms <= issued_at_ms {
        return Err("attempt grant requires 0 < issued_at_ms < expires_at_ms");
    }
    validate_attempt_grant_payload(&payload, issued_at_ms, expires_at_ms)?;
    let msg = canonical_attempt_grant_message(&payload, issued_at_ms, expires_at_ms)?;
    let (issuer_pubkey_hex, signature_hex) = sign_p256_message_hex(signing_key, &msg);
    Ok(SignedAttemptGrant {
        payload,
        issued_at_ms,
        expires_at_ms,
        issuer_pubkey_hex,
        signature_hex,
    })
}

/// Domain separator for [`signed_attempt_grant_digest_hex`], uniquely binding
/// upgraded receipts to the exact Control-signed attempt grant (`R8-H2`, `R8-H3`).
const ATTEMPT_GRANT_DIGEST_DOMAIN: &[u8] = b"carrack.cf-data-plane.attempt-grant-digest.v1\0";

/// Computes the canonical lowercase SHA-256 hex digest of an exact [`SignedAttemptGrant`]
/// (covering canonical payload, `issued_at_ms`, `expires_at_ms`, `issuer_pubkey_hex`,
/// and `signature_hex`).
///
/// # Errors
///
/// Returns a static error message if the grant fails canonical framing or has
/// malformed issuer/signature hex.
pub fn signed_attempt_grant_digest_hex(grant: &SignedAttemptGrant) -> Result<String, &'static str> {
    use sha2::{Digest as _, Sha256};

    if grant.issuer_pubkey_hex.len() != 66
        || !grant
            .issuer_pubkey_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || grant.signature_hex.len() != 128
        || !grant
            .signature_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("signed attempt grant has malformed issuer_pubkey_hex or signature_hex");
    }
    let canonical =
        canonical_attempt_grant_message(&grant.payload, grant.issued_at_ms, grant.expires_at_ms)?;
    let mut hasher = Sha256::new();
    hasher.update(ATTEMPT_GRANT_DIGEST_DOMAIN);
    let canonical_len =
        u32::try_from(canonical.len()).map_err(|_| "attempt grant message exceeds u32 length")?;
    hasher.update(canonical_len.to_be_bytes());
    hasher.update(&canonical);
    hasher.update(grant.issuer_pubkey_hex.as_bytes());
    hasher.update(grant.signature_hex.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

/// Determines whether an upgraded data-plane Worker (Crypto or Byte Mover) should
/// attach `attempt_grant_digest_hex` (v2 receipt signing domain) when signing a
/// verification/seal receipt (`R9-M3`, `R10-H2`).
///
/// Driven purely by the Control-signed grant payload so there is ZERO intermediate
/// rollout gap between upgrading Control and flipping Worker flags:
/// - Legacy pre-0122 Control omits `require_grant_digest_in_receipt` and all `frozen_*`
///   fields -> returns `false` -> Worker emits a 100% base-Control-compatible v1 receipt.
/// - Post-0122 Control signs `require_grant_digest_in_receipt: Some(true)` on EVERY
///   tracked grant (independently of Tier-1 tuning) -> returns `true` -> upgraded Worker
///   immediately emits the digest-bearing receipt that post-0122 Control requires.
#[must_use]
pub const fn should_emit_attempt_grant_digest_in_receipt(grant: &SignedAttemptGrant) -> bool {
    grant.payload.requires_grant_digest_in_receipt()
}

/// Fences stale pre-0122 or untracked issuers on upgraded data-plane Workers and
/// Durable Object brokers once `CARRACK_REQUIRE_TRACKED_GRANT_V2=true` is enabled
/// (`R10-H4`, `R11-H3`, `R11-M3`), rejecting grants that omit the explicit Control-signed
/// `require_grant_digest_in_receipt: Some(true)` marker BEFORE external R2 or cloud-drive
/// provider mutations.
///
/// # Errors
///
/// Returns `"legacy_untracked_grant_rejected"` when `require_tracked_grant_v2` is `true`
/// and the grant lacks explicit `require_grant_digest_in_receipt: Some(true)`.
pub const fn check_worker_tracked_grant_fence(
    grant: &SignedAttemptGrant,
    require_tracked_grant_v2: bool,
) -> Result<(), &'static str> {
    if require_tracked_grant_v2 && !grant.payload.has_explicit_tracked_grant_marker() {
        return Err("legacy_untracked_grant_rejected");
    }
    Ok(())
}

fn has_valid_relative_key_segments(key: &str) -> bool {
    if key.is_empty()
        || key.len() > 512
        || key.starts_with('/')
        || key.ends_with('/')
        || key.bytes().any(|b| b <= 0x1f || b == 0x7f || b == b'\\')
    {
        return false;
    }
    !key.split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// Validates that an R2 key is a canonical V2 dataset path (`v2/datasets/...` or
/// `<prefix>/v2/datasets/...`) without path-traversal segments (`"."` / `".."`),
/// permitting legal consecutive dots inside an identifier segment such as `pack..v2`
/// (`R10-M6`).
#[must_use]
pub fn valid_v2_dataset_key(key: &str) -> bool {
    if !has_valid_relative_key_segments(key) {
        return false;
    }
    key.starts_with("v2/datasets/") || key.contains("/v2/datasets/")
}

/// Validates that a staging R2 key is a canonical V2 dataset staging path without
/// path-traversal segments (`"."` / `".."`), permitting legal consecutive dots inside
/// an identifier segment such as `pack..v2` (`R10-M6`).
#[must_use]
pub fn valid_v2_staging_key(key: &str) -> bool {
    valid_v2_dataset_key(key)
}

/// Validates that a ciphertext R2 key is a canonical attempt-scoped V2 dataset path
/// containing `/attempts/<attempt_id>/` without path-traversal segments (`"."` / `".."`),
/// permitting legal consecutive dots inside an identifier segment such as `pack..v2`
/// (`R9-L2`, `R10-M6`).
#[must_use]
pub fn valid_v2_attempt_key(key: &str, attempt_id: &str) -> bool {
    if !has_valid_relative_key_segments(key) || !valid_safe_id(attempt_id, 128) {
        return false;
    }
    let has_v2_root = key.starts_with("v2/datasets/") || key.contains("/v2/datasets/");
    let expected_attempt = format!("/attempts/{attempt_id}/");
    has_v2_root && key.contains(&expected_attempt)
}

/// Verifies a [`SignedAttemptGrant`] against Control's pinned P-256 public key
/// and enforces strict expiry (`now_ms <= expires_at_ms`).
///
/// # Errors
///
/// Returns a static error message if issuer disagrees, grant expired, payload is malformed,
/// or P-256 ECDSA verification fails.
pub fn verify_attempt_grant(
    grant: &SignedAttemptGrant,
    pinned_control_pubkey_hex: &str,
    now_ms: u64,
) -> Result<(), &'static str> {
    if grant.issuer_pubkey_hex != pinned_control_pubkey_hex {
        return Err("attempt grant issuer_pubkey_hex does not match pinned Control key");
    }
    if grant.issued_at_ms == 0 || grant.expires_at_ms <= grant.issued_at_ms {
        return Err("attempt grant timestamps are invalid");
    }
    if now_ms > grant.expires_at_ms
        || (matches!(grant.payload, AttemptGrantPayload::Shadow { .. })
            && (now_ms < grant.issued_at_ms || now_ms >= grant.expires_at_ms))
    {
        return Err("attempt grant has expired");
    }
    validate_attempt_grant_payload(&grant.payload, grant.issued_at_ms, grant.expires_at_ms)?;
    let msg =
        canonical_attempt_grant_message(&grant.payload, grant.issued_at_ms, grant.expires_at_ms)?;
    verify_p256_signature_hex(pinned_control_pubkey_hex, &msg, &grant.signature_hex)
}

/// Independent, finite shadow authority. Legacy envelopes have no fields in
/// this domain, and no shadow capability is accepted as a legacy operation.
pub mod shadow {
    use super::{MIB, SinkScrubMode, valid_v2_attempt_key};
    use crate::auth::{decode_p256_verifying_key_hex, valid_hex_sha256, valid_safe_id};
    use carrack_backup_pack::{
        canonical_physical_root_slug, carrenc1_encoded_bytes,
        recovery_v2::{ObjectRole, ordinal_index},
    };
    use serde::{Deserialize, Serialize};

    /// Maximum number of D/R objects in a pilot generation.
    pub const MAX_OBJECTS: u64 = 24;
    /// Maximum aggregate stored plaintext in a pilot generation.
    pub const MAX_GENERATION_BYTES: u64 = 2048 * MIB;
    /// Maximum ciphertext object, including encryption overhead.
    pub const MAX_CIPHERTEXT_BYTES: u64 = 1024 * MIB;
    /// Maximum signed metadata marker plaintext.
    pub const MAX_MARKER_BYTES: u64 = 2 * MIB;
    /// Fixed grant lifetime, including read-only verification.
    pub const MAX_TTL_MS: u64 = 600_000;
    /// Frozen V4 ciphertext multipart profile.
    pub const CIPHER_PART_BYTES: u64 = 256 * MIB;
    /// Frozen Google Drive resumable upload profile.
    pub const GOOGLE_CHUNK_BYTES: u64 = 64 * MIB;
    /// Exact marker document schema.
    pub const MARKER_SCHEMA: &str = "carrack-v2-shadow-commit-marker/v1";

    const MAX_D1: u64 = (1 << 53) - 1;

    /// Immutable reservation, enrollment and frozen window identity.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Scope {
        /// Independent shadow enrollment.
        pub enrollment_id: String,
        /// Birth policy activation.
        pub activation_seq: u64,
        /// Approved policy content.
        pub policy_content_digest_hex: String,
        /// Approved tuning envelope.
        pub allowed_envelope_digest_hex: String,
        /// Approved destinations.
        pub approved_destinations_digest_hex: String,
        /// Independent dataset (same identity as the shadow archive).
        pub dataset_id: String,
        /// Independent archive.
        pub archive_id: String,
        /// Its globally reserved physical root.
        pub physical_root_slug: String,
        /// Original source dataset.
        pub source_dataset_id: String,
        /// Exact registered stream.
        pub stream_id: String,
        /// Non-reusable reservation (not the sequence alone).
        pub reservation_id: String,
        /// Committed or reserved sequence.
        pub generation_seq: u64,
        /// Frozen source membership.
        pub source_manifest_sha256_hex: String,
        /// Frozen source retention pin.
        pub source_pin_sha256_hex: String,
        /// Frozen entire object plan.
        pub frozen_plan_digest_hex: String,
        /// Exact signed checkpoint.
        pub checkpoint_sha256_hex: String,
        /// Aggregate planned object count.
        pub planned_object_count: u64,
        /// Aggregate planned stored plaintext.
        pub planned_stored_bytes: u64,
        /// Maximum encoded ordinal in the plan.
        pub max_ordinal_bytes: u64,
    }

    /// Exact finite dispatch and current attempt-set identity.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Attempt {
        /// D/R or marker copy attempt (read grants name the verified copy).
        pub attempt_id: String,
        /// Current attempt-set revision (initially 1).
        pub attempt_set_revision: u64,
        /// Stable grant or verification execution identifier.
        pub grant_id: String,
        /// Monotonic write grant revision (schedule revision + 1 for scrub).
        pub grant_revision: u64,
        /// Exact finite dispatch deadline.
        pub deadline_ms: u64,
        /// Last possible physical write completion.
        pub late_write_ends_at_ms: u64,
    }

    /// Keyring custody binding; contains no key material.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct KeyScope {
        /// Fresh attested historical escrow audit.
        pub audit_id: String,
        /// Digest of all escrowed key identities.
        pub key_id_set_digest_hex: String,
        /// Current crypto-attested-only issuer.
        pub issuer_pubkey_hex: String,
        /// Selected archive key.
        pub key_id: String,
        /// Current cutover fence.
        pub cutover_epoch: u64,
    }

    /// Exact enrolled Google destination and current credential authorization.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct GoogleScope {
        /// Enrolled sink.
        pub sink_id: String,
        /// Physical Google account identity, shared across lanes.
        pub account_id: String,
        /// Pinned grant (not the write attempt grant ID).
        pub credential_grant_id: String,
        /// Current credential revision.
        pub credential_revision: u64,
        /// Pinned endpoint generation.
        pub endpoint_generation: String,
        /// Pinned provider drive.
        pub drive_id: String,
        /// Pinned dedicated folder.
        pub root_folder_id: String,
        /// Disjoint shadow object prefix.
        pub object_prefix: String,
        /// Pinned Byte-Mover verifier.
        pub verifier_pubkey_hex: String,
    }

    /// Exact stored plaintext/ciphertext geometry, separating pack from metadata.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Plan {
        /// Canonical D/R ordinal or the literal "marker".
        pub ordinal: String,
        /// Exact plaintext length.
        pub plaintext_bytes: u64,
        /// Exact CARRENC1 encoded length.
        pub ciphertext_bytes: u64,
        /// Expected whole plaintext digest.
        pub plaintext_sha256_hex: String,
        /// Canonical object-plan or marker digest.
        pub plan_binding_digest_hex: String,
        /// Typed content and codec geometry.
        pub content: Content,
    }

    /// Metadata is not a valid V4 pack plan.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Content {
        /// Initial immutable V4 D/R pack.
        Pack {
            /// Exact wire version (4).
            wire_version: u16,
            /// Frozen member codec level (3).
            zstd_level: u16,
            /// Frozen extent ceiling (512 MiB).
            extent_bytes: u64,
            /// Exact compact frozen manifest digest.
            frozen_manifest_sha256_hex: String,
            /// Exact verified frame manifest commitment.
            frame_manifest_digest_hex: String,
        },
        /// Post-commit signed canonical metadata.
        Marker {
            /// Exact marker schema.
            schema: String,
            /// Exact already-committed attestation digest.
            commit_attestation_sha256_hex: String,
        },
    }

    /// Exact attempt-qualified R2 physical identity.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct R2Target {
        /// Dedicated physical bucket.
        pub bucket: String,
        /// Attempt-unique key.
        pub key: String,
        /// Control-assigned incarnation (not an `ETag`).
        pub incarnation_id: String,
    }

    /// Exact previously verified winner used as the sole R2 source.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct R2Winner {
        /// Source winning attempt.
        pub attempt_id: String,
        /// Exact physical identity.
        pub target: R2Target,
        /// Immutable R2 `ETag`.
        pub etag: String,
        /// Verified byte length.
        pub bytes: u64,
        /// Verified whole-object SHA-256.
        pub sha256_hex: String,
        /// Immutable accepted source receipt.
        pub receipt_sha256_hex: String,
    }

    /// Exact assigned executor and lease binding for staging.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Lease {
        /// Control-selected task.
        pub task_id: String,
        /// Current task attempt.
        pub task_attempt: u64,
        /// Control-selected executor.
        pub executor_id: String,
        /// Selected executor generation.
        pub executor_generation: u64,
        /// Immutable typed task side specification.
        pub side_spec_sha256_hex: String,
        /// Exact current lease deadline.
        pub lease_expires_at_ms: u64,
    }

    /// Exact previously accepted Google copy pin for read-only integrity operations.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RemotePin {
        /// Exact immutable provider file identity.
        pub provider_file_id: String,
        /// Exact immutable provider revision identity.
        pub head_revision_id: String,
        /// Expected remote object name in the enrolled folder.
        pub object_name: String,
        /// Whole ciphertext digest.
        pub cipher_sha256_hex: String,
        /// Exact accepted sink receipt.
        pub receipt_sha256_hex: String,
    }

    /// Wave 2 evidence fixed in D1 before a repair can be dispatched.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Repair {
        /// Initial attempt set of a protected successor reservation.
        Successor {
            /// Exact authority linking the verified original source and incident.
            authority_sha256_hex: String,
        },
        /// In-place replacement of the full staging/seal footprint.
        Reconstruction {
            /// Open precommit loss bound to the replacement slot.
            incident_id: String,
            /// Exact verified reconstruction pin.
            source_pin_id: String,
            /// Content commitment of that pin.
            source_pin_sha256_hex: String,
        },
        /// A sink-only replacement reusing the exact signed R2 winner in the work.
        RetainedCiphertext {
            /// Open precommit loss bound to the replacement slot.
            incident_id: String,
            /// Prior sealed winner's attempt-set revision.
            sealed_attempt_set_revision: u64,
        },
    }

    /// Distinct capabilities, not flags on a legacy pack or sink-copy grant.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Work {
        /// Stage a V4 pack via the exact assigned lease.
        Stage {
            /// Exact destination.
            target: R2Target,
            /// Exact executor lease.
            lease: Lease,
        },
        /// Seal only the exact verified V4 staging winner.
        Seal {
            /// Exact accepted staging winner.
            source: R2Winner,
            /// Exact ciphertext destination.
            target: R2Target,
        },
        /// Copy only the exact verified CARRENC1 pack winner.
        SinkCopy {
            /// Exact ciphertext winner.
            source: R2Winner,
            /// Exact attempt-qualified remote name.
            remote_object_name: String,
        },
        /// Stage an exact successor or reconstruction pack under a repair lease.
        RepairStage {
            /// Exact destination.
            target: R2Target,
            /// Exact executor lease.
            lease: Lease,
            /// Immutable repair authority.
            repair: Repair,
        },
        /// Seal only the verified staging winner of this repair attempt set.
        RepairSeal {
            /// Exact accepted staging winner.
            source: R2Winner,
            /// Exact ciphertext destination.
            target: R2Target,
            /// Immutable repair authority.
            repair: Repair,
        },
        /// Copy the current sealed repair winner or an explicitly retained prior winner.
        RepairSinkCopy {
            /// Exact ciphertext winner, including its accepted seal receipt digest.
            source: R2Winner,
            /// Exact new attempt-qualified remote name.
            remote_object_name: String,
            /// Immutable repair authority.
            repair: Repair,
        },
        /// Stage only a committed canonical metadata marker.
        MarkerStage {
            /// Exact marker plaintext destination.
            target: R2Target,
            /// Exact executor lease.
            lease: Lease,
        },
        /// Encrypt only the committed metadata marker.
        MarkerSeal {
            /// Exact accepted marker plaintext.
            source: R2Winner,
            /// Exact marker ciphertext destination.
            target: R2Target,
        },
        /// Publish only the create-only committed marker.
        MarkerCopy {
            /// Exact marker ciphertext winner.
            source: R2Winner,
            /// Exact .committed.enc name.
            remote_object_name: String,
        },
        /// Periodic post-commit verification (never a write grant).
        Scrub {
            /// Immutable winning remote revision.
            pin: RemotePin,
            /// Current scrub schedule revision (may start at zero).
            schedule_revision: u64,
            /// Exact read-only permitted operation.
            mode: SinkScrubMode,
        },
        /// Separate reserved-ordinal full precommit verification. Its
        /// existence is not early-retirement or replacement authority.
        Precommit {
            /// Immutable winning remote revision.
            pin: RemotePin,
            /// Exact independently retained ordinal source pin digest.
            source_pin_sha256_hex: String,
            /// Deadline of independently retained source bytes.
            source_retained_until_ms: u64,
        },
    }

    impl Work {
        /// Exact durable authority kind.
        #[must_use]
        pub const fn kind(&self) -> &'static str {
            match self {
                Self::Stage { .. } | Self::RepairStage { .. } => "stage",
                Self::Seal { .. } | Self::RepairSeal { .. } => "seal",
                Self::SinkCopy { .. } | Self::RepairSinkCopy { .. } => "sink_copy",
                Self::MarkerStage { .. } => "marker_stage",
                Self::MarkerSeal { .. } => "marker_seal",
                Self::MarkerCopy { .. } => "marker_copy",
                Self::Scrub {
                    mode: SinkScrubMode::Lookup,
                    ..
                } => "lookup",
                Self::Scrub {
                    mode: SinkScrubMode::Full,
                    ..
                } => "full_scrub",
                Self::Precommit { .. } => "precommit",
            }
        }

        /// Read-only grants do not enter the write-attempt ledger.
        #[must_use]
        pub const fn is_read_only(&self) -> bool {
            matches!(self, Self::Scrub { .. } | Self::Precommit { .. })
        }

        /// Explicit Wave 2 authority carried only by pack repair writes.
        #[must_use]
        pub const fn repair(&self) -> Option<&Repair> {
            match self {
                Self::RepairStage { repair, .. }
                | Self::RepairSeal { repair, .. }
                | Self::RepairSinkCopy { repair, .. } => Some(repair),
                _ => None,
            }
        }

        /// Physical staging target and assigned lease, including typed repair staging.
        #[must_use]
        pub const fn staging(&self) -> Option<(&R2Target, &Lease)> {
            match self {
                Self::Stage { target, lease }
                | Self::RepairStage { target, lease, .. }
                | Self::MarkerStage { target, lease } => Some((target, lease)),
                _ => None,
            }
        }

        /// Exact sink-copy source and destination across shadow write lanes.
        #[must_use]
        pub const fn sink_copy(&self) -> Option<(&R2Winner, &str)> {
            match self {
                Self::SinkCopy {
                    source,
                    remote_object_name,
                }
                | Self::RepairSinkCopy {
                    source,
                    remote_object_name,
                    ..
                }
                | Self::MarkerCopy {
                    source,
                    remote_object_name,
                } => Some((source, remote_object_name.as_str())),
                _ => None,
            }
        }
    }

    /// Complete signed shadow capability. All fields are required even
    /// when legacy tracked-grant enforcement has not been enabled.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Grant {
        /// Exact reservation.
        pub scope: Scope,
        /// Exact attempt/revision/deadlines.
        pub attempt: Attempt,
        /// Exact object.
        pub plan: Plan,
        /// Exact keyring custody.
        pub key: KeyScope,
        /// Exact enrolled destination.
        pub google: GoogleScope,
        /// Exact typed finite operation.
        pub work: Work,
    }

    impl Grant {
        /// Marker identity is never inferred from the remote filename.
        #[must_use]
        pub const fn is_marker(&self) -> bool {
            matches!(self.plan.content, Content::Marker { .. })
        }

        /// Exact remote marker name, distinct from D/R filenames.
        #[must_use]
        pub fn marker_name(&self) -> String {
            format!(
                "{}gen-{}-{}-att-{}.committed.enc",
                self.google.object_prefix,
                self.scope.generation_seq,
                self.scope.checkpoint_sha256_hex,
                self.attempt.attempt_id
            )
        }

        fn valid_target(&self, t: &R2Target, id: &str, stage: bool) -> bool {
            let lane = if stage { "ingest" } else { "packs" };
            let bucket_prefix = if stage {
                "carrack-v2-staging-"
            } else {
                "carrack-v2-ciphertext-"
            };
            valid_safe_id(&t.incarnation_id, 128)
                && t.bucket.starts_with(bucket_prefix)
                && valid_safe_id(&t.bucket, 128)
                && valid_v2_attempt_key(&t.key, id)
                && t.key.starts_with(&format!(
                    "v2/datasets/{}/{lane}/",
                    self.scope.physical_root_slug
                ))
        }

        fn valid_source(&self, s: &R2Winner, stage: bool) -> bool {
            s.attempt_id != self.attempt.attempt_id
                && self.valid_target(&s.target, &s.attempt_id, stage)
                && !s.etag.is_empty()
                && s.etag.len() <= 256
                && s.etag.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
                && valid_hex_sha256(&s.sha256_hex)
                && valid_hex_sha256(&s.receipt_sha256_hex)
                && if stage {
                    s.bytes == self.plan.plaintext_bytes
                        && s.sha256_hex == self.plan.plaintext_sha256_hex
                } else {
                    s.bytes == self.plan.ciphertext_bytes
                }
        }

        fn valid_remote_name(&self, name: &str) -> bool {
            valid_safe_id(name, 512)
                && name.starts_with(&self.google.object_prefix)
                && if self.is_marker() {
                    name == self.marker_name()
                } else {
                    !name.ends_with(".committed.enc")
                        && name.ends_with(&format!("-att-{}.enc", self.attempt.attempt_id))
                }
        }

        fn valid_pin(&self, pin: &RemotePin) -> bool {
            self.valid_remote_name(&pin.object_name)
                && valid_safe_id(&pin.provider_file_id, 512)
                && valid_safe_id(&pin.head_revision_id, 512)
                && valid_hex_sha256(&pin.cipher_sha256_hex)
                && valid_hex_sha256(&pin.receipt_sha256_hex)
        }

        fn valid_lease(lease: &Lease, expires: u64) -> bool {
            valid_safe_id(&lease.task_id, 128)
                && valid_safe_id(&lease.executor_id, 128)
                && (1..=MAX_D1).contains(&lease.task_attempt)
                && (1..=MAX_D1).contains(&lease.executor_generation)
                && valid_hex_sha256(&lease.side_spec_sha256_hex)
                && (expires..=MAX_D1).contains(&lease.lease_expires_at_ms)
        }

        fn validate_scope(&self) -> Result<(), &'static str> {
            let s = &self.scope;
            let a = &self.attempt;
            let g = &self.google;
            let k = &self.key;
            if ![
                &s.enrollment_id,
                &s.dataset_id,
                &s.archive_id,
                &s.source_dataset_id,
                &s.stream_id,
                &s.reservation_id,
                &a.attempt_id,
                &a.grant_id,
                &k.audit_id,
                &g.sink_id,
                &g.account_id,
                &g.credential_grant_id,
                &g.endpoint_generation,
            ]
            .into_iter()
            .all(|id| valid_safe_id(id, 128))
                || s.archive_id != s.dataset_id
                || s.dataset_id == "canary-v2-google-001"
                || s.dataset_id == s.source_dataset_id
                || canonical_physical_root_slug(&s.archive_id).ok().as_ref()
                    != Some(&s.physical_root_slug)
                || ![
                    s.activation_seq,
                    s.generation_seq,
                    a.attempt_set_revision,
                    a.grant_revision,
                    g.credential_revision,
                    k.cutover_epoch,
                ]
                .into_iter()
                .all(|v| (1..=MAX_D1).contains(&v))
                || ![
                    &s.policy_content_digest_hex,
                    &s.allowed_envelope_digest_hex,
                    &s.approved_destinations_digest_hex,
                    &s.source_manifest_sha256_hex,
                    &s.source_pin_sha256_hex,
                    &s.frozen_plan_digest_hex,
                    &s.checkpoint_sha256_hex,
                    &k.key_id_set_digest_hex,
                ]
                .into_iter()
                .all(|v| valid_hex_sha256(v))
                || k.key_id.len() != 16
                || !k
                    .key_id
                    .bytes()
                    .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
                || decode_p256_verifying_key_hex(&k.issuer_pubkey_hex).is_err()
                || decode_p256_verifying_key_hex(&g.verifier_pubkey_hex).is_err()
                || !g.object_prefix.starts_with("carrack-v2-shadow-")
                || g.object_prefix == "carrack-v2-shadow-"
                || !valid_safe_id(&g.object_prefix, 128)
                || g.sink_id == "gdrive-canary"
                || carrack_gdrive_resumable::PinnedRootScope::new(
                    &g.drive_id,
                    &g.root_folder_id,
                    &g.object_prefix,
                )
                .is_err()
            {
                return Err("invalid shadow enrollment, attempt, attestation or destination scope");
            }
            Ok(())
        }

        fn validate_revision(&self) -> bool {
            let revision = self.attempt.attempt_set_revision;
            match self.work.repair() {
                None => revision == 1 || (!self.is_marker() && self.work.is_read_only()),
                Some(Repair::Successor {
                    authority_sha256_hex,
                }) => revision == 1 && valid_hex_sha256(authority_sha256_hex),
                Some(Repair::Reconstruction {
                    incident_id,
                    source_pin_id,
                    source_pin_sha256_hex,
                }) => {
                    revision > 1
                        && valid_safe_id(incident_id, 128)
                        && valid_safe_id(source_pin_id, 128)
                        && valid_hex_sha256(source_pin_sha256_hex)
                }
                Some(Repair::RetainedCiphertext {
                    incident_id,
                    sealed_attempt_set_revision,
                }) => {
                    (1..revision).contains(sealed_attempt_set_revision)
                        && valid_safe_id(incident_id, 128)
                        && matches!(self.work, Work::RepairSinkCopy { .. })
                }
            }
        }

        fn validate_plan(&self) -> Result<(), &'static str> {
            let s = &self.scope;
            let p = &self.plan;
            if !(2..=MAX_OBJECTS).contains(&s.planned_object_count)
                || !(1..=MAX_GENERATION_BYTES).contains(&s.planned_stored_bytes)
                || !(1..=MAX_CIPHERTEXT_BYTES).contains(&s.max_ordinal_bytes)
                || p.plaintext_bytes == 0
                || !(1..=MAX_CIPHERTEXT_BYTES).contains(&p.ciphertext_bytes)
                || carrenc1_encoded_bytes(p.plaintext_bytes).ok() != Some(p.ciphertext_bytes)
                || !valid_hex_sha256(&p.plaintext_sha256_hex)
                || !valid_hex_sha256(&p.plan_binding_digest_hex)
            {
                return Err("invalid shadow plan geometry");
            }
            match &p.content {
                Content::Pack {
                    wire_version,
                    zstd_level,
                    extent_bytes,
                    frozen_manifest_sha256_hex,
                    frame_manifest_digest_hex,
                } => {
                    let role = if p.ordinal.starts_with('D') {
                        ObjectRole::Data
                    } else {
                        ObjectRole::Recovery
                    };
                    if *wire_version != 4
                        || *zstd_level != 3
                        || *extent_bytes != 512 * MIB
                        || !ordinal_index(&p.ordinal, role)
                            .is_ok_and(|i| i < s.planned_object_count)
                        || p.plaintext_bytes > s.planned_stored_bytes
                        || p.ciphertext_bytes > s.max_ordinal_bytes
                        || !valid_hex_sha256(frozen_manifest_sha256_hex)
                        || !valid_hex_sha256(frame_manifest_digest_hex)
                    {
                        return Err("invalid frozen V4 shadow pack geometry");
                    }
                }
                Content::Marker {
                    schema,
                    commit_attestation_sha256_hex,
                } => {
                    if p.ordinal != "marker"
                        || schema != MARKER_SCHEMA
                        || p.plaintext_bytes > MAX_MARKER_BYTES
                        || p.plan_binding_digest_hex != p.plaintext_sha256_hex
                        || !valid_hex_sha256(commit_attestation_sha256_hex)
                    {
                        return Err("invalid committed metadata marker plan");
                    }
                }
            }
            Ok(())
        }

        /// Validate exact typed operation, scope, geometry and finite lifetime.
        ///
        /// # Errors
        /// Rejects malformed work, mismatched lanes, revisions and deadlines.
        pub fn validate(&self, issued: u64, expires: u64) -> Result<(), &'static str> {
            self.validate_scope()?;
            self.validate_plan()?;
            if !self.validate_revision() {
                return Err("shadow grant revision or repair authority mismatch");
            }
            let a = &self.attempt;
            if issued == 0
                || expires <= issued
                || expires - issued > MAX_TTL_MS
                || expires > a.deadline_ms
                || a.deadline_ms > a.late_write_ends_at_ms
                || a.late_write_ends_at_ms > MAX_D1
            {
                return Err("invalid finite shadow grant deadline");
            }
            let valid = match &self.work {
                Work::Stage { target, lease }
                | Work::RepairStage { target, lease, .. }
                | Work::MarkerStage { target, lease } => {
                    self.is_marker() == matches!(self.work, Work::MarkerStage { .. })
                        && self.valid_target(target, &a.attempt_id, true)
                        && Self::valid_lease(lease, expires)
                }
                Work::Seal { source, target }
                | Work::RepairSeal { source, target, .. }
                | Work::MarkerSeal { source, target } => {
                    self.is_marker() == matches!(self.work, Work::MarkerSeal { .. })
                        && self.valid_source(source, true)
                        && self.valid_target(target, &a.attempt_id, false)
                }
                Work::SinkCopy {
                    source,
                    remote_object_name,
                }
                | Work::RepairSinkCopy {
                    source,
                    remote_object_name,
                    ..
                }
                | Work::MarkerCopy {
                    source,
                    remote_object_name,
                } => {
                    self.is_marker() == matches!(self.work, Work::MarkerCopy { .. })
                        && self.valid_source(source, false)
                        && self.valid_remote_name(remote_object_name)
                }
                Work::Scrub {
                    pin,
                    schedule_revision,
                    ..
                } => {
                    self.valid_pin(pin)
                        && schedule_revision.checked_add(1) == Some(a.grant_revision)
                }
                Work::Precommit {
                    pin,
                    source_pin_sha256_hex,
                    source_retained_until_ms,
                } => {
                    !self.is_marker()
                        && self.valid_pin(pin)
                        && valid_hex_sha256(source_pin_sha256_hex)
                        && (expires + 1..=MAX_D1).contains(source_retained_until_ms)
                }
            };
            if !valid {
                return Err("shadow grant operation, source, destination or lease mismatch");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod shadow_tests {
    use super::*;
    use crate::crypto_keyring_attestation::encode_issuer_pubkey_hex;
    use shadow::*;

    fn target(ds: &str, id: &str, stage: bool) -> R2Target {
        R2Target {
            bucket: if stage {
                "carrack-v2-staging-local"
            } else {
                "carrack-v2-ciphertext-local"
            }
            .into(),
            key: format!(
                "v2/datasets/{ds}/{}/attempts/{id}/payload",
                if stage { "ingest" } else { "packs" }
            ),
            incarnation_id: format!("inc-{id}"),
        }
    }

    fn copy_grant() -> Grant {
        let ds = "shadow-fixture";
        let key = SigningKey::from_slice(&[0x22; 32]).unwrap();
        let pk = encode_issuer_pubkey_hex(key.verifying_key());
        let digest = "ab".repeat(32);
        let plain = 4096;
        let encoded = carrack_backup_pack::carrenc1_encoded_bytes(plain).unwrap();
        Grant {
            scope: Scope {
                enrollment_id: "enrollment-1".into(),
                activation_seq: 1,
                policy_content_digest_hex: digest.clone(),
                allowed_envelope_digest_hex: digest.clone(),
                approved_destinations_digest_hex: digest.clone(),
                dataset_id: ds.into(),
                archive_id: ds.into(),
                physical_root_slug: ds.into(),
                source_dataset_id: "raw-source".into(),
                stream_id: "raw-stream".into(),
                reservation_id: "reservation-1".into(),
                generation_seq: 1,
                source_manifest_sha256_hex: digest.clone(),
                source_pin_sha256_hex: digest.clone(),
                frozen_plan_digest_hex: digest.clone(),
                checkpoint_sha256_hex: digest.clone(),
                planned_object_count: 2,
                planned_stored_bytes: 8192,
                max_ordinal_bytes: encoded,
            },
            attempt: Attempt {
                attempt_id: "copy-1".into(),
                attempt_set_revision: 1,
                grant_id: "grant-1".into(),
                grant_revision: 1,
                deadline_ms: 6000,
                late_write_ends_at_ms: 120_000,
            },
            plan: Plan {
                ordinal: "D0".into(),
                plaintext_bytes: plain,
                ciphertext_bytes: encoded,
                plaintext_sha256_hex: digest.clone(),
                plan_binding_digest_hex: digest.clone(),
                content: Content::Pack {
                    wire_version: 4,
                    zstd_level: 3,
                    extent_bytes: 512 * MIB,
                    frozen_manifest_sha256_hex: digest.clone(),
                    frame_manifest_digest_hex: digest.clone(),
                },
            },
            key: KeyScope {
                audit_id: "audit-1".into(),
                key_id_set_digest_hex: digest.clone(),
                issuer_pubkey_hex: pk.clone(),
                key_id: "0123456789abcdef".into(),
                cutover_epoch: 1,
            },
            google: GoogleScope {
                sink_id: "shadow-sink".into(),
                account_id: "gdrive-acct-1".into(),
                credential_grant_id: "shadow-credential".into(),
                credential_revision: 1,
                endpoint_generation: "endpoint-1".into(),
                drive_id: "my_drive".into(),
                root_folder_id: "folder-shadow".into(),
                object_prefix: "carrack-v2-shadow-fixture-".into(),
                verifier_pubkey_hex: pk,
            },
            work: Work::SinkCopy {
                source: R2Winner {
                    attempt_id: "seal-1".into(),
                    target: target(ds, "seal-1", false),
                    etag: "etag".into(),
                    bytes: encoded,
                    sha256_hex: digest.clone(),
                    receipt_sha256_hex: digest,
                },
                remote_object_name: "carrack-v2-shadow-fixture-gen-1-D0-att-copy-1.enc".into(),
            },
        }
    }

    fn sign(g: Grant) -> SignedAttemptGrant {
        let key = SigningKey::from_slice(&[0x22; 32]).unwrap();
        sign_attempt_grant(
            &key,
            AttemptGrantPayload::Shadow { grant: Box::new(g) },
            1000,
            5000,
        )
        .unwrap()
    }

    fn retained_copy() -> Grant {
        let mut g = copy_grant();
        let Work::SinkCopy {
            source,
            remote_object_name,
        } = g.work
        else {
            unreachable!()
        };
        g.attempt.attempt_set_revision = 2;
        g.work = Work::RepairSinkCopy {
            source,
            remote_object_name,
            repair: Repair::RetainedCiphertext {
                incident_id: "confirmed-loss".into(),
                sealed_attempt_set_revision: 1,
            },
        };
        g
    }

    #[test]
    fn retained_ciphertext_is_copy_only_and_requires_a_prior_revision() {
        let mut g = retained_copy();
        let valid = sign(g.clone());
        assert!(check_worker_tracked_grant_fence(&valid, true).is_ok());
        assert!(verify_attempt_grant(&valid, &valid.issuer_pubkey_hex, 4999).is_ok());
        assert!(verify_attempt_grant(&valid, &valid.issuer_pubkey_hex, 5000).is_err());
        let json = serde_json::to_vec(&valid).unwrap();
        assert_eq!(
            serde_json::from_slice::<SignedAttemptGrant>(&json).unwrap(),
            valid
        );

        let Work::RepairSinkCopy {
            source,
            remote_object_name,
            repair,
        } = g.work.clone()
        else {
            unreachable!()
        };
        g.attempt.attempt_set_revision = 1;
        assert!(g.validate(1000, 5000).is_err());
        g.attempt.attempt_set_revision = 2;
        g.work = Work::RepairSinkCopy {
            source: R2Winner {
                bytes: source.bytes - 1,
                ..source
            },
            remote_object_name,
            repair: repair.clone(),
        };
        assert!(g.validate(1000, 5000).is_err());
        g.work = Work::RepairStage {
            target: target(&g.scope.dataset_id, &g.attempt.attempt_id, true),
            lease: Lease {
                task_id: "stage-task".into(),
                task_attempt: 1,
                executor_id: "hawk".into(),
                executor_generation: 1,
                side_spec_sha256_hex: "ab".repeat(32),
                lease_expires_at_ms: 5000,
            },
            repair,
        };
        assert!(g.validate(1000, 5000).is_err());
        let Work::RepairStage { repair, .. } = &mut g.work else {
            unreachable!()
        };
        *repair = Repair::Reconstruction {
            incident_id: "confirmed-loss".into(),
            source_pin_id: "reconstructed-source".into(),
            source_pin_sha256_hex: "cd".repeat(32),
        };
        assert!(g.validate(1000, 5000).is_ok());
    }

    #[test]
    fn retained_copy_receipt_cannot_move_to_another_reservation_revision_or_winner() {
        use crate::sink_receipt::{
            SignedSinkVerificationReceipt, SinkProviderEvidence, SinkVerificationMode,
            sign_sink_verification_receipt, verify_shadow_pack_copy_receipt,
        };
        use carrack_gdrive_resumable::GoogleDriveRemoteIdentity;

        let g = retained_copy();
        let signed = sign(g.clone());
        let (source, name) = g.work.sink_copy().unwrap();
        let key = SigningKey::from_slice(&[0x22; 32]).unwrap();
        let receipt = sign_sink_verification_receipt(
            &key,
            SignedSinkVerificationReceipt {
                attempt_id: g.attempt.attempt_id.clone(),
                dataset_id: g.scope.dataset_id.clone(),
                generation_seq: g.scope.generation_seq,
                winner_scope_id: g.google.sink_id.clone(),
                logical_object_id: g.plan.ordinal.clone(),
                repair_seq: 0,
                account_id: g.google.account_id.clone(),
                grant_id: g.google.credential_grant_id.clone(),
                grant_revision: g.google.credential_revision,
                endpoint_generation: g.google.endpoint_generation.clone(),
                remote_parent_id: g.google.root_folder_id.clone(),
                remote_object_name: name.to_owned(),
                provider_evidence: SinkProviderEvidence::GoogleDrive {
                    identity: GoogleDriveRemoteIdentity {
                        drive_id: g.google.drive_id.clone(),
                        file_id: "file-2".into(),
                        head_revision_id: Some("rev-2".into()),
                        sha256_checksum: None,
                        size_bytes: source.bytes,
                    },
                },
                cipher_sha256_hex: source.sha256_hex.clone(),
                encoded_bytes: source.bytes,
                verification_mode: SinkVerificationMode::FullByobReadback,
                readback_sha256_hex: Some(source.sha256_hex.clone()),
                verified_at_ms: 2000,
                attempt_grant_digest_hex: Some(signed_attempt_grant_digest_hex(&signed).unwrap()),
                issuer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
        )
        .unwrap();
        assert!(verify_shadow_pack_copy_receipt(&receipt, &signed).is_ok());
        for mutate in [
            |g: &mut Grant| g.scope.reservation_id = "abandoned-reservation".into(),
            |g: &mut Grant| g.attempt.attempt_set_revision = 3,
            |g: &mut Grant| {
                let Work::RepairSinkCopy { source, .. } = &mut g.work else {
                    unreachable!()
                };
                source.target.incarnation_id = "other-incarnation".into();
            },
            |g: &mut Grant| {
                let Work::RepairSinkCopy { source, .. } = &mut g.work else {
                    unreachable!()
                };
                source.receipt_sha256_hex = "ef".repeat(32);
            },
        ] {
            let mut different = g.clone();
            mutate(&mut different);
            assert!(verify_shadow_pack_copy_receipt(&receipt, &sign(different)).is_err());
            let mut tampered = signed.clone();
            let AttemptGrantPayload::Shadow { grant } = &mut tampered.payload else {
                unreachable!()
            };
            mutate(grant);
            assert!(verify_attempt_grant(&tampered, &signed.issuer_pubkey_hex, 2000).is_err());
        }
    }

    #[test]
    fn reconstruction_seal_receipt_cannot_move_to_another_reservation_or_revision() {
        use crate::crypto_seal_receipt::{
            SignedCryptoSealReceipt, sign_crypto_seal_receipt, verify_shadow_pack_seal_receipt,
        };
        let mut g = retained_copy();
        let cipher_target = target(&g.scope.dataset_id, &g.attempt.attempt_id, false);
        g.work = Work::RepairSeal {
            source: R2Winner {
                attempt_id: "new-stage".into(),
                target: target(&g.scope.dataset_id, "new-stage", true),
                etag: "stage-etag".into(),
                bytes: g.plan.plaintext_bytes,
                sha256_hex: g.plan.plaintext_sha256_hex.clone(),
                receipt_sha256_hex: "ac".repeat(32),
            },
            target: cipher_target.clone(),
            repair: Repair::Reconstruction {
                incident_id: "confirmed-loss".into(),
                source_pin_id: "reconstructed-source".into(),
                source_pin_sha256_hex: "cd".repeat(32),
            },
        };
        let seal = sign(g.clone());
        let Content::Pack {
            frame_manifest_digest_hex,
            ..
        } = &g.plan.content
        else {
            unreachable!()
        };
        let key = SigningKey::from_slice(&[0x22; 32]).unwrap();
        let receipt = sign_crypto_seal_receipt(
            &key,
            SignedCryptoSealReceipt {
                attempt_id: g.attempt.attempt_id.clone(),
                archive_id: g.scope.archive_id.clone(),
                key_id: g.key.key_id.clone(),
                cutover_epoch: g.key.cutover_epoch,
                ciphertext_bucket: cipher_target.bucket,
                ciphertext_key: cipher_target.key,
                ciphertext_etag: "sealed-etag".into(),
                cipher_sha256_hex: "bc".repeat(32),
                encoded_bytes: g.plan.ciphertext_bytes,
                plaintext_sha256_hex: g.plan.plaintext_sha256_hex.clone(),
                plaintext_bytes: g.plan.plaintext_bytes,
                frame_manifest_digest_hex: frame_manifest_digest_hex.clone(),
                plan_binding_digest_hex: g.plan.plan_binding_digest_hex.clone(),
                member_count: 1,
                sealed_at_ms: 4200,
                attempt_grant_digest_hex: Some(signed_attempt_grant_digest_hex(&seal).unwrap()),
                issuer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
        )
        .unwrap();
        assert!(verify_shadow_pack_seal_receipt(&receipt, &seal).is_ok());
        assert!(verify_shadow_pack_seal_receipt(&receipt, &sign(retained_copy())).is_err());
        let mut stale = g.clone();
        stale.scope.reservation_id = "old-reservation".into();
        assert!(verify_shadow_pack_seal_receipt(&receipt, &sign(stale)).is_err());
        g.attempt.attempt_set_revision += 1;
        assert!(verify_shadow_pack_seal_receipt(&receipt, &sign(g)).is_err());
    }

    #[test]
    fn shadow_scope_geometry_deadline_and_marker_capabilities_are_closed() {
        let original = copy_grant();
        let grant = sign(original.clone());
        assert!(grant.payload.has_explicit_tracked_grant_marker());
        assert!(verify_attempt_grant(&grant, &grant.issuer_pubkey_hex, 1000).is_ok());
        assert!(verify_attempt_grant(&grant, &grant.issuer_pubkey_hex, 999).is_err());
        assert!(verify_attempt_grant(&grant, &grant.issuer_pubkey_hex, 5000).is_err());
        let json = serde_json::to_vec(&grant).unwrap();
        assert_eq!(
            serde_json::from_slice::<SignedAttemptGrant>(&json).unwrap(),
            grant
        );
        for mutate in [
            |g: &mut Grant| g.scope.planned_object_count = 25,
            |g: &mut Grant| g.scope.planned_stored_bytes = MAX_GENERATION_BYTES + 1,
            |g: &mut Grant| g.plan.ciphertext_bytes += 1,
            |g: &mut Grant| g.attempt.attempt_set_revision = 2,
            |g: &mut Grant| g.attempt.deadline_ms = 4999,
            |g: &mut Grant| g.scope.archive_id = "other".into(),
            |g: &mut Grant| g.google.object_prefix = "carrack-v2-canary-".into(),
            |g: &mut Grant| g.plan.ordinal = "D00".into(),
        ] {
            let mut bad = original.clone();
            mutate(&mut bad);
            assert!(bad.validate(1000, 5000).is_err());
        }
        let mut tampered = grant.clone();
        let AttemptGrantPayload::Shadow { grant: ref mut g } = tampered.payload else {
            unreachable!()
        };
        g.scope.reservation_id = "other-reservation".into();
        assert!(verify_attempt_grant(&tampered, &tampered.issuer_pubkey_hex, 2000).is_err());
        let mut marker = original.clone();
        marker.plan.ordinal = "marker".into();
        marker.plan.content = Content::Marker {
            schema: MARKER_SCHEMA.into(),
            commit_attestation_sha256_hex: "cd".repeat(32),
        };
        assert!(
            marker.validate(1000, 5000).is_err(),
            "metadata cannot reuse pack-copy operation"
        );
        let Work::SinkCopy { source, .. } = marker.work.clone() else {
            unreachable!()
        };
        marker.work = Work::MarkerCopy {
            source,
            remote_object_name: marker.marker_name(),
        };
        assert!(marker.validate(1000, 5000).is_ok());
        marker.plan.plaintext_bytes = MAX_MARKER_BYTES + 1;
        assert!(marker.validate(1000, 5000).is_err());
    }

    #[test]
    fn shadow_read_receipt_cannot_cross_purpose_or_reservation() {
        use crate::sink_scrub_receipt::{
            ShadowVerificationPurpose, SignedShadowVerificationReceipt, SinkScrubOutcome,
        };
        let mut g = copy_grant();
        let Work::SinkCopy {
            remote_object_name, ..
        } = g.work.clone()
        else {
            unreachable!()
        };
        let pin = RemotePin {
            provider_file_id: "file-1".into(),
            head_revision_id: "revision-1".into(),
            object_name: remote_object_name,
            cipher_sha256_hex: "ab".repeat(32),
            receipt_sha256_hex: "cd".repeat(32),
        };
        g.work = Work::Precommit {
            pin: pin.clone(),
            source_pin_sha256_hex: "ef".repeat(32),
            source_retained_until_ms: 6000,
        };
        let precommit = sign(g.clone());
        let key = SigningKey::from_slice(&[0x22; 32]).unwrap();
        let receipt = SignedShadowVerificationReceipt {
            verification_id: g.attempt.grant_id.clone(),
            grant_sha256_hex: signed_attempt_grant_digest_hex(&precommit).unwrap(),
            purpose: ShadowVerificationPurpose::Precommit,
            mode: SinkScrubMode::Full,
            outcome: SinkScrubOutcome::Ok,
            verified_at_ms: 2000,
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        }
        .sign(&key)
        .unwrap();
        assert!(receipt.verify(&precommit).is_ok());
        g.work = Work::Scrub {
            pin,
            schedule_revision: 0,
            mode: SinkScrubMode::Full,
        };
        assert!(receipt.verify(&sign(g)).is_err());
        assert!(receipt.verify(&sign(copy_grant())).is_err());
    }

    #[test]
    fn shadow_worker_recovery_fixture_export() {
        let Ok(path) = std::env::var("CARRACK_SHADOW_LOCAL_RECOVERY_OUT") else {
            return;
        };
        let epoch = u64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_millis()).unwrap();
        let mut requests = serde_json::Map::new();
        for (name, n, account, op, recovery, principal) in [
            (
                "shared",
                1,
                "gdrive-acct-1",
                "shadow-refresh-unknown",
                "shadow-exact-recovery",
                "local-canary-principal",
            ),
            (
                "separate",
                3,
                "gdrive-shadow-acct-3",
                "shadow-separate-refresh-unknown",
                "shadow-separate-exact-recovery",
                "local-shadow-principal-3",
            ),
        ] {
            let grant = format!("shadow-credential-{n}");
            let endpoint = format!("shadow-eg-{n}");
            let folder = format!("folder-shadow-{n}");
            let aad = format!(
                "carrack-sink-refresh-recovery-v1\0google_drive\0{account}\0{grant}\0{endpoint}\0{rev}\0{op}\0{recovery}\0{principal}\0{folder}\0local-canary",
                rev = 1
            );
            let payload = serde_json::json!({"refresh_token":format!("local-shadow-{n}-fresh-consent"),
                "access_token":format!("local-shadow-{n}-access-fresh"),"access_expires_at_ms":epoch+3_600_000});
            let (sealed, nonce) = crate::auth::aead_seal_secret(
                &[0x88; 32],
                aad.as_bytes(),
                &serde_json::to_vec(&payload).unwrap(),
            )
            .unwrap();
            let mut request = serde_json::json!({"credential_grant_id":grant,"refresh_op_id":op,
                "recovery_id":recovery,"expected_base_grant_revision":1,
                "expected_permission_id":principal,"expected_root_folder_id":folder,"expected_oauth_client_id":"local-canary",
                "audit_reason":"Synthetic exact independent shadow consent","sealed_credentials_b64":sealed,"sealed_credentials_nonce_b64":nonce});
            if name == "separate" {
                request["account_id"] = serde_json::json!(account);
            }
            requests.insert(name.to_owned(), request);
        }
        std::fs::write(path, serde_json::to_vec(&requests).unwrap()).unwrap();
    }

    // Only the synthetic local Worker suite invokes this test hook. It
    // uses the fixed local fixture signer, never a credential binding or
    // production signing key. Invalid structures are deliberately signed
    // to test Worker-side validation independent of signature failure.
    #[test]
    fn shadow_worker_fixture_export() {
        let Ok(input) = std::env::var("CARRACK_SHADOW_LOCAL_FIXTURE_IN") else {
            return;
        };
        let output = std::env::var("CARRACK_SHADOW_LOCAL_FIXTURE_OUT").unwrap();
        let data: serde_json::Value =
            serde_json::from_slice(&std::fs::read(input).unwrap()).unwrap();
        let key = SigningKey::from_slice(&[0x22; 32]).unwrap();
        let mut results = serde_json::Map::new();
        for (name, value) in data.as_object().unwrap() {
            let grant: Grant = serde_json::from_value(value["grant"].clone()).unwrap();
            let issued = value["issued_at_ms"].as_u64().unwrap();
            let expires = value["expires_at_ms"].as_u64().unwrap();
            let payload = AttemptGrantPayload::Shadow {
                grant: Box::new(grant),
            };
            let signed = if value["invalid"].as_bool() == Some(true) {
                assert!(validate_attempt_grant_payload(&payload, issued, expires).is_err());
                let message = canonical_attempt_grant_message(&payload, issued, expires).unwrap();
                let (issuer_pubkey_hex, signature_hex) = sign_p256_message_hex(&key, &message);
                SignedAttemptGrant {
                    payload,
                    issued_at_ms: issued,
                    expires_at_ms: expires,
                    issuer_pubkey_hex,
                    signature_hex,
                }
            } else {
                sign_attempt_grant(&key, payload, issued, expires).unwrap()
            };
            results.insert(name.clone(), serde_json::to_value(signed).unwrap());
        }
        std::fs::write(output, serde_json::to_vec(&results).unwrap()).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    #[test]
    fn attempt_grant_round_trip_and_tamper_rejection() {
        let sk = SigningKey::from_slice(&[0x66_u8; 32]).expect("sk");
        let payload = AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id: "att-1".to_owned(),
            dataset_id: "hl-main".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-1".to_owned(),
            archive_id: "archive/2026-α".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            cutover_epoch: 2,
            staging_bucket: "staging".to_owned(),
            staging_key: "v2/datasets/hl-main/ingest/hawk/1/attempts/att-0/pack.carrpk".to_owned(),
            staging_etag: "etag-abc".to_owned(),
            ciphertext_bucket: "cipher".to_owned(),
            ciphertext_key: "v2/datasets/hl-main/packs/attempts/att-1/up-1.carrenc1".to_owned(),
            plan_binding_digest_hex: "11".repeat(32),
            expected_plaintext_sha256_hex: "22".repeat(32),
            expected_plaintext_bytes: 4096,
            expected_frame_manifest_digest_hex: "33".repeat(32),
            require_grant_digest_in_receipt: None,
            expected_pack_wire_version: None,
            frozen_ciphertext_part_bytes: None,
        };
        let grant = sign_attempt_grant(&sk, payload, 1_000, 61_000).expect("sign");
        assert!(!should_emit_attempt_grant_digest_in_receipt(&grant));
        assert!(check_worker_tracked_grant_fence(&grant, false).is_ok());
        assert_eq!(
            check_worker_tracked_grant_fence(&grant, true),
            Err("legacy_untracked_grant_rejected")
        );
        let pubkey = grant.issuer_pubkey_hex.clone();
        verify_attempt_grant(&grant, &pubkey, 30_000).expect("valid");
        assert!(verify_attempt_grant(&grant, &pubkey, 61_001).is_err());

        let json_str = serde_json::to_string(&grant).expect("json");
        assert!(!json_str.contains("require_grant_digest_in_receipt"));
        assert!(!json_str.contains("expected_pack_wire_version"));
        // Exact legacy v1 framing before the optional v4 extension.
        assert_eq!(
            hex::encode(Sha256::digest(
                canonical_attempt_grant_message(&grant.payload, 1_000, 61_000).unwrap()
            )),
            "5156418ab22e3aae96cad74577c4c15c99ec566fc6245dcd3f1f377129ecdfc7"
        );
        let parsed: SignedAttemptGrant = serde_json::from_str(&json_str).expect("parse");
        verify_attempt_grant(&parsed, &pubkey, 30_000).expect("parsed valid");

        let mut tampered = grant;
        tampered.expires_at_ms += 1;
        assert!(verify_attempt_grant(&tampered, &pubkey, 30_000).is_err());
    }

    fn assert_explicit_wire_extension(
        sk: &SigningKey,
        valid_v2: &AttemptGrantPayload,
        pubkey: &str,
    ) {
        // The old tracked v2 envelope is byte-identical, and the new extension
        // is signed rather than an unsigned request-side version hint.
        let old_message = canonical_attempt_grant_message(valid_v2, 1_000, 61_000).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&old_message)),
            "a175c9497b29b4886432bad896a3a725c274f4b35655ee5eca17781a340d1b8a"
        );
        let mut explicit = valid_v2.clone();
        if let AttemptGrantPayload::CryptoSealEncrypt {
            expected_pack_wire_version,
            ..
        } = &mut explicit
        {
            *expected_pack_wire_version = Some(4);
        }
        let new_message = canonical_attempt_grant_message(&explicit, 1_000, 61_000).unwrap();
        assert!(new_message.starts_with(&old_message));
        let mut explicit = sign_attempt_grant(sk, explicit, 1_000, 61_000).unwrap();
        assert!(verify_attempt_grant(&explicit, pubkey, 30_000).is_ok());
        if let AttemptGrantPayload::CryptoSealEncrypt {
            expected_pack_wire_version,
            ..
        } = &mut explicit.payload
        {
            *expected_pack_wire_version = Some(3);
        }
        assert!(verify_attempt_grant(&explicit, pubkey, 30_000).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one signed seal fixture covers legacy, elevated, invalid and tampered profiles"
    )]
    fn v2_frozen_tier1_tuning_fields_are_signed_and_bounds_checked() {
        let sk = SigningKey::from_slice(&[0x77_u8; 32]).expect("sk");
        // R10-M6: Legal consecutive dots inside an identifier segment (`pack..v2`) MUST pass
        // shared grant and worker key validation!
        let valid_v2 = AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id: "att-v2".to_owned(),
            dataset_id: "hl-main".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack..v2".to_owned(),
            archive_id: "hl-main".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            cutover_epoch: 1,
            staging_bucket: "staging".to_owned(),
            staging_key: "v2/datasets/hl-main/ingest/hawk/1/attempts/att-0/pack..v2.carrpk"
                .to_owned(),
            staging_etag: "e1".to_owned(),
            ciphertext_bucket: "cipher".to_owned(),
            ciphertext_key: "v2/datasets/hl-main/ciphertext/attempts/att-v2/pack..v2.carrenc1"
                .to_owned(),
            plan_binding_digest_hex: "11".repeat(32),
            expected_plaintext_sha256_hex: "22".repeat(32),
            expected_plaintext_bytes: 4096,
            expected_frame_manifest_digest_hex: "33".repeat(32),
            require_grant_digest_in_receipt: Some(true),
            expected_pack_wire_version: None,
            frozen_ciphertext_part_bytes: Some(16 * MIB),
        };
        let mut grant = sign_attempt_grant(&sk, valid_v2.clone(), 1_000, 61_000).expect("sign v2");
        let pubkey = grant.issuer_pubkey_hex.clone();
        verify_attempt_grant(&grant, &pubkey, 30_000).expect("v2 valid");
        assert!(should_emit_attempt_grant_digest_in_receipt(&grant));
        assert!(check_worker_tracked_grant_fence(&grant, true).is_ok());

        assert_explicit_wire_extension(&sk, &valid_v2, &pubkey);

        // Tampering with frozen_ciphertext_part_bytes MUST fail signature check.
        if let AttemptGrantPayload::CryptoSealEncrypt {
            ref mut frozen_ciphertext_part_bytes,
            ..
        } = grant.payload
        {
            *frozen_ciphertext_part_bytes = Some(8 * MIB);
        }
        assert!(verify_attempt_grant(&grant, &pubkey, 30_000).is_err());

        // Out-of-bounds frozen_ciphertext_part_bytes (4 MiB < 8 MiB floor) fails at sign time.
        let bad_v2 = AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id: "att-bad".to_owned(),
            dataset_id: "hl-main".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-bad".to_owned(),
            archive_id: "hl-main".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            cutover_epoch: 1,
            staging_bucket: "staging".to_owned(),
            staging_key: "v2/datasets/hl-main/stage.carrpk".to_owned(),
            staging_etag: "e1".to_owned(),
            ciphertext_bucket: "cipher".to_owned(),
            ciphertext_key: "v2/datasets/hl-main/attempts/att-bad/pack.carrenc1".to_owned(),
            plan_binding_digest_hex: "11".repeat(32),
            expected_plaintext_sha256_hex: "22".repeat(32),
            expected_plaintext_bytes: 4096,
            expected_frame_manifest_digest_hex: "33".repeat(32),
            require_grant_digest_in_receipt: Some(true),
            expected_pack_wire_version: None,
            frozen_ciphertext_part_bytes: Some(4 * MIB),
        };
        assert!(sign_attempt_grant(&sk, bad_v2, 1_000, 61_000).is_err());

        for (part_bytes, tracked, valid) in [
            (R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN, Some(true), true),
            (R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX, Some(true), true),
            (R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN, None, false),
            (R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN, Some(false), false),
            (
                R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN - MIB,
                Some(true),
                false,
            ),
            (
                R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN + 1,
                Some(true),
                false,
            ),
            (
                R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX + MIB,
                Some(true),
                false,
            ),
        ] {
            let mut payload = valid_v2.clone();
            if let AttemptGrantPayload::CryptoSealEncrypt {
                require_grant_digest_in_receipt,
                frozen_ciphertext_part_bytes,
                ..
            } = &mut payload
            {
                *require_grant_digest_in_receipt = tracked;
                *frozen_ciphertext_part_bytes = Some(part_bytes);
            }
            let result = sign_attempt_grant(&sk, payload, 1_000, 61_000);
            assert_eq!(
                result.is_ok(),
                valid,
                "part bytes {part_bytes}, tracked {tracked:?}"
            );
            if let Ok(grant) = result {
                verify_attempt_grant(&grant, &pubkey, 30_000).expect("valid streaming grant");
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers v2 Aliyun and Google Drive frozen-field and lifetime checks"
    )]
    fn v2_sink_grant_requires_frozen_size_and_respects_grant_lifetime() {
        let sk = SigningKey::from_slice(&[0x88_u8; 32]).expect("sk");
        let make_sink_payload = |provider_kind: SinkProviderKind,
                                 part_bytes: Option<u64>,
                                 stall_ms: Option<u64>,
                                 chunk_bytes: Option<u64>,
                                 backoff_base: Option<u64>,
                                 backoff_max: Option<u64>| {
            AttemptGrantPayload::SinkCopyVerify {
                attempt_id: "att-sink-v2".to_owned(),
                dataset_id: "hl-main".to_owned(),
                generation_seq: 1,
                logical_object_id: "pack-1".to_owned(),
                repair_seq: 0,
                sink_id: "aliyun-1".to_owned(),
                provider_kind,
                account_id: "acct-1".to_owned(),
                grant_id: "grant-1".to_owned(),
                endpoint_generation: "ep-1".to_owned(),
                drive_id: "drv-1".to_owned(),
                root_folder_id: "root-1".to_owned(),
                object_prefix: "carrack/".to_owned(),
                remote_object_name: "carrack/pack-1.carrenc1".to_owned(),
                ciphertext_bucket: "cipher".to_owned(),
                ciphertext_key: "k1".to_owned(),
                ciphertext_etag: "etag-1".to_owned(),
                cipher_sha256_hex: "aa".repeat(32),
                encoded_bytes: 1024,
                policy_allows_lookup_verify: false,
                require_grant_digest_in_receipt: None,
                grant_revision: None,
                frozen_aliyun_part_bytes: part_bytes,
                frozen_aliyun_part_stall_timeout_ms: stall_ms,
                frozen_gdrive_resumable_chunk_bytes: chunk_bytes,
                frozen_retry_backoff_base_ms: backoff_base,
                frozen_retry_backoff_max_ms: backoff_max,
            }
        };

        // R2-#10: Aliyun v2 grant with only part_bytes and no frozen_aliyun_part_stall_timeout_ms fails closed.
        let err_stall = sign_attempt_grant(
            &sk,
            make_sink_payload(
                SinkProviderKind::AliyunDrive,
                Some(32 * MIB),
                None,
                None,
                Some(2_000),
                Some(30_000),
            ),
            1_000,
            121_000,
        )
        .unwrap_err();
        assert!(
            err_stall.contains("frozen_aliyun_part_stall_timeout_ms"),
            "unexpected err: {err_stall}"
        );

        // H5: Aliyun v2 grant with only stall timeout and no frozen_aliyun_part_bytes fails closed.
        let err = sign_attempt_grant(
            &sk,
            make_sink_payload(
                SinkProviderKind::AliyunDrive,
                None,
                Some(30_000),
                None,
                Some(2_000),
                Some(30_000),
            ),
            1_000,
            121_000,
        )
        .unwrap_err();
        assert!(
            err.contains("frozen_aliyun_part_bytes"),
            "unexpected err: {err}"
        );

        // H5: Google Drive v2 grant with only retry backoff and no frozen_gdrive_resumable_chunk_bytes fails closed.
        let err = sign_attempt_grant(
            &sk,
            make_sink_payload(
                SinkProviderKind::GoogleDrive,
                None,
                None,
                None,
                Some(2_000),
                Some(30_000),
            ),
            1_000,
            121_000,
        )
        .unwrap_err();
        assert!(
            err.contains("frozen_gdrive_resumable_chunk_bytes"),
            "unexpected err: {err}"
        );

        // R5-M3: Omitting either retry backoff bound on a v2 sink grant fails closed!
        let err_no_base = sign_attempt_grant(
            &sk,
            make_sink_payload(
                SinkProviderKind::AliyunDrive,
                Some(16 * MIB),
                Some(45_000),
                None,
                None,
                Some(30_000),
            ),
            1_000,
            121_000,
        )
        .unwrap_err();
        assert!(
            err_no_base.contains("frozen_retry_backoff_base_ms"),
            "unexpected err: {err_no_base}"
        );
        let err_no_max = sign_attempt_grant(
            &sk,
            make_sink_payload(
                SinkProviderKind::AliyunDrive,
                Some(16 * MIB),
                Some(45_000),
                None,
                Some(2_000),
                None,
            ),
            1_000,
            121_000,
        )
        .unwrap_err();
        assert!(
            err_no_max.contains("frozen_retry_backoff_max_ms"),
            "unexpected err: {err_no_max}"
        );

        // M2: stall_timeout_ms (45s) > half of 60s lifetime (30s) fails closed.
        let err = sign_attempt_grant(
            &sk,
            make_sink_payload(
                SinkProviderKind::AliyunDrive,
                Some(16 * MIB),
                Some(45_000),
                None,
                Some(2_000),
                Some(30_000),
            ),
            1_000,
            61_000,
        )
        .unwrap_err();
        assert!(
            err.contains("half of grant lifetime"),
            "unexpected err: {err}"
        );

        // Valid v2 Aliyun grant with 120s lifetime, 45s stall timeout, and BOTH retry bounds succeeds and verifies.
        let grant = sign_attempt_grant(
            &sk,
            make_sink_payload(
                SinkProviderKind::AliyunDrive,
                Some(16 * MIB),
                Some(45_000),
                None,
                Some(2_000),
                Some(30_000),
            ),
            1_000,
            121_000,
        )
        .expect("valid v2 aliyun grant");
        let pubkey = grant.issuer_pubkey_hex.clone();
        verify_attempt_grant(&grant, &pubkey, 50_000).expect("verify valid v2 aliyun grant");

        // R10-H2 + R10-H4 + R11-M3: A tuned grant omitting `require_grant_digest_in_receipt`
        // still emits a receipt digest for backward compatibility, BUT strict mode MUST reject
        // it fail-closed because it lacks the explicit post-0122 tracked issuance marker!
        assert!(should_emit_attempt_grant_digest_in_receipt(&grant));
        assert!(check_worker_tracked_grant_fence(&grant, false).is_ok());
        assert_eq!(
            check_worker_tracked_grant_fence(&grant, true),
            Err("legacy_untracked_grant_rejected")
        );

        let mut tracked_tuned_payload = make_sink_payload(
            SinkProviderKind::AliyunDrive,
            Some(16 * MIB),
            Some(45_000),
            None,
            Some(2_000),
            Some(30_000),
        );
        if let AttemptGrantPayload::SinkCopyVerify {
            ref mut require_grant_digest_in_receipt,
            ..
        } = tracked_tuned_payload
        {
            *require_grant_digest_in_receipt = Some(true);
        }
        // R12-H2: Tracked SinkCopyVerify grant omitting grant_revision or setting 0 MUST fail!
        assert!(
            sign_attempt_grant(&sk, tracked_tuned_payload.clone(), 1_000, 121_000)
                .unwrap_err()
                .contains("grant_revision")
        );
        if let AttemptGrantPayload::SinkCopyVerify {
            ref mut grant_revision,
            ..
        } = tracked_tuned_payload
        {
            *grant_revision = Some(0);
        }
        assert!(
            sign_attempt_grant(&sk, tracked_tuned_payload.clone(), 1_000, 121_000)
                .unwrap_err()
                .contains("grant_revision")
        );
        if let AttemptGrantPayload::SinkCopyVerify {
            ref mut grant_revision,
            ..
        } = tracked_tuned_payload
        {
            *grant_revision = Some(3);
        }
        let tracked_tuned_grant = sign_attempt_grant(&sk, tracked_tuned_payload, 1_000, 121_000)
            .expect("tracked v2 tuned grant");
        assert!(should_emit_attempt_grant_digest_in_receipt(
            &tracked_tuned_grant
        ));
        assert!(check_worker_tracked_grant_fence(&tracked_tuned_grant, true).is_ok());

        let legacy_v1_grant = sign_attempt_grant(
            &sk,
            make_sink_payload(SinkProviderKind::AliyunDrive, None, None, None, None, None),
            1_000,
            121_000,
        )
        .expect("valid legacy v1 aliyun grant");
        assert!(!should_emit_attempt_grant_digest_in_receipt(
            &legacy_v1_grant
        ));
        assert!(check_worker_tracked_grant_fence(&legacy_v1_grant, false).is_ok());
        assert_eq!(
            check_worker_tracked_grant_fence(&legacy_v1_grant, true),
            Err("legacy_untracked_grant_rejected")
        );

        let mut tracked_untuned_payload =
            make_sink_payload(SinkProviderKind::AliyunDrive, None, None, None, None, None);
        if let AttemptGrantPayload::SinkCopyVerify {
            ref mut require_grant_digest_in_receipt,
            ref mut grant_revision,
            ..
        } = tracked_untuned_payload
        {
            *require_grant_digest_in_receipt = Some(true);
            *grant_revision = Some(2);
        }
        let tracked_untuned_grant =
            sign_attempt_grant(&sk, tracked_untuned_payload, 1_000, 121_000)
                .expect("post-0122 untuned tracked grant");
        assert!(!tracked_untuned_grant.payload.has_v2_frozen_tuning());
        assert!(should_emit_attempt_grant_digest_in_receipt(
            &tracked_untuned_grant
        ));
        assert!(check_worker_tracked_grant_fence(&tracked_untuned_grant, true).is_ok());
        verify_attempt_grant(&tracked_untuned_grant, &pubkey, 50_000)
            .expect("verify tracked untuned grant");

        // R13-M6: Golden backward-compatibility proof for v1 SinkCopyVerify grants signed on
        // `main` (`49c1aef`, before `grant_revision` / `require_grant_digest_in_receipt` existed):
        // v1 grants MUST use `ATTEMPT_GRANT_DOMAIN` with zero v2 extension bytes and
        // verify cleanly under permissive mode while strict mode rejects them.
        let legacy_v1_msg = canonical_attempt_grant_message(
            &legacy_v1_grant.payload,
            legacy_v1_grant.issued_at_ms,
            legacy_v1_grant.expires_at_ms,
        )
        .expect("canonical v1 grant message");
        assert!(legacy_v1_msg.starts_with(ATTEMPT_GRANT_DOMAIN));
        assert!(!legacy_v1_grant.payload.uses_v2_grant_envelope());
        verify_attempt_grant(&legacy_v1_grant, &pubkey, 50_000)
            .expect("v1 main-compatible grant must verify cleanly");
        assert!(tracked_untuned_grant.payload.uses_v2_grant_envelope());
        let v2_msg = canonical_attempt_grant_message(
            &tracked_untuned_grant.payload,
            tracked_untuned_grant.issued_at_ms,
            tracked_untuned_grant.expires_at_ms,
        )
        .expect("canonical v2 grant message");
        assert!(v2_msg.starts_with(ATTEMPT_GRANT_DOMAIN_V2));

        // R9-L2 + R10-M6: Segment-level attempt key validator allows legal consecutive dots
        // (`pack..v2`) while rejecting real traversal (`..`) and missing attempt segment.
        assert!(valid_v2_attempt_key(
            "v2/datasets/ds-1/ciphertext/attempts/att-1/pack..v2.carrenc1",
            "att-1"
        ));
        assert!(valid_v2_staging_key(
            "v2/datasets/ds-1/staging/attempts/att-1/pack..v2.carrpk"
        ));
        assert!(!valid_v2_attempt_key(
            "v2/datasets/ds-1/ciphertext/../attempts/att-1/pack.carrenc1",
            "att-1"
        ));
        assert!(!valid_v2_attempt_key("v2/datasets/ds-1/att-1.enc", "att-1"));
        assert!(!valid_v2_attempt_key(
            "v2/datasets/ds-1/ciphertext/attempts/att-2/pack.carrenc1",
            "att-1"
        ));
    }

    #[test]
    fn backup_repair_copy_grant_round_trip_source_binding_and_tamper_rejection() {
        let sk = SigningKey::from_slice(&[0x44_u8; 32]).expect("p256 key");
        let pubkey = hex::encode(sk.verifying_key().to_sec1_point(true).as_bytes());
        let valid_payload = AttemptGrantPayload::BackupRepairCopy {
            attempt_id: "att-rep-1".to_owned(),
            dataset_id: "ds-1".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 1,
            sink_id: "aliyun-target".to_owned(),
            provider_kind: SinkProviderKind::AliyunDrive,
            account_id: "acct-target".to_owned(),
            grant_id: "grant-target".to_owned(),
            endpoint_generation: "eg-target".to_owned(),
            drive_id: "drv-target".to_owned(),
            root_folder_id: "root-target".to_owned(),
            object_prefix: "carrack-v2-".to_owned(),
            remote_object_name: "carrack-v2-pack-1-r1.enc".to_owned(),
            source_sink_id: "gdrive-surviving".to_owned(),
            source_provider_kind: SinkProviderKind::GoogleDrive,
            source_account_id: "acct-src".to_owned(),
            source_grant_id: "grant-src-1".to_owned(),
            source_grant_revision: 2,
            source_endpoint_generation: "eg-src".to_owned(),
            source_remote_drive_id: "my_drive".to_owned(),
            source_remote_file_id: "gfile-src-1".to_owned(),
            source_remote_revision_id: "grev-src-1".to_owned(),
            source_remote_content_hash: "a".repeat(64),
            cipher_sha256_hex: "b".repeat(64),
            encoded_bytes: 65_536,
            policy_allows_lookup_verify: false,
            require_grant_digest_in_receipt: Some(true),
            grant_revision: Some(3),
            frozen_aliyun_part_bytes: None,
            frozen_aliyun_part_stall_timeout_ms: None,
            frozen_gdrive_resumable_chunk_bytes: None,
            frozen_retry_backoff_base_ms: None,
            frozen_retry_backoff_max_ms: None,
        };
        let mut signed = sign_attempt_grant(&sk, valid_payload.clone(), 1_000, 121_000)
            .expect("sign valid BackupRepairCopy grant");
        assert!(signed.payload.uses_v2_grant_envelope());
        assert!(should_emit_attempt_grant_digest_in_receipt(&signed));
        assert!(check_worker_tracked_grant_fence(&signed, true).is_ok());
        verify_attempt_grant(&signed, &pubkey, 50_000).expect("verify BackupRepairCopy grant");

        // Tampering with surviving source_remote_file_id MUST invalidate the signature!
        if let AttemptGrantPayload::BackupRepairCopy {
            ref mut source_remote_file_id,
            ..
        } = signed.payload
        {
            *source_remote_file_id = "gfile-hijacked".to_owned();
        }
        assert!(verify_attempt_grant(&signed, &pubkey, 50_000).is_err());

        // Self-copy (source_sink_id == sink_id) and repair_seq == 0 MUST fail validation!
        let mut same_sink = valid_payload.clone();
        if let AttemptGrantPayload::BackupRepairCopy {
            ref mut source_sink_id,
            ..
        } = same_sink
        {
            *source_sink_id = "aliyun-target".to_owned();
        }
        assert!(sign_attempt_grant(&sk, same_sink, 1_000, 121_000).is_err());

        let mut zero_seq = valid_payload;
        if let AttemptGrantPayload::BackupRepairCopy {
            ref mut repair_seq, ..
        } = zero_seq
        {
            *repair_seq = 0;
        }
        assert!(sign_attempt_grant(&sk, zero_seq, 1_000, 121_000).is_err());
    }
}
