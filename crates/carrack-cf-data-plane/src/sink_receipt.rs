//! Cryptographically signed Byte-Mover cloud-drive verification receipts (`V1`, `V2`, `D4.6`).
//!
//! Shared between:
//! - `carrack-byte-mover-worker` (signs receipts using its isolated P-256 signing key
//!   after completing Google Drive V2 lookup+Range or Aliyun/Drive full BYOB read-back);
//! - `carrack-control-worker` (verifies receipts strictly against server-side pinned
//!   `CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX` before publishing immutable `v2_publication_winners`).

use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::auth::{
    sign_p256_message_hex, valid_compressed_p256_pubkey_hex, valid_hex_sha256,
    valid_raw_p256_sig_hex, valid_safe_id, verify_p256_signature_hex,
};
use crate::crypto_keyring_attestation::encode_issuer_pubkey_hex;
use crate::sink_byte_movers::{AliyunRemoteIdentity, GoogleDriveRemoteIdentity};

const SINK_VERIFICATION_RECEIPT_DOMAIN: &[u8] = b"carrack-cf-sink-verification-receipt:v1\0";
const SINK_VERIFICATION_RECEIPT_DOMAIN_V2: &[u8] = b"carrack-cf-sink-verification-receipt:v2\0";

/// Pinned Byte-Mover ECDSA P-256 compressed SEC1 public key (66 lowercase hex chars)
/// used to authenticate signed cloud-drive sink verification receipts (`V1`, `V2`, `D4.6`).
pub const ENV_SINK_VERIFIER_PUBKEY_HEX: &str = "CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX";

/// Verification method executed and cryptographically attested by the isolated
/// Byte-Mover Worker (`V1`, `V2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkVerificationMode {
    /// Google Drive V2 lookup verification (`size` + `sha256Checksum` + `headRevisionId`
    /// plus 64 KiB header/trailer `Range` read-back).
    LookupPlusEnvelopeRange,
    /// Full streaming BYOB read-back computing `readback_sha256_hex` over the remote object.
    FullByobReadback,
}

impl SinkVerificationMode {
    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LookupPlusEnvelopeRange => "lookup_plus_envelope_range",
            Self::FullByobReadback => "full_byob_readback",
        }
    }
}

/// Provider-specific remote identity payload signed inside [`SignedSinkVerificationReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum SinkProviderEvidence {
    /// Google Drive remote identity observed by the Byte-Mover Worker.
    GoogleDrive {
        /// Exact immutable Google Drive file identity.
        identity: GoogleDriveRemoteIdentity,
    },
    /// Aliyun Drive remote identity observed by the Byte-Mover Worker.
    AliyunDrive {
        /// Exact immutable Aliyun Drive file identity.
        identity: AliyunRemoteIdentity,
    },
}

/// ECDSA P-256 signed verification receipt issued by the isolated Byte-Mover Worker
/// and verified strictly against server-side pinned `CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX`
/// (and optional per-sink `cf_verifier_pubkey_hex` in `v2_archive_sink_inventory`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSinkVerificationReceipt {
    /// Write attempt ID this verification receipt is bound to.
    pub attempt_id: String,
    /// Dataset ID of the attempt.
    pub dataset_id: String,
    /// Generation sequence of the attempt.
    pub generation_seq: u64,
    /// Authoritative sink ID (`winner_scope_id`).
    pub winner_scope_id: String,
    /// Logical object ID of the attempt.
    pub logical_object_id: String,
    /// Repair sequence (`0` for primary copy, `>= 1` for repair).
    pub repair_seq: u64,
    /// Authoritative provider account ID whose grant performed the verified copy.
    #[serde(default)]
    pub account_id: String,
    /// Authoritative credential grant ID that performed the verified copy.
    #[serde(default)]
    pub grant_id: String,
    /// Monotonic credential grant revision active during verification.
    #[serde(default)]
    pub grant_revision: u64,
    /// Authoritative endpoint generation bound to the sink grant.
    #[serde(default)]
    pub endpoint_generation: String,
    /// Remote parent folder/file ID observed from the cloud provider API.
    pub remote_parent_id: String,
    /// Remote object name observed on the cloud provider for `file_id` (must equal `physical_key`).
    pub remote_object_name: String,
    /// Provider-specific observed remote identity (nested, never flattened, so
    /// `deny_unknown_fields` works cleanly with internally tagged enum deserialization).
    pub provider_evidence: SinkProviderEvidence,
    /// Pinned sealed ciphertext SHA-256 hex verified by the Byte-Mover.
    pub cipher_sha256_hex: String,
    /// Exact ciphertext byte length verified by the Byte-Mover.
    pub encoded_bytes: u64,
    /// Verification method actually executed by the Byte-Mover.
    pub verification_mode: SinkVerificationMode,
    /// Full BYOB streaming read-back SHA-256 hex (mandatory iff `verification_mode == FullByobReadback`).
    #[serde(default)]
    pub readback_sha256_hex: Option<String>,
    /// Unix epoch milliseconds when the Byte-Mover completed verification.
    pub verified_at_ms: u64,
    /// SHA-256 digest of the exact Control-signed attempt grant authorizing this
    /// copy-and-verify execution (`R8-H2`). Signed under v2 domain when present;
    /// omitted on legacy v1 receipts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_grant_digest_hex: Option<String>,
    /// Compressed SEC1 P-256 public key hex (66 lowercase hex chars) of the issuing Byte-Mover.
    pub issuer_pubkey_hex: String,
    /// Raw 64-byte ECDSA P-256 signature hex (128 lowercase hex chars) over the canonical message.
    pub signature_hex: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) -> Result<(), &'static str> {
    let len = u32::try_from(value.len()).map_err(|_| "receipt field exceeds u32 length")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn push_opt_len_prefixed(out: &mut Vec<u8>, value: Option<&str>) -> Result<(), &'static str> {
    if let Some(v) = value {
        out.push(1);
        push_len_prefixed(out, v)
    } else {
        out.push(0);
        Ok(())
    }
}

/// Builds the canonical length-prefixed, domain-separated message signed by the
/// Byte-Mover Worker for [`SignedSinkVerificationReceipt`].
///
/// # Errors
///
/// Returns a static error message if any receipt field exceeds `u32` byte length
/// or `attempt_grant_digest_hex` is malformed.
pub fn canonical_sink_verification_receipt_message(
    receipt: &SignedSinkVerificationReceipt,
) -> Result<Vec<u8>, &'static str> {
    if let Some(grant_digest) = receipt.attempt_grant_digest_hex.as_deref()
        && !valid_hex_sha256(grant_digest)
    {
        return Err("attempt_grant_digest_hex must be 64 lowercase hex chars");
    }
    let mut out = Vec::with_capacity(560);
    out.extend_from_slice(if receipt.attempt_grant_digest_hex.is_some() {
        SINK_VERIFICATION_RECEIPT_DOMAIN_V2
    } else {
        SINK_VERIFICATION_RECEIPT_DOMAIN
    });
    push_len_prefixed(&mut out, &receipt.attempt_id)?;
    push_len_prefixed(&mut out, &receipt.dataset_id)?;
    out.extend_from_slice(&receipt.generation_seq.to_be_bytes());
    push_len_prefixed(&mut out, &receipt.winner_scope_id)?;
    push_len_prefixed(&mut out, &receipt.logical_object_id)?;
    out.extend_from_slice(&receipt.repair_seq.to_be_bytes());
    push_len_prefixed(&mut out, &receipt.account_id)?;
    push_len_prefixed(&mut out, &receipt.grant_id)?;
    out.extend_from_slice(&receipt.grant_revision.to_be_bytes());
    push_len_prefixed(&mut out, &receipt.endpoint_generation)?;
    push_len_prefixed(&mut out, &receipt.remote_parent_id)?;
    push_len_prefixed(&mut out, &receipt.remote_object_name)?;
    match &receipt.provider_evidence {
        SinkProviderEvidence::GoogleDrive { identity } => {
            push_len_prefixed(&mut out, "google_drive")?;
            push_len_prefixed(&mut out, &identity.drive_id)?;
            push_len_prefixed(&mut out, &identity.file_id)?;
            push_opt_len_prefixed(&mut out, identity.head_revision_id.as_deref())?;
            push_opt_len_prefixed(&mut out, identity.sha256_checksum.as_deref())?;
            out.extend_from_slice(&identity.size_bytes.to_be_bytes());
        }
        SinkProviderEvidence::AliyunDrive { identity } => {
            push_len_prefixed(&mut out, "aliyun_drive")?;
            push_len_prefixed(&mut out, &identity.drive_id)?;
            push_len_prefixed(&mut out, &identity.file_id)?;
            push_len_prefixed(&mut out, &identity.revision_id)?;
            push_len_prefixed(&mut out, &identity.content_hash_sha1)?;
            out.extend_from_slice(&identity.size_bytes.to_be_bytes());
        }
    }
    push_len_prefixed(&mut out, &receipt.cipher_sha256_hex)?;
    out.extend_from_slice(&receipt.encoded_bytes.to_be_bytes());
    push_len_prefixed(&mut out, receipt.verification_mode.as_str())?;
    push_opt_len_prefixed(&mut out, receipt.readback_sha256_hex.as_deref())?;
    out.extend_from_slice(&receipt.verified_at_ms.to_be_bytes());
    if let Some(grant_digest) = receipt.attempt_grant_digest_hex.as_deref() {
        push_len_prefixed(&mut out, grant_digest)?;
    }
    Ok(out)
}

/// Sign one [`SignedSinkVerificationReceipt`] using a Byte-Mover P-256 signing key.
///
/// # Errors
///
/// Returns a static error message if any receipt field exceeds canonical framing bounds.
pub fn sign_sink_verification_receipt(
    signing_key: &SigningKey,
    mut unsigned_receipt: SignedSinkVerificationReceipt,
) -> Result<SignedSinkVerificationReceipt, &'static str> {
    unsigned_receipt.issuer_pubkey_hex = encode_issuer_pubkey_hex(signing_key.verifying_key());
    let message = canonical_sink_verification_receipt_message(&unsigned_receipt)?;
    let signature: Signature = signing_key.sign(&message);
    unsigned_receipt.signature_hex = hex::encode(signature.to_bytes());
    Ok(unsigned_receipt)
}

/// Verifies the ECDSA P-256 cryptographic signature of a [`SignedSinkVerificationReceipt`]
/// strictly against `pinned_pubkey_hex`.
///
/// # Errors
///
/// Returns `(error_code, message, http_status)` on any key format mismatch or bad signature.
pub fn verify_sink_verification_receipt_signature(
    receipt: &SignedSinkVerificationReceipt,
    pinned_pubkey_hex: &str,
) -> Result<(), (&'static str, &'static str, u16)> {
    if !valid_compressed_p256_pubkey_hex(pinned_pubkey_hex)
        || !valid_compressed_p256_pubkey_hex(&receipt.issuer_pubkey_hex)
        || receipt.issuer_pubkey_hex != pinned_pubkey_hex
        || !valid_raw_p256_sig_hex(&receipt.signature_hex)
    {
        return Err((
            "invalid_sink_verification_signature",
            "Sink verification receipt issuer public key or signature format is invalid",
            403,
        ));
    }
    let pubkey_bytes = hex::decode(pinned_pubkey_hex).map_err(|_| {
        (
            "invalid_sink_verification_signature",
            "Pinned verifier public key hex decode failed",
            500,
        )
    })?;
    let verifying_key = VerifyingKey::from_sec1_bytes(&pubkey_bytes).map_err(|_| {
        (
            "invalid_sink_verification_signature",
            "Pinned verifier public key is not a valid compressed SEC1 P-256 key",
            500,
        )
    })?;
    let sig_bytes = hex::decode(&receipt.signature_hex).map_err(|_| {
        (
            "invalid_sink_verification_signature",
            "Sink verification signature hex decode failed",
            403,
        )
    })?;
    let signature = Signature::from_slice(&sig_bytes).map_err(|_| {
        (
            "invalid_sink_verification_signature",
            "Sink verification signature is not a valid raw P-256 signature",
            403,
        )
    })?;
    let message = canonical_sink_verification_receipt_message(receipt).map_err(|_| {
        (
            "invalid_sink_verification_receipt",
            "Sink verification receipt fields failed canonical framing",
            400,
        )
    })?;
    if verifying_key.verify(&message, &signature).is_err() {
        return Err((
            "invalid_sink_verification_signature",
            "Byte-Mover P-256 signature verification failed for sink verification receipt",
            403,
        ));
    }
    Ok(())
}

const REFRESH_PROMOTION_PROOF_DOMAIN: &[u8] = b"carrack.cf-data-plane.refresh-promotion-proof.v1\0";

/// P-256 signed promotion proof emitted by `SinkAccountDO` after a real read-only
/// provider probe succeeds, binding the exact `(refresh_op_id, grant_id, sink_id,
/// account_id, endpoint_generation, base_grant_revision, promoted_grant_revision,
/// probe_ok_at_ms, refresh_expires_at_ms)` (`H1`/`H8`/`M3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRefreshPromotionProof {
    /// Durable refresh operation ID.
    pub refresh_op_id: String,
    /// Authoritative Control credential grant ID.
    pub grant_id: String,
    /// Authoritative Control sink ID.
    pub sink_id: String,
    /// Provider account identifier.
    pub account_id: String,
    /// Authoritative sink endpoint generation.
    pub endpoint_generation: String,
    /// Base grant revision before this refresh.
    pub base_grant_revision: u64,
    /// Strictly higher promoted grant revision (`> base_grant_revision`).
    pub promoted_grant_revision: u64,
    /// Exact Unix ms timestamp when the real read-only provider probe succeeded.
    pub probe_ok_at_ms: u64,
    /// Optional updated refresh token expiry (e.g. validated `OpenList` JWT `exp * 1000`).
    #[serde(default)]
    pub refresh_expires_at_ms: Option<u64>,
    /// Compressed SEC1 P-256 public key hex (66 lowercase hex chars) pinned to the sink.
    pub issuer_pubkey_hex: String,
    /// Raw 64-byte ECDSA P-256 signature hex (128 lowercase hex chars).
    pub signature_hex: String,
}

/// Canonical domain-separated bytes signed for [`SignedRefreshPromotionProof`].
///
/// # Errors
///
/// Returns a static error message if any proof field is invalid.
pub fn canonical_refresh_promotion_proof_message(
    proof: &SignedRefreshPromotionProof,
) -> Result<Vec<u8>, &'static str> {
    if !valid_safe_id(&proof.refresh_op_id, 128)
        || !valid_safe_id(&proof.grant_id, 128)
        || !valid_safe_id(&proof.sink_id, 128)
        || proof.account_id.trim().is_empty()
        || proof.endpoint_generation.trim().is_empty()
        || proof.base_grant_revision == 0
        || proof.promoted_grant_revision <= proof.base_grant_revision
        || proof.probe_ok_at_ms == 0
        || proof.refresh_expires_at_ms == Some(0)
    {
        return Err("invalid refresh promotion proof fields");
    }
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(REFRESH_PROMOTION_PROOF_DOMAIN);
    push_len_prefixed(&mut out, &proof.refresh_op_id)?;
    push_len_prefixed(&mut out, &proof.grant_id)?;
    push_len_prefixed(&mut out, &proof.sink_id)?;
    push_len_prefixed(&mut out, &proof.account_id)?;
    push_len_prefixed(&mut out, &proof.endpoint_generation)?;
    out.extend_from_slice(&proof.base_grant_revision.to_be_bytes());
    out.extend_from_slice(&proof.promoted_grant_revision.to_be_bytes());
    out.extend_from_slice(&proof.probe_ok_at_ms.to_be_bytes());
    match proof.refresh_expires_at_ms {
        Some(exp) => {
            out.push(1);
            out.extend_from_slice(&exp.to_be_bytes());
        }
        None => out.push(0),
    }
    Ok(out)
}

/// Signs one [`SignedRefreshPromotionProof`] inside `SinkAccountDO`.
///
/// # Errors
///
/// Returns a static error message if proof fields are invalid.
pub fn sign_refresh_promotion_proof(
    signing_key: &SigningKey,
    mut unsigned: SignedRefreshPromotionProof,
) -> Result<SignedRefreshPromotionProof, &'static str> {
    let msg = canonical_refresh_promotion_proof_message(&unsigned)?;
    let (pub_hex, sig_hex) = sign_p256_message_hex(signing_key, &msg);
    unsigned.issuer_pubkey_hex = pub_hex;
    unsigned.signature_hex = sig_hex;
    Ok(unsigned)
}

/// Verifies one [`SignedRefreshPromotionProof`] strictly against `pinned_pubkey_hex`.
///
/// # Errors
///
/// Returns a static error message if issuer mismatches or P-256 signature verification fails.
pub fn verify_refresh_promotion_proof(
    proof: &SignedRefreshPromotionProof,
    pinned_pubkey_hex: &str,
) -> Result<(), &'static str> {
    if !valid_compressed_p256_pubkey_hex(pinned_pubkey_hex)
        || !valid_compressed_p256_pubkey_hex(&proof.issuer_pubkey_hex)
        || proof.issuer_pubkey_hex != pinned_pubkey_hex
    {
        return Err("refresh promotion proof issuer public key mismatch");
    }
    let msg = canonical_refresh_promotion_proof_message(proof)?;
    verify_p256_signature_hex(pinned_pubkey_hex, &msg, &proof.signature_hex)
}

/// Separate committed metadata marker copy evidence. The inner verifier
/// signature binds the marker-only signed grant digest, never a pack grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMetadataMarkerCopyReceipt {
    /// Exact Google verification evidence for the marker.
    pub marker_copy: SignedSinkVerificationReceipt,
}

impl SignedMetadataMarkerCopyReceipt {
    /// Verify the typed marker receipt against its exact tracked grant.
    ///
    /// # Errors
    /// Rejects any pack, read-only or legacy grant.
    pub fn verify(
        &self,
        signed: &crate::attempt_grant::SignedAttemptGrant,
    ) -> Result<(), &'static str> {
        verify_shadow_copy(&self.marker_copy, signed, true)
    }
}

/// Verify a V4 D/R copy receipt against its shadow grant. The grant digest
/// also binds the reservation, revision and exact sealed winner for repair.
///
/// # Errors
/// Rejects marker, precommit, scrub and legacy grants.
pub fn verify_shadow_pack_copy_receipt(
    receipt: &SignedSinkVerificationReceipt,
    signed: &crate::attempt_grant::SignedAttemptGrant,
) -> Result<(), &'static str> {
    verify_shadow_copy(receipt, signed, false)
}

fn verify_shadow_copy(
    receipt: &SignedSinkVerificationReceipt,
    signed: &crate::attempt_grant::SignedAttemptGrant,
    marker: bool,
) -> Result<(), &'static str> {
    use crate::attempt_grant::{
        AttemptGrantPayload, shadow::Work, signed_attempt_grant_digest_hex,
    };
    let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
        return Err("shadow copy capability required");
    };
    let (source, name) = match &grant.work {
        Work::SinkCopy {
            source,
            remote_object_name,
        }
        | Work::RepairSinkCopy {
            source,
            remote_object_name,
            ..
        } if !marker => (source, remote_object_name),
        Work::MarkerCopy {
            source,
            remote_object_name,
        } if marker => (source, remote_object_name),
        _ => return Err("wrong shadow copy operation"),
    };
    let g = &grant.google;
    verify_sink_verification_receipt_signature(receipt, &g.verifier_pubkey_hex)
        .map_err(|(_, m, _)| m)?;
    let SinkProviderEvidence::GoogleDrive { identity } = &receipt.provider_evidence else {
        return Err("shadow copy requires Google evidence");
    };
    if receipt.attempt_id != grant.attempt.attempt_id
        || receipt.dataset_id != grant.scope.dataset_id
        || receipt.generation_seq != grant.scope.generation_seq
        || receipt.logical_object_id != grant.plan.ordinal
        || receipt.repair_seq != 0
        || receipt.winner_scope_id != g.sink_id
        || receipt.account_id != g.account_id
        || receipt.grant_id != g.credential_grant_id
        || receipt.grant_revision != g.credential_revision
        || receipt.endpoint_generation != g.endpoint_generation
        || receipt.remote_parent_id != g.root_folder_id
        || receipt.remote_object_name != *name
        || receipt.encoded_bytes != grant.plan.ciphertext_bytes
        || receipt.cipher_sha256_hex != source.sha256_hex
        || identity.drive_id != g.drive_id
        || !valid_safe_id(&identity.file_id, 512)
        || !identity
            .head_revision_id
            .as_deref()
            .is_some_and(|id| valid_safe_id(id, 512))
        || identity.size_bytes != receipt.encoded_bytes
        || identity
            .sha256_checksum
            .as_deref()
            .is_some_and(|hash| hash != receipt.cipher_sha256_hex)
        || !(signed.issued_at_ms..signed.expires_at_ms).contains(&receipt.verified_at_ms)
        || receipt.attempt_grant_digest_hex.as_deref()
            != Some(&signed_attempt_grant_digest_hex(signed)?)
        || match receipt.verification_mode {
            SinkVerificationMode::LookupPlusEnvelopeRange => {
                marker
                    || identity.sha256_checksum.as_deref()
                        != Some(receipt.cipher_sha256_hex.as_str())
                    || receipt.readback_sha256_hex.is_some()
            }
            SinkVerificationMode::FullByobReadback => {
                receipt.readback_sha256_hex.as_deref() != Some(receipt.cipher_sha256_hex.as_str())
            }
        }
    {
        return Err("shadow sink receipt scope or identity mismatch");
    }
    Ok(())
}
