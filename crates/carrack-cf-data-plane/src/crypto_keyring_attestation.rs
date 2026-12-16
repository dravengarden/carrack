//! Asymmetric ECDSA P-256 keyring attestation signing and verification (`K1`).
//!
//! Shared between the isolated Crypto Worker (signs attestations after sealing
//! keys in `CryptoKeyringDO`) and `carrack-control-worker` (verifies attestations
//! strictly against pinned public key without ever touching key material).

use carrack_backup_pack::{
    ArchiveKeyStatus, CryptoKeyAttestation, WrappedKeyOrigin,
    canonical_crypto_key_attestation_message, key_id_set_digest_from_parts,
};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::auth::{
    sign_p256_message_hex, valid_archive_id, valid_compressed_p256_pubkey_hex, valid_hex_sha256,
    valid_raw_p256_sig_hex, verify_p256_signature_hex,
};

/// Export-only transport key binding shared by Crypto and the custody host.
pub const ENV_KEYRING_EXPORT_TRANSPORT_KEY: &str = "CRYPTO_WORKER_EXPORT_TRANSPORT_KEY_B64";

/// Validated keyring cutover modes matching `crypto_keyring_cutover_state.mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyringCutoverMode {
    /// Legacy Migration `0111` `archive_encryption_keys` mode (pre-cutover / rollback).
    LegacyOnly,
    /// Cutover fence active: blocks generation writes/commits, replica proofs,
    /// recovery receipts, and `delete_committed` during whole-database rebind.
    CutoverFenced,
    /// Post-cutover isolated Crypto Worker mode: validates strictly against
    /// `crypto_attested_archive_keys`.
    CryptoAttestedOnly,
}

impl KeyringCutoverMode {
    /// Canonical `SQLite` string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LegacyOnly => "legacy_only",
            Self::CutoverFenced => "cutover_fenced",
            Self::CryptoAttestedOnly => "crypto_attested_only",
        }
    }

    /// Parses a persisted `SQLite` cutover mode string, failing closed on unknown values.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "legacy_only" => Some(Self::LegacyOnly),
            "cutover_fenced" => Some(Self::CutoverFenced),
            "crypto_attested_only" => Some(Self::CryptoAttestedOnly),
            _ => None,
        }
    }
}

/// Encodes a P-256 verifying public key as its canonical 66-character
/// lowercase hex compressed SEC1 point.
#[must_use]
pub fn encode_issuer_pubkey_hex(verifying_key: &VerifyingKey) -> String {
    hex::encode(verifying_key.to_sec1_point(true).as_bytes())
}

/// Signs one [`CryptoKeyAttestation`] inside the isolated Crypto Worker using
/// its ECDSA P-256 attestation signing key (`K1`).
///
/// # Errors
///
/// Returns a static error message if `archive_id`, `key_id`, or timestamps are invalid.
pub fn sign_crypto_key_attestation(
    signing_key: &SigningKey,
    archive_id: &str,
    key_id: &str,
    status: ArchiveKeyStatus,
    created_at_ms: u64,
    attested_at_ms: u64,
    key_origin: WrappedKeyOrigin,
) -> Result<CryptoKeyAttestation, &'static str> {
    if created_at_ms == 0 || attested_at_ms == 0 {
        return Err("attestation timestamps must be positive");
    }
    let message = canonical_crypto_key_attestation_message(
        archive_id,
        key_id,
        status,
        created_at_ms,
        attested_at_ms,
        key_origin,
    )
    .map_err(|_| "invalid crypto key attestation fields")?;
    let signature: Signature = signing_key.sign(&message);
    let issuer_pubkey_hex = encode_issuer_pubkey_hex(signing_key.verifying_key());
    Ok(CryptoKeyAttestation {
        archive_id: archive_id.to_owned(),
        key_id: key_id.to_owned(),
        status,
        created_at_ms,
        attested_at_ms,
        key_origin,
        issuer_pubkey_hex,
        attestation_signature_hex: hex::encode(signature.to_bytes()),
    })
}

/// Verifies one [`CryptoKeyAttestation`] strictly against `pinned_issuer_pubkey_hex`
/// without touching any raw or wrapped key material (`K1`).
///
/// # Errors
///
/// Returns a static error message if the issuer key does not match, hex
/// encoding is invalid, or ECDSA P-256 signature verification fails.
pub fn verify_crypto_key_attestation(
    attestation: &CryptoKeyAttestation,
    pinned_issuer_pubkey_hex: &str,
) -> Result<(), &'static str> {
    if attestation.created_at_ms == 0 || attestation.attested_at_ms == 0 {
        return Err("attestation timestamps must be positive");
    }
    if !valid_compressed_p256_pubkey_hex(&attestation.issuer_pubkey_hex)
        || !valid_compressed_p256_pubkey_hex(pinned_issuer_pubkey_hex)
        || attestation.issuer_pubkey_hex != pinned_issuer_pubkey_hex
    {
        return Err("attestation issuer public key mismatch");
    }
    if !valid_raw_p256_sig_hex(&attestation.attestation_signature_hex) {
        return Err("invalid attestation signature hex");
    }
    let pubkey_bytes =
        hex::decode(pinned_issuer_pubkey_hex).map_err(|_| "decode issuer pubkey hex")?;
    let verifying_key = VerifyingKey::from_sec1_bytes(&pubkey_bytes)
        .map_err(|_| "parse P-256 compressed SEC1 issuer public key")?;
    let sig_bytes = hex::decode(&attestation.attestation_signature_hex)
        .map_err(|_| "decode attestation signature hex")?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| "parse P-256 raw attestation signature")?;

    let message = canonical_crypto_key_attestation_message(
        &attestation.archive_id,
        &attestation.key_id,
        attestation.status,
        attestation.created_at_ms,
        attestation.attested_at_ms,
        attestation.key_origin,
    )
    .map_err(|_| "invalid crypto key attestation fields")?;

    verifying_key
        .verify(&message, &signature)
        .map_err(|_| "crypto key attestation signature verification failed")
}

const KEY_RETIREMENT_EVENT_DOMAIN: &[u8] = b"carrack.cf-data-plane.crypto-key-retirement.v1\0";
const CONTROL_KEYRING_ANCHOR_DOMAIN: &[u8] = b"carrack.cf-data-plane.control-keyring-anchor.v1\0";

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) -> Result<(), &'static str> {
    let len = u32::try_from(value.len()).map_err(|_| "field exceeds u32 length")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn valid_key_id_hex(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Distinct P-256 signed key retirement event issued by `carrack-crypto-worker`
/// after live key unwrap (`M4`/`M5`). Uses a separate domain from initial
/// [`CryptoKeyAttestation`] registration proofs so a retirement event can never
/// be submitted as initial custody registration evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKeyRetirementEvent {
    /// Archive identifier owning `key_id` (exact historical bytes preserved).
    pub archive_id: String,
    /// Canonical 16-hex lowercase key ID.
    pub key_id: String,
    /// Original immutable key creation timestamp (Unix ms).
    pub created_at_ms: u64,
    /// Timestamp when live unwrap + retirement completed (Unix ms).
    pub retired_at_ms: u64,
    /// Immutable key origin recorded in `CryptoKeyringDO`.
    pub key_origin: WrappedKeyOrigin,
    /// Compressed SEC1 P-256 public key hex (66 lowercase hex chars) of `carrack-crypto-worker`.
    pub issuer_pubkey_hex: String,
    /// Raw 64-byte ECDSA P-256 signature hex (128 lowercase hex chars).
    pub retirement_signature_hex: String,
}

/// Canonical domain-separated bytes signed for [`SignedKeyRetirementEvent`].
///
/// # Errors
///
/// Returns a static error message if fields are invalid or exceed length bounds.
pub fn canonical_key_retirement_event_message(
    event: &SignedKeyRetirementEvent,
) -> Result<Vec<u8>, &'static str> {
    if !valid_archive_id(&event.archive_id)
        || !valid_key_id_hex(&event.key_id)
        || event.created_at_ms == 0
        || event.retired_at_ms == 0
    {
        return Err("invalid key retirement event fields");
    }
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(KEY_RETIREMENT_EVENT_DOMAIN);
    push_len_prefixed(&mut out, &event.archive_id)?;
    push_len_prefixed(&mut out, &event.key_id)?;
    out.extend_from_slice(&event.created_at_ms.to_be_bytes());
    out.extend_from_slice(&event.retired_at_ms.to_be_bytes());
    let origin_str = match event.key_origin {
        WrappedKeyOrigin::CryptoWorkerGenerated => "crypto_worker_generated",
        WrappedKeyOrigin::LegacyRebound => "legacy_rebound",
        WrappedKeyOrigin::OfflineRehydrated => "offline_rehydrated",
    };
    push_len_prefixed(&mut out, origin_str)?;
    Ok(out)
}

/// Signs one [`SignedKeyRetirementEvent`] inside `carrack-crypto-worker`.
///
/// # Errors
///
/// Returns a static error message if any event field is invalid.
pub fn sign_key_retirement_event(
    signing_key: &SigningKey,
    archive_id: &str,
    key_id: &str,
    created_at_ms: u64,
    retired_at_ms: u64,
    key_origin: WrappedKeyOrigin,
) -> Result<SignedKeyRetirementEvent, &'static str> {
    let mut event = SignedKeyRetirementEvent {
        archive_id: archive_id.to_owned(),
        key_id: key_id.to_owned(),
        created_at_ms,
        retired_at_ms,
        key_origin,
        issuer_pubkey_hex: encode_issuer_pubkey_hex(signing_key.verifying_key()),
        retirement_signature_hex: String::new(),
    };
    let msg = canonical_key_retirement_event_message(&event)?;
    let (pub_hex, sig_hex) = sign_p256_message_hex(signing_key, &msg);
    event.issuer_pubkey_hex = pub_hex;
    event.retirement_signature_hex = sig_hex;
    Ok(event)
}

/// Verifies one [`SignedKeyRetirementEvent`] strictly against `pinned_issuer_pubkey_hex`.
///
/// # Errors
///
/// Returns a static error message if issuer or P-256 signature verification fails.
pub fn verify_key_retirement_event(
    event: &SignedKeyRetirementEvent,
    pinned_issuer_pubkey_hex: &str,
) -> Result<(), &'static str> {
    if !valid_compressed_p256_pubkey_hex(&event.issuer_pubkey_hex)
        || !valid_compressed_p256_pubkey_hex(pinned_issuer_pubkey_hex)
        || event.issuer_pubkey_hex != pinned_issuer_pubkey_hex
    {
        return Err("key retirement issuer public key mismatch");
    }
    let msg = canonical_key_retirement_event_message(event)?;
    verify_p256_signature_hex(
        pinned_issuer_pubkey_hex,
        &msg,
        &event.retirement_signature_hex,
    )
}

/// Independently authenticated, versioned keyring recovery/audit anchor signed by
/// `carrack-control-worker` (`CARRACK_CF_DATA_PLANE_GRANT_SIGNING_KEY_HEX`).
///
/// Required to clear any persisted `CryptoKeyringDO` drift fence or execute
/// offline keyring rehydration, and carries Control's authoritative set of
/// `retired_key_ids` so rebuilding a wiped DO never reactivates retired keys (`H9`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKeyringAnchor {
    /// Archive identifier bound to this anchor (exact historical bytes preserved).
    pub archive_id: String,
    /// Monotonic Control anchor epoch (`>= 1`).
    pub anchor_epoch: u64,
    /// Pinned base64 Ed25519 checkpoint verifying public key.
    pub ed25519_verify_public_key_b64: String,
    /// Strictly sorted complete set of anchored key IDs.
    pub anchored_key_ids: Vec<String>,
    /// Strictly sorted subset of key IDs that are permanently `retired_read_only` in Control.
    pub retired_key_ids: Vec<String>,
    /// Domain-separated `key_id_set_digest` over `(archive_id, ed25519_pub, anchored_key_ids)`.
    pub anchored_key_id_set_digest_hex: String,
    /// Optional SHA-256 of the trusted offline `KeyringExportBundle` JSON bytes.
    #[serde(default)]
    pub expected_export_sha256_hex: Option<String>,
    /// Anchor issuance timestamp (Unix ms).
    pub issued_at_ms: u64,
    /// Short-lived anchor expiration timestamp (Unix ms).
    pub expires_at_ms: u64,
    /// Compressed SEC1 P-256 public key hex (66 lowercase hex chars) of Control Worker.
    pub issuer_pubkey_hex: String,
    /// Raw 64-byte ECDSA P-256 signature hex (128 lowercase hex chars).
    pub signature_hex: String,
}

fn validate_keyring_anchor_fields(anchor: &SignedKeyringAnchor) -> Result<(), &'static str> {
    if !valid_archive_id(&anchor.archive_id)
        || anchor.anchor_epoch == 0
        || anchor.issued_at_ms == 0
        || anchor.expires_at_ms <= anchor.issued_at_ms
        || !valid_hex_sha256(&anchor.anchored_key_id_set_digest_hex)
        || anchor.anchored_key_ids.is_empty()
    {
        return Err("invalid keyring anchor fields");
    }
    if let Some(exp_sha) = anchor.expected_export_sha256_hex.as_deref()
        && !valid_hex_sha256(exp_sha)
    {
        return Err("expected_export_sha256_hex must be 64 lowercase hex chars");
    }
    let anchored_refs: Vec<&str> = anchor.anchored_key_ids.iter().map(String::as_str).collect();
    let computed = key_id_set_digest_from_parts(
        &anchor.archive_id,
        &anchor.ed25519_verify_public_key_b64,
        &anchored_refs,
    )
    .map_err(|_| "keyring anchor key set failed validation")?;
    if computed != anchor.anchored_key_id_set_digest_hex {
        return Err("keyring anchor key_id_set_digest mismatch");
    }
    let mut prev_ret: Option<&str> = None;
    for rkid in &anchor.retired_key_ids {
        if !valid_key_id_hex(rkid) {
            return Err("invalid retired_key_id in keyring anchor");
        }
        if prev_ret.is_some_and(|p| p >= rkid.as_str()) {
            return Err("retired_key_ids must be unique and strictly sorted");
        }
        if !anchor.anchored_key_ids.contains(rkid) {
            return Err("retired_key_id must be a member of anchored_key_ids");
        }
        prev_ret = Some(rkid.as_str());
    }
    Ok(())
}

/// Canonical domain-separated bytes signed for [`SignedKeyringAnchor`].
///
/// # Errors
///
/// Returns a static error message if anchor fields fail validation.
pub fn canonical_keyring_anchor_message(
    anchor: &SignedKeyringAnchor,
) -> Result<Vec<u8>, &'static str> {
    validate_keyring_anchor_fields(anchor)?;
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(CONTROL_KEYRING_ANCHOR_DOMAIN);
    push_len_prefixed(&mut out, &anchor.archive_id)?;
    out.extend_from_slice(&anchor.anchor_epoch.to_be_bytes());
    push_len_prefixed(&mut out, &anchor.ed25519_verify_public_key_b64)?;
    let ak_len = u32::try_from(anchor.anchored_key_ids.len())
        .map_err(|_| "anchored_key_ids count overflow")?;
    out.extend_from_slice(&ak_len.to_be_bytes());
    for k in &anchor.anchored_key_ids {
        push_len_prefixed(&mut out, k)?;
    }
    let rk_len = u32::try_from(anchor.retired_key_ids.len())
        .map_err(|_| "retired_key_ids count overflow")?;
    out.extend_from_slice(&rk_len.to_be_bytes());
    for k in &anchor.retired_key_ids {
        push_len_prefixed(&mut out, k)?;
    }
    push_len_prefixed(&mut out, &anchor.anchored_key_id_set_digest_hex)?;
    match anchor.expected_export_sha256_hex.as_deref() {
        Some(v) => {
            out.push(1);
            push_len_prefixed(&mut out, v)?;
        }
        None => out.push(0),
    }
    out.extend_from_slice(&anchor.issued_at_ms.to_be_bytes());
    out.extend_from_slice(&anchor.expires_at_ms.to_be_bytes());
    Ok(out)
}

/// Signs one [`SignedKeyringAnchor`] inside `carrack-control-worker`.
///
/// # Errors
///
/// Returns a static error message if anchor fields fail validation.
pub fn sign_keyring_anchor(
    signing_key: &SigningKey,
    mut unsigned: SignedKeyringAnchor,
) -> Result<SignedKeyringAnchor, &'static str> {
    let msg = canonical_keyring_anchor_message(&unsigned)?;
    let (pub_hex, sig_hex) = sign_p256_message_hex(signing_key, &msg);
    unsigned.issuer_pubkey_hex = pub_hex;
    unsigned.signature_hex = sig_hex;
    Ok(unsigned)
}

/// Verifies one [`SignedKeyringAnchor`] against `pinned_control_pubkey_hex` and `now_ms`.
///
/// # Errors
///
/// Returns a static error message if expired, issuer mismatches, or P-256 signature fails.
pub fn verify_keyring_anchor(
    anchor: &SignedKeyringAnchor,
    pinned_control_pubkey_hex: &str,
    now_ms: u64,
) -> Result<(), &'static str> {
    if !valid_compressed_p256_pubkey_hex(&anchor.issuer_pubkey_hex)
        || !valid_compressed_p256_pubkey_hex(pinned_control_pubkey_hex)
        || anchor.issuer_pubkey_hex != pinned_control_pubkey_hex
    {
        return Err("keyring anchor issuer public key mismatch");
    }
    let msg = canonical_keyring_anchor_message(anchor)?;
    if now_ms >= anchor.expires_at_ms {
        return Err("keyring anchor has expired");
    }
    verify_p256_signature_hex(pinned_control_pubkey_hex, &msg, &anchor.signature_hex)
}
