//! Isolated Crypto Worker wrapped keyring envelopes, crypto-attested metadata,
//! two-way keyring drift audit, and secret-independent offline rehydration
//! (`K1`, `K2`).
//!
//! Control-plane and byte-mover Workers NEVER hold raw archive master keys or
//! [`KeyringWrappingSecret`]. Only the isolated Crypto Worker unwraps
//! [`WrappedArchiveKeyRecord`] entries and emits signed
//! [`CryptoKeyAttestation`] metadata for control-plane D1 admission.

use std::collections::BTreeSet;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    ArchiveKeyStatus, ArchiveMasterKey, KeyringExportBundle, PackError,
    key_id_set_digest_from_parts,
};

const WRAPPED_KEY_AAD_DOMAIN: &[u8] = b"carrack-wrapped-key/v1";
const ATTESTATION_DOMAIN: &[u8] = b"carrack-crypto-key-attestation/v1";
const MAX_ARCHIVE_ID_BYTES: usize = 128;
const MAX_WRAPPING_KEY_ID_BYTES: usize = 64;
const WRAPPED_KEY_CIPHERTEXT_BYTES: usize = 32 + 16;

/// 32-byte AES-256-GCM wrapping secret held exclusively by the isolated Crypto
/// Worker (zeroized on drop; implements neither `Debug`, `Clone`, nor
/// `Serialize`).
pub struct KeyringWrappingSecret(Zeroizing<[u8; 32]>);

impl KeyringWrappingSecret {
    /// Wraps 32 raw secret bytes in zeroizing memory.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Decodes a 44-character standard base64 32-byte wrapping secret directly
    /// into zeroizing memory.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if base64 decoding fails or does
    /// not yield exactly 32 bytes.
    pub fn from_base64(encoded: &str) -> Result<Self, PackError> {
        if encoded.len() != 44 {
            return Err(PackError::InvalidInput(
                "wrapping secret must be exactly 32 bytes (44-char standard base64)".to_owned(),
            ));
        }
        let mut scratch = Zeroizing::new([0_u8; 33]);
        let written = BASE64_STANDARD
            .decode_slice(encoded.as_bytes(), scratch.as_mut())
            .map_err(|error| PackError::InvalidInput(format!("decode wrapping secret: {error}")))?;
        if written != 32 {
            return Err(PackError::InvalidInput(
                "wrapping secret must be exactly 32 bytes".to_owned(),
            ));
        }
        let mut key = Zeroizing::new([0_u8; 32]);
        key.copy_from_slice(&scratch[..32]);
        Ok(Self(key))
    }

    /// Wraps one [`ArchiveMasterKey`] into a domain-bound
    /// [`WrappedArchiveKeyRecord`] using `nonce` (which MUST be unique per wrap
    /// operation under this wrapping secret).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `archive_id` or
    /// `wrapping_key_id` is invalid, or [`PackError::Corrupt`] if AES-256-GCM
    /// encryption fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "key wrapping binds explicit archive identity, key material, wrapping epoch, unique nonce, status, timestamp, and origin"
    )]
    pub fn wrap_archive_key(
        &self,
        archive_id: &str,
        master_key: &ArchiveMasterKey,
        wrapping_key_id: &str,
        nonce: [u8; 12],
        status: ArchiveKeyStatus,
        created_at_ms: u64,
        key_origin: WrappedKeyOrigin,
    ) -> Result<WrappedArchiveKeyRecord, PackError> {
        validate_archive_id(archive_id)?;
        validate_wrapping_key_id(wrapping_key_id)?;
        let key_id = master_key.key_id_hex();
        let aad = wrapped_key_aad(archive_id, &key_id, wrapping_key_id);
        let cipher = Aes256Gcm::new_from_slice(&*self.0)
            .map_err(|_| PackError::Corrupt("initialize wrapping AES-256-GCM cipher".to_owned()))?;
        let wrapped = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: master_key.as_raw_bytes().as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| PackError::Corrupt("archive key wrapping failed".to_owned()))?;

        Ok(WrappedArchiveKeyRecord {
            archive_id: archive_id.to_owned(),
            key_id,
            wrapping_key_id: wrapping_key_id.to_owned(),
            nonce_b64: BASE64_STANDARD.encode(nonce),
            wrapped_key_b64: BASE64_STANDARD.encode(wrapped),
            status,
            created_at_ms,
            key_origin,
        })
    }

    /// Unwraps one [`WrappedArchiveKeyRecord`], authenticating the exact
    /// `(archive_id, key_id, wrapping_key_id)` AAD and asserting that the
    /// unwrapped master key re-derives `record.key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if record metadata is malformed, or
    /// [`PackError::Corrupt`] if authentication or `key_id` re-derivation fails.
    pub fn unwrap_archive_key(
        &self,
        record: &WrappedArchiveKeyRecord,
    ) -> Result<ArchiveMasterKey, PackError> {
        validate_archive_id(&record.archive_id)?;
        validate_key_id_hex(&record.key_id)?;
        validate_wrapping_key_id(&record.wrapping_key_id)?;

        let nonce_vec = BASE64_STANDARD
            .decode(&record.nonce_b64)
            .map_err(|_| PackError::Corrupt("invalid wrapped key nonce base64".to_owned()))?;
        let nonce: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| PackError::Corrupt("wrapped key nonce must be 12 bytes".to_owned()))?;
        let ciphertext = BASE64_STANDARD
            .decode(&record.wrapped_key_b64)
            .map_err(|_| PackError::Corrupt("invalid wrapped key ciphertext base64".to_owned()))?;
        if ciphertext.len() != WRAPPED_KEY_CIPHERTEXT_BYTES {
            return Err(PackError::Corrupt(
                "wrapped key ciphertext must be 48 bytes".to_owned(),
            ));
        }

        let aad = wrapped_key_aad(&record.archive_id, &record.key_id, &record.wrapping_key_id);
        let cipher = Aes256Gcm::new_from_slice(&*self.0)
            .map_err(|_| PackError::Corrupt("initialize wrapping AES-256-GCM cipher".to_owned()))?;
        let mut unwrapped = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    PackError::Corrupt("wrapped archive key authentication failed".to_owned())
                })?,
        );
        if unwrapped.len() != 32 {
            return Err(PackError::Corrupt(
                "unwrapped archive key must be 32 bytes".to_owned(),
            ));
        }
        let mut raw = Zeroizing::new([0_u8; 32]);
        raw.copy_from_slice(unwrapped.as_slice());
        unwrapped.clear();
        let master_key = ArchiveMasterKey::from_bytes(*raw);
        if master_key.key_id_hex() != record.key_id {
            return Err(PackError::Corrupt(
                "unwrapped archive master key does not match record key_id".to_owned(),
            ));
        }
        Ok(master_key)
    }
}

/// Provenance recorded on wrapped keyring entries and control-plane
/// crypto-attested metadata (`K1`, `K2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrappedKeyOrigin {
    /// Fresh key minted directly inside the isolated Crypto Worker.
    CryptoWorkerGenerated,
    /// Legacy Migration `0111` key rebound during verified `K1` cutover.
    LegacyRebound,
    /// Key restored from an offline `carrack-keyring-export/v1` bundle (`K2`).
    OfflineRehydrated,
}

impl WrappedKeyOrigin {
    /// Canonical SQLite/wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CryptoWorkerGenerated => "crypto_worker_generated",
            Self::LegacyRebound => "legacy_rebound",
            Self::OfflineRehydrated => "offline_rehydrated",
        }
    }
}

/// One wrapped per-archive key row stored inside the isolated Crypto Worker's
/// keyring database (never stored in control-plane D1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedArchiveKeyRecord {
    /// Cryptographic archive identity (`<= 128` UTF-8 bytes).
    pub archive_id: String,
    /// Canonical lowercase 16-hex `key_id`.
    pub key_id: String,
    /// Identifier of the wrapping key epoch used to wrap this record.
    pub wrapping_key_id: String,
    /// Standard base64 12-byte AES-256-GCM wrapping nonce.
    pub nonce_b64: String,
    /// Standard base64 48-byte AES-256-GCM wrapped master key + tag.
    pub wrapped_key_b64: String,
    /// Lifecycle status (`active` or `retired_read_only`).
    pub status: ArchiveKeyStatus,
    /// Original key creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Key provenance (`crypto_worker_generated`, `legacy_rebound`, or `offline_rehydrated`).
    pub key_origin: WrappedKeyOrigin,
}

/// Secret-free metadata attestation signed by the isolated Crypto Worker and
/// verified by control-plane D1 admission (`K1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoKeyAttestation {
    /// Cryptographic archive identity.
    pub archive_id: String,
    /// Canonical lowercase 16-hex `key_id`.
    pub key_id: String,
    /// Lifecycle status (`active` or `retired_read_only`).
    pub status: ArchiveKeyStatus,
    /// Original key creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Attestation timestamp in Unix milliseconds.
    pub attested_at_ms: u64,
    /// Provenance of the attested key.
    pub key_origin: WrappedKeyOrigin,
    /// Lowercase hex compressed SEC1 P-256 issuer verifying public key (`66` hex chars).
    pub issuer_pubkey_hex: String,
    /// Lowercase hex 64-byte raw ECDSA P-256 signature (`128` hex chars).
    pub attestation_signature_hex: String,
}

/// Builds the canonical domain-separated byte payload signed inside
/// [`CryptoKeyAttestation`] (`K1`).
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `archive_id` or `key_id` is invalid.
pub fn canonical_crypto_key_attestation_message(
    archive_id: &str,
    key_id: &str,
    status: ArchiveKeyStatus,
    created_at_ms: u64,
    attested_at_ms: u64,
    key_origin: WrappedKeyOrigin,
) -> Result<Vec<u8>, PackError> {
    validate_archive_id(archive_id)?;
    validate_key_id_hex(key_id)?;
    let status_str = match status {
        ArchiveKeyStatus::Active => "active",
        ArchiveKeyStatus::RetiredReadOnly => "retired_read_only",
    };
    let mut out =
        Vec::with_capacity(ATTESTATION_DOMAIN.len() + archive_id.len() + key_id.len() + 64);
    out.extend_from_slice(ATTESTATION_DOMAIN);
    out.push(0);
    out.extend_from_slice(archive_id.as_bytes());
    out.push(0);
    out.extend_from_slice(key_id.as_bytes());
    out.push(0);
    out.extend_from_slice(status_str.as_bytes());
    out.push(0);
    out.extend_from_slice(created_at_ms.to_string().as_bytes());
    out.push(0);
    out.extend_from_slice(attested_at_ms.to_string().as_bytes());
    out.push(0);
    out.extend_from_slice(key_origin.as_str().as_bytes());
    Ok(out)
}

/// Outcome of a two-way keyring drift audit (`K2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyringDriftReport {
    /// Archive audited.
    pub archive_id: String,
    /// `true` ONLY when every anchored key unwraps cleanly with zero missing,
    /// zero unexpected, zero corrupted keys, and exact `key_id_set_digest` match.
    pub is_clean: bool,
    /// Sorted `key_id`s present in the externally anchored historical set but
    /// missing from valid unwrapped wrapped-keyring records.
    pub missing_key_ids: Vec<String>,
    /// Sorted `key_id`s present in the wrapped-keyring store but absent from
    /// the externally anchored historical set.
    pub unexpected_key_ids: Vec<String>,
    /// Sorted `key_id`s whose wrapped ciphertext failed AES-GCM authentication,
    /// `key_id` re-derivation, or duplicate/cross-archive validation.
    pub corrupted_key_ids: Vec<String>,
    /// Digest computed over all valid unwrapped `key_id`s (when non-empty).
    pub observed_key_id_set_digest_hex: Option<String>,
    /// Externally anchored expected `key_id_set_digest_hex`.
    pub expected_key_id_set_digest_hex: String,
}

/// Performs a fail-closed two-way keyring drift audit (`K2`), unwrapping every
/// [`WrappedArchiveKeyRecord`] for `archive_id` under `wrapping_secret` and
/// comparing the verified unwrapped `key_id` set in BOTH directions against the
/// externally anchored historical `anchored_key_ids` and
/// `anchored_key_id_set_digest_hex`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `archive_id`,
/// `ed25519_verify_public_key_b64`, or `anchored_key_ids` are malformed.
pub fn audit_keyring_two_way_drift(
    archive_id: &str,
    ed25519_verify_public_key_b64: &str,
    wrapping_secret: &KeyringWrappingSecret,
    wrapped_records: &[WrappedArchiveKeyRecord],
    anchored_key_ids: &[&str],
    anchored_key_id_set_digest_hex: &str,
) -> Result<KeyringDriftReport, PackError> {
    validate_archive_id(archive_id)?;
    let expected_digest =
        key_id_set_digest_from_parts(archive_id, ed25519_verify_public_key_b64, anchored_key_ids)?;

    let mut anchored_set = BTreeSet::new();
    for &key_id in anchored_key_ids {
        anchored_set.insert(key_id.to_owned());
    }

    let mut valid_unwrapped = BTreeSet::new();
    let mut corrupted = BTreeSet::new();
    for record in wrapped_records {
        if record.archive_id != archive_id {
            corrupted.insert(record.key_id.clone());
            continue;
        }
        match wrapping_secret.unwrap_archive_key(record) {
            Ok(_master_key) => {
                if !valid_unwrapped.insert(record.key_id.clone()) {
                    // Duplicate key_id record is itself drift/corruption.
                    corrupted.insert(record.key_id.clone());
                }
            }
            Err(_) => {
                corrupted.insert(record.key_id.clone());
            }
        }
    }

    let missing_key_ids: Vec<String> = anchored_set.difference(&valid_unwrapped).cloned().collect();
    let unexpected_key_ids: Vec<String> =
        valid_unwrapped.difference(&anchored_set).cloned().collect();
    let corrupted_key_ids: Vec<String> = corrupted.into_iter().collect();

    let observed_digest = if valid_unwrapped.is_empty() {
        None
    } else {
        let refs: Vec<&str> = valid_unwrapped.iter().map(String::as_str).collect();
        key_id_set_digest_from_parts(archive_id, ed25519_verify_public_key_b64, &refs).ok()
    };

    let digest_matches = observed_digest.as_deref() == Some(anchored_key_id_set_digest_hex)
        && expected_digest == anchored_key_id_set_digest_hex;
    let is_clean = missing_key_ids.is_empty()
        && unexpected_key_ids.is_empty()
        && corrupted_key_ids.is_empty()
        && digest_matches;

    Ok(KeyringDriftReport {
        archive_id: archive_id.to_owned(),
        is_clean,
        missing_key_ids,
        unexpected_key_ids,
        corrupted_key_ids,
        observed_key_id_set_digest_hex: observed_digest,
        expected_key_id_set_digest_hex: anchored_key_id_set_digest_hex.to_owned(),
    })
}

/// Rehydrates a wrapped keyring store from an offline
/// `carrack-keyring-export/v1` bundle into a **brand-new**
/// [`KeyringWrappingSecret`] WITHOUT requiring the original wrapping secret
/// (`K2`), and verifies the resulting wrapped records via
/// [`audit_keyring_two_way_drift`] before returning.
///
/// Caller supplies one unique 12-byte wrapping nonce per key via
/// `next_nonce(index)`.
///
/// # Errors
///
/// Returns [`PackError::Corrupt`] or [`PackError::InvalidInput`] if bundle
/// verification, key wrapping, nonce uniqueness, or post-rehydration two-way
/// drift audit fails.
pub fn rehydrate_wrapped_keyring_from_export<F>(
    bundle: &KeyringExportBundle,
    new_wrapping_secret: &KeyringWrappingSecret,
    new_wrapping_key_id: &str,
    mut next_nonce: F,
) -> Result<Vec<WrappedArchiveKeyRecord>, PackError>
where
    F: FnMut(usize) -> Result<[u8; 12], PackError>,
{
    bundle.validate()?;
    validate_wrapping_key_id(new_wrapping_key_id)?;

    let mut seen_nonces = BTreeSet::new();
    let mut wrapped = Vec::with_capacity(bundle.keys.len());
    for (idx, exported) in bundle.keys.iter().enumerate() {
        let nonce = next_nonce(idx)?;
        if !seen_nonces.insert(nonce) {
            return Err(PackError::InvalidInput(
                "rehydration nonce generator produced a duplicate AES-GCM nonce".to_owned(),
            ));
        }
        let master_key = ArchiveMasterKey::from_base64(&exported.key_material_b64)?;
        if master_key.key_id_hex() != exported.key_id {
            return Err(PackError::Corrupt(
                "exported archive key material does not match key_id".to_owned(),
            ));
        }
        let record = new_wrapping_secret.wrap_archive_key(
            &bundle.archive_id,
            &master_key,
            new_wrapping_key_id,
            nonce,
            exported.status,
            exported.created_at_ms,
            WrappedKeyOrigin::OfflineRehydrated,
        )?;
        wrapped.push(record);
    }

    let anchored_refs: Vec<&str> = bundle
        .keys
        .iter()
        .map(|entry| entry.key_id.as_str())
        .collect();
    let expected_digest = key_id_set_digest_from_parts(
        &bundle.archive_id,
        &bundle.ed25519_verify_public_key_b64,
        &anchored_refs,
    )?;
    let audit = audit_keyring_two_way_drift(
        &bundle.archive_id,
        &bundle.ed25519_verify_public_key_b64,
        new_wrapping_secret,
        &wrapped,
        &anchored_refs,
        &expected_digest,
    )?;
    if !audit.is_clean {
        return Err(PackError::Corrupt(
            "post-rehydration two-way keyring drift audit failed".to_owned(),
        ));
    }
    Ok(wrapped)
}

fn wrapped_key_aad(archive_id: &str, key_id: &str, wrapping_key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        WRAPPED_KEY_AAD_DOMAIN.len() + archive_id.len() + key_id.len() + wrapping_key_id.len() + 3,
    );
    aad.extend_from_slice(WRAPPED_KEY_AAD_DOMAIN);
    aad.push(0);
    aad.extend_from_slice(archive_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(key_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(wrapping_key_id.as_bytes());
    aad
}

fn validate_archive_id(archive_id: &str) -> Result<(), PackError> {
    if archive_id.trim().is_empty()
        || archive_id.len() > MAX_ARCHIVE_ID_BYTES
        || archive_id.bytes().any(|b| b <= 0x1f || b == 0x7f)
    {
        return Err(PackError::InvalidInput(
            "archive_id must be non-blank, <= 128 UTF-8 bytes, without control characters"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_key_id_hex(key_id: &str) -> Result<(), PackError> {
    if key_id.len() != 16
        || !key_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(PackError::InvalidInput(
            "key_id must be 16 lowercase hexadecimal characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_wrapping_key_id(wrapping_key_id: &str) -> Result<(), PackError> {
    if wrapping_key_id.is_empty()
        || wrapping_key_id.len() > MAX_WRAPPING_KEY_ID_BYTES
        || !wrapping_key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PackError::InvalidInput(
            "wrapping_key_id must be 1..=64 safe ASCII characters".to_owned(),
        ));
    }
    Ok(())
}
