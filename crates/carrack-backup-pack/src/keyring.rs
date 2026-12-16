//! Versioned offline keyring export bundle (`carrack-keyring-export/v1`).
//!
//! Preserves every historical `key_id` for an archive alongside its canonical
//! non-weak Ed25519 checkpoint verifying public key so operators can maintain
//! at least two simple offline copies outside Cloudflare and Hawk and bind exact
//! verification receipts (`key_backup_verified_receipt`).

use crate::PackError;
use crate::crypto::ArchiveMasterKey;
use crate::hash::body_sha256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::io;
use zeroize::{Zeroize as _, Zeroizing};

/// Offline keyring export bundle schema identity.
pub const KEYRING_EXPORT_SCHEMA: &str = "carrack-keyring-export/v1";

/// All 8 canonical compressed small-order (torsion) points on Ed25519.
const ED25519_TORSION_POINTS: [[u8; 32]; 8] = [
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

mod zeroizing_string_serde {
    use super::{Deserialize, Deserializer, Serializer, Zeroizing};

    pub(super) fn serialize<S: Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// Lifecycle status of one exported archive encryption key.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveKeyStatus {
    /// Currently eligible for encrypting new objects and decrypting historical ones.
    Active,
    /// Read-only historical key retained permanently for restoring older objects.
    RetiredReadOnly,
}

/// One exported key record in a versioned offline keyring bundle.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportedArchiveKey {
    /// Deterministic 16-hex-char key ID derived from `key_material_b64`.
    pub key_id: String,
    /// Standard base64 encoding of the 32-byte archive master key, zeroized on drop.
    #[serde(with = "zeroizing_string_serde")]
    pub key_material_b64: Zeroizing<String>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Key lifecycle status (`active` or `retired_read_only`).
    pub status: ArchiveKeyStatus,
}

impl std::fmt::Debug for ExportedArchiveKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportedArchiveKey")
            .field("key_id", &self.key_id)
            .field("key_material_b64", &"[REDACTED]")
            .field("created_at_ms", &self.created_at_ms)
            .field("status", &self.status)
            .finish()
    }
}

/// Complete offline keyring export bundle for one archive.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyringExportBundle {
    /// Schema identity (`carrack-keyring-export/v1`).
    pub schema: String,
    /// Archive identifier bound to every key in this bundle.
    pub archive_id: String,
    /// Export timestamp in Unix milliseconds.
    pub exported_at_ms: u64,
    /// Standard base64 encoding of the 32-byte Ed25519 checkpoint verifying public key.
    pub ed25519_verify_public_key_b64: String,
    /// All historical and active archive keys sorted strictly by `key_id`.
    pub keys: Vec<ExportedArchiveKey>,
}

/// Verified digest summary of an offline keyring export bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKeyringExport {
    /// Parsed and validated export bundle.
    pub bundle: KeyringExportBundle,
    /// SHA-256 of the exact canonical bundle bytes (`export_bundle_sha256`).
    pub export_bundle_sha256: String,
    /// Domain-separated digest over `(archive_id, sorted key_ids, ed25519 pubkey)`
    /// used both in `key_backup_verified_receipt` and in external Cron integrity checks.
    pub key_id_set_digest: String,
}

/// Validates that `encoded_b64` is standard base64 for a canonical, on-curve,
/// non-weak (non-small-order) 32-byte Ed25519 verifying public key.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if decoding fails, length != 32,
/// `y >= 2^255 - 19`, the point does not lie on Ed25519, `x == 0` with sign
/// bit set, or the point belongs to the 8-element small-order torsion subgroup.
pub fn validate_ed25519_verify_public_key(encoded_b64: &str) -> Result<[u8; 32], PackError> {
    let decoded = BASE64_STANDARD
        .decode(encoded_b64.as_bytes())
        .map_err(|error| {
            PackError::InvalidInput(format!("decode ed25519 verify public key: {error}"))
        })?;
    let bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        PackError::InvalidInput("ed25519 verify public key must be exactly 32 bytes".to_owned())
    })?;
    if !is_valid_non_weak_ed25519_point(&bytes) {
        return Err(PackError::InvalidInput(
            "ed25519 verify public key is non-canonical, off-curve, or small-order weak".to_owned(),
        ));
    }
    Ok(bytes)
}

/// Computes the metadata-only `key_id_set_digest` from `(archive_id,
/// ed25519_verify_public_key_b64, sorted_key_ids)` without loading any
/// secret `key_material_b64` into memory.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `archive_id`, Ed25519 key, or
/// strictly sorted lowercase 16-hex `key_ids` fail validation.
pub fn key_id_set_digest_from_parts(
    archive_id: &str,
    ed25519_verify_public_key_b64: &str,
    sorted_key_ids: &[&str],
) -> Result<String, PackError> {
    validate_archive_id(archive_id)?;
    validate_ed25519_verify_public_key(ed25519_verify_public_key_b64)?;
    if sorted_key_ids.is_empty() {
        return Err(PackError::InvalidInput(
            "key_id set must be non-empty".to_owned(),
        ));
    }
    let mut previous: Option<&str> = None;
    for key_id in sorted_key_ids {
        validate_key_id(key_id)?;
        if previous.is_some_and(|prev| prev >= *key_id) {
            return Err(PackError::InvalidInput(
                "key_ids must be unique and strictly sorted".to_owned(),
            ));
        }
        previous = Some(*key_id);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"carrack-key-id-set/v1\0");
    hasher.update(archive_id.as_bytes());
    hasher.update([0]);
    hasher.update(ed25519_verify_public_key_b64.as_bytes());
    for key_id in sorted_key_ids {
        hasher.update([0]);
        hasher.update(key_id.as_bytes());
    }
    Ok(hex::encode(hasher.finalize()))
}

impl KeyringExportBundle {
    /// Validates all structural, cryptographic, and ordering invariants.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if schema, archive ID, canonical
    /// non-weak Ed25519 public key, key material, derived `key_id`, or
    /// canonical sort order fails.
    pub fn validate(&self) -> Result<(), PackError> {
        if self.schema != KEYRING_EXPORT_SCHEMA {
            return Err(PackError::InvalidInput(
                "unsupported keyring export schema".to_owned(),
            ));
        }
        validate_archive_id(&self.archive_id)?;
        if self.exported_at_ms == 0 || self.keys.is_empty() {
            return Err(PackError::InvalidInput(
                "keyring export must have positive timestamp and at least one key".to_owned(),
            ));
        }
        validate_ed25519_verify_public_key(&self.ed25519_verify_public_key_b64)?;
        let mut previous: Option<&str> = None;
        for entry in &self.keys {
            if entry.created_at_ms == 0 {
                return Err(PackError::InvalidInput(
                    "exported key created_at_ms must be positive".to_owned(),
                ));
            }
            validate_key_id(&entry.key_id)?;
            if previous.is_some_and(|prev| prev >= entry.key_id.as_str()) {
                return Err(PackError::InvalidInput(
                    "exported keys must be unique and strictly sorted by key_id".to_owned(),
                ));
            }
            let master = ArchiveMasterKey::from_base64(&entry.key_material_b64)?;
            let derived = master.key_id_hex();
            if entry.key_id != derived {
                return Err(PackError::InvalidInput(format!(
                    "exported key_id {:?} does not match derived key_id {derived:?}",
                    entry.key_id
                )));
            }
            previous = Some(entry.key_id.as_str());
        }
        Ok(())
    }

    /// Validates this bundle AND binds it to an expected archive identity and
    /// trusted Ed25519 verifying public key.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if structural validation fails or
    /// either `archive_id` or `ed25519_verify_public_key_b64` disagrees with
    /// the trusted archive authority.
    pub fn validate_for_archive(
        &self,
        expected_archive_id: &str,
        expected_ed25519_verify_public_key_b64: &str,
    ) -> Result<(), PackError> {
        self.validate()?;
        let expected_pk =
            validate_ed25519_verify_public_key(expected_ed25519_verify_public_key_b64)?;
        let actual_pk = validate_ed25519_verify_public_key(&self.ed25519_verify_public_key_b64)?;
        if self.archive_id != expected_archive_id || actual_pk != expected_pk {
            return Err(PackError::InvalidInput(
                "keyring export does not match trusted archive identity or Ed25519 verify key"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Computes the external `key_id_set_digest` over archive identity,
    /// Ed25519 verifying public key, and all sorted `key_id` values (zero secret
    /// material enters this digest).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if the bundle fails validation.
    pub fn key_id_set_digest(&self) -> Result<String, PackError> {
        self.validate()?;
        let ids: Vec<&str> = self
            .keys
            .iter()
            .map(|entry| entry.key_id.as_str())
            .collect();
        key_id_set_digest_from_parts(&self.archive_id, &self.ed25519_verify_public_key_b64, &ids)
    }

    /// Encodes the bundle to zeroizing canonical JSON bytes along with its SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`PackError`] if validation or canonical encoding fails.
    pub fn encode_canonical(&self) -> Result<(Zeroizing<Vec<u8>>, String), PackError> {
        self.validate()?;
        let bytes = serialize_canonical_zeroizing(self)?;
        let digest = body_sha256(&bytes);
        Ok((bytes, digest))
    }

    /// Parses and validates a canonical offline keyring export bundle.
    ///
    /// # Errors
    ///
    /// Returns [`PackError`] if JSON decoding, canonical equality, key derivation,
    /// Ed25519 key validity, or ordering checks fail.
    pub fn parse_and_verify(bytes: &[u8]) -> Result<VerifiedKeyringExport, PackError> {
        let bundle: Self = serde_json::from_slice(bytes)
            .map_err(|error| PackError::CanonicalDecoding(error.to_string()))?;
        bundle.validate()?;
        let canonical = serialize_canonical_zeroizing(&bundle)?;
        if canonical.as_slice() != bytes {
            return Err(PackError::Corrupt(
                "keyring export bundle is not exact canonical JSON".to_owned(),
            ));
        }
        let export_bundle_sha256 = body_sha256(bytes);
        let key_id_set_digest = bundle.key_id_set_digest()?;
        Ok(VerifiedKeyringExport {
            bundle,
            export_bundle_sha256,
            key_id_set_digest,
        })
    }

    /// Parses, validates, and pins a canonical offline keyring export bundle to
    /// the trusted archive identity and Ed25519 verifying public key.
    ///
    /// # Errors
    ///
    /// Returns [`PackError`] if decoding, canonical verification, or trusted
    /// archive/Ed25519 key binding fails.
    pub fn parse_and_verify_for_archive(
        bytes: &[u8],
        expected_archive_id: &str,
        expected_ed25519_verify_public_key_b64: &str,
    ) -> Result<VerifiedKeyringExport, PackError> {
        let verified = Self::parse_and_verify(bytes)?;
        verified
            .bundle
            .validate_for_archive(expected_archive_id, expected_ed25519_verify_public_key_b64)?;
        Ok(verified)
    }

    /// Returns `true` iff every `key_id` in `required_key_ids` is present in
    /// this export bundle.
    #[must_use]
    pub fn covers_key_ids(&self, required_key_ids: &[&str]) -> bool {
        let present: BTreeSet<&str> = self.keys.iter().map(|k| k.key_id.as_str()).collect();
        required_key_ids.iter().all(|id| present.contains(*id))
    }

    /// Resolves one [`ArchiveMasterKey`] by its 16-hex-char `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if the `key_id` is absent or invalid.
    pub fn resolve_master_key(&self, key_id: &str) -> Result<ArchiveMasterKey, PackError> {
        let entry = self
            .keys
            .iter()
            .find(|entry| entry.key_id == key_id)
            .ok_or_else(|| {
                PackError::InvalidInput(format!("key_id {key_id:?} not found in keyring export"))
            })?;
        ArchiveMasterKey::from_base64(&entry.key_material_b64)
    }
}

fn validate_archive_id(archive_id: &str) -> Result<(), PackError> {
    if archive_id.is_empty()
        || archive_id.len() > 128
        || archive_id.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(PackError::InvalidInput(
            "invalid archive_id in keyring export".to_owned(),
        ));
    }
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), PackError> {
    if key_id.len() != 16
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(PackError::InvalidInput(
            "key_id must be 16 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

// --- Pure zero-dependency GF(2^255 - 19) canonical Ed25519 point validation ---

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 5]);

const MASK51: u64 = (1_u64 << 51) - 1;
const MASK51_128: u128 = (1_u128 << 51) - 1;

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    const fn from_bytes_unchecked(b: &[u8; 32]) -> Self {
        let l0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let l1 = u64::from_le_bytes([b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13]]);
        let l2 = u64::from_le_bytes([b[12], b[13], b[14], b[15], b[16], b[17], b[18], b[19]]);
        let l3 = u64::from_le_bytes([b[19], b[20], b[21], b[22], b[23], b[24], b[25], b[26]]);
        let l4 = u64::from_le_bytes([b[25], b[26], b[27], b[28], b[29], b[30], b[31], 0]);
        Self([
            l0 & MASK51,
            (l1 >> 3) & MASK51,
            (l2 >> 6) & MASK51,
            (l3 >> 1) & MASK51,
            (l4 >> 4) & MASK51,
        ])
    }

    fn reduce(mut self) -> Self {
        for _ in 0..2 {
            let mut c = self.0[0] >> 51;
            self.0[0] &= MASK51;
            self.0[1] += c;
            c = self.0[1] >> 51;
            self.0[1] &= MASK51;
            self.0[2] += c;
            c = self.0[2] >> 51;
            self.0[2] &= MASK51;
            self.0[3] += c;
            c = self.0[3] >> 51;
            self.0[3] &= MASK51;
            self.0[4] += c;
            c = self.0[4] >> 51;
            self.0[4] &= MASK51;
            self.0[0] += c * 19;
        }
        // Canonical reduction mod p = 2^255 - 19
        let mut q = (self.0[0] + 19) >> 51;
        q = (self.0[1] + q) >> 51;
        q = (self.0[2] + q) >> 51;
        q = (self.0[3] + q) >> 51;
        q = (self.0[4] + q) >> 51;
        self.0[0] += 19 * q;
        let mut c = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c;
        c = self.0[1] >> 51;
        self.0[1] &= MASK51;
        self.0[2] += c;
        c = self.0[2] >> 51;
        self.0[2] &= MASK51;
        self.0[3] += c;
        c = self.0[3] >> 51;
        self.0[3] &= MASK51;
        self.0[4] += c;
        self.0[4] &= MASK51;
        self
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    fn neg(self) -> Self {
        let a = self.reduce();
        Self([
            (2 * ((1_u64 << 51) - 19)) - a.0[0],
            (2 * MASK51) - a.0[1],
            (2 * MASK51) - a.0[2],
            (2 * MASK51) - a.0[3],
            (2 * MASK51) - a.0[4],
        ])
        .reduce()
    }

    fn sub(self, rhs: Self) -> Self {
        self.add(rhs.neg())
    }

    fn mul(self, rhs: Self) -> Self {
        let a = [
            u128::from(self.0[0]),
            u128::from(self.0[1]),
            u128::from(self.0[2]),
            u128::from(self.0[3]),
            u128::from(self.0[4]),
        ];
        let b = [
            u128::from(rhs.0[0]),
            u128::from(rhs.0[1]),
            u128::from(rhs.0[2]),
            u128::from(rhs.0[3]),
            u128::from(rhs.0[4]),
        ];
        let b19 = [b[0], b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19];
        let mut t = [
            a[0] * b[0] + a[1] * b19[4] + a[2] * b19[3] + a[3] * b19[2] + a[4] * b19[1],
            a[0] * b[1] + a[1] * b[0] + a[2] * b19[4] + a[3] * b19[3] + a[4] * b19[2],
            a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b19[4] + a[4] * b19[3],
            a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b19[4],
            a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0],
        ];
        for _ in 0..2 {
            let mut c = t[0] >> 51;
            t[0] &= MASK51_128;
            t[1] += c;
            c = t[1] >> 51;
            t[1] &= MASK51_128;
            t[2] += c;
            c = t[2] >> 51;
            t[2] &= MASK51_128;
            t[3] += c;
            c = t[3] >> 51;
            t[3] &= MASK51_128;
            t[4] += c;
            c = t[4] >> 51;
            t[4] &= MASK51_128;
            t[0] += c * 19;
        }
        #[expect(clippy::cast_possible_truncation, reason = "limbs masked to 51 bits")]
        Self([
            t[0] as u64,
            t[1] as u64,
            t[2] as u64,
            t[3] as u64,
            t[4] as u64,
        ])
        .reduce()
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    /// Computes `self^((p - 5) / 8) = self^(2^252 - 3)`.
    fn pow_p58(self) -> Self {
        // (p - 5) / 8 = 2^252 - 3: bit 0 = 1, bit 1 = 0, bits 2..=251 = 1.
        let mut acc = Self::ONE;
        let mut base = self;
        for bit in 0..252_u32 {
            if bit != 1 {
                acc = acc.mul(base);
            }
            base = base.sq();
        }
        acc
    }

    fn to_bytes(self) -> [u8; 32] {
        let a = self.reduce();
        let mut out = [0_u8; 32];
        let v0 = a.0[0] | (a.0[1] << 51);
        let v1 = (a.0[1] >> 13) | (a.0[2] << 38);
        let v2 = (a.0[2] >> 26) | (a.0[3] << 25);
        let v3 = (a.0[3] >> 39) | (a.0[4] << 12);
        out[0..8].copy_from_slice(&v0.to_le_bytes());
        out[8..16].copy_from_slice(&v1.to_le_bytes());
        out[16..24].copy_from_slice(&v2.to_le_bytes());
        out[24..32].copy_from_slice(&v3.to_le_bytes());
        out
    }
}

fn is_valid_non_weak_ed25519_point(bytes: &[u8; 32]) -> bool {
    if ED25519_TORSION_POINTS.contains(bytes) {
        return false;
    }
    let sign = bytes[31] >> 7;
    let mut y_bytes = *bytes;
    y_bytes[31] &= 0x7f;
    // Canonical check: y < p = 2^255 - 19.
    let coord_y = Fe::from_bytes_unchecked(&y_bytes);
    if coord_y.to_bytes() != y_bytes {
        return false;
    }
    // Constants d = -121665/121666 mod p and I = sqrt(-1) mod p (little-endian).
    let d_bytes: [u8; 32] = [
        0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70,
        0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c,
        0x03, 0x52,
    ];
    let i_bytes: [u8; 32] = [
        0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43,
        0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24,
        0x83, 0x2b,
    ];
    let ed_d = Fe::from_bytes_unchecked(&d_bytes);
    let sqrt_m1 = Fe::from_bytes_unchecked(&i_bytes);

    let y2 = coord_y.sq();
    let num_u = y2.sub(Fe::ONE);
    let den_v = ed_d.mul(y2).add(Fe::ONE);
    let v3 = den_v.sq().mul(den_v);
    let v7 = v3.sq().mul(den_v);
    let mut coord_x = num_u.mul(v3).mul(num_u.mul(v7).pow_p58());
    let check = den_v.mul(coord_x.sq());
    if check == num_u {
        // valid square root
    } else if check == num_u.neg() {
        coord_x = coord_x.mul(sqrt_m1);
    } else {
        return false;
    }
    if coord_x == Fe::ZERO && sign == 1 {
        return false;
    }
    true
}

struct ZeroizingVecWriter {
    buf: Zeroizing<Vec<u8>>,
}

impl ZeroizingVecWriter {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(capacity)),
        }
    }

    fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }

    fn ensure_capacity(&mut self, additional: usize) {
        if self.buf.capacity() - self.buf.len() >= additional {
            return;
        }
        let required = self.buf.len().saturating_add(additional);
        let next_cap = required.max(self.buf.capacity().saturating_mul(2));
        let mut next = Vec::with_capacity(next_cap);
        next.extend_from_slice(&self.buf);
        // Wipe the previous heap allocation explicitly before dropping it.
        self.buf.zeroize();
        self.buf = Zeroizing::new(next);
    }
}

impl io::Write for ZeroizingVecWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.ensure_capacity(input.len());
        self.buf.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_canonical_zeroizing(
    bundle: &KeyringExportBundle,
) -> Result<Zeroizing<Vec<u8>>, PackError> {
    // Upper bound on canonical JSON size avoids reallocation in the common case,
    // while ZeroizingVecWriter explicitly wipes any prior allocation on growth.
    let estimated_capacity = 256_usize
        .saturating_add(bundle.archive_id.len().saturating_mul(6))
        .saturating_add(bundle.keys.len().saturating_mul(224));
    let mut writer = ZeroizingVecWriter::with_capacity(estimated_capacity);
    serde_json::to_writer(&mut writer, bundle)
        .map_err(|error| PackError::CanonicalEncoding(error.to_string()))?;
    Ok(writer.into_inner())
}
