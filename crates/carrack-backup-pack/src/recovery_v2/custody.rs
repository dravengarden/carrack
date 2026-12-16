use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use super::{CheckpointSigningKey, digest, exact_positive, invalid, require, sha256_bytes};
use crate::{
    ArchiveKeyStatus, ExportedArchiveKey, KeyringExportBundle, PackError,
    key_id_set_digest_from_parts,
};

/// Pre-import archive key custody schema.
pub const KEYRING_PREIMPORT_SCHEMA: &str = "carrack-keyring-preimport/v1";

mod secret_string {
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

/// Private pre-import custody document. Never log or expose its contents.
/// All secret fields are zeroized when dropped.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyringPreimport {
    /// Schema identity.
    pub schema: String,
    /// Archive identity.
    pub archive_id: String,
    /// Exact initial archive key records.
    pub keys: Vec<ExportedArchiveKey>,
    /// Checkpoint signing seed, standard padded base64.
    #[serde(with = "secret_string")]
    pub ed25519_signing_key_b64: Zeroizing<String>,
    /// Corresponding checkpoint verifying key.
    pub ed25519_verify_public_key_b64: String,
}

impl KeyringPreimport {
    /// Loads the private signer after checking the matching public key.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed or mismatched signing seed.
    pub fn signer(&self) -> Result<CheckpointSigningKey, PackError> {
        require(
            self.schema == KEYRING_PREIMPORT_SCHEMA,
            "invalid pre-import keyring schema",
        )?;
        let seed = Zeroizing::new(
            STANDARD
                .decode(self.ed25519_signing_key_b64.as_bytes())
                .map_err(|_| invalid("invalid checkpoint signing seed"))?,
        );
        require(seed.len() == 32, "invalid checkpoint signing seed length")?;
        let signer = CheckpointSigningKey::from_bytes(
            seed.as_slice()
                .try_into()
                .map_err(|_| invalid("invalid checkpoint signing seed length"))?,
        );
        require(
            signer.verifying_key_b64() == self.ed25519_verify_public_key_b64,
            "checkpoint signing seed does not match verifying key",
        )?;
        Ok(signer)
    }

    /// Derives metadata-only expected keys before import.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed pre-import bundle.
    pub fn expected_keys(&self) -> Result<ExpectedKeys, PackError> {
        self.signer()?;
        let bundle = KeyringExportBundle {
            schema: crate::KEYRING_EXPORT_SCHEMA.to_owned(),
            archive_id: self.archive_id.clone(),
            exported_at_ms: self
                .keys
                .iter()
                .map(|key| key.created_at_ms)
                .max()
                .unwrap_or(0),
            ed25519_verify_public_key_b64: self.ed25519_verify_public_key_b64.clone(),
            keys: self.keys.clone(),
        };
        ExpectedKeys::from_bundle(&bundle)
    }
}

/// Exact metadata about an archive key, excluding its secret bytes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExpectedKey {
    /// Deterministic archive key ID.
    pub key_id: String,
    /// SHA-256 of the raw 32-byte key material.
    pub material_sha256: String,
    /// Pinned original creation timestamp.
    pub created_at_ms: u64,
    /// Pinned lifecycle status.
    pub status: ArchiveKeyStatus,
}

/// Pre-import metadata against which a later Crypto export is compared.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExpectedKeys {
    /// Archive identity.
    pub archive_id: String,
    /// Exact checkpoint verifying key.
    pub ed25519_verify_public_key_b64: String,
    /// Strictly sorted complete archive key metadata.
    pub keys: Vec<ExpectedKey>,
}

impl ExpectedKeys {
    /// Derives the expected metadata from a validated keyring bundle.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid keyring or material encoding.
    pub fn from_bundle(bundle: &KeyringExportBundle) -> Result<Self, PackError> {
        bundle.validate()?;
        let mut keys = Vec::with_capacity(bundle.keys.len());
        for key in &bundle.keys {
            let material = Zeroizing::new(
                STANDARD
                    .decode(key.key_material_b64.as_bytes())
                    .map_err(|_| invalid("invalid archive key material"))?,
            );
            keys.push(ExpectedKey {
                key_id: key.key_id.clone(),
                material_sha256: sha256_bytes(&material),
                created_at_ms: key.created_at_ms,
                status: key.status,
            });
        }
        Ok(Self {
            archive_id: bundle.archive_id.clone(),
            ed25519_verify_public_key_b64: bundle.ed25519_verify_public_key_b64.clone(),
            keys,
        })
    }

    /// Requires exact equality of the expected archive, key, material hash,
    /// creation time, lifecycle status and checkpoint verifying key.
    ///
    /// # Errors
    ///
    /// Returns an error for any metadata mismatch.
    pub fn verify_bundle(&self, bundle: &KeyringExportBundle) -> Result<(), PackError> {
        require(
            Self::from_bundle(bundle)? == *self,
            "keyring export metadata differs from pre-import escrow",
        )
    }
}

/// Metadata-only anchor stored byte-identically on the independent custodians.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyringAnchor {
    /// Archive identity.
    pub archive_id: String,
    /// Complete sorted key IDs.
    pub key_ids: Vec<String>,
    /// Domain-separated key-set digest.
    pub key_id_set_digest: String,
    /// Exact checkpoint verifying key.
    pub ed25519_verify_public_key_b64: String,
    /// Escrowed Crypto export canonical SHA-256.
    pub export_sha256_hex: String,
    /// Monotonically advanced custody anchor sequence.
    pub anchor_seq: u64,
}

impl KeyringAnchor {
    /// Validates the exact complete key-set anchor.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid key metadata, digest, or sequence.
    pub fn validate(&self) -> Result<(), PackError> {
        exact_positive(self.anchor_seq)?;
        digest(&self.export_sha256_hex)?;
        let ids: Vec<_> = self.key_ids.iter().map(String::as_str).collect();
        require(
            key_id_set_digest_from_parts(
                &self.archive_id,
                &self.ed25519_verify_public_key_b64,
                &ids,
            )? == self.key_id_set_digest,
            "keyring anchor key-set mismatch",
        )
    }
}
