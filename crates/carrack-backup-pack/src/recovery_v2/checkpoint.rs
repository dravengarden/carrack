use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::{
    NATIVE_VERIFIER_REVISION, ZERO_SHA256, canonical_json_bytes, canonical_sha256, digest,
    exact_positive, invalid, require, sha256_bytes, text,
};
use crate::{
    PackError, V4_PACK_FORMAT_REVISION, key_id_set_digest_from_parts,
    validate_ed25519_verify_public_key,
};

/// Canonical prepared checkpoint schema.
pub const PREPARED_CHECKPOINT_SCHEMA: &str = "carrack-v2-prepared-checkpoint/v1";
/// Canonical commit attestation schema.
pub const COMMIT_ATTESTATION_SCHEMA: &str = "carrack-v2-commit-attestation/v1";

/// A private Ed25519 checkpoint signer. Its key is zeroized on drop, and it
/// deliberately has no debug or serialization implementation.
pub struct CheckpointSigningKey(SigningKey);

impl CheckpointSigningKey {
    /// Loads one 32-byte independently escrowed secret seed.
    #[must_use]
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// Canonical padded base64 of the corresponding raw verifying key.
    #[must_use]
    pub fn verifying_key_b64(&self) -> String {
        STANDARD.encode(self.0.verifying_key().to_bytes())
    }

    pub(super) fn signature(&self, bytes: &[u8]) -> String {
        STANDARD.encode(self.0.sign(bytes).to_bytes())
    }
}

fn decode_base64(encoded: &str) -> Result<Vec<u8>, PackError> {
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| invalid("invalid padded base64 recovery field"))?;
    require(
        STANDARD.encode(&decoded) == encoded,
        "noncanonical base64 recovery field",
    )?;
    Ok(decoded)
}

/// Decodes exact canonical base64 carrier bytes.
///
/// # Errors
///
/// Returns an error for malformed or noncanonical base64.
pub fn decode_canonical_base64(encoded: &str) -> Result<Vec<u8>, PackError> {
    decode_base64(encoded)
}

/// Computes the deterministic checkpoint signer identity from a public key.
///
/// # Errors
///
/// Returns an error for malformed, weak or noncanonical verifying keys.
pub fn checkpoint_signer_key_id(verifying_key_b64: &str) -> Result<String, PackError> {
    let key = validate_ed25519_verify_public_key(verifying_key_b64)?;
    require(
        STANDARD.encode(key) == verifying_key_b64,
        "noncanonical Ed25519 public key",
    )?;
    Ok(format!("ckpt-{}", &sha256_bytes(&key)[..16]))
}

/// Verifies a strict Ed25519 signature over the exact supplied canonical bytes.
///
/// # Errors
///
/// Returns an error for invalid public keys, signatures or encodings.
pub fn verify_checkpoint_signature(
    bytes: &[u8],
    signature_b64: &str,
    verifying_key_b64: &str,
) -> Result<(), PackError> {
    let key = validate_ed25519_verify_public_key(verifying_key_b64)?;
    require(
        STANDARD.encode(key) == verifying_key_b64,
        "noncanonical Ed25519 public key",
    )?;
    let verifying =
        VerifyingKey::from_bytes(&key).map_err(|_| invalid("invalid Ed25519 verifying key"))?;
    let signature = Signature::from_slice(&decode_base64(signature_b64)?)
        .map_err(|_| invalid("invalid Ed25519 signature length"))?;
    verifying
        .verify_strict(bytes, &signature)
        .map_err(|_| invalid("Ed25519 checkpoint signature mismatch"))
}

/// Prepared generation checkpoint. Recovery objects are deliberately absent
/// from this document; they are committed by the replica manifest.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedCheckpoint {
    /// Schema identity.
    pub schema: String,
    /// Archive identity.
    pub archive_id: String,
    /// Dataset identity.
    pub dataset_id: String,
    /// Generation sequence.
    pub generation_seq: u64,
    /// Predecessor signed checkpoint digest, zero for the first generation.
    pub predecessor_checkpoint_sha256: String,
    /// SHA-256 of exact canonical frozen source manifest.
    pub logical_membership_root: String,
    /// SHA-256 of canonical generation inventory JSONL.
    pub namespace_root: String,
    /// SHA-256 of the canonical data-only object plan.
    pub physical_plan_root: String,
    /// Strictly sorted archive key identities.
    pub key_ids: Vec<String>,
    /// Existing domain-separated key-set commitment.
    pub key_id_set_digest: String,
    /// Exact pack writer revision.
    pub packer_revision: String,
    /// Immutable compression encoder configuration/revision.
    pub encoder_revision: String,
    /// Exact native verification revision.
    pub native_verifier_revision: String,
}

impl PreparedCheckpoint {
    /// Checks the checkpoint schema and its exact pinned verifying-key binding.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid fields or a key-set mismatch.
    pub fn validate(&self, verifying_key_b64: &str) -> Result<(), PackError> {
        require(
            self.schema == PREPARED_CHECKPOINT_SCHEMA,
            "unsupported prepared checkpoint schema",
        )?;
        text(&self.archive_id, 128)?;
        text(&self.dataset_id, 128)?;
        exact_positive(self.generation_seq)?;
        for root in [
            &self.predecessor_checkpoint_sha256,
            &self.logical_membership_root,
            &self.namespace_root,
            &self.physical_plan_root,
            &self.key_id_set_digest,
        ] {
            digest(root)?;
        }
        require(
            (self.generation_seq == 1) == (self.predecessor_checkpoint_sha256 == ZERO_SHA256),
            "invalid predecessor checkpoint identity",
        )?;
        require(
            self.packer_revision == V4_PACK_FORMAT_REVISION
                && self.native_verifier_revision == NATIVE_VERIFIER_REVISION,
            "unrecognized packer or native verification revision",
        )?;
        text(&self.encoder_revision, 256)?;
        checkpoint_signer_key_id(verifying_key_b64)?;
        let ids: Vec<_> = self.key_ids.iter().map(String::as_str).collect();
        require(
            key_id_set_digest_from_parts(&self.archive_id, verifying_key_b64, &ids)?
                == self.key_id_set_digest,
            "checkpoint key set does not match pinned verifying key",
        )
    }
}

/// Canonical signed checkpoint bytes reserved before building recovery packs.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedPreparedCheckpoint {
    /// Canonical payload covered by the Ed25519 signature.
    pub checkpoint: PreparedCheckpoint,
    /// Standard padded base64 of its exact Ed25519 signature.
    pub signature_b64: String,
}

impl SignedPreparedCheckpoint {
    /// Signs the exact validated checkpoint payload.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid roots, identity or key binding.
    pub fn sign(
        checkpoint: PreparedCheckpoint,
        signer: &CheckpointSigningKey,
    ) -> Result<Self, PackError> {
        checkpoint.validate(&signer.verifying_key_b64())?;
        let signature_b64 = signer.signature(&canonical_json_bytes(&checkpoint)?);
        Ok(Self {
            checkpoint,
            signature_b64,
        })
    }
    /// Verifies the checkpoint signature and key-set commitment.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed checkpoint or invalid signature.
    pub fn verify(&self, verifying_key_b64: &str) -> Result<(), PackError> {
        self.checkpoint.validate(verifying_key_b64)?;
        verify_checkpoint_signature(
            &canonical_json_bytes(&self.checkpoint)?,
            &self.signature_b64,
            verifying_key_b64,
        )
    }
    /// Reserved checkpoint digest, covering both payload and signature.
    ///
    /// # Errors
    ///
    /// Returns an error if canonical encoding fails.
    pub fn reserved_checkpoint_sha256(&self) -> Result<String, PackError> {
        canonical_sha256(self)
    }
}

/// Canonical attestation signed once all immutable replica evidence exists.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommitAttestation {
    /// Schema identity covered by the signature.
    pub schema: String,
    /// Archive identity.
    pub archive_id: String,
    /// Generation sequence.
    pub generation_seq: u64,
    /// Prior signed checkpoint digest.
    pub predecessor_checkpoint_sha256: String,
    /// This generation's reserved signed checkpoint digest.
    pub reserved_checkpoint_sha256: String,
    /// Canonical replica manifest digest.
    pub replica_root_sha256: String,
    /// Commitment to sorted counted replica principals and roots.
    pub counted_replica_set_digest: String,
    /// Fresh commit timestamp in Unix milliseconds.
    pub committed_at_ms: u64,
}

impl CommitAttestation {
    /// Checks canonical attestation fields and integer bounds.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid schema, identity, time, or digests.
    pub fn validate(&self) -> Result<(), PackError> {
        require(
            self.schema == COMMIT_ATTESTATION_SCHEMA,
            "unsupported commit attestation schema",
        )?;
        text(&self.archive_id, 128)?;
        exact_positive(self.generation_seq)?;
        exact_positive(self.committed_at_ms)?;
        for root in [
            &self.predecessor_checkpoint_sha256,
            &self.reserved_checkpoint_sha256,
            &self.replica_root_sha256,
            &self.counted_replica_set_digest,
        ] {
            digest(root)?;
        }
        require(
            (self.generation_seq == 1) == (self.predecessor_checkpoint_sha256 == ZERO_SHA256),
            "invalid attested predecessor",
        )
    }
    /// Signs the compact canonical attestation, returning padded base64.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed attestation fields.
    pub fn sign(&self, signer: &CheckpointSigningKey) -> Result<String, PackError> {
        self.validate()?;
        Ok(signer.signature(&canonical_json_bytes(self)?))
    }
    /// Verifies the canonical attestation under the pinned checkpoint key.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or incorrectly signed attestation.
    pub fn verify(&self, signature_b64: &str, verifying_key_b64: &str) -> Result<(), PackError> {
        self.validate()?;
        verify_checkpoint_signature(
            &canonical_json_bytes(self)?,
            signature_b64,
            verifying_key_b64,
        )
    }
}
