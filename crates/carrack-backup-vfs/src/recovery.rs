use crate::{
    VFS_ARCHIVE_ROOT_SCHEMA, VFS_RECOVERY_GENERATION_SCHEMA, VFS_WRITER_REVISION, VfsArchiveRoot,
    VfsArchiveRootArtifact, VfsError, decode_archive_root,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const MAXIMUM_RECOVERY_GENERATION_BYTES: usize = 96 * 1024;

/// Portable D1 binding from one admitted replica plan to its complete namespace root.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsRecoveryGeneration {
    /// Stable recovery-generation schema.
    pub schema: String,
    /// Exact immutable replica-plan identity selected by D1.
    pub backup_replica_plan_id: String,
    /// Canonical replica-plan digest, also used as the namespace generation ID.
    pub contract_digest: String,
    /// Exact codec required to interpret cloud-resident bytes.
    pub codec_suite: String,
    /// SHA-256 of the nested canonical archive-root JSON.
    pub archive_root_sha256: String,
    /// Complete compact namespace root retained after browse-projection retirement.
    pub archive_root: VfsArchiveRoot,
}

/// Canonical recovery-generation bytes and their content identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsRecoveryGenerationArtifact {
    /// Parsed and validated recovery generation.
    pub generation: VfsRecoveryGeneration,
    /// Exact canonical compact JSON.
    pub body: Vec<u8>,
    /// SHA-256 of `body`.
    pub sha256: String,
}

/// Compiles one immutable D1 recovery-generation binding.
///
/// # Errors
///
/// Returns an error when the plan identity, codec, or archive-root binding is
/// not the exact supported version-one authority.
pub fn compile_vfs_recovery_generation(
    backup_replica_plan_id: &str,
    contract_digest: &str,
    codec_suite: &str,
    archive_root: &VfsArchiveRootArtifact,
) -> Result<VfsRecoveryGenerationArtifact, VfsError> {
    let generation = VfsRecoveryGeneration {
        schema: VFS_RECOVERY_GENERATION_SCHEMA.to_owned(),
        backup_replica_plan_id: backup_replica_plan_id.to_owned(),
        contract_digest: contract_digest.to_owned(),
        codec_suite: codec_suite.to_owned(),
        archive_root_sha256: archive_root.sha256.clone(),
        archive_root: archive_root.root.clone(),
    };
    validate_and_encode(generation)
}

/// Strictly decodes canonical recovery-generation bytes.
///
/// # Errors
///
/// Returns an error for unknown fields, noncanonical bytes, an unsupported
/// codec/writer revision, or any nested archive-root identity drift.
pub fn decode_vfs_recovery_generation(
    body: &[u8],
) -> Result<VfsRecoveryGenerationArtifact, VfsError> {
    if body.is_empty() || body.len() > MAXIMUM_RECOVERY_GENERATION_BYTES {
        return invalid("recovery-generation byte length is outside its bound");
    }
    let generation: VfsRecoveryGeneration = serde_json::from_slice(body)
        .map_err(|error| VfsError::CanonicalDecoding(error.to_string()))?;
    let artifact = validate_and_encode(generation)?;
    if artifact.body != body {
        return Err(VfsError::CanonicalDecoding(
            "recovery generation is not canonical compact JSON".to_owned(),
        ));
    }
    Ok(artifact)
}

fn validate_and_encode(
    generation: VfsRecoveryGeneration,
) -> Result<VfsRecoveryGenerationArtifact, VfsError> {
    if generation.schema != VFS_RECOVERY_GENERATION_SCHEMA
        || !valid_token(&generation.backup_replica_plan_id)
        || !valid_sha256(&generation.contract_digest)
        || generation.codec_suite != "plaintext/v1"
        || generation.archive_root.schema != VFS_ARCHIVE_ROOT_SCHEMA
        || generation.archive_root.writer_revision != VFS_WRITER_REVISION
        || generation.archive_root.generation_id != generation.contract_digest
    {
        return invalid("recovery-generation identity or codec is unsupported");
    }
    let root_body = serde_json::to_vec(&generation.archive_root)
        .map_err(|error| VfsError::CanonicalEncoding(error.to_string()))?;
    let root = decode_archive_root(&root_body)?;
    if root.sha256 != generation.archive_root_sha256 {
        return invalid("recovery-generation archive root digest differs");
    }
    let body = serde_json::to_vec(&generation)
        .map_err(|error| VfsError::CanonicalEncoding(error.to_string()))?;
    if body.len() > MAXIMUM_RECOVERY_GENERATION_BYTES {
        return invalid("recovery generation exceeds its hard byte bound");
    }
    let sha256 = hex::encode(Sha256::digest(&body));
    Ok(VfsRecoveryGenerationArtifact {
        generation,
        body,
        sha256,
    })
}

fn valid_token(value: &str) -> bool {
    (1..=192).contains(&value.len())
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn invalid<T>(message: &str) -> Result<T, VfsError> {
    Err(VfsError::InvalidInput(message.to_owned()))
}
