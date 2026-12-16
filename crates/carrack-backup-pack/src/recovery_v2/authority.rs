use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use super::{
    CommitAttestation, DataObjectPlan, ObjectPlanEntry, ObjectRole, SignedPreparedCheckpoint,
    canonical_sha256, checkpoint_signer_key_id, decode_canonical_base64, digest, exact_positive,
    invalid, key_id, ordinal_index, parse_canonical_json, require, sha256_bytes, text,
};
use crate::{
    MAX_CLOUDFLARE_SEAL_PACK_BYTES, MEMBER_CODECS_V4_FORMAT_VERSION, PackError,
    canonical_physical_root_slug, carrenc1_encoded_bytes, key_id_set_digest_from_parts,
};

/// Canonical exact per-object replica manifest schema.
pub const REPLICA_MANIFEST_SCHEMA: &str = "carrack-v2-replica-manifest/v1";
/// Canonical exported clean-machine restore authority schema.
pub const RESTORE_AUTHORITY_SCHEMA: &str = "carrack-v2-restore-authority/v1";

/// Verification mode recorded by the independent sink verifier.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaVerificationMode {
    /// Exact pinned revision and checksum verified by metadata lookup.
    LookupEnvelope,
    /// Full exact pinned revision read and hashed.
    FullReadback,
}

/// Immutable accepted replica entry in canonical object ordinal order.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaManifestEntry {
    /// Canonical D or R ordinal.
    pub ordinal: String,
    /// Exact object role.
    pub role: ObjectRole,
    /// SHA-256 of the complete plaintext pack.
    pub plaintext_sha256_hex: String,
    /// Exact plaintext pack bytes.
    pub plaintext_bytes: u64,
    /// Exact pack wire version.
    pub wire_version: u16,
    /// Canonical data member-range digest; absent for recovery objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_range_digest_hex: Option<String>,
    /// Archive key ID used by CARRENC1.
    pub key_id: String,
    /// Exact provider file ID.
    pub provider_file_id: String,
    /// Exact pinned immutable provider revision.
    pub head_revision_id: String,
    /// Opaque object name under the pinned prefix.
    pub remote_object_name: String,
    /// Exact ciphertext length including CARRENC1 frame tags.
    pub encoded_bytes: u64,
    /// Exact ciphertext SHA-256.
    pub cipher_sha256_hex: String,
    /// Exact plaintext frame-manifest binding.
    pub frame_manifest_digest_hex: String,
    /// Original independent receipt verification mode.
    pub verification_mode: ReplicaVerificationMode,
    /// Original independent receipt verification time.
    pub verified_at_ms: u64,
}

impl ReplicaManifestEntry {
    /// Validates exact identity and CARRENC1 geometry.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed evidence.
    pub fn validate(&self) -> Result<(), PackError> {
        ordinal_index(&self.ordinal, self.role)?;
        exact_positive(self.plaintext_bytes)?;
        require(
            self.wire_version == MEMBER_CODECS_V4_FORMAT_VERSION
                && self.plaintext_bytes <= MAX_CLOUDFLARE_SEAL_PACK_BYTES
                && self.encoded_bytes <= MAX_CLOUDFLARE_SEAL_PACK_BYTES
                && self.encoded_bytes == carrenc1_encoded_bytes(self.plaintext_bytes)?,
            "replica pack geometry mismatch",
        )?;
        require(
            (self.role == ObjectRole::Data) == self.member_range_digest_hex.is_some(),
            "replica member range presence mismatch",
        )?;
        if let Some(range) = &self.member_range_digest_hex {
            digest(range)?;
        }
        digest(&self.plaintext_sha256_hex)?;
        digest(&self.cipher_sha256_hex)?;
        digest(&self.frame_manifest_digest_hex)?;
        key_id(&self.key_id)?;
        text(&self.provider_file_id, 256)?;
        text(&self.head_revision_id, 128)?;
        text(&self.remote_object_name, 256)?;
        exact_positive(self.verified_at_ms)
    }
}

/// Exact accepted replica manifest, bound by the commit attestation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaManifest {
    /// Schema identity.
    pub schema: String,
    /// Complete ordered data and recovery replica entries.
    pub entries: Vec<ReplicaManifestEntry>,
}

impl ReplicaManifest {
    /// Validates ordering, uniqueness, geometry and the presence of R0.
    ///
    /// # Errors
    ///
    /// Returns an error for an incomplete or ambiguous replica manifest.
    pub fn validate(&self) -> Result<(), PackError> {
        require(
            self.schema == REPLICA_MANIFEST_SCHEMA,
            "unsupported replica manifest schema",
        )?;
        let mut data = 0_u64;
        let mut recovery = 0_u64;
        let mut files = HashSet::new();
        let mut names = HashSet::new();
        let mut ciphertexts = HashSet::new();
        for entry in &self.entries {
            entry.validate()?;
            match entry.role {
                ObjectRole::Data => {
                    require(
                        recovery == 0 && ordinal_index(&entry.ordinal, entry.role)? == data,
                        "data replica order mismatch",
                    )?;
                    data += 1;
                }
                ObjectRole::Recovery => {
                    require(
                        ordinal_index(&entry.ordinal, entry.role)? == recovery,
                        "recovery replica order mismatch",
                    )?;
                    recovery += 1;
                }
            }
            require(
                files.insert(entry.provider_file_id.as_str())
                    && names.insert(entry.remote_object_name.as_str())
                    && ciphertexts.insert(entry.cipher_sha256_hex.as_str()),
                "duplicate replica object identity",
            )?;
        }
        require(
            data > 0 && recovery > 0,
            "replica manifest requires data and primary recovery objects",
        )
    }

    /// Computes the canonical replica root.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed evidence or canonical encoding failure.
    pub fn replica_root_sha256(&self) -> Result<String, PackError> {
        self.validate()?;
        canonical_sha256(self)
    }

    /// Returns the primary recovery entry.
    ///
    /// # Errors
    ///
    /// Returns an error when R0 is absent.
    pub fn primary_recovery(&self) -> Result<&ReplicaManifestEntry, PackError> {
        self.entries
            .iter()
            .find(|entry| entry.ordinal == "R0" && entry.role == ObjectRole::Recovery)
            .ok_or_else(|| invalid("missing primary recovery pack R0"))
    }

    /// Binds every data replica entry to the checkpoint's recovered data plan.
    ///
    /// # Errors
    ///
    /// Returns an error for missing, extra, or mismatching data entries.
    pub fn verify_data_plan(&self, plan: &DataObjectPlan) -> Result<(), PackError> {
        self.validate()?;
        plan.validate()?;
        let data = self
            .entries
            .iter()
            .take_while(|entry| entry.role == ObjectRole::Data);
        require(
            data.clone().count() == plan.entries.len(),
            "data plan and replica counts differ",
        )?;
        for (replica, planned) in data.zip(&plan.entries) {
            require(
                replica.ordinal == planned.ordinal
                    && replica.plaintext_sha256_hex == planned.plaintext_sha256_hex
                    && replica.plaintext_bytes == planned.plaintext_bytes
                    && replica.wire_version == planned.wire_version
                    && replica.member_range_digest_hex.as_deref()
                        == Some(planned.member_range.sha256()?.as_str())
                    && replica.frame_manifest_digest_hex == planned.frame_manifest_digest_hex,
                "replica data entry differs from checkpoint plan",
            )?;
        }
        Ok(())
    }

    /// Verifies every data and recovery replica against the complete frozen plan.
    ///
    /// # Errors
    ///
    /// Returns an error for an incomplete or mismatched replica set.
    pub fn verify_full_plan(&self, plan: &[ObjectPlanEntry]) -> Result<(), PackError> {
        let data = DataObjectPlan::from_full_plan(plan)?;
        self.verify_data_plan(&data)?;
        require(
            self.entries.len() == plan.len(),
            "replica and full plan object counts differ",
        )?;
        for (replica, planned) in self.entries.iter().zip(plan) {
            require(
                replica.ordinal == planned.ordinal()
                    && replica.role == planned.role()
                    && replica.plaintext_sha256_hex == planned.plaintext_sha256_hex()
                    && replica.plaintext_bytes == planned.plaintext_bytes()
                    && replica.wire_version == planned.wire_version()
                    && replica.frame_manifest_digest_hex == planned.frame_manifest_digest_hex(),
                "replica entry differs from frozen full plan",
            )?;
        }
        Ok(())
    }
}

/// Counted replica principal and its replica root, encoded as a JSON tuple.
pub type CountedReplica = (String, String, String, String);

/// Computes SHA-256 of the canonical sorted counted-replica tuple array.
///
/// # Errors
///
/// Returns an error for invalid or duplicate principals or digests.
pub fn counted_replica_set_digest(replicas: &[CountedReplica]) -> Result<String, PackError> {
    require(!replicas.is_empty(), "empty counted replica set")?;
    let mut sorted = replicas.to_vec();
    sorted.sort();
    let mut principals = HashSet::new();
    for (sink, account, endpoint, root) in &sorted {
        text(sink, 128)?;
        text(account, 128)?;
        text(endpoint, 128)?;
        digest(root)?;
        require(
            principals.insert((sink, account, endpoint)),
            "duplicate counted replica principal",
        )?;
    }
    canonical_sha256(&sorted)
}

/// The exact committed generation row exported from D1.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommittedGenerationRow {
    /// Dataset ID.
    pub dataset_id: String,
    /// Generation sequence.
    pub generation_seq: u64,
    /// Immutable generation ID.
    pub generation_id: String,
    /// Predecessor generation sequence.
    pub predecessor_generation_seq: u64,
    /// Generation kind.
    pub generation_kind: String,
    /// Archive ID.
    pub archive_id: String,
    /// Exclusive physical root.
    pub physical_root_slug: String,
    /// Frozen activation sequence.
    pub activation_seq: u64,
    /// Exact frozen catalog IDs JSON.
    pub catalog_ids_json: String,
    /// Committed state.
    pub state: String,
    /// Reserved signed checkpoint digest.
    pub reserved_checkpoint_sha256: String,
    /// Frozen inventory root.
    pub namespace_root_sha256: String,
    /// Frozen source membership root.
    pub logical_membership_root_sha256: String,
    /// Complete sorted archive key IDs as canonical JSON.
    pub key_ids_json: String,
    /// Key-set commitment.
    pub key_id_set_digest_hex: String,
    /// Exact commit attestation digest.
    pub commit_attestation_sha256: String,
    /// Exact commit signature.
    pub commit_attestation_sig_b64: String,
    /// Frozen signer identity.
    pub commit_attestation_signer_key_id: String,
    /// Reservation timestamp.
    pub reserved_at_ms: u64,
    /// Attested commit timestamp.
    pub committed_at_ms: u64,
}

/// Exact counted D1 replica proof row, whose object fields identify R0.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaProofRow {
    /// Immutable proof ID.
    pub proof_id: String,
    /// Dataset ID.
    pub dataset_id: String,
    /// Generation sequence.
    pub generation_seq: u64,
    /// Exact sink ID.
    pub sink_id: String,
    /// Exact account principal.
    pub account_id: String,
    /// Exclusive physical root.
    pub physical_root_slug: String,
    /// Exact sink endpoint generation.
    pub endpoint_generation: String,
    /// Ciphertext codec.
    pub codec: String,
    /// Reserved checkpoint digest.
    pub reserved_checkpoint_sha256: String,
    /// Inventory root.
    pub namespace_root_sha256: String,
    /// Source membership root.
    pub logical_membership_root_sha256: String,
    /// Canonical replica manifest root.
    pub replica_root_sha256: String,
    /// Primary recovery key ID.
    pub key_id: String,
    /// Complete archive key IDs as JSON.
    pub key_ids_json: String,
    /// Complete key-set commitment.
    pub key_id_set_digest_hex: String,
    /// Primary recovery ciphertext bytes.
    pub encoded_bytes: u64,
    /// Primary recovery ciphertext SHA-256.
    pub cipher_sha256: String,
    /// Primary recovery provider file ID.
    pub provider_file_id: String,
    /// Primary recovery pinned revision.
    pub provider_version: String,
    /// Live D1 commit-time verification timestamp.
    pub verified_at_ms: u64,
}

/// Immutable Google sink scope carried in clean-machine authority.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RestoreSinkPin {
    /// Sink ID.
    pub sink_id: String,
    /// Exact account ID.
    pub account_id: String,
    /// Exact endpoint generation.
    pub endpoint_generation: String,
    /// Pinned Google drive identity.
    pub drive_id: String,
    /// Pinned Carrack root folder ID.
    pub root_folder_id: String,
    /// Exact opaque filename prefix.
    pub object_prefix: String,
}

/// Complete exported D1 authority necessary for Phase 1 recovery.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RestoreAuthority {
    /// Schema identity.
    pub schema: String,
    /// Exact committed generation row.
    pub generation: CommittedGenerationRow,
    /// Pinned raw Ed25519 verifying key.
    pub ed25519_verify_public_key_b64: String,
    /// Derived checkpoint signer identity.
    pub signer_key_id: String,
    /// Complete sorted key IDs.
    pub key_ids: Vec<String>,
    /// Exact complete key-set digest.
    pub key_id_set_digest: String,
    /// Counted sink and endpoint scope.
    pub sink: RestoreSinkPin,
    /// Base64 carrier of exact canonical replica manifest bytes.
    pub replica_manifest_b64: String,
    /// Base64 carrier of exact canonical commit attestation bytes.
    pub commit_attestation_b64: String,
    /// Exact Ed25519 attestation signature.
    pub commit_attestation_sig_b64: String,
    /// Counted D1 proof row.
    pub proof: ReplicaProofRow,
}

/// Fully checked restore authority and its authenticated canonical documents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRestoreAuthority {
    /// Verified exported authority.
    pub authority: RestoreAuthority,
    /// Verified canonical replica manifest.
    pub replica_manifest: ReplicaManifest,
    /// Verified canonical attestation.
    pub attestation: CommitAttestation,
    /// Independently pinned SHA-256 of the exact authority bytes.
    pub authority_sha256: String,
}

impl RestoreAuthority {
    /// Parses exact independently pinned bytes and verifies every signature,
    /// root, counted principal, proof, primary recovery object and key binding.
    ///
    /// # Errors
    ///
    /// Returns an error for any mismatch or invalid canonical document.
    pub fn parse_and_verify(
        bytes: &[u8],
        expected_sha256: &str,
    ) -> Result<VerifiedRestoreAuthority, PackError> {
        digest(expected_sha256)?;
        require(
            sha256_bytes(bytes) == expected_sha256,
            "restore authority SHA-256 mismatch",
        )?;
        let authority: Self = parse_canonical_json(bytes)?;
        let manifest_bytes = decode_canonical_base64(&authority.replica_manifest_b64)?;
        let replica_manifest: ReplicaManifest = parse_canonical_json(&manifest_bytes)?;
        replica_manifest.validate()?;
        let attestation_bytes = decode_canonical_base64(&authority.commit_attestation_b64)?;
        let attestation: CommitAttestation = parse_canonical_json(&attestation_bytes)?;
        attestation.verify(
            &authority.commit_attestation_sig_b64,
            &authority.ed25519_verify_public_key_b64,
        )?;
        authority.verify_bindings(&replica_manifest, &attestation)?;
        Ok(VerifiedRestoreAuthority {
            authority,
            replica_manifest,
            attestation,
            authority_sha256: expected_sha256.to_owned(),
        })
    }

    fn verify_bindings(
        &self,
        manifest: &ReplicaManifest,
        attestation: &CommitAttestation,
    ) -> Result<(), PackError> {
        let generation = &self.generation;
        let proof = &self.proof;
        let sink = &self.sink;
        require(
            self.schema == RESTORE_AUTHORITY_SCHEMA
                && generation.state == "committed"
                && generation.generation_kind == "standard",
            "invalid restore authority or generation state",
        )?;
        exact_positive(generation.generation_seq)?;
        exact_positive(generation.activation_seq)?;
        exact_positive(generation.reserved_at_ms)?;
        exact_positive(generation.committed_at_ms)?;
        exact_positive(proof.verified_at_ms)?;
        require(
            generation.predecessor_generation_seq == generation.generation_seq - 1
                && generation.committed_at_ms >= generation.reserved_at_ms
                && generation.physical_root_slug
                    == canonical_physical_root_slug(&generation.dataset_id)?,
            "invalid generation binding",
        )?;
        require(
            self.signer_key_id == checkpoint_signer_key_id(&self.ed25519_verify_public_key_b64)?
                && generation.commit_attestation_signer_key_id == self.signer_key_id,
            "restore signer mismatch",
        )?;
        self.verify_keys()?;
        let replica_root = manifest.replica_root_sha256()?;
        let counted = counted_replica_set_digest(&[(
            sink.sink_id.clone(),
            sink.account_id.clone(),
            sink.endpoint_generation.clone(),
            replica_root.clone(),
        )])?;
        require(
            attestation.archive_id == generation.archive_id
                && attestation.generation_seq == generation.generation_seq
                && attestation.reserved_checkpoint_sha256 == generation.reserved_checkpoint_sha256
                && attestation.replica_root_sha256 == replica_root
                && attestation.counted_replica_set_digest == counted
                && attestation.committed_at_ms == generation.committed_at_ms
                && canonical_sha256(attestation)? == generation.commit_attestation_sha256
                && self.commit_attestation_sig_b64 == generation.commit_attestation_sig_b64,
            "commit attestation differs from generation or counted replica set",
        )?;
        text(&sink.drive_id, 128)?;
        text(&sink.root_folder_id, 256)?;
        text(&sink.object_prefix, 128)?;
        for entry in &manifest.entries {
            require(
                self.key_ids.contains(&entry.key_id)
                    && entry.remote_object_name.starts_with(&sink.object_prefix)
                    && entry.verified_at_ms <= attestation.committed_at_ms,
                "replica entry escapes pinned scope or commit time",
            )?;
        }
        self.verify_proof(manifest.primary_recovery()?, &replica_root)
    }

    fn verify_keys(&self) -> Result<(), PackError> {
        let ids: Vec<_> = self.key_ids.iter().map(String::as_str).collect();
        let generation_ids: Vec<String> = serde_json::from_str(&self.generation.key_ids_json)
            .map_err(|_| invalid("invalid generation key IDs"))?;
        let proof_ids: Vec<String> = serde_json::from_str(&self.proof.key_ids_json)
            .map_err(|_| invalid("invalid proof key IDs"))?;
        require(
            key_id_set_digest_from_parts(
                &self.generation.archive_id,
                &self.ed25519_verify_public_key_b64,
                &ids,
            )? == self.key_id_set_digest
                && self.key_ids == generation_ids
                && self.key_ids == proof_ids
                && self.key_id_set_digest == self.generation.key_id_set_digest_hex
                && self.key_id_set_digest == self.proof.key_id_set_digest_hex,
            "restore authority key-set mismatch",
        )
    }

    fn verify_proof(
        &self,
        primary: &ReplicaManifestEntry,
        replica_root: &str,
    ) -> Result<(), PackError> {
        let proof = &self.proof;
        let generation = &self.generation;
        let sink = &self.sink;
        require(
            proof.dataset_id == generation.dataset_id
                && proof.generation_seq == generation.generation_seq
                && proof.physical_root_slug == generation.physical_root_slug
                && proof.sink_id == sink.sink_id
                && proof.account_id == sink.account_id
                && proof.endpoint_generation == sink.endpoint_generation
                && proof.codec == "carrenc1"
                && proof.reserved_checkpoint_sha256 == generation.reserved_checkpoint_sha256
                && proof.namespace_root_sha256 == generation.namespace_root_sha256
                && proof.logical_membership_root_sha256
                    == generation.logical_membership_root_sha256
                && proof.replica_root_sha256 == replica_root
                && proof.key_id == primary.key_id
                && proof.encoded_bytes == primary.encoded_bytes
                && proof.cipher_sha256 == primary.cipher_sha256_hex
                && proof.provider_file_id == primary.provider_file_id
                && proof.provider_version == primary.head_revision_id
                && proof.verified_at_ms >= generation.reserved_at_ms
                && proof.verified_at_ms.abs_diff(generation.committed_at_ms) <= 60_000,
            "counted proof does not bind the primary recovery pack and committed generation",
        )
    }
}

impl VerifiedRestoreAuthority {
    /// Verifies the signed checkpoint recovered from authenticated R0 bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for any signature, digest, generation, or root mismatch.
    pub fn verify_checkpoint(
        &self,
        checkpoint: &SignedPreparedCheckpoint,
    ) -> Result<(), PackError> {
        checkpoint.verify(&self.authority.ed25519_verify_public_key_b64)?;
        let generation = &self.authority.generation;
        let prepared = &checkpoint.checkpoint;
        require(
            checkpoint.reserved_checkpoint_sha256()? == generation.reserved_checkpoint_sha256
                && prepared.archive_id == generation.archive_id
                && prepared.dataset_id == generation.dataset_id
                && prepared.generation_seq == generation.generation_seq
                && prepared.predecessor_checkpoint_sha256
                    == self.attestation.predecessor_checkpoint_sha256
                && prepared.logical_membership_root == generation.logical_membership_root_sha256
                && prepared.namespace_root == generation.namespace_root_sha256
                && prepared.key_ids == self.authority.key_ids
                && prepared.key_id_set_digest == self.authority.key_id_set_digest,
            "recovered checkpoint differs from committed restore authority",
        )
    }
}
