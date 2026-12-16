use super::{
    MAX_MARKER_BYTES, MAX_MARKER_CIPHER_BYTES, SignedHistoricalRepairLink, checked_digest,
    checked_id, is_shadow_prefix, safe_id,
};
use crate::{
    CarrencHeader, KeyringExportBundle, PackError, canonical_physical_root_slug,
    carrenc1_encoded_bytes, decrypt_carrenc1_bytes,
    recovery_v2::{
        CheckpointSigningKey, CommitAttestation, ReplicaManifest, ReplicaManifestEntry,
        RestoreSinkPin, SignedPreparedCheckpoint, ZERO_SHA256, canonical_json_bytes,
        canonical_sha256, checkpoint_signer_key_id, counted_replica_set_digest,
        decode_canonical_base64, exact_positive, invalid, parse_canonical_json, require,
        sha256_bytes, text, verify_checkpoint_signature,
    },
};
use serde::{Deserialize, Serialize};

/// P2-03's exact canonical committed-authority projection (not Phase 1).
pub const COMMITTED_AUTHORITY_SCHEMA: &str = "carrack-v2-shadow-committed-authority/v1";
/// Canonical post-commit signed metadata marker.
pub const COMMIT_MARKER_SCHEMA: &str = "carrack-v2-shadow-commit-marker/v1";

/// Exact reservation identity; sequence alone is never an identity.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReservationRef {
    /// Independent enrollment.
    pub enrollment_id: String,
    /// Immutable reservation identity.
    pub reservation_id: String,
    /// Committed sequence.
    pub generation_seq: u64,
}

/// Exact predecessor reference, including reservation identity.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeadRef {
    /// Prior committed sequence.
    pub generation_seq: u64,
    /// Prior committed reservation, absent only at genesis.
    pub reservation_id: Option<String>,
    /// Prior signed checkpoint digest, zero only at genesis.
    pub checkpoint_sha256: String,
}

impl HeadRef {
    /// First predecessor sentinel.
    #[must_use]
    pub fn genesis() -> Self {
        Self {
            generation_seq: 0,
            reservation_id: None,
            checkpoint_sha256: ZERO_SHA256.into(),
        }
    }
}

/// Byte-compatible projection of P2-03 `CommittedAuthority`. Keep field
/// order and canonical base64 carriers identical: the D1 proof authority
/// digest and drill evidence commit these exact bytes, not a reconstituted
/// legacy restore authority.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommittedAuthority {
    /// Document schema.
    pub schema: String,
    /// Exact committed reservation.
    pub reservation: ReservationRef,
    /// Independent shadow archive.
    pub archive_id: String,
    /// Independent shadow dataset.
    pub dataset_id: String,
    /// Reserved physical slug.
    pub physical_root_slug: String,
    /// Birth policy activation.
    pub activation_seq: u64,
    /// Approved policy digest.
    pub policy_content_digest_hex: String,
    /// Approved destination digest.
    pub approved_destinations_digest_hex: String,
    /// Original raw dataset.
    pub source_dataset_id: String,
    /// Original source archive.
    pub source_archive_id: String,
    /// Original source root slug.
    pub source_root_slug: String,
    /// Original stream.
    pub stream_id: String,
    /// Exact committed predecessor.
    pub predecessor: HeadRef,
    /// Reserved signed checkpoint.
    pub reserved_checkpoint_sha256: String,
    /// Frozen window membership root.
    pub source_manifest_sha256_hex: String,
    /// Immutable source custody pin.
    pub source_pin_sha256_hex: String,
    /// Frozen provider layout.
    pub layout_spec_ref: String,
    /// Frozen encoder.
    pub encoder_revision: String,
    /// Complete frozen plan digest.
    pub frozen_plan_digest_hex: String,
    /// Exact canonical signed prepared checkpoint bytes.
    pub signed_checkpoint_b64: String,
    /// Archive public key (never used instead of the independent pin).
    pub verifying_key_b64: String,
    /// Derived archive signer ID.
    pub signer_key_id: String,
    /// Complete checkpoint key-set commitment.
    pub key_id_set_digest_hex: String,
    /// Exact Google sink pin.
    pub sink: RestoreSinkPin,
    /// Exact counted shadow proof ID.
    pub proof_id: String,
    /// Window inventory root.
    pub namespace_root_sha256: String,
    /// Canonical replica manifest root.
    pub replica_root_sha256_hex: String,
    /// Canonical replica manifest bytes.
    pub replica_manifest_b64: String,
    /// Canonical commit attestation bytes.
    pub commit_attestation_b64: String,
    /// Exact attestation digest.
    pub commit_attestation_sha256_hex: String,
    /// Exact commit signature.
    pub signature_b64: String,
    /// D1 commit time.
    pub committed_at_ms: u64,
}

/// Immutable enrollment identity, independent of the policy activation,
/// layout, destination, and the encoder that produced an individual window.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentScope {
    /// Enrollment identity.
    pub enrollment_id: String,
    /// Shadow archive and dataset identity.
    pub archive_id: String,
    /// Exact shadow physical root.
    pub physical_root_slug: String,
    /// Original raw dataset.
    pub source_dataset_id: String,
    /// Original source archive.
    pub source_archive_id: String,
    /// Original source root slug.
    pub source_root_slug: String,
    /// Original stream.
    pub stream_id: String,
}

impl EnrollmentScope {
    /// Stable enrollment commitment across monotonic activations.
    ///
    /// # Errors
    /// Canonical encoding failure.
    pub fn digest(&self) -> Result<String, PackError> {
        canonical_sha256(&("carrack-v2-shadow-enrollment-scope/v1", self))
    }
}

/// Exact independently approved immutable activation row.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActivationBinding {
    /// Monotonic activation sequence, starting at one.
    pub activation_seq: u64,
    /// Approved policy digest.
    pub policy_content_digest_hex: String,
    /// Approved destination digest.
    pub approved_destinations_digest_hex: String,
    /// Exact provider layout approved for this activation.
    pub layout_spec_ref: String,
    /// Exact approved destination, including account and endpoint generation.
    pub sink: RestoreSinkPin,
}

/// Independently pinned append-only activation history. An anchor commits
/// its prefix through the head's activation, not a mutable latest policy.
/// The independent trust document can include later approved activations.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecoveryHistory {
    /// Stable enrolled identity.
    pub enrollment: EnrollmentScope,
    /// Every activation in order, including activations with no committed window.
    pub activations: Vec<ActivationBinding>,
}

impl RecoveryHistory {
    /// Validate the complete bounded contiguous activation pin set.
    ///
    /// # Errors
    /// Missing, duplicate, nonmonotonic or invalid activation.
    pub fn validate(&self) -> Result<(), PackError> {
        require(
            (1..=super::MAX_CHAIN_GENERATIONS).contains(&self.activations.len()),
            "empty or oversized shadow activation history",
        )?;
        for (index, activation) in self.activations.iter().enumerate() {
            require(
                activation.activation_seq == index as u64 + 1,
                "shadow activation history gap or rollback",
            )?;
            self.scope_for(activation.activation_seq)?;
        }
        Ok(())
    }

    /// Reconstitute the exact per-window scope from independent pins.
    ///
    /// # Errors
    /// Missing, invalid or unpinned activation.
    pub fn scope_for(&self, seq: u64) -> Result<RecoveryScope, PackError> {
        let index = seq
            .checked_sub(1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| invalid("invalid shadow activation sequence"))?;
        let a = self
            .activations
            .get(index)
            .ok_or_else(|| invalid("unpinned shadow activation"))?;
        require(
            a.activation_seq == seq,
            "shadow activation history index mismatch",
        )?;
        let e = &self.enrollment;
        let scope = RecoveryScope {
            enrollment_id: e.enrollment_id.clone(),
            archive_id: e.archive_id.clone(),
            physical_root_slug: e.physical_root_slug.clone(),
            source_dataset_id: e.source_dataset_id.clone(),
            source_archive_id: e.source_archive_id.clone(),
            source_root_slug: e.source_root_slug.clone(),
            stream_id: e.stream_id.clone(),
            layout_spec_ref: a.layout_spec_ref.clone(),
            activation_seq: a.activation_seq,
            policy_content_digest_hex: a.policy_content_digest_hex.clone(),
            approved_destinations_digest_hex: a.approved_destinations_digest_hex.clone(),
            sink: a.sink.clone(),
        };
        scope.validate()?;
        Ok(scope)
    }

    /// Exact canonical history prefix through a committed activation.
    /// Later approved activations cannot rewrite an earlier anchor digest.
    ///
    /// # Errors
    /// Invalid or missing activation history prefix.
    pub fn digest_through(&self, seq: u64) -> Result<String, PackError> {
        self.validate()?;
        self.scope_for(seq)?;
        let count = usize::try_from(seq).map_err(|_| invalid("activation prefix overflow"))?;
        canonical_sha256(&(
            "carrack-v2-shadow-activation-history/v1",
            &self.enrollment,
            &self.activations[..count],
        ))
    }
}

/// Exact flat activation scope projection, derived from immutable enrollment
/// and the pinned activation row. The signed checkpoint and authority, not
/// scope, bind the encoder that produced each committed window.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecoveryScope {
    /// Enrollment identity.
    pub enrollment_id: String,
    /// Shadow archive and dataset identity.
    pub archive_id: String,
    /// Exact shadow physical root.
    pub physical_root_slug: String,
    /// Bound policy activation.
    pub activation_seq: u64,
    /// Bound policy digest.
    pub policy_content_digest_hex: String,
    /// Bound destination digest.
    pub approved_destinations_digest_hex: String,
    /// Original raw dataset.
    pub source_dataset_id: String,
    /// Original source archive.
    pub source_archive_id: String,
    /// Original source root slug.
    pub source_root_slug: String,
    /// Original stream.
    pub stream_id: String,
    /// Provider layout reference.
    pub layout_spec_ref: String,
    /// Exact enrolled Google destination.
    pub sink: RestoreSinkPin,
}

impl RecoveryScope {
    /// Immutable portion of the per-window scope.
    #[must_use]
    pub fn enrollment(&self) -> EnrollmentScope {
        EnrollmentScope {
            enrollment_id: self.enrollment_id.clone(),
            archive_id: self.archive_id.clone(),
            physical_root_slug: self.physical_root_slug.clone(),
            source_dataset_id: self.source_dataset_id.clone(),
            source_archive_id: self.source_archive_id.clone(),
            source_root_slug: self.source_root_slug.clone(),
            stream_id: self.stream_id.clone(),
        }
    }

    /// Exact per-activation portion of the per-window scope.
    #[must_use]
    pub fn activation(&self) -> ActivationBinding {
        ActivationBinding {
            activation_seq: self.activation_seq,
            policy_content_digest_hex: self.policy_content_digest_hex.clone(),
            approved_destinations_digest_hex: self.approved_destinations_digest_hex.clone(),
            layout_spec_ref: self.layout_spec_ref.clone(),
            sink: self.sink.clone(),
        }
    }

    /// Validate the independent shadow scope.
    ///
    /// # Errors
    /// Invalid identity, scope, or overlapping legacy namespace.
    pub fn validate(&self) -> Result<(), PackError> {
        for id in [
            &self.enrollment_id,
            &self.archive_id,
            &self.source_dataset_id,
            &self.stream_id,
            &self.sink.sink_id,
            &self.sink.account_id,
            &self.sink.endpoint_generation,
            &self.sink.drive_id,
        ] {
            checked_id(id, 128)?;
        }
        text(&self.source_archive_id, 128)?;
        text(&self.source_root_slug, 256)?;
        // Match the compiled ShadowPolicy layout reference contract.
        require(
            !self.layout_spec_ref.trim().is_empty()
                && self.layout_spec_ref.len() <= 128
                && self
                    .layout_spec_ref
                    .bytes()
                    .all(|b| (0x20..=0x7e).contains(&b)),
            "invalid shadow activation layout reference",
        )?;
        exact_positive(self.activation_seq)?;
        checked_digest(&self.policy_content_digest_hex)?;
        checked_digest(&self.approved_destinations_digest_hex)?;
        require(
            self.archive_id != self.source_archive_id
                && self.archive_id != self.source_dataset_id
                && self.archive_id != "canary-v2-google-001"
                && self.physical_root_slug == canonical_physical_root_slug(&self.archive_id)?
                && self.source_root_slug != self.physical_root_slug
                && safe_id(&self.sink.root_folder_id, 256)
                && !matches!(
                    self.sink.root_folder_id.to_ascii_lowercase().as_str(),
                    "root" | "my-drive" | "mydrive" | "my_drive"
                )
                && self.sink.sink_id != "gdrive-canary"
                && is_shadow_prefix(&self.sink.object_prefix),
            "invalid independent shadow archive/root/prefix",
        )
    }

    /// Domain-separated complete scope commitment.
    ///
    /// # Errors
    /// Invalid scope or serialization.
    pub fn digest(&self) -> Result<String, PackError> {
        self.validate()?;
        canonical_sha256(&("carrack-v2-shadow-recovery-scope/v1", self))
    }

    /// Membership of an exact direct-parent remote object in this scope.
    #[must_use]
    pub fn contains(&self, drive: &str, parent: &str, name: &str) -> bool {
        drive == self.sink.drive_id
            && parent == self.sink.root_folder_id
            && name.starts_with(&self.sink.object_prefix)
            && name.len() > self.sink.object_prefix.len()
            && safe_id(name, 512)
    }
}

/// Validated signed checkpoint and attestation, and exactly committed manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDocuments {
    /// Canonical signed prepared checkpoint.
    pub checkpoint: SignedPreparedCheckpoint,
    /// Canonical replica manifest.
    pub manifest: ReplicaManifest,
    /// Canonical signed commit attestation payload.
    pub attestation: CommitAttestation,
}

/// Match the frozen V4 encoder grammar in Hawk's `v2_generation` without
/// depending on the current linked zstd or on native-only codec support.
fn valid_shadow_encoder_revision(revision: &str) -> bool {
    let mut fields = revision.split('/');
    matches!(
        (fields.next(), fields.next(), fields.next(), fields.next(), fields.next(), fields.next()),
        (Some("zstd"), Some(version), Some("level-3"), Some(window), Some("member-codes-v1"), None)
            if revision.len() <= 256
                && version.split('.').count() == 3
                && version.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                && window.strip_prefix("window-log-").is_some_and(|log| log.parse::<u8>().is_ok_and(|value| value > 0 && value.to_string() == log))
    )
}

impl CommittedAuthority {
    /// Construct the scope carried inside the marker. Readers must compare it
    /// to independent enrollment custody before using it as authority.
    #[must_use]
    pub fn scope(&self) -> RecoveryScope {
        RecoveryScope {
            enrollment_id: self.reservation.enrollment_id.clone(),
            archive_id: self.archive_id.clone(),
            physical_root_slug: self.physical_root_slug.clone(),
            activation_seq: self.activation_seq,
            policy_content_digest_hex: self.policy_content_digest_hex.clone(),
            approved_destinations_digest_hex: self.approved_destinations_digest_hex.clone(),
            source_dataset_id: self.source_dataset_id.clone(),
            source_archive_id: self.source_archive_id.clone(),
            source_root_slug: self.source_root_slug.clone(),
            stream_id: self.stream_id.clone(),
            layout_spec_ref: self.layout_spec_ref.clone(),
            sink: self.sink.clone(),
        }
    }

    /// Current exact committed identity.
    #[must_use]
    pub fn head(&self) -> HeadRef {
        HeadRef {
            generation_seq: self.reservation.generation_seq,
            reservation_id: Some(self.reservation.reservation_id.clone()),
            checkpoint_sha256: self.reserved_checkpoint_sha256.clone(),
        }
    }

    /// Verify the exact canonical P2-03 graph under separate scope and
    /// signer pins. The outer signed marker additionally authenticates
    /// fields (reservation, source pin, scope, proof) not in the legacy
    /// commit attestation.
    ///
    /// # Errors
    /// Scope, key, commit, geometry, or document mismatch.
    pub fn verify(
        &self,
        scope: &RecoveryScope,
        verifying_key: &str,
    ) -> Result<VerifiedDocuments, PackError> {
        scope.validate()?;
        checked_id(&self.reservation.reservation_id, 128)?;
        checked_id(&self.proof_id, 128)?;
        exact_positive(self.reservation.generation_seq)?;
        exact_positive(self.committed_at_ms)?;
        require(
            valid_shadow_encoder_revision(&self.encoder_revision),
            "invalid frozen shadow V4 encoder revision",
        )?;
        for root in [
            &self.reserved_checkpoint_sha256,
            &self.source_manifest_sha256_hex,
            &self.source_pin_sha256_hex,
            &self.frozen_plan_digest_hex,
            &self.key_id_set_digest_hex,
            &self.namespace_root_sha256,
            &self.replica_root_sha256_hex,
            &self.commit_attestation_sha256_hex,
            &self.predecessor.checkpoint_sha256,
        ] {
            checked_digest(root)?;
        }
        require(
            self.schema == COMMITTED_AUTHORITY_SCHEMA
                && self.scope() == *scope
                && self.dataset_id == self.archive_id
                && self.verifying_key_b64 == verifying_key
                && self.signer_key_id == checkpoint_signer_key_id(verifying_key)?
                && self.predecessor.generation_seq == self.reservation.generation_seq - 1
                && if self.predecessor.generation_seq == 0 {
                    self.predecessor == HeadRef::genesis()
                } else {
                    self.predecessor
                        .reservation_id
                        .as_deref()
                        .is_some_and(|id| safe_id(id, 128) && id != self.reservation.reservation_id)
                        && self.predecessor.checkpoint_sha256 != ZERO_SHA256
                },
            "shadow committed scope, signer or predecessor mismatch",
        )?;
        self.verify_documents(verifying_key)
    }

    fn verify_documents(&self, verifying_key: &str) -> Result<VerifiedDocuments, PackError> {
        let checkpoint: SignedPreparedCheckpoint =
            parse_canonical_json(&decode_canonical_base64(&self.signed_checkpoint_b64)?)?;
        let manifest: ReplicaManifest =
            parse_canonical_json(&decode_canonical_base64(&self.replica_manifest_b64)?)?;
        let attestation: CommitAttestation =
            parse_canonical_json(&decode_canonical_base64(&self.commit_attestation_b64)?)?;
        checkpoint.verify(verifying_key)?;
        attestation.verify(&self.signature_b64, verifying_key)?;
        let replica_root = manifest.replica_root_sha256()?;
        let counted = counted_replica_set_digest(&[(
            self.sink.sink_id.clone(),
            self.sink.account_id.clone(),
            self.sink.endpoint_generation.clone(),
            replica_root.clone(),
        )])?;
        let cp = &checkpoint.checkpoint;
        require(
            checkpoint.reserved_checkpoint_sha256()? == self.reserved_checkpoint_sha256
                && cp.archive_id == self.archive_id
                && cp.dataset_id == self.dataset_id
                && cp.generation_seq == self.reservation.generation_seq
                && cp.predecessor_checkpoint_sha256 == self.predecessor.checkpoint_sha256
                && cp.logical_membership_root == self.source_manifest_sha256_hex
                && cp.namespace_root == self.namespace_root_sha256
                && cp.key_id_set_digest == self.key_id_set_digest_hex
                && cp.key_ids.len() <= 256
                && cp.encoder_revision == self.encoder_revision
                && self.replica_root_sha256_hex == replica_root
                && attestation.archive_id == self.archive_id
                && attestation.generation_seq == self.reservation.generation_seq
                && attestation.predecessor_checkpoint_sha256 == self.predecessor.checkpoint_sha256
                && attestation.reserved_checkpoint_sha256 == self.reserved_checkpoint_sha256
                && attestation.replica_root_sha256 == replica_root
                && attestation.counted_replica_set_digest == counted
                && canonical_sha256(&attestation)? == self.commit_attestation_sha256_hex
                && attestation.committed_at_ms == self.committed_at_ms,
            "shadow checkpoint or signed commit binding mismatch",
        )?;
        require(
            manifest.entries.len() <= 24,
            "shadow generation exceeds fixed ordinal limit",
        )?;
        let mut total = 0_u64;
        for entry in &manifest.entries {
            total = total
                .checked_add(entry.plaintext_bytes)
                .ok_or_else(|| invalid("shadow generation byte overflow"))?;
            require(
                entry.encoded_bytes <= 1024 * 1024 * 1024
                    && cp.key_ids.contains(&entry.key_id)
                    && entry.verified_at_ms <= self.committed_at_ms
                    && entry
                        .remote_object_name
                        .starts_with(&self.sink.object_prefix)
                    && std::path::Path::new(&entry.remote_object_name)
                        .extension()
                        .is_some_and(|ext| ext == "enc")
                    && !entry.remote_object_name.ends_with(".committed.enc")
                    && !entry.remote_object_name.ends_with(".prepared.enc")
                    && safe_id(&entry.remote_object_name, 256)
                    && safe_id(&entry.provider_file_id, 256)
                    && safe_id(&entry.head_revision_id, 128),
                "shadow replica entry exceeds committed scope or geometry",
            )?;
        }
        require(
            total <= 2 * 1024 * 1024 * 1024,
            "shadow generation exceeds stored byte limit",
        )?;
        Ok(VerifiedDocuments {
            checkpoint,
            manifest,
            attestation,
        })
    }
}

/// The exact signed marker payload. The entire accepted authority is
/// included; marker bytes are outside the manifest they authenticate.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommitMarker {
    /// Marker schema, not a legacy commit attestation.
    pub schema: String,
    /// Independently scoped activation digest.
    pub scope_sha256_hex: String,
    /// Frozen metadata sealing key (part of the committed key set).
    pub marker_key_id: String,
    /// Exact accepted commit authority.
    pub authority: CommittedAuthority,
    /// Independent historical link for a committed repair successor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<SignedHistoricalRepairLink>,
}

impl CommitMarker {
    /// Validate all bindings before assigning a finite marker-sign task.
    ///
    /// # Errors
    /// Invalid schema, scope, repair, marker key or embedded documents.
    pub fn verify(&self, scope: &RecoveryScope, key: &str) -> Result<VerifiedDocuments, PackError> {
        require(
            self.schema == COMMIT_MARKER_SCHEMA && self.scope_sha256_hex == scope.digest()?,
            "shadow marker schema/scope mismatch",
        )?;
        let docs = self.authority.verify(scope, key)?;
        if let Some(repair) = &self.repair {
            repair.verify_successor(scope, key, &self.authority.head())?;
        }
        require(
            docs.checkpoint
                .checkpoint
                .key_ids
                .contains(&self.marker_key_id),
            "marker sealing key is not in committed escrow set",
        )?;
        Ok(docs)
    }
}

/// Complete canonical signed metadata marker, before CARRENC1 encryption.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedCommitMarker {
    /// Payload signed by the independent archive signer.
    pub marker: CommitMarker,
    /// Padded canonical Ed25519 signature over the payload.
    pub signature_b64: String,
}

impl SignedCommitMarker {
    /// Sign a validated finite post-commit marker intent.
    ///
    /// # Errors
    /// Invalid marker graph or size.
    pub fn sign(
        marker: CommitMarker,
        scope: &RecoveryScope,
        signer: &CheckpointSigningKey,
    ) -> Result<Self, PackError> {
        marker.verify(scope, &signer.verifying_key_b64())?;
        let signature_b64 = signer.signature(&canonical_json_bytes(&marker)?);
        let envelope = Self {
            marker,
            signature_b64,
        };
        envelope.canonical_bytes()?;
        Ok(envelope)
    }

    /// Canonical plaintext with the finite metadata ceiling.
    ///
    /// # Errors
    /// Oversized marker or encoding failure.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PackError> {
        let bytes = canonical_json_bytes(self)?;
        require(
            bytes.len() as u64 <= MAX_MARKER_BYTES,
            "shadow marker exceeds 2 MiB",
        )?;
        Ok(bytes)
    }

    /// Verify an exact signed marker (never classify by filename).
    ///
    /// # Errors
    /// Invalid canonical bytes, graph or signature.
    pub fn verify(&self, scope: &RecoveryScope, key: &str) -> Result<VerifiedDocuments, PackError> {
        self.canonical_bytes()?;
        verify_checkpoint_signature(
            &canonical_json_bytes(&self.marker)?,
            &self.signature_b64,
            key,
        )?;
        self.marker.verify(scope, key)
    }

    /// Read and authenticate the bounded complete CARRENC1 marker. The
    /// caller must also verify its exact remote revision, size and digest.
    ///
    /// # Errors
    /// Malformed envelope, missing key, wrong scope, signature or canonical bytes.
    pub fn decrypt(
        ciphertext: &[u8],
        keys: &KeyringExportBundle,
        scope: &RecoveryScope,
        key: &str,
    ) -> Result<Self, PackError> {
        keys.validate_for_archive(&scope.archive_id, key)?;
        let signed = Self::decode_envelope(ciphertext, keys)?;
        signed.verify(scope, key)?;
        Ok(signed)
    }

    /// Decrypt using the independent archive keyring, then select ONLY the
    /// corresponding independently pinned activation (never trust a scope
    /// supplied by the remote marker itself).
    ///
    /// # Errors
    /// Invalid ciphertext, signature, scope or unknown activation.
    pub fn decrypt_for_history(
        ciphertext: &[u8],
        keys: &KeyringExportBundle,
        history: &RecoveryHistory,
        key: &str,
    ) -> Result<Self, PackError> {
        keys.validate_for_archive(&history.enrollment.archive_id, key)?;
        let signed = Self::decode_envelope(ciphertext, keys)?;
        let scope = history.scope_for(signed.marker.authority.activation_seq)?;
        signed.verify(&scope, key)?;
        Ok(signed)
    }

    fn decode_envelope(ciphertext: &[u8], keys: &KeyringExportBundle) -> Result<Self, PackError> {
        require(
            ciphertext.len() as u64 <= MAX_MARKER_CIPHER_BYTES,
            "oversized shadow marker ciphertext",
        )?;
        let header = CarrencHeader::decode(
            ciphertext
                .get(..64)
                .ok_or_else(|| invalid("short marker header"))?
                .try_into()
                .map_err(|_| invalid("invalid marker header"))?,
        )?;
        require(
            (1..=MAX_MARKER_BYTES).contains(&header.plaintext_total_bytes)
                && header.encoded_bytes()? == ciphertext.len() as u64,
            "shadow marker ciphertext geometry mismatch",
        )?;
        let key_id = header.key_id_hex();
        let (_, plaintext) =
            decrypt_carrenc1_bytes(&keys.resolve_master_key(&key_id)?, ciphertext)?;
        let signed: Self = parse_canonical_json(&plaintext)?;
        require(
            signed.marker.marker_key_id == key_id,
            "shadow marker key mismatch",
        )?;
        Ok(signed)
    }
}

/// Exact provider revision/byte identity. Its scope is the direct parent
/// and drive, never a filename lookup or mutable provider head pointer.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct ObjectLocator {
    /// Provider drive identity.
    pub drive_id: String,
    /// Immediate parent folder.
    pub parent_id: String,
    /// Exact provider file ID.
    pub provider_file_id: String,
    /// Exact immutable provider revision.
    pub head_revision_id: String,
    /// Exact remote name, for scope checks only.
    pub object_name: String,
    /// Expected encoded bytes.
    pub encoded_bytes: u64,
    /// Expected ciphertext digest.
    pub cipher_sha256_hex: String,
}

impl ObjectLocator {
    /// Create the exact locator of a D/R manifest entry.
    #[must_use]
    pub fn from_entry(entry: &ReplicaManifestEntry, sink: &RestoreSinkPin) -> Self {
        Self {
            drive_id: sink.drive_id.clone(),
            parent_id: sink.root_folder_id.clone(),
            provider_file_id: entry.provider_file_id.clone(),
            head_revision_id: entry.head_revision_id.clone(),
            object_name: entry.remote_object_name.clone(),
            encoded_bytes: entry.encoded_bytes,
            cipher_sha256_hex: entry.cipher_sha256_hex.clone(),
        }
    }

    /// Validate exact scoped identity without consulting remote names as authority.
    ///
    /// # Errors
    /// Invalid fields or scope.
    pub fn validate(&self, scope: &RecoveryScope) -> Result<(), PackError> {
        require(
            scope.contains(&self.drive_id, &self.parent_id, &self.object_name),
            "shadow locator outside pinned root/prefix",
        )?;
        checked_id(&self.provider_file_id, 512)?;
        checked_id(&self.head_revision_id, 512)?;
        exact_positive(self.encoded_bytes)?;
        checked_digest(&self.cipher_sha256_hex)
    }
}

/// Exact verified create-only marker identity and immutable signed bytes hash.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MarkerCommitment {
    /// Non-reusable copy attempt.
    pub attempt_id: String,
    /// SHA-256 of complete canonical signed plaintext.
    pub marker_sha256_hex: String,
    /// Exact verified remote revision and ciphertext.
    pub locator: ObjectLocator,
}

impl MarkerCommitment {
    /// Exact attempt-qualified name; this validates placement, not identity
    /// or ordering of the signed commit.
    #[must_use]
    pub fn expected_name(scope: &RecoveryScope, head: &HeadRef, attempt_id: &str) -> String {
        format!(
            "{}gen-{}-{}-att-{attempt_id}.committed.enc",
            scope.sink.object_prefix, head.generation_seq, head.checkpoint_sha256,
        )
    }

    /// Match the independently verified remote locator to the exact signed marker.
    ///
    /// # Errors
    /// Invalid attempt, locator, name, digest or CARRENC1 geometry.
    pub fn verify(
        &self,
        signed: &SignedCommitMarker,
        scope: &RecoveryScope,
    ) -> Result<(), PackError> {
        self.locator.validate(scope)?;
        checked_id(&self.attempt_id, 128)?;
        checked_digest(&self.marker_sha256_hex)?;
        let bytes = signed.canonical_bytes()?;
        require(
            self.marker_sha256_hex == sha256_bytes(&bytes)
                && self.locator.encoded_bytes == carrenc1_encoded_bytes(bytes.len() as u64)?
                && self.locator.object_name
                    == Self::expected_name(
                        scope,
                        &signed.marker.authority.head(),
                        &self.attempt_id,
                    ),
            "shadow marker commitment differs from immutable signed bytes/name",
        )
    }
}
