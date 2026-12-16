use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::{
    ANCHOR_FRESHNESS_MS, EnrollmentScope, HeadRef, MAX_CHAIN_GENERATIONS, MarkerCommitment,
    ObjectLocator, RecoveryHistory, RecoveryScope, RepairedChainBinding, ResolvedWindows,
    SignedCommitMarker, VerifiedDocuments, WindowIdentity, checked_digest, checked_id,
    resolve_windows, safe_id,
};
use crate::{
    KeyringExportBundle, PackError, encrypt_carrenc1_bytes,
    recovery_v2::{
        CheckpointSigningKey, ZERO_SHA256, canonical_json_bytes, canonical_sha256,
        checkpoint_signer_key_id, exact_positive, invalid, key_id, require, sha256_bytes, text,
        verify_checkpoint_signature,
    },
};

/// Canonical signed independently anchored shadow head schema.
pub const HEAD_ANCHOR_SCHEMA: &str = "carrack-v2-shadow-head-anchor/v1";
/// Independently signed durable append receipt schema.
pub const CUSTODY_RECEIPT_SCHEMA: &str = "carrack-v2-shadow-anchor-custody-receipt/v1";

/// Exact signed marker bytes retained outside Google together with their
/// independently verified immutable remote locator.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetainedMarker {
    /// Complete signed canonical marker (even if its remote revision is lost).
    pub signed: SignedCommitMarker,
    /// Exact verified ciphertext and signed plaintext digest.
    pub commitment: MarkerCommitment,
}

/// Digest of the complete ordered signed marker metadata, including exact
/// remote locators. Each commitment includes the SHA-256 of the *complete*
/// signed canonical marker, not just its attestation or manifest root. This
/// projection permits Control to commit bounded pages without gathering
/// full marker plaintexts in D1 or the anchor signing task.
///
/// # Errors
/// Invalid count, duplicate marker or commitment, or encoding failure.
pub fn retained_metadata_digest(commitments: &[MarkerCommitment]) -> Result<String, PackError> {
    require(
        (1..=MAX_CHAIN_GENERATIONS).contains(&commitments.len()),
        "invalid shadow retained metadata count",
    )?;
    let mut locators = HashSet::new();
    let mut markers = HashSet::new();
    for commitment in commitments {
        checked_digest(&commitment.marker_sha256_hex)?;
        require(
            locators.insert(&commitment.locator.provider_file_id)
                && markers.insert(&commitment.marker_sha256_hex),
            "duplicate retained marker",
        )?;
    }
    canonical_sha256(&("carrack-v2-shadow-retained-metadata/v1", commitments))
}

/// A verified chain member whose exact committed authority and manifest
/// have been authenticated under the independent archive key.
#[derive(Clone, Debug)]
pub struct VerifiedWindow {
    retained: RetainedMarker,
    documents: VerifiedDocuments,
    authority_digest_hex: String,
}

impl VerifiedWindow {
    /// Verify a single marker and its independently obtained remote binding.
    ///
    /// # Errors
    /// Invalid signature, graph, locator, or scope.
    pub fn verify(
        retained: RetainedMarker,
        scope: &RecoveryScope,
        key: &str,
    ) -> Result<Self, PackError> {
        let documents = retained.signed.verify(scope, key)?;
        retained.commitment.verify(&retained.signed, scope)?;
        require(
            documents.manifest.entries.iter().all(|e| {
                e.provider_file_id != retained.commitment.locator.provider_file_id
                    && e.remote_object_name != retained.commitment.locator.object_name
            }),
            "marker cannot be part of the manifest it authenticates",
        )?;
        let authority_digest_hex = canonical_sha256(&retained.signed.marker.authority)?;
        Ok(Self {
            retained,
            documents,
            authority_digest_hex,
        })
    }

    /// Authenticated marker and locator.
    #[must_use]
    pub const fn retained(&self) -> &RetainedMarker {
        &self.retained
    }

    /// Authenticated checkpoint, manifest and signed attestation payload.
    #[must_use]
    pub const fn documents(&self) -> &VerifiedDocuments {
        &self.documents
    }

    /// Exact stable P2-03 authority digest.
    #[must_use]
    pub fn authority_digest_hex(&self) -> &str {
        &self.authority_digest_hex
    }

    /// Exact D/R and marker revisions; no maximum-sequence filtering.
    pub fn protected_locators(&self) -> impl Iterator<Item = ObjectLocator> + '_ {
        let sink = &self.retained.signed.marker.authority.sink;
        std::iter::once(self.retained.commitment.locator.clone()).chain(
            self.documents
                .manifest
                .entries
                .iter()
                .map(|e| ObjectLocator::from_entry(e, sink)),
        )
    }
}

/// A complete authenticated commit chain, ordered from genesis. Independent
/// custody additionally pins which verified chain is current.
#[derive(Clone, Debug)]
pub struct VerifiedMetadata {
    history: RecoveryHistory,
    verifying_key: String,
    windows: Vec<VerifiedWindow>,
    digest: String,
    resolved: ResolvedWindows,
}

impl VerifiedMetadata {
    /// Verify every signed marker, source/activation scope, predecessor,
    /// supersession and unique commit/physical identity.
    ///
    /// # Errors
    /// Any invalid/missing chain evidence.
    pub fn verify(
        retained: Vec<RetainedMarker>,
        history: &RecoveryHistory,
        key: &str,
    ) -> Result<Self, PackError> {
        require(
            (1..=MAX_CHAIN_GENERATIONS).contains(&retained.len()),
            "empty or oversized shadow chain",
        )?;
        history.validate()?;
        let mut windows = Vec::with_capacity(retained.len());
        let mut previous = HeadRef::genesis();
        let mut previous_commit_time = 0;
        let mut previous_activation = 0;
        let mut proofs = HashSet::new();
        let mut file_ids = HashSet::new();
        let mut names = HashSet::new();
        let mut commitments = Vec::with_capacity(retained.len());
        for marker in retained {
            let scope = history.scope_for(marker.signed.marker.authority.activation_seq)?;
            let window = VerifiedWindow::verify(marker, &scope, key)?;
            let a = &window.retained.signed.marker.authority;
            require(
                a.predecessor == previous
                    && a.activation_seq >= previous_activation
                    && a.committed_at_ms >= previous_commit_time
                    && proofs.insert(a.proof_id.clone()),
                "shadow gap, fork, repeated proof or commit-time rollback",
            )?;
            for locator in window.protected_locators() {
                require(
                    file_ids.insert(locator.provider_file_id)
                        && names.insert((locator.drive_id, locator.parent_id, locator.object_name)),
                    "shadow chain reuses a physical object identity",
                )?;
            }
            previous = a.head();
            previous_commit_time = a.committed_at_ms;
            previous_activation = a.activation_seq;
            commitments.push(window.retained.commitment.clone());
            windows.push(window);
        }
        let resolved = Self::resolve(&windows)?;
        Ok(Self {
            history: history.clone(),
            verifying_key: key.to_owned(),
            windows,
            digest: retained_metadata_digest(&commitments)?,
            resolved,
        })
    }

    fn resolve(windows: &[VerifiedWindow]) -> Result<ResolvedWindows, PackError> {
        resolve_windows(windows.iter().map(|window| {
            let marker = &window.retained.signed.marker;
            (
                WindowIdentity::from(&marker.authority),
                marker.repair.as_ref(),
            )
        }))
    }

    /// Signed repair and active-window commitments for the complete chain.
    #[must_use]
    pub fn repaired_chain(&self) -> Option<&RepairedChainBinding> {
        self.resolved.repaired_chain.as_ref()
    }

    /// Select the latest replacement for each logical window as of the
    /// specified commit, in original logical window order.
    ///
    /// # Errors
    /// Missing selected history or invalid prefix.
    pub fn active_window_indices(&self, through: u64) -> Result<Vec<usize>, PackError> {
        let prefix = self.prefix(through)?;
        if prefix.len() == self.windows.len() {
            return Ok(self.resolved.active_indices.clone());
        }
        Ok(Self::resolve(prefix)?.active_indices)
    }

    /// Immediate successor of a superseded commit within this snapshot.
    #[must_use]
    pub fn superseding_window(&self, generation_seq: u64) -> Option<&VerifiedWindow> {
        let index = usize::try_from(generation_seq.checked_sub(1)?).ok()?;
        let successor = (*self.resolved.successors.get(index)?)?;
        self.windows.get(successor)
    }

    /// Exact enrolled scope.
    #[must_use]
    pub const fn scope(&self) -> &EnrollmentScope {
        &self.history.enrollment
    }

    /// Independently pinned complete activation history.
    #[must_use]
    pub const fn history(&self) -> &RecoveryHistory {
        &self.history
    }

    /// Independent archive key used for every verification.
    #[must_use]
    pub fn verifying_key(&self) -> &str {
        &self.verifying_key
    }

    /// Full authenticated ordered windows.
    #[must_use]
    pub fn windows(&self) -> &[VerifiedWindow] {
        &self.windows
    }

    /// Exact retained signed-metadata digest.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Check the metadata commitment at an earlier nonempty prefix.
    ///
    /// # Errors
    /// Prefix outside the complete chain or encoding failure.
    pub fn prefix_digest(&self, generations: u64) -> Result<String, PackError> {
        let windows = self.prefix(generations)?;
        retained_metadata_digest(
            &windows
                .iter()
                .map(|w| w.retained.commitment.clone())
                .collect::<Vec<_>>(),
        )
    }

    fn prefix(&self, generations: u64) -> Result<&[VerifiedWindow], PackError> {
        let count = usize::try_from(generations).map_err(|_| invalid("shadow prefix too large"))?;
        self.windows
            .get(..count)
            .filter(|prefix| !prefix.is_empty())
            .ok_or_else(|| invalid("shadow prefix missing"))
    }
}

/// Canonical head anchor payload. Signed only after an exact verified
/// post-commit marker exists; the anchor is never a mutable Google object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeadAnchor {
    /// Anchor schema.
    pub schema: String,
    /// Exact enrollment.
    pub enrollment_id: String,
    /// Exact archive identity.
    pub archive_id: String,
    /// Immutable enrolled identity digest, independent of activation layout
    /// and window encoder. Layouts are committed by the history prefix;
    /// encoders are committed by the retained signed marker/checkpoint roots.
    pub scope_sha256_hex: String,
    /// Bound policy activation.
    pub activation_seq: u64,
    /// Bound policy digest.
    pub policy_content_digest_hex: String,
    /// Exact immutable activation history prefix through this head.
    pub activation_history_sha256_hex: String,
    /// Monotonic append revision (refreshes advance this, not generation sequence).
    pub anchor_revision: u64,
    /// Exact previous complete signed anchor digest (zero at genesis).
    pub previous_anchor_sha256_hex: String,
    /// Exact committed head.
    pub head: HeadRef,
    /// Exact accepted commit attestation.
    pub commit_attestation_sha256_hex: String,
    /// Exact verified create-only marker.
    pub marker: MarkerCommitment,
    /// Marker verification observation identity.
    pub marker_verification_id: String,
    /// CARRENC1 key used for the marker.
    pub marker_key_id: String,
    /// Complete frozen generation key set.
    pub key_id_set_digest_hex: String,
    /// Independently pinned archive signer identity.
    pub signer_key_id: String,
    /// Time the exact remote marker revision was verified.
    pub marker_verified_at_ms: u64,
    /// Anchor issue time; not a mutable freshness timestamp.
    pub issued_at_ms: u64,
    /// Complete ordered retained signed marker/link metadata digest.
    pub retained_metadata_sha256_hex: String,
    /// Additional signed commitments if any member is a repair successor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repaired_chain: Option<RepairedChainBinding>,
}

impl HeadAnchor {
    /// Check the bounded anchor intent against the independent scope/key.
    ///
    /// # Errors
    /// Invalid anchor fields, signer, scope or time.
    pub fn validate(&self, history: &RecoveryHistory, key: &str) -> Result<(), PackError> {
        let scope = history.scope_for(self.activation_seq)?;
        if let Some(repair) = &self.repaired_chain {
            checked_digest(&repair.signed_links_sha256_hex)?;
            checked_digest(&repair.active_window_set_sha256_hex)?;
            require(
                self.head.generation_seq > 1,
                "genesis cannot contain a repair",
            )?;
        }
        let reservation = self
            .head
            .reservation_id
            .as_deref()
            .ok_or_else(|| invalid("anchor has no committed reservation"))?;
        checked_id(reservation, 128)?;
        checked_id(&self.marker_verification_id, 128)?;
        checked_id(&self.marker.attempt_id, 128)?;
        exact_positive(self.anchor_revision)?;
        exact_positive(self.head.generation_seq)?;
        exact_positive(self.marker_verified_at_ms)?;
        exact_positive(self.issued_at_ms)?;
        key_id(&self.marker_key_id)?;
        for root in [
            &self.previous_anchor_sha256_hex,
            &self.head.checkpoint_sha256,
            &self.commit_attestation_sha256_hex,
            &self.key_id_set_digest_hex,
            &self.retained_metadata_sha256_hex,
            &self.marker.marker_sha256_hex,
        ] {
            checked_digest(root)?;
        }
        self.marker.locator.validate(&scope)?;
        require(
            self.schema == HEAD_ANCHOR_SCHEMA
                && self.enrollment_id == scope.enrollment_id
                && self.archive_id == scope.archive_id
                && self.scope_sha256_hex == history.enrollment.digest()?
                && self.activation_history_sha256_hex
                    == history.digest_through(self.activation_seq)?
                && self.activation_seq == scope.activation_seq
                && self.policy_content_digest_hex == scope.policy_content_digest_hex
                && self.signer_key_id == checkpoint_signer_key_id(key)?
                && self.head.generation_seq <= MAX_CHAIN_GENERATIONS as u64
                && (self.head.generation_seq <= self.anchor_revision
                    || self.repaired_chain.is_some())
                && (self.anchor_revision == 1) == (self.previous_anchor_sha256_hex == ZERO_SHA256)
                && self.head.checkpoint_sha256 != ZERO_SHA256
                && self.marker.locator.object_name
                    == MarkerCommitment::expected_name(&scope, &self.head, &self.marker.attempt_id)
                && self.marker.locator.encoded_bytes <= super::MAX_MARKER_CIPHER_BYTES
                && fresh(self.marker_verified_at_ms, self.issued_at_ms),
            "invalid shadow head anchor intent",
        )
    }

    /// Enforce monotonic append against the exact previous signed anchor.
    /// A refresh preserves the committed head and metadata. A repair can
    /// advance over unexported commits only with complete signed metadata
    /// (see `verify_metadata_append`).
    ///
    /// # Errors
    /// Invalid revision, changed scope, head rollback, fork or stale refresh.
    pub fn verify_append(&self, previous: Option<&SignedHeadAnchor>) -> Result<(), PackError> {
        let Some(previous) = previous else {
            return require(
                self.anchor_revision == 1
                    && (self.head.generation_seq == 1 || self.repaired_chain.is_some())
                    && self.previous_anchor_sha256_hex == ZERO_SHA256,
                "missing previous anchor",
            );
        };
        let old = &previous.anchor;
        require(
            old.anchor_revision.checked_add(1) == Some(self.anchor_revision)
                && canonical_sha256(previous)? == self.previous_anchor_sha256_hex
                && self.scope_sha256_hex == old.scope_sha256_hex
                && self.activation_seq >= old.activation_seq
                && (self.activation_seq != old.activation_seq
                    || (self.policy_content_digest_hex == old.policy_content_digest_hex
                        && self.activation_history_sha256_hex
                            == old.activation_history_sha256_hex))
                && self.signer_key_id == old.signer_key_id
                && self.issued_at_ms >= old.issued_at_ms
                && self.marker_verified_at_ms >= old.marker_verified_at_ms,
            "shadow anchor revision, predecessor, scope or time rollback",
        )?;
        if self.head.generation_seq == old.head.generation_seq {
            require(
                self.head == old.head
                    && self.activation_seq == old.activation_seq
                    && self.policy_content_digest_hex == old.policy_content_digest_hex
                    && self.activation_history_sha256_hex == old.activation_history_sha256_hex
                    && self.commit_attestation_sha256_hex == old.commit_attestation_sha256_hex
                    && self.marker == old.marker
                    && self.key_id_set_digest_hex == old.key_id_set_digest_hex
                    && self.marker_key_id == old.marker_key_id
                    && self.retained_metadata_sha256_hex == old.retained_metadata_sha256_hex
                    && self.repaired_chain == old.repaired_chain
                    && self.marker_verified_at_ms > old.marker_verified_at_ms,
                "shadow anchor refresh changed head or lacks fresh verification",
            )
        } else {
            require(
                self.head.generation_seq > old.head.generation_seq
                    && (old.head.generation_seq.checked_add(1) == Some(self.head.generation_seq)
                        || self.repaired_chain.is_some())
                    && (old.repaired_chain.is_none() || self.repaired_chain.is_some()),
                "shadow anchor head lag, fork or gap",
            )
        }
    }

    /// Bind the exact signed head and complete metadata digest, independently
    /// validating all predecessor links even for target-only recovery.
    ///
    /// # Errors
    /// Any mismatch between anchor and verified metadata.
    pub fn verify_metadata(&self, metadata: &VerifiedMetadata) -> Result<(), PackError> {
        self.validate(metadata.history(), metadata.verifying_key())?;
        let window = metadata
            .windows
            .last()
            .ok_or_else(|| invalid("missing head window"))?;
        let a = &window.retained.signed.marker.authority;
        require(
            self.head == a.head()
                && self.activation_seq == a.activation_seq
                && self.policy_content_digest_hex == a.policy_content_digest_hex
                && self.commit_attestation_sha256_hex == a.commit_attestation_sha256_hex
                && self.marker == window.retained.commitment
                && self.marker_key_id == window.retained.signed.marker.marker_key_id
                && self.key_id_set_digest_hex == a.key_id_set_digest_hex
                && self.retained_metadata_sha256_hex == metadata.digest()
                && self.repaired_chain.as_ref() == metadata.repaired_chain()
                && self.marker_verified_at_ms >= a.committed_at_ms,
            "anchor does not bind exact complete shadow metadata and head",
        )
    }

    /// Verify a custody append against the exact prior metadata prefix.
    /// Only a repair head can advance over unexported commits.
    ///
    /// # Errors
    /// Invalid append, changed historical metadata or an incomplete repair chain.
    pub fn verify_metadata_append(
        &self,
        previous: Option<&SignedHeadAnchor>,
        metadata: &VerifiedMetadata,
    ) -> Result<(), PackError> {
        self.verify_metadata(metadata)?;
        self.verify_append(previous)?;
        let prior_seq = previous.map_or(0, |old| old.anchor.head.generation_seq);
        require(
            self.head.generation_seq.saturating_sub(prior_seq) <= 1
                || metadata
                    .windows
                    .last()
                    .is_some_and(|w| w.retained.signed.marker.repair.is_some()),
            "only a repair successor can anchor an unexported chain extension",
        )?;
        if let Some(old) = previous {
            require(
                metadata.prefix_digest(prior_seq)? == old.anchor.retained_metadata_sha256_hex,
                "custody append rewrites previous signed metadata",
            )?;
        }
        Ok(())
    }
}

/// Signed immutable anchor (digest covers payload plus signature).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedHeadAnchor {
    /// Exact intent.
    pub anchor: HeadAnchor,
    /// Independent archive signature.
    pub signature_b64: String,
}

impl SignedHeadAnchor {
    /// Sign a finite exact intent after validating its scope and key.
    ///
    /// # Errors
    /// Invalid intent.
    pub fn sign(
        anchor: HeadAnchor,
        history: &RecoveryHistory,
        signer: &CheckpointSigningKey,
    ) -> Result<Self, PackError> {
        anchor.validate(history, &signer.verifying_key_b64())?;
        let signature_b64 = signer.signature(&canonical_json_bytes(&anchor)?);
        Ok(Self {
            anchor,
            signature_b64,
        })
    }

    /// Independently authenticate anchor header and signature.
    ///
    /// # Errors
    /// Invalid scope, anchor or signer.
    pub fn verify(&self, history: &RecoveryHistory, key: &str) -> Result<(), PackError> {
        self.anchor.validate(history, key)?;
        verify_checkpoint_signature(
            &canonical_json_bytes(&self.anchor)?,
            &self.signature_b64,
            key,
        )
    }

    /// Exact independently pinned signed anchor digest.
    ///
    /// # Errors
    /// Encoding failure.
    pub fn digest(&self) -> Result<String, PackError> {
        canonical_sha256(self)
    }
}

/// One independently enrolled custody-domain public signature pin.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustodyPin {
    /// Canonical independent offline failure domain.
    pub domain: String,
    /// Pinned raw Ed25519 public key (canonical padded base64).
    pub signer: String,
}

impl CustodyPin {
    /// Check independence scope identity and key.
    ///
    /// # Errors
    /// Invalid domain or public key.
    pub fn validate(&self) -> Result<(), PackError> {
        require(
            safe_id(&self.domain, 128)
                && self.domain == self.domain.to_ascii_lowercase()
                && !matches!(self.domain.as_str(), "cloudflare" | "hawk"),
            "invalid independent offline custody domain",
        )?;
        checkpoint_signer_key_id(&self.signer)?;
        Ok(())
    }
}

/// Require two distinct offline custody domains and independent keys.
///
/// # Errors
/// Missing or shared domain/key, or malformed pins.
pub fn validate_custody_pins(pins: &[CustodyPin; 2], archive_key: &str) -> Result<(), PackError> {
    for pin in pins {
        pin.validate()?;
    }
    require(
        pins[0].domain != pins[1].domain
            && pins[0].signer != pins[1].signer
            && pins.iter().all(|p| p.signer != archive_key),
        "shadow custody requires independently pinned distinct domains and signers",
    )
}

/// Durable append acknowledgement; in this domain the signer field is
/// the independently enrolled raw public key (matching D1 enrollment).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustodyReceipt {
    /// Receipt schema.
    pub schema: String,
    /// Enrollment identity.
    pub enrollment_id: String,
    /// Archive identity.
    pub archive_id: String,
    /// Enrolled scope/activation digest.
    pub scope_sha256_hex: String,
    /// Independent custody domain.
    pub custody_domain: String,
    /// Pinned independent custody public key.
    pub custody_signer: String,
    /// Exact anchor revision.
    pub anchor_revision: u64,
    /// Exact complete signed anchor digest.
    pub anchor_sha256_hex: String,
    /// Previous signed anchor digest (append chain).
    pub previous_anchor_sha256_hex: String,
    /// Complete retained signed metadata digest.
    pub retained_metadata_sha256_hex: String,
    /// Time the identical signed bytes were durably stored/confirmed.
    pub stored_at_ms: u64,
}

/// Durable independently signed custody receipt.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedCustodyReceipt {
    /// Canonical receipt payload.
    pub receipt: CustodyReceipt,
    /// Exact independent custody signature.
    pub signature_b64: String,
}

/// Previous durable state of one independent custody append log.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustodyAppend {
    /// Previously stored signed bytes.
    pub anchor: SignedHeadAnchor,
    /// Corresponding durable receipt.
    pub receipt: SignedCustodyReceipt,
}

impl SignedCustodyReceipt {
    /// Verify the exact same signed anchor and retained bytes against one
    /// independently pinned domain.
    ///
    /// # Errors
    /// Wrong domain, signature, anchor, retained metadata or storage time.
    pub fn verify(&self, anchor: &SignedHeadAnchor, pin: &CustodyPin) -> Result<(), PackError> {
        pin.validate()?;
        let r = &self.receipt;
        let a = &anchor.anchor;
        exact_positive(r.stored_at_ms)?;
        require(
            r.schema == CUSTODY_RECEIPT_SCHEMA
                && r.enrollment_id == a.enrollment_id
                && r.archive_id == a.archive_id
                && r.scope_sha256_hex == a.scope_sha256_hex
                && r.custody_domain == pin.domain
                && r.custody_signer == pin.signer
                && r.anchor_revision == a.anchor_revision
                && r.anchor_sha256_hex == anchor.digest()?
                && r.previous_anchor_sha256_hex == a.previous_anchor_sha256_hex
                && r.retained_metadata_sha256_hex == a.retained_metadata_sha256_hex
                && r.stored_at_ms >= a.issued_at_ms,
            "custody receipt differs from exact signed anchor/metadata",
        )?;
        verify_checkpoint_signature(&canonical_json_bytes(r)?, &self.signature_b64, &pin.signer)
    }

    /// Make the durable receipt for an append after the caller has
    /// durably stored the exact anchor and corresponding signed metadata.
    /// The caller must supply the previous durable state from THIS
    /// custody domain, not a Google listing or untrusted remote HEAD.
    /// Reconfirming the same immutable intent may attest fresh storage
    /// time if earlier acceptance was lost or expired; bytes never change.
    ///
    /// # Errors
    /// Non-monotonic append, mismatched history, signature or storage time.
    pub fn for_durable_append(
        anchor: &SignedHeadAnchor,
        metadata: &VerifiedMetadata,
        previous: Option<&CustodyAppend>,
        pin: &CustodyPin,
        signer: &CheckpointSigningKey,
        stored_at_ms: u64,
    ) -> Result<Self, PackError> {
        exact_positive(stored_at_ms)?;
        anchor.verify(metadata.history(), metadata.verifying_key())?;
        anchor.anchor.verify_metadata(metadata)?;
        pin.validate()?;
        require(
            signer.verifying_key_b64() == pin.signer
                && pin.signer != metadata.verifying_key()
                && stored_at_ms >= anchor.anchor.issued_at_ms,
            "wrong independent custody signer or storage time",
        )?;
        if let Some(old) = previous {
            old.anchor
                .verify(metadata.history(), metadata.verifying_key())?;
            old.receipt.verify(&old.anchor, pin)?;
            require(
                stored_at_ms >= old.receipt.receipt.stored_at_ms,
                "custody time rollback",
            )?;
            if old.anchor != *anchor {
                anchor
                    .anchor
                    .verify_metadata_append(Some(&old.anchor), metadata)?;
            }
        } else {
            anchor.anchor.verify_metadata_append(None, metadata)?;
        }
        let a = &anchor.anchor;
        let receipt = CustodyReceipt {
            schema: CUSTODY_RECEIPT_SCHEMA.into(),
            enrollment_id: a.enrollment_id.clone(),
            archive_id: a.archive_id.clone(),
            scope_sha256_hex: a.scope_sha256_hex.clone(),
            custody_domain: pin.domain.clone(),
            custody_signer: pin.signer.clone(),
            anchor_revision: a.anchor_revision,
            anchor_sha256_hex: anchor.digest()?,
            previous_anchor_sha256_hex: a.previous_anchor_sha256_hex.clone(),
            retained_metadata_sha256_hex: a.retained_metadata_sha256_hex.clone(),
            stored_at_ms,
        };
        let signature_b64 = signer.signature(&canonical_json_bytes(&receipt)?);
        Ok(Self {
            receipt,
            signature_b64,
        })
    }
}

/// Exact high-water anchor pin obtained independently from each offline
/// custody domain (or an exact previously frozen drill snapshot). Never
/// derive the expected current digest by scanning Google.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorPin {
    /// Expected monotonic revision.
    pub revision: u64,
    /// Expected complete signed anchor digest.
    pub sha256_hex: String,
}

/// Full authenticated metadata and signed head under two independent custody
/// receipts. This is still metadata evidence: payload verification is a
/// separate operation, and old snapshots are not ordinary continuation.
#[derive(Clone, Debug)]
pub struct AnchoredChain {
    anchor: SignedHeadAnchor,
    metadata: VerifiedMetadata,
    receipts: [SignedCustodyReceipt; 2],
    pins: [CustodyPin; 2],
}

/// Exact historical marker ciphertext for a fresh create-only publication.
/// The original committed locator and custody anchor remain immutable.
pub struct HistoricalMarkerPublication {
    /// Exact sink and historical prefix.
    pub scope: RecoveryScope,
    /// Fresh attempt-qualified name for the identical signed marker.
    pub object_name: String,
    /// Complete CARRENC1 bytes matching the retained ciphertext digest.
    pub ciphertext: Vec<u8>,
}

impl AnchoredChain {
    /// Authenticate independently pinned anchor, both domain receipts,
    /// complete signed predecessor chain and exact head marker.
    ///
    /// # Errors
    /// Mismatch, rollback, invalid signature or missing metadata.
    pub fn verify(
        metadata: VerifiedMetadata,
        anchor: SignedHeadAnchor,
        receipts: [SignedCustodyReceipt; 2],
        custody: &[CustodyPin; 2],
        expected: &[AnchorPin; 2],
    ) -> Result<Self, PackError> {
        validate_custody_pins(custody, metadata.verifying_key())?;
        anchor.verify(metadata.history(), metadata.verifying_key())?;
        anchor.anchor.verify_metadata(&metadata)?;
        let pin = AnchorPin {
            revision: anchor.anchor.anchor_revision,
            sha256_hex: anchor.digest()?,
        };
        require(
            expected.iter().all(|p| p == &pin),
            "independent anchor pins disagree or presented anchor rolled back",
        )?;
        for (receipt, pinned_domain) in receipts.iter().zip(custody) {
            receipt.verify(&anchor, pinned_domain)?;
        }
        Ok(Self {
            anchor,
            metadata,
            receipts,
            pins: custody.clone(),
        })
    }

    /// Exact signed head.
    #[must_use]
    pub const fn anchor(&self) -> &SignedHeadAnchor {
        &self.anchor
    }

    /// Entire verified metadata chain.
    #[must_use]
    pub const fn metadata(&self) -> &VerifiedMetadata {
        &self.metadata
    }

    /// Independently verified domain pin for the requested custody domain.
    #[must_use]
    pub fn custody_pin(&self, domain: &str) -> Option<&CustodyPin> {
        self.pins.iter().find(|p| p.domain == domain)
    }

    /// Prepare the exact retained marker (including its independently signed
    /// repair link, if any) for create-only republication in its birth scope.
    /// This supplies metadata bytes; a sink write requires separate authority.
    ///
    /// # Errors
    /// Missing anchored generation, invalid attempt or mismatched escrow/bytes.
    pub fn historical_marker_publication(
        &self,
        generation_seq: u64,
        attempt_id: &str,
        keys: &KeyringExportBundle,
    ) -> Result<HistoricalMarkerPublication, PackError> {
        let retained = self
            .metadata
            .prefix(generation_seq)?
            .last()
            .ok_or_else(|| invalid("missing anchored historical marker"))?
            .retained();
        checked_id(attempt_id, 128)?;
        require(
            attempt_id != retained.commitment.attempt_id,
            "historical marker publication requires a new attempt",
        )?;
        let marker = &retained.signed.marker;
        let scope = self
            .metadata
            .history()
            .scope_for(marker.authority.activation_seq)?;
        keys.validate_for_archive(&scope.archive_id, self.metadata.verifying_key())?;
        let key = keys.resolve_master_key(&marker.marker_key_id)?;
        let (_, ciphertext) = encrypt_carrenc1_bytes(&key, &retained.signed.canonical_bytes()?)?;
        let locator = &retained.commitment.locator;
        require(
            ciphertext.len() as u64 == locator.encoded_bytes
                && sha256_bytes(&ciphertext) == locator.cipher_sha256_hex,
            "historical marker ciphertext differs from retained commitment",
        )?;
        Ok(HistoricalMarkerPublication {
            object_name: MarkerCommitment::expected_name(
                &scope,
                &marker.authority.head(),
                attempt_id,
            ),
            scope,
            ciphertext,
        })
    }

    /// Require exact zero-generation lag and fresh verification/export in
    /// BOTH domains for ordinary continuation; never rewind to an old head.
    #[must_use]
    pub fn fresh_for_head(&self, head: &HeadRef, now_ms: u64) -> bool {
        self.anchor.anchor.head == *head
            && fresh(self.anchor.anchor.marker_verified_at_ms, now_ms)
            && self
                .receipts
                .iter()
                .all(|r| fresh(r.receipt.stored_at_ms, now_ms))
    }
}

/// Exact strict freshness (<24 h; never future or zero).
#[must_use]
pub fn fresh(observed_at_ms: u64, now_ms: u64) -> bool {
    observed_at_ms > 0 && observed_at_ms <= now_ms && now_ms - observed_at_ms < ANCHOR_FRESHNESS_MS
}

/// Explicit operator selection payload. It can select another authenticated
/// checkpoint, not waive whole-chain verification, fork or gap checks.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DisasterSelection {
    /// Domain-separated schema.
    pub schema: String,
    /// Explicit independent archive.
    pub archive_id: String,
    /// Exact activation/scope.
    pub scope_sha256_hex: String,
    /// Independently verified anchor from which selection was made.
    pub anchor_sha256_hex: String,
    /// Exact selected committed sequence.
    pub generation_seq: u64,
    /// Exact selected signed checkpoint.
    pub checkpoint_sha256_hex: String,
    /// Audited reason.
    pub reason: String,
}

/// Separately operator-signed disaster selection, never a filename-based
/// or unsigned fallback.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedDisasterSelection {
    /// Canonical selection payload.
    pub selection: DisasterSelection,
    /// Independent operator signature.
    pub signature_b64: String,
}

impl SignedDisasterSelection {
    /// Verify selection using an independently pinned operator key after
    /// full anchor/chain authentication.
    ///
    /// # Errors
    /// Invalid signature, reason, scope, anchor or selected checkpoint.
    pub fn verify(&self, chain: &AnchoredChain, operator_key: &str) -> Result<u64, PackError> {
        self.verify_extended(chain, chain.metadata(), operator_key)
    }

    /// Verify an explicit signed checkpoint selection against the
    /// authenticated anchored prefix AND a complete verified extension.
    /// This does not make the extension an independently anchored head.
    ///
    /// # Errors
    /// Rewritten anchored prefix, wrong scope/key, invalid signature or
    /// missing selected checkpoint.
    pub fn verify_extended(
        &self,
        chain: &AnchoredChain,
        metadata: &VerifiedMetadata,
        operator_key: &str,
    ) -> Result<u64, PackError> {
        require(
            metadata.history() == chain.metadata().history()
                && metadata.verifying_key() == chain.metadata().verifying_key()
                && metadata.prefix_digest(chain.anchor.anchor.head.generation_seq)?
                    == chain.metadata().digest(),
            "disaster extension rewrites anchored metadata or activation history",
        )?;
        let s = &self.selection;
        require(
            operator_key != metadata.verifying_key()
                && chain.pins.iter().all(|p| p.signer != operator_key),
            "disaster selection requires independently pinned operator key",
        )?;
        verify_checkpoint_signature(&canonical_json_bytes(s)?, &self.signature_b64, operator_key)?;
        text(&s.reason, 512)?;
        require(
            s.reason.trim().len() >= 8,
            "disaster selection requires explicit reason",
        )?;
        let index = s
            .generation_seq
            .checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
            .ok_or_else(|| invalid("invalid disaster selection sequence"))?;
        let window = metadata
            .windows
            .get(index)
            .ok_or_else(|| invalid("disaster selection checkpoint absent"))?;
        require(
            s.schema == "carrack-v2-shadow-disaster-selection/v1"
                && s.archive_id == metadata.scope().archive_id
                && s.scope_sha256_hex == metadata.scope().digest()?
                && s.anchor_sha256_hex == chain.anchor.digest()?
                && s.checkpoint_sha256_hex
                    == window
                        .retained
                        .signed
                        .marker
                        .authority
                        .reserved_checkpoint_sha256,
            "disaster selection differs from authenticated chain",
        )?;
        Ok(s.generation_seq)
    }

    /// Sign the exact selection; the separately pinned verifier still
    /// checks it against authenticated chain membership.
    ///
    /// # Errors
    /// Encoding failure.
    pub fn sign(
        selection: DisasterSelection,
        signer: &CheckpointSigningKey,
    ) -> Result<Self, PackError> {
        let signature_b64 = signer.signature(&canonical_json_bytes(&selection)?);
        Ok(Self {
            selection,
            signature_b64,
        })
    }
}
