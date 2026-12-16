//! Byte-compatible P2-03 signed target-scoped drill wire. Phase 1 recovery
//! receipts are never manufactured from these shadow results.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use super::{CustodyPin, MAX_CHAIN_GENERATIONS, checked_digest, checked_id, safe_id};
use crate::{
    PackError,
    recovery_v2::{
        CheckpointSigningKey, canonical_json_bytes, canonical_sha256, exact_positive, require,
        text, verify_checkpoint_signature,
    },
};

/// Exact P2-03 signed statement schema.
pub const DRILL_SCHEMA: &str = "carrack-v2-shadow-drill-result/v1";
/// Maximum lifetime of an accepted result.
pub const DRILL_VALIDITY_MS: u64 = 90 * 86_400_000;

/// Frozen exact reservation/proof target.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DrillTarget {
    /// Committed reservation.
    pub reservation_id: String,
    /// Its exact counted proof.
    pub proof_id: String,
}

/// Exact P2-03 ordered target set commitment.
///
/// # Errors
/// Invalid order, duplicate, identity or count.
pub fn target_set_digest(targets: &[DrillTarget]) -> Result<String, PackError> {
    require(
        (1..=2).contains(&targets.len())
            && targets
                .windows(2)
                .all(|p| p[0].reservation_id < p[1].reservation_id)
            && targets
                .iter()
                .all(|t| safe_id(&t.reservation_id, 128) && safe_id(&t.proof_id, 128)),
        "noncanonical shadow drill target set",
    )?;
    canonical_sha256(&("carrack-v2-shadow-drill-targets/v1", targets))
}

/// Independent restore modes; both verify full metadata and restore targets.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DrillMode {
    /// Separate clean API fetch and offline decrypt.
    ApiCleanRestore,
    /// Independently copied and renamed local directory, offline decrypt.
    LocalDirRestore,
}

/// Per-generation evidence, never a blanket batch qualification.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Exact target payload fully verified.
    Qualified,
    /// Target payload verification failed.
    Failed,
    /// Signed chain metadata only (not a qualified proof).
    MetadataOnly,
    /// Exact open confirmed loss at the pinned batch snapshot.
    ExcludedConfirmedLoss,
}

/// Exact P2-03 per-generation binding, ordered by committed sequence.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenerationEvidence {
    /// Committed reservation.
    pub reservation_id: String,
    /// Exact committed sequence.
    pub generation_seq: u64,
    /// Counted shadow proof.
    pub proof_id: String,
    /// Signed checkpoint digest.
    pub checkpoint_sha256_hex: String,
    /// Exact committed authority digest.
    pub authority_digest_hex: String,
    /// Complete replica manifest root.
    pub replica_root_sha256_hex: String,
    /// Source window namespace root.
    pub namespace_root_sha256_hex: String,
    /// Exact result disposition.
    pub disposition: Disposition,
    /// Present ONLY for an excluded confirmed loss.
    pub incident_id: Option<String>,
    /// Exact finite verifier metadata/payload evidence digest.
    pub evidence_sha256_hex: String,
}

/// P2-03 complete ordered evidence root.
///
/// # Errors
/// Missing, noncanonical, out-of-order or conflicting chain evidence.
pub fn evidence_root(generations: &[GenerationEvidence]) -> Result<String, PackError> {
    require(
        !generations.is_empty() && generations.len() <= MAX_CHAIN_GENERATIONS,
        "shadow drill requires bounded complete chain evidence",
    )?;
    let mut reservations = HashSet::new();
    let mut proofs = HashSet::new();
    for (index, g) in generations.iter().enumerate() {
        checked_id(&g.reservation_id, 128)?;
        checked_id(&g.proof_id, 128)?;
        for root in [
            &g.checkpoint_sha256_hex,
            &g.authority_digest_hex,
            &g.replica_root_sha256_hex,
            &g.namespace_root_sha256_hex,
            &g.evidence_sha256_hex,
        ] {
            checked_digest(root)?;
        }
        require(
            g.generation_seq == index as u64 + 1
                && reservations.insert(&g.reservation_id)
                && proofs.insert(&g.proof_id)
                && (g.disposition == Disposition::ExcludedConfirmedLoss) == g.incident_id.is_some()
                && g.incident_id.as_deref().is_none_or(|id| safe_id(id, 128)),
            "invalid shadow drill generation disposition or coverage",
        )?;
    }
    canonical_sha256(&(
        "carrack-v2-shadow-drill-generation-evidence/v1",
        generations,
    ))
}

/// Exact canonical signed header matched by P2-03 Control acceptance.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DrillStatement {
    /// Signed schema.
    pub schema: String,
    /// Immutable result identity.
    pub receipt_id: String,
    /// Exact enrollment.
    pub enrollment_id: String,
    /// Sealed batch ID.
    pub batch_id: String,
    /// Frozen anchor revision (not mutable current head).
    pub anchor_revision: u64,
    /// Exact signed anchor digest.
    pub anchor_sha256_hex: String,
    /// Exact ordered finite target set.
    pub target_set_sha256_hex: String,
    /// Full anchored retained signed metadata digest.
    pub chain_metadata_sha256_hex: String,
    /// Independent restore mode.
    pub mode: DrillMode,
    /// Offline failure domain.
    pub custody_domain: String,
    /// Enrolled independent public signer.
    pub custody_signer: String,
    /// Complete chain length.
    pub chain_generation_count: u64,
    /// Full ordered per-window evidence commitment.
    pub generation_evidence_root_sha256_hex: String,
    /// Completion time, checked by D1 live clock.
    pub verified_at_ms: u64,
    /// At most 90 days after verification.
    pub expires_at_ms: u64,
}

/// Exact closed shadow receipt request. Control rechecks the frozen
/// batch, complete chain roots, incident snapshot and distinct domains.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DrillRequest {
    /// Canonical signed statement.
    pub statement: DrillStatement,
    /// Independent custody signature.
    pub signature_b64: String,
    /// Complete ordered evidence rows.
    pub generations: Vec<GenerationEvidence>,
    /// Audited receipt acceptance reason.
    pub audit_reason: String,
}

impl DrillRequest {
    fn validate(&self, pin: &CustodyPin) -> Result<(), PackError> {
        pin.validate()?;
        let s = &self.statement;
        for id in [&s.receipt_id, &s.enrollment_id, &s.batch_id] {
            checked_id(id, 128)?;
        }
        for root in [
            &s.anchor_sha256_hex,
            &s.target_set_sha256_hex,
            &s.chain_metadata_sha256_hex,
            &s.generation_evidence_root_sha256_hex,
        ] {
            checked_digest(root)?;
        }
        exact_positive(s.anchor_revision)?;
        exact_positive(s.verified_at_ms)?;
        exact_positive(s.expires_at_ms)?;
        text(&self.audit_reason, 512)?;
        require(
            s.schema == DRILL_SCHEMA
                && s.custody_domain == pin.domain
                && s.custody_signer == pin.signer
                && s.chain_generation_count == self.generations.len() as u64
                && s.generation_evidence_root_sha256_hex == evidence_root(&self.generations)?
                && s.expires_at_ms > s.verified_at_ms
                && s.expires_at_ms - s.verified_at_ms <= DRILL_VALIDITY_MS
                && self.audit_reason.trim().len() >= 8,
            "invalid shadow drill statement or evidence root",
        )
    }

    /// Sign exactly the P2-03 statement after completing target verification.
    ///
    /// # Errors
    /// Invalid result shape, evidence root or corresponding custody signer.
    pub fn sign(
        statement: DrillStatement,
        generations: Vec<GenerationEvidence>,
        audit_reason: String,
        pin: &CustodyPin,
        signer: &CheckpointSigningKey,
    ) -> Result<Self, PackError> {
        let mut result = Self {
            statement,
            signature_b64: String::new(),
            generations,
            audit_reason,
        };
        result.validate(pin)?;
        require(
            signer.verifying_key_b64() == pin.signer,
            "shadow drill signer differs from independently pinned domain",
        )?;
        result.signature_b64 = signer.signature(&canonical_json_bytes(&result.statement)?);
        Ok(result)
    }

    /// Verify exact signature, complete evidence root and nonexpired result
    /// for independent local comparison (D1 separately checks 60s acceptance).
    ///
    /// # Errors
    /// Invalid signature, shape, clock or expired receipt.
    pub fn verify(&self, pin: &CustodyPin, now_ms: u64) -> Result<(), PackError> {
        self.validate(pin)?;
        require(
            self.statement.verified_at_ms <= now_ms && now_ms < self.statement.expires_at_ms,
            "future or expired shadow drill",
        )?;
        verify_checkpoint_signature(
            &canonical_json_bytes(&self.statement)?,
            &self.signature_b64,
            &pin.signer,
        )
    }
}
