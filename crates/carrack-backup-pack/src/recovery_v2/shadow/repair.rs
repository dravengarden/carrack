use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::{
    CommittedAuthority, HeadRef, MAX_CHAIN_GENERATIONS, RecoveryScope, checked_digest, checked_id,
};
use crate::{
    PackError,
    recovery_v2::{
        CheckpointSigningKey, ZERO_SHA256, canonical_json_bytes, canonical_sha256, invalid,
        require, verify_checkpoint_signature,
    },
};

/// Canonical P2-03 supersession statement, signed independently of its marker.
pub const HISTORICAL_REPAIR_LINK_SCHEMA: &str = "carrack-v2-shadow-historical-repair-link/v1";

/// A link to the exact affected commit, independent of the successor's
/// ordinary predecessor. An affected commit may itself be a successor.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HistoricalRepairLink {
    /// Domain-separated repair link schema.
    pub schema: String,
    /// Independent archive.
    pub archive_id: String,
    /// Exact successor scope/activation.
    pub scope_sha256_hex: String,
    /// Affected committed reservation.
    pub affected_reservation_id: String,
    /// Its exact counted proof.
    pub affected_proof_id: String,
    /// Its signed checkpoint digest.
    pub affected_checkpoint_sha256_hex: String,
    /// Immutable confirmed-loss incident.
    pub incident_id: String,
    /// Replacement committed reservation.
    pub successor_reservation_id: String,
    /// Replacement signed checkpoint.
    pub successor_checkpoint_sha256_hex: String,
}

/// Independently signed historical link retained inside the canonical marker.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedHistoricalRepairLink {
    /// Canonical affected-window/successor link.
    pub link: HistoricalRepairLink,
    /// Independent archive signature over the link.
    pub signature_b64: String,
}

impl SignedHistoricalRepairLink {
    /// Sign the exact canonical historical link supplied by Control.
    /// The reader separately verifies both sides against committed history.
    ///
    /// # Errors
    /// Canonical encoding failure.
    pub fn sign(
        link: HistoricalRepairLink,
        signer: &CheckpointSigningKey,
    ) -> Result<Self, PackError> {
        let signature_b64 = signer.signature(&canonical_json_bytes(&link)?);
        Ok(Self {
            link,
            signature_b64,
        })
    }

    /// Authenticate the link against the exact successor under the pinned
    /// archive signer. The affected side is resolved against prior commits.
    ///
    /// # Errors
    /// Invalid signature, scope, identities or successor.
    pub fn verify_successor(
        &self,
        scope: &RecoveryScope,
        key: &str,
        successor: &HeadRef,
    ) -> Result<(), PackError> {
        let link = &self.link;
        for id in [
            &link.affected_reservation_id,
            &link.affected_proof_id,
            &link.incident_id,
            &link.successor_reservation_id,
        ] {
            checked_id(id, 128)?;
        }
        checked_digest(&link.affected_checkpoint_sha256_hex)?;
        require(
            link.schema == HISTORICAL_REPAIR_LINK_SCHEMA
                && link.archive_id == scope.archive_id
                && link.scope_sha256_hex == scope.digest()?
                && successor.generation_seq > 1
                && successor.reservation_id.as_ref() == Some(&link.successor_reservation_id)
                && successor.checkpoint_sha256 == link.successor_checkpoint_sha256_hex
                && link.affected_checkpoint_sha256_hex != ZERO_SHA256
                && link.affected_reservation_id != link.successor_reservation_id,
            "historical repair link differs from exact successor or scope",
        )?;
        verify_checkpoint_signature(&canonical_json_bytes(link)?, &self.signature_b64, key)
    }
}

/// Extra signed anchor commitment wherever a chain contains a repair.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RepairedChainBinding {
    /// Canonical signed repair links in committed generation order.
    pub signed_links_sha256_hex: String,
    /// Exact selected replacement for each original logical window.
    pub active_window_set_sha256_hex: String,
}

/// Identity fields shared by verified markers and Control's compact,
/// immutable catalog projection.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct WindowIdentity<'a> {
    /// Exact committed reservation.
    pub reservation_id: &'a str,
    /// Exact signed checkpoint.
    pub checkpoint_sha256_hex: &'a str,
    /// Exact counted proof.
    pub proof_id: &'a str,
    /// Signed logical membership root.
    pub membership_root_sha256_hex: &'a str,
    /// Signed namespace root.
    pub namespace_root_sha256_hex: &'a str,
}

impl<'a> From<&'a CommittedAuthority> for WindowIdentity<'a> {
    fn from(a: &'a CommittedAuthority) -> Self {
        Self {
            reservation_id: &a.reservation.reservation_id,
            checkpoint_sha256_hex: &a.reserved_checkpoint_sha256,
            proof_id: &a.proof_id,
            membership_root_sha256_hex: &a.source_manifest_sha256_hex,
            namespace_root_sha256_hex: &a.namespace_root_sha256,
        }
    }
}

/// Resolved logical windows in original order. All indices are zero-based
/// positions in the input committed chain.
#[derive(Clone, Debug)]
pub struct ResolvedWindows {
    /// Selected full payload generation for each original logical window.
    pub active_indices: Vec<usize>,
    /// Extra anchor commitment for a repaired chain.
    pub repaired_chain: Option<RepairedChainBinding>,
    pub(super) successors: Vec<Option<usize>>,
}

/// Resolve already authenticated members in predecessor order. A repair
/// replaces exactly one earlier active commit, keeping its original slot
/// and both logical roots. The caller verifies member/link signatures and
/// predecessor/scope integrity before using this projection.
///
/// # Errors
/// Invalid target, repeated incident or reservation, changed roots or bounds.
pub fn resolve_windows<'a>(
    members: impl IntoIterator<Item = (WindowIdentity<'a>, Option<&'a SignedHistoricalRepairLink>)>,
) -> Result<ResolvedWindows, PackError> {
    let mut identities: Vec<WindowIdentity<'_>> = Vec::new();
    let mut reservations = HashSet::new();
    let mut incidents = HashSet::new();
    let mut slots = HashMap::new();
    let mut active_indices = Vec::new();
    let mut originals = Vec::new();
    let mut successors = Vec::new();
    let mut links = Vec::new();
    for (member, repair) in members {
        let index = identities.len();
        require(
            index < MAX_CHAIN_GENERATIONS && reservations.insert(member.reservation_id),
            "oversized shadow chain or repeated reservation",
        )?;
        let slot = if let Some(repair) = repair {
            let link = &repair.link;
            let slot = slots
                .remove(link.affected_reservation_id.as_str())
                .ok_or_else(|| invalid("repair target absent or already superseded"))?;
            let affected_index: usize = active_indices[slot];
            let affected = identities[affected_index];
            require(
                link.affected_proof_id == affected.proof_id
                    && link.affected_checkpoint_sha256_hex == affected.checkpoint_sha256_hex
                    && incidents.insert(&link.incident_id),
                "repair target checkpoint, proof or incident mismatch",
            )?;
            require(
                member.membership_root_sha256_hex == affected.membership_root_sha256_hex
                    && member.namespace_root_sha256_hex == affected.namespace_root_sha256_hex,
                "repair changed original logical membership or namespace root",
            )?;
            active_indices[slot] = index;
            successors[affected_index] = Some(index);
            links.push(repair);
            slot
        } else {
            originals.push(index);
            active_indices.push(index);
            active_indices.len() - 1
        };
        slots.insert(member.reservation_id, slot);
        identities.push(member);
        successors.push(None);
    }
    let repaired_chain = if links.is_empty() {
        None
    } else {
        let selections: Vec<_> = originals
            .into_iter()
            .zip(&active_indices)
            .map(|(original, &active)| (identities[original], identities[active]))
            .collect();
        Some(RepairedChainBinding {
            signed_links_sha256_hex: canonical_sha256(&(
                "carrack-v2-shadow-signed-repair-chain/v1",
                links,
            ))?,
            active_window_set_sha256_hex: canonical_sha256(&(
                "carrack-v2-shadow-active-window-set/v1",
                selections,
            ))?,
        })
    };
    Ok(ResolvedWindows {
        active_indices,
        repaired_chain,
        successors,
    })
}
