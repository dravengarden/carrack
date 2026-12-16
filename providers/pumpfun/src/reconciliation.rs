//! Offline commitment reconciliation for finite Pump.fun capture triples.

use crate::TRANSFORM_CONTRACT;
use crate::artifact::{sha256_file, validate_input_file};
use crate::capture::{CaptureReceipt, DECODE_RECEIPT_SCHEMA, DecodeReceipt, digest_is_sha256};
use crate::generation::{
    CaptureGenerationError, CaptureGenerationPlan, CaptureSegmentArtifacts,
    expand_capture_generation_plan,
};
use crate::realtime::Commitment;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;

/// Schema identity for one offline commitment reconciliation report.
pub const SOURCE_AUDIT_SCHEMA: &str = "carrack-pumpfun-source-audit/v1";
/// Schema identity for one bounded finality-status request.
pub const FINALITY_REQUEST_SCHEMA: &str = "carrack-pumpfun-finality-request/v1";
/// Schema identity for acquired Solana signature-status evidence.
pub const FINALITY_EVIDENCE_SCHEMA: &str = "carrack-pumpfun-finality-evidence/v1";
/// Schema identity for the final provider-owned source-quality decision.
pub const SOURCE_QUALITY_RECEIPT_SCHEMA: &str = "carrack-pumpfun-source-quality-receipt/v1";

const MAX_EVENT_RECORD_BYTES: usize = 32 * 1024 * 1024;
const MAX_FINALITY_ENTRIES: usize = 65_536;
const RPC_BATCH_SIZE: usize = 256;

/// Exact offline source audit for one aligned commitment triple.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceAuditReport {
    /// Report schema identity.
    pub schema: String,
    /// Stable segment selected from the capture-generation plan.
    pub segment_id: String,
    /// SHA-256 of the exact provider generation plan.
    pub generation_plan_sha256: String,
    /// Pump decoder contract required by this audit.
    pub transform_contract: String,
    /// Inclusive start of the closed interior receive-time window.
    pub interior_start_ns: u64,
    /// Inclusive end of the closed interior receive-time window.
    pub interior_end_ns: u64,
    /// Exact receipt and decoder counters for each commitment.
    pub commitments: Vec<CommitmentAudit>,
    /// Processed-to-confirmed overlap evidence.
    pub processed_confirmed: OverlapAudit,
    /// Processed-to-finalized overlap evidence.
    pub processed_finalized: OverlapAudit,
    /// Interior processed records absent from the finalized subscription.
    pub processed_only: ProcessedOnlyAudit,
    /// Interior finalized records absent from the processed subscription.
    pub finalized_only: FinalizedOnlyAudit,
    /// Whether a bounded status acquisition can close every observed gap.
    pub offline_reconcilable: bool,
}

/// One commitment's byte identities, health, and deterministic replay accounting.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommitmentAudit {
    /// Lowercase Solana commitment.
    pub commitment: String,
    /// SHA-256 of the capture receipt.
    pub capture_receipt_sha256: String,
    /// SHA-256 of the decoded event artifact.
    pub events_sha256: String,
    /// SHA-256 of the decode receipt.
    pub decode_receipt_sha256: String,
    /// Successful raw notifications consumed by the decoder.
    pub source_records: u64,
    /// Distinct transaction signatures admitted by the v2 decoder.
    pub unique_source_transactions: u64,
    /// Exact source replay rows omitted by the v2 decoder.
    pub duplicate_source_records: u64,
    /// Signatures with one or more exact replay rows.
    pub duplicate_signature_groups: u64,
    /// Event-bearing decoded transactions written to the artifact.
    pub emitted_transactions: u64,
    /// Capture connection failures.
    pub connection_failures: u64,
    /// Capture disconnections.
    pub disconnections: u64,
    /// Unknown Pump events.
    pub unknown_pump_events: u64,
    /// Transactions with truncated invocation traces.
    pub truncated_transactions: u64,
    /// Whether the decode receipt blocks qualification.
    pub qualification_blocked: bool,
}

/// Pairwise commitment overlap and semantic equality evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OverlapAudit {
    /// Distinct signatures present on both commitment streams.
    pub signatures: u64,
    /// Shared signatures whose slot or decoded semantics differ.
    pub semantic_or_slot_mismatches: u64,
}

/// Interior processed-only gap evidence before finality acquisition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessedOnlyAudit {
    /// Distinct processed event transactions absent from finalized delivery.
    pub signatures: u64,
    /// Gap signatures absent from the confirmed stream.
    pub missing_from_confirmed: u64,
    /// Gap signatures whose processed and confirmed semantics differ.
    pub confirmed_semantic_or_slot_mismatches: u64,
    /// Minimum gap slot, when any gap exists.
    pub minimum_slot: Option<u64>,
    /// Maximum gap slot, when any gap exists.
    pub maximum_slot: Option<u64>,
}

/// Interior finalized-only evidence that cannot reconstruct causal availability.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizedOnlyAudit {
    /// Distinct finalized event transactions absent from processed delivery.
    pub signatures: u64,
    /// Minimum finalized-only slot, when any exists.
    pub minimum_slot: Option<u64>,
    /// Maximum finalized-only slot, when any exists.
    pub maximum_slot: Option<u64>,
}

/// Exact source-bound request for public signature-status acquisition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityRequest {
    /// Request schema identity.
    pub schema: String,
    /// Stable capture segment identity.
    pub segment_id: String,
    /// SHA-256 of the source audit that created this request.
    pub source_audit_sha256: String,
    /// Whether the offline audit found no unrecoverable condition.
    pub offline_reconcilable: bool,
    /// Canonically sorted missing finalized-delivery signatures.
    pub entries: Vec<FinalityRequestEntry>,
}

/// One signature whose finalized status must be acquired.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityRequestEntry {
    /// Base58 Solana transaction signature.
    pub signature: String,
    /// Slot observed identically by processed and confirmed streams.
    pub expected_slot: u64,
    /// Stable decoded semantic digest shared by both streams.
    pub semantic_sha256: String,
}

/// Complete normalized status evidence plus hashes of exact RPC response bodies.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityEvidence {
    /// Evidence schema identity.
    pub schema: String,
    /// Stable capture segment identity.
    pub segment_id: String,
    /// SHA-256 of the source audit.
    pub source_audit_sha256: String,
    /// SHA-256 of the exact finality request.
    pub finality_request_sha256: String,
    /// Credential-free HTTPS RPC endpoint.
    pub endpoint: String,
    /// Wall-clock acquisition start in Unix nanoseconds.
    pub started_at_ns: u64,
    /// Wall-clock acquisition finish in Unix nanoseconds.
    pub finished_at_ns: u64,
    /// Number of bounded JSON-RPC requests.
    pub request_count: u64,
    /// SHA-256 identities for exact response bodies in request order.
    pub response_sha256: Vec<String>,
    /// Exact UTF-8 JSON-RPC response bodies in request order.
    pub raw_response_bodies: Vec<String>,
    /// One status observation in finality-request order.
    pub observations: Vec<FinalityObservation>,
    /// Whether every requested signature was successful and finalized at its expected slot.
    pub all_finalized: bool,
}

/// One normalized `getSignatureStatuses` observation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityObservation {
    /// Requested transaction signature.
    pub signature: String,
    /// Slot bound by processed and confirmed event semantics.
    pub expected_slot: u64,
    /// Slot returned by Solana, or null for a missing status.
    pub observed_slot: Option<u64>,
    /// Solana confirmation status, or null for a missing status.
    pub confirmation_status: Option<String>,
    /// Solana transaction error, with JSON null representing success.
    pub transaction_error: Value,
}

/// Final provider-owned decision over offline overlap and acquired finality evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceQualityReceipt {
    /// Receipt schema identity.
    pub schema: String,
    /// Explicitly prevents this bounded public-RPC evidence from implying production use.
    pub exploratory_only: bool,
    /// Stable capture segment identity.
    pub segment_id: String,
    /// SHA-256 of the source audit.
    pub source_audit_sha256: String,
    /// SHA-256 of the finality request.
    pub finality_request_sha256: String,
    /// SHA-256 of acquired finality evidence.
    pub finality_evidence_sha256: String,
    /// Exact replay rows observed and omitted across all commitments.
    pub duplicate_source_records: u64,
    /// Interior finalized-delivery gaps reconciled by status evidence.
    pub reconciled_processed_only_signatures: u64,
    /// Interior finalized records absent from causal processed delivery.
    pub unreconciled_finalized_only_signatures: u64,
    /// Whether the capture triple passes this bounded provider source gate.
    pub source_quality_passed: bool,
    /// Explicit reminder that one endpoint cannot prove complete chain enumeration.
    pub independent_enumeration_complete: bool,
}

/// Invalid source membership, event semantics, status evidence, or artifact I/O.
#[derive(Debug, Error)]
pub enum ReconciliationError {
    /// One closed provider contract was violated.
    #[error("invalid Pump.fun source reconciliation: {0}")]
    Invalid(String),
    /// The capture generation cannot be verified.
    #[error(transparent)]
    Generation(#[from] CaptureGenerationError),
    /// A selected artifact cannot be read.
    #[error("read Pump.fun reconciliation artifact {path}: {source}")]
    Io {
        /// Exact artifact path.
        path: PathBuf,
        /// Underlying I/O failure.
        source: std::io::Error,
    },
    /// A selected JSON document is invalid.
    #[error("decode Pump.fun reconciliation artifact {path}: {source}")]
    Json {
        /// Exact artifact path.
        path: PathBuf,
        /// JSON decoding failure.
        source: serde_json::Error,
    },
}

#[derive(Clone, Debug)]
struct EventObservation {
    receive_wall_ns: u64,
    slot: u64,
    semantic_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecodedTransactionRecord {
    schema: String,
    receive_wall_ns: u64,
    connection_epoch: u64,
    connection_sequence: u64,
    slot: u64,
    signature: String,
    events: Value,
    known_non_economic_events: BTreeMap<String, u64>,
    unknown_pump_events: Vec<Value>,
    pump_program_data_lines: u64,
    foreign_program_data_lines: u64,
    log_truncated: bool,
}

/// Audits one segment from a fully verified capture-generation plan.
///
/// The returned request contains only signatures whose processed and confirmed
/// semantics agree but whose finalized WebSocket delivery is absent.
///
/// # Errors
///
/// Returns an error for unverified inputs, legacy replay-preserving decoded
/// artifacts, duplicate decoded signatures, unsafe trim bounds, or malformed records.
pub fn audit_capture_segment(
    plan: &CaptureGenerationPlan,
    plan_sha256: &str,
    segment_id: &str,
    start_trim_seconds: u64,
    end_trim_seconds: u64,
) -> Result<(SourceAuditReport, FinalityRequest), ReconciliationError> {
    validate_audit_request(
        plan_sha256,
        segment_id,
        start_trim_seconds,
        end_trim_seconds,
    )?;
    let inputs = load_segment_inputs(plan, segment_id)?;
    let processed = &inputs[0];
    let confirmed = &inputs[1];
    let finalized = &inputs[2];
    let (interior_start_ns, interior_end_ns) = interior_bounds(
        &processed.capture_receipt,
        start_trim_seconds,
        end_trim_seconds,
    )?;
    let processed_confirmed = compare_overlap(&processed.events, &confirmed.events);
    let processed_finalized = compare_overlap(&processed.events, &finalized.events);
    let gaps = analyze_gaps(
        &processed.events,
        &confirmed.events,
        &finalized.events,
        interior_start_ns,
        interior_end_ns,
    )?;
    let receipt_health = inputs.iter().all(LoadedCommitment::is_healthy);
    let offline_reconcilable = receipt_health
        && processed_confirmed.semantic_or_slot_mismatches == 0
        && processed_finalized.semantic_or_slot_mismatches == 0
        && gaps.missing_from_confirmed == 0
        && gaps.confirmed_mismatches == 0
        && gaps.finalized_only_slots.is_empty()
        && gaps.processed_only_slots.len() == gaps.finality_entries.len();

    let report = SourceAuditReport {
        schema: SOURCE_AUDIT_SCHEMA.to_owned(),
        segment_id: segment_id.to_owned(),
        generation_plan_sha256: plan_sha256.to_owned(),
        transform_contract: TRANSFORM_CONTRACT.to_owned(),
        interior_start_ns,
        interior_end_ns,
        commitments: inputs.iter().map(LoadedCommitment::audit).collect(),
        processed_confirmed,
        processed_finalized,
        processed_only: ProcessedOnlyAudit {
            signatures: usize_u64(gaps.processed_only_slots.len()),
            missing_from_confirmed: gaps.missing_from_confirmed,
            confirmed_semantic_or_slot_mismatches: gaps.confirmed_mismatches,
            minimum_slot: gaps.processed_only_slots.iter().copied().min(),
            maximum_slot: gaps.processed_only_slots.iter().copied().max(),
        },
        finalized_only: FinalizedOnlyAudit {
            signatures: usize_u64(gaps.finalized_only_slots.len()),
            minimum_slot: gaps.finalized_only_slots.iter().copied().min(),
            maximum_slot: gaps.finalized_only_slots.iter().copied().max(),
        },
        offline_reconcilable,
    };
    let audit_bytes = canonical_pretty_json(&report)?;
    let request = FinalityRequest {
        schema: FINALITY_REQUEST_SCHEMA.to_owned(),
        segment_id: segment_id.to_owned(),
        source_audit_sha256: format!("{:x}", Sha256::digest(&audit_bytes)),
        offline_reconcilable,
        entries: gaps.finality_entries,
    };
    request.validate()?;
    Ok((report, request))
}

/// Produces the final source-quality receipt from exact offline and RPC evidence.
///
/// `independent_enumeration_complete` remains false because a single endpoint's
/// observed signature union is reconciled, not an independent ledger enumeration.
///
/// # Errors
///
/// Returns an error when schemas, hashes, identities, ordering, or observations drift.
pub fn finalize_source_quality(
    audit: &SourceAuditReport,
    audit_sha256: &str,
    request: &FinalityRequest,
    request_sha256: &str,
    evidence: &FinalityEvidence,
    evidence_sha256: &str,
) -> Result<SourceQualityReceipt, ReconciliationError> {
    audit.validate()?;
    request.validate()?;
    evidence.validate(request, audit_sha256, request_sha256)?;
    if audit.segment_id != request.segment_id
        || audit.segment_id != evidence.segment_id
        || request.source_audit_sha256 != audit_sha256
        || !digest_is_sha256(evidence_sha256)
    {
        return Err(ReconciliationError::Invalid(
            "source-quality evidence identities differ".to_owned(),
        ));
    }
    let duplicate_source_records = audit
        .commitments
        .iter()
        .try_fold(0_u64, |total, commitment| {
            total.checked_add(commitment.duplicate_source_records)
        })
        .ok_or_else(|| ReconciliationError::Invalid("duplicate counters overflow".to_owned()))?;
    let source_quality_passed = audit.offline_reconcilable
        && request.offline_reconcilable
        && evidence.all_finalized
        && usize_u64(request.entries.len()) == audit.processed_only.signatures
        && audit.finalized_only.signatures == 0;
    Ok(SourceQualityReceipt {
        schema: SOURCE_QUALITY_RECEIPT_SCHEMA.to_owned(),
        exploratory_only: true,
        segment_id: audit.segment_id.clone(),
        source_audit_sha256: audit_sha256.to_owned(),
        finality_request_sha256: request_sha256.to_owned(),
        finality_evidence_sha256: evidence_sha256.to_owned(),
        duplicate_source_records,
        reconciled_processed_only_signatures: usize_u64(request.entries.len()),
        unreconciled_finalized_only_signatures: audit.finalized_only.signatures,
        source_quality_passed,
        independent_enumeration_complete: false,
    })
}

/// Reconstructs normalized finality observations from exact JSON-RPC bodies.
///
/// Request batches are fixed at the official 256-signature method ceiling and
/// response identifiers must be contiguous from one.
///
/// # Errors
///
/// Returns an error for JSON-RPC errors, unexpected fields, identity drift, or
/// response lengths that differ from the exact request partition.
pub fn observations_from_rpc_responses(
    request: &FinalityRequest,
    raw_response_bodies: &[String],
) -> Result<Vec<FinalityObservation>, ReconciliationError> {
    let expected_batches = request.entries.len().div_ceil(RPC_BATCH_SIZE);
    if raw_response_bodies.len() != expected_batches {
        return Err(ReconciliationError::Invalid(
            "RPC response count differs from finality-request batches".to_owned(),
        ));
    }
    let mut observations = Vec::with_capacity(request.entries.len());
    for (batch_index, (entries, body)) in request
        .entries
        .chunks(RPC_BATCH_SIZE)
        .zip(raw_response_bodies)
        .enumerate()
    {
        let expected_id = u64::try_from(batch_index + 1)
            .map_err(|_| ReconciliationError::Invalid("RPC batch index exceeds u64".to_owned()))?;
        let envelope: RpcEnvelope =
            serde_json::from_str(body).map_err(|source| ReconciliationError::Json {
                path: PathBuf::from("<solana-finality-response>"),
                source,
            })?;
        if envelope.jsonrpc != "2.0" || envelope.id != expected_id {
            return Err(ReconciliationError::Invalid(
                "Solana finality response identity differs".to_owned(),
            ));
        }
        if let Some(error) = envelope.error {
            return Err(ReconciliationError::Invalid(format!(
                "Solana finality RPC rejected the request: {error}"
            )));
        }
        let result = envelope.result.ok_or_else(|| {
            ReconciliationError::Invalid("Solana finality response lacks a result".to_owned())
        })?;
        if result.value.len() != entries.len() {
            return Err(ReconciliationError::Invalid(
                "Solana finality response length differs from its request".to_owned(),
            ));
        }
        observations.extend(entries.iter().zip(result.value).map(|(entry, status)| {
            FinalityObservation {
                signature: entry.signature.clone(),
                expected_slot: entry.expected_slot,
                observed_slot: status.as_ref().map(|status| status.slot),
                confirmation_status: status
                    .as_ref()
                    .and_then(|status| status.confirmation_status.clone()),
                transaction_error: status.map_or(Value::Null, |status| status.err),
            }
        }));
    }
    Ok(observations)
}

impl SourceAuditReport {
    /// Validates the closed report shape and derived decision.
    ///
    /// # Errors
    ///
    /// Returns an error when schema, ordering, counters, or decision drift.
    pub fn validate(&self) -> Result<(), ReconciliationError> {
        let expected_commitments = ["processed", "confirmed", "finalized"];
        let observed = self
            .commitments
            .iter()
            .map(|commitment| commitment.commitment.as_str())
            .collect::<Vec<_>>();
        let commitments_are_valid = self
            .commitments
            .iter()
            .all(CommitmentAudit::is_internally_consistent);
        let processed_emitted = self
            .commitments
            .first()
            .map_or(0, |commitment| commitment.emitted_transactions);
        let confirmed_emitted = self
            .commitments
            .get(1)
            .map_or(0, |commitment| commitment.emitted_transactions);
        let finalized_emitted = self
            .commitments
            .get(2)
            .map_or(0, |commitment| commitment.emitted_transactions);
        let overlaps_are_valid = overlap_is_bounded(
            &self.processed_confirmed,
            processed_emitted.min(confirmed_emitted),
        ) && overlap_is_bounded(
            &self.processed_finalized,
            processed_emitted.min(finalized_emitted),
        );
        let processed_gap_classifications = self
            .processed_only
            .missing_from_confirmed
            .checked_add(self.processed_only.confirmed_semantic_or_slot_mismatches);
        let gaps_are_valid = self.processed_only.signatures <= processed_emitted
            && processed_gap_classifications
                .is_some_and(|count| count <= self.processed_only.signatures)
            && range_is_consistent(
                self.processed_only.signatures,
                self.processed_only.minimum_slot,
                self.processed_only.maximum_slot,
            )
            && self.finalized_only.signatures <= finalized_emitted
            && range_is_consistent(
                self.finalized_only.signatures,
                self.finalized_only.minimum_slot,
                self.finalized_only.maximum_slot,
            );
        let derived_offline_reconcilable = commitments_are_valid
            && self.commitments.iter().all(CommitmentAudit::is_healthy)
            && self.processed_confirmed.semantic_or_slot_mismatches == 0
            && self.processed_finalized.semantic_or_slot_mismatches == 0
            && self.processed_only.missing_from_confirmed == 0
            && self.processed_only.confirmed_semantic_or_slot_mismatches == 0
            && self.finalized_only.signatures == 0;
        if self.schema != SOURCE_AUDIT_SCHEMA
            || self.segment_id.is_empty()
            || !digest_is_sha256(&self.generation_plan_sha256)
            || self.transform_contract != TRANSFORM_CONTRACT
            || self.interior_start_ns >= self.interior_end_ns
            || observed != expected_commitments
            || !commitments_are_valid
            || !overlaps_are_valid
            || !gaps_are_valid
            || self.offline_reconcilable != derived_offline_reconcilable
        {
            return Err(ReconciliationError::Invalid(
                "source audit identity, counters, ranges, or decision differ".to_owned(),
            ));
        }
        Ok(())
    }
}

impl CommitmentAudit {
    fn is_internally_consistent(&self) -> bool {
        digest_is_sha256(&self.capture_receipt_sha256)
            && digest_is_sha256(&self.events_sha256)
            && digest_is_sha256(&self.decode_receipt_sha256)
            && self.source_records > 0
            && self.unique_source_transactions > 0
            && self
                .unique_source_transactions
                .checked_add(self.duplicate_source_records)
                == Some(self.source_records)
            && self.duplicate_signature_groups <= self.duplicate_source_records
            && (self.duplicate_source_records == 0) == (self.duplicate_signature_groups == 0)
            && self.emitted_transactions <= self.unique_source_transactions
            && self.truncated_transactions <= self.emitted_transactions
            && self.qualification_blocked
                == (self.connection_failures > 0
                    || self.disconnections > 0
                    || self.unknown_pump_events > 0
                    || self.truncated_transactions > 0)
    }

    fn is_healthy(&self) -> bool {
        !self.qualification_blocked
            && self.connection_failures == 0
            && self.disconnections == 0
            && self.unknown_pump_events == 0
            && self.truncated_transactions == 0
    }
}

const fn overlap_is_bounded(overlap: &OverlapAudit, maximum_signatures: u64) -> bool {
    overlap.signatures <= maximum_signatures
        && overlap.semantic_or_slot_mismatches <= overlap.signatures
}

const fn range_is_consistent(signatures: u64, minimum: Option<u64>, maximum: Option<u64>) -> bool {
    match (signatures, minimum, maximum) {
        (0, None, None) => true,
        (1.., Some(minimum), Some(maximum)) => minimum > 0 && minimum <= maximum,
        _ => false,
    }
}

impl FinalityRequest {
    /// Validates canonical order, uniqueness, bounds, and digests.
    ///
    /// # Errors
    ///
    /// Returns an error when the request is unsafe or internally inconsistent.
    pub fn validate(&self) -> Result<(), ReconciliationError> {
        let signatures = self
            .entries
            .iter()
            .map(|entry| entry.signature.as_str())
            .collect::<Vec<_>>();
        let unique = signatures.iter().copied().collect::<BTreeSet<_>>();
        if self.schema != FINALITY_REQUEST_SCHEMA
            || self.segment_id.is_empty()
            || !digest_is_sha256(&self.source_audit_sha256)
            || self.entries.len() > MAX_FINALITY_ENTRIES
            || signatures.windows(2).any(|pair| pair[0] >= pair[1])
            || unique.len() != signatures.len()
            || self.entries.iter().any(|entry| {
                !transaction_signature_is_valid(&entry.signature)
                    || entry.expected_slot == 0
                    || !digest_is_sha256(&entry.semantic_sha256)
            })
        {
            return Err(ReconciliationError::Invalid(
                "finality request identity, order, or bounds differ".to_owned(),
            ));
        }
        Ok(())
    }
}

impl FinalityEvidence {
    /// Validates one evidence document against its exact request and hashes.
    ///
    /// # Errors
    ///
    /// Returns an error for identity drift, reordered observations, invalid hashes,
    /// or an incorrect aggregate finality decision.
    pub fn validate(
        &self,
        request: &FinalityRequest,
        audit_sha256: &str,
        request_sha256: &str,
    ) -> Result<(), ReconciliationError> {
        let derived_observations =
            observations_from_rpc_responses(request, &self.raw_response_bodies)?;
        let observations_match = self.observations == derived_observations;
        let derived_all_finalized = self.observations.iter().all(|observation| {
            observation.observed_slot == Some(observation.expected_slot)
                && observation.confirmation_status.as_deref() == Some("finalized")
                && observation.transaction_error.is_null()
        });
        if self.schema != FINALITY_EVIDENCE_SCHEMA
            || self.segment_id != request.segment_id
            || self.source_audit_sha256 != audit_sha256
            || self.finality_request_sha256 != request_sha256
            || !credential_free_https_origin(&self.endpoint)
            || self.started_at_ns >= self.finished_at_ns
            || self.request_count != usize_u64(self.response_sha256.len())
            || self.response_sha256.len() != self.raw_response_bodies.len()
            || self
                .response_sha256
                .iter()
                .zip(&self.raw_response_bodies)
                .any(|(digest, body)| {
                    !digest_is_sha256(digest)
                        || *digest != format!("{:x}", Sha256::digest(body.as_bytes()))
                })
            || !observations_match
            || self.all_finalized != derived_all_finalized
        {
            return Err(ReconciliationError::Invalid(
                "finality evidence identity, response, or aggregate differs".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcEnvelope {
    jsonrpc: String,
    id: u64,
    #[serde(default)]
    result: Option<RpcResult>,
    #[serde(default)]
    error: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcResult {
    #[serde(rename = "context")]
    _context: Value,
    value: Vec<Option<RpcStatus>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcStatus {
    slot: u64,
    #[serde(rename = "confirmations")]
    _confirmations: Value,
    err: Value,
    #[serde(rename = "status")]
    _status: Value,
    #[serde(rename = "confirmationStatus")]
    confirmation_status: Option<String>,
}

#[derive(Debug)]
struct GapAnalysis {
    finality_entries: Vec<FinalityRequestEntry>,
    processed_only_slots: Vec<u64>,
    finalized_only_slots: Vec<u64>,
    missing_from_confirmed: u64,
    confirmed_mismatches: u64,
}

fn validate_audit_request(
    plan_sha256: &str,
    segment_id: &str,
    start_trim_seconds: u64,
    end_trim_seconds: u64,
) -> Result<(), ReconciliationError> {
    if !digest_is_sha256(plan_sha256) {
        return Err(ReconciliationError::Invalid(
            "generation plan SHA-256 is invalid".to_owned(),
        ));
    }
    if segment_id.is_empty() || start_trim_seconds < 1 || end_trim_seconds < 1 {
        return Err(ReconciliationError::Invalid(
            "segment and positive boundary trims are required".to_owned(),
        ));
    }
    Ok(())
}

fn load_segment_inputs(
    plan: &CaptureGenerationPlan,
    segment_id: &str,
) -> Result<Vec<LoadedCommitment>, ReconciliationError> {
    expand_capture_generation_plan(plan)?;
    let selected = plan
        .segments
        .iter()
        .filter(|segment| segment.segment_id == segment_id)
        .collect::<Vec<_>>();
    if selected.len() != 3 {
        return Err(ReconciliationError::Invalid(format!(
            "segment {segment_id:?} is not one commitment triple"
        )));
    }
    [
        Commitment::Processed,
        Commitment::Confirmed,
        Commitment::Finalized,
    ]
    .into_iter()
    .map(|commitment| {
        let segment = selected
            .iter()
            .find(|segment| segment.commitment == commitment)
            .copied()
            .ok_or_else(|| {
                ReconciliationError::Invalid(format!(
                    "segment {segment_id:?} lacks {}",
                    commitment_name(commitment)
                ))
            })?;
        load_commitment(plan, segment)
    })
    .collect()
}

fn interior_bounds(
    receipt: &CaptureReceipt,
    start_trim_seconds: u64,
    end_trim_seconds: u64,
) -> Result<(u64, u64), ReconciliationError> {
    let start_trim_ns = start_trim_seconds
        .checked_mul(1_000_000_000)
        .ok_or_else(|| ReconciliationError::Invalid("start trim overflows".to_owned()))?;
    let end_trim_ns = end_trim_seconds
        .checked_mul(1_000_000_000)
        .ok_or_else(|| ReconciliationError::Invalid("end trim overflows".to_owned()))?;
    let start = receipt
        .started_at_ns
        .checked_add(start_trim_ns)
        .ok_or_else(|| ReconciliationError::Invalid("interior start overflows".to_owned()))?;
    let end = receipt
        .finished_at_ns
        .checked_sub(end_trim_ns)
        .ok_or_else(|| ReconciliationError::Invalid("interior end underflows".to_owned()))?;
    if start >= end {
        return Err(ReconciliationError::Invalid(
            "boundary trims leave no closed interior".to_owned(),
        ));
    }
    Ok((start, end))
}

fn analyze_gaps(
    processed: &BTreeMap<String, EventObservation>,
    confirmed: &BTreeMap<String, EventObservation>,
    finalized: &BTreeMap<String, EventObservation>,
    interior_start_ns: u64,
    interior_end_ns: u64,
) -> Result<GapAnalysis, ReconciliationError> {
    let processed_only = processed
        .iter()
        .filter(|(signature, observation)| {
            in_window(
                observation.receive_wall_ns,
                interior_start_ns,
                interior_end_ns,
            ) && !finalized.contains_key(*signature)
        })
        .collect::<Vec<_>>();
    let mut finality_entries = Vec::new();
    let mut missing_from_confirmed = 0_u64;
    let mut confirmed_mismatches = 0_u64;
    for (signature, observation) in &processed_only {
        let Some(confirmed_observation) = confirmed.get(*signature) else {
            missing_from_confirmed = missing_from_confirmed.saturating_add(1);
            continue;
        };
        if !observations_match(observation, confirmed_observation) {
            confirmed_mismatches = confirmed_mismatches.saturating_add(1);
            continue;
        }
        finality_entries.push(FinalityRequestEntry {
            signature: (*signature).clone(),
            expected_slot: observation.slot,
            semantic_sha256: observation.semantic_sha256.clone(),
        });
    }
    finality_entries.sort_by(|left, right| left.signature.cmp(&right.signature));
    if finality_entries.len() > MAX_FINALITY_ENTRIES {
        return Err(ReconciliationError::Invalid(format!(
            "finality request exceeds {MAX_FINALITY_ENTRIES} signatures"
        )));
    }
    let finalized_only_slots = finalized
        .iter()
        .filter(|(signature, observation)| {
            in_window(
                observation.receive_wall_ns,
                interior_start_ns,
                interior_end_ns,
            ) && !processed.contains_key(*signature)
        })
        .map(|(_signature, observation)| observation.slot)
        .collect();
    Ok(GapAnalysis {
        finality_entries,
        processed_only_slots: processed_only
            .into_iter()
            .map(|(_signature, observation)| observation.slot)
            .collect(),
        finalized_only_slots,
        missing_from_confirmed,
        confirmed_mismatches,
    })
}

#[derive(Debug)]
struct LoadedCommitment {
    commitment: Commitment,
    capture_receipt_sha256: String,
    events_sha256: String,
    decode_receipt_sha256: String,
    capture_receipt: CaptureReceipt,
    decode_receipt: DecodeReceipt,
    events: BTreeMap<String, EventObservation>,
}

impl LoadedCommitment {
    fn is_healthy(&self) -> bool {
        self.capture_receipt.counters.connection_failures == 0
            && self.capture_receipt.counters.disconnections == 0
            && self.decode_receipt.transform_contract == TRANSFORM_CONTRACT
            && self.decode_receipt.schema == DECODE_RECEIPT_SCHEMA
            && !self.decode_receipt.qualification_blocked
            && self.decode_receipt.counters.unknown_pump_events == 0
            && self.decode_receipt.counters.truncated_transactions == 0
    }

    fn audit(&self) -> CommitmentAudit {
        CommitmentAudit {
            commitment: commitment_name(self.commitment).to_owned(),
            capture_receipt_sha256: self.capture_receipt_sha256.clone(),
            events_sha256: self.events_sha256.clone(),
            decode_receipt_sha256: self.decode_receipt_sha256.clone(),
            source_records: self.decode_receipt.counters.source_records,
            unique_source_transactions: self.decode_receipt.counters.unique_source_transactions,
            duplicate_source_records: self.decode_receipt.counters.duplicate_source_records,
            duplicate_signature_groups: self.decode_receipt.counters.duplicate_signature_groups,
            emitted_transactions: self.decode_receipt.counters.emitted_transactions,
            connection_failures: self.capture_receipt.counters.connection_failures,
            disconnections: self.capture_receipt.counters.disconnections,
            unknown_pump_events: self.decode_receipt.counters.unknown_pump_events,
            truncated_transactions: self.decode_receipt.counters.truncated_transactions,
            qualification_blocked: self.decode_receipt.qualification_blocked,
        }
    }
}

fn load_commitment(
    plan: &CaptureGenerationPlan,
    segment: &CaptureSegmentArtifacts,
) -> Result<LoadedCommitment, ReconciliationError> {
    let capture_receipt_path = plan
        .source_root
        .join(&segment.capture_receipt_relative_path);
    let events_path = plan.source_root.join(&segment.events_relative_path);
    let decode_receipt_path = plan.source_root.join(&segment.decode_receipt_relative_path);
    for path in [&capture_receipt_path, &events_path, &decode_receipt_path] {
        validate_input_file(path)
            .map_err(|error| ReconciliationError::Invalid(error.to_string()))?;
    }
    let capture_receipt: CaptureReceipt = read_json(&capture_receipt_path)?;
    let decode_receipt: DecodeReceipt = read_json(&decode_receipt_path)?;
    if capture_receipt.selection.commitment != segment.commitment
        || decode_receipt.source_commitment != segment.commitment
    {
        return Err(ReconciliationError::Invalid(format!(
            "{} receipt commitment differs",
            commitment_name(segment.commitment)
        )));
    }
    if decode_receipt.schema != DECODE_RECEIPT_SCHEMA
        || decode_receipt.transform_contract != TRANSFORM_CONTRACT
    {
        return Err(ReconciliationError::Invalid(format!(
            "{} decoded artifact is not replay-deduplicating v2",
            commitment_name(segment.commitment)
        )));
    }
    let events = read_events(&events_path, decode_receipt.counters.emitted_transactions)?;
    Ok(LoadedCommitment {
        commitment: segment.commitment,
        capture_receipt_sha256: sha256(&capture_receipt_path)?,
        events_sha256: sha256(&events_path)?,
        decode_receipt_sha256: sha256(&decode_receipt_path)?,
        capture_receipt,
        decode_receipt,
        events,
    })
}

fn read_events(
    path: &Path,
    expected_records: u64,
) -> Result<BTreeMap<String, EventObservation>, ReconciliationError> {
    let file = File::open(path).map_err(|source| ReconciliationError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let decoder =
        zstd::stream::read::Decoder::new(file).map_err(|source| ReconciliationError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let mut reader = BufReader::new(decoder);
    let mut events = BTreeMap::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader
            .by_ref()
            .take(u64::try_from(MAX_EVENT_RECORD_BYTES + 1).expect("record limit fits u64"))
            .read_until(b'\n', &mut line)
            .map_err(|source| ReconciliationError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if read == 0 {
            break;
        }
        if line.len() > MAX_EVENT_RECORD_BYTES {
            return Err(ReconciliationError::Invalid(format!(
                "decoded event record exceeds {MAX_EVENT_RECORD_BYTES} bytes"
            )));
        }
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        if line.is_empty() {
            return Err(ReconciliationError::Invalid(
                "decoded artifact contains an empty record".to_owned(),
            ));
        }
        let record: DecodedTransactionRecord =
            serde_json::from_slice(&line).map_err(|source| ReconciliationError::Json {
                path: path.to_path_buf(),
                source,
            })?;
        if record.schema != TRANSFORM_CONTRACT
            || record.receive_wall_ns == 0
            || record.connection_epoch == 0
            || record.connection_sequence == 0
            || record.slot == 0
            || record.signature.is_empty()
        {
            return Err(ReconciliationError::Invalid(
                "decoded event identity is invalid".to_owned(),
            ));
        }
        let semantic_sha256 = record.semantic_sha256()?;
        let observation = EventObservation {
            receive_wall_ns: record.receive_wall_ns,
            slot: record.slot,
            semantic_sha256,
        };
        if events
            .insert(record.signature.clone(), observation)
            .is_some()
        {
            return Err(ReconciliationError::Invalid(format!(
                "decoded v2 artifact repeats signature {}",
                record.signature
            )));
        }
    }
    if usize_u64(events.len()) != expected_records {
        return Err(ReconciliationError::Invalid(format!(
            "decoded record count {} differs from receipt {expected_records}",
            events.len()
        )));
    }
    Ok(events)
}

impl DecodedTransactionRecord {
    fn semantic_sha256(&self) -> Result<String, ReconciliationError> {
        #[derive(Serialize)]
        struct Projection<'a> {
            schema: &'a str,
            slot: u64,
            signature: &'a str,
            events: &'a Value,
            known_non_economic_events: &'a BTreeMap<String, u64>,
            unknown_pump_events: &'a [Value],
            pump_program_data_lines: u64,
            foreign_program_data_lines: u64,
            log_truncated: bool,
        }
        let projection = Projection {
            schema: &self.schema,
            slot: self.slot,
            signature: &self.signature,
            events: &self.events,
            known_non_economic_events: &self.known_non_economic_events,
            unknown_pump_events: &self.unknown_pump_events,
            pump_program_data_lines: self.pump_program_data_lines,
            foreign_program_data_lines: self.foreign_program_data_lines,
            log_truncated: self.log_truncated,
        };
        let bytes =
            serde_json::to_vec(&projection).map_err(|source| ReconciliationError::Json {
                path: PathBuf::from("<decoded-semantic-projection>"),
                source,
            })?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}

fn compare_overlap(
    left: &BTreeMap<String, EventObservation>,
    right: &BTreeMap<String, EventObservation>,
) -> OverlapAudit {
    let mut signatures = 0_u64;
    let mut mismatches = 0_u64;
    for (signature, left_observation) in left {
        let Some(right_observation) = right.get(signature) else {
            continue;
        };
        signatures = signatures.saturating_add(1);
        if !observations_match(left_observation, right_observation) {
            mismatches = mismatches.saturating_add(1);
        }
    }
    OverlapAudit {
        signatures,
        semantic_or_slot_mismatches: mismatches,
    }
}

fn observations_match(left: &EventObservation, right: &EventObservation) -> bool {
    left.slot == right.slot && left.semantic_sha256 == right.semantic_sha256
}

const fn in_window(value: u64, start: u64, end: u64) -> bool {
    value >= start && value <= end
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ReconciliationError> {
    serde_json::from_reader(File::open(path).map_err(|source| ReconciliationError::Io {
        path: path.to_path_buf(),
        source,
    })?)
    .map_err(|source| ReconciliationError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn sha256(path: &Path) -> Result<String, ReconciliationError> {
    sha256_file(path).map_err(|error| ReconciliationError::Invalid(error.to_string()))
}

fn transaction_signature_is_valid(signature: &str) -> bool {
    signature.len() <= 128
        && bs58::decode(signature)
            .into_vec()
            .is_ok_and(|bytes| bytes.len() == 64)
}

fn credential_free_https_origin(endpoint: &str) -> bool {
    Url::parse(endpoint).is_ok_and(|parsed| {
        parsed.scheme() == "https"
            && parsed.host_str().is_some()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && matches!(parsed.path(), "" | "/")
    })
}

fn canonical_pretty_json<T: Serialize>(value: &T) -> Result<Vec<u8>, ReconciliationError> {
    let mut bytes =
        serde_json::to_vec_pretty(value).map_err(|source| ReconciliationError::Json {
            path: PathBuf::from("<generated-json>"),
            source,
        })?;
    bytes.push(b'\n');
    Ok(bytes)
}

const fn commitment_name(commitment: Commitment) -> &'static str {
    match commitment {
        Commitment::Processed => "processed",
        Commitment::Confirmed => "confirmed",
        Commitment::Finalized => "finalized",
    }
}

fn usize_u64(value: usize) -> u64 {
    u64::try_from(value).expect("usize fits u64")
}

#[cfg(test)]
mod tests {
    use super::{
        CommitmentAudit, EventObservation, FINALITY_EVIDENCE_SCHEMA, FINALITY_REQUEST_SCHEMA,
        FinalityEvidence, FinalityObservation, FinalityRequest, FinalityRequestEntry,
        FinalizedOnlyAudit, OverlapAudit, ProcessedOnlyAudit, SOURCE_AUDIT_SCHEMA,
        SourceAuditReport, analyze_gaps,
    };
    use crate::TRANSFORM_CONTRACT;
    use serde_json::Value;
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeMap;

    #[test]
    fn finality_evidence_recomputes_the_aggregate_decision() {
        let signature = bs58::encode([1_u8; 64]).into_string();
        let request = FinalityRequest {
            schema: FINALITY_REQUEST_SCHEMA.to_owned(),
            segment_id: "segment-1".to_owned(),
            source_audit_sha256: "a".repeat(64),
            offline_reconcilable: true,
            entries: vec![FinalityRequestEntry {
                signature: signature.clone(),
                expected_slot: 42,
                semantic_sha256: "b".repeat(64),
            }],
        };
        let raw_response = serde_json::to_string(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "context": {"slot": 50, "apiVersion": "3.1.8"},
                "value": [{
                    "slot": 42,
                    "confirmations": null,
                    "err": null,
                    "status": {"Ok": null},
                    "confirmationStatus": "finalized"
                }]
            }
        }))
        .expect("encode response");
        let mut evidence = FinalityEvidence {
            schema: FINALITY_EVIDENCE_SCHEMA.to_owned(),
            segment_id: "segment-1".to_owned(),
            source_audit_sha256: "a".repeat(64),
            finality_request_sha256: "c".repeat(64),
            endpoint: "https://api.mainnet-beta.solana.com".to_owned(),
            started_at_ns: 1,
            finished_at_ns: 2,
            request_count: 1,
            response_sha256: vec![format!("{:x}", Sha256::digest(raw_response.as_bytes()))],
            raw_response_bodies: vec![raw_response],
            observations: vec![FinalityObservation {
                signature,
                expected_slot: 42,
                observed_slot: Some(42),
                confirmation_status: Some("finalized".to_owned()),
                transaction_error: Value::Null,
            }],
            all_finalized: true,
        };
        evidence
            .validate(&request, &"a".repeat(64), &"c".repeat(64))
            .expect("valid finality evidence");

        evidence.observations[0].observed_slot = Some(43);
        assert!(
            evidence
                .validate(&request, &"a".repeat(64), &"c".repeat(64))
                .is_err()
        );
    }

    #[test]
    fn offline_gap_analysis_requests_only_matching_confirmed_signatures() {
        let matched = EventObservation {
            receive_wall_ns: 50,
            slot: 42,
            semantic_sha256: "a".repeat(64),
        };
        let processed = BTreeMap::from([
            ("finalized".to_owned(), matched.clone()),
            ("gap".to_owned(), matched.clone()),
        ]);
        let confirmed = processed.clone();
        let finalized = BTreeMap::from([("finalized".to_owned(), matched)]);

        let gaps =
            analyze_gaps(&processed, &confirmed, &finalized, 1, 100).expect("analyze matching gap");

        assert_eq!(gaps.finality_entries.len(), 1);
        assert_eq!(gaps.finality_entries[0].signature, "gap");
        assert_eq!(gaps.processed_only_slots, vec![42]);
        assert!(gaps.finalized_only_slots.is_empty());
        assert_eq!(gaps.missing_from_confirmed, 0);
        assert_eq!(gaps.confirmed_mismatches, 0);
    }

    #[test]
    fn source_audit_recomputes_counters_and_decision() {
        let commitment = |name: &str| CommitmentAudit {
            commitment: name.to_owned(),
            capture_receipt_sha256: "a".repeat(64),
            events_sha256: "b".repeat(64),
            decode_receipt_sha256: "c".repeat(64),
            source_records: 1,
            unique_source_transactions: 1,
            duplicate_source_records: 0,
            duplicate_signature_groups: 0,
            emitted_transactions: 1,
            connection_failures: 0,
            disconnections: 0,
            unknown_pump_events: 0,
            truncated_transactions: 0,
            qualification_blocked: false,
        };
        let mut audit = SourceAuditReport {
            schema: SOURCE_AUDIT_SCHEMA.to_owned(),
            segment_id: "segment-1".to_owned(),
            generation_plan_sha256: "d".repeat(64),
            transform_contract: TRANSFORM_CONTRACT.to_owned(),
            interior_start_ns: 1,
            interior_end_ns: 2,
            commitments: ["processed", "confirmed", "finalized"]
                .map(commitment)
                .into(),
            processed_confirmed: OverlapAudit {
                signatures: 1,
                semantic_or_slot_mismatches: 0,
            },
            processed_finalized: OverlapAudit {
                signatures: 1,
                semantic_or_slot_mismatches: 0,
            },
            processed_only: ProcessedOnlyAudit {
                signatures: 0,
                missing_from_confirmed: 0,
                confirmed_semantic_or_slot_mismatches: 0,
                minimum_slot: None,
                maximum_slot: None,
            },
            finalized_only: FinalizedOnlyAudit {
                signatures: 0,
                minimum_slot: None,
                maximum_slot: None,
            },
            offline_reconcilable: true,
        };
        audit.validate().expect("valid derived audit");

        audit.offline_reconcilable = false;
        assert!(audit.validate().is_err());
        audit.offline_reconcilable = true;
        audit.commitments[0].duplicate_source_records = 1;
        assert!(audit.validate().is_err());
    }
}
