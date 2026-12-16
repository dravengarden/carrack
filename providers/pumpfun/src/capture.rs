//! Stable raw-record contract shared by Pump.fun capture and decoding stages.

use crate::realtime::{Commitment, RealtimeSelection};
use crate::source::{OFFICIAL_DOCS_REVISION, PUMP_IDL_SHA256, Program};
use crate::{TRANSFORM_CONTRACT, TRANSFORM_CONTRACT_V1};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use thiserror::Error;

/// Schema identity for one preserved successful Solana log notification.
pub const SOLANA_LOG_RECORD_SCHEMA: &str = "carrack-pumpfun-solana-log-record/v1";
/// Schema identity for one finite exploratory capture receipt.
pub const CAPTURE_RECEIPT_SCHEMA: &str = "carrack-pumpfun-exploratory-capture-receipt/v1";
/// Legacy schema identity for one replay-preserving Pump event-decode receipt.
pub const DECODE_RECEIPT_SCHEMA_V1: &str = "carrack-pumpfun-event-decode-receipt/v1";
/// Schema identity for one deterministic replay-deduplicating Pump event-decode receipt.
pub const DECODE_RECEIPT_SCHEMA: &str = "carrack-pumpfun-event-decode-receipt/v2";

/// Complete successful notification plus causal receive coordinates.
///
/// The string type is generic so the recorder can serialize borrowed text
/// without copying while downstream transforms deserialize owned strings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SolanaLogRecord<S> {
    /// Raw record schema identity.
    pub schema: S,
    /// Wall-clock receive time in Unix nanoseconds.
    pub receive_wall_ns: u64,
    /// Monotonic connection number within the finite capture.
    pub connection_epoch: u64,
    /// Monotonic message number within the connection.
    pub connection_sequence: u64,
    /// Selected program whose subscription delivered the notification.
    pub program: Program,
    /// Solana slot from the notification envelope.
    pub slot: u64,
    /// Transaction signature from the notification envelope.
    pub signature: S,
    /// Exact complete WebSocket text payload, recoverable from this JSON string.
    pub payload: S,
}

/// Auditable aggregate evidence for one finite capture.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureCounters {
    /// WebSocket connection attempts.
    pub connection_attempts: u64,
    /// Failed or timed-out connection attempts.
    pub connection_failures: u64,
    /// Connections lost before the finite deadline.
    pub disconnections: u64,
    /// Complete JSON-RPC text messages received.
    pub input_text_messages: u64,
    /// Bytes across complete JSON-RPC text messages.
    pub input_text_bytes: u64,
    /// Successful transaction notifications preserved in the raw artifact.
    pub accepted_notifications: u64,
    /// Original payload bytes for preserved notifications.
    pub accepted_payload_bytes: u64,
    /// Failed transaction notifications retained only in aggregate.
    pub failed_notifications: u64,
    /// Original payload bytes for aggregated failed notifications.
    pub failed_payload_bytes: u64,
    /// Valid JSON-RPC messages outside the subscription data path.
    pub ignored_messages: u64,
    /// All `Program data:` lines observed in accepted notifications.
    pub program_data_lines: u64,
    /// Preserved notification counts by selected program.
    pub accepted_by_program: BTreeMap<Program, u64>,
}

/// Complete counters emitted by one deterministic Pump event transform.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecodeCounters {
    /// Raw source records consumed by the transform.
    pub source_records: u64,
    /// Distinct source transaction signatures admitted to the transform.
    #[serde(default)]
    pub unique_source_transactions: u64,
    /// Exact replay records omitted after their first source transaction.
    #[serde(default)]
    pub duplicate_source_records: u64,
    /// Distinct signatures with at least one exact replay record.
    #[serde(default)]
    pub duplicate_signature_groups: u64,
    /// Decoded transactions containing event or gap evidence.
    pub emitted_transactions: u64,
    /// Economic events emitted across all transactions.
    pub economic_events: u64,
    /// Economic event counts by stable event kind.
    pub event_type_counts: BTreeMap<String, u64>,
    /// Pinned non-economic events intentionally excluded from output economics.
    pub known_non_economic_events: u64,
    /// Pump-attributed discriminators absent from the pinned IDL.
    pub unknown_pump_events: u64,
    /// Pump-attributed `Program data:` lines inspected by the transform.
    pub pump_program_data_lines: u64,
    /// Nested foreign-program event lines ignored by the transform.
    pub foreign_program_data_lines: u64,
    /// Transactions whose invocation trace was explicitly or structurally truncated.
    pub truncated_transactions: u64,
}

/// Complete selection, source-file identity, and counters for a finite capture.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureReceipt {
    /// Receipt schema identity.
    pub schema: String,
    /// Explicit non-production status.
    pub exploratory_only: bool,
    /// Capture start in Unix nanoseconds.
    pub started_at_ns: u64,
    /// Capture finish in Unix nanoseconds.
    pub finished_at_ns: u64,
    /// Requested finite runtime ceiling.
    pub maximum_runtime_seconds: u64,
    /// SHA-256 of the canonical selection JSON.
    pub selection_sha256: String,
    /// Exact endpoint, commitment, programs, and IDL identities.
    pub selection: RealtimeSelection,
    /// Absolute raw-artifact path at capture time.
    pub output_path: String,
    /// Raw-artifact encoding identity.
    pub output_format: String,
    /// Compressed raw-artifact bytes.
    pub output_bytes: u64,
    /// SHA-256 of the complete compressed raw artifact.
    pub output_sha256: String,
    /// Aggregate capture evidence.
    pub counters: CaptureCounters,
}

/// Exact source, transform, output, and quality evidence for decoded events.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecodeReceipt {
    /// Decode receipt schema identity.
    pub schema: String,
    /// Explicit non-production status.
    pub exploratory_only: bool,
    /// Whether source or transform gap evidence blocks qualification.
    pub qualification_blocked: bool,
    /// Versioned provider transform identity.
    pub transform_contract: String,
    /// Reviewed official documentation revision.
    pub official_docs_revision: String,
    /// SHA-256 identity of the pinned Pump IDL.
    pub pump_idl_sha256: String,
    /// Absolute capture-receipt path used by the transform.
    pub source_capture_receipt_path: String,
    /// SHA-256 identity of the exact capture receipt.
    pub source_capture_receipt_sha256: String,
    /// Canonical source-selection digest copied from the capture receipt.
    pub source_selection_sha256: String,
    /// Solana commitment copied from the capture receipt.
    pub source_commitment: Commitment,
    /// Absolute raw-capture path consumed by the transform.
    pub source_path: String,
    /// Exact raw-capture byte length.
    pub source_bytes: u64,
    /// SHA-256 identity of the exact raw capture.
    pub source_sha256: String,
    /// Absolute decoded-event artifact path.
    pub output_path: String,
    /// Decoded-event artifact encoding identity.
    pub output_format: String,
    /// Exact decoded-event artifact byte length.
    pub output_bytes: u64,
    /// SHA-256 identity of the decoded-event artifact.
    pub output_sha256: String,
    /// Complete deterministic transform counters.
    pub counters: DecodeCounters,
}

/// Invalid raw capture record or receipt binding.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum CaptureContractError {
    /// The artifact cannot be admitted to a deterministic transform.
    #[error("invalid Pump.fun capture contract: {0}")]
    Invalid(String),
}

impl<S: AsRef<str>> SolanaLogRecord<S> {
    /// Verifies schema and non-empty causal coordinates before decoding.
    ///
    /// # Errors
    ///
    /// Returns an error for a foreign schema or missing identity/payload.
    pub fn validate(&self) -> Result<(), CaptureContractError> {
        if self.schema.as_ref() != SOLANA_LOG_RECORD_SCHEMA {
            return Err(CaptureContractError::Invalid(format!(
                "unsupported schema {:?}",
                self.schema.as_ref()
            )));
        }
        if self.connection_epoch == 0
            || self.connection_sequence == 0
            || self.signature.as_ref().is_empty()
            || self.payload.as_ref().is_empty()
        {
            return Err(CaptureContractError::Invalid(
                "connection coordinates, signature, and payload must be present".to_owned(),
            ));
        }
        Ok(())
    }
}

impl CaptureReceipt {
    /// Verifies the receipt's internal selection and finite-capture invariants.
    ///
    /// # Errors
    ///
    /// Returns an error when identity, time, retention, or digest evidence differs.
    pub fn validate(&self) -> Result<(), CaptureContractError> {
        self.selection
            .validate()
            .map_err(|error| CaptureContractError::Invalid(error.to_string()))?;
        let selection_sha256 = self
            .selection
            .semantic_digest()
            .map_err(|error| CaptureContractError::Invalid(error.to_string()))?;
        let selected_programs = self
            .selection
            .programs
            .iter()
            .map(|binding| binding.program)
            .collect::<BTreeSet<_>>();
        let accepted_by_program = self
            .counters
            .accepted_by_program
            .values()
            .copied()
            .sum::<u64>();
        let classified_notifications = self
            .counters
            .accepted_notifications
            .saturating_add(self.counters.failed_notifications);
        let classified_bytes = self
            .counters
            .accepted_payload_bytes
            .saturating_add(self.counters.failed_payload_bytes);
        if self.schema != CAPTURE_RECEIPT_SCHEMA
            || !self.exploratory_only
            || !(10..=3_600).contains(&self.maximum_runtime_seconds)
            || self.started_at_ns >= self.finished_at_ns
            || self.selection_sha256 != selection_sha256
            || self.output_format != "jsonl.zst"
            || !Path::new(&self.output_path).is_absolute()
            || self.output_bytes == 0
            || !digest_is_sha256(&self.output_sha256)
            || self.counters.accepted_notifications == 0
            || self.counters.connection_attempts == 0
            || self.counters.connection_failures > self.counters.connection_attempts
            || accepted_by_program != self.counters.accepted_notifications
            || self
                .counters
                .accepted_by_program
                .keys()
                .any(|program| !selected_programs.contains(program))
            || classified_notifications > self.counters.input_text_messages
            || classified_bytes > self.counters.input_text_bytes
        {
            return Err(CaptureContractError::Invalid(
                "receipt identity, finite interval, digest, or retention evidence differs"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Binds this receipt to one exact raw artifact before decoding.
    ///
    /// # Errors
    ///
    /// Returns an error when path, byte length, SHA-256, or accepted-record count differs.
    pub fn validate_source(
        &self,
        path: &Path,
        bytes: u64,
        sha256: &str,
    ) -> Result<(), CaptureContractError> {
        self.validate()?;
        if self.output_path != path.display().to_string()
            || self.output_bytes != bytes
            || self.output_sha256 != sha256
        {
            return Err(CaptureContractError::Invalid(
                "receipt does not bind the selected raw artifact".to_owned(),
            ));
        }
        Ok(())
    }
}

impl DecodeReceipt {
    /// Verifies transform identity and its exact binding to one capture receipt.
    ///
    /// # Errors
    ///
    /// Returns an error when source, transform, output, counters, or gap status differ.
    pub fn validate(
        &self,
        capture_receipt: &CaptureReceipt,
        capture_receipt_path: &Path,
        capture_receipt_sha256: &str,
    ) -> Result<(), CaptureContractError> {
        capture_receipt.validate()?;
        let event_count = self
            .counters
            .event_type_counts
            .values()
            .try_fold(0_u64, |total, count| total.checked_add(*count))
            .ok_or_else(|| {
                CaptureContractError::Invalid("decode event counters overflow u64".to_owned())
            })?;
        let classified_program_data = self
            .counters
            .economic_events
            .checked_add(self.counters.known_non_economic_events)
            .and_then(|count| count.checked_add(self.counters.unknown_pump_events))
            .ok_or_else(|| {
                CaptureContractError::Invalid(
                    "decode program-data counters overflow u64".to_owned(),
                )
            })?;
        let legacy_contract = self.schema == DECODE_RECEIPT_SCHEMA_V1
            && self.transform_contract == TRANSFORM_CONTRACT_V1;
        let replay_deduplicating_contract =
            self.schema == DECODE_RECEIPT_SCHEMA && self.transform_contract == TRANSFORM_CONTRACT;
        let source_partition_is_valid = if legacy_contract {
            self.counters.unique_source_transactions == 0
                && self.counters.duplicate_source_records == 0
                && self.counters.duplicate_signature_groups == 0
        } else if replay_deduplicating_contract {
            self.counters.unique_source_transactions > 0
                && self
                    .counters
                    .unique_source_transactions
                    .checked_add(self.counters.duplicate_source_records)
                    == Some(self.counters.source_records)
                && self.counters.duplicate_signature_groups
                    <= self.counters.duplicate_source_records
                && (self.counters.duplicate_source_records == 0)
                    == (self.counters.duplicate_signature_groups == 0)
        } else {
            false
        };
        let qualification_blocked = self.counters.unknown_pump_events > 0
            || self.counters.truncated_transactions > 0
            || capture_receipt.counters.connection_failures > 0
            || capture_receipt.counters.disconnections > 0;
        if !self.exploratory_only
            || !source_partition_is_valid
            || self.qualification_blocked != qualification_blocked
            || self.official_docs_revision != OFFICIAL_DOCS_REVISION
            || self.pump_idl_sha256 != PUMP_IDL_SHA256
            || self.source_capture_receipt_path != capture_receipt_path.display().to_string()
            || self.source_capture_receipt_sha256 != capture_receipt_sha256
            || self.source_selection_sha256 != capture_receipt.selection_sha256
            || self.source_commitment != capture_receipt.selection.commitment
            || self.source_path != capture_receipt.output_path
            || self.source_bytes != capture_receipt.output_bytes
            || self.source_sha256 != capture_receipt.output_sha256
            || self.output_format != "jsonl.zst"
            || !Path::new(&self.output_path).is_absolute()
            || self.output_bytes == 0
            || !digest_is_sha256(&self.output_sha256)
            || self.counters.source_records != capture_receipt.counters.accepted_notifications
            || self.counters.emitted_transactions
                > if legacy_contract {
                    self.counters.source_records
                } else {
                    self.counters.unique_source_transactions
                }
            || self.counters.economic_events != event_count
            || self.counters.pump_program_data_lines != classified_program_data
            || self.counters.truncated_transactions > self.counters.emitted_transactions
        {
            return Err(CaptureContractError::Invalid(
                "decode receipt identity, source binding, counters, or gap status differs"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Binds this receipt to one exact decoded-event artifact.
    ///
    /// # Errors
    ///
    /// Returns an error when path, byte length, or SHA-256 differs.
    pub fn validate_output(
        &self,
        path: &Path,
        bytes: u64,
        sha256: &str,
    ) -> Result<(), CaptureContractError> {
        if self.output_path != path.display().to_string()
            || self.output_bytes != bytes
            || self.output_sha256 != sha256
        {
            return Err(CaptureContractError::Invalid(
                "decode receipt does not bind the decoded-event artifact".to_owned(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn digest_is_sha256(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::{
        CAPTURE_RECEIPT_SCHEMA, CaptureCounters, CaptureReceipt, SOLANA_LOG_RECORD_SCHEMA,
        SolanaLogRecord,
    };
    use crate::realtime::RealtimeSelection;
    use crate::source::Program;
    use std::collections::BTreeMap;
    use std::path::Path;

    #[test]
    fn borrowed_and_owned_records_share_one_schema() {
        let borrowed = SolanaLogRecord {
            schema: SOLANA_LOG_RECORD_SCHEMA,
            receive_wall_ns: 1,
            connection_epoch: 2,
            connection_sequence: 3,
            program: Program::Pump,
            slot: 4,
            signature: "signature",
            payload: "payload",
        };
        borrowed.validate().expect("valid borrowed record");
        let encoded = serde_json::to_vec(&borrowed).expect("encode record");
        let owned: SolanaLogRecord<String> =
            serde_json::from_slice(&encoded).expect("decode owned record");
        owned.validate().expect("valid owned record");
        assert_eq!(owned.payload, "payload");
    }

    #[test]
    fn receipt_binds_selection_and_exact_raw_artifact() {
        let selection =
            RealtimeSelection::development("wss://api.mainnet.solana.com".to_owned(), false)
                .expect("valid selection");
        let receipt = CaptureReceipt {
            schema: CAPTURE_RECEIPT_SCHEMA.to_owned(),
            exploratory_only: true,
            started_at_ns: 1,
            finished_at_ns: 2,
            maximum_runtime_seconds: 30,
            selection_sha256: selection.semantic_digest().expect("selection digest"),
            selection,
            output_path: "/data/raw.jsonl.zst".to_owned(),
            output_format: "jsonl.zst".to_owned(),
            output_bytes: 3,
            output_sha256: "a".repeat(64),
            counters: CaptureCounters {
                connection_attempts: 1,
                input_text_messages: 1,
                accepted_notifications: 1,
                accepted_by_program: BTreeMap::from([(Program::Pump, 1)]),
                ..CaptureCounters::default()
            },
        };
        receipt
            .validate_source(Path::new("/data/raw.jsonl.zst"), 3, &"a".repeat(64))
            .expect("bound receipt");
        assert!(
            receipt
                .validate_source(Path::new("/data/other.jsonl.zst"), 3, &"a".repeat(64))
                .is_err()
        );
    }
}
