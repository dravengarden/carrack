//! Pump.fun ownership of Solana log subscriptions and envelope classification.

use crate::source::{OFFICIAL_DOCS_REVISION, Program};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use url::Url;

/// Schema identity for one immutable Solana logs selection.
pub const SELECTION_SCHEMA: &str = "carrack-pumpfun-solana-logs-selection/v1";
/// Maximum accepted Solana WebSocket text payload.
pub const MAX_NOTIFICATION_BYTES: usize = 16 * 1024 * 1024;
const PROGRAM_DATA_PREFIX: &str = "Program data: ";

/// Solana commitment used for causal event availability.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Commitment {
    /// Lowest-latency observation, requiring later fork reconciliation.
    Processed,
    /// Cluster-confirmed observation used by the initial research recorder.
    Confirmed,
    /// Finalized observation, which is too delayed for the earliest signals.
    Finalized,
}

impl Commitment {
    const fn wire_name(self) -> &'static str {
        match self {
            Self::Processed => "processed",
            Self::Confirmed => "confirmed",
            Self::Finalized => "finalized",
        }
    }
}

/// Exact official IDL identity bound to one selected program.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdlBinding {
    /// Selected Pump.fun program.
    pub program: Program,
    /// Deployed Solana address.
    pub program_id: String,
    /// SHA-256 of the pinned official IDL bytes.
    pub idl_sha256: String,
}

/// Immutable provider-owned selection consumed by the exploratory collector.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RealtimeSelection {
    /// Selection schema identity.
    pub schema: String,
    /// WebSocket endpoint without embedded credentials.
    pub endpoint: String,
    /// Requested Solana commitment.
    pub commitment: Commitment,
    /// Reviewed official documentation revision.
    pub official_docs_revision: String,
    /// Canonically ordered program and IDL bindings.
    pub programs: Vec<IdlBinding>,
    /// Successful notifications are preserved byte-for-byte inside capture records.
    pub preserve_successful_notifications: bool,
    /// Failed notifications are represented by bounded aggregate counters.
    pub aggregate_failed_notifications: bool,
}

/// One exact JSON-RPC subscription message and its semantic owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubscriptionRequest {
    /// Local JSON-RPC request identifier.
    pub request_id: u64,
    /// Program selected by the request.
    pub program: Program,
    /// Exact text bytes sent after the WebSocket opens.
    pub payload: String,
}

/// Stable metadata extracted from one logs notification without decoding IDL events.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogNotificationMetadata {
    /// Program associated with the server subscription identifier.
    pub program: Program,
    /// Solana slot reported by the notification.
    pub slot: u64,
    /// Transaction signature reported by the notification.
    pub signature: String,
    /// Number of exact Anchor event payload lines in the transaction logs.
    pub program_data_lines: u64,
}

/// Provider decision for one complete Solana WebSocket text message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MessageDisposition {
    /// Server acknowledgement binding a local request to a remote subscription.
    SubscriptionAcknowledgement {
        /// Local JSON-RPC request identifier.
        request_id: u64,
        /// Server-issued subscription identifier.
        subscription_id: u64,
    },
    /// A successful transaction notification whose original bytes must be retained.
    Accepted(LogNotificationMetadata),
    /// A failed transaction represented only in aggregate capture evidence.
    RejectedFailed(LogNotificationMetadata),
    /// A valid but irrelevant JSON-RPC control message.
    Ignored,
}

/// Invalid selection or malformed remote message.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum RealtimeError {
    /// Local selection or remote envelope violates the provider contract.
    #[error("invalid Pump.fun realtime input: {0}")]
    Invalid(String),
    /// Solana RPC returned an explicit JSON-RPC error.
    #[error("Solana RPC rejected the Pump.fun subscription: {0}")]
    Remote(String),
}

impl RealtimeSelection {
    /// Builds the bounded selection used for an unauthenticated development sample.
    ///
    /// # Errors
    ///
    /// Returns an error when the endpoint is not a credential-free WSS URL.
    pub fn development(endpoint: String, include_pump_amm: bool) -> Result<Self, RealtimeError> {
        Self::exploratory(endpoint, include_pump_amm, Commitment::Confirmed)
    }

    /// Builds a bounded selection with one explicit exploratory commitment.
    ///
    /// # Errors
    ///
    /// Returns an error when the endpoint is not a credential-free WSS URL.
    pub fn exploratory(
        endpoint: String,
        include_pump_amm: bool,
        commitment: Commitment,
    ) -> Result<Self, RealtimeError> {
        let selected = if include_pump_amm {
            vec![Program::Pump, Program::PumpAmm]
        } else {
            vec![Program::Pump]
        };
        let selection = Self {
            schema: SELECTION_SCHEMA.to_owned(),
            endpoint,
            commitment,
            official_docs_revision: OFFICIAL_DOCS_REVISION.to_owned(),
            programs: selected
                .into_iter()
                .map(|program| IdlBinding {
                    program,
                    program_id: program.program_id().to_owned(),
                    idl_sha256: program.idl_sha256().to_owned(),
                })
                .collect(),
            preserve_successful_notifications: true,
            aggregate_failed_notifications: true,
        };
        selection.validate()?;
        Ok(selection)
    }

    /// Validates canonical membership and the credential boundary.
    ///
    /// # Errors
    ///
    /// Returns an error when any identity, ordering, endpoint, or retention rule differs.
    pub fn validate(&self) -> Result<(), RealtimeError> {
        if self.schema != SELECTION_SCHEMA
            || self.official_docs_revision != OFFICIAL_DOCS_REVISION
            || !self.preserve_successful_notifications
            || !self.aggregate_failed_notifications
        {
            return Err(RealtimeError::Invalid(
                "schema, upstream revision, or retention policy differs".to_owned(),
            ));
        }
        let endpoint = Url::parse(&self.endpoint)
            .map_err(|error| RealtimeError::Invalid(format!("endpoint is invalid: {error}")))?;
        if endpoint.scheme() != "wss"
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.path() != "/"
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(RealtimeError::Invalid(
                "endpoint must be a credential-free wss URL".to_owned(),
            ));
        }
        let programs = self
            .programs
            .iter()
            .map(|binding| binding.program)
            .collect::<Vec<_>>();
        if programs != [Program::Pump] && programs != [Program::Pump, Program::PumpAmm] {
            return Err(RealtimeError::Invalid(
                "programs must be canonical Pump or Pump plus PumpSwap membership".to_owned(),
            ));
        }
        let unique = programs.iter().copied().collect::<BTreeSet<_>>();
        if unique.len() != self.programs.len()
            || self.programs.iter().any(|binding| {
                binding.program_id != binding.program.program_id()
                    || binding.idl_sha256 != binding.program.idl_sha256()
            })
        {
            return Err(RealtimeError::Invalid(
                "program address or IDL identity differs from the pinned source".to_owned(),
            ));
        }
        Ok(())
    }

    /// Constructs deterministic JSON-RPC request bytes in canonical program order.
    ///
    /// # Errors
    ///
    /// Returns an error when the selection is invalid or serialization fails.
    pub fn subscription_requests(&self) -> Result<Vec<SubscriptionRequest>, RealtimeError> {
        self.validate()?;
        self.programs
            .iter()
            .enumerate()
            .map(|(index, binding)| {
                let request_id = u64::try_from(index + 1).map_err(|_| {
                    RealtimeError::Invalid("subscription count exceeded u64".to_owned())
                })?;
                let payload = serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "logsSubscribe",
                    "params": [
                        {"mentions": [binding.program_id.as_str()]},
                        {"commitment": self.commitment.wire_name()},
                    ],
                }))
                .map_err(|error| {
                    RealtimeError::Invalid(format!("serialize subscription: {error}"))
                })?;
                Ok(SubscriptionRequest {
                    request_id,
                    program: binding.program,
                    payload,
                })
            })
            .collect()
    }

    /// Returns the SHA-256 of the compact deterministic selection JSON.
    ///
    /// # Errors
    ///
    /// Returns an error when the selection is invalid or cannot be serialized.
    pub fn semantic_digest(&self) -> Result<String, RealtimeError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|error| {
            RealtimeError::Invalid(format!("serialize selection identity: {error}"))
        })?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}

/// Classifies one complete Solana JSON-RPC text message without decoding Pump IDL data.
///
/// # Errors
///
/// Returns an error for oversized or malformed messages, explicit RPC errors,
/// unknown subscription identifiers, and incomplete log notifications.
pub fn classify_message(
    payload: &[u8],
    subscriptions: &BTreeMap<u64, Program>,
) -> Result<MessageDisposition, RealtimeError> {
    if payload.len() > MAX_NOTIFICATION_BYTES {
        return Err(RealtimeError::Invalid(format!(
            "notification exceeds {MAX_NOTIFICATION_BYTES} bytes"
        )));
    }
    let envelope: Value = serde_json::from_slice(payload)
        .map_err(|error| RealtimeError::Invalid(format!("invalid JSON-RPC message: {error}")))?;
    let object = envelope
        .as_object()
        .ok_or_else(|| RealtimeError::Invalid("JSON-RPC message must be an object".to_owned()))?;
    if let Some(error) = object.get("error") {
        return Err(RealtimeError::Remote(error.to_string()));
    }
    if let (Some(request_id), Some(subscription_id)) = (
        object.get("id").and_then(Value::as_u64),
        object.get("result").and_then(Value::as_u64),
    ) {
        return Ok(MessageDisposition::SubscriptionAcknowledgement {
            request_id,
            subscription_id,
        });
    }
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return Ok(MessageDisposition::Ignored);
    };
    if method != "logsNotification" {
        return Ok(MessageDisposition::Ignored);
    }
    let params = required_object(object.get("params"), "params")?;
    let subscription_id = required_u64(params.get("subscription"), "params.subscription")?;
    let program = subscriptions
        .get(&subscription_id)
        .copied()
        .ok_or_else(|| {
            RealtimeError::Invalid(format!(
                "notification used unknown subscription {subscription_id}"
            ))
        })?;
    let result = required_object(params.get("result"), "params.result")?;
    let context = required_object(result.get("context"), "params.result.context")?;
    let slot = required_u64(context.get("slot"), "params.result.context.slot")?;
    let value = required_object(result.get("value"), "params.result.value")?;
    let signature = value
        .get("signature")
        .and_then(Value::as_str)
        .filter(|signature| !signature.is_empty())
        .ok_or_else(|| RealtimeError::Invalid("notification signature is missing".to_owned()))?;
    let logs = value
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| RealtimeError::Invalid("notification logs are missing".to_owned()))?;
    let mut program_data_lines = 0_u64;
    for log in logs {
        let log = log
            .as_str()
            .ok_or_else(|| RealtimeError::Invalid("notification log is not text".to_owned()))?;
        if log.starts_with(PROGRAM_DATA_PREFIX) {
            program_data_lines = program_data_lines.saturating_add(1);
        }
    }
    let metadata = LogNotificationMetadata {
        program,
        slot,
        signature: signature.to_owned(),
        program_data_lines,
    };
    if value.get("err").is_some_and(Value::is_null) {
        Ok(MessageDisposition::Accepted(metadata))
    } else if value.contains_key("err") {
        Ok(MessageDisposition::RejectedFailed(metadata))
    } else {
        Err(RealtimeError::Invalid(
            "notification transaction result is missing".to_owned(),
        ))
    }
}

fn required_object<'a>(
    value: Option<&'a Value>,
    field: &str,
) -> Result<&'a serde_json::Map<String, Value>, RealtimeError> {
    value.and_then(Value::as_object).ok_or_else(|| {
        RealtimeError::Invalid(format!("JSON-RPC field {field:?} must be an object"))
    })
}

fn required_u64(value: Option<&Value>, field: &str) -> Result<u64, RealtimeError> {
    value
        .and_then(Value::as_u64)
        .ok_or_else(|| RealtimeError::Invalid(format!("JSON-RPC field {field:?} must be a u64")))
}

#[cfg(test)]
mod tests {
    use super::{Commitment, MessageDisposition, RealtimeSelection, classify_message};
    use crate::source::{PUMP_AMM_PROGRAM_ID, PUMP_PROGRAM_ID, Program};
    use std::collections::BTreeMap;

    #[test]
    fn selection_pins_programs_and_exact_subscriptions() {
        let selection =
            RealtimeSelection::development("wss://api.mainnet.solana.com".to_owned(), true)
                .expect("valid selection");
        assert_eq!(selection.commitment, Commitment::Confirmed);
        let requests = selection.subscription_requests().expect("valid requests");
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].program, Program::Pump);
        assert!(requests[0].payload.contains(PUMP_PROGRAM_ID));
        assert_eq!(requests[1].program, Program::PumpAmm);
        assert!(requests[1].payload.contains(PUMP_AMM_PROGRAM_ID));
        assert_eq!(selection.semantic_digest().expect("digest").len(), 64);
    }

    #[test]
    fn processed_selection_is_explicit_and_digest_distinct() {
        let confirmed =
            RealtimeSelection::development("wss://api.mainnet.solana.com".to_owned(), false)
                .expect("confirmed selection");
        let processed = RealtimeSelection::exploratory(
            "wss://api.mainnet.solana.com".to_owned(),
            false,
            Commitment::Processed,
        )
        .expect("processed selection");
        assert!(
            processed.subscription_requests().expect("request")[0]
                .payload
                .contains(r#""commitment":"processed""#)
        );
        assert_ne!(
            processed.semantic_digest().expect("processed digest"),
            confirmed.semantic_digest().expect("confirmed digest")
        );
    }

    #[test]
    fn rejects_endpoint_credentials_and_mutated_bindings() {
        assert!(
            RealtimeSelection::development("wss://rpc.example/path?key=secret".to_owned(), false)
                .is_err()
        );
        assert!(
            RealtimeSelection::development("wss://rpc.example/path-token".to_owned(), false)
                .is_err()
        );
        let mut selection = RealtimeSelection::development("wss://rpc.example".to_owned(), false)
            .expect("valid selection");
        selection.programs[0].idl_sha256 = "0".repeat(64);
        assert!(selection.validate().is_err());
    }

    #[test]
    fn classifies_acknowledgements_and_successful_notifications() {
        assert_eq!(
            classify_message(br#"{"jsonrpc":"2.0","result":41,"id":1}"#, &BTreeMap::new())
                .expect("acknowledgement"),
            MessageDisposition::SubscriptionAcknowledgement {
                request_id: 1,
                subscription_id: 41,
            }
        );
        let subscriptions = BTreeMap::from([(41, Program::Pump)]);
        let payload = br#"{
          "jsonrpc":"2.0",
          "method":"logsNotification",
          "params":{
            "subscription":41,
            "result":{
              "context":{"slot":438512104},
              "value":{
                "signature":"signature-1",
                "err":null,
                "logs":["Program log: Instruction: Buy","Program data: AQID"]
              }
            }
          }
        }"#;
        let MessageDisposition::Accepted(metadata) =
            classify_message(payload, &subscriptions).expect("successful notification")
        else {
            panic!("expected accepted notification");
        };
        assert_eq!(metadata.program, Program::Pump);
        assert_eq!(metadata.slot, 438_512_104);
        assert_eq!(metadata.signature, "signature-1");
        assert_eq!(metadata.program_data_lines, 1);
    }

    #[test]
    fn failed_transactions_are_aggregated_not_accepted() {
        let subscriptions = BTreeMap::from([(9, Program::Pump)]);
        let payload = br#"{
          "jsonrpc":"2.0",
          "method":"logsNotification",
          "params":{
            "subscription":9,
            "result":{
              "context":{"slot":7},
              "value":{
                "signature":"failed-signature",
                "err":{"InstructionError":[0,"Custom"]},
                "logs":[]
              }
            }
          }
        }"#;
        assert!(matches!(
            classify_message(payload, &subscriptions).expect("failed notification"),
            MessageDisposition::RejectedFailed(_)
        ));
    }
}
