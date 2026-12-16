//! Deterministic decoding of pinned Pump program log events.

use crate::TRANSFORM_CONTRACT;
use crate::capture::SolanaLogRecord;
use crate::source::{PUMP_PROGRAM_ID, Program};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use borsh::BorshDeserialize;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const PROGRAM_DATA_PREFIX: &str = "Program data: ";
const MAX_EVENT_BYTES: usize = 1024 * 1024;

const ADMIN_SET_CREATOR: [u8; 8] = [64, 69, 192, 104, 29, 30, 25, 107];
const ADMIN_SET_IDL_AUTHORITY: [u8; 8] = [245, 59, 70, 34, 75, 185, 109, 92];
const ADMIN_UPDATE_TOKEN_INCENTIVES: [u8; 8] = [147, 250, 108, 120, 247, 29, 67, 222];
const CLAIM_CASHBACK: [u8; 8] = [226, 214, 246, 33, 7, 242, 147, 229];
const CLAIM_TOKEN_INCENTIVES: [u8; 8] = [79, 172, 246, 49, 205, 91, 206, 232];
const CLOSE_USER_VOLUME_ACCUMULATOR: [u8; 8] = [146, 159, 189, 172, 146, 88, 56, 244];
const COLLECT_CREATOR_FEE: [u8; 8] = [122, 2, 127, 1, 14, 191, 12, 175];
const COMPLETE: [u8; 8] = [95, 114, 97, 156, 212, 46, 152, 8];
const COMPLETE_PUMP_AMM_MIGRATION: [u8; 8] = [189, 233, 93, 185, 92, 148, 234, 148];
const CREATE: [u8; 8] = [27, 114, 169, 77, 222, 235, 99, 118];
const DISTRIBUTE_CREATOR_FEES: [u8; 8] = [165, 55, 129, 112, 4, 179, 202, 40];
const EXTEND_ACCOUNT: [u8; 8] = [97, 97, 215, 144, 93, 146, 22, 124];
const INIT_USER_VOLUME_ACCUMULATOR: [u8; 8] = [134, 36, 13, 72, 232, 101, 130, 216];
const MIGRATE_BONDING_CURVE_CREATOR: [u8; 8] = [155, 167, 104, 220, 213, 108, 243, 3];
const MINIMUM_DISTRIBUTABLE_FEE: [u8; 8] = [168, 216, 132, 239, 235, 182, 49, 52];
const RESERVED_FEE_RECIPIENTS: [u8; 8] = [43, 188, 250, 18, 221, 75, 187, 95];
const SET_CREATOR: [u8; 8] = [237, 52, 123, 37, 245, 251, 72, 210];
const SET_METAPLEX_CREATOR: [u8; 8] = [142, 203, 6, 32, 127, 105, 191, 162];
const SET_PARAMS: [u8; 8] = [223, 195, 159, 246, 62, 48, 143, 131];
const SYNC_USER_VOLUME_ACCUMULATOR: [u8; 8] = [197, 122, 167, 124, 116, 81, 91, 255];
const TRADE: [u8; 8] = [189, 219, 127, 211, 78, 230, 97, 238];
const UPDATE_GLOBAL_AUTHORITY: [u8; 8] = [182, 195, 137, 42, 35, 206, 207, 247];
const UPDATE_MAYHEM_VIRTUAL_PARAMS: [u8; 8] = [117, 123, 228, 182, 161, 168, 220, 214];

/// One source transaction transformed under the pinned Pump IDL contract.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DecodedTransaction {
    schema: &'static str,
    receive_wall_ns: u64,
    connection_epoch: u64,
    connection_sequence: u64,
    slot: u64,
    signature: String,
    events: Vec<PumpEconomicEvent>,
    known_non_economic_events: BTreeMap<String, u64>,
    unknown_pump_events: Vec<UnknownPumpEvent>,
    pump_program_data_lines: u64,
    foreign_program_data_lines: u64,
    log_truncated: bool,
}

impl DecodedTransaction {
    /// Returns the immutable Solana transaction signature.
    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// Returns a stable digest over chain and decoded semantics only.
    ///
    /// Receive time and connection coordinates are deliberately excluded so
    /// semantically identical WebSocket redeliveries compare equal.
    ///
    /// # Errors
    ///
    /// Returns an error only when the closed semantic projection cannot be serialized.
    pub fn semantic_sha256(&self) -> Result<String, serde_json::Error> {
        #[derive(Serialize)]
        struct SemanticProjection<'a> {
            schema: &'a str,
            slot: u64,
            signature: &'a str,
            events: &'a [PumpEconomicEvent],
            known_non_economic_events: &'a BTreeMap<String, u64>,
            unknown_pump_events: &'a [UnknownPumpEvent],
            pump_program_data_lines: u64,
            foreign_program_data_lines: u64,
            log_truncated: bool,
        }

        let projection = SemanticProjection {
            schema: self.schema,
            slot: self.slot,
            signature: &self.signature,
            events: &self.events,
            known_non_economic_events: &self.known_non_economic_events,
            unknown_pump_events: &self.unknown_pump_events,
            pump_program_data_lines: self.pump_program_data_lines,
            foreign_program_data_lines: self.foreign_program_data_lines,
            log_truncated: self.log_truncated,
        };
        Ok(format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&projection)?)
        ))
    }

    /// Returns the number of decoded launch, trade, completion, and migration events.
    #[must_use]
    pub fn economic_event_count(&self) -> usize {
        self.events.len()
    }

    /// Iterates stable event-kind names in transaction log order.
    pub fn economic_event_types(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.events.iter().map(PumpEconomicEvent::kind)
    }

    /// Returns the number of pinned IDL events intentionally excluded from economics.
    #[must_use]
    pub fn known_non_economic_event_count(&self) -> u64 {
        self.known_non_economic_events.values().copied().sum()
    }

    /// Returns the number of Pump-attributed event payloads absent from the pinned IDL.
    #[must_use]
    pub fn unknown_pump_event_count(&self) -> usize {
        self.unknown_pump_events.len()
    }

    /// Returns the number of Pump-attributed `Program data:` lines.
    #[must_use]
    pub const fn pump_program_data_line_count(&self) -> u64 {
        self.pump_program_data_lines
    }

    /// Returns the number of foreign-program data lines ignored by this transform.
    #[must_use]
    pub const fn foreign_program_data_line_count(&self) -> u64 {
        self.foreign_program_data_lines
    }

    /// Reports explicit or structurally inferred RPC log truncation.
    #[must_use]
    pub const fn log_was_truncated(&self) -> bool {
        self.log_truncated
    }

    /// Reports whether the transaction contributes transform or gap evidence.
    #[must_use]
    pub fn should_emit(&self) -> bool {
        self.pump_program_data_lines > 0 || self.log_truncated
    }
}

/// Invalid raw envelope, invocation trace, event payload, or pinned event body.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum EventDecodeError {
    /// The raw record or notification cannot be reconciled with its envelope.
    #[error("invalid Pump.fun event source: {0}")]
    InvalidSource(String),
    /// A Pump-attributed event cannot be decoded under the pinned IDL.
    #[error("invalid pinned Pump.fun event: {0}")]
    InvalidEvent(String),
}

/// Decodes all Pump-attributed log events in one preserved successful notification.
///
/// # Errors
///
/// Returns an error when the raw record is invalid, its envelope differs from
/// the recorded slot/signature/program, or a known economic event body does
/// not exactly match the pinned Borsh layout.
pub fn decode_record(
    record: &SolanaLogRecord<String>,
) -> Result<DecodedTransaction, EventDecodeError> {
    record
        .validate()
        .map_err(|error| EventDecodeError::InvalidSource(error.to_string()))?;
    if record.program != Program::Pump {
        return Err(EventDecodeError::InvalidSource(
            "the Pump event decoder does not accept PumpSwap records".to_owned(),
        ));
    }
    let envelope: Value = serde_json::from_str(&record.payload).map_err(|error| {
        EventDecodeError::InvalidSource(format!("notification JSON is invalid: {error}"))
    })?;
    let result = envelope
        .pointer("/params/result")
        .and_then(Value::as_object)
        .ok_or_else(|| EventDecodeError::InvalidSource("result object is missing".to_owned()))?;
    let slot = result
        .get("context")
        .and_then(|context| context.get("slot"))
        .and_then(Value::as_u64)
        .ok_or_else(|| EventDecodeError::InvalidSource("result slot is missing".to_owned()))?;
    let value = result
        .get("value")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            EventDecodeError::InvalidSource("notification value is missing".to_owned())
        })?;
    let signature = value
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| EventDecodeError::InvalidSource("signature is missing".to_owned()))?;
    if slot != record.slot || signature != record.signature {
        return Err(EventDecodeError::InvalidSource(
            "raw wrapper slot or signature differs from its notification".to_owned(),
        ));
    }
    if !value.get("err").is_some_and(Value::is_null) {
        return Err(EventDecodeError::InvalidSource(
            "raw wrapper contains a failed transaction".to_owned(),
        ));
    }
    let logs = value
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| EventDecodeError::InvalidSource("log array is missing".to_owned()))?;
    let logs = logs
        .iter()
        .map(|log| {
            log.as_str()
                .ok_or_else(|| EventDecodeError::InvalidSource("log entry is not text".to_owned()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let scan = decode_pump_logs(&logs)?;
    Ok(DecodedTransaction {
        schema: TRANSFORM_CONTRACT,
        receive_wall_ns: record.receive_wall_ns,
        connection_epoch: record.connection_epoch,
        connection_sequence: record.connection_sequence,
        slot,
        signature: signature.to_owned(),
        events: scan.events,
        known_non_economic_events: scan.known_non_economic_events,
        unknown_pump_events: scan.unknown_pump_events,
        pump_program_data_lines: scan.pump_program_data_lines,
        foreign_program_data_lines: scan.foreign_program_data_lines,
        log_truncated: scan.log_truncated,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
enum PumpEconomicEvent {
    Create {
        name: String,
        symbol: String,
        uri: String,
        mint: String,
        bonding_curve: String,
        user: String,
        creator: String,
        timestamp: i64,
        virtual_token_reserves: u64,
        virtual_sol_reserves: u64,
        real_token_reserves: u64,
        token_total_supply: u64,
        token_program: String,
        is_mayhem_mode: bool,
        is_cashback_enabled: bool,
        quote_mint: String,
        virtual_quote_reserves: u64,
    },
    Trade {
        mint: String,
        sol_amount: u64,
        token_amount: u64,
        is_buy: bool,
        user: String,
        timestamp: i64,
        virtual_sol_reserves: u64,
        virtual_token_reserves: u64,
        real_sol_reserves: u64,
        real_token_reserves: u64,
        fee_recipient: String,
        fee_basis_points: u64,
        fee: u64,
        creator: String,
        creator_fee_basis_points: u64,
        creator_fee: u64,
        track_volume: bool,
        total_unclaimed_tokens: u64,
        total_claimed_tokens: u64,
        current_sol_volume: u64,
        last_update_timestamp: i64,
        ix_name: String,
        mayhem_mode: bool,
        cashback_fee_basis_points: u64,
        cashback: u64,
        buyback_fee_basis_points: u64,
        buyback_fee: u64,
        shareholders: Vec<Shareholder>,
        quote_mint: String,
        quote_amount: u64,
        virtual_quote_reserves: u64,
        real_quote_reserves: u64,
    },
    Complete {
        user: String,
        mint: String,
        bonding_curve: String,
        timestamp: i64,
        quote_mint: String,
    },
    CompletePumpAmmMigration {
        user: String,
        mint: String,
        mint_amount: u64,
        sol_amount: u64,
        pool_migration_fee: u64,
        bonding_curve: String,
        timestamp: i64,
        pool: String,
        quote_mint: String,
    },
}

impl PumpEconomicEvent {
    const fn kind(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Trade { .. } => "trade",
            Self::Complete { .. } => "complete",
            Self::CompletePumpAmmMigration { .. } => "complete_pump_amm_migration",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Shareholder {
    address: String,
    share_bps: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct UnknownPumpEvent {
    log_index: u64,
    discriminator_hex: String,
    payload_sha256: String,
}

#[derive(Debug, Default)]
struct LogScan {
    events: Vec<PumpEconomicEvent>,
    known_non_economic_events: BTreeMap<String, u64>,
    unknown_pump_events: Vec<UnknownPumpEvent>,
    pump_program_data_lines: u64,
    foreign_program_data_lines: u64,
    log_truncated: bool,
}

fn decode_pump_logs(logs: &[&str]) -> Result<LogScan, EventDecodeError> {
    let mut scan = LogScan::default();
    let mut invocation_stack = Vec::new();
    for (index, log) in logs.iter().copied().enumerate() {
        if log == "Log truncated" || log.contains("log truncated") {
            scan.log_truncated = true;
        }
        if let Some((program, depth)) = invocation_program(log) {
            if depth != invocation_stack.len().saturating_add(1) {
                scan.log_truncated = true;
                if depth <= invocation_stack.len().saturating_add(1) {
                    invocation_stack.truncate(depth.saturating_sub(1));
                } else {
                    invocation_stack.clear();
                }
            }
            invocation_stack.push(program);
            continue;
        }
        if let Some(program) = completion_program(log) {
            if invocation_stack.pop() != Some(program) {
                scan.log_truncated = true;
                invocation_stack.clear();
            }
            continue;
        }
        let Some(encoded) = log.strip_prefix(PROGRAM_DATA_PREFIX) else {
            continue;
        };
        if invocation_stack.last().copied() != Some(PUMP_PROGRAM_ID) {
            scan.foreign_program_data_lines = scan.foreign_program_data_lines.saturating_add(1);
            continue;
        }
        scan.pump_program_data_lines = scan.pump_program_data_lines.saturating_add(1);
        decode_program_data(
            encoded,
            u64::try_from(index).expect("usize fits u64"),
            &mut scan,
        )?;
    }
    if !invocation_stack.is_empty() {
        scan.log_truncated = true;
    }
    Ok(scan)
}

fn invocation_program(log: &str) -> Option<(&str, usize)> {
    let rest = log.strip_prefix("Program ")?;
    let (program, depth) = rest.split_once(" invoke [")?;
    let depth = depth.strip_suffix(']')?.parse::<usize>().ok()?;
    Some((program, depth))
}

fn completion_program(log: &str) -> Option<&str> {
    let rest = log.strip_prefix("Program ")?;
    if let Some(program) = rest.strip_suffix(" success") {
        return Some(program);
    }
    rest.split_once(" failed:").map(|(program, _error)| program)
}

fn decode_program_data(
    encoded: &str,
    log_index: u64,
    scan: &mut LogScan,
) -> Result<(), EventDecodeError> {
    let bytes = STANDARD.decode(encoded).map_err(|error| {
        EventDecodeError::InvalidEvent(format!("log {log_index} is not base64: {error}"))
    })?;
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(EventDecodeError::InvalidEvent(format!(
            "log {log_index} exceeds {MAX_EVENT_BYTES} decoded bytes"
        )));
    }
    let discriminator: [u8; 8] = bytes
        .get(..8)
        .and_then(|prefix| prefix.try_into().ok())
        .ok_or_else(|| {
            EventDecodeError::InvalidEvent(format!("log {log_index} has no discriminator"))
        })?;
    let body = &bytes[8..];
    let event = match discriminator {
        CREATE => Some(decode_create(body)?),
        TRADE => Some(decode_trade(body)?),
        COMPLETE => Some(decode_complete(body)?),
        COMPLETE_PUMP_AMM_MIGRATION => Some(decode_migration(body)?),
        _ => None,
    };
    if let Some(event) = event {
        scan.events.push(event);
    } else if let Some(name) = known_non_economic_event_name(discriminator) {
        let count = scan
            .known_non_economic_events
            .entry(name.to_owned())
            .or_default();
        *count = count.saturating_add(1);
    } else {
        scan.unknown_pump_events.push(UnknownPumpEvent {
            log_index,
            discriminator_hex: encode_hex(&discriminator),
            payload_sha256: format!("{:x}", Sha256::digest(&bytes)),
        });
    }
    Ok(())
}

fn decode_create(body: &[u8]) -> Result<PumpEconomicEvent, EventDecodeError> {
    let event = CreateEventWire::try_from_slice(body)
        .map_err(|error| invalid_body("CreateEvent", error))?;
    Ok(PumpEconomicEvent::Create {
        name: event.name,
        symbol: event.symbol,
        uri: event.uri,
        mint: pubkey(event.mint),
        bonding_curve: pubkey(event.bonding_curve),
        user: pubkey(event.user),
        creator: pubkey(event.creator),
        timestamp: event.timestamp,
        virtual_token_reserves: event.virtual_token_reserves,
        virtual_sol_reserves: event.virtual_sol_reserves,
        real_token_reserves: event.real_token_reserves,
        token_total_supply: event.token_total_supply,
        token_program: pubkey(event.token_program),
        is_mayhem_mode: event.is_mayhem_mode,
        is_cashback_enabled: event.is_cashback_enabled,
        quote_mint: pubkey(event.quote_mint),
        virtual_quote_reserves: event.virtual_quote_reserves,
    })
}

fn decode_trade(body: &[u8]) -> Result<PumpEconomicEvent, EventDecodeError> {
    let event =
        TradeEventWire::try_from_slice(body).map_err(|error| invalid_body("TradeEvent", error))?;
    Ok(PumpEconomicEvent::Trade {
        mint: pubkey(event.mint),
        sol_amount: event.sol_amount,
        token_amount: event.token_amount,
        is_buy: event.is_buy,
        user: pubkey(event.user),
        timestamp: event.timestamp,
        virtual_sol_reserves: event.virtual_sol_reserves,
        virtual_token_reserves: event.virtual_token_reserves,
        real_sol_reserves: event.real_sol_reserves,
        real_token_reserves: event.real_token_reserves,
        fee_recipient: pubkey(event.fee_recipient),
        fee_basis_points: event.fee_basis_points,
        fee: event.fee,
        creator: pubkey(event.creator),
        creator_fee_basis_points: event.creator_fee_basis_points,
        creator_fee: event.creator_fee,
        track_volume: event.track_volume,
        total_unclaimed_tokens: event.total_unclaimed_tokens,
        total_claimed_tokens: event.total_claimed_tokens,
        current_sol_volume: event.current_sol_volume,
        last_update_timestamp: event.last_update_timestamp,
        ix_name: event.ix_name,
        mayhem_mode: event.mayhem_mode,
        cashback_fee_basis_points: event.cashback_fee_basis_points,
        cashback: event.cashback,
        buyback_fee_basis_points: event.buyback_fee_basis_points,
        buyback_fee: event.buyback_fee,
        shareholders: event
            .shareholders
            .into_iter()
            .map(|shareholder| Shareholder {
                address: pubkey(shareholder.address),
                share_bps: shareholder.share_bps,
            })
            .collect(),
        quote_mint: pubkey(event.quote_mint),
        quote_amount: event.quote_amount,
        virtual_quote_reserves: event.virtual_quote_reserves,
        real_quote_reserves: event.real_quote_reserves,
    })
}

fn decode_complete(body: &[u8]) -> Result<PumpEconomicEvent, EventDecodeError> {
    let event = CompleteEventWire::try_from_slice(body)
        .map_err(|error| invalid_body("CompleteEvent", error))?;
    Ok(PumpEconomicEvent::Complete {
        user: pubkey(event.user),
        mint: pubkey(event.mint),
        bonding_curve: pubkey(event.bonding_curve),
        timestamp: event.timestamp,
        quote_mint: pubkey(event.quote_mint),
    })
}

fn decode_migration(body: &[u8]) -> Result<PumpEconomicEvent, EventDecodeError> {
    let event = CompletePumpAmmMigrationEventWire::try_from_slice(body)
        .map_err(|error| invalid_body("CompletePumpAmmMigrationEvent", error))?;
    Ok(PumpEconomicEvent::CompletePumpAmmMigration {
        user: pubkey(event.user),
        mint: pubkey(event.mint),
        mint_amount: event.mint_amount,
        sol_amount: event.sol_amount,
        pool_migration_fee: event.pool_migration_fee,
        bonding_curve: pubkey(event.bonding_curve),
        timestamp: event.timestamp,
        pool: pubkey(event.pool),
        quote_mint: pubkey(event.quote_mint),
    })
}

fn invalid_body(event: &str, error: impl std::fmt::Display) -> EventDecodeError {
    EventDecodeError::InvalidEvent(format!("{event} body differs from pinned IDL: {error}"))
}

fn pubkey(bytes: [u8; 32]) -> String {
    bs58::encode(bytes).into_string()
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

fn known_non_economic_event_name(discriminator: [u8; 8]) -> Option<&'static str> {
    match discriminator {
        ADMIN_SET_CREATOR => Some("AdminSetCreatorEvent"),
        ADMIN_SET_IDL_AUTHORITY => Some("AdminSetIdlAuthorityEvent"),
        ADMIN_UPDATE_TOKEN_INCENTIVES => Some("AdminUpdateTokenIncentivesEvent"),
        CLAIM_CASHBACK => Some("ClaimCashbackEvent"),
        CLAIM_TOKEN_INCENTIVES => Some("ClaimTokenIncentivesEvent"),
        CLOSE_USER_VOLUME_ACCUMULATOR => Some("CloseUserVolumeAccumulatorEvent"),
        COLLECT_CREATOR_FEE => Some("CollectCreatorFeeEvent"),
        DISTRIBUTE_CREATOR_FEES => Some("DistributeCreatorFeesEvent"),
        EXTEND_ACCOUNT => Some("ExtendAccountEvent"),
        INIT_USER_VOLUME_ACCUMULATOR => Some("InitUserVolumeAccumulatorEvent"),
        MIGRATE_BONDING_CURVE_CREATOR => Some("MigrateBondingCurveCreatorEvent"),
        MINIMUM_DISTRIBUTABLE_FEE => Some("MinimumDistributableFeeEvent"),
        RESERVED_FEE_RECIPIENTS => Some("ReservedFeeRecipientsEvent"),
        SET_CREATOR => Some("SetCreatorEvent"),
        SET_METAPLEX_CREATOR => Some("SetMetaplexCreatorEvent"),
        SET_PARAMS => Some("SetParamsEvent"),
        SYNC_USER_VOLUME_ACCUMULATOR => Some("SyncUserVolumeAccumulatorEvent"),
        UPDATE_GLOBAL_AUTHORITY => Some("UpdateGlobalAuthorityEvent"),
        UPDATE_MAYHEM_VIRTUAL_PARAMS => Some("UpdateMayhemVirtualParamsEvent"),
        _ => None,
    }
}

#[derive(BorshDeserialize)]
struct CreateEventWire {
    name: String,
    symbol: String,
    uri: String,
    mint: [u8; 32],
    bonding_curve: [u8; 32],
    user: [u8; 32],
    creator: [u8; 32],
    timestamp: i64,
    virtual_token_reserves: u64,
    virtual_sol_reserves: u64,
    real_token_reserves: u64,
    token_total_supply: u64,
    token_program: [u8; 32],
    is_mayhem_mode: bool,
    is_cashback_enabled: bool,
    quote_mint: [u8; 32],
    virtual_quote_reserves: u64,
}

#[derive(BorshDeserialize)]
struct ShareholderWire {
    address: [u8; 32],
    share_bps: u16,
}

#[derive(BorshDeserialize)]
struct TradeEventWire {
    mint: [u8; 32],
    sol_amount: u64,
    token_amount: u64,
    is_buy: bool,
    user: [u8; 32],
    timestamp: i64,
    virtual_sol_reserves: u64,
    virtual_token_reserves: u64,
    real_sol_reserves: u64,
    real_token_reserves: u64,
    fee_recipient: [u8; 32],
    fee_basis_points: u64,
    fee: u64,
    creator: [u8; 32],
    creator_fee_basis_points: u64,
    creator_fee: u64,
    track_volume: bool,
    total_unclaimed_tokens: u64,
    total_claimed_tokens: u64,
    current_sol_volume: u64,
    last_update_timestamp: i64,
    ix_name: String,
    mayhem_mode: bool,
    cashback_fee_basis_points: u64,
    cashback: u64,
    buyback_fee_basis_points: u64,
    buyback_fee: u64,
    shareholders: Vec<ShareholderWire>,
    quote_mint: [u8; 32],
    quote_amount: u64,
    virtual_quote_reserves: u64,
    real_quote_reserves: u64,
}

#[derive(BorshDeserialize)]
struct CompleteEventWire {
    user: [u8; 32],
    mint: [u8; 32],
    bonding_curve: [u8; 32],
    timestamp: i64,
    quote_mint: [u8; 32],
}

#[derive(BorshDeserialize)]
struct CompletePumpAmmMigrationEventWire {
    user: [u8; 32],
    mint: [u8; 32],
    mint_amount: u64,
    sol_amount: u64,
    pool_migration_fee: u64,
    bonding_curve: [u8; 32],
    timestamp: i64,
    pool: [u8; 32],
    quote_mint: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::{CREATE, CreateEventWire, LogScan, decode_program_data, decode_record};
    use crate::capture::{SOLANA_LOG_RECORD_SCHEMA, SolanaLogRecord};
    use crate::source::{PUMP_PROGRAM_ID, Program};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use borsh::{BorshDeserialize as _, BorshSerialize};
    use serde_json::json;

    #[derive(BorshSerialize)]
    struct CreateFixture {
        name: String,
        symbol: String,
        uri: String,
        mint: [u8; 32],
        bonding_curve: [u8; 32],
        user: [u8; 32],
        creator: [u8; 32],
        timestamp: i64,
        virtual_token_reserves: u64,
        virtual_sol_reserves: u64,
        real_token_reserves: u64,
        token_total_supply: u64,
        token_program: [u8; 32],
        is_mayhem_mode: bool,
        is_cashback_enabled: bool,
        quote_mint: [u8; 32],
        virtual_quote_reserves: u64,
    }

    #[test]
    fn decodes_attributed_create_event_and_ignores_foreign_data() {
        let fixture = CreateFixture {
            name: "Solo Coin".to_owned(),
            symbol: "SOLO".to_owned(),
            uri: "https://example.invalid/solo.json".to_owned(),
            mint: [1; 32],
            bonding_curve: [2; 32],
            user: [3; 32],
            creator: [4; 32],
            timestamp: 1_786_413_000,
            virtual_token_reserves: 10,
            virtual_sol_reserves: 11,
            real_token_reserves: 12,
            token_total_supply: 13,
            token_program: [5; 32],
            is_mayhem_mode: false,
            is_cashback_enabled: true,
            quote_mint: [0; 32],
            virtual_quote_reserves: 14,
        };
        let mut event_bytes = CREATE.to_vec();
        event_bytes.extend(borsh::to_vec(&fixture).expect("encode fixture"));
        let event_line = format!("Program data: {}", STANDARD.encode(event_bytes));
        let logs = vec![
            format!("Program {PUMP_PROGRAM_ID} invoke [1]"),
            "Program Foreign1111111111111111111111111111111 invoke [2]".to_owned(),
            "Program data: AQIDBA==".to_owned(),
            "Program Foreign1111111111111111111111111111111 success".to_owned(),
            event_line,
            format!("Program {PUMP_PROGRAM_ID} success"),
        ];
        let payload = json!({
            "jsonrpc": "2.0",
            "method": "logsNotification",
            "params": {
                "subscription": 1,
                "result": {
                    "context": {"slot": 42},
                    "value": {"signature": "signature", "err": null, "logs": logs}
                }
            }
        })
        .to_string();
        let decoded = decode_record(&SolanaLogRecord {
            schema: SOLANA_LOG_RECORD_SCHEMA.to_owned(),
            receive_wall_ns: 1,
            connection_epoch: 1,
            connection_sequence: 1,
            program: Program::Pump,
            slot: 42,
            signature: "signature".to_owned(),
            payload,
        })
        .expect("decode record");
        assert_eq!(decoded.economic_event_count(), 1);
        assert_eq!(decoded.foreign_program_data_line_count(), 1);
        assert_eq!(decoded.unknown_pump_event_count(), 0);
        assert!(!decoded.log_was_truncated());
        let value = serde_json::to_value(decoded).expect("serialize transform");
        assert_eq!(value["events"][0]["event_type"], "create");
        assert_eq!(value["events"][0]["name"], "Solo Coin");
        assert_eq!(
            value["events"][0]["mint"],
            bs58::encode([1; 32]).into_string()
        );
    }

    #[test]
    fn wire_fixture_matches_the_decoder_layout() {
        let fixture = CreateFixture {
            name: String::new(),
            symbol: String::new(),
            uri: String::new(),
            mint: [0; 32],
            bonding_curve: [0; 32],
            user: [0; 32],
            creator: [0; 32],
            timestamp: 0,
            virtual_token_reserves: 0,
            virtual_sol_reserves: 0,
            real_token_reserves: 0,
            token_total_supply: 0,
            token_program: [0; 32],
            is_mayhem_mode: false,
            is_cashback_enabled: false,
            quote_mint: [0; 32],
            virtual_quote_reserves: 0,
        };
        let bytes = borsh::to_vec(&fixture).expect("encode fixture");
        CreateEventWire::try_from_slice(&bytes).expect("decode fixture");
    }

    #[test]
    fn pinned_layouts_decode_live_mainnet_fixtures() {
        let fixtures = [
            (
                "vdt/007mYe7E6HJgdsO0v1qRQ/1dN31xMkX8kHKuBGFgobGRLjBjf8ATAwAAAAAA6djrIgAAAAAAIA40ZHHClZUI9djsOH9fufx5j33luXn8T3cOe3LcK8Pyf3pqAAAAALXaFIIYAAAASH/z0CEWAQC1LvGFEQAAAEjn4ISQFwAA16qPsGDYKRtMTUddr/diyWvcDazrNsAS6tEu06lIQWFfAAAAAAAAAHwHAAAAAAAAkZOYLm18FpCW5LmEUSoO94ylHBVhXWh8H6Nn5zZemNkeAAAAAAAAAF0CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAHNlbGwAAAAAAAAAAAAAAAAAAAAAAIgTAAAAAAAAvgMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAEwMAAAAAALXaFIIYAAAAtS7xhREAAAA=",
                "trade",
            ),
            (
                "G3KpTd7rY3YVAAAARmlyc3QgRG9nIG9uIHRoZSBNb29uCAAAAEZpcnN0RG9nUAAAAGh0dHBzOi8vaXBmcy5pby9pcGZzL2JhZnkrZWlhcXBtb3RqdWM2YnRiY3ZxdjJjM3oyajJ2NHRvMnh5NGJtNWRjY2I0dHFzYmVjajV5c3ZlGChKf1l/ETqH+d44xfVSehbM3kV2yTcjV9Lby7Ovye9nili/G52EAexZYrSH+Sr2Fr4elvjudKPy6udaRDfHphNss/xRQURJ/VLA0LcKPmg5nbFKQ8XPGQtmohgUb22LE2yz/FFBREn9UsDQtwo+aDmdsUpDxc8ZC2aiGBRvbYv1f3pqAAAAAAAQ2EfjzwMAAKwj/AYAAAAAeMX7UdECAACAxqR+jQMABt324e51j94YQl285GzN2rYa/E2DuQ0n/r35KNihi/wAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKwj/AYAAAA=",
                "create",
            ),
            (
                "X3JhnNQumAimhKbjCwrLjc8Ews8cqVI9y5jtm6zDE4FJ9XbGJ/DTLij6qPLSBoF9HStv1EFdX1j9gH1s2iEmnomv0UAuvUe/96czuiQTecS9gc74lnN/ljRznCQMfGBfiO1XWCUxgcv2f3pqAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "complete",
            ),
            (
                "velduVyU6pSmhKbjCwrLjc8Ews8cqVI9y5jtm6zDE4FJ9XbGJ/DTLij6qPLSBoF9HStv1EFdX1j9gH1s2iEmnomv0UAuvUe/AAgBqSy8AAAQ9tHJEwAAAMHh5AAAAAAA96czuiQTecS9gc74lnN/ljRznCQMfGBfiO1XWCUxgcv2f3pqAAAAAG7AtRZdokjdmgcfzPz9dqWtvqS5+LyP04Zs2/GyzEHKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "complete_pump_amm_migration",
            ),
        ];
        for (index, (encoded, expected_kind)) in fixtures.into_iter().enumerate() {
            let mut scan = LogScan::default();
            decode_program_data(
                encoded,
                u64::try_from(index).expect("usize fits u64"),
                &mut scan,
            )
            .expect("decode live fixture");
            assert_eq!(scan.events.len(), 1);
            assert_eq!(scan.events[0].kind(), expected_kind);
            assert!(scan.known_non_economic_events.is_empty());
            assert!(scan.unknown_pump_events.is_empty());
        }
    }
}
