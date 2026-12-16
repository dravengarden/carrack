//! Finite exploratory capture of successful Pump.fun Solana log notifications.

use anyhow::{Context as _, Result, bail};
use clap::{Parser, ValueEnum};
use futures_util::{SinkExt as _, StreamExt as _};
use pumpfun_provider::artifact::{
    private_new_file, publish_no_replace, sha256_file, temporary_sibling, validate_new_paths,
};
use pumpfun_provider::capture::{
    CAPTURE_RECEIPT_SCHEMA, CaptureCounters, CaptureReceipt, SOLANA_LOG_RECORD_SCHEMA,
    SolanaLogRecord,
};
use pumpfun_provider::realtime::{
    Commitment, MessageDisposition, RealtimeSelection, SubscriptionRequest, classify_message,
};
use pumpfun_provider::source::Program;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;
use tokio_tungstenite::{connect_async, tungstenite::Message};

#[derive(Debug, Parser)]
#[command(about = "Run one finite, non-production Pump.fun Solana log capture")]
struct Arguments {
    /// Credential-free Solana WebSocket endpoint.
    #[arg(long, default_value = "wss://api.mainnet.solana.com")]
    endpoint: String,
    /// Also subscribe to the post-graduation `PumpSwap` program.
    #[arg(long)]
    include_pump_amm: bool,
    /// Solana observation commitment; processed requires later reconciliation.
    #[arg(long, value_enum, default_value_t = CommitmentArgument::Confirmed)]
    commitment: CommitmentArgument,
    /// Required finite runtime in seconds, between 10 and 3600.
    #[arg(long)]
    maximum_runtime_seconds: u64,
    /// New final Zstd-compressed JSONL path.
    #[arg(long)]
    output: PathBuf,
    /// New capture receipt path.
    #[arg(long)]
    receipt: PathBuf,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CommitmentArgument {
    Processed,
    Confirmed,
    Finalized,
}

impl From<CommitmentArgument> for Commitment {
    fn from(value: CommitmentArgument) -> Self {
        match value {
            CommitmentArgument::Processed => Self::Processed,
            CommitmentArgument::Confirmed => Self::Confirmed,
            CommitmentArgument::Finalized => Self::Finalized,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct RecordContext {
    receive_wall_ns: u64,
    connection_epoch: u64,
    connection_sequence: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| {
            anyhow::anyhow!("a TLS crypto provider was installed before capture startup")
        })?;
    let arguments = Arguments::parse();
    validate_arguments(&arguments)?;
    let selection = RealtimeSelection::exploratory(
        arguments.endpoint.clone(),
        arguments.include_pump_amm,
        arguments.commitment.into(),
    )?;
    let selection_digest = selection.semantic_digest()?;
    let requests = selection.subscription_requests()?;
    let pending_requests = requests
        .iter()
        .map(|request| (request.request_id, request.program))
        .collect::<BTreeMap<_, _>>();

    let temporary_output = temporary_sibling(&arguments.output)?;
    let output_file = private_new_file(&temporary_output)?;
    let mut encoder = zstd::stream::write::Encoder::new(output_file, 1)
        .context("create Pump.fun capture compressor")?;
    let started_at_ns = unix_time_ns()?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(arguments.maximum_runtime_seconds))
        .context("capture deadline overflow")?;
    let mut counters = CaptureCounters::default();
    capture_until_deadline(
        &selection,
        &requests,
        &pending_requests,
        deadline,
        &mut encoder,
        &mut counters,
    )
    .await?;

    if counters.accepted_notifications == 0 {
        bail!("finite Pump.fun capture received no successful notifications");
    }
    let output_file = encoder
        .finish()
        .context("finish Pump.fun capture compressor")?;
    output_file
        .sync_all()
        .context("synchronize Pump.fun capture")?;
    drop(output_file);
    publish_no_replace(&temporary_output, &arguments.output)?;
    let output_bytes = fs::metadata(&arguments.output)?.len();
    let output_sha256 = sha256_file(&arguments.output)?;
    let receipt = CaptureReceipt {
        schema: CAPTURE_RECEIPT_SCHEMA.to_owned(),
        exploratory_only: true,
        started_at_ns,
        finished_at_ns: unix_time_ns()?,
        maximum_runtime_seconds: arguments.maximum_runtime_seconds,
        selection_sha256: selection_digest,
        selection,
        output_path: arguments.output.display().to_string(),
        output_format: "jsonl.zst".to_owned(),
        output_bytes,
        output_sha256,
        counters,
    };
    receipt.validate()?;
    let temporary_receipt = temporary_sibling(&arguments.receipt)?;
    let mut receipt_file = private_new_file(&temporary_receipt)?;
    serde_json::to_writer_pretty(&mut receipt_file, &receipt)?;
    receipt_file.write_all(b"\n")?;
    receipt_file.sync_all()?;
    drop(receipt_file);
    publish_no_replace(&temporary_receipt, &arguments.receipt)?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

async fn capture_until_deadline<W: Write>(
    selection: &RealtimeSelection,
    requests: &[SubscriptionRequest],
    pending_requests: &BTreeMap<u64, Program>,
    deadline: Instant,
    writer: &mut W,
    counters: &mut CaptureCounters,
) -> Result<()> {
    let mut connection_epoch = 0_u64;
    'capture: loop {
        if Instant::now() >= deadline {
            break;
        }
        counters.connection_attempts = counters.connection_attempts.saturating_add(1);
        connection_epoch = connection_epoch.saturating_add(1);
        let remaining = deadline.saturating_duration_since(Instant::now());
        let connection = tokio::time::timeout(
            remaining.min(Duration::from_secs(20)),
            connect_async(&selection.endpoint),
        )
        .await;
        let Ok(Ok((socket, _response))) = connection else {
            counters.connection_failures = counters.connection_failures.saturating_add(1);
            wait_before_reconnect(deadline).await;
            continue;
        };
        let (mut sink, mut source) = socket.split();
        for request in requests {
            sink.send(Message::Text(request.payload.clone()))
                .await
                .with_context(|| format!("send {:?} subscription", request.program))?;
        }
        let mut subscriptions = BTreeMap::new();
        let mut connection_sequence = 0_u64;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => break 'capture,
                incoming = source.next() => {
                    let Some(incoming) = incoming else {
                        counters.disconnections = counters.disconnections.saturating_add(1);
                        break;
                    };
                    let Ok(message) = incoming else {
                        counters.disconnections = counters.disconnections.saturating_add(1);
                        break;
                    };
                    connection_sequence = connection_sequence.saturating_add(1);
                    match message {
                        Message::Text(text) => {
                            process_text_message(
                                &text,
                                RecordContext {
                                    receive_wall_ns: unix_time_ns()?,
                                    connection_epoch,
                                    connection_sequence,
                                },
                                pending_requests,
                                &mut subscriptions,
                                writer,
                                counters,
                            )?;
                        }
                        Message::Ping(payload) => {
                            sink.send(Message::Pong(payload))
                                .await
                                .context("reply to Solana WebSocket ping")?;
                        }
                        Message::Pong(_) => {}
                        Message::Close(_) => {
                            counters.disconnections = counters.disconnections.saturating_add(1);
                            break;
                        }
                        Message::Binary(_) | Message::Frame(_) => {
                            bail!("Solana logs endpoint returned a non-text application message");
                        }
                    }
                }
            }
        }
        wait_before_reconnect(deadline).await;
    }
    Ok(())
}

fn process_text_message<W: Write>(
    text: &str,
    context: RecordContext,
    pending_requests: &BTreeMap<u64, Program>,
    subscriptions: &mut BTreeMap<u64, Program>,
    writer: &mut W,
    counters: &mut CaptureCounters,
) -> Result<()> {
    let payload_bytes = u64::try_from(text.len()).expect("usize fits u64");
    counters.input_text_messages = counters.input_text_messages.saturating_add(1);
    counters.input_text_bytes = counters.input_text_bytes.saturating_add(payload_bytes);
    match classify_message(text.as_bytes(), subscriptions)? {
        MessageDisposition::SubscriptionAcknowledgement {
            request_id,
            subscription_id,
        } => {
            let program = pending_requests
                .get(&request_id)
                .copied()
                .with_context(|| format!("server acknowledged unknown request {request_id}"))?;
            if subscriptions.insert(subscription_id, program).is_some() {
                bail!("server reused subscription identifier {subscription_id}");
            }
        }
        MessageDisposition::Accepted(metadata) => {
            counters.accepted_notifications = counters.accepted_notifications.saturating_add(1);
            counters.accepted_payload_bytes = counters
                .accepted_payload_bytes
                .saturating_add(payload_bytes);
            counters.program_data_lines = counters
                .program_data_lines
                .saturating_add(metadata.program_data_lines);
            let count = counters
                .accepted_by_program
                .entry(metadata.program)
                .or_default();
            *count = count.saturating_add(1);
            serde_json::to_writer(
                &mut *writer,
                &SolanaLogRecord {
                    schema: SOLANA_LOG_RECORD_SCHEMA,
                    receive_wall_ns: context.receive_wall_ns,
                    connection_epoch: context.connection_epoch,
                    connection_sequence: context.connection_sequence,
                    program: metadata.program,
                    slot: metadata.slot,
                    signature: &metadata.signature,
                    payload: text,
                },
            )
            .context("encode Pump.fun capture record")?;
            writer.write_all(b"\n")?;
        }
        MessageDisposition::RejectedFailed(_) => {
            counters.failed_notifications = counters.failed_notifications.saturating_add(1);
            counters.failed_payload_bytes =
                counters.failed_payload_bytes.saturating_add(payload_bytes);
        }
        MessageDisposition::Ignored => {
            counters.ignored_messages = counters.ignored_messages.saturating_add(1);
        }
    }
    Ok(())
}

fn validate_arguments(arguments: &Arguments) -> Result<()> {
    if !(10..=3_600).contains(&arguments.maximum_runtime_seconds) {
        bail!("maximum runtime must be between 10 and 3600 seconds");
    }
    validate_new_paths(&[&arguments.output, &arguments.receipt])?;
    Ok(())
}

fn unix_time_ns() -> Result<u64> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes Unix epoch")?
        .as_nanos();
    u64::try_from(nanos).context("nanosecond timestamp exceeds u64")
}

async fn wait_before_reconnect(deadline: Instant) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    tokio::time::sleep(remaining.min(Duration::from_millis(250))).await;
}

#[cfg(test)]
mod tests {
    use pumpfun_provider::capture::{SOLANA_LOG_RECORD_SCHEMA, SolanaLogRecord};
    use pumpfun_provider::source::Program;

    #[test]
    fn wrapper_round_trips_exact_payload_text() {
        let payload = r#"{"jsonrpc":"2.0","value":"\\n\"quoted\""}"#;
        let encoded = serde_json::to_vec(&SolanaLogRecord {
            schema: SOLANA_LOG_RECORD_SCHEMA,
            receive_wall_ns: 1,
            connection_epoch: 2,
            connection_sequence: 3,
            program: Program::Pump,
            slot: 4,
            signature: "signature",
            payload,
        })
        .expect("encode record");
        let decoded: serde_json::Value = serde_json::from_slice(&encoded).expect("decode record");
        assert_eq!(decoded["payload"], payload);
    }
}
