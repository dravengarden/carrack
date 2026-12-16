//! Stream a finite raw Pump.fun capture into pinned economic event records.

use anyhow::{Context as _, Result, bail};
use clap::Parser;
use pumpfun_provider::TRANSFORM_CONTRACT;
use pumpfun_provider::artifact::{
    private_new_file, publish_no_replace, sha256_file, temporary_sibling, validate_input_file,
    validate_new_paths,
};
use pumpfun_provider::capture::{
    CaptureReceipt, DECODE_RECEIPT_SCHEMA, DecodeCounters, DecodeReceipt, SolanaLogRecord,
};
use pumpfun_provider::events::decode_record;
use pumpfun_provider::source::Program;
use pumpfun_provider::source::{OFFICIAL_DOCS_REVISION, PUMP_IDL_SHA256};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Read as _, Write};
use std::path::{Path, PathBuf};

const MAX_RECORD_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(about = "Decode one finite Pump.fun raw capture under its pinned IDL")]
struct Arguments {
    /// Existing absolute Zstd JSONL raw-capture path.
    #[arg(long)]
    input: PathBuf,
    /// Existing absolute receipt that binds the raw capture selection and bytes.
    #[arg(long)]
    capture_receipt: PathBuf,
    /// New absolute Zstd JSONL decoded-transaction path.
    #[arg(long)]
    output: PathBuf,
    /// New absolute decode receipt path.
    #[arg(long)]
    receipt: PathBuf,
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    validate_arguments(&arguments)?;
    run(&arguments)
}

fn validate_arguments(arguments: &Arguments) -> Result<()> {
    validate_input_file(&arguments.input)?;
    validate_input_file(&arguments.capture_receipt)?;
    if arguments.input == arguments.capture_receipt {
        bail!("raw capture and capture receipt must be distinct");
    }
    validate_new_paths(&[&arguments.output, &arguments.receipt])?;
    Ok(())
}

fn run(arguments: &Arguments) -> Result<()> {
    let source_bytes = fs::metadata(&arguments.input)?.len();
    let source_sha256 = sha256_file(&arguments.input)?;
    let capture_receipt: CaptureReceipt =
        serde_json::from_reader(File::open(&arguments.capture_receipt).with_context(|| {
            format!(
                "open Pump.fun capture receipt {}",
                arguments.capture_receipt.display()
            )
        })?)?;
    capture_receipt.validate_source(&arguments.input, source_bytes, &source_sha256)?;
    if capture_receipt.selection.programs.len() != 1
        || capture_receipt.selection.programs[0].program != Program::Pump
    {
        bail!("event transform requires a Pump-only source selection");
    }
    let temporary_output = temporary_sibling(&arguments.output)?;
    let output_file = private_new_file(&temporary_output)?;
    let mut encoder = zstd::stream::write::Encoder::new(output_file, 3)
        .context("create Pump.fun event compressor")?;
    let counters = transform_records(&arguments.input, &mut encoder)?;
    if counters.source_records == 0 {
        bail!("Pump.fun capture contains no source records");
    }
    if counters.source_records != capture_receipt.counters.accepted_notifications {
        bail!("decoded source-record count differs from the capture receipt");
    }
    let output_file = encoder
        .finish()
        .context("finish Pump.fun event compressor")?;
    output_file
        .sync_all()
        .context("synchronize decoded events")?;
    drop(output_file);
    publish_no_replace(&temporary_output, &arguments.output)?;
    let source_capture_receipt_sha256 = sha256_file(&arguments.capture_receipt)?;
    let receipt = DecodeReceipt {
        schema: DECODE_RECEIPT_SCHEMA.to_owned(),
        exploratory_only: true,
        qualification_blocked: counters.unknown_pump_events > 0
            || counters.truncated_transactions > 0
            || capture_receipt.counters.connection_failures > 0
            || capture_receipt.counters.disconnections > 0,
        transform_contract: TRANSFORM_CONTRACT.to_owned(),
        official_docs_revision: OFFICIAL_DOCS_REVISION.to_owned(),
        pump_idl_sha256: PUMP_IDL_SHA256.to_owned(),
        source_capture_receipt_path: arguments.capture_receipt.display().to_string(),
        source_capture_receipt_sha256: source_capture_receipt_sha256.clone(),
        source_selection_sha256: capture_receipt.selection_sha256.clone(),
        source_commitment: capture_receipt.selection.commitment,
        source_path: arguments.input.display().to_string(),
        source_bytes,
        source_sha256,
        output_path: arguments.output.display().to_string(),
        output_format: "jsonl.zst".to_owned(),
        output_bytes: fs::metadata(&arguments.output)?.len(),
        output_sha256: sha256_file(&arguments.output)?,
        counters,
    };
    receipt.validate(
        &capture_receipt,
        &arguments.capture_receipt,
        &source_capture_receipt_sha256,
    )?;
    receipt.validate_output(
        &arguments.output,
        fs::metadata(&arguments.output)?.len(),
        &sha256_file(&arguments.output)?,
    )?;
    write_receipt(&arguments.receipt, &receipt)?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

fn transform_records(input: &Path, output: &mut impl Write) -> Result<DecodeCounters> {
    let input_file = File::open(input)
        .with_context(|| format!("open Pump.fun raw capture {}", input.display()))?;
    let decompressor =
        zstd::stream::read::Decoder::new(input_file).context("open Pump.fun raw Zstd stream")?;
    let mut reader = BufReader::new(decompressor);
    let mut counters = DecodeCounters::default();
    let mut seen_transactions = BTreeMap::<String, SeenTransaction>::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader
            .by_ref()
            .take(u64::try_from(MAX_RECORD_BYTES + 1).expect("record limit fits u64"))
            .read_until(b'\n', &mut line)
            .context("read Pump.fun raw record")?;
        if read == 0 {
            break;
        }
        if line.len() > MAX_RECORD_BYTES {
            bail!("Pump.fun raw record exceeds {MAX_RECORD_BYTES} bytes");
        }
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        if line.is_empty() {
            bail!("Pump.fun raw capture contains an empty record");
        }
        counters.source_records = counters.source_records.saturating_add(1);
        let record: SolanaLogRecord<String> = serde_json::from_slice(&line)
            .with_context(|| format!("decode Pump.fun raw record {}", counters.source_records))?;
        let transformed = decode_record(&record).with_context(|| {
            format!("transform Pump.fun raw record {}", counters.source_records)
        })?;
        let signature = transformed.signature().to_owned();
        let semantic_sha256 = transformed.semantic_sha256()?;
        match seen_transactions.entry(signature.clone()) {
            Entry::Occupied(mut occupied) => {
                counters.duplicate_source_records =
                    counters.duplicate_source_records.saturating_add(1);
                let seen = occupied.get_mut();
                if seen.semantic_sha256 != semantic_sha256 {
                    bail!(
                        "Pump.fun signature {signature} was redelivered with different slot or event semantics"
                    );
                }
                if !seen.duplicate_observed {
                    seen.duplicate_observed = true;
                    counters.duplicate_signature_groups =
                        counters.duplicate_signature_groups.saturating_add(1);
                }
                continue;
            }
            Entry::Vacant(vacant) => {
                vacant.insert(SeenTransaction {
                    semantic_sha256,
                    duplicate_observed: false,
                });
                counters.unique_source_transactions =
                    counters.unique_source_transactions.saturating_add(1);
            }
        }
        accumulate_counters(&transformed, &mut counters);
        if transformed.should_emit() {
            serde_json::to_writer(&mut *output, &transformed)?;
            output.write_all(b"\n")?;
            counters.emitted_transactions = counters.emitted_transactions.saturating_add(1);
        }
    }
    Ok(counters)
}

#[derive(Debug)]
struct SeenTransaction {
    semantic_sha256: String,
    duplicate_observed: bool,
}

fn accumulate_counters(
    decoded: &pumpfun_provider::events::DecodedTransaction,
    counters: &mut DecodeCounters,
) {
    counters.economic_events = counters
        .economic_events
        .saturating_add(u64::try_from(decoded.economic_event_count()).expect("usize fits u64"));
    for event_type in decoded.economic_event_types() {
        let count = counters
            .event_type_counts
            .entry(event_type.to_owned())
            .or_default();
        *count = count.saturating_add(1);
    }
    counters.known_non_economic_events = counters
        .known_non_economic_events
        .saturating_add(decoded.known_non_economic_event_count());
    counters.unknown_pump_events = counters
        .unknown_pump_events
        .saturating_add(u64::try_from(decoded.unknown_pump_event_count()).expect("usize fits u64"));
    counters.pump_program_data_lines = counters
        .pump_program_data_lines
        .saturating_add(decoded.pump_program_data_line_count());
    counters.foreign_program_data_lines = counters
        .foreign_program_data_lines
        .saturating_add(decoded.foreign_program_data_line_count());
    if decoded.log_was_truncated() {
        counters.truncated_transactions = counters.truncated_transactions.saturating_add(1);
    }
}

fn write_receipt(path: &Path, receipt: &DecodeReceipt) -> Result<()> {
    let temporary = temporary_sibling(path)?;
    let mut file = private_new_file(&temporary)?;
    serde_json::to_writer_pretty(&mut file, receipt)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    publish_no_replace(&temporary, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::transform_records;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use pumpfun_provider::capture::{SOLANA_LOG_RECORD_SCHEMA, SolanaLogRecord};
    use pumpfun_provider::source::{PUMP_PROGRAM_ID, Program};
    use serde_json::json;
    use std::fs::{self, File};
    use std::io::Write as _;
    use std::path::PathBuf;

    const KNOWN_EVENT_DISCRIMINATOR: [u8; 8] = [64, 69, 192, 104, 29, 30, 25, 107];

    #[test]
    fn exact_signature_replays_emit_once_and_remain_counted() {
        let first = record(42, "same-signature", 1, 1);
        let replay = record(42, "same-signature", 2, 2);
        let input = write_capture(&[first, replay]);
        let mut output = Vec::new();

        let counters = transform_records(&input, &mut output).expect("deduplicate replay");

        assert_eq!(counters.source_records, 2);
        assert_eq!(counters.unique_source_transactions, 1);
        assert_eq!(counters.duplicate_source_records, 1);
        assert_eq!(counters.duplicate_signature_groups, 1);
        assert_eq!(counters.emitted_transactions, 1);
        assert_eq!(
            String::from_utf8(output)
                .expect("decoded JSON is UTF-8")
                .lines()
                .count(),
            1
        );
        fs::remove_file(input).expect("remove capture fixture");
    }

    #[test]
    fn signature_replays_with_different_semantics_fail_closed() {
        let first = record(42, "variant-signature", 1, 1);
        let variant = record(43, "variant-signature", 2, 2);
        let input = write_capture(&[first, variant]);
        let mut output = Vec::new();

        let error = transform_records(&input, &mut output).expect_err("reject variant replay");

        assert!(
            error
                .to_string()
                .contains("different slot or event semantics")
        );
        fs::remove_file(input).expect("remove capture fixture");
    }

    fn record(
        slot: u64,
        signature: &str,
        receive_wall_ns: u64,
        connection_sequence: u64,
    ) -> SolanaLogRecord<String> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": "logsNotification",
            "params": {
                "subscription": 1,
                "result": {
                    "context": {"slot": slot},
                    "value": {
                        "signature": signature,
                        "err": null,
                        "logs": [
                            format!("Program {PUMP_PROGRAM_ID} invoke [1]"),
                            format!(
                                "Program data: {}",
                                STANDARD.encode(KNOWN_EVENT_DISCRIMINATOR)
                            ),
                            format!("Program {PUMP_PROGRAM_ID} success")
                        ]
                    }
                }
            }
        })
        .to_string();
        SolanaLogRecord {
            schema: SOLANA_LOG_RECORD_SCHEMA.to_owned(),
            receive_wall_ns,
            connection_epoch: 1,
            connection_sequence,
            program: Program::Pump,
            slot,
            signature: signature.to_owned(),
            payload,
        }
    }

    fn write_capture(records: &[SolanaLogRecord<String>]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "carrack-pumpfun-decode-test-{}.jsonl.zst",
            uuid::Uuid::new_v4()
        ));
        let file = File::create(&path).expect("create capture fixture");
        let mut encoder = zstd::stream::write::Encoder::new(file, 1).expect("create encoder");
        for record in records {
            serde_json::to_writer(&mut encoder, record).expect("encode record");
            encoder.write_all(b"\n").expect("terminate record");
        }
        encoder.finish().expect("finish fixture");
        path
    }
}
