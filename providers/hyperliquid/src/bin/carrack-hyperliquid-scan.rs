//! Emit strict Hyperliquid quality and market-availability evidence.

use anyhow::{Context, Result};
use carrack_core::generation::GenerationManifest;
use clap::{Parser, ValueEnum};
use hyperliquid_provider::scanner::scan_generation_evidence;
use std::io::{self, Read};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum OutputDocument {
    /// Quality and optional market availability wrapper.
    Bundle,
    /// Artifact-level quality evidence only.
    Quality,
    /// Standalone market availability evidence only.
    MarketAvailability,
}

#[derive(Debug, Parser)]
#[command(about = "Scan one immutable Hyperliquid generation manifest")]
struct Args {
    /// Absolute `DuckDB` executable path.
    #[arg(long)]
    duckdb: PathBuf,
    /// Absolute lz4 executable path.
    #[arg(long)]
    lz4: PathBuf,
    /// Absolute generation materialization root.
    #[arg(long)]
    materialization_root: PathBuf,
    /// JSON document written to stdout.
    #[arg(long, value_enum, default_value_t = OutputDocument::Bundle)]
    output_document: OutputDocument,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut input = Vec::new();
    io::stdin()
        .take(16 * 1024 * 1024)
        .read_to_end(&mut input)
        .context("read generation manifest from stdin")?;
    let manifest: GenerationManifest =
        serde_json::from_slice(&input).context("decode generation manifest")?;
    let evidence = scan_generation_evidence(
        &args.duckdb,
        &args.lz4,
        &args.materialization_root,
        &manifest,
    )
    .context("scan generation")?;
    let output = io::stdout();
    let writer = output.lock();
    match args.output_document {
        OutputDocument::Bundle => {
            serde_json::to_writer_pretty(writer, &evidence).context("write scan evidence")?;
        }
        OutputDocument::Quality => {
            serde_json::to_writer_pretty(writer, &evidence.quality)
                .context("write quality evidence")?;
        }
        OutputDocument::MarketAvailability => {
            let availability = evidence.market_availability.as_ref().ok_or_else(|| {
                anyhow::anyhow!("generation contains no market availability evidence")
            })?;
            serde_json::to_writer_pretty(writer, availability)
                .context("write market availability evidence")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Args, OutputDocument};
    use clap::Parser;

    #[test]
    fn output_document_is_closed_and_defaults_to_bundle() {
        let common = [
            "scan",
            "--duckdb",
            "/bin/duckdb",
            "--lz4",
            "/bin/lz4",
            "--materialization-root",
            "/data",
        ];
        let default = Args::try_parse_from(common).expect("default arguments");
        assert_eq!(default.output_document, OutputDocument::Bundle);

        let availability = Args::try_parse_from(
            common
                .into_iter()
                .chain(["--output-document", "market-availability"]),
        )
        .expect("availability arguments");
        assert_eq!(
            availability.output_document,
            OutputDocument::MarketAvailability
        );
        assert!(
            Args::try_parse_from(common.into_iter().chain(["--output-document", "unknown"]),)
                .is_err()
        );
    }
}
