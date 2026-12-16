//! Offline R2 membership verifier for an append-only dataset prefix.

use carrack_transfer::report::verify_r2_membership;
use clap::Parser;
use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Verify one transfer ledger inside a complete R2 inventory")]
struct Arguments {
    /// Verified worker destination ledger JSONL.
    #[arg(long)]
    expected: PathBuf,
    /// Complete R2 LIST JSONL containing key, size, and `ETag`.
    #[arg(long)]
    actual: PathBuf,
    /// Structured verification output.
    #[arg(long)]
    output: PathBuf,
    /// Permit objects from older or newer immutable transfer windows.
    #[arg(long)]
    allow_extra: bool,
}

fn main() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    let report = verify_r2_membership(&arguments.expected, &arguments.actual, true)?;
    let parent = arguments
        .output
        .parent()
        .ok_or_else(|| anyhow::anyhow!("output path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".r2-membership.tmp-{}", std::process::id()));
    let result = (|| -> anyhow::Result<()> {
        let mut file = File::create(&temporary)?;
        serde_json::to_writer_pretty(&mut file, &report)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary, &arguments.output)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.listing_complete
        || report.missing_objects != 0
        || report.size_mismatches != 0
        || report.etag_mismatches != 0
        || (!arguments.allow_extra && report.extra_objects != 0)
    {
        anyhow::bail!("R2 inventory does not satisfy the expected membership");
    }
    Ok(())
}
