//! Offline exact R2 prefix set verifier.

use carrack_transfer::report::verify_r2_set;
use clap::Parser;
use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Compare a verified destination ledger with a complete R2 inventory")]
struct Arguments {
    /// Verified worker/materializer destination JSONL.
    #[arg(long)]
    expected: PathBuf,
    /// Complete R2 LIST JSONL containing key and size.
    #[arg(long)]
    actual: PathBuf,
    /// Structured verification output.
    #[arg(long)]
    output: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    let report = verify_r2_set(&arguments.expected, &arguments.actual, true)?;
    let parent = arguments
        .output
        .parent()
        .ok_or_else(|| anyhow::anyhow!("output path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".r2-set.tmp-{}", std::process::id()));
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
        || report.extra_objects != 0
        || report.size_mismatches != 0
    {
        anyhow::bail!("R2 prefix is not the exact expected object set");
    }
    Ok(())
}
