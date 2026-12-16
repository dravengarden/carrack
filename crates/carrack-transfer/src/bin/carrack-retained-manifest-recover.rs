//! Recover one exact immutable manifest from its complete retained ledger.

use anyhow::Result;
use carrack_transfer::retained_manifest::recover;
use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Recover an exact finite-worker manifest from a retained ledger")]
struct Arguments {
    #[arg(long)]
    ledger: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long = "run-id")]
    run_id: String,
    #[arg(long = "manifest-sha256")]
    manifest_sha256: String,
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    let summary = recover(
        &arguments.ledger,
        &arguments.output,
        &arguments.run_id,
        &arguments.manifest_sha256,
    )?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
