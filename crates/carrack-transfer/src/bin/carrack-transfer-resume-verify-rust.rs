//! Offline resume verifier for finite transfer ledgers.

use anyhow::Result;
use carrack_transfer::resume::{ResumeConfig, ResumeLimits, verify_resume};
use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Validate finite-worker restart state without network clients")]
struct Arguments {
    #[arg(long = "run-id")]
    run_id: String,
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long = "expected-manifest-sha256")]
    expected_manifest_sha256: Option<String>,
    #[arg(long)]
    ledger: PathBuf,
    #[arg(long = "destination-bucket")]
    destination_bucket: String,
    #[arg(long = "destination-prefix")]
    destination_prefix: String,
    #[arg(long, default_value_t = 0)]
    newest: usize,
    #[arg(long = "shard-index", default_value_t = 0)]
    shard_index: usize,
    #[arg(long = "shard-count", default_value_t = 1)]
    shard_count: usize,
    #[arg(long = "maximum-source-bytes")]
    maximum_source_bytes: u64,
    #[arg(long = "maximum-destination-bytes")]
    maximum_destination_bytes: u64,
    #[arg(long = "maximum-objects")]
    maximum_objects: u64,
    #[arg(long = "maximum-object-bytes")]
    maximum_object_bytes: u64,
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    let verification = verify_resume(&ResumeConfig {
        run_id: arguments.run_id,
        manifest_path: arguments.manifest,
        expected_manifest_sha256: arguments.expected_manifest_sha256,
        ledger_path: arguments.ledger,
        destination_bucket: arguments.destination_bucket,
        destination_prefix: arguments.destination_prefix,
        newest: arguments.newest,
        shard_index: arguments.shard_index,
        shard_count: arguments.shard_count,
        limits: ResumeLimits {
            maximum_source_bytes: arguments.maximum_source_bytes,
            maximum_destination_bytes: arguments.maximum_destination_bytes,
            maximum_objects: arguments.maximum_objects,
            maximum_object_bytes: arguments.maximum_object_bytes,
        },
    })?;
    println!("{}", serde_json::to_string_pretty(&verification)?);
    Ok(())
}
