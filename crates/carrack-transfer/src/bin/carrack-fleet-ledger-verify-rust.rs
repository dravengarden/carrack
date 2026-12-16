//! Exact offline fleet-ledger verifier.

use anyhow::{Result, bail};
use carrack_transfer::fleet::{
    ExactFleetShardLedger, FleetShardLedger, verify_exact_fleet_ledgers, verify_fleet_ledgers,
};
use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Verify the exact union of finite worker manifests and ledgers")]
struct Arguments {
    /// Immutable full source JSONL manifest.
    #[arg(long)]
    manifest: PathBuf,
    /// Legacy newest-object selection; zero means all.
    #[arg(long, default_value_t = 0)]
    newest: usize,
    /// Number of deterministic legacy shards.
    #[arg(long, default_value_t = 0)]
    shard_count: usize,
    /// Expected destination bucket for exact finite jobs.
    #[arg(long)]
    destination_bucket: Option<String>,
    /// Expected normalized destination prefix for exact finite jobs.
    #[arg(long)]
    destination_prefix: Option<String>,
    /// `INDEX:RUN_ID:LEDGER_PATH`; repeat once per legacy shard.
    #[arg(long = "shard", value_parser = parse_shard)]
    shards: Vec<FleetShardLedger>,
    /// `INDEX:RUN_ID:MANIFEST_SHA256:MANIFEST_PATH:LEDGER_PATH`; repeat per exact shard.
    #[arg(long = "exact-shard", value_parser = parse_exact_shard)]
    exact_shards: Vec<ExactFleetShardLedger>,
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    if !arguments.shards.is_empty() && !arguments.exact_shards.is_empty() {
        bail!("shard and exact-shard modes are mutually exclusive");
    }
    let verification = if arguments.exact_shards.is_empty() {
        verify_fleet_ledgers(
            &arguments.manifest,
            arguments.newest,
            arguments.shard_count,
            &arguments.shards,
        )?
    } else {
        if arguments.newest != 0 {
            bail!("exact-shard mode requires newest=0 because manifests are already frozen");
        }
        if arguments.shard_count != 0 && arguments.shard_count != arguments.exact_shards.len() {
            bail!("shard-count does not match exact-shard arguments");
        }
        verify_exact_fleet_ledgers(
            &arguments.manifest,
            arguments.destination_bucket.as_deref().unwrap_or_default(),
            arguments.destination_prefix.as_deref().unwrap_or_default(),
            &arguments.exact_shards,
        )?
    };
    println!("{}", serde_json::to_string_pretty(&verification)?);
    Ok(())
}

fn parse_shard(value: &str) -> std::result::Result<FleetShardLedger, String> {
    let fields = value.splitn(3, ':').collect::<Vec<_>>();
    if fields.len() != 3 {
        return Err("shard must be INDEX:RUN_ID:LEDGER_PATH".to_owned());
    }
    let index = fields[0]
        .parse::<usize>()
        .map_err(|error| format!("invalid shard index: {error}"))?;
    Ok(FleetShardLedger {
        index,
        run_id: fields[1].to_owned(),
        ledger_path: fields[2].into(),
    })
}

fn parse_exact_shard(value: &str) -> std::result::Result<ExactFleetShardLedger, String> {
    let fields = value.splitn(5, ':').collect::<Vec<_>>();
    if fields.len() != 5 {
        return Err(
            "exact shard must be INDEX:RUN_ID:MANIFEST_SHA256:MANIFEST_PATH:LEDGER_PATH".to_owned(),
        );
    }
    Ok(ExactFleetShardLedger {
        index: fields[0]
            .parse::<usize>()
            .map_err(|error| format!("invalid exact shard index: {error}"))?,
        run_id: fields[1].to_owned(),
        manifest_sha256: fields[2].to_owned(),
        manifest_path: fields[3].into(),
        ledger_path: fields[4].into(),
    })
}
