//! Deterministic finite-shard planner.

use carrack_transfer::sharding::{build_shard_plan, write_shard_manifests};
use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Build deterministic byte-balanced finite worker shards")]
struct Arguments {
    /// Immutable source JSONL manifest.
    #[arg(long)]
    manifest: PathBuf,
    /// Plan only the newest N objects; zero means all.
    #[arg(long, default_value_t = 0)]
    newest: usize,
    /// Number of deterministic byte-balanced shards.
    #[arg(long)]
    shards: usize,
    /// Write one exact manifest per shard.
    #[arg(long)]
    output_directory: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    let plan = if let Some(output_directory) = arguments.output_directory {
        write_shard_manifests(
            &arguments.manifest,
            arguments.newest,
            arguments.shards,
            &output_directory,
        )?
    } else {
        build_shard_plan(&arguments.manifest, arguments.newest, arguments.shards)?
    };
    println!("{}", serde_json::to_string_pretty(&plan)?);
    Ok(())
}
