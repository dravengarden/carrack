//! Generate one exact all-perpetual active-context recorder selection.

use std::{
    fs::OpenOptions, io::Write as _, os::unix::fs::OpenOptionsExt as _, path::PathBuf,
    time::Duration,
};

use anyhow::{Context, Result};
use clap::Parser;
use hyperliquid_provider::realtime::active_context_selection_from_all_perp_metas;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const INFO_URL: &str = "https://api.hyperliquid.xyz/info";

#[derive(Debug, Parser)]
#[command(about = "Generate an exact Hyperliquid all-perpetual context selection")]
struct Arguments {
    /// Create-new output path for the selection manifest.
    #[arg(long)]
    output: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = Arguments::parse();
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let metadata: Value = client
        .post(INFO_URL)
        .json(&json!({"type":"allPerpMetas"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let selection = active_context_selection_from_all_perp_metas(&metadata)?;
    let mut bytes = serde_json::to_vec(&selection)?;
    bytes.push(b'\n');
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&arguments.output)
        .with_context(|| format!("create selection {}", arguments.output.display()))?;
    output.write_all(&bytes)?;
    output.sync_all()?;
    drop(output);
    let parent = arguments
        .output
        .parent()
        .context("selection output path has no parent")?;
    std::fs::File::open(parent)?.sync_all()?;

    serde_json::to_writer_pretty(
        std::io::stdout(),
        &json!({
            "schema":"carrack-hyperliquid-context-selection-receipt/v1",
            "output":arguments.output,
            "selection_digest_hex":selection.digest(),
            "manifest_sha256_hex":hex::encode(Sha256::digest(&bytes)),
            "subscription_count":selection.subscriptions.len(),
        }),
    )?;
    println!();
    Ok(())
}
