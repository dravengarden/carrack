//! Materialize one exact recorder upload set from R2 onto Hawk.

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use carrack_transfer::{
    s3::Credentials,
    segment_materialize::{Config, materialize},
};
use clap::Parser;
use reqwest::Url;

#[derive(Debug, Parser)]
#[command(about = "Materialize an exact recorder upload set with full verification")]
struct Arguments {
    /// R2 S3 endpoint.
    #[arg(long, env = "CARRACK_R2_ENDPOINT")]
    endpoint: Url,
    /// Exact R2 bucket selected by the control plane.
    #[arg(long, env = "CARRACK_R2_BUCKET")]
    bucket: String,
    /// Immutable upload-set manifest object key.
    #[arg(long)]
    manifest_key: String,
    /// Expected SHA-256 of the exact upload-set bytes.
    #[arg(long)]
    manifest_sha256: String,
    /// Expected exact upload-set byte count.
    #[arg(long)]
    manifest_bytes: u64,
    /// Final Hawk raw-data directory.
    #[arg(long)]
    output_directory: PathBuf,
    /// Private partial-download and receipt directory.
    #[arg(long)]
    state_directory: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = Arguments::parse();
    if arguments.bucket.is_empty() || arguments.manifest_key.is_empty() {
        bail!("bucket and manifest key must not be empty");
    }
    let credentials = Credentials::from_env().context("load scoped R2 read credentials")?;
    let receipt = materialize(
        &Config {
            endpoint: arguments.endpoint,
            bucket: arguments.bucket,
            manifest_key: arguments.manifest_key,
            manifest_sha256: arguments.manifest_sha256,
            manifest_bytes: arguments.manifest_bytes,
            output_directory: arguments.output_directory,
            state_directory: arguments.state_directory,
        },
        &credentials,
    )
    .await
    .context("materialize exact upload set")?;
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
