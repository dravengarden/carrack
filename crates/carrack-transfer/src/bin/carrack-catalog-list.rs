//! Acquire one complete bounded S3 inventory for catalog sealing.

use anyhow::{Context as _, Result};
use carrack_transfer::catalog_list::{ListConfig, list_to_inventory, scope_digest};
use carrack_transfer::s3::Credentials;
use clap::Parser;
use reqwest::{Client, Url};
use serde_json::json;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "List one frozen S3 catalog scope into immutable JSONL")]
struct Arguments {
    /// Path-style S3 endpoint without bucket, query, or fragment.
    #[arg(long)]
    endpoint: Url,
    /// Exact source Region used for `SigV4`.
    #[arg(long)]
    region: String,
    /// Exact general-purpose source bucket.
    #[arg(long)]
    bucket: String,
    /// Exact source prefix, or empty for the complete bucket.
    #[arg(long, default_value = "")]
    prefix: String,
    /// Optional expected 12-digit AWS bucket-owner account.
    #[arg(long)]
    expected_bucket_owner: Option<String>,
    /// Acknowledge Requester Pays on every page.
    #[arg(long)]
    requester_pays: bool,
    /// Use unsigned requests for a public non-Requester-Pays bucket.
    #[arg(long)]
    unsigned: bool,
    /// Frozen source-scope SHA-256 from the task.
    #[arg(long)]
    expected_scope_digest_hex: Option<String>,
    /// Print the exact scope digest without credentials or network access.
    #[arg(long)]
    scope_digest_only: bool,
    /// Maximum `ListObjectsV2` pages.
    #[arg(long)]
    maximum_pages: u64,
    /// Maximum listed objects.
    #[arg(long)]
    maximum_objects: u64,
    /// Maximum successful LIST response bytes.
    #[arg(long)]
    maximum_network_bytes: u64,
    /// Maximum exact raw inventory JSONL bytes.
    #[arg(long)]
    maximum_inventory_bytes: u64,
    /// New immutable raw inventory JSONL.
    #[arg(long)]
    output: PathBuf,
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "schema": "carrack-catalog-list-error/v1",
                "error": format!("{error:#}"),
            }))
            .unwrap_or_else(|_| {
                "{\"schema\":\"carrack-catalog-list-error/v1\",\"error\":\"encode failure\"}"
                    .to_owned()
            })
        );
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let arguments = Arguments::parse();
    let config = ListConfig {
        endpoint: arguments.endpoint,
        region: arguments.region,
        bucket: arguments.bucket,
        prefix: arguments.prefix,
        expected_bucket_owner: arguments.expected_bucket_owner,
        requester_pays: arguments.requester_pays,
        expected_scope_digest_hex: arguments.expected_scope_digest_hex.unwrap_or_default(),
        maximum_pages: arguments.maximum_pages,
        maximum_objects: arguments.maximum_objects,
        maximum_network_bytes: arguments.maximum_network_bytes,
        maximum_inventory_bytes: arguments.maximum_inventory_bytes,
    };
    if arguments.scope_digest_only {
        println!("{}", scope_digest(&config));
        return Ok(());
    }
    let credentials = if arguments.unsigned {
        None
    } else {
        Some(Credentials::from_source_env().context("load protected source credentials")?)
    };
    let summary = list_to_inventory(
        &Client::new(),
        credentials.as_ref(),
        &config,
        &arguments.output,
    )
    .await?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
