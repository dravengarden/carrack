//! Upload immutable recorder segments to R2 with full remote readback verification.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use carrack_transfer::segment_upload::{
    Config, Credentials, prune_uploaded_sources, prune_uploaded_sources_continuous,
    seal_upload_set, upload_pending, upload_pending_continuous,
};
use clap::Parser;
use reqwest::Url;
use serde_json::json;

#[derive(Debug, Parser)]
#[command(about = "Upload sealed recorder segments with durable receipts")]
struct Arguments {
    /// Directory containing `.sealed` artifacts and source receipts.
    #[arg(long)]
    input_directory: PathBuf,
    /// Directory containing staging files and durable upload receipts.
    #[arg(long)]
    state_directory: PathBuf,
    /// R2 S3 endpoint.
    #[arg(long, env = "CARRACK_R2_ENDPOINT")]
    endpoint: Url,
    /// R2 bucket.
    #[arg(long, env = "CARRACK_R2_BUCKET")]
    bucket: String,
    /// Immutable destination namespace.
    #[arg(long, default_value = "hyperliquid/realtime/v1")]
    prefix: String,
    /// Zstandard compression level.
    #[arg(long, default_value_t = 3)]
    compression_level: i32,
    /// Poll interval; zero performs one finite pass.
    #[arg(long, default_value_t = 30)]
    poll_seconds: u64,
    /// Delete source segments only after durable verified upload receipts exist.
    #[arg(long)]
    prune_uploaded_sources: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = Arguments::parse();
    if arguments.bucket.is_empty() {
        bail!("bucket must not be empty");
    }
    let credentials = load_credentials().context("load R2 credentials")?;
    let config = Config {
        input_directory: arguments.input_directory,
        state_directory: arguments.state_directory,
        endpoint: arguments.endpoint,
        bucket: arguments.bucket,
        prefix: arguments.prefix,
        compression_level: arguments.compression_level,
    };
    loop {
        let completed = if arguments.poll_seconds == 0 {
            upload_pending(&config, &credentials)
                .await
                .context("complete finite segment upload pass")?
        } else {
            match upload_pending_continuous(&config, &credentials).await {
                Ok(pass) => {
                    for failure in pass.failures {
                        emit_failure("segment_upload_source_isolated", &failure)?;
                    }
                    pass.completed
                }
                Err(error) => {
                    eprintln!(
                        "{}",
                        serde_json::to_string(&json!({
                            "event":"segment_upload_failed",
                            "code":error.code(),
                            "error":error.safe_message(),
                        }))?
                    );
                    Vec::new()
                }
            }
        };
        for receipt in completed {
            println!("{}", serde_json::to_string(&receipt)?);
        }
        if arguments.prune_uploaded_sources {
            let (files, bytes) = if arguments.poll_seconds == 0 {
                prune_uploaded_sources(&config).context("prune verified uploaded sources")?
            } else {
                match prune_uploaded_sources_continuous(&config) {
                    Ok(pass) => {
                        for failure in pass.failures {
                            emit_failure("segment_prune_source_isolated", &failure)?;
                        }
                        (pass.files, pass.bytes)
                    }
                    Err(error) => {
                        eprintln!(
                            "{}",
                            serde_json::to_string(&json!({
                                "event":"segment_prune_failed",
                                "code":error.code(),
                                "error":error.safe_message(),
                            }))?
                        );
                        (0, 0)
                    }
                }
            };
            if files != 0 {
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "event": "uploaded_sources_pruned",
                        "files": files,
                        "bytes": bytes,
                    }))?
                );
            }
        }
        if arguments.poll_seconds == 0 {
            println!(
                "{}",
                serde_json::to_string(
                    &seal_upload_set(&config, &credentials)
                        .await
                        .context("seal finite upload set")?
                )?
            );
            break;
        }
        tokio::time::sleep(Duration::from_secs(arguments.poll_seconds)).await;
    }
    Ok(())
}

fn emit_failure(
    event: &str,
    failure: &carrack_transfer::segment_upload::UploadFailure,
) -> Result<()> {
    eprintln!(
        "{}",
        serde_json::to_string(&json!({
            "event":event,
            "source_receipt":failure.source_receipt,
            "code":failure.code,
            "error":failure.message,
        }))?
    );
    Ok(())
}

fn load_credentials() -> Result<Credentials> {
    let Ok(directory) = std::env::var("CREDENTIALS_DIRECTORY") else {
        return Credentials::from_env().map_err(Into::into);
    };
    let directory = Path::new(&directory);
    if !directory.is_absolute() {
        bail!("CREDENTIALS_DIRECTORY must be absolute");
    }
    let access_key = read_credential(directory, "r2-access-key-id", false)?
        .context("r2-access-key-id systemd credential is required")?;
    let secret_key = read_credential(directory, "r2-secret-access-key", false)?
        .context("r2-secret-access-key systemd credential is required")?;
    let session_token = read_credential(directory, "r2-session-token", true)?;
    Credentials::from_values(access_key, secret_key, session_token).map_err(Into::into)
}

fn read_credential(directory: &Path, name: &str, optional: bool) -> Result<Option<String>> {
    let path = directory.join(name);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    if bytes.is_empty() || bytes.len() > 16 * 1024 || bytes.contains(&0) {
        bail!("{name} systemd credential is invalid");
    }
    let value = String::from_utf8(bytes).with_context(|| format!("decode {name}"))?;
    let value = value.strip_suffix('\n').unwrap_or(&value);
    if value.is_empty() || value.contains('\n') || value.contains('\r') {
        bail!("{name} systemd credential is invalid");
    }
    Ok(Some(value.to_owned()))
}
#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
