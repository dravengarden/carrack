//! Fetch sealed telemetry from R2, import it to Hawk, then delete it remotely.

use std::{fs, path::PathBuf};

use clap::Parser;
use telemetry_spool::{
    Credentials,
    fetch::{FetchConfig, ObjectFetcher},
};

#[derive(Debug, Parser)]
#[command(about = "Fetch verified OTLP batches from R2 into Hawk Victoria services")]
struct Arguments {
    /// S3-compatible R2 account endpoint.
    #[arg(long, env = "CARRACK_TELEMETRY_R2_ENDPOINT")]
    endpoint: url::Url,
    /// Dedicated telemetry bucket.
    #[arg(long, env = "CARRACK_TELEMETRY_R2_BUCKET")]
    bucket: String,
    /// Listed object prefix.
    #[arg(long, env = "CARRACK_TELEMETRY_R2_PREFIX", default_value = "otlp/v1")]
    prefix: String,
    /// Durable verified source-batch directory.
    #[arg(
        long,
        env = "CARRACK_TELEMETRY_FETCH_DIRECTORY",
        default_value = "/var/lib/carrack-telemetry-fetch"
    )]
    directory: PathBuf,
    /// Full OTLP/HTTP metrics URL (Clio uses `/v1/metrics`).
    #[arg(
        long,
        env = "CARRACK_TELEMETRY_METRICS_ENDPOINT",
        default_value = "http://127.0.0.1:4318/v1/metrics"
    )]
    metrics_endpoint: url::Url,
    /// Full OTLP/HTTP logs URL (Clio uses `/v1/logs`).
    #[arg(
        long,
        env = "CARRACK_TELEMETRY_LOGS_ENDPOINT",
        default_value = "http://127.0.0.1:4318/v1/logs"
    )]
    logs_endpoint: url::Url,
    /// Send absolute counter snapshots as gauges to Clio.
    #[arg(long, env = "CARRACK_TELEMETRY_CLIO_METRICS")]
    clio_metrics: bool,
    /// Maximum compressed object size.
    #[arg(long, default_value_t = 262_144)]
    maximum_object_bytes: usize,
    /// Carrack control-plane base URL.
    #[arg(long, env = "CARRACK_CONTROL_URL")]
    control_endpoint: url::Url,
    /// Hawk control-plane operator token.
    #[arg(long, env = "CARRACK_CONTROL_API_TOKEN")]
    control_token: Option<String>,
    /// Registered regional telemetry pool.
    #[arg(long, env = "CARRACK_TELEMETRY_POOL_ID")]
    telemetry_pool_id: String,
    /// Hawk importer generation.
    #[arg(
        long,
        env = "CARRACK_TELEMETRY_IMPORTER_GENERATION",
        default_value_t = 1
    )]
    importer_generation: u64,
}

#[tokio::main(worker_threads = 1)]
async fn main() -> std::process::ExitCode {
    let arguments = Arguments::parse();
    let started = std::time::Instant::now();
    let mut event = serde_json::json!({"event":"telemetry_fetch","pool":arguments.telemetry_pool_id,"generation":arguments.importer_generation,"code":"setup","outcome":"failed"});
    let result = fetch(arguments, &mut event).await;
    event["elapsed_ms"] = serde_json::json!(started.elapsed().as_millis());
    eprintln!("{event}");
    if result.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

async fn fetch(arguments: Arguments, event: &mut serde_json::Value) -> anyhow::Result<()> {
    let control_token = arguments
        .control_token
        .map_or_else(load_control_token, Ok)?;
    let fetcher = ObjectFetcher::new(
        FetchConfig {
            endpoint: arguments.endpoint,
            bucket: arguments.bucket,
            prefix: arguments.prefix,
            directory: arguments.directory,
            metrics_endpoint: arguments.metrics_endpoint,
            logs_endpoint: arguments.logs_endpoint,
            clio_metrics: arguments.clio_metrics,
            maximum_object_bytes: arguments.maximum_object_bytes,
            control_endpoint: arguments.control_endpoint,
            control_token,
            telemetry_pool_id: arguments.telemetry_pool_id,
            importer_generation: arguments.importer_generation,
        },
        Credentials::from_env()?,
    )?;
    event["code"] = serde_json::json!("receipts");
    let report = fetcher.run_receipts().await?;
    event["outcome"] = serde_json::json!("succeeded");
    event["code"] = serde_json::json!("none");
    event["imported"] = serde_json::json!(report.imported);
    event["resumed"] = serde_json::json!(report.resumed);
    event["bytes"] = serde_json::json!(report.bytes);
    Ok(())
}

fn load_control_token() -> anyhow::Result<String> {
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY")
        .ok_or_else(|| anyhow::anyhow!("CARRACK_CONTROL_API_TOKEN is required"))?;
    let value = fs::read_to_string(PathBuf::from(directory).join("control-api-token"))?;
    let value = value.trim();
    anyhow::ensure!(
        value.len() >= 32 && !value.contains(char::is_whitespace),
        "control-api-token systemd credential is invalid"
    );
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::Arguments;
    use clap::CommandFactory;

    #[test]
    fn otlp_defaults_use_loopback() {
        let command = Arguments::command();
        for signal in ["metrics", "logs"] {
            let id = format!("{signal}_endpoint");
            let argument = command
                .get_arguments()
                .find(|arg| arg.get_id().as_str() == id)
                .expect("OTLP endpoint argument");
            assert_eq!(
                argument.get_default_values(),
                [std::ffi::OsString::from(format!(
                    "http://127.0.0.1:4318/v1/{signal}"
                ))]
            );
        }
    }
}
