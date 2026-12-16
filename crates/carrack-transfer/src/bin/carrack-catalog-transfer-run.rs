//! Execute one finite catalog transfer-planning attempt through its scoped API.

use anyhow::{Context as _, Result, bail, ensure};
use clap::{Parser, ValueEnum};
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use reqwest::{Client, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Command;
use tokio::sync::watch;
use url::Url;

const TOKEN_ENV: &str = "CARRACK_PLANNING_CALLBACK_TOKEN";
const STREAM_BUFFER_BYTES: usize = 64 * 1_024;
const REQUEST_TIMEOUT: Duration = Duration::from_mins(2);
const MAXIMUM_REQUEST_ATTEMPTS: u32 = 4;
const MAXIMUM_CONCURRENT_BATCH_UPLOADS: usize = 8;

#[cfg(feature = "jemalloc")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ArtifactKind {
    Snapshot,
    Delta,
}

impl ArtifactKind {
    const fn as_arg(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::Delta => "delta",
        }
    }
}

#[derive(Debug, Parser)]
#[command(about = "Run one bounded catalog transfer-planning attempt")]
struct Arguments {
    #[arg(long)]
    control_origin: Url,
    #[arg(long)]
    planning_attempt_id: String,
    #[arg(long, value_enum)]
    artifact_kind: ArtifactKind,
    #[arg(long)]
    work_directory: PathBuf,
    #[arg(long, default_value = "/usr/local/bin/carrack-catalog-transfer-plan")]
    planner_binary: PathBuf,
    #[arg(long)]
    expected_planner_sha256_hex: String,
    #[arg(long)]
    expires_at_ms: u64,
    #[arg(long)]
    maximum_objects: u64,
    #[arg(long)]
    maximum_source_bytes: u64,
    #[arg(long)]
    maximum_manifest_bytes: u64,
    #[arg(long)]
    maximum_input_records: u64,
    #[arg(long)]
    maximum_plan_source_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannerOutput {
    schema: String,
    artifact_sha256_hex: String,
    summary: PlanSummary,
    batch_set_root_hex: String,
    batches: Vec<BatchReceipt>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanSummary {
    schema: String,
    input_records: u64,
    selected_objects: u64,
    selected_source_bytes: u64,
    metadata_only_updates: u64,
    upstream_deletions: u64,
    batch_count: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchReceipt {
    batch_sequence: u64,
    file_name: String,
    manifest_bytes: u64,
    manifest_sha256_hex: String,
    object_count: u64,
    source_bytes: u64,
}

#[derive(Serialize)]
struct TerminalReport {
    schema: &'static str,
    failure_code: &'static str,
    failure_message: String,
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_attempt_id(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' => true,
            b'0'..=b'9' | b'_' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_control_origin(origin: &Url) -> bool {
    let internal_control = origin.scheme() == "http"
        && matches!(
            origin.host_str(),
            Some("carrack.control" | "127.0.0.1" | "192.0.2.1")
        );
    (origin.scheme() == "https" || internal_control)
        && origin.path() == "/"
        && origin.query().is_none()
        && origin.fragment().is_none()
        && origin.username().is_empty()
        && origin.password().is_none()
}

fn endpoint(arguments: &Arguments, action: &str) -> Result<Url> {
    ensure!(
        valid_control_origin(&arguments.control_origin),
        "control origin must be one exact HTTPS or platform-internal origin"
    );
    arguments
        .control_origin
        .join(&format!(
            "internal/v1/catalog-raw-transfer-planning-attempts/{}:{action}",
            arguments.planning_attempt_id
        ))
        .context("construct scoped planning endpoint")
}

fn now_ms() -> Result<u64> {
    u64::try_from(chrono::Utc::now().timestamp_millis()).context("system clock precedes Unix epoch")
}

fn remaining(arguments: &Arguments) -> Result<Duration> {
    let now = now_ms()?;
    ensure!(arguments.expires_at_ms > now, "planning deadline expired");
    Ok(Duration::from_millis(arguments.expires_at_ms - now))
}

fn digest_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path).context("open file for digest")?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES].into_boxed_slice();
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer).context("read file for digest")?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

async fn checked_response(response: Response, operation: &str) -> Result<Response> {
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    bail!(
        "{operation} rejected with {status}: {}",
        body.chars().take(256).collect::<String>()
    )
}

fn request_timeout(arguments: &Arguments) -> Result<Duration> {
    Ok(remaining(arguments)?.min(REQUEST_TIMEOUT))
}

async fn retry_pause(arguments: &Arguments, attempt: u32) -> Result<()> {
    ensure!(
        attempt < MAXIMUM_REQUEST_ATTEMPTS,
        "request retry budget exhausted"
    );
    let delay = Duration::from_secs(1_u64 << attempt);
    ensure!(
        remaining(arguments)? > delay,
        "planning deadline leaves no retry budget"
    );
    tokio::time::sleep(delay).await;
    Ok(())
}

async fn request_source(client: &Client, arguments: &Arguments, token: &str) -> Result<Response> {
    for attempt in 0..MAXIMUM_REQUEST_ATTEMPTS {
        let result = async {
            checked_response(
                client
                    .get(endpoint(arguments, "source")?)
                    .bearer_auth(token)
                    .timeout(request_timeout(arguments)?)
                    .send()
                    .await
                    .context("request source artifact")?,
                "source artifact request",
            )
            .await
        }
        .await;
        match result {
            Ok(response) => return Ok(response),
            Err(error) if attempt + 1 < MAXIMUM_REQUEST_ATTEMPTS => {
                eprintln!(
                    "source artifact request attempt {} failed: {error:#}",
                    attempt + 1
                );
                retry_pause(arguments, attempt).await?;
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("nonzero bounded attempt loop")
}

async fn download_source(
    client: &Client,
    arguments: &Arguments,
    token: &str,
    path: &Path,
) -> Result<String> {
    let partial = path.with_extension("zst.partial");
    if partial.exists() {
        tokio::fs::remove_file(&partial)
            .await
            .context("remove interrupted source artifact")?;
    }
    let response = request_source(client, arguments, token).await?;
    let expected_bytes = response
        .content_length()
        .context("source artifact omitted Content-Length")?;
    ensure!(expected_bytes > 0, "source artifact is empty");
    let expected_digest = response
        .headers()
        .get("x-carrack-sha256")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_digest(value))
        .context("source artifact omitted its exact digest")?
        .to_owned();
    if path.exists() {
        let metadata = tokio::fs::metadata(path)
            .await
            .context("inspect resumed source artifact")?;
        ensure!(
            metadata.is_file()
                && metadata.len() == expected_bytes
                && digest_file(path)? == expected_digest,
            "resumed source artifact differs from control-plane source"
        );
        return Ok(expected_digest);
    }
    let mut output = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .await
        .context("create source artifact file")?;
    let mut received = 0_u64;
    let mut digest = Sha256::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.context("stream source artifact")?;
        received = received
            .checked_add(u64::try_from(bytes.len()).context("source chunk length overflow")?)
            .context("source byte count overflow")?;
        ensure!(
            received <= expected_bytes,
            "source artifact exceeded Content-Length"
        );
        digest.update(&bytes);
        output
            .write_all(&bytes)
            .await
            .context("write source artifact")?;
    }
    ensure!(
        received == expected_bytes,
        "source artifact ended before Content-Length"
    );
    ensure!(
        hex::encode(digest.finalize()) == expected_digest,
        "source artifact digest mismatch"
    );
    output.sync_all().await.context("sync source artifact")?;
    drop(output);
    tokio::fs::rename(&partial, path)
        .await
        .context("publish verified source artifact")?;
    Ok(expected_digest)
}

async fn heartbeat(
    client: Client,
    url: Url,
    token: String,
    expires_at_ms: u64,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        if *stop.borrow() {
            break;
        }
        let Ok(now) = now_ms() else {
            break;
        };
        if now >= expires_at_ms {
            break;
        }
        let timeout = Duration::from_millis(expires_at_ms - now).min(Duration::from_secs(30));
        let _ = client
            .post(url.clone())
            .bearer_auth(&token)
            .timeout(timeout)
            .send()
            .await;
        tokio::select! {
            result = stop.changed() => {
                if result.is_err() || *stop.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(Duration::from_mins(1)) => {}
        }
    }
}

async fn run_planner(arguments: &Arguments, input: &Path, output: &Path) -> Result<()> {
    ensure!(
        digest_file(&arguments.planner_binary)? == arguments.expected_planner_sha256_hex,
        "planner binary digest differs from frozen policy"
    );
    if output.is_dir() {
        return Ok(());
    }
    let status = Command::new(&arguments.planner_binary)
        .arg("--artifact-kind")
        .arg(arguments.artifact_kind.as_arg())
        .arg("--input")
        .arg(input)
        .arg("--output-directory")
        .arg(output)
        .arg("--maximum-objects")
        .arg(arguments.maximum_objects.to_string())
        .arg("--maximum-source-bytes")
        .arg(arguments.maximum_source_bytes.to_string())
        .arg("--maximum-manifest-bytes")
        .arg(arguments.maximum_manifest_bytes.to_string())
        .arg("--maximum-input-records")
        .arg(arguments.maximum_input_records.to_string())
        .arg("--maximum-plan-source-bytes")
        .arg(arguments.maximum_plan_source_bytes.to_string())
        .kill_on_drop(true)
        .status()
        .await
        .context("execute catalog transfer planner")?;
    ensure!(status.success(), "catalog transfer planner failed");
    Ok(())
}

fn batch_stream(
    file: tokio::fs::File,
) -> impl futures_util::Stream<Item = std::io::Result<Vec<u8>>> + Send + 'static {
    stream::try_unfold(file, |mut file| async move {
        let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES];
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            return Ok(None);
        }
        buffer.truncate(read);
        Ok(Some((buffer, file)))
    })
}

async fn upload_batch(
    client: &Client,
    arguments: &Arguments,
    token: &str,
    output: &Path,
    receipt: &BatchReceipt,
) -> Result<()> {
    let expected_name = format!("batch-{:08}.jsonl", receipt.batch_sequence);
    ensure!(
        receipt.file_name == expected_name,
        "planner batch file identity is invalid"
    );
    ensure!(
        valid_digest(&receipt.manifest_sha256_hex),
        "planner batch digest is invalid"
    );
    let path = output.join(&receipt.file_name);
    let metadata = tokio::fs::metadata(&path)
        .await
        .context("inspect planner batch")?;
    ensure!(
        metadata.is_file() && metadata.len() == receipt.manifest_bytes,
        "planner batch length differs from receipt"
    );
    ensure!(
        digest_file(&path)? == receipt.manifest_sha256_hex,
        "planner batch digest differs from receipt"
    );
    for attempt in 0..MAXIMUM_REQUEST_ATTEMPTS {
        let file = tokio::fs::File::open(&path)
            .await
            .context("open planner batch")?;
        let result = async {
            let response = client
                .put(endpoint(arguments, "batch")?)
                .bearer_auth(token)
                .header("content-length", receipt.manifest_bytes)
                .header("x-carrack-batch-sequence", receipt.batch_sequence)
                .header("x-carrack-object-count", receipt.object_count)
                .header("x-carrack-source-bytes", receipt.source_bytes)
                .header("x-carrack-sha256", &receipt.manifest_sha256_hex)
                .body(reqwest::Body::wrap_stream(batch_stream(file)))
                .timeout(request_timeout(arguments)?)
                .send()
                .await
                .context("upload planner batch")?;
            checked_response(response, "planner batch upload").await?;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => return Ok(()),
            Err(error) if attempt + 1 < MAXIMUM_REQUEST_ATTEMPTS => {
                eprintln!(
                    "catalog batch {} attempt {} failed: {error:#}",
                    receipt.batch_sequence,
                    attempt + 1
                );
                retry_pause(arguments, attempt).await?;
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("nonzero bounded attempt loop")
}

async fn complete(
    client: &Client,
    arguments: &Arguments,
    token: &str,
    output: &PlannerOutput,
) -> Result<()> {
    let body = serde_json::json!({
        "schema": output.schema,
        "input_records": output.summary.input_records,
        "selected_objects": output.summary.selected_objects,
        "selected_source_bytes": output.summary.selected_source_bytes,
        "metadata_only_updates": output.summary.metadata_only_updates,
        "upstream_deletions": output.summary.upstream_deletions,
        "batch_count": output.batches.len(),
        "batch_set_root_hex": output.batch_set_root_hex
    });
    for attempt in 0..MAXIMUM_REQUEST_ATTEMPTS {
        let result = async {
            let response = client
                .post(endpoint(arguments, "result")?)
                .bearer_auth(token)
                .json(&body)
                .timeout(request_timeout(arguments)?)
                .send()
                .await
                .context("submit planner result")?;
            checked_response(response, "planner result").await?;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => return Ok(()),
            Err(error) if attempt + 1 < MAXIMUM_REQUEST_ATTEMPTS => {
                eprintln!("planner result attempt {} failed: {error:#}", attempt + 1);
                retry_pause(arguments, attempt).await?;
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("nonzero bounded attempt loop")
}

fn bounded_failure_message(error: &anyhow::Error) -> String {
    let mut message = String::new();
    for character in format!("{error:#}").chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if message.len() + character.len_utf8() > 1_024 {
            break;
        }
        message.push(character);
    }
    if message.is_empty() {
        message.push_str("Catalog transfer planner failed");
    }
    message
}

async fn report_failure(arguments: &Arguments, error: &anyhow::Error) -> Result<()> {
    ensure!(
        valid_attempt_id(&arguments.planning_attempt_id),
        "planning attempt identity is invalid"
    );
    let token = std::env::var(TOKEN_ENV).context("planning callback token is absent")?;
    ensure!(
        (32..=256).contains(&token.len()) && !token.chars().any(char::is_whitespace),
        "planning callback token is invalid"
    );
    let client = Client::builder()
        .user_agent("carrack-catalog-transfer-run/1")
        .build()
        .context("build planning failure HTTP client")?;
    let report = TerminalReport {
        schema: "carrack-catalog-transfer-planning-failure/v1",
        failure_code: "planner_process_failed",
        failure_message: bounded_failure_message(error),
    };
    let response = client
        .post(endpoint(arguments, "failure")?)
        .bearer_auth(token)
        .json(&report)
        .timeout(request_timeout(arguments)?)
        .send()
        .await
        .context("submit planner failure")?;
    checked_response(response, "planner failure").await?;
    Ok(())
}

async fn run(arguments: &Arguments) -> Result<()> {
    ensure!(
        valid_attempt_id(&arguments.planning_attempt_id),
        "planning attempt identity is invalid"
    );
    ensure!(
        valid_digest(&arguments.expected_planner_sha256_hex),
        "expected planner digest is invalid"
    );
    let token = std::env::var(TOKEN_ENV).context("planning callback token is absent")?;
    ensure!(
        (32..=256).contains(&token.len()) && !token.chars().any(char::is_whitespace),
        "planning callback token is invalid"
    );
    tokio::fs::create_dir_all(&arguments.work_directory)
        .await
        .context("create work directory")?;
    let input = arguments.work_directory.join("source.jsonl.zst");
    let output = arguments.work_directory.join("batches");
    let client = Client::builder()
        .user_agent("carrack-catalog-transfer-run/1")
        .build()
        .context("build planning HTTP client")?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let heartbeat_task = tokio::spawn(heartbeat(
        client.clone(),
        endpoint(arguments, "heartbeat")?,
        token.clone(),
        arguments.expires_at_ms,
        stop_rx,
    ));
    let result = async {
        let source_digest = download_source(&client, arguments, &token, &input).await?;
        run_planner(arguments, &input, &output).await?;
        let result_bytes = tokio::fs::read(output.join("result.json"))
            .await
            .context("read planner result")?;
        let plan = serde_json::from_slice::<PlannerOutput>(&result_bytes)
            .context("decode planner result")?;
        ensure!(
            plan.schema == "carrack-catalog-transfer-plan-output/v1"
                && plan.artifact_sha256_hex == source_digest
                && plan.summary.schema == "carrack-catalog-transfer-batch/v1"
                && usize::try_from(plan.summary.batch_count).ok() == Some(plan.batches.len())
                && valid_digest(&plan.batch_set_root_hex),
            "planner result identity differs from source"
        );
        for (index, batch) in plan.batches.iter().enumerate() {
            ensure!(
                usize::try_from(batch.batch_sequence).ok() == Some(index),
                "planner batch sequence is not contiguous"
            );
        }
        stream::iter(
            plan.batches
                .iter()
                .map(|batch| upload_batch(&client, arguments, &token, &output, batch)),
        )
        .buffer_unordered(MAXIMUM_CONCURRENT_BATCH_UPLOADS)
        .try_collect::<Vec<()>>()
        .await?;
        complete(&client, arguments, &token, &plan).await
    }
    .await;
    stop_tx.send(true).ok();
    heartbeat_task.await.context("join heartbeat task")?;
    result
}

#[tokio::main]
async fn main() {
    let arguments = Arguments::parse();
    if let Err(error) = run(&arguments).await {
        if let Err(callback_error) = report_failure(&arguments, &error).await {
            eprintln!("catalog transfer failure callback failed: {callback_error:#}");
        }
        eprintln!("catalog transfer attempt failed: {error:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PlannerOutput, bounded_failure_message, valid_attempt_id, valid_control_origin,
        valid_digest,
    };
    use url::Url;

    #[test]
    fn identities_are_closed_before_url_or_path_construction() {
        assert!(valid_attempt_id("planning_0123"));
        assert!(!valid_attempt_id("../planning"));
        assert!(!valid_attempt_id("Planning"));
        assert!(valid_digest(&"ab".repeat(32)));
        assert!(!valid_digest(&"AB".repeat(32)));
        assert!(valid_control_origin(
            &Url::parse("http://carrack.control").unwrap()
        ));
        assert!(valid_control_origin(
            &Url::parse("http://127.0.0.1").unwrap()
        ));
        assert!(valid_control_origin(
            &Url::parse("http://192.0.2.1").unwrap()
        ));
        assert!(valid_control_origin(
            &Url::parse("https://control.example.com").unwrap()
        ));
        assert!(!valid_control_origin(
            &Url::parse("http://control.example.com").unwrap()
        ));
    }

    #[test]
    fn failure_messages_are_bounded_and_control_free() {
        let error = anyhow::anyhow!("{}\nsecret", "x".repeat(2_000));
        let message = bounded_failure_message(&error);
        assert_eq!(message.len(), 1_024);
        assert!(!message.chars().any(char::is_control));

        let unicode_error = anyhow::anyhow!("{}", "界".repeat(1_000));
        let unicode_message = bounded_failure_message(&unicode_error);
        assert!(unicode_message.len() <= 1_024);
        assert!(!unicode_message.chars().any(char::is_control));
    }

    #[test]
    fn runner_accepts_the_exact_planner_summary_contract() {
        let digest = "ab".repeat(32);
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema": "carrack-catalog-transfer-plan-output/v1",
            "artifact_sha256_hex": digest,
            "summary": {
                "schema": "carrack-catalog-transfer-batch/v1",
                "input_records": 1,
                "selected_objects": 0,
                "selected_source_bytes": 0,
                "metadata_only_updates": 0,
                "upstream_deletions": 0,
                "batch_count": 0
            },
            "batch_set_root_hex": "cd".repeat(32),
            "batches": []
        }))
        .unwrap();
        let output: PlannerOutput = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(output.summary.schema, "carrack-catalog-transfer-batch/v1");
        assert_eq!(output.summary.batch_count, 0);
    }
}
