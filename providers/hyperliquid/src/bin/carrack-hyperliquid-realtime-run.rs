//! Execute one frozen finite Hyperliquid realtime sample task.

use std::{
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, SystemTime},
};

use anyhow::{Context as _, Result, bail};
use carrack_agent::{ExecutorPrivateKey, SignedHttpClient};
use clap::Parser;
use hyperliquid_provider::realtime::RealtimeSelectionManifest;
use reqwest::{Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const MAX_HANDOFF_BYTES: u64 = 1024 * 1024;
const RENEW_EVERY: Duration = Duration::from_mins(2);
const RENEW_FOR_MS: u64 = 300_000;

#[derive(Debug, Parser)]
#[command(about = "Run one exact leased Hyperliquid realtime sample")]
struct Arguments {
    /// Root-only lease handoff created by carrack-agent.
    #[arg(long)]
    handoff: PathBuf,
    /// Carrack control-plane origin.
    #[arg(long)]
    control_endpoint: Url,
    /// Exact enrolled executor identity.
    #[arg(long)]
    executor_id: String,
    /// Exact enrolled executor generation.
    #[arg(long)]
    executor_generation: u64,
    /// Root-only executor P-256 private key.
    #[arg(long)]
    private_key_file: PathBuf,
    /// Reviewed recorder executable.
    #[arg(long)]
    recorder: PathBuf,
    /// Reviewed source-neutral segment relay executable.
    #[arg(long)]
    relay: PathBuf,
    /// New runner-owned private work directory.
    #[arg(long)]
    work_directory: PathBuf,
    /// New recorder spool directory.
    #[arg(long)]
    output_directory: PathBuf,
    /// New private JSON execution evidence file.
    #[arg(long)]
    result_output: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    task_id: String,
    attempt: u64,
    lease_token: String,
    lease_expires_at_ms: u64,
    task: ExecutionTask,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionTask {
    task_kind: String,
    task_schema: u64,
    source: String,
    dataset: String,
    source_region: String,
    observation_id: String,
    member_set_root_hex: String,
    member_count: u64,
    source_bytes: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
    runtime_limit_ms: u64,
    deadline_ms: u64,
    members: Vec<Value>,
    spec: SpecEnvelope,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecEnvelope {
    spec_kind: String,
    spec_schema: u64,
    spec: CampaignTaskSpec,
    spec_sha256_hex: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CampaignTaskSpec {
    schema: u64,
    work_kind: String,
    campaign_id: String,
    campaign_digest_hex: String,
    source_id: String,
    source_region: String,
    recorder_release_sha256_hex: String,
    relay_release_sha256_hex: String,
    sample: RealtimeSample,
    budget: Budget,
    deadline_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RealtimeSample {
    Realtime {
        recorder_spec: RecorderSpec,
        recorder_spec_sha256_hex: String,
        relay_spec: RelaySpec,
        relay_spec_sha256_hex: String,
        selection_manifest: RealtimeSelectionManifest,
        selection_manifest_sha256_hex: String,
        subscription_count: u64,
        strata: Vec<String>,
        forced_reconnect_after_seconds: u64,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RecorderSpec {
    schema: String,
    shard_index: u32,
    shard_count: u32,
    segment_bytes: u64,
    segment_seconds: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RelaySpec {
    schema: String,
    endpoint: String,
    bucket: String,
    prefix: String,
    source_region: String,
    compression_level: i32,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Budget {
    runtime_seconds: u64,
    maximum_source_bytes: u64,
    maximum_network_bytes: u64,
    maximum_local_spool_bytes: u64,
    maximum_r2_bytes: u64,
}

#[derive(Serialize)]
struct RunEvidence<'a> {
    schema: &'static str,
    task_id: &'a str,
    attempt: u64,
    campaign_id: &'a str,
    task_spec_sha256_hex: &'a str,
    selection_manifest_sha256_hex: &'a str,
    recorder_release_sha256_hex: &'a str,
    relay_release_sha256_hex: &'a str,
    recorder_exit_code: i32,
    output_files: u64,
    output_bytes: u64,
    total_records: u64,
    total_payload_bytes: u64,
    connection_attempts: u64,
    forced_reconnect_completed: bool,
    upload_receipts: u64,
    upload_receipt_digest_hex: String,
    control_report_sha256_hex: String,
    outcome: &'static str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UploadReceipt {
    schema: String,
    segment: String,
    uncompressed_sha256: String,
    uncompressed_bytes: u64,
    compressed_sha256: String,
    compressed_bytes: u64,
    records: u64,
    opened_at_ns: u64,
    sealed_at_ns: u64,
    bucket: String,
    object_key: String,
    receipt_key: String,
    destination_etag: Option<String>,
    completed_at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadSetReceipt {
    schema: String,
    bucket: String,
    object_key: String,
    bytes: u64,
    sha256: String,
    segments: u64,
    uncompressed_bytes: u64,
    compressed_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceReceipt {
    schema: String,
    segment: String,
    sha256: String,
    bytes: u64,
    records: u64,
    opened_at_ns: u64,
    sealed_at_ns: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultAcceptance {
    task_id: String,
    attempt: u64,
    state: String,
    report_sha256_hex: String,
    disposition: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecorderEvidence {
    schema: String,
    total_records: u64,
    total_payload_bytes: u64,
    connection_attempts: u64,
    forced_reconnect_completed: bool,
    termination_reason: String,
}

#[tokio::main(worker_threads = 1)]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("finite Hyperliquid realtime run failed: {error:#}");
        std::process::exit(1);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the finite runner keeps its ordered fail-closed phases visible in one coordinator"
)]
async fn run() -> Result<()> {
    let arguments = Arguments::parse();
    ensure_private_directory(&arguments.work_directory)?;
    let handoff = read_handoff(&arguments.handoff)?;
    let validated = validate_task(&handoff, &arguments)?;
    let selection_path = arguments.work_directory.join("selection.json");
    let recorder_evidence_path = arguments.work_directory.join("recorder-result.json");
    let relay_state = arguments.work_directory.join("relay");
    write_private_json_idempotent(&selection_path, validated.selection)?;

    let private_key = ExecutorPrivateKey::load(&arguments.private_key_file)?;
    let signer =
        private_key.signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let client = SignedHttpClient::new(arguments.control_endpoint.clone(), signer)?;
    if let Err(error) = renew(&client, &arguments.executor_id, &handoff).await
        && !(recorder_evidence_path.exists() && relay_state.exists())
    {
        return Err(error).context("renew task before execution");
    }

    let recorder_status = if recorder_evidence_path.exists() {
        None
    } else {
        reject_existing(&arguments.output_directory, "recorder output directory")?;
        let mut child = Command::new(&arguments.recorder)
            .arg("--shard-index")
            .arg(validated.recorder.shard_index.to_string())
            .arg("--shard-count")
            .arg(validated.recorder.shard_count.to_string())
            .arg("--output-directory")
            .arg(&arguments.output_directory)
            .arg("--recorder-identity")
            .arg(&handoff.task.spec.spec.recorder_release_sha256_hex)
            .arg("--selection-manifest")
            .arg(&selection_path)
            .arg("--selection-digest")
            .arg(validated.selection_digest)
            .arg("--segment-bytes")
            .arg(validated.recorder.segment_bytes.to_string())
            .arg("--segment-seconds")
            .arg(validated.recorder.segment_seconds.to_string())
            .arg("--maximum-runtime-seconds")
            .arg(handoff.task.spec.spec.budget.runtime_seconds.to_string())
            .arg("--forced-reconnect-after-seconds")
            .arg(validated.forced_reconnect_after_seconds.to_string())
            .arg("--run-evidence-output")
            .arg(&recorder_evidence_path)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .context("start reviewed recorder")?;
        let status = supervise(
            &mut child,
            &client,
            &arguments.executor_id,
            &handoff,
            &[&arguments.output_directory],
        )
        .await?;
        if !status.success() {
            bail!("recorder exited unsuccessfully with {status}");
        }
        Some(status)
    };
    let recorder_evidence = read_recorder_evidence(&recorder_evidence_path)?;
    if recorder_evidence.schema != "carrack-hyperliquid-recorder-run-evidence/v1"
        || recorder_evidence.termination_reason != "maximum_runtime"
        || !recorder_evidence.forced_reconnect_completed
        || recorder_evidence.total_records == 0
        || recorder_evidence.connection_attempts < 2
    {
        bail!("recorder completion evidence does not satisfy the finite campaign");
    }
    let (output_files, output_bytes) = summarize_files(&arguments.output_directory)?;
    if output_bytes == 0 || output_bytes > handoff.task.spec.spec.budget.maximum_local_spool_bytes {
        bail!("recorder output is empty or exceeds the frozen local spool ceiling");
    }
    let mut relay = Command::new(&arguments.relay)
        .arg("--input-directory")
        .arg(&arguments.output_directory)
        .arg("--state-directory")
        .arg(&relay_state)
        .arg("--endpoint")
        .arg(&validated.relay.endpoint)
        .arg("--bucket")
        .arg(&validated.relay.bucket)
        .arg("--prefix")
        .arg(&validated.relay.prefix)
        .arg("--compression-level")
        .arg(validated.relay.compression_level.to_string())
        .arg("--poll-seconds")
        .arg("0")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .context("start reviewed segment relay")?;
    let relay_status = supervise(
        &mut relay,
        &client,
        &arguments.executor_id,
        &handoff,
        &[&arguments.output_directory, &relay_state],
    )
    .await?;
    if !relay_status.success() {
        bail!("segment relay exited unsuccessfully with {relay_status}");
    }
    let (upload_receipts, upload_set) = validate_upload_receipts(
        &handoff,
        validated.relay,
        &arguments.output_directory,
        &relay_state,
    )?;
    let RealtimeSample::Realtime {
        selection_manifest_sha256_hex,
        ..
    } = &handoff.task.spec.spec.sample;
    let report = serde_json::json!({
        "campaign_id":handoff.task.spec.spec.campaign_id,
        "task_spec_sha256_hex":handoff.task.spec.spec_sha256_hex,
        "selection_manifest_sha256_hex":selection_manifest_sha256_hex,
        "recorder_release_sha256_hex":handoff.task.spec.spec.recorder_release_sha256_hex,
        "relay_release_sha256_hex":handoff.task.spec.spec.relay_release_sha256_hex,
        "total_records":recorder_evidence.total_records,
        "total_payload_bytes":recorder_evidence.total_payload_bytes,
        "connection_attempts":recorder_evidence.connection_attempts,
        "forced_reconnect_completed":recorder_evidence.forced_reconnect_completed,
        "upload_receipts":upload_receipts,
        "upload_set_bucket":&upload_set.bucket,
        "upload_set_object_key":&upload_set.object_key,
        "upload_set_bytes":upload_set.bytes,
        "upload_set_sha256_hex":&upload_set.sha256,
        "upload_set_uncompressed_bytes":upload_set.uncompressed_bytes,
        "upload_set_compressed_bytes":upload_set.compressed_bytes,
    });
    let accepted = submit_result(
        &client,
        &arguments.executor_id,
        &handoff,
        &upload_set.sha256,
        &report,
    )
    .await?;
    let evidence = RunEvidence {
        schema: "carrack-hyperliquid-realtime-run-result/v1",
        task_id: &handoff.task_id,
        attempt: handoff.attempt,
        campaign_id: &handoff.task.spec.spec.campaign_id,
        task_spec_sha256_hex: &handoff.task.spec.spec_sha256_hex,
        selection_manifest_sha256_hex,
        recorder_release_sha256_hex: &handoff.task.spec.spec.recorder_release_sha256_hex,
        relay_release_sha256_hex: &handoff.task.spec.spec.relay_release_sha256_hex,
        recorder_exit_code: recorder_status
            .as_ref()
            .and_then(ExitStatus::code)
            .unwrap_or_default(),
        output_files,
        output_bytes,
        total_records: recorder_evidence.total_records,
        total_payload_bytes: recorder_evidence.total_payload_bytes,
        connection_attempts: recorder_evidence.connection_attempts,
        forced_reconnect_completed: recorder_evidence.forced_reconnect_completed,
        upload_receipts,
        upload_receipt_digest_hex: upload_set.sha256,
        control_report_sha256_hex: accepted.report_sha256_hex,
        outcome: "output_uploaded",
    };
    write_private_json_idempotent(&arguments.result_output, &evidence)?;
    fs::remove_file(&arguments.handoff).context("retire accepted lease handoff")?;
    sync_parent(&arguments.handoff)?;
    println!(
        "{}",
        serde_json::json!({
            "task_id":handoff.task_id,
            "attempt":handoff.attempt,
            "outcome":evidence.outcome,
            "result_output":arguments.result_output,
        })
    );
    Ok(())
}

struct Validated<'a> {
    recorder: &'a RecorderSpec,
    relay: &'a RelaySpec,
    selection: &'a RealtimeSelectionManifest,
    selection_digest: &'a str,
    forced_reconnect_after_seconds: u64,
}

fn validate_task<'a>(handoff: &'a Handoff, arguments: &Arguments) -> Result<Validated<'a>> {
    let now_ms = unix_millis()?;
    let task = &handoff.task;
    let spec = &task.spec.spec;
    if handoff.attempt == 0
        || handoff.lease_token.len() != 64
        || !lower_hex(&handoff.lease_token)
        || handoff.lease_expires_at_ms <= now_ms
        || task.task_kind != "test.realtime_sample"
        || task.task_schema != 1
        || task.source != "hyperliquid"
        || task.member_count != 0
        || task.source_bytes != 0
        || !task.members.is_empty()
        || task.spec.spec_kind != task.task_kind
        || task.spec.spec_schema != 1
        || spec.schema != 1
        || spec.work_kind != task.task_kind
        || spec.source_id != task.source
        || spec.source_region != task.source_region
        || spec.deadline_ms != task.deadline_ms
        || spec.budget.runtime_seconds.checked_mul(1_000) != Some(task.runtime_limit_ms)
        || spec.budget.maximum_network_bytes != task.network_bytes_limit
        || spec.budget.maximum_r2_bytes != task.destination_bytes_limit
        || spec.budget.maximum_source_bytes == 0
        || spec.budget.maximum_local_spool_bytes == 0
        || spec.relay_release_sha256_hex.len() != 64
        || task.dataset != format!("test/{}", spec.campaign_id)
        || task.observation_id != spec.campaign_id
        || task.member_set_root_hex != task.spec.spec_sha256_hex
        || digest(canonical(&serde_json::to_value(spec)?)) != task.spec.spec_sha256_hex
        || task.deadline_ms
            < now_ms
                .saturating_add(task.runtime_limit_ms)
                .saturating_add(30_000)
    {
        bail!("leased task does not satisfy the finite realtime runner contract");
    }
    let recorder_digest = file_digest(&arguments.recorder)?;
    if recorder_digest != spec.recorder_release_sha256_hex {
        bail!("recorder executable does not match the frozen release digest");
    }
    if file_digest(&arguments.relay)? != spec.relay_release_sha256_hex {
        bail!("relay executable does not match the frozen release digest");
    }
    let RealtimeSample::Realtime {
        recorder_spec,
        recorder_spec_sha256_hex,
        relay_spec,
        relay_spec_sha256_hex,
        selection_manifest,
        selection_manifest_sha256_hex,
        subscription_count,
        strata,
        forced_reconnect_after_seconds,
    } = &spec.sample;
    if recorder_spec.schema != "carrack-hyperliquid-recorder-spec/v1"
        || recorder_spec.shard_index != 0
        || recorder_spec.shard_count != 1
        || digest(canonical(&serde_json::to_value(recorder_spec)?)) != *recorder_spec_sha256_hex
        || relay_spec.schema != "carrack-segment-relay-spec/v1"
        || relay_spec.source_region != spec.source_region
        || Url::parse(&relay_spec.endpoint).map_or(true, |endpoint| {
            endpoint.scheme() != "https"
                || endpoint.host_str().is_none()
                || !endpoint.username().is_empty()
                || endpoint.password().is_some()
        })
        || relay_spec.bucket.is_empty()
        || relay_spec.prefix.starts_with('/')
        || relay_spec.prefix.contains("..")
        || !(1..=3).contains(&relay_spec.compression_level)
        || digest(canonical(&serde_json::to_value(relay_spec)?)) != *relay_spec_sha256_hex
        || !selection_manifest.valid()
        || selection_manifest.digest() != *selection_manifest_sha256_hex
        || u64::try_from(selection_manifest.subscriptions.len()) != Ok(*subscription_count)
        || strata.len() < 2
        || *forced_reconnect_after_seconds == 0
        || *forced_reconnect_after_seconds >= spec.budget.runtime_seconds
    {
        bail!("frozen recorder or selection contract is invalid");
    }
    Ok(Validated {
        recorder: recorder_spec,
        relay: relay_spec,
        selection: selection_manifest,
        selection_digest: selection_manifest_sha256_hex,
        forced_reconnect_after_seconds: *forced_reconnect_after_seconds,
    })
}

async fn supervise(
    child: &mut Child,
    client: &SignedHttpClient,
    executor_id: &str,
    handoff: &Handoff,
    spool_directories: &[&Path],
) -> Result<ExitStatus> {
    let mut next_renewal = tokio::time::Instant::now() + RENEW_EVERY;
    loop {
        if let Some(status) = child.try_wait().context("poll recorder")? {
            return Ok(status);
        }
        if unix_millis()? >= handoff.task.deadline_ms {
            child.kill().context("stop recorder at task deadline")?;
            bail!("task deadline elapsed while recorder was running");
        }
        if tokio::time::Instant::now() >= next_renewal {
            if let Err(error) = renew(client, executor_id, handoff).await {
                child
                    .kill()
                    .context("stop recorder after lease renewal failure")?;
                return Err(error).context("renew finite task lease");
            }
            next_renewal = tokio::time::Instant::now() + RENEW_EVERY;
        }
        let spool_bytes = spool_directories
            .iter()
            .try_fold(0_u64, |total, directory| {
                if directory.exists() {
                    Ok::<_, anyhow::Error>(total.saturating_add(summarize_files(directory)?.1))
                } else {
                    Ok(total)
                }
            })?;
        if spool_bytes > handoff.task.spec.spec.budget.maximum_local_spool_bytes {
            child
                .kill()
                .context("stop recorder at local spool ceiling")?;
            bail!("recorder exceeded the frozen local spool ceiling");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn renew(client: &SignedHttpClient, executor_id: &str, handoff: &Handoff) -> Result<()> {
    let body = serde_json::to_vec(&serde_json::json!({
        "lease_duration_ms":RENEW_FOR_MS,
        "lease_token":handoff.lease_token,
    }))?;
    let path = format!(
        "/api/v1/executors/{executor_id}/tasks/{}:renew",
        handoff.task_id
    );
    let response = client
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    if !status.is_success() {
        let bytes = response.bytes().await?;
        bail!(
            "control plane rejected lease renewal with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    Ok(())
}

async fn submit_result(
    client: &SignedHttpClient,
    executor_id: &str,
    handoff: &Handoff,
    receipt_digest_hex: &str,
    report: &Value,
) -> Result<ResultAcceptance> {
    let body = serde_json::to_vec(&serde_json::json!({
        "attempt":handoff.attempt,
        "lease_token":handoff.lease_token,
        "outcome":"succeeded",
        "receipt_digest_hex":receipt_digest_hex,
        "report_schema":"carrack-hyperliquid-realtime-task-result/v1",
        "report":report,
    }))?;
    let path = format!(
        "/api/v1/executors/{executor_id}/tasks/{}:result",
        handoff.task_id
    );
    let response = client
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!(
            "control plane rejected task result with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let accepted: ResultAcceptance =
        serde_json::from_slice(&bytes).context("decode task result acceptance")?;
    if accepted.task_id != handoff.task_id
        || accepted.attempt != handoff.attempt
        || accepted.state != "output_uploaded"
        || !matches!(
            accepted.disposition.as_str(),
            "accepted" | "already_accepted"
        )
        || !lower_sha256(&accepted.report_sha256_hex)
    {
        bail!("control plane returned an invalid task result acceptance");
    }
    Ok(accepted)
}

#[expect(
    clippy::too_many_lines,
    reason = "the finite verifier keeps exact source, upload, budget, and set gates together"
)]
fn validate_upload_receipts(
    handoff: &Handoff,
    relay: &RelaySpec,
    source_directory: &Path,
    state_directory: &Path,
) -> Result<(u64, UploadSetReceipt)> {
    let mut sources = Vec::new();
    for entry in fs::read_dir(source_directory)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".receipt.json"))
        {
            let source: SourceReceipt = serde_json::from_slice(&fs::read(path)?)?;
            if source.schema != "carrack-hyperliquid-segment-receipt/v1"
                || !lower_sha256(&source.sha256)
                || source.records == 0
                || source.sealed_at_ns < source.opened_at_ns
            {
                bail!("source segment receipt is invalid");
            }
            sources.push(source);
        }
    }
    sources.sort_by(|left, right| left.segment.cmp(&right.segment));
    if sources.is_empty()
        || sources
            .windows(2)
            .any(|pair| pair[0].segment == pair[1].segment)
    {
        bail!("source segment receipt set is empty or non-unique");
    }
    let mut uploads = Vec::new();
    for entry in fs::read_dir(state_directory)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".upload.json"))
        {
            uploads.push(serde_json::from_slice::<UploadReceipt>(&fs::read(path)?)?);
        }
    }
    uploads.sort_by(|left, right| left.segment.cmp(&right.segment));
    if uploads.len() != sources.len() {
        bail!("not every sealed segment has one upload receipt");
    }
    let mut source_bytes = 0_u64;
    let mut r2_bytes = 0_u64;
    let mut receipt_bytes = 0_u64;
    for (source, upload) in sources.iter().zip(&uploads) {
        if upload.schema != "carrack-segment-upload-receipt/v1"
            || upload.segment != source.segment
            || upload.uncompressed_sha256 != source.sha256
            || upload.uncompressed_bytes != source.bytes
            || upload.records != source.records
            || upload.opened_at_ns != source.opened_at_ns
            || upload.sealed_at_ns != source.sealed_at_ns
            || upload.bucket != relay.bucket
            || !upload.object_key.starts_with(&format!("{}/", relay.prefix))
            || !upload
                .receipt_key
                .starts_with(&format!("{}/", relay.prefix))
            || !lower_sha256(&upload.compressed_sha256)
        {
            bail!("upload receipt disagrees with its sealed source segment");
        }
        source_bytes = source_bytes
            .checked_add(source.bytes)
            .context("source byte total overflow")?;
        r2_bytes = r2_bytes
            .checked_add(upload.compressed_bytes)
            .context("R2 byte total overflow")?;
        receipt_bytes = receipt_bytes
            .checked_add(u64::try_from(serde_json::to_vec(upload)?.len()).expect("usize fits u64"))
            .context("receipt byte total overflow")?;
    }
    let budget = &handoff.task.spec.spec.budget;
    let staged_bytes = r2_bytes
        .checked_add(receipt_bytes)
        .context("staged byte total overflow")?;
    let network_bytes = source_bytes
        .checked_add(r2_bytes.checked_mul(2).context("readback byte overflow")?)
        .and_then(|bytes| bytes.checked_add(receipt_bytes.checked_mul(2)?))
        .context("network byte total overflow")?;
    if source_bytes > budget.maximum_source_bytes
        || staged_bytes > budget.maximum_r2_bytes
        || network_bytes > budget.maximum_network_bytes
    {
        bail!("verified relay receipts exceed the frozen byte budgets");
    }
    let upload_set: UploadSetReceipt =
        serde_json::from_slice(&fs::read(state_directory.join("upload-set.json"))?)?;
    if upload_set.schema != "carrack-segment-upload-set-receipt/v1"
        || upload_set.bucket != relay.bucket
        || !upload_set
            .object_key
            .starts_with(&format!("{}/manifests/", relay.prefix))
        || !lower_sha256(&upload_set.sha256)
        || upload_set.segments != u64::try_from(uploads.len()).expect("usize fits u64")
        || upload_set.uncompressed_bytes != source_bytes
        || upload_set.compressed_bytes != r2_bytes
    {
        bail!("upload-set receipt disagrees with verified segment membership");
    }
    Ok((
        u64::try_from(uploads.len()).expect("usize fits u64"),
        upload_set,
    ))
}

fn read_handoff(path: &Path) -> Result<Handoff> {
    let metadata = fs::metadata(path).context("inspect lease handoff")?;
    if !metadata.is_file()
        || metadata.len() > MAX_HANDOFF_BYTES
        || metadata.permissions().mode() & 0o077 != 0
    {
        bail!("lease handoff must be a bounded root-only regular file");
    }
    let bytes = fs::read(path).context("read lease handoff")?;
    serde_json::from_slice(&bytes).context("decode strict lease handoff")
}

fn read_recorder_evidence(path: &Path) -> Result<RecorderEvidence> {
    let metadata = fs::metadata(path).context("inspect recorder evidence")?;
    if !metadata.is_file()
        || metadata.len() > 64 * 1024
        || metadata.permissions().mode() & 0o077 != 0
    {
        bail!("recorder evidence must be a bounded root-only regular file");
    }
    serde_json::from_slice(&fs::read(path)?).context("decode recorder evidence")
}

fn ensure_private_directory(path: &Path) -> Result<()> {
    if path.exists() {
        let metadata = fs::metadata(path)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            bail!("runner work directory is not private");
        }
        return Ok(());
    }
    fs::create_dir(path).with_context(|| format!("create private directory {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    sync_parent(path)
}

fn reject_existing(path: &Path, description: &str) -> Result<()> {
    if path.exists() {
        bail!("{description} already exists");
    }
    Ok(())
}

fn write_new_private_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("private output has no parent")?;
    fs::create_dir_all(parent)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer(&mut output, value)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    drop(output);
    sync_parent(path)
}

fn write_private_json_idempotent(path: &Path, value: &impl Serialize) -> Result<()> {
    if path.exists() {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            bail!("existing private JSON output has unsafe permissions");
        }
        let existing: Value = serde_json::from_slice(&fs::read(path)?)?;
        if existing != serde_json::to_value(value)? {
            bail!("existing private JSON output conflicts with resumed result");
        }
        return Ok(());
    }
    write_new_private_json(path, value)
}

fn file_digest(path: &Path) -> Result<String> {
    let mut input = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn summarize_files(root: &Path) -> Result<(u64, u64)> {
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(metadata.len());
            }
        }
    }
    Ok((files, bytes))
}

fn canonical(value: &Value) -> String {
    match value {
        Value::Array(values) => format!(
            "[{}]",
            values.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(key, _)| *key);
            format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(key, value)| format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("key serialization cannot fail"),
                        canonical(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        _ => serde_json::to_string(value).expect("value serialization cannot fail"),
    }
}

fn digest(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn lower_sha256(value: &str) -> bool {
    value.len() == 64 && lower_hex(value)
}

fn unix_millis() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn sync_parent(path: &Path) -> Result<()> {
    fs::File::open(path.parent().context("path has no parent")?)?
        .sync_all()
        .context("sync parent directory")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_digest_ignores_object_key_order() {
        let first: Value = serde_json::from_str(r#"{"a":1,"b":{"c":2}}"#).unwrap();
        let second: Value = serde_json::from_str(r#"{"b":{"c":2},"a":1}"#).unwrap();
        assert_eq!(digest(canonical(&first)), digest(canonical(&second)));
    }

    #[test]
    fn private_evidence_is_root_only_and_never_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("result.json");
        write_new_private_json(&path, &serde_json::json!({"outcome":"complete"})).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_new_private_json(&path, &serde_json::json!({})).is_err());
    }
}
