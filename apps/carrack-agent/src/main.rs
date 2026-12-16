//! Carrack executor enrollment and low-cost heartbeat client.

use std::{
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Context as _, Result, bail};
use carrack_agent::{
    ExecutorPrivateKey, ExecutorSigner, ReplayWindowStore, SignedHttpClient,
    command_inbox::{CommandExecutionConfig, CommandInbox},
    command_socket, parse_server_time_header,
};
use carrack_transfer::materialize::load_worker_ledger;
use carrack_transfer::s3::{
    BoundedObjectRequest, Credentials, get_object_bounded, head_object_length,
};
use clap::{Args, Parser, Subcommand};
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

mod backup_authority;
mod backup_bundle_drill;
mod backup_driver;
mod backup_production;
mod backup_production_restore;
mod backup_production_transfer;
mod backup_publish;
mod backup_restore;
mod backup_transfer;
mod bootstrap;
mod catalog_scan;
mod raw_transfer;

#[derive(Debug, Parser)]
#[command(about = "Operate one Carrack executor identity")]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Atomically install, enroll, and start one executor from stdin secret.
    Bootstrap(BootstrapArguments),
    /// Consume one plan-bound bootstrap enrollment.
    Enroll(EnrollArguments),
    /// Send one bounded signed liveness observation.
    Heartbeat(HeartbeatArguments),
    /// Repair installed files and heartbeat after a completed enrollment.
    Reconcile(BootstrapArguments),
    /// Acquire one exact finite task and seal its bearer into a root-only file.
    LeaseTask(LeaseTaskArguments),
    /// Report one verified materialization receipt as Hawk.
    ReportMaterialization(ReportMaterializationArguments),
    /// Continuously claim and materialize exact upload sets on Hawk.
    RunMaterializer(RunMaterializerArguments),
    /// Continuously claim and execute exact raw-transfer tasks.
    RunRawTransfer(raw_transfer::RunRawTransferArguments),
    /// Continuously claim and execute exact catalog scan tasks on Hawk.
    RunCatalogScan(catalog_scan::RunCatalogScanArguments),
    /// Continuously claim and execute bounded synthetic cloud-drive canaries.
    RunBackupCanary(backup_publish::RunBackupCanaryArguments),
    /// Continuously claim and publish exact production cloud-drive replicas.
    RunBackupPublish(backup_production::RunBackupPublishArguments),
    /// Repeatedly submit a read-only live cloud-drive destination observation.
    RunBackupDestinationObserver(backup_authority::RunBackupDestinationObserverArguments),
    /// Report one exact task materialization and ZFS snapshot as backup source authority.
    ReportBackupSourceAuthority(backup_authority::ReportBackupSourceAuthorityArguments),
    /// Restore exact provider partitions from a fully verified production replica.
    BackupProductionRestore(backup_production_restore::ProductionRestoreArguments),
    /// Upload and selectively restore one real sealed bundle without creating authority.
    BackupBundleTransferDrill(backup_bundle_drill::BundleTransferDrillArguments),
    /// Read back one frozen synthetic cloud-drive canary into private staging.
    BackupCanaryRestoreDrill(backup_restore::RestoreDrillArguments),
    /// Durably receive commands without executing them.
    RunCommandInbox(RunCommandInboxArguments),
}

#[derive(Debug, Args)]
struct BootstrapArguments {
    /// Strict non-secret JSON configuration.
    #[arg(long)]
    config: PathBuf,
}

#[derive(Debug, Args)]
struct EnrollArguments {
    #[arg(long)]
    connect_url: Url,
    #[arg(long)]
    username: String,
    #[arg(long)]
    secret_file: PathBuf,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    provider_resource_identity: String,
    #[arg(long)]
    role: String,
}

#[derive(Debug, Args)]
struct HeartbeatArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    role: String,
    #[arg(long)]
    capabilities_digest_hex: String,
    #[arg(long)]
    spool_directory: PathBuf,
    #[arg(long)]
    spool_limit_bytes: u64,
    /// Optional durable V2 replay-bitmap state file enabling clock-independent
    /// `(boot_epoch, seq)` authentication.
    #[arg(long, env = "CARRACK_REPLAY_STATE_FILE")]
    replay_state_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct LeaseTaskArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    task_id: String,
    #[arg(long, default_value_t = 60_000)]
    lease_duration_ms: u64,
    #[arg(long)]
    lease_output: PathBuf,
    /// Optional durable V2 replay-bitmap state file enabling clock-independent
    /// `(boot_epoch, seq)` authentication.
    #[arg(long, env = "CARRACK_REPLAY_STATE_FILE")]
    replay_state_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ReportMaterializationArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    claim_file: PathBuf,
    #[arg(long)]
    receipt_file: PathBuf,
}

#[derive(Debug, Args)]
struct RunMaterializerArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    materializer_binary: PathBuf,
    #[arg(long)]
    direct_materializer_binary: PathBuf,
    #[arg(long, env = "CARRACK_R2_ENDPOINT")]
    r2_endpoint: Url,
    #[arg(long)]
    materialization_proxy: Option<Url>,
    #[arg(long)]
    output_root: PathBuf,
    #[arg(long)]
    state_root: PathBuf,
    #[arg(long, default_value_t = 3_600_000)]
    claim_duration_ms: u64,
    #[arg(long, default_value_t = 30)]
    poll_seconds: u64,
    #[arg(long)]
    once: bool,
}

enum MaterializationCredentialRefresh {
    Refreshed(Box<MaterializationClaim>),
    Rejected,
}

#[derive(Debug, Deserialize)]
struct ControlErrorEnvelope {
    error: ControlError,
}

#[derive(Debug, Deserialize)]
struct ControlError {
    code: String,
}

#[derive(Debug, Args)]
struct RunCommandInboxArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    database: PathBuf,
    #[arg(long)]
    role: String,
    #[arg(long)]
    capabilities_digest_hex: String,
    #[arg(long)]
    spool_directory: PathBuf,
    #[arg(long)]
    spool_limit_bytes: u64,
    #[arg(long, default_value_t = 30)]
    poll_seconds: u64,
    #[arg(long)]
    once: bool,
    /// Optional durable V2 replay-bitmap state file enabling clock-independent
    /// `(boot_epoch, seq)` authentication.
    #[arg(long, env = "CARRACK_REPLAY_STATE_FILE")]
    replay_state_file: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TaskLease {
    task_id: String,
    attempt: u64,
    lease_token: String,
    lease_expires_at_ms: u64,
    #[serde(default)]
    server_now_ms: Option<u64>,
    #[serde(default)]
    archive_id: Option<String>,
    #[serde(default)]
    frozen_plan_digest_hex: Option<String>,
    task: serde_json::Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MaterializationReceipt {
    schema: String,
    bucket: String,
    manifest_key: String,
    manifest_sha256: String,
    manifest_bytes: u64,
    segments: u64,
    bytes: u64,
}

#[derive(Deserialize, Serialize)]
struct MaterializationClaim {
    task_id: String,
    attempt: u64,
    claim_token: String,
    claim_expires_at_ms: u64,
    materialization_kind: String,
    upload_set_bucket: String,
    upload_set_object_key: String,
    upload_set_bytes: Option<u64>,
    upload_set_sha256_hex: String,
    segment_count: u64,
    materialized_bytes: u64,
    r2_credentials: R2TemporaryCredentials,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct R2TemporaryCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expires_at_ms: u64,
}

#[derive(Debug, Serialize)]
struct Completion<'a> {
    provider_resource_identity: &'a str,
    release_sha256_hex: &'a str,
    role: &'a str,
    public_key_spki_base64: String,
}

#[derive(Debug, Deserialize)]
struct Activation {
    executor_id: String,
    executor_generation: u64,
    state: String,
    public_key_sha256_hex: String,
}

#[derive(Debug, Serialize)]
struct HeartbeatBody<'a> {
    observation_schema: u8,
    agent_release_sha256_hex: &'a str,
    role: &'a str,
    capabilities_digest_hex: &'a str,
    local_state: &'a str,
    agent_clock_ms: u64,
    uptime_ms: u64,
    spool_used_bytes: u64,
    spool_limit_bytes: u64,
    receipt_outbox_files: u64,
    oldest_receipt_age_ms: u64,
}

#[derive(Default)]
struct SpoolSummary {
    used_bytes: u64,
    receipt_files: u64,
    oldest_receipt_modified: Option<SystemTime>,
}

#[tokio::main(worker_threads = 1)]
async fn main() -> Result<()> {
    match Arguments::parse().command {
        Command::Bootstrap(arguments) => {
            let config = bootstrap::BootstrapConfig::load(&arguments.config)?;
            let secret = read_stdin_secret()?;
            bootstrap::bootstrap(&config, &secret, &running_release_sha256()?)
        }
        Command::Enroll(arguments) => enroll(arguments).await,
        Command::Heartbeat(arguments) => heartbeat(arguments).await,
        Command::Reconcile(arguments) => {
            let config = bootstrap::BootstrapConfig::load(&arguments.config)?;
            bootstrap::reconcile(&config, &running_release_sha256()?)
        }
        Command::LeaseTask(arguments) => lease_task(arguments).await,
        Command::ReportMaterialization(arguments) => report_materialization(arguments).await,
        Command::RunMaterializer(arguments) => run_materializer(arguments).await,
        Command::RunRawTransfer(arguments) => raw_transfer::run(arguments).await,
        Command::RunCatalogScan(arguments) => catalog_scan::run(arguments).await,
        Command::RunBackupCanary(arguments) => backup_publish::run(arguments).await,
        Command::RunBackupPublish(arguments) => Box::pin(backup_production::run(arguments)).await,
        Command::RunBackupDestinationObserver(arguments) => {
            backup_authority::run_destination_observer(arguments).await
        }
        Command::ReportBackupSourceAuthority(arguments) => {
            backup_authority::report_source_authority(arguments).await
        }
        Command::BackupProductionRestore(arguments) => {
            backup_production_restore::run(arguments).await
        }
        Command::BackupBundleTransferDrill(arguments) => backup_bundle_drill::run(arguments).await,
        Command::BackupCanaryRestoreDrill(arguments) => backup_restore::run(arguments).await,
        Command::RunCommandInbox(arguments) => run_command_inbox(arguments).await,
    }
}

pub(crate) fn build_signed_client(
    control_endpoint: Url,
    signer: ExecutorSigner,
    replay_state_file: Option<&Path>,
) -> Result<SignedHttpClient> {
    if let Some(path) = replay_state_file {
        let store = ReplayWindowStore::open_or_join_boot(path)
            .with_context(|| format!("open V2 replay state {}", path.display()))?;
        SignedHttpClient::new_v2(control_endpoint, signer, store)
            .context("initialize V2 replay-bitmap HTTP client")
    } else {
        SignedHttpClient::new(control_endpoint, signer).context("initialize signed HTTP client")
    }
}

async fn run_command_inbox(arguments: RunCommandInboxArguments) -> Result<()> {
    let signer = ExecutorPrivateKey::load(&arguments.private_key_file)?
        .signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let client = build_signed_client(
        arguments.control_endpoint,
        signer,
        arguments.replay_state_file.as_deref(),
    )?;
    let inbox = CommandInbox::open(
        arguments.database,
        arguments.executor_id.clone(),
        arguments.executor_generation,
    )?;
    let execution = CommandExecutionConfig {
        role: arguments.role,
        capabilities_digest_hex: arguments.capabilities_digest_hex,
        spool_directory: arguments.spool_directory,
        spool_limit_bytes: arguments.spool_limit_bytes,
    };
    let (wake_sender, mut wake_receiver) = tokio::sync::mpsc::channel(1);
    let (progress_sender, progress_receiver) = tokio::sync::watch::channel(inbox.progress()?);
    if !arguments.once {
        tokio::spawn(command_socket::run(
            client.clone(),
            arguments.executor_id,
            arguments.executor_generation,
            wake_sender,
            progress_receiver,
        ));
    }
    loop {
        match inbox.synchronize_once(&client, &execution).await {
            Ok(count) => {
                progress_sender.send_replace(inbox.progress()?);
                eprintln!("command_inbox_synchronized commands={count}");
            }
            Err(error) if !arguments.once => eprintln!("command_inbox_retry error={error}"),
            Err(error) => return Err(error.into()),
        }
        if arguments.once {
            return Ok(());
        }
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(
                arguments.poll_seconds.max(1),
            )) => {}
            hint = wake_receiver.recv() => {
                if hint.is_some() {
                    eprintln!("command_inbox_woken source=websocket");
                }
            }
        }
    }
}

async fn report_materialization(arguments: ReportMaterializationArguments) -> Result<()> {
    let claim = read_materialization_claim(&arguments.claim_file)?;
    let receipt: MaterializationReceipt =
        serde_json::from_slice(&fs::read(&arguments.receipt_file)?)
            .context("decode materialization receipt")?;
    validate_receipt_against_claim(&receipt, &claim)?;
    let private_key = ExecutorPrivateKey::load(&arguments.private_key_file)?;
    let signer =
        private_key.signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let client = SignedHttpClient::new(arguments.control_endpoint, signer)?;
    let body = serde_json::to_vec(&serde_json::json!({
        "attempt": claim.attempt,
        "claim_token": claim.claim_token,
        "materialization_kind": claim.materialization_kind,
        "receipt_schema": receipt.schema,
        "upload_set_bucket": receipt.bucket,
        "upload_set_object_key": receipt.manifest_key,
        "upload_set_bytes": receipt.manifest_bytes,
        "upload_set_sha256_hex": receipt.manifest_sha256,
        "segment_count": receipt.segments,
        "materialized_bytes": receipt.bytes,
    }))?;
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:materialization",
        arguments.executor_id, claim.task_id
    );
    let response = client
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!(
            "control plane rejected materialization with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    if bytes.len() > 64 * 1024 {
        bail!("materialization response exceeds 64 KiB");
    }
    let result: serde_json::Value =
        serde_json::from_slice(&bytes).context("decode materialization acceptance")?;
    let state = result.get("state").and_then(serde_json::Value::as_str);
    if result.get("task_id").and_then(serde_json::Value::as_str) != Some(claim.task_id.as_str())
        || !matches!(state, Some("verified" | "committed"))
    {
        bail!("control plane returned an invalid materialization acceptance");
    }
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

async fn run_materializer(arguments: RunMaterializerArguments) -> Result<()> {
    if !(60_000..=6 * 60 * 60 * 1_000).contains(&arguments.claim_duration_ms) {
        bail!("claim duration must be between one minute and six hours");
    }
    if arguments.poll_seconds == 0 && !arguments.once {
        bail!("poll seconds must be positive in daemon mode");
    }
    fs::create_dir_all(&arguments.output_root)?;
    fs::create_dir_all(&arguments.state_root)?;
    let claim_file = arguments.state_root.join("active-claim.json");
    loop {
        let started = std::time::Instant::now();
        let mut event = serde_json::json!({"code":"claim"});
        let outcome = materialize_once(&arguments, &claim_file, &mut event).await;
        if !matches!(outcome, Ok(false)) {
            let (name, state) = if let Err(error) = &outcome {
                if let Some(http) = error.downcast_ref::<reqwest::Error>() {
                    event["stage"] = event["code"].take();
                    event["code"] = serde_json::json!(if http.is_timeout() {
                        "timeout"
                    } else if http.is_connect() {
                        "connect"
                    } else {
                        "http"
                    });
                    event["status"] =
                        serde_json::json!(http.status().map(|status| status.as_u16()));
                }
                ("hawk_materialization_cycle_failed", "failed")
            } else {
                event["code"] = serde_json::json!("none");
                ("hawk_materialization_cycle_completed", "succeeded")
            };
            event["event"] = serde_json::json!(name);
            event["outcome"] = serde_json::json!(state);
            event["elapsed_ms"] = serde_json::json!(started.elapsed().as_millis());
            eprintln!("{event}");
        }
        match outcome {
            Ok(true) if arguments.once => return Ok(()),
            Ok(false) if arguments.once => {
                println!("{}", serde_json::json!({"disposition":"no_work"}));
                return Ok(());
            }
            Err(_) if arguments.once => bail!("materialization cycle failed"),
            Err(_) | Ok(false) => {}
            Ok(true) => continue,
        }
        tokio::time::sleep(std::time::Duration::from_secs(arguments.poll_seconds)).await;
    }
}

fn claim_event(claim: &MaterializationClaim) -> serde_json::Value {
    serde_json::json!({"task_id":claim.task_id,"attempt":claim.attempt,
        "kind":claim.materialization_kind,"code":"receipt_recovery"})
}

async fn materialize_once(
    arguments: &RunMaterializerArguments,
    claim_file: &Path,
    event: &mut serde_json::Value,
) -> Result<bool> {
    let mut active_claim = load_active_materialization_claim(claim_file)?;
    if let Some(claim) = &active_claim
        && claim.claim_expires_at_ms <= unix_millis(SystemTime::now())?
    {
        fs::remove_file(claim_file)?;
        sync_parent(claim_file)?;
        active_claim = None;
    }
    if active_claim.is_none() {
        let Some(claim) = claim_materialization(arguments).await? else {
            return Ok(false);
        };
        write_new_private_json(claim_file, &claim)?;
    }
    let persisted_claim = read_materialization_claim(claim_file)?;
    *event = claim_event(&persisted_claim);
    let attempt_directory = format!("attempt-{}", persisted_claim.attempt);
    let output_directory = arguments
        .output_root
        .join(&persisted_claim.task_id)
        .join(&attempt_directory);
    let state_directory = arguments
        .state_root
        .join(&persisted_claim.task_id)
        .join(&attempt_directory);
    let receipt_file = existing_materialization_receipt(&state_directory);
    if let Some(receipt_file) = receipt_file {
        return finish_materialization(arguments, claim_file, receipt_file, event).await;
    }
    event["code"] = serde_json::json!("credential_refresh");
    let claim = match refresh_materialization_credentials(arguments, &persisted_claim).await? {
        MaterializationCredentialRefresh::Refreshed(claim) => claim,
        MaterializationCredentialRefresh::Rejected => {
            fs::remove_file(claim_file)?;
            sync_parent(claim_file)?;
            eprintln!(
                "{}",
                serde_json::json!({
                    "event":"hawk_materialization_claim_rejected",
                    "task_id":persisted_claim.task_id,
                    "attempt":persisted_claim.attempt,
                    "disposition":"local_claim_retired"
                })
            );
            return Ok(false);
        }
    };
    event["code"] = serde_json::json!("prepare");
    fs::create_dir_all(&output_directory)?;
    fs::create_dir_all(&state_directory)?;
    event["code"] = serde_json::json!("execute");
    let status = match claim.materialization_kind.as_str() {
        "segment_upload_set" => {
            execute_segment_materializer(arguments, &claim, &output_directory, &state_directory)?
        }
        "direct_mirror_ledger" => {
            execute_direct_mirror_materializer(
                arguments,
                &claim,
                &output_directory,
                &state_directory,
            )
            .await?
        }
        _ => bail!("unknown materialization kind"),
    };
    if !status.success() {
        event["code"] = serde_json::json!("child_exit");
        event["exit_code"] = serde_json::json!(status.code());
        bail!("materializer exited unsuccessfully with {status}");
    }
    finish_materialization(
        arguments,
        claim_file,
        state_directory.join("materialization.json"),
        event,
    )
    .await
}

async fn finish_materialization(
    arguments: &RunMaterializerArguments,
    claim_file: &Path,
    receipt_file: PathBuf,
    event: &mut serde_json::Value,
) -> Result<bool> {
    event["code"] = serde_json::json!("report");
    report_materialization(ReportMaterializationArguments {
        control_endpoint: arguments.control_endpoint.clone(),
        executor_id: arguments.executor_id.clone(),
        executor_generation: arguments.executor_generation,
        private_key_file: arguments.private_key_file.clone(),
        claim_file: claim_file.to_owned(),
        receipt_file,
    })
    .await?;
    event["code"] = serde_json::json!("cleanup");
    fs::remove_file(claim_file)?;
    sync_parent(claim_file)?;
    Ok(true)
}

fn execute_segment_materializer(
    arguments: &RunMaterializerArguments,
    claim: &MaterializationClaim,
    output_directory: &Path,
    state_directory: &Path,
) -> Result<std::process::ExitStatus> {
    std::process::Command::new(&arguments.materializer_binary)
        .env("AWS_ACCESS_KEY_ID", &claim.r2_credentials.access_key_id)
        .env(
            "AWS_SECRET_ACCESS_KEY",
            &claim.r2_credentials.secret_access_key,
        )
        .env("AWS_SESSION_TOKEN", &claim.r2_credentials.session_token)
        .arg("--endpoint")
        .arg(arguments.r2_endpoint.as_str())
        .arg("--bucket")
        .arg(&claim.upload_set_bucket)
        .arg("--manifest-key")
        .arg(&claim.upload_set_object_key)
        .arg("--manifest-sha256")
        .arg(&claim.upload_set_sha256_hex)
        .arg("--manifest-bytes")
        .arg(
            claim
                .upload_set_bytes
                .context("segment claim omitted manifest bytes")?
                .to_string(),
        )
        .arg("--output-directory")
        .arg(output_directory)
        .arg("--state-directory")
        .arg(state_directory)
        .status()
        .context("execute segment materializer")
}

#[expect(
    clippy::too_many_lines,
    reason = "ledger verification, immutable manifest creation, and subprocess receipt remain one fail-closed handoff"
)]
async fn execute_direct_mirror_materializer(
    arguments: &RunMaterializerArguments,
    claim: &MaterializationClaim,
    output_directory: &Path,
    state_directory: &Path,
) -> Result<std::process::ExitStatus> {
    const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;
    let credentials = Credentials::from_values(
        claim.r2_credentials.access_key_id.clone(),
        claim.r2_credentials.secret_access_key.clone(),
        Some(claim.r2_credentials.session_token.clone()),
    )?;
    let client = reqwest::Client::new();
    let ledger_bytes = head_object_length(
        &client,
        &credentials,
        &arguments.r2_endpoint,
        "auto",
        &claim.upload_set_bucket,
        &claim.upload_set_object_key,
    )
    .await?;
    let ledger = get_object_bounded(
        &client,
        &credentials,
        &BoundedObjectRequest {
            endpoint: &arguments.r2_endpoint,
            region: "auto",
            bucket: &claim.upload_set_bucket,
            key: &claim.upload_set_object_key,
            expected_bytes: ledger_bytes,
            maximum_bytes: MAX_LEDGER_BYTES,
        },
    )
    .await?;
    if hex::encode(Sha256::digest(&ledger)) != claim.upload_set_sha256_hex {
        bail!("direct-mirror ledger SHA-256 disagrees with its claim");
    }
    let ledger_path = state_directory.join("worker-ledger.jsonl");
    fs::write(&ledger_path, &ledger)?;
    let objects = load_worker_ledger(&ledger_path)?;
    if u64::try_from(objects.len())? != claim.segment_count
        || objects
            .iter()
            .try_fold(0_u64, |total, object| total.checked_add(object.size))
            != Some(claim.materialized_bytes)
    {
        bail!("direct-mirror ledger membership disagrees with its claim");
    }
    let manifest_path = state_directory.join("materialization-manifest.jsonl");
    let mut manifest = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&manifest_path)?;
    for object in &objects {
        serde_json::to_writer(&mut manifest, object)?;
        manifest.write_all(b"\n")?;
    }
    manifest.sync_all()?;
    let mut command = std::process::Command::new(&arguments.direct_materializer_binary);
    command
        .env("AWS_ACCESS_KEY_ID", &claim.r2_credentials.access_key_id)
        .env(
            "AWS_SECRET_ACCESS_KEY",
            &claim.r2_credentials.secret_access_key,
        )
        .env("AWS_SESSION_TOKEN", &claim.r2_credentials.session_token)
        .arg("run")
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--destination")
        .arg(output_directory)
        .arg("--state")
        .arg(state_directory.join("transfer-state"))
        .arg("--run-id")
        .arg(format!("{}-{}", claim.task_id, claim.attempt))
        .arg("--endpoint")
        .arg(arguments.r2_endpoint.as_str())
        .arg("--bucket")
        .arg(&claim.upload_set_bucket)
        .arg("--transport-profile")
        .arg("manual")
        .arg("--initial-concurrency")
        .arg("4")
        .arg("--maximum-concurrency")
        .arg("4")
        .arg("--range-threshold-bytes")
        .arg((8 * 1024 * 1024).to_string())
        .arg("--range-chunk-bytes")
        .arg((8 * 1024 * 1024).to_string())
        .arg("--maximum-ranges-per-object")
        .arg("4")
        .arg("--verification-scope")
        .arg("exact-tree");
    if let Some(proxy) = &arguments.materialization_proxy {
        command.arg("--proxy").arg(proxy.as_str());
    }
    let status = command
        .status()
        .context("execute direct-mirror materializer")?;
    if status.success() {
        let receipt = MaterializationReceipt {
            schema: "carrack-direct-mirror-materialization/v1".to_owned(),
            bucket: claim.upload_set_bucket.clone(),
            manifest_key: claim.upload_set_object_key.clone(),
            manifest_sha256: claim.upload_set_sha256_hex.clone(),
            manifest_bytes: ledger_bytes,
            segments: claim.segment_count,
            bytes: claim.materialized_bytes,
        };
        write_new_private_json(&state_directory.join("materialization.json"), &receipt)?;
    }
    Ok(status)
}

fn existing_materialization_receipt(state_directory: &Path) -> Option<PathBuf> {
    let receipt = state_directory.join("materialization.json");
    receipt.is_file().then_some(receipt)
}

async fn refresh_materialization_credentials(
    arguments: &RunMaterializerArguments,
    persisted_claim: &MaterializationClaim,
) -> Result<MaterializationCredentialRefresh> {
    let private_key = ExecutorPrivateKey::load(&arguments.private_key_file)?;
    let signer =
        private_key.signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let client = SignedHttpClient::new(arguments.control_endpoint.clone(), signer)?;
    let body = serde_json::to_vec(&serde_json::json!({
        "attempt": persisted_claim.attempt,
        "claim_token": persisted_claim.claim_token
    }))?;
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:materialization-credentials",
        arguments.executor_id, persisted_claim.task_id
    );
    let response = client
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if bytes.len() > 64 * 1024 {
        bail!("materialization credential refresh exceeds 64 KiB");
    }
    if !status.is_success() {
        if materialization_credential_refresh_rejected(status, &bytes) {
            return Ok(MaterializationCredentialRefresh::Rejected);
        }
        bail!(
            "control plane rejected materialization credential refresh with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let refreshed: MaterializationClaim =
        serde_json::from_slice(&bytes).context("decode refreshed materialization credentials")?;
    validate_materialization_claim(&refreshed)?;
    if refreshed.task_id != persisted_claim.task_id
        || refreshed.attempt != persisted_claim.attempt
        || refreshed.claim_token != persisted_claim.claim_token
        || refreshed.claim_expires_at_ms != persisted_claim.claim_expires_at_ms
        || refreshed.upload_set_bucket != persisted_claim.upload_set_bucket
        || refreshed.upload_set_object_key != persisted_claim.upload_set_object_key
        || refreshed.upload_set_bytes != persisted_claim.upload_set_bytes
        || refreshed.upload_set_sha256_hex != persisted_claim.upload_set_sha256_hex
        || refreshed.segment_count != persisted_claim.segment_count
        || refreshed.materialized_bytes != persisted_claim.materialized_bytes
    {
        bail!("refreshed materialization credentials changed the immutable claim");
    }
    Ok(MaterializationCredentialRefresh::Refreshed(Box::new(
        refreshed,
    )))
}

fn materialization_credential_refresh_rejected(status: StatusCode, body: &[u8]) -> bool {
    status == StatusCode::CONFLICT
        && serde_json::from_slice::<ControlErrorEnvelope>(body)
            .is_ok_and(|envelope| envelope.error.code == "materialization_credentials_rejected")
}

async fn claim_materialization(
    arguments: &RunMaterializerArguments,
) -> Result<Option<MaterializationClaim>> {
    let private_key = ExecutorPrivateKey::load(&arguments.private_key_file)?;
    let signer =
        private_key.signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let client = SignedHttpClient::new(arguments.control_endpoint.clone(), signer)?;
    let body = serde_json::to_vec(&serde_json::json!({
        "claim_duration_ms": arguments.claim_duration_ms
    }))?;
    let path = format!(
        "/api/v1/executors/{}/materializations:claim",
        arguments.executor_id
    );
    let response = client
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!(
            "control plane rejected materialization claim with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    if bytes.len() > 64 * 1024 {
        bail!("materialization claim response exceeds 64 KiB");
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    if value.get("disposition").and_then(serde_json::Value::as_str) == Some("no_work") {
        return Ok(None);
    }
    let claim: MaterializationClaim = serde_json::from_value(value)?;
    validate_materialization_claim(&claim)?;
    Ok(Some(claim))
}

fn read_materialization_claim(path: &Path) -> Result<MaterializationClaim> {
    let bytes = read_private_claim_bytes(path)?
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
    let claim = decode_materialization_claim(&bytes)?;
    validate_materialization_claim(&claim)?;
    Ok(claim)
}

fn read_private_claim_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect materialization claim"),
    };
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        bail!("materialization claim file is not root-only");
    }
    Ok(Some(fs::read(path).context("read materialization claim")?))
}

fn decode_materialization_claim(bytes: &[u8]) -> Result<MaterializationClaim> {
    // Serde's diagnostic may contain credential values from malformed input.
    serde_json::from_slice(bytes)
        .map_err(|error| {
            anyhow::anyhow!(
                "{:?} at line {}, column {}",
                error.classify(),
                error.line(),
                error.column()
            )
        })
        .context("decode materialization claim")
}

fn load_active_materialization_claim(path: &Path) -> Result<Option<MaterializationClaim>> {
    let Some(bytes) = read_private_claim_bytes(path)? else {
        return Ok(None);
    };
    match decode_materialization_claim(&bytes) {
        Ok(claim) => {
            validate_materialization_claim(&claim)?;
            Ok(Some(claim))
        }
        Err(error) => {
            fs::remove_file(path).context("retire corrupt materialization claim")?;
            sync_parent(path)?;
            eprintln!(
                "{}",
                serde_json::json!({
                    "event":"hawk_materialization_corrupt_claim_retired",
                    "error":format!("{error:#}")
                })
            );
            Ok(None)
        }
    }
}

fn validate_materialization_claim(claim: &MaterializationClaim) -> Result<()> {
    if !claim.task_id.starts_with("task_")
        || claim.task_id.len() != 45
        || !claim.task_id[5..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || claim.attempt == 0
        || claim.claim_token.len() != 64
        || !claim
            .claim_token
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || claim.claim_expires_at_ms == 0
        || claim.upload_set_bucket.is_empty()
        || claim.upload_set_object_key.is_empty()
        || !matches!(
            claim.materialization_kind.as_str(),
            "segment_upload_set" | "direct_mirror_ledger"
        )
        || (claim.materialization_kind == "segment_upload_set"
            && claim.upload_set_bytes.is_none_or(|bytes| bytes == 0))
        || claim.upload_set_sha256_hex.len() != 64
        || claim.segment_count == 0
        || claim.materialized_bytes == 0
        || claim.r2_credentials.access_key_id.is_empty()
        || claim.r2_credentials.secret_access_key.len() != 64
        || !claim
            .r2_credentials
            .secret_access_key
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || claim.r2_credentials.session_token.is_empty()
        || claim.r2_credentials.expires_at_ms == 0
        || claim.r2_credentials.expires_at_ms > claim.claim_expires_at_ms
    {
        bail!("materialization claim is invalid");
    }
    Ok(())
}

fn validate_receipt_against_claim(
    receipt: &MaterializationReceipt,
    claim: &MaterializationClaim,
) -> Result<()> {
    let expected_schema = match claim.materialization_kind.as_str() {
        "segment_upload_set" => "carrack-segment-materialization/v1",
        "direct_mirror_ledger" => "carrack-direct-mirror-materialization/v1",
        _ => bail!("unknown materialization kind"),
    };
    if receipt.schema != expected_schema
        || receipt.bucket != claim.upload_set_bucket
        || receipt.manifest_key != claim.upload_set_object_key
        || claim
            .upload_set_bytes
            .is_some_and(|bytes| receipt.manifest_bytes != bytes)
        || receipt.manifest_sha256 != claim.upload_set_sha256_hex
        || receipt.segments != claim.segment_count
        || receipt.bytes != claim.materialized_bytes
    {
        bail!("materialization receipt disagrees with its control-plane claim");
    }
    Ok(())
}

async fn lease_task(arguments: LeaseTaskArguments) -> Result<()> {
    if !(10_000..=300_000).contains(&arguments.lease_duration_ms) {
        bail!("lease duration must be between 10000 and 300000 milliseconds");
    }
    if arguments.lease_output.exists() {
        bail!("lease output already exists");
    }
    let private_key = ExecutorPrivateKey::load(&arguments.private_key_file)?;
    let signer =
        private_key.signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let client = build_signed_client(
        arguments.control_endpoint,
        signer,
        arguments.replay_state_file.as_deref(),
    )?;
    let body = serde_json::to_vec(&serde_json::json!({
        "lease_duration_ms": arguments.lease_duration_ms
    }))?;
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:lease",
        arguments.executor_id, arguments.task_id
    );
    let response = client
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let header_server_now_ms = parse_server_time_header(response.headers());
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!(
            "control plane rejected task lease with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    if bytes.len() > 1024 * 1024 {
        bail!("task lease response exceeds 1 MiB");
    }
    let mut lease: TaskLease = serde_json::from_slice(&bytes).context("decode task lease")?;
    lease.server_now_ms = lease.server_now_ms.or(header_server_now_ms);
    let reference_now_ms = lease
        .server_now_ms
        .unwrap_or(unix_millis(SystemTime::now())?);
    if lease.task_id != arguments.task_id
        || lease.attempt == 0
        || lease.lease_token.len() != 64
        || lease.lease_expires_at_ms <= reference_now_ms
    {
        bail!("control plane returned an invalid task lease");
    }
    write_new_private_json(&arguments.lease_output, &lease)?;
    println!(
        "{}",
        serde_json::json!({
            "task_id": lease.task_id,
            "attempt": lease.attempt,
            "lease_expires_at_ms": lease.lease_expires_at_ms,
            "lease_output": arguments.lease_output,
            "state": "leased_pending_runner"
        })
    );
    Ok(())
}

fn write_new_private_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path
        .parent()
        .context("lease output has no parent directory")?;
    fs::create_dir_all(parent)?;
    let mut output = tempfile::Builder::new()
        .prefix(".private-json-")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(parent)?;
    serde_json::to_writer(&mut output, value).context("encode task lease")?;
    output.write_all(b"\n")?;
    output.as_file().sync_all()?;
    fs::hard_link(output.path(), path)
        .with_context(|| format!("create lease output {}", path.display()))?;
    output.close()?;
    sync_parent(path)
}

async fn enroll(arguments: EnrollArguments) -> Result<()> {
    if arguments.connect_url.scheme() != "https" {
        bail!("connect URL must use HTTPS");
    }
    let secret = read_root_only(&arguments.secret_file, "bootstrap secret")?;
    let private_key = ExecutorPrivateKey::load_or_generate(&arguments.private_key_file)
        .context("load or generate executor identity")?;
    let release_sha256_hex = running_release_sha256()?;
    let public_key_spki_base64 = private_key
        .public_key_spki_base64()
        .context("encode executor public key")?;
    let response = reqwest::Client::new()
        .post(arguments.connect_url)
        .basic_auth(&arguments.username, Some(secret.trim()))
        .json(&Completion {
            provider_resource_identity: &arguments.provider_resource_identity,
            release_sha256_hex: &release_sha256_hex,
            role: &arguments.role,
            public_key_spki_base64,
        })
        .send()
        .await
        .context("submit executor enrollment")?;
    let status = response.status();
    let bytes = response.bytes().await.context("read enrollment response")?;
    if !status.is_success() {
        bail!(
            "control plane rejected enrollment with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let activation: Activation =
        serde_json::from_slice(&bytes).context("decode enrollment activation")?;
    if activation.state != "ready"
        || activation.executor_generation == 0
        || activation.executor_id.is_empty()
        || activation.public_key_sha256_hex.len() != 64
    {
        bail!("control plane returned an invalid activation");
    }
    retire_secret_file(&arguments.secret_file)?;
    println!("{}", String::from_utf8_lossy(&bytes));
    Ok(())
}

async fn heartbeat(arguments: HeartbeatArguments) -> Result<()> {
    if arguments.spool_limit_bytes == 0 {
        bail!("spool limit must be positive");
    }
    let private_key = ExecutorPrivateKey::load(&arguments.private_key_file)?;
    let signer =
        private_key.signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let client = build_signed_client(
        arguments.control_endpoint,
        signer,
        arguments.replay_state_file.as_deref(),
    )?;
    let now = SystemTime::now();
    let spool = summarize_spool(&arguments.spool_directory)?;
    let local_state = if spool.used_bytes > arguments.spool_limit_bytes {
        "degraded"
    } else {
        "active"
    };
    let release_sha256_hex = running_release_sha256()?;
    let body = serde_json::to_vec(&HeartbeatBody {
        observation_schema: 1,
        agent_release_sha256_hex: &release_sha256_hex,
        role: &arguments.role,
        capabilities_digest_hex: &arguments.capabilities_digest_hex,
        local_state,
        agent_clock_ms: unix_millis(now)?,
        uptime_ms: linux_uptime_ms()?,
        spool_used_bytes: spool.used_bytes,
        spool_limit_bytes: arguments.spool_limit_bytes,
        receipt_outbox_files: spool.receipt_files,
        oldest_receipt_age_ms: spool
            .oldest_receipt_modified
            .and_then(|modified| now.duration_since(modified).ok())
            .map_or(0, |age| u64::try_from(age.as_millis()).unwrap_or(u64::MAX)),
    })?;
    let path = format!("/api/v1/executors/{}/state", arguments.executor_id);
    let response = client
        .send(Method::PUT, &path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!(
            "control plane rejected heartbeat with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    println!("{}", String::from_utf8_lossy(&bytes));
    Ok(())
}

fn summarize_spool(root: &Path) -> Result<SpoolSummary> {
    let mut summary = SpoolSummary::default();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory)
            .with_context(|| format!("read spool directory {}", directory.display()))?
        {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                directories.push(entry.path());
            } else if metadata.is_file() {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if !is_pending_spool_file(&name) {
                    continue;
                }
                summary.used_bytes = summary.used_bytes.saturating_add(metadata.len());
                if name.ends_with(".receipt.json") {
                    summary.receipt_files = summary.receipt_files.saturating_add(1);
                    let modified = metadata.modified()?;
                    summary.oldest_receipt_modified = Some(
                        summary
                            .oldest_receipt_modified
                            .map_or(modified, |current| current.min(modified)),
                    );
                }
            }
        }
    }
    Ok(summary)
}

fn is_pending_spool_file(name: &str) -> bool {
    name.ends_with(".otlp.pb.gz.sealed")
        || name.ends_with(".otlp.pb.gz.sealed.uploading")
        || name.ends_with(".receipt.json")
        || (name.starts_with('.') && name.ends_with(".partial"))
}

fn read_root_only(path: &Path, description: &str) -> Result<Zeroizing<String>> {
    let metadata = fs::metadata(path).with_context(|| format!("inspect {description} file"))?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        bail!("{description} file must be root-only");
    }
    let value =
        Zeroizing::new(fs::read_to_string(path).with_context(|| format!("read {description}"))?);
    if value.trim().is_empty() {
        bail!("{description} is empty");
    }
    Ok(value)
}

fn read_stdin_secret() -> Result<Zeroizing<String>> {
    let mut value = Zeroizing::new(String::new());
    std::io::stdin()
        .take(257)
        .read_to_string(&mut value)
        .context("read bootstrap secret from stdin")?;
    if value.trim().is_empty() || value.len() > 256 {
        bail!("bootstrap secret stdin is empty or exceeds 256 bytes");
    }
    Ok(value)
}

fn retire_secret_file(path: &Path) -> Result<()> {
    let credentials_directory = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    retire_secret_file_at(path, credentials_directory.as_deref())
}

fn retire_secret_file_at(path: &Path, credentials_directory: Option<&Path>) -> Result<()> {
    if credentials_directory.is_some_and(|directory| path.starts_with(directory)) {
        // systemd owns this read-only credential copy and removes it when the
        // service exits. The typed delivery wrapper removes the source file.
        return Ok(());
    }
    fs::remove_file(path).context("remove consumed bootstrap secret")?;
    sync_parent(path)
}

fn running_release_sha256() -> Result<String> {
    let executable = std::env::current_exe().context("resolve running agent release")?;
    let mut input = fs::File::open(executable).context("open running agent release")?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = input
            .read(&mut buffer)
            .context("hash running agent release")?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}

fn linux_uptime_ms() -> Result<u64> {
    let value = fs::read_to_string("/proc/uptime").context("read Linux uptime")?;
    let value = value
        .split_whitespace()
        .next()
        .context("Linux uptime is empty")?;
    let (seconds, fraction) = value.split_once('.').unwrap_or((value, ""));
    let seconds = seconds
        .parse::<u64>()
        .context("parse Linux uptime seconds")?;
    let mut millis = fraction.chars().take(3).collect::<String>();
    while millis.len() < 3 {
        millis.push('0');
    }
    let millis = millis
        .parse::<u64>()
        .context("parse Linux uptime fraction")?;
    Ok(seconds.saturating_mul(1000).saturating_add(millis))
}

fn unix_millis(time: SystemTime) -> Result<u64> {
    Ok(time
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn sync_parent(path: &Path) -> Result<()> {
    let parent = path.parent().context("path has no parent directory")?;
    fs::File::open(parent)?
        .sync_all()
        .context("sync parent directory")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_summary_counts_bytes_and_receipts() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("journal.cursor"), b"ignored").unwrap();
        fs::write(
            directory
                .path()
                .join("host-metrics-1-2-digest.otlp.pb.gz.sealed"),
            b"123",
        )
        .unwrap();
        fs::create_dir(directory.path().join("receipt-outbox")).unwrap();
        fs::write(
            directory.path().join("receipt-outbox/a.receipt.json"),
            b"12345",
        )
        .unwrap();
        let summary = summarize_spool(directory.path()).unwrap();
        assert_eq!(summary.used_bytes, 8);
        assert_eq!(summary.receipt_files, 1);
        assert!(summary.oldest_receipt_modified.is_some());
    }

    #[test]
    fn secret_retirement_leaves_systemd_copy_and_removes_owned_file() {
        let credential_directory = tempfile::tempdir().unwrap();
        let credential = credential_directory.path().join("bootstrap-secret");
        fs::write(&credential, b"secret").unwrap();
        retire_secret_file_at(&credential, Some(credential_directory.path())).unwrap();
        assert!(credential.exists());

        let owned_directory = tempfile::tempdir().unwrap();
        let owned = owned_directory.path().join("bootstrap-secret");
        fs::write(&owned, b"secret").unwrap();
        retire_secret_file_at(&owned, None).unwrap();
        assert!(!owned.exists());
    }

    #[test]
    fn task_lease_handoff_is_private_and_never_overwrites() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("leases/task.json");
        write_new_private_json(&path, &serde_json::json!({"lease_token":"secret"})).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let expected = b"{\"lease_token\":\"secret\"}\n";
        assert_eq!(fs::read(&path).unwrap(), expected);
        let error = write_new_private_json(&path, &serde_json::json!({})).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&path).unwrap(), expected);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn active_claim_loading_retires_only_private_undecodable_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("active-claim.json");
        assert!(load_active_materialization_claim(&path).unwrap().is_none());

        for bytes in [b"".as_slice(), b"{\"task_id\":", b"not json"] {
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(load_active_materialization_claim(&path).unwrap().is_none());
            assert!(!path.exists());
        }

        fs::write(&path, b"").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_active_materialization_claim(&path).is_err());
        assert!(path.exists());
        fs::remove_file(&path).unwrap();

        fs::create_dir(&path).unwrap();
        assert!(load_active_materialization_claim(&path).is_err());
        assert!(path.is_dir());
        fs::remove_dir(&path).unwrap();

        let target = directory.path().join("target");
        fs::write(&target, b"").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(load_active_materialization_claim(&path).is_err());
        assert!(path.is_symlink());
        assert!(target.exists());
    }

    #[test]
    fn materialization_receipt_must_match_the_exact_claim() {
        let mut claim = MaterializationClaim {
            task_id: format!("task_{}", "1".repeat(40)),
            attempt: 1,
            claim_token: "aa".repeat(32),
            claim_expires_at_ms: 100,
            materialization_kind: "segment_upload_set".to_owned(),
            upload_set_bucket: "bucket".to_owned(),
            upload_set_object_key: "raw/set.upload-set.json".to_owned(),
            upload_set_bytes: Some(128),
            upload_set_sha256_hex: "bb".repeat(32),
            segment_count: 2,
            materialized_bytes: 4096,
            r2_credentials: R2TemporaryCredentials {
                access_key_id: "access".to_owned(),
                secret_access_key: "cc".repeat(32),
                session_token: "session".to_owned(),
                expires_at_ms: 100,
            },
        };
        let event = claim_event(&claim);
        assert_eq!(event["task_id"], claim.task_id);
        assert!(!event.to_string().contains(&claim.claim_token));
        assert!(
            !event
                .to_string()
                .contains(&claim.r2_credentials.secret_access_key)
        );
        let mut receipt = MaterializationReceipt {
            schema: "carrack-segment-materialization/v1".to_owned(),
            bucket: claim.upload_set_bucket.clone(),
            manifest_key: claim.upload_set_object_key.clone(),
            manifest_sha256: claim.upload_set_sha256_hex.clone(),
            manifest_bytes: claim.upload_set_bytes.unwrap(),
            segments: claim.segment_count,
            bytes: claim.materialized_bytes,
        };
        validate_receipt_against_claim(&receipt, &claim).unwrap();
        receipt.bytes += 1;
        assert!(validate_receipt_against_claim(&receipt, &claim).is_err());

        receipt.bytes = claim.materialized_bytes;
        claim.materialization_kind = "direct_mirror_ledger".to_owned();
        validate_materialization_claim(&claim).unwrap();
        assert!(validate_receipt_against_claim(&receipt, &claim).is_err());
        receipt.schema = "carrack-direct-mirror-materialization/v1".to_owned();
        validate_receipt_against_claim(&receipt, &claim).unwrap();

        claim.materialization_kind = "unknown".to_owned();
        assert!(validate_materialization_claim(&claim).is_err());
        assert!(validate_receipt_against_claim(&receipt, &claim).is_err());
    }

    #[test]
    fn materialization_claim_allows_additive_response_fields_but_validates_authority() {
        let body = serde_json::json!({
            "task_id": format!("task_{}", "1".repeat(40)),
            "attempt": 1,
            "claim_token": "aa".repeat(32),
            "claim_expires_at_ms": 200,
            "materialization_kind": "segment_upload_set",
            "upload_set_bucket": "bucket",
            "upload_set_object_key": "raw/set.upload-set.json",
            "upload_set_bytes": 128,
            "upload_set_sha256_hex": "bb".repeat(32),
            "segment_count": 2,
            "materialized_bytes": 4096,
            "r2_credentials": {
                "access_key_id": "access",
                "secret_access_key": "cc".repeat(32),
                "session_token": "session",
                "expires_at_ms": 100
            },
            "future_observation": {"ignored": true}
        });
        let claim: MaterializationClaim = serde_json::from_value(body).unwrap();
        validate_materialization_claim(&claim).unwrap();

        let mut unsupported = serde_json::to_value(&claim).unwrap();
        unsupported["materialization_kind"] = serde_json::json!("future_kind");
        let unsupported: MaterializationClaim = serde_json::from_value(unsupported).unwrap();
        assert!(validate_materialization_claim(&unsupported).is_err());
    }

    #[test]
    fn only_authoritative_materialization_rejection_retires_a_local_claim() {
        let rejected = br#"{"error":{"code":"materialization_credentials_rejected","message":"gates are not satisfied"}}"#;
        assert!(materialization_credential_refresh_rejected(
            StatusCode::CONFLICT,
            rejected
        ));
        assert!(!materialization_credential_refresh_rejected(
            StatusCode::SERVICE_UNAVAILABLE,
            rejected
        ));
        assert!(!materialization_credential_refresh_rejected(
            StatusCode::CONFLICT,
            br#"{"error":{"code":"different_conflict"}}"#
        ));
        assert!(!materialization_credential_refresh_rejected(
            StatusCode::CONFLICT,
            b"not-json"
        ));
    }

    #[test]
    fn existing_terminal_receipt_is_detected_before_credential_refresh() {
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(existing_materialization_receipt(directory.path()), None);
        let receipt = directory.path().join("materialization.json");
        fs::write(&receipt, b"{}").unwrap();
        assert_eq!(
            existing_materialization_receipt(directory.path()),
            Some(receipt)
        );
    }
}
