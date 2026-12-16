//! Crash-recoverable execution of control-plane-frozen catalog scans on Hawk.

use std::{
    fs,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail};
use carrack_agent::{
    ExecutorPrivateKey, LeasePersister, LeaseRenewalMetadata, SignedHttpClient,
    attempt_lease_renewal_path, compute_monotonic_hard_stop, parse_server_time_header,
    publish_monotonic_hard_stop_extension, sync_parent_dir, wait_for_monotonic_hard_stop,
};
use clap::Args;
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::process::Command;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Args)]
pub(crate) struct RunCatalogScanArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    catalog_runner_binary: PathBuf,
    #[arg(long, env = "CARRACK_R2_ENDPOINT")]
    r2_endpoint: Url,
    #[arg(long, default_value = "/var/lib/carrack-hawk-batch/catalog-scan")]
    state_root: PathBuf,
    #[arg(long, default_value_t = 600_000)]
    lease_duration_ms: u64,
    #[arg(long, default_value_t = 30)]
    poll_seconds: u64,
    #[arg(long)]
    once: bool,
    /// Optional durable V2 replay-bitmap state file enabling clock-independent
    /// `(boot_epoch, seq)` authentication.
    #[arg(long, env = "CARRACK_REPLAY_STATE_FILE")]
    replay_state_file: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TaskLease {
    task_id: String,
    attempt: u64,
    lease_token: String,
    lease_expires_at_ms: u64,
    #[serde(default)]
    server_now_ms: Option<u64>,
    task: LeasedTask,
}

struct AnchoredLease {
    lease: TaskLease,
    anchored_at: tokio::time::Instant,
    server_now_ms: Option<u64>,
}

enum ResumeRenewal {
    Renewed {
        lease_expires_at_ms: u64,
        anchored_at: tokio::time::Instant,
        server_now_ms: Option<u64>,
    },
    Rejected,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LeasedTask {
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
    members: Vec<CatalogTaskMember>,
    spec: Option<SpecEnvelope>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CatalogTaskMember {
    member_sequence: u64,
    source_identity: String,
    source_bytes: u64,
    source_digest_hex: Option<String>,
    destination_identity: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SpecEnvelope {
    spec_kind: String,
    spec_schema: u64,
    spec: Value,
    spec_sha256_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialEnvelope {
    task_id: String,
    attempt: u64,
    lease_expires_at_ms: u64,
    bucket: String,
    r2_credentials: TemporaryCredentials,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemporaryCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expires_at_ms: u64,
}

pub(crate) async fn run(arguments: RunCatalogScanArguments) -> Result<()> {
    validate_arguments(&arguments)?;
    fs::create_dir_all(&arguments.state_root)?;
    let signer = ExecutorPrivateKey::load(&arguments.private_key_file)?
        .signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let control = crate::build_signed_client(
        arguments.control_endpoint.clone(),
        signer,
        arguments.replay_state_file.as_deref(),
    )?;
    println!(
        "{}",
        json!({"event":"catalog_scan_runner_ready","executor_id":arguments.executor_id})
    );
    loop {
        match run_once(&arguments, &control).await {
            Ok(true) if arguments.once => return Ok(()),
            Ok(false) if arguments.once => {
                println!("{}", json!({"disposition":"no_work"}));
                return Ok(());
            }
            Err(error) if arguments.once => return Err(error),
            Err(error) => eprintln!(
                "{}",
                json!({"event":"catalog_scan_cycle_failed","error":bounded(&error)})
            ),
            Ok(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(arguments.poll_seconds)).await;
    }
}

fn validate_arguments(arguments: &RunCatalogScanArguments) -> Result<()> {
    if arguments.control_endpoint.scheme() != "https"
        || arguments.r2_endpoint.scheme() != "https"
        || arguments.executor_generation == 0
        || !(10_000..=600_000).contains(&arguments.lease_duration_ms)
        || arguments.poll_seconds == 0
        || !arguments.state_root.is_absolute()
        || !arguments.catalog_runner_binary.is_absolute()
    {
        bail!("catalog scan runner arguments are invalid");
    }
    Ok(())
}

async fn acquire_or_resume_lease(
    arguments: &RunCatalogScanArguments,
    control: &SignedHttpClient,
    lease_path: &Path,
) -> Result<Option<AnchoredLease>> {
    if lease_path.exists() {
        let mut persisted: TaskLease = read_json(lease_path)?;
        match renew_lease_once(arguments, control, &persisted).await? {
            ResumeRenewal::Renewed {
                lease_expires_at_ms,
                anchored_at,
                server_now_ms,
            } => {
                persisted.lease_expires_at_ms = lease_expires_at_ms;
                persisted.server_now_ms = server_now_ms;
                let meta_path = attempt_lease_renewal_path(
                    &arguments.state_root,
                    &persisted.task_id,
                    persisted.attempt,
                );
                if let Some(parent) = meta_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = write_replace(
                    &meta_path,
                    &LeaseRenewalMetadata {
                        task_id: persisted.task_id.clone(),
                        attempt: persisted.attempt,
                        lease_expires_at_ms,
                        server_now_ms,
                    },
                );
                return Ok(Some(AnchoredLease {
                    lease: persisted,
                    anchored_at,
                    server_now_ms,
                }));
            }
            ResumeRenewal::Rejected => {
                let _ = fs::remove_file(attempt_lease_renewal_path(
                    &arguments.state_root,
                    &persisted.task_id,
                    persisted.attempt,
                ));
                fs::remove_file(lease_path)?;
            }
        }
    }
    let Some(claimed) = claim(arguments, control).await? else {
        return Ok(None);
    };
    write_new(lease_path, &claimed.lease)?;
    Ok(Some(claimed))
}

enum ReportDisposition {
    Accepted,
    TerminalRejected,
}

#[expect(
    clippy::too_many_lines,
    reason = "keeps result replay, lease resume, credential check, guarded child spawn, and cleanup in one ordered flow"
)]
async fn run_once(arguments: &RunCatalogScanArguments, control: &SignedHttpClient) -> Result<bool> {
    let lease_path = arguments.state_root.join("active-lease.json");
    if lease_path.exists() {
        let persisted: TaskLease = read_json(&lease_path)?;
        let attempt_root = arguments
            .state_root
            .join(format!("{}-{}", persisted.task_id, persisted.attempt));
        let result_path = attempt_root.join("result.json");
        if result_path.exists() {
            match report_with_disposition(arguments, control, &persisted, &result_path).await? {
                ReportDisposition::Accepted => {
                    fs::remove_file(&lease_path)?;
                    fs::remove_dir_all(&attempt_root)?;
                    println!(
                        "{}",
                        json!({"event":"catalog_scan_task_succeeded","task_id":persisted.task_id,"attempt":persisted.attempt})
                    );
                    return Ok(true);
                }
                ReportDisposition::TerminalRejected => {
                    let _ = fs::remove_file(&lease_path);
                    let _ = fs::remove_dir_all(&attempt_root);
                }
            }
        }
    }
    let Some(anchored) = acquire_or_resume_lease(arguments, control, &lease_path).await? else {
        return Ok(false);
    };
    let lease = anchored.lease;
    let effective_now_ms = anchored.server_now_ms.unwrap_or(now_ms()?);
    validate_lease(&lease, effective_now_ms)?;
    let attempt_root = arguments
        .state_root
        .join(format!("{}-{}", lease.task_id, lease.attempt));
    let result_path = attempt_root.join("result.json");
    if !result_path.exists() {
        if attempt_root.exists() {
            fs::remove_dir_all(&attempt_root)?;
        }
        fs::create_dir(&attempt_root)?;
        let spec_path = attempt_root.join("spec.json");
        let work_path = attempt_root.join("work");
        let envelope = lease
            .task
            .spec
            .as_ref()
            .context("catalog lease omitted spec")?;
        let spec_bytes = serde_json::to_vec(&envelope.spec)?;
        write_new_bytes(&spec_path, &spec_bytes)?;
        let credentials = credentials(arguments, control, &lease).await?;
        let initial_window = compute_monotonic_hard_stop(
            anchored.anchored_at,
            anchored.server_now_ms,
            now_ms()?,
            lease.lease_expires_at_ms,
            lease.task.deadline_ms,
            arguments.lease_duration_ms,
        )
        .context("catalog lease monotonic hard stop reached before execution")?;
        if tokio::time::Instant::now() >= initial_window.hard_stop {
            bail!("catalog lease monotonic hard stop elapsed before spawning child");
        }
        let (deadline_tx, deadline_rx) = tokio::sync::watch::channel(initial_window.hard_stop);
        let child = Command::new(&arguments.catalog_runner_binary)
            .arg("--spec")
            .arg(&spec_path)
            .arg("--expected-spec-sha256-hex")
            .arg(&envelope.spec_sha256_hex)
            .arg("--r2-endpoint")
            .arg(arguments.r2_endpoint.as_str())
            .arg("--work-directory")
            .arg(&work_path)
            .arg("--result-output")
            .arg(&result_path)
            .env(
                "AWS_ACCESS_KEY_ID",
                credentials.r2_credentials.access_key_id,
            )
            .env(
                "AWS_SECRET_ACCESS_KEY",
                credentials.r2_credentials.secret_access_key,
            )
            .env(
                "AWS_SESSION_TOKEN",
                credentials.r2_credentials.session_token,
            )
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .context("start catalog runner")?;
        let renewal = maintain_lease(
            arguments,
            control,
            &lease,
            initial_window.next_renewal_at,
            deadline_tx,
        );
        run_child_under_lease_guard(child, renewal, deadline_rx).await?;
    }
    report(arguments, control, &lease, &result_path).await?;
    let _ = fs::remove_file(attempt_lease_renewal_path(
        &arguments.state_root,
        &lease.task_id,
        lease.attempt,
    ));
    fs::remove_file(&lease_path)?;
    fs::remove_dir_all(&attempt_root)?;
    println!(
        "{}",
        json!({"event":"catalog_scan_task_succeeded","task_id":lease.task_id,"attempt":lease.attempt})
    );
    Ok(true)
}

async fn run_child_under_lease_guard<F>(
    mut child: tokio::process::Child,
    renewal: F,
    deadline_rx: tokio::sync::watch::Receiver<tokio::time::Instant>,
) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    let hard_stop = wait_for_monotonic_hard_stop(deadline_rx);
    tokio::pin!(renewal);
    tokio::pin!(hard_stop);
    let outcome = tokio::select! {
        status = child.wait() => {
            if !status?.success() {
                bail!("catalog runner failed");
            }
            Ok(())
        }
        result = &mut renewal => {
            let error = match result {
                Err(error) => error,
                Ok(()) => anyhow::anyhow!("catalog lease renewal ended unexpectedly"),
            };
            Err(error)
        }
        () = &mut hard_stop => {
            Err(anyhow::anyhow!(
                "catalog lease monotonic hard stop reached before renewal"
            ))
        }
    };
    if let Err(error) = outcome {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(error);
    }
    Ok(())
}

async fn claim(
    arguments: &RunCatalogScanArguments,
    control: &SignedHttpClient,
) -> Result<Option<AnchoredLease>> {
    let path = format!("/api/v1/executors/{}/tasks:claim", arguments.executor_id);
    let request_started_at = tokio::time::Instant::now();
    let response = control
        .send(
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&json!({"lease_duration_ms":arguments.lease_duration_ms}))?,
        )
        .await?;
    let status = response.status();
    let header_server_now_ms = parse_server_time_header(response.headers());
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!("control plane rejected catalog claim with HTTP {status}")
    }
    if bytes.len() > MAX_RESPONSE_BYTES {
        bail!("catalog claim response is too large")
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    if value.get("disposition").and_then(Value::as_str) == Some("no_work") {
        return Ok(None);
    }
    let mut lease: TaskLease = serde_json::from_value(value)?;
    let server_now_ms = lease.server_now_ms.or(header_server_now_ms);
    lease.server_now_ms = server_now_ms;
    Ok(Some(AnchoredLease {
        lease,
        anchored_at: request_started_at,
        server_now_ms,
    }))
}

async fn credentials(
    arguments: &RunCatalogScanArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
) -> Result<CredentialEnvelope> {
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:credentials",
        arguments.executor_id, lease.task_id
    );
    let response = control
        .send(
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&json!({"attempt":lease.attempt,"lease_token":lease.lease_token}))?,
        )
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        bail!("control plane rejected catalog credentials with HTTP {status}")
    }
    let value: CredentialEnvelope = serde_json::from_slice(&bytes)?;
    if value.task_id != lease.task_id
        || value.attempt != lease.attempt
        || value.lease_expires_at_ms != lease.lease_expires_at_ms
        || value.r2_credentials.expires_at_ms <= now_ms()?
        || value.bucket.is_empty()
    {
        bail!("catalog credentials disagree with lease");
    }
    Ok(value)
}

async fn renew_lease_once(
    arguments: &RunCatalogScanArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
) -> Result<ResumeRenewal> {
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:renew",
        arguments.executor_id, lease.task_id
    );
    let request_started_at = tokio::time::Instant::now();
    let response = control
        .send(
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&json!({
                "lease_token":lease.lease_token,
                "lease_duration_ms":arguments.lease_duration_ms
            }))?,
        )
        .await?;
    let status = response.status();
    let header_server_now_ms = parse_server_time_header(response.headers());
    let bytes = response.bytes().await?;
    if matches!(status, StatusCode::CONFLICT | StatusCode::NOT_FOUND) {
        return Ok(ResumeRenewal::Rejected);
    }
    if !status.is_success() {
        bail!("control plane rejected catalog lease renewal");
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    let lease_expires_at_ms = value
        .get("lease_expires_at_ms")
        .and_then(Value::as_u64)
        .context("catalog lease renewal omitted expiry")?;
    let server_now_ms = value
        .get("server_now_ms")
        .and_then(Value::as_u64)
        .or(header_server_now_ms);
    Ok(ResumeRenewal::Renewed {
        lease_expires_at_ms,
        anchored_at: request_started_at,
        server_now_ms,
    })
}

async fn maintain_lease(
    arguments: &RunCatalogScanArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    initial_next_renewal_at: tokio::time::Instant,
    deadline_tx: tokio::sync::watch::Sender<tokio::time::Instant>,
) -> Result<()> {
    let persist_path =
        attempt_lease_renewal_path(&arguments.state_root, &lease.task_id, lease.attempt);
    if let Some(parent) = persist_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let persister = LeasePersister::spawn(move |snapshot: LeaseRenewalMetadata| {
        write_replace(&persist_path, &snapshot)
    });
    let mut next_renewal_at = initial_next_renewal_at;
    loop {
        tokio::time::sleep_until(next_renewal_at).await;
        match renew_lease_once(arguments, control, lease).await? {
            ResumeRenewal::Rejected => {
                bail!("control plane rejected catalog lease renewal");
            }
            ResumeRenewal::Renewed {
                lease_expires_at_ms,
                anchored_at,
                server_now_ms,
            } => {
                let next_window = compute_monotonic_hard_stop(
                    anchored_at,
                    server_now_ms,
                    now_ms()?,
                    lease_expires_at_ms,
                    lease.task.deadline_ms,
                    arguments.lease_duration_ms,
                )
                .context("catalog lease monotonic hard stop reached after renewal")?;
                if !publish_monotonic_hard_stop_extension(&deadline_tx, next_window.hard_stop) {
                    bail!("catalog lease monotonic hard stop already elapsed before renewal");
                }
                next_renewal_at = next_window.next_renewal_at;
                persister.enqueue(LeaseRenewalMetadata {
                    task_id: lease.task_id.clone(),
                    attempt: lease.attempt,
                    lease_expires_at_ms,
                    server_now_ms,
                });
            }
        }
    }
}

async fn report_with_disposition(
    arguments: &RunCatalogScanArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    result_path: &Path,
) -> Result<ReportDisposition> {
    let mut report: Value = serde_json::from_slice(&fs::read(result_path)?)?;
    let catalog_id = lease
        .task
        .spec
        .as_ref()
        .and_then(|value| value.spec.get("catalog_id"))
        .and_then(Value::as_str)
        .context("catalog spec omitted catalog id")?;
    report
        .as_object_mut()
        .context("catalog result is not an object")?
        .insert(
            "catalog_id".to_owned(),
            Value::String(catalog_id.to_owned()),
        );
    let receipt = report
        .get("state_root_hex")
        .and_then(Value::as_str)
        .context("catalog result omitted state root")?;
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:result",
        arguments.executor_id, lease.task_id
    );
    let body = json!({"attempt":lease.attempt,"lease_token":lease.lease_token,"outcome":"succeeded","receipt_digest_hex":receipt,"report_schema":"carrack-catalog-version/v1","report":report});
    let response = control
        .send(
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&body)?,
        )
        .await?;
    let status = response.status();
    if status.is_success() {
        return Ok(ReportDisposition::Accepted);
    }
    if matches!(status, StatusCode::CONFLICT | StatusCode::NOT_FOUND) {
        return Ok(ReportDisposition::TerminalRejected);
    }
    bail!("control plane rejected catalog result with HTTP {status}")
}

async fn report(
    arguments: &RunCatalogScanArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    result_path: &Path,
) -> Result<()> {
    match report_with_disposition(arguments, control, lease, result_path).await? {
        ReportDisposition::Accepted => Ok(()),
        ReportDisposition::TerminalRejected => {
            bail!("control plane rejected catalog result")
        }
    }
}

fn validate_lease(lease: &TaskLease, now: u64) -> Result<()> {
    let envelope = lease
        .task
        .spec
        .as_ref()
        .context("catalog lease omitted spec")?;
    let spec_bytes = serde_json::to_vec(&envelope.spec)?;
    let catalog_id = envelope.spec.get("catalog_id").and_then(Value::as_str);
    let source_bucket = envelope.spec.get("source_bucket").and_then(Value::as_str);
    let source_scope_digest = envelope
        .spec
        .get("source_scope_digest_hex")
        .and_then(Value::as_str);
    let catalog_generation = envelope
        .spec
        .get("catalog_generation")
        .and_then(Value::as_u64);
    let predecessor_sequence = envelope
        .spec
        .get("predecessor_sequence")
        .and_then(Value::as_u64);
    let member = lease.task.members.first();
    let sentinel_is_valid = member.is_some_and(|member| {
        member.member_sequence == 0
            && member.source_bytes == 0
            && source_bucket
                .is_some_and(|bucket| member.source_identity == format!("s3://{bucket}"))
            && source_scope_digest
                .is_some_and(|digest| member.source_digest_hex.as_deref() == Some(digest))
            && catalog_id
                .zip(catalog_generation)
                .zip(predecessor_sequence)
                .is_some_and(|((catalog_id, generation), predecessor)| {
                    member.destination_identity
                        == format!(
                            "catalog:{catalog_id}:generation:{generation}:sequence:{}",
                            predecessor + 1
                        )
                })
    });
    if lease.task.task_kind != "catalog.scan"
        || lease.task.task_schema != 1
        || envelope.spec_kind != "catalog.scan"
        || envelope.spec_schema != 1
        || hex::encode(Sha256::digest(&spec_bytes)) != envelope.spec_sha256_hex
        || lease.lease_expires_at_ms <= now
        || lease.task.member_set_root_hex != envelope.spec_sha256_hex
        || lease.task.member_count != 1
        || lease.task.source_bytes != 0
        || lease.task.members.len() != 1
        || !sentinel_is_valid
    {
        bail!("catalog lease is invalid");
    }
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_new(path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn write_new_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn write_replace(path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write as _;
    let temporary = path.with_extension("tmp");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::rename(temporary, path)?;
    sync_parent_dir(path);
    Ok(())
}

fn now_ms() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}
fn bounded(error: &anyhow::Error) -> String {
    format!("{error:#}")
        .chars()
        .filter(|value| !value.is_control())
        .take(512)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease() -> TaskLease {
        let spec = json!({
            "catalog_id": "hydromancer",
            "source_bucket": "hydromancer-reservoir",
            "source_scope_digest_hex": "ab".repeat(32),
            "catalog_generation": 3,
            "predecessor_sequence": 7
        });
        let spec_sha256_hex = hex::encode(Sha256::digest(
            serde_json::to_vec(&spec).expect("serialize spec"),
        ));
        TaskLease {
            task_id: "task_catalog".to_owned(),
            attempt: 1,
            lease_token: "secret".to_owned(),
            lease_expires_at_ms: 2_000,
            server_now_ms: None,
            task: LeasedTask {
                task_kind: "catalog.scan".to_owned(),
                task_schema: 1,
                source: "hyperliquid".to_owned(),
                dataset: "hydromancer-reservoir".to_owned(),
                source_region: "aws:us-east-1".to_owned(),
                observation_id: "run".to_owned(),
                member_set_root_hex: spec_sha256_hex.clone(),
                member_count: 1,
                source_bytes: 0,
                destination_bytes_limit: 1,
                network_bytes_limit: 1,
                runtime_limit_ms: 1,
                deadline_ms: 3_000,
                members: vec![CatalogTaskMember {
                    member_sequence: 0,
                    source_identity: "s3://hydromancer-reservoir".to_owned(),
                    source_bytes: 0,
                    source_digest_hex: Some("ab".repeat(32)),
                    destination_identity: "catalog:hydromancer:generation:3:sequence:8".to_owned(),
                }],
                spec: Some(SpecEnvelope {
                    spec_kind: "catalog.scan".to_owned(),
                    spec_schema: 1,
                    spec,
                    spec_sha256_hex,
                }),
            },
        }
    }

    #[test]
    fn catalog_lease_accepts_only_the_control_plane_identity_sentinel() {
        let lease = lease();
        validate_lease(&lease, 1_000).expect("valid sentinel");

        let mut wrong_destination = lease.clone();
        wrong_destination.task.members[0].destination_identity =
            "catalog:hydromancer:generation:3:sequence:9".to_owned();
        assert!(validate_lease(&wrong_destination, 1_000).is_err());

        let mut missing_sentinel = lease.clone();
        missing_sentinel.task.members.clear();
        assert!(validate_lease(&missing_sentinel, 1_000).is_err());

        let mut wrong_root = lease;
        wrong_root.task.member_set_root_hex = "cd".repeat(32);
        assert!(validate_lease(&wrong_root, 1_000).is_err());
    }

    #[test]
    fn catalog_spec_handoff_preserves_the_exact_digested_bytes() {
        let lease = lease();
        let envelope = lease.task.spec.expect("spec");
        let bytes = serde_json::to_vec(&envelope.spec).expect("serialize spec");
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("spec.json");
        write_new_bytes(&path, &bytes).expect("write exact spec");
        let written = fs::read(path).expect("read exact spec");
        assert_eq!(written, bytes);
        assert_eq!(
            hex::encode(Sha256::digest(written)),
            envelope.spec_sha256_hex
        );
    }

    #[tokio::test]
    async fn child_process_is_killed_and_reaped_when_monotonic_hard_stop_fires() {
        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id().expect("child pid");
        let (tx, rx) =
            tokio::sync::watch::channel(tokio::time::Instant::now() + Duration::from_millis(30));
        let err = run_child_under_lease_guard(child, std::future::pending::<Result<()>>(), rx)
            .await
            .expect_err("hard stop must abort child");
        assert!(
            err.to_string().contains("monotonic hard stop"),
            "unexpected error: {err:#}"
        );
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} must be killed and reaped on hard stop"
        );
        drop(tx);
    }

    #[tokio::test]
    async fn child_process_is_killed_and_reaped_when_lease_renewal_fails() {
        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id().expect("child pid");
        let (tx, rx) =
            tokio::sync::watch::channel(tokio::time::Instant::now() + Duration::from_mins(1));
        let err = run_child_under_lease_guard(
            child,
            async { bail!("control plane rejected catalog lease renewal") },
            rx,
        )
        .await
        .expect_err("renewal rejection must abort child");
        assert!(
            err.to_string().contains("rejected catalog lease renewal"),
            "unexpected error: {err:#}"
        );
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} must be killed and reaped on renewal rejection"
        );
        drop(tx);
    }

    #[tokio::test]
    async fn hard_stop_kills_child_even_while_v2_replay_lock_is_contended() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("replay-state.json");
        let store = carrack_agent::ReplayWindowStore::open_next_boot(&state_path).expect("store");
        let lock_path = dir.path().join(".replay-state.json.lock");
        let held_lock = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .expect("open lock");
        held_lock.lock().expect("acquire exclusive OS lock");

        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id().expect("child pid");
        let (tx, rx) =
            tokio::sync::watch::channel(tokio::time::Instant::now() + Duration::from_millis(50));

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            run_child_under_lease_guard(
                child,
                async {
                    let _ = store.next_coordinate_async().await?;
                    Ok(())
                },
                rx,
            ),
        )
        .await
        .expect("hard stop must fire promptly even while V2 replay lock is contended")
        .expect_err("hard stop must abort child");
        assert!(
            err.to_string().contains("monotonic hard stop"),
            "unexpected error: {err:#}"
        );
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} must be killed and reaped while replay lock is contended"
        );
        drop(held_lock);
        drop(tx);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hard_stop_kills_child_even_while_renewal_lease_persist_is_stalled() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        let persister = LeasePersister::spawn(move |_snapshot: TaskLease| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .expect("lock release_rx")
                .recv_timeout(Duration::from_secs(5));
            Ok(())
        });

        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id().expect("child pid");
        let (tx, rx) =
            tokio::sync::watch::channel(tokio::time::Instant::now() + Duration::from_millis(60));

        // Enqueue a renewed snapshot so the background persister stalls in simulated fsync.
        persister.enqueue(lease());
        tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("persister entered stalled write");
        })
        .await
        .expect("join entered_rx");

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            run_child_under_lease_guard(child, std::future::pending::<Result<()>>(), rx),
        )
        .await
        .expect("hard stop must fire promptly on single-threaded runtime while fsync is stalled")
        .expect_err("hard stop must abort child");
        assert!(
            err.to_string().contains("monotonic hard stop"),
            "unexpected error: {err:#}"
        );
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} must be killed and reaped while lease-file write is stalled"
        );
        let _ = release_tx.send(());
        drop(persister);
        drop(tx);
    }
}
