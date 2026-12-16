//! Production `hawk.backup.publish` task execution.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use carrack_agent::{
    ExecutorPrivateKey, LeasePersister, LeaseRenewalMetadata, SignedHttpClient,
    attempt_lease_renewal_path, compute_monotonic_hard_stop, parse_server_time_header,
    publish_monotonic_hard_stop_extension, wait_for_monotonic_hard_stop,
};
use carrack_backup_contract::{
    ACCEPTED_PREDECESSOR_REPLICA_SCHEMA, AcceptedPredecessorReplica, BundleObjectSource,
    ContentObjectKind as ContractObjectKind, ProductionBundleManifestArtifact,
    PublishedContentObjectReceipt, PublishedReplicaIndexObjectReceipt, REPLICA_PUBLISH_TASK_KIND,
    RemoteContentObjectAuthority, ReplicaContentAuthorityArtifact, ReplicaContentPlanArtifact,
    ReplicaIndexObjectKind, ReplicaPublishCompilation, compile_incremental_replica_publish_result,
    compile_replica_content_authority, compile_replica_publish_result,
    decode_production_bundle_complete, decode_production_bundle_manifest,
    decode_replica_content_authority, decode_replica_content_plan, parse_replica_content_plan,
    replica_destination_kind, replica_index_remote_key, replica_index_root_shell,
};
use carrack_backup_index::{
    ContentObjectRef, LogicalIndex, LogicalIndexPolicy, MemberStorageLocation, ReplicaIndex,
    ReplicaIndexRequest, ReplicaLocationInput, StoredExtent, build_replica_index,
    decode_logical_index, decode_logical_index_root, decode_logical_manifest_list_page,
    decode_replica_index, decode_replica_index_root, decode_replica_manifest_list_page,
    read_logical_members,
};
use carrack_backup_pack::PhysicalPlan;
use carrack_backup_vfs::{
    VFS_MEMBER_SCHEMA, VfsArchive, VfsBuildRequest, VfsMember, VfsPolicy, build_archive_namespace,
    compile_vfs_evidence_pages,
};
use carrack_cloud_drive::{
    AdapterCapabilities, AdapterError, CloudDriveAdapter, CloudDriveDriverRegistry,
    ContentObjectKind as UploadObjectKind, FailureClass, UploadPlan, VerificationLevel, plan_parts,
};
use clap::Args;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::backup_driver::production_driver_registry;
use crate::backup_production_transfer::{
    mark_control_accepted, planned_verification_bytes, upload_file,
};
use crate::backup_transfer::{bounded, classify_transfer_error, now_ms};

const MAX_CLAIM_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_METADATA_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BUNDLE_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BUNDLE_COMPLETE_BYTES: u64 = 4 * 1024;
const MAX_PREDECESSOR_INDEX_OBJECT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CONTROL_SUBMISSION_ATTEMPTS: u32 = 8;
const VFS_EVIDENCE_SUBMISSION_CONCURRENCY: usize = 4;
const SOURCE_AUTHORITY_HASH_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const BUNDLE_TRANSFER_DRILL_STATE_SCHEMA: &str = "carrack-backup-bundle-transfer-drill-state/v2";

#[derive(Debug, Args)]
pub(crate) struct RunBackupPublishArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    /// Root containing one sealed directory named by content-plan digest.
    #[arg(long)]
    bundle_root: PathBuf,
    /// Absolute immutable snapshot root for zero-copy standalone objects.
    #[arg(long)]
    source_root: PathBuf,
    #[arg(long, default_value = "/var/lib/carrack-cloud-drive/production-agent")]
    state_root: PathBuf,
    #[arg(long, default_value_t = 600_000)]
    lease_duration_ms: u64,
    #[arg(long, default_value_t = 30)]
    poll_seconds: u64,
    #[arg(long, default_value_t = 4)]
    object_concurrency: usize,
    #[arg(long)]
    once: bool,
    /// Strict generic cloud-drive destination configuration.
    #[arg(long)]
    cloud_drive_config: PathBuf,
    /// Optional durable V2 replay-bitmap state file enabling clock-independent
    /// `(boot_epoch, seq)` authentication.
    #[arg(long, env = "CARRACK_REPLAY_STATE_FILE")]
    replay_state_file: Option<PathBuf>,
}

/// Inputs for a local real-data transfer drill that cannot submit authority.
pub(crate) struct BundleTransferDrillPublicationArguments {
    pub(crate) bundle_directory: PathBuf,
    pub(crate) source_root: PathBuf,
    pub(crate) state_root: PathBuf,
    pub(crate) object_concurrency: usize,
    pub(crate) cloud_drive_config: PathBuf,
}

/// Timings for the production publication stages reused by a transfer drill.
#[derive(Clone, Copy)]
pub(crate) struct PublicationStageMetrics {
    pub(crate) content_transfer_elapsed_ms: u64,
    pub(crate) replica_index_build_elapsed_ms: u64,
    pub(crate) index_transfer_elapsed_ms: u64,
    pub(crate) local_state_preexisted: bool,
}

/// Typed local publication evidence that remains outside control-plane authority.
pub(crate) struct BundleTransferDrillPublication {
    pub(crate) plan: ReplicaContentPlanArtifact,
    pub(crate) compilation: ReplicaPublishCompilation,
    pub(crate) content_authority: ReplicaContentAuthorityArtifact,
    pub(crate) logical_index: LogicalIndex,
    pub(crate) metrics: PublicationStageMetrics,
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
    archive_id: String,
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
    members: Vec<Value>,
    spec: Option<SpecEnvelope>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SpecEnvelope {
    spec_kind: String,
    spec_schema: u64,
    spec: Value,
    spec_sha256_hex: String,
}

struct JournalAcceptance {
    path: PathBuf,
    attempt_id: String,
}

struct ExecutedPublication {
    compilation: ReplicaPublishCompilation,
    content_authority: ReplicaContentAuthorityArtifact,
    replica: ReplicaIndex,
    vfs: VfsArchive,
    journals: Vec<JournalAcceptance>,
    metrics: PublicationStageMetrics,
}

struct LoadedPredecessor {
    logical: LogicalIndex,
    replica: ReplicaIndex,
    content: ReplicaContentAuthorityArtifact,
}

struct PublicationExecutionConfig {
    object_concurrency: usize,
    drivers: CloudDriveDriverRegistry,
}

struct PublicationExecutionBudget {
    backup_replica_plan_id: String,
    archive_id: String,
    task_id: String,
    task_attempt: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
}

#[derive(Serialize)]
struct BundleTransferDrillState<'a> {
    schema: &'static str,
    authoritative: bool,
    contract_digest: &'a str,
    endpoint_binding_digest: String,
    pool_binding_digest: String,
}

#[derive(Clone)]
struct IndexUploadObject {
    kind: ReplicaIndexObjectKind,
    plan_identity: String,
    stored_sha256: String,
    stored_bytes: u64,
    path: PathBuf,
}

pub(crate) async fn run(arguments: RunBackupPublishArguments) -> Result<()> {
    validate_arguments(&arguments)?;
    fs::create_dir_all(&arguments.state_root)?;
    validate_directory_root(&arguments.bundle_root, "production bundle")?;
    validate_directory_root(&arguments.source_root, "source snapshot")?;
    let signer = ExecutorPrivateKey::load(&arguments.private_key_file)?
        .signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let control = crate::build_signed_client(
        arguments.control_endpoint.clone(),
        signer,
        arguments.replay_state_file.as_deref(),
    )?;
    println!(
        "{}",
        json!({"event":"backup_publish_runner_ready","executor_id":arguments.executor_id})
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
                json!({"event":"backup_publish_cycle_failed","error":bounded(&error)})
            ),
            Ok(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(arguments.poll_seconds)).await;
    }
}

fn validate_arguments(arguments: &RunBackupPublishArguments) -> Result<()> {
    let loopback_http = arguments.control_endpoint.scheme() == "http"
        && arguments
            .control_endpoint
            .host_str()
            .is_some_and(|host| matches!(host, "127.0.0.1" | "::1" | "localhost"));
    if (arguments.control_endpoint.scheme() != "https" && !loopback_http)
        || arguments.executor_generation == 0
        || !(30_000..=600_000).contains(&arguments.lease_duration_ms)
        || arguments.poll_seconds == 0
        || !(1..=16).contains(&arguments.object_concurrency)
        || !arguments.bundle_root.is_absolute()
        || !arguments.source_root.is_absolute()
        || !arguments.state_root.is_absolute()
        || !arguments.cloud_drive_config.is_absolute()
    {
        bail!("backup publish runner arguments are invalid");
    }
    Ok(())
}

fn production_execution_config(
    arguments: &RunBackupPublishArguments,
) -> Result<PublicationExecutionConfig> {
    Ok(PublicationExecutionConfig {
        object_concurrency: arguments.object_concurrency,
        drivers: production_driver_registry(&arguments.cloud_drive_config)?,
    })
}

fn production_execution_budget(lease: &TaskLease) -> PublicationExecutionBudget {
    PublicationExecutionBudget {
        backup_replica_plan_id: lease.task.observation_id.clone(),
        archive_id: lease.archive_id.clone(),
        task_id: lease.task_id.clone(),
        task_attempt: lease.attempt,
        destination_bytes_limit: lease.task.destination_bytes_limit,
        network_bytes_limit: lease.task.network_bytes_limit,
    }
}

fn validate_bundle_transfer_drill_arguments(
    arguments: &BundleTransferDrillPublicationArguments,
) -> Result<()> {
    if !arguments.bundle_directory.is_absolute()
        || !arguments.source_root.is_absolute()
        || !arguments.state_root.is_absolute()
        || !arguments.cloud_drive_config.is_absolute()
        || !(1..=16).contains(&arguments.object_concurrency)
    {
        bail!("bundle transfer drill publication arguments are invalid");
    }
    validate_directory_root(&arguments.bundle_directory, "sealed bundle")?;
    validate_directory_root(&arguments.source_root, "source snapshot")
}

/// Executes the production transfer and index engine against one sealed bundle
/// without claiming a task or exposing a control-plane submission path.
pub(crate) async fn execute_bundle_transfer_drill(
    arguments: BundleTransferDrillPublicationArguments,
) -> Result<BundleTransferDrillPublication> {
    validate_bundle_transfer_drill_arguments(&arguments)?;
    let contract_body = read_regular_at_most(
        &arguments.bundle_directory.join("contract.json"),
        u64::try_from(carrack_backup_contract::MAXIMUM_REPLICA_CONTENT_PLAN_BYTES)?,
    )?;
    let plan = decode_replica_content_plan(&contract_body)?;
    ensure!(
        arguments
            .bundle_directory
            .file_name()
            .and_then(|name| name.to_str())
            == Some(plan.sha256.as_str()),
        "sealed bundle directory is not named by its exact contract digest"
    );
    ensure!(
        verification_level(&plan) == VerificationLevel::FullReadback,
        "real-data transfer drill requires full readback for every uploaded object"
    );
    let bundle_manifest = validate_bundle_contract(&arguments.bundle_directory, &plan)?;
    let predecessor =
        load_bundle_predecessor(&arguments.bundle_directory, &plan, &bundle_manifest)?;
    let object_paths = resolve_bundle_object_paths(
        &arguments.bundle_directory,
        &arguments.source_root,
        &bundle_manifest,
    )?;

    fs::create_dir_all(&arguments.state_root)?;
    validate_directory_root(&arguments.state_root, "bundle transfer drill state")?;
    let marker_path = arguments.state_root.join("NON_AUTHORITATIVE.json");
    let local_state_preexisted = marker_path.exists();
    if !local_state_preexisted {
        ensure!(
            fs::read_dir(&arguments.state_root)?.next().is_none(),
            "new bundle transfer drill state root is not empty"
        );
    }
    let drivers = production_driver_registry(&arguments.cloud_drive_config)?;
    let configured = drivers.resolve_for(
        &plan.plan.destination.adapter_kind,
        &plan.plan.destination.adapter_version,
        &plan.plan.destination.destination_id,
        &plan.plan.destination.destination_generation,
    )?;
    let marker = BundleTransferDrillState {
        schema: BUNDLE_TRANSFER_DRILL_STATE_SCHEMA,
        authoritative: false,
        contract_digest: &plan.sha256,
        endpoint_binding_digest: configured.endpoint().digest()?,
        pool_binding_digest: configured.endpoint().pool_binding_sha256.clone(),
    };
    persist_exact(&marker_path, &serde_json::to_vec(&marker)?)?;
    let attempt_root = arguments.state_root.join("publication");
    fs::create_dir_all(&attempt_root)?;

    let destination_bytes_limit = plan
        .plan
        .total_stored_bytes
        .checked_add(plan.plan.replica_index_reservation_bytes)
        .context("bundle transfer drill destination budget overflow")?;
    let network_bytes_limit = destination_bytes_limit
        .checked_mul(2)
        .context("bundle transfer drill network budget overflow")?;
    let config = PublicationExecutionConfig {
        object_concurrency: arguments.object_concurrency,
        drivers,
    };
    let budget = PublicationExecutionBudget {
        backup_replica_plan_id: format!("brplan_bundle_drill_{}", &plan.sha256[..24]),
        archive_id: plan.plan.backup_set.backup_set_id.clone(),
        task_id: format!("bundle-drill-{}", &plan.sha256[..40]),
        task_attempt: 1,
        destination_bytes_limit,
        network_bytes_limit,
    };
    let execution = execute(
        &config,
        &budget,
        &plan,
        &object_paths,
        predecessor.as_ref(),
        &attempt_root,
        local_state_preexisted,
    )
    .await?;
    let logical_index = load_logical_index(&object_paths, &plan)?;
    Ok(BundleTransferDrillPublication {
        plan,
        compilation: execution.compilation,
        content_authority: execution.content_authority,
        logical_index,
        metrics: execution.metrics,
    })
}

/// Revalidates one sealed production bundle and every explicitly indexed
/// logical source member before Hawk reports source authority. Membership is
/// read from the portable logical index; no filesystem walk is permitted.
pub(crate) fn validate_source_authority_bundle(
    bundle_directory: &Path,
    source_root: &Path,
) -> Result<ReplicaContentPlanArtifact> {
    validate_directory_root(bundle_directory, "sealed production bundle")?;
    validate_directory_root(source_root, "source snapshot")?;
    let contract_body = read_regular_at_most(
        &bundle_directory.join("contract.json"),
        u64::try_from(carrack_backup_contract::MAXIMUM_REPLICA_CONTENT_PLAN_BYTES)?,
    )?;
    let plan = decode_replica_content_plan(&contract_body)?;
    ensure!(
        bundle_directory.file_name().and_then(|name| name.to_str()) == Some(plan.sha256.as_str()),
        "sealed production bundle is not named by its contract digest"
    );
    ensure!(
        verification_level(&plan) == VerificationLevel::FullReadback,
        "production source authority requires full remote readback"
    );
    let manifest = validate_bundle_contract(bundle_directory, &plan)?;
    load_bundle_predecessor(bundle_directory, &plan, &manifest)?;
    let object_paths = resolve_bundle_object_paths(bundle_directory, source_root, &manifest)?;
    ensure!(
        object_paths.len() == plan.plan.content_objects.len(),
        "sealed bundle object mapping is incomplete"
    );
    for (path, object) in object_paths.iter().zip(&plan.plan.content_objects) {
        verify_regular_sha256(path, object.stored_bytes, &object.stored_sha256)?;
    }
    let logical = load_logical_index(&object_paths, &plan)?;
    load_physical_plan(&object_paths, &plan)?;
    let members = read_logical_members(&logical)?;
    ensure!(
        u64::try_from(members.len())? == plan.plan.backup_set.member_count,
        "logical source member count drifted"
    );
    for member in members {
        let path = resolve_regular_child(
            source_root,
            &member.logical_path,
            member.bytes,
            "indexed snapshot member",
        )?;
        verify_regular_sha256(&path, member.bytes, &member.sha256)?;
    }
    Ok(plan)
}

fn verify_regular_sha256(path: &Path, expected_bytes: u64, expected_sha256: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect source authority object {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() == expected_bytes,
        "source authority object is not an exact regular file"
    );
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut observed = 0_u64;
    let mut buffer = vec![0_u8; SOURCE_AUTHORITY_HASH_BUFFER_BYTES];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        observed = observed
            .checked_add(u64::try_from(read)?)
            .context("source authority byte count overflow")?;
        ensure!(
            observed <= expected_bytes,
            "source authority object grew during validation"
        );
        hasher.update(&buffer[..read]);
    }
    ensure!(
        observed == expected_bytes && hex::encode(hasher.finalize()) == expected_sha256,
        "source authority object digest drifted"
    );
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PendingJournalAcceptance {
    path: PathBuf,
    attempt_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PendingBackupResult {
    task_id: String,
    attempt: u64,
    receipt_digest_hex: String,
    report_schema: String,
    report: Value,
    content_receipt_pages: usize,
    replica_root_sha256: String,
    journals: Vec<PendingJournalAcceptance>,
}

#[derive(Debug)]
enum ResultSubmissionOutcome {
    Accepted(String),
    TerminalRejected(StatusCode),
}

fn pending_result_path(state_root: &Path, lease: &TaskLease) -> PathBuf {
    state_root
        .join("attempts")
        .join(format!("{}-{}", lease.task_id, lease.attempt))
        .join("pending-result.json")
}

fn build_pending_result(
    lease: &TaskLease,
    execution: &ExecutedPublication,
) -> Result<PendingBackupResult> {
    let report: Value = serde_json::from_slice(&execution.compilation.result.body)?;
    Ok(PendingBackupResult {
        task_id: lease.task_id.clone(),
        attempt: lease.attempt,
        receipt_digest_hex: execution.compilation.result.sha256.clone(),
        report_schema: carrack_backup_contract::REPLICA_PUBLISH_RESULT_SCHEMA.to_owned(),
        report,
        content_receipt_pages: execution.compilation.content_receipt_pages.len(),
        replica_root_sha256: execution
            .compilation
            .result
            .result
            .replica_index_root_sha256
            .clone(),
        journals: execution
            .journals
            .iter()
            .map(|journal| PendingJournalAcceptance {
                path: journal.path.clone(),
                attempt_id: journal.attempt_id.clone(),
            })
            .collect(),
    })
}

fn finalize_pending_journals(
    lease: &TaskLease,
    journals: &[PendingJournalAcceptance],
    content_receipt_pages: usize,
    replica_root_sha256: &str,
    acceptance: &str,
) {
    for journal in journals {
        if let Err(error) = mark_control_accepted(&journal.path, &journal.attempt_id, acceptance) {
            eprintln!(
                "{}",
                json!({
                    "event":"backup_publish_local_acceptance_deferred",
                    "task_id":lease.task_id,
                    "attempt":lease.attempt,
                    "upload_attempt_id":journal.attempt_id,
                    "error":bounded(&error),
                })
            );
        }
    }
    println!(
        "{}",
        json!({
            "event":"backup_publish_task_succeeded",
            "task_id":lease.task_id,
            "attempt":lease.attempt,
            "content_receipt_pages":content_receipt_pages,
            "replica_root_sha256":replica_root_sha256,
        })
    );
}

async fn acquire_or_resume_lease(
    arguments: &RunBackupPublishArguments,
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
                let _ = write_replace_json(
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
    write_new_json(lease_path, &claimed.lease)?;
    Ok(Some(claimed))
}

#[expect(
    clippy::too_many_lines,
    reason = "keeps pending-result replay, lease resume, guarded execution, and terminal cleanup in one ordered flow"
)]
async fn run_once(
    arguments: &RunBackupPublishArguments,
    control: &SignedHttpClient,
) -> Result<bool> {
    let lease_path = arguments.state_root.join("active-production-lease.json");
    if lease_path.exists() {
        let persisted: TaskLease = read_json(&lease_path)?;
        let pending_path = pending_result_path(&arguments.state_root, &persisted);
        if pending_path.exists() {
            let pending: PendingBackupResult = read_json(&pending_path)?;
            ensure!(
                pending.task_id == persisted.task_id && pending.attempt == persisted.attempt,
                "pending backup result does not match persisted active lease"
            );
            let replay_renewal = match renew_lease_once(arguments, control, &persisted).await {
                Ok(ResumeRenewal::Renewed {
                    lease_expires_at_ms,
                    anchored_at,
                    server_now_ms,
                }) => compute_monotonic_hard_stop(
                    anchored_at,
                    server_now_ms,
                    now_ms()?,
                    lease_expires_at_ms,
                    persisted.task.deadline_ms,
                    arguments.lease_duration_ms,
                )
                .map(|window| {
                    let (tx, _rx) = tokio::sync::watch::channel(window.hard_stop);
                    (window.next_renewal_at, tx)
                }),
                Ok(ResumeRenewal::Rejected) | Err(_) => None,
            };
            let submit_outcome = if let Some((next_renewal_at, deadline_tx)) = replay_renewal {
                let mut renewal = std::pin::pin!(maintain_lease(
                    arguments,
                    control,
                    &persisted,
                    next_renewal_at,
                    deadline_tx,
                ));
                let mut renewal_active = true;
                submit_with_best_effort_renewal(
                    renewal.as_mut(),
                    &mut renewal_active,
                    |submission_deadline| {
                        send_task_result_once(
                            arguments,
                            control,
                            &persisted,
                            "succeeded",
                            Some(&pending.receipt_digest_hex),
                            &pending.report_schema,
                            pending.report.clone(),
                            submission_deadline,
                        )
                    },
                    submission_deadline_instant(persisted.task.deadline_ms),
                )
                .await?
            } else {
                let mut noop_renewal = std::pin::pin!(std::future::pending::<Result<()>>());
                let mut renewal_active = false;
                // F10: Always pass the original task deadline into the single
                // submission state machine so restart and live submission share
                // strictly one bounded exact-result replay grace window.
                submit_with_best_effort_renewal(
                    noop_renewal.as_mut(),
                    &mut renewal_active,
                    |submission_deadline| {
                        send_task_result_once(
                            arguments,
                            control,
                            &persisted,
                            "succeeded",
                            Some(&pending.receipt_digest_hex),
                            &pending.report_schema,
                            pending.report.clone(),
                            submission_deadline,
                        )
                    },
                    submission_deadline_instant(persisted.task.deadline_ms),
                )
                .await?
            };
            match submit_outcome {
                ResultSubmissionOutcome::Accepted(acceptance) => {
                    let _ = fs::remove_file(&pending_path);
                    remove_terminal_lease(&arguments.state_root, &lease_path, &persisted);
                    finalize_pending_journals(
                        &persisted,
                        &pending.journals,
                        pending.content_receipt_pages,
                        &pending.replica_root_sha256,
                        &acceptance,
                    );
                    return Ok(true);
                }
                ResultSubmissionOutcome::TerminalRejected(status) => {
                    eprintln!(
                        "{}",
                        json!({
                            "event":"backup_publish_pending_result_fenced",
                            "task_id":persisted.task_id,
                            "attempt":persisted.attempt,
                            "http_status":status.as_u16(),
                        })
                    );
                    let _ = fs::remove_file(&pending_path);
                    remove_terminal_lease(&arguments.state_root, &lease_path, &persisted);
                }
            }
        }
    }
    let Some(anchored) = acquire_or_resume_lease(arguments, control, &lease_path).await? else {
        return Ok(false);
    };
    let lease = anchored.lease;
    let effective_now_ms = anchored.server_now_ms.unwrap_or(now_ms()?);
    let plan = validate_lease(&lease, effective_now_ms)?;
    let bundle = arguments.bundle_root.join(&plan.sha256);
    let bundle_manifest = validate_bundle_contract(&bundle, &plan)?;
    let predecessor = load_bundle_predecessor(&bundle, &plan, &bundle_manifest)?;
    let object_paths =
        resolve_bundle_object_paths(&bundle, &arguments.source_root, &bundle_manifest)?;
    let attempt_root = arguments
        .state_root
        .join("attempts")
        .join(format!("{}-{}", lease.task_id, lease.attempt));
    fs::create_dir_all(&attempt_root)?;
    let execution_config = production_execution_config(arguments)?;
    let execution_budget = production_execution_budget(&lease);

    let pending_path = pending_result_path(&arguments.state_root, &lease);
    let initial_window = compute_monotonic_hard_stop(
        anchored.anchored_at,
        anchored.server_now_ms,
        now_ms()?,
        lease.lease_expires_at_ms,
        lease.task.deadline_ms,
        arguments.lease_duration_ms,
    )
    .context("backup publish lease monotonic hard stop reached before execution")?;
    ensure!(
        tokio::time::Instant::now() < initial_window.hard_stop,
        "backup publish lease monotonic hard stop elapsed before execution started"
    );
    let (deadline_tx, deadline_rx) = tokio::sync::watch::channel(initial_window.hard_stop);
    let runtime = Duration::from_millis(
        lease
            .task
            .runtime_limit_ms
            .min(lease.task.deadline_ms.saturating_sub(effective_now_ms)),
    );
    let work = async {
        let result = tokio::time::timeout(runtime, async {
            let execution = execute(
                &execution_config,
                &execution_budget,
                &plan,
                &object_paths,
                predecessor.as_ref(),
                &attempt_root,
                false,
            )
            .await
            .map_err(|error| (true, error))?;
            submit_evidence(arguments, control, &lease, &execution)
                .await
                .map_err(|error| (true, error))?;
            Ok::<_, (bool, anyhow::Error)>(execution)
        })
        .await;
        result.map_err(|_| {
            (
                true,
                anyhow::Error::new(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded)),
            )
        })?
    };
    let mut renewal = std::pin::pin!(maintain_lease(
        arguments,
        control,
        &lease,
        initial_window.next_renewal_at,
        deadline_tx,
    ));
    let execution = match race_with_lease_guard(work, renewal.as_mut(), deadline_rx).await {
        Ok(execution) => execution,
        Err((should_report_failure, error)) => {
            return Err(report_execution_failure(
                arguments,
                control,
                &lease,
                &lease_path,
                should_report_failure,
                error,
            )
            .await);
        }
    };
    // End the execution timeout BEFORE persisting and submitting the completed
    // success result, while keeping the live renewal future running across
    // pending-result fsync AND bounded result submission retries!
    let pending = build_pending_result(&lease, &execution)?;
    let mut renewal_active = true;
    persist_pending_result_with_renewal(
        &pending_path,
        &pending,
        renewal.as_mut(),
        &mut renewal_active,
    )
    .await?;
    let acceptance = submit_completed_pending_result(
        &arguments.state_root,
        &pending_path,
        &lease_path,
        &lease,
        submit_with_best_effort_renewal(
            renewal.as_mut(),
            &mut renewal_active,
            |submission_deadline| {
                send_task_result_once(
                    arguments,
                    control,
                    &lease,
                    "succeeded",
                    Some(&pending.receipt_digest_hex),
                    &pending.report_schema,
                    pending.report.clone(),
                    submission_deadline,
                )
            },
            submission_deadline_instant(lease.task.deadline_ms),
        ),
    )
    .await?;
    finalize_local_success(&lease, &execution, &acceptance);
    Ok(true)
}

async fn persist_pending_result_with_renewal<R>(
    pending_path: &Path,
    pending: &PendingBackupResult,
    mut renewal: std::pin::Pin<&mut R>,
    renewal_active: &mut bool,
) -> Result<()>
where
    R: std::future::Future<Output = Result<()>>,
{
    let path = pending_path.to_path_buf();
    let cloned = pending.clone();
    let mut write_fut = std::pin::pin!(tokio::task::spawn_blocking(move || {
        write_replace_json(&path, &cloned)
    }));
    loop {
        if *renewal_active {
            tokio::select! {
                res = &mut write_fut => {
                    return res.context("pending-result persist task panicked")?;
                }
                _ = renewal.as_mut() => {
                    *renewal_active = false;
                }
            }
        } else {
            return write_fut
                .await
                .context("pending-result persist task panicked")?;
        }
    }
}

enum SingleSubmissionOutcome {
    Accepted(String),
    TerminalRejected(StatusCode),
    TransientError(anyhow::Error),
    DeadlineExceeded(anyhow::Error),
    PermanentError(anyhow::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetryWaitDecision {
    Sleep(Duration),
    RetryBudgetExhausted,
    DeadlineReached,
}

fn submission_deadline_instant(task_deadline_ms: u64) -> tokio::time::Instant {
    let remaining_ms = now_ms().map_or(0, |now| task_deadline_ms.saturating_sub(now));
    tokio::time::Instant::now() + Duration::from_millis(remaining_ms)
}

fn bounded_retry_wait_until(
    attempts: u32,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> RetryWaitDecision {
    if attempts >= MAX_CONTROL_SUBMISSION_ATTEMPTS {
        return RetryWaitDecision::RetryBudgetExhausted;
    }
    if now >= deadline {
        return RetryWaitDecision::DeadlineReached;
    }
    let exponent = attempts.saturating_sub(1).min(3);
    let Some(delay_ms) = 200_u64
        .checked_mul(1_u64 << exponent)
        .map(|ms| ms.min(1_000))
    else {
        return RetryWaitDecision::DeadlineReached;
    };
    // G11: Never consume post-deadline replay grace early just because the
    // nominal backoff exceeds the remaining pre-deadline window; let the caller
    // keep lease renewal active until `deadline_sleep` actually expires.
    RetryWaitDecision::Sleep(Duration::from_millis(delay_ms))
}

/// Short bounded deadline for exact-result replay of already-persisted work
/// after lease renewal ends or task deadline elapses (R2-16).
const EXACT_RESULT_REPLAY_GRACE: Duration = Duration::from_secs(15);

async fn submit_with_best_effort_renewal<R, F, Fut>(
    renewal: std::pin::Pin<&mut R>,
    renewal_active: &mut bool,
    submit_once: F,
    submission_deadline: tokio::time::Instant,
) -> Result<ResultSubmissionOutcome>
where
    R: std::future::Future<Output = Result<()>>,
    F: FnMut(tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = SingleSubmissionOutcome>,
{
    submit_with_best_effort_renewal_and_grace(
        renewal,
        renewal_active,
        submit_once,
        submission_deadline,
        EXACT_RESULT_REPLAY_GRACE,
    )
    .await
}

#[expect(
    clippy::too_many_lines,
    reason = "cohesive submission retry state machine with single bounded exact-result replay grace transition"
)]
async fn submit_with_best_effort_renewal_and_grace<R, F, Fut>(
    mut renewal: std::pin::Pin<&mut R>,
    renewal_active: &mut bool,
    mut submit_once: F,
    submission_deadline: tokio::time::Instant,
    replay_grace: Duration,
) -> Result<ResultSubmissionOutcome>
where
    R: std::future::Future<Output = Result<()>>,
    F: FnMut(tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = SingleSubmissionOutcome>,
{
    let mut attempt: u32 = 0;
    let mut attempts_after_renewal_ended: u32 = 0;
    let mut grace_used = false;
    let mut effective_deadline = submission_deadline;
    loop {
        let now = tokio::time::Instant::now();
        if now >= effective_deadline {
            if !grace_used && !replay_grace.is_zero() {
                grace_used = true;
                *renewal_active = false;
                effective_deadline = now + replay_grace;
            } else {
                bail!("backup publish result submission deadline reached before send");
            }
        }
        attempt = attempt.saturating_add(1);
        let started_without_renewal = !*renewal_active;
        let outcome = {
            let mut fut = std::pin::pin!(submit_once(effective_deadline));
            let mut deadline_sleep = std::pin::pin!(tokio::time::sleep_until(effective_deadline));
            loop {
                if *renewal_active {
                    tokio::select! {
                        biased;
                        () = &mut deadline_sleep => {
                            break SingleSubmissionOutcome::DeadlineExceeded(anyhow::anyhow!(
                                "backup publish result submission exceeded task deadline"
                            ));
                        }
                        res = &mut fut => break res,
                        _ = renewal.as_mut() => {
                            *renewal_active = false;
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        () = &mut deadline_sleep => {
                            break SingleSubmissionOutcome::DeadlineExceeded(anyhow::anyhow!(
                                "backup publish result submission exceeded task deadline"
                            ));
                        }
                        res = &mut fut => break res,
                    }
                }
            }
        };
        match outcome {
            SingleSubmissionOutcome::Accepted(digest) => {
                return Ok(ResultSubmissionOutcome::Accepted(digest));
            }
            SingleSubmissionOutcome::TerminalRejected(status) => {
                return Ok(ResultSubmissionOutcome::TerminalRejected(status));
            }
            SingleSubmissionOutcome::DeadlineExceeded(error) => {
                // F11: Both outer deadline_sleep and inner send/body timeouts
                // route through this single replay-grace transition.
                if !grace_used && !replay_grace.is_zero() {
                    grace_used = true;
                    *renewal_active = false;
                    effective_deadline = tokio::time::Instant::now() + replay_grace;
                    continue;
                }
                return Err(error);
            }
            SingleSubmissionOutcome::PermanentError(error) => return Err(error),
            SingleSubmissionOutcome::TransientError(error) => {
                if grace_used {
                    return Err(error);
                }
                if !*renewal_active {
                    if started_without_renewal {
                        attempts_after_renewal_ended =
                            attempts_after_renewal_ended.saturating_add(1);
                    }
                    if attempts_after_renewal_ended >= 1 {
                        return Err(error);
                    }
                }
                let delay = match bounded_retry_wait_until(
                    attempt,
                    tokio::time::Instant::now(),
                    effective_deadline,
                ) {
                    RetryWaitDecision::Sleep(delay) => delay,
                    // F10: Exhausting MAX_CONTROL_SUBMISSION_ATTEMPTS while the
                    // task deadline is still in the future stops cleanly without
                    // dropping renewal or granting an extra grace attempt.
                    RetryWaitDecision::RetryBudgetExhausted => return Err(error),
                    RetryWaitDecision::DeadlineReached => {
                        if !grace_used && !replay_grace.is_zero() {
                            grace_used = true;
                            *renewal_active = false;
                            effective_deadline = tokio::time::Instant::now() + replay_grace;
                            continue;
                        }
                        return Err(error);
                    }
                };
                let mut sleep = std::pin::pin!(tokio::time::sleep(delay));
                let mut deadline_sleep =
                    std::pin::pin!(tokio::time::sleep_until(effective_deadline));
                let mut hit_deadline_sleeping = false;
                loop {
                    if *renewal_active {
                        tokio::select! {
                            biased;
                            () = &mut deadline_sleep => {
                                hit_deadline_sleeping = true;
                                break;
                            }
                            () = &mut sleep => break,
                            _ = renewal.as_mut() => {
                                *renewal_active = false;
                            }
                        }
                    } else {
                        tokio::select! {
                            biased;
                            () = &mut deadline_sleep => {
                                hit_deadline_sleeping = true;
                                break;
                            }
                            () = &mut sleep => break,
                        }
                    }
                }
                if hit_deadline_sleeping {
                    if !grace_used && !replay_grace.is_zero() {
                        grace_used = true;
                        *renewal_active = false;
                        effective_deadline = tokio::time::Instant::now() + replay_grace;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }
}

async fn submit_completed_pending_result<F>(
    state_root: &Path,
    pending_path: &Path,
    lease_path: &Path,
    lease: &TaskLease,
    submit: F,
) -> Result<String>
where
    F: std::future::Future<Output = Result<ResultSubmissionOutcome>>,
{
    match submit.await? {
        ResultSubmissionOutcome::Accepted(acceptance) => {
            let _ = fs::remove_file(pending_path);
            remove_terminal_lease(state_root, lease_path, lease);
            Ok(acceptance)
        }
        ResultSubmissionOutcome::TerminalRejected(status) => {
            eprintln!(
                "{}",
                json!({
                    "event":"backup_publish_pending_result_fenced",
                    "task_id":lease.task_id,
                    "attempt":lease.attempt,
                    "http_status":status.as_u16(),
                })
            );
            let _ = fs::remove_file(pending_path);
            remove_terminal_lease(state_root, lease_path, lease);
            bail!("control plane terminally rejected backup publish result with HTTP {status}")
        }
    }
}

async fn race_with_lease_guard<T, W, R>(
    work: W,
    mut renewal: std::pin::Pin<&mut R>,
    deadline_rx: tokio::sync::watch::Receiver<tokio::time::Instant>,
) -> std::result::Result<T, (bool, anyhow::Error)>
where
    W: std::future::Future<Output = std::result::Result<T, (bool, anyhow::Error)>>,
    R: std::future::Future<Output = Result<()>>,
{
    let hard_stop = wait_for_monotonic_hard_stop(deadline_rx);
    tokio::pin!(work);
    tokio::pin!(hard_stop);
    tokio::select! {
        biased;
        () = &mut hard_stop => {
            Err((
                false,
                anyhow::anyhow!("backup publish lease monotonic hard stop reached before renewal"),
            ))
        }
        result = &mut work => result,
        result = renewal.as_mut() => {
            let error = result
                .err()
                .unwrap_or_else(|| anyhow::anyhow!("backup publish lease renewal ended unexpectedly"));
            Err((false, error))
        }
    }
}

async fn report_execution_failure(
    arguments: &RunBackupPublishArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    lease_path: &Path,
    should_report_failure: bool,
    error: anyhow::Error,
) -> anyhow::Error {
    let class = production_failure_class(&error);
    if should_report_failure {
        match report_failure(arguments, control, lease, &class, &error).await {
            Ok(()) => remove_terminal_lease(&arguments.state_root, lease_path, lease),
            Err(report_error) => eprintln!(
                "{}",
                json!({
                    "event":"backup_publish_failure_report_deferred",
                    "task_id":lease.task_id,
                    "attempt":lease.attempt,
                    "failure_class":class,
                    "error":bounded(&report_error),
                })
            ),
        }
    }
    error
}

fn remove_terminal_lease(state_root: &Path, lease_path: &Path, lease: &TaskLease) {
    let _ = fs::remove_file(attempt_lease_renewal_path(
        state_root,
        &lease.task_id,
        lease.attempt,
    ));
    if let Err(error) = fs::remove_file(lease_path) {
        let error = anyhow::Error::from(error);
        eprintln!(
            "{}",
            json!({
                "event":"backup_publish_terminal_lease_cleanup_failed",
                "task_id":lease.task_id,
                "attempt":lease.attempt,
                "error":bounded(&error),
            })
        );
    }
}

fn finalize_local_success(lease: &TaskLease, execution: &ExecutedPublication, acceptance: &str) {
    for journal in &execution.journals {
        if let Err(error) = mark_control_accepted(&journal.path, &journal.attempt_id, acceptance) {
            eprintln!(
                "{}",
                json!({
                    "event":"backup_publish_local_acceptance_deferred",
                    "task_id":lease.task_id,
                    "attempt":lease.attempt,
                    "upload_attempt_id":journal.attempt_id,
                    "error":bounded(&error),
                })
            );
        }
    }
    println!(
        "{}",
        json!({
            "event":"backup_publish_task_succeeded",
            "task_id":lease.task_id,
            "attempt":lease.attempt,
            "content_receipt_pages":execution.compilation.content_receipt_pages.len(),
            "replica_root_sha256":execution.compilation.result.result.replica_index_root_sha256,
        })
    );
}

async fn claim(
    arguments: &RunBackupPublishArguments,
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
        bail!("control plane rejected backup publish claim with HTTP {status}");
    }
    if bytes.len() > MAX_CLAIM_RESPONSE_BYTES {
        bail!("backup publish claim response exceeds the bounded plan limit");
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

fn validate_lease(lease: &TaskLease, now: u64) -> Result<ReplicaContentPlanArtifact> {
    let envelope = lease
        .task
        .spec
        .as_ref()
        .context("backup publish lease omitted its content plan")?;
    let spec_body = serde_json::to_vec(&envelope.spec)?;
    let plan = parse_replica_content_plan(&spec_body)?;
    let minimum_destination = plan
        .plan
        .total_stored_bytes
        .checked_add(plan.plan.replica_index_reservation_bytes)
        .context("production destination budget overflow")?;
    let minimum_network = minimum_destination
        .checked_mul(2)
        .context("production network budget overflow")?;
    if lease.task.task_kind != REPLICA_PUBLISH_TASK_KIND
        || lease.task.task_schema != 1
        || envelope.spec_kind != REPLICA_PUBLISH_TASK_KIND
        || envelope.spec_schema != 1
        || envelope.spec_sha256_hex != plan.sha256
        || lease.lease_expires_at_ms <= now
        || lease.task.deadline_ms <= now
        || lease.task.source != plan.plan.backup_set.backup_set_id
        || lease.task.dataset != plan.plan.destination.destination_id
        || lease.task.source_region != plan.plan.destination.destination_generation
        || lease.task.member_set_root_hex != plan.plan.content_manifest_root
        || lease.task.member_count != plan.plan.content_object_count
        || lease.task.source_bytes != plan.plan.total_stored_bytes
        || lease.task.destination_bytes_limit < minimum_destination
        || lease.task.network_bytes_limit < minimum_network
        || lease.task.runtime_limit_ms == 0
        || !lease.task.members.is_empty()
    {
        bail!("backup publish lease is not the exact accepted production plan");
    }
    Ok(plan)
}

fn validate_bundle_contract(
    bundle: &Path,
    plan: &ReplicaContentPlanArtifact,
) -> Result<ProductionBundleManifestArtifact> {
    let metadata = fs::symlink_metadata(bundle)
        .with_context(|| format!("inspect production bundle {}", bundle.display()))?;
    ensure!(
        metadata.file_type().is_dir() && !metadata.file_type().is_symlink(),
        "production bundle must be a real directory"
    );
    let contract = read_regular_bounded(
        &bundle.join("contract.json"),
        u64::try_from(plan.body.len()).context("contract byte length")?,
    )?;
    ensure!(
        contract == plan.body,
        "production bundle contract bytes drifted"
    );
    let manifest_body =
        read_regular_at_most(&bundle.join("bundle.json"), MAX_BUNDLE_MANIFEST_BYTES)?;
    let manifest = decode_production_bundle_manifest(plan, &manifest_body)
        .context("decode exact production bundle manifest")?;
    let complete_body =
        read_regular_at_most(&bundle.join("COMPLETE.json"), MAX_BUNDLE_COMPLETE_BYTES)?;
    decode_production_bundle_complete(plan, &manifest, &complete_body)
        .context("validate production bundle completion marker")?;
    Ok(manifest)
}

fn load_bundle_predecessor(
    bundle: &Path,
    plan: &ReplicaContentPlanArtifact,
    manifest: &ProductionBundleManifestArtifact,
) -> Result<Option<LoadedPredecessor>> {
    let Some((accepted, bundled)) = plan
        .plan
        .predecessor
        .as_ref()
        .zip(manifest.manifest.predecessor.as_ref())
    else {
        ensure!(
            plan.plan.predecessor.is_none() && manifest.manifest.predecessor.is_none(),
            "bundle predecessor evidence coverage drifted"
        );
        return Ok(None);
    };
    let predecessor_root = bundle.join("predecessor");
    validate_directory_root(&predecessor_root, "bundle predecessor")?;
    let content_body = read_regular_bounded(
        &predecessor_root.join("content-authority.json"),
        bundled.content_authority_bytes,
    )?;
    ensure!(
        sha256(&content_body) == bundled.content_authority_sha256,
        "bundle predecessor content authority digest drifted"
    );
    let content = decode_replica_content_authority(accepted, &content_body)
        .context("decode bundle predecessor content authority")?;
    let logical = load_predecessor_logical_index(&predecessor_root.join("logical"))?;
    let replica = load_predecessor_replica_index(&predecessor_root.join("replica"))?;
    ensure!(
        logical.root_sha256 == bundled.logical_root_sha256
            && logical.root_sha256 == accepted.logical_root_sha256
            && replica.root_sha256 == bundled.replica_root_sha256
            && replica.root_sha256 == accepted.replica_root_sha256
            && replica.root.logical_root_sha256 == logical.root_sha256
            && replica.root.remote_identity_root == accepted.remote_identity_root
            && replica.root.member_count == accepted.member_count
            && replica.root.total_logical_bytes == accepted.total_logical_bytes
            && replica.root.content_object_count == accepted.content_object_count
            && replica.root.total_stored_bytes == accepted.total_stored_bytes,
        "bundle predecessor indexes disagree with accepted authority"
    );
    Ok(Some(LoadedPredecessor {
        logical,
        replica,
        content,
    }))
}

fn load_predecessor_logical_index(directory: &Path) -> Result<LogicalIndex> {
    validate_directory_root(directory, "bundle predecessor logical index")?;
    let root_body = read_regular_at_most(
        &directory.join("root.json"),
        MAX_PREDECESSOR_INDEX_OBJECT_BYTES,
    )?;
    let root = decode_logical_index_root(root_body.clone())?;
    let page_bodies = root
        .root
        .pages
        .iter()
        .map(|descriptor| {
            read_regular_at_most(
                &directory
                    .join("pages")
                    .join(format!("{}.json", descriptor.page_sha256)),
                MAX_PREDECESSOR_INDEX_OBJECT_BYTES,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let pages = page_bodies
        .iter()
        .cloned()
        .map(|body| decode_logical_manifest_list_page(&root, body))
        .collect::<Result<Vec<_>, _>>()?;
    let mut shard_paths = BTreeMap::new();
    for descriptor in pages.iter().flat_map(|page| &page.page.shards) {
        shard_paths
            .entry(descriptor.stored_sha256.clone())
            .or_insert_with(|| {
                directory
                    .join("shards")
                    .join(format!("{}.jsonl.zst", descriptor.stored_sha256))
            });
    }
    let shard_bodies = shard_paths
        .values()
        .map(|path| read_regular_at_most(path, MAX_PREDECESSOR_INDEX_OBJECT_BYTES))
        .collect::<Result<Vec<_>>>()?;
    decode_logical_index(root_body, page_bodies, shard_bodies).map_err(Into::into)
}

fn load_predecessor_replica_index(directory: &Path) -> Result<ReplicaIndex> {
    validate_directory_root(directory, "bundle predecessor replica index")?;
    let root_body = read_regular_at_most(
        &directory.join("root.json"),
        MAX_PREDECESSOR_INDEX_OBJECT_BYTES,
    )?;
    let root = decode_replica_index_root(root_body.clone())?;
    let page_bodies = root
        .root
        .pages
        .iter()
        .map(|descriptor| {
            read_regular_at_most(
                &directory
                    .join("pages")
                    .join(format!("{}.json", descriptor.page_sha256)),
                MAX_PREDECESSOR_INDEX_OBJECT_BYTES,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let pages = page_bodies
        .iter()
        .cloned()
        .map(|body| decode_replica_manifest_list_page(&root, body))
        .collect::<Result<Vec<_>, _>>()?;
    let mut shard_paths = BTreeMap::new();
    for descriptor in pages.iter().flat_map(|page| &page.page.shards) {
        shard_paths
            .entry(descriptor.stored_sha256.clone())
            .or_insert_with(|| {
                directory
                    .join("shards")
                    .join(format!("{}.jsonl.zst", descriptor.stored_sha256))
            });
    }
    let shard_bodies = shard_paths
        .values()
        .map(|path| read_regular_at_most(path, MAX_PREDECESSOR_INDEX_OBJECT_BYTES))
        .collect::<Result<Vec<_>>>()?;
    decode_replica_index(root_body, page_bodies, shard_bodies).map_err(Into::into)
}

async fn execute(
    config: &PublicationExecutionConfig,
    budget: &PublicationExecutionBudget,
    plan: &ReplicaContentPlanArtifact,
    object_paths: &[PathBuf],
    predecessor: Option<&LoadedPredecessor>,
    attempt_root: &Path,
    local_state_preexisted: bool,
) -> Result<ExecutedPublication> {
    let driver = config.drivers.resolve_for(
        &plan.plan.destination.adapter_kind,
        &plan.plan.destination.adapter_version,
        &plan.plan.destination.destination_id,
        &plan.plan.destination.destination_generation,
    )?;
    if let Some(endpoint) = &plan.plan.destination.transfer_endpoint {
        ensure!(
            driver.endpoint() == endpoint,
            "configured cloud-drive endpoint disagrees with accepted transfer authority"
        );
    }
    let capabilities = driver.capabilities()?;
    ensure!(
        capabilities.adapter_kind == plan.plan.destination.adapter_kind
            && capabilities.generation == plan.plan.destination.destination_generation
            && capabilities.digest()? == plan.plan.destination.capability_digest,
        "compiled cloud-drive capabilities disagree with the accepted destination generation"
    );
    let adapter = driver.open()?;
    ensure!(
        adapter.capabilities() == &capabilities,
        "opened cloud-drive adapter disagrees with its registered driver"
    );

    let content_started = Instant::now();
    let (content_receipts, mut journals) = upload_content_objects(
        adapter.as_ref(),
        &capabilities,
        config.object_concurrency,
        budget,
        plan,
        object_paths,
        attempt_root,
    )
    .await?;
    let content_transfer_elapsed_ms = elapsed_millis(content_started);
    let index_build_started = Instant::now();
    let logical = load_logical_index(object_paths, plan)?;
    let vfs = build_and_persist_vfs(plan, &logical, &budget.archive_id, attempt_root)?;
    let physical = load_physical_plan(object_paths, plan)?;
    let replica = build_replica(plan, &logical, &physical, &content_receipts, predecessor)?;
    let index_objects = persist_replica_index(attempt_root, &replica)?;
    validate_actual_budget(budget, plan, &index_objects, &capabilities)?;
    let replica_index_build_elapsed_ms = elapsed_millis(index_build_started);
    let index_transfer_started = Instant::now();
    let (index_receipts, index_journals) = upload_index_objects(
        adapter.as_ref(),
        &capabilities,
        config.object_concurrency,
        budget,
        plan,
        attempt_root,
        index_objects,
    )
    .await?;
    let index_transfer_elapsed_ms = elapsed_millis(index_transfer_started);
    journals.extend(index_journals);
    let compilation = compile_publication(
        plan,
        &replica,
        &content_receipts,
        &index_receipts,
        predecessor,
    )?;
    persist_exact(&attempt_root.join("result.json"), &compilation.result.body)?;
    let content_authority = persist_predecessor_state(
        &attempt_root.join("predecessor-state"),
        budget,
        plan,
        &logical,
        &replica,
        &compilation,
        &content_receipts,
        predecessor,
    )?;
    Ok(ExecutedPublication {
        compilation,
        content_authority,
        replica,
        vfs,
        journals,
        metrics: PublicationStageMetrics {
            content_transfer_elapsed_ms,
            replica_index_build_elapsed_ms,
            index_transfer_elapsed_ms,
            local_state_preexisted,
        },
    })
}

fn compile_publication(
    plan: &ReplicaContentPlanArtifact,
    replica: &ReplicaIndex,
    content_receipts: &[PublishedContentObjectReceipt],
    index_receipts: &[PublishedReplicaIndexObjectReceipt],
    predecessor: Option<&LoadedPredecessor>,
) -> Result<ReplicaPublishCompilation> {
    let pages = replica
        .pages
        .iter()
        .map(|page| page.page.clone())
        .collect::<Vec<_>>();
    if let Some(predecessor) = predecessor {
        let inherited = predecessor
            .content
            .authority
            .objects
            .iter()
            .map(RemoteContentObjectAuthority::content_object_ref)
            .collect::<Vec<_>>();
        return compile_incremental_replica_publish_result(
            plan,
            &replica.root,
            &pages,
            content_receipts,
            &inherited,
            index_receipts,
        )
        .map_err(Into::into);
    }
    compile_replica_publish_result(
        plan,
        &replica.root,
        &pages,
        content_receipts,
        index_receipts,
    )
    .map_err(Into::into)
}

async fn upload_content_objects(
    adapter: &dyn CloudDriveAdapter,
    capabilities: &AdapterCapabilities,
    concurrency: usize,
    budget: &PublicationExecutionBudget,
    contract: &ReplicaContentPlanArtifact,
    object_paths: &[PathBuf],
    attempt_root: &Path,
) -> Result<(Vec<PublishedContentObjectReceipt>, Vec<JournalAcceptance>)> {
    ensure!(
        object_paths.len() == contract.plan.content_objects.len(),
        "bundle source mapping does not cover the content plan"
    );
    let objects = contract
        .plan
        .content_objects
        .iter()
        .cloned()
        .zip(object_paths.iter().cloned())
        .enumerate()
        .collect::<Vec<_>>();
    let mut completed = stream::iter(objects)
        .map(|(sequence, (object, source_path))| async move {
            let sequence_u64 = u64::try_from(sequence).context("content object sequence")?;
            let upload_plan =
                content_upload_plan(budget, contract, capabilities, sequence_u64, &object)?;
            let object_root = attempt_root.join("content").join(format!("{sequence:010}"));
            let journal_path = object_root.join("upload.sqlite");
            let receipt = upload_file(
                adapter,
                upload_plan.clone(),
                source_path,
                &journal_path,
                &object_root,
            )
            .await?;
            Ok::<_, anyhow::Error>((
                sequence,
                PublishedContentObjectReceipt {
                    object_sequence: sequence_u64,
                    remote_object_id: receipt.remote_object_id,
                    provider_version: receipt.provider_version,
                    remote_identity_digest: receipt.remote_identity_digest,
                    object_bytes: receipt.object_bytes,
                    part_size_bytes: receipt.part_size_bytes,
                    parts_uploaded: receipt.parts_uploaded,
                    ordered_part_receipts_digest: receipt.ordered_part_receipts_digest,
                    verification: receipt.verification,
                },
                JournalAcceptance {
                    path: journal_path,
                    attempt_id: upload_plan.attempt_id,
                },
            ))
        })
        .buffer_unordered(concurrency)
        .try_collect::<Vec<_>>()
        .await?;
    completed.sort_by_key(|(sequence, _, _)| *sequence);
    let receipts = completed
        .iter()
        .map(|(_, receipt, _)| receipt.clone())
        .collect();
    let journals = completed
        .into_iter()
        .map(|(_, _, journal)| journal)
        .collect();
    Ok((receipts, journals))
}

fn content_upload_plan(
    budget: &PublicationExecutionBudget,
    contract: &ReplicaContentPlanArtifact,
    capabilities: &AdapterCapabilities,
    sequence: u64,
    object: &carrack_backup_contract::ContentObjectPlan,
) -> Result<UploadPlan> {
    let plan = UploadPlan {
        schema: carrack_cloud_drive::UPLOAD_PLAN_SCHEMA.to_owned(),
        attempt_id: upload_attempt_id(
            &budget.task_id,
            budget.task_attempt,
            &contract.sha256,
            &format!("content-{sequence}"),
        ),
        destination_id: contract.plan.destination.destination_id.clone(),
        destination_generation: contract.plan.destination.destination_generation.clone(),
        backup_set_id: contract.plan.backup_set.backup_set_id.clone(),
        content_object_id: format!("content-{sequence:010}"),
        object_kind: match object.kind {
            ContractObjectKind::Standalone => UploadObjectKind::Standalone,
            ContractObjectKind::Extent => UploadObjectKind::Extent,
            ContractObjectKind::Pack => UploadObjectKind::Pack,
            ContractObjectKind::LogicalManifest | ContractObjectKind::LogicalList => {
                UploadObjectKind::LogicalIndex
            }
            ContractObjectKind::LogicalRoot => UploadObjectKind::Root,
            ContractObjectKind::PhysicalPlan => UploadObjectKind::PhysicalPlan,
        },
        remote_key: object.remote_key(
            &contract.plan.destination.destination_id,
            &contract.plan.backup_set.backup_set_id,
        ),
        source_version: contract.sha256.clone(),
        bytes: object.stored_bytes,
        sha256: object.stored_sha256.clone(),
        part_bytes: capabilities.maximum_part_bytes,
        parts: plan_parts(object.stored_bytes, capabilities.maximum_part_bytes)?,
        verification: verification_level(contract),
    };
    capabilities.validate_for(&plan)?;
    Ok(plan)
}

fn load_logical_index(
    object_paths: &[PathBuf],
    contract: &ReplicaContentPlanArtifact,
) -> Result<LogicalIndex> {
    let mut root = None;
    let mut pages = Vec::new();
    let mut shards = Vec::new();
    for (sequence, object) in contract.plan.content_objects.iter().enumerate() {
        match object.kind {
            ContractObjectKind::LogicalRoot => {
                root = Some(read_metadata_object(object_paths, sequence, object)?);
            }
            ContractObjectKind::LogicalList => {
                pages.push(read_metadata_object(object_paths, sequence, object)?);
            }
            ContractObjectKind::LogicalManifest => {
                shards.push(read_metadata_object(object_paths, sequence, object)?);
            }
            _ => {}
        }
    }
    let logical =
        decode_logical_index(root.context("bundle omitted logical root")?, pages, shards)?;
    ensure!(
        logical.root_sha256 == contract.plan.backup_set.logical_index_root_sha256
            && logical.root.policy_digest == contract.plan.logical_index_policy_digest,
        "bundle logical index disagrees with the accepted plan"
    );
    Ok(logical)
}

fn build_and_persist_vfs(
    contract: &ReplicaContentPlanArtifact,
    logical: &LogicalIndex,
    archive_id: &str,
    attempt_root: &Path,
) -> Result<VfsArchive> {
    let members = read_logical_members(logical)?
        .into_iter()
        .map(|member| VfsMember {
            schema: VFS_MEMBER_SCHEMA.to_owned(),
            member_id: member.logical_member_id,
            logical_path: member.logical_path,
            plaintext_bytes: member.bytes,
            plaintext_sha256: member.sha256,
            metadata_root: None,
        })
        .collect();
    let archive = build_archive_namespace(&VfsBuildRequest {
        archive_id: archive_id.to_owned(),
        backup_set_id: contract.plan.backup_set.backup_set_id.clone(),
        generation_id: contract.sha256.clone(),
        logical_index_root_sha256: logical.root_sha256.clone(),
        source_membership_root_sha256: logical.root.source_membership_root.clone(),
        predecessor_root_sha256: None,
        members,
        policy: VfsPolicy::production_v1(),
    })?;
    ensure!(
        archive.root.root.logical_index_root_sha256
            == contract.plan.backup_set.logical_index_root_sha256
            && archive.root.root.source_membership_root_sha256
                == contract.plan.backup_set.source_membership_root
            && archive.root.root.file_count == contract.plan.backup_set.member_count
            && archive.root.root.total_logical_bytes
                == contract.plan.backup_set.total_logical_bytes,
        "portable VFS does not cover the exact accepted backup set"
    );

    let root = attempt_root.join("vfs");
    persist_exact(&root.join("root.json"), &archive.root.body)?;
    for artifact in &archive.directories {
        persist_exact(
            &root
                .join("directories")
                .join(format!("{}.json", artifact.sha256)),
            &artifact.body,
        )?;
    }
    for artifact in &archive.page_indexes {
        persist_exact(
            &root
                .join("page-indexes")
                .join(format!("{}.json", artifact.sha256)),
            &artifact.body,
        )?;
    }
    for artifact in &archive.entry_pages {
        persist_exact(
            &root
                .join("entry-pages")
                .join(format!("{}.json", artifact.sha256)),
            &artifact.body,
        )?;
    }
    Ok(archive)
}

fn load_physical_plan(
    object_paths: &[PathBuf],
    contract: &ReplicaContentPlanArtifact,
) -> Result<PhysicalPlan> {
    let (sequence, object) = contract
        .plan
        .content_objects
        .iter()
        .enumerate()
        .find(|(_, object)| object.kind == ContractObjectKind::PhysicalPlan)
        .context("bundle contract omitted physical plan")?;
    let body = read_metadata_object(object_paths, sequence, object)?;
    let plan: PhysicalPlan = serde_json::from_slice(&body)?;
    ensure!(
        serde_json::to_vec(&plan)? == body
            && plan.logical_root_sha256 == contract.plan.backup_set.logical_index_root_sha256
            && plan.policy_digest == contract.plan.physical_policy_digest,
        "bundle physical plan is non-canonical or disagrees with the contract"
    );
    Ok(plan)
}

struct VerifiedRemoteObjects {
    standalone: BTreeMap<(String, u64), ContentObjectRef>,
    packs: BTreeMap<String, ContentObjectRef>,
    extents: BTreeMap<String, ContentObjectRef>,
}

fn build_replica(
    contract: &ReplicaContentPlanArtifact,
    logical: &LogicalIndex,
    physical: &PhysicalPlan,
    receipts: &[PublishedContentObjectReceipt],
    predecessor: Option<&LoadedPredecessor>,
) -> Result<ReplicaIndex> {
    let remote = verified_remote_objects(contract, receipts)?;
    let locations = replica_locations(physical, &remote)?;
    build_replica_index(
        logical,
        &ReplicaIndexRequest {
            replica_id: contract.plan.destination.destination_id.clone(),
            destination_kind: replica_destination_kind(&contract.plan),
            destination_generation: contract.plan.destination.destination_generation.clone(),
            physical_plan_revision: contract.plan.physical_planner_revision.clone(),
            packer_revision: contract.plan.packer_revision.clone(),
            new_locations: locations,
            policy: LogicalIndexPolicy::production_v1(),
        },
        predecessor.map(|predecessor| (&predecessor.replica, &predecessor.logical)),
    )
    .map_err(Into::into)
}

fn verified_remote_objects(
    contract: &ReplicaContentPlanArtifact,
    receipts: &[PublishedContentObjectReceipt],
) -> Result<VerifiedRemoteObjects> {
    let mut standalone = BTreeMap::new();
    let mut packs = BTreeMap::new();
    let mut extents = BTreeMap::new();
    for (sequence, object) in contract.plan.content_objects.iter().enumerate() {
        let receipt = receipts
            .get(sequence)
            .context("content receipt sequence is incomplete")?;
        let remote = ContentObjectRef {
            stored_sha256: object.stored_sha256.clone(),
            stored_bytes: object.stored_bytes,
            remote_identity_digest: receipt.remote_identity_digest.clone(),
        };
        match object.kind {
            ContractObjectKind::Standalone => {
                ensure!(
                    standalone
                        .insert((object.stored_sha256.clone(), object.stored_bytes), remote)
                        .is_none(),
                    "duplicate standalone content authority"
                );
            }
            ContractObjectKind::Pack => {
                ensure!(
                    packs.insert(object.plan_identity.clone(), remote).is_none(),
                    "duplicate pack content authority"
                );
            }
            ContractObjectKind::Extent => {
                ensure!(
                    extents
                        .insert(object.plan_identity.clone(), remote)
                        .is_none(),
                    "duplicate extent content authority"
                );
            }
            _ => {}
        }
    }
    Ok(VerifiedRemoteObjects {
        standalone,
        packs,
        extents,
    })
}

fn replica_locations(
    physical: &PhysicalPlan,
    remote: &VerifiedRemoteObjects,
) -> Result<Vec<ReplicaLocationInput>> {
    let mut locations = Vec::new();
    locations.extend(
        physical
            .empty_members
            .iter()
            .map(|member| ReplicaLocationInput {
                logical_member_id: member.logical_member_id.clone(),
                storage: MemberStorageLocation::Empty,
            }),
    );
    for object in &physical.standalone_objects {
        let object_remote = remote
            .standalone
            .get(&(object.sha256.clone(), object.bytes))
            .context("physical standalone lacks verified remote identity")?;
        locations.push(ReplicaLocationInput {
            logical_member_id: object.logical_member_id.clone(),
            storage: MemberStorageLocation::Standalone {
                object: object_remote.clone(),
            },
        });
    }
    for pack in &physical.packs {
        let object_remote = remote
            .packs
            .get(&pack.pack_plan_digest)
            .context("physical pack lacks verified remote identity")?;
        locations.extend(pack.members.iter().map(|member| ReplicaLocationInput {
            logical_member_id: member.logical_member_id.clone(),
            storage: MemberStorageLocation::PackRange {
                object: object_remote.clone(),
                offset: member.offset,
                length: member.length,
            },
        }));
    }
    let mut by_member = BTreeMap::<String, Vec<_>>::new();
    for extent in &physical.extent_objects {
        by_member
            .entry(extent.logical_member_id.clone())
            .or_default()
            .push(extent);
    }
    for (member_id, mut member_extents) in by_member {
        member_extents.sort_by_key(|extent| extent.ordinal);
        let stored = member_extents
            .into_iter()
            .map(|extent| {
                let object_remote = remote
                    .extents
                    .get(&extent.extent_plan_digest)
                    .context("physical extent lacks verified remote identity")?;
                Ok(StoredExtent {
                    object: object_remote.clone(),
                    offset: 0,
                    length: extent.length,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        locations.push(ReplicaLocationInput {
            logical_member_id: member_id,
            storage: MemberStorageLocation::OrderedExtents { extents: stored },
        });
    }
    Ok(locations)
}

fn persist_replica_index(
    attempt_root: &Path,
    replica: &ReplicaIndex,
) -> Result<Vec<IndexUploadObject>> {
    let root = attempt_root.join("replica-index");
    let shards_root = root.join("shards");
    let pages_root = root.join("pages");
    fs::create_dir_all(&shards_root)?;
    fs::create_dir_all(&pages_root)?;
    let mut objects = Vec::new();
    for shard in &replica.shards {
        let path = shards_root.join(format!("{}.jsonl.zst", shard.descriptor.stored_sha256));
        persist_exact(&path, &shard.stored_body)?;
        objects.push(IndexUploadObject {
            kind: ReplicaIndexObjectKind::LocationManifest,
            plan_identity: shard.descriptor.stored_sha256.clone(),
            stored_sha256: shard.descriptor.stored_sha256.clone(),
            stored_bytes: shard.descriptor.stored_bytes,
            path,
        });
    }
    for page in &replica.pages {
        let path = pages_root.join(format!("{:010}.json", page.page.sequence));
        persist_exact(&path, &page.body)?;
        objects.push(IndexUploadObject {
            kind: ReplicaIndexObjectKind::LocationList,
            plan_identity: format!("page-{:010}", page.page.sequence),
            stored_sha256: page.descriptor.page_sha256.clone(),
            stored_bytes: page.descriptor.page_bytes,
            path,
        });
    }
    let root_path = root.join("root.json");
    persist_exact(&root_path, &replica.root_body)?;
    objects.push(IndexUploadObject {
        kind: ReplicaIndexObjectKind::ReplicaRoot,
        plan_identity: "replica-root".to_owned(),
        stored_sha256: replica.root_sha256.clone(),
        stored_bytes: u64::try_from(replica.root_body.len()).context("replica root bytes")?,
        path: root_path,
    });
    objects.sort_by(|left, right| {
        (left.kind, left.plan_identity.as_str()).cmp(&(right.kind, right.plan_identity.as_str()))
    });
    Ok(objects)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the local successor cache binds every accepted publication artifact explicitly"
)]
fn persist_predecessor_state(
    state_root: &Path,
    budget: &PublicationExecutionBudget,
    plan: &ReplicaContentPlanArtifact,
    logical: &LogicalIndex,
    replica: &ReplicaIndex,
    compilation: &ReplicaPublishCompilation,
    current_receipts: &[PublishedContentObjectReceipt],
    predecessor: Option<&LoadedPredecessor>,
) -> Result<ReplicaContentAuthorityArtifact> {
    let binding = AcceptedPredecessorReplica {
        schema: ACCEPTED_PREDECESSOR_REPLICA_SCHEMA.to_owned(),
        backup_replica_plan_id: budget.backup_replica_plan_id.clone(),
        backup_set_id: plan.plan.backup_set.backup_set_id.clone(),
        contract_digest: plan.sha256.clone(),
        publish_result_digest: compilation.result.sha256.clone(),
        logical_root_sha256: logical.root_sha256.clone(),
        replica_root_sha256: replica.root_sha256.clone(),
        destination_generation: plan.plan.destination.destination_generation.clone(),
        remote_identity_root: replica.root.remote_identity_root.clone(),
        member_count: replica.root.member_count,
        total_logical_bytes: replica.root.total_logical_bytes,
        content_object_count: replica.root.content_object_count,
        total_stored_bytes: replica.root.total_stored_bytes,
    };
    let mut objects = BTreeMap::<ContentObjectRef, RemoteContentObjectAuthority>::new();
    if let Some(predecessor) = predecessor {
        for object in &predecessor.content.authority.objects {
            insert_remote_content_authority(&mut objects, object)?;
        }
    }
    for (sequence, object) in plan.plan.content_objects.iter().enumerate() {
        if !matches!(
            object.kind,
            ContractObjectKind::Standalone | ContractObjectKind::Extent | ContractObjectKind::Pack
        ) {
            continue;
        }
        let receipt = current_receipts
            .get(sequence)
            .filter(|receipt| usize::try_from(receipt.object_sequence).ok() == Some(sequence))
            .context("current data receipt sequence is incomplete")?;
        let authority = RemoteContentObjectAuthority {
            stored_sha256: object.stored_sha256.clone(),
            stored_bytes: object.stored_bytes,
            remote_object_id: receipt.remote_object_id.clone(),
            provider_version: receipt.provider_version.clone(),
            remote_identity_digest: receipt.remote_identity_digest.clone(),
        };
        insert_remote_content_authority(&mut objects, &authority)?;
    }
    let authority = compile_replica_content_authority(&binding, objects.into_values().collect())?;
    persist_exact(
        &state_root.join("binding.json"),
        &serde_json::to_vec(&binding)?,
    )?;
    persist_exact(&state_root.join("content-authority.json"), &authority.body)?;
    persist_logical_predecessor_index(&state_root.join("logical"), logical)?;
    persist_replica_predecessor_index(&state_root.join("replica"), replica)?;
    Ok(authority)
}

fn insert_remote_content_authority(
    objects: &mut BTreeMap<ContentObjectRef, RemoteContentObjectAuthority>,
    object: &RemoteContentObjectAuthority,
) -> Result<()> {
    let key = object.content_object_ref();
    if let Some(existing) = objects.get(&key) {
        ensure!(
            existing == object,
            "one remote content identity has conflicting native authority"
        );
    } else {
        objects.insert(key, object.clone());
    }
    Ok(())
}

fn persist_logical_predecessor_index(directory: &Path, index: &LogicalIndex) -> Result<()> {
    persist_exact(&directory.join("root.json"), &index.root_body)?;
    for page in &index.pages {
        persist_exact(
            &directory
                .join("pages")
                .join(format!("{}.json", page.descriptor.page_sha256)),
            &page.body,
        )?;
    }
    for shard in &index.shards {
        persist_exact(
            &directory
                .join("shards")
                .join(format!("{}.jsonl.zst", shard.descriptor.stored_sha256)),
            &shard.stored_body,
        )?;
    }
    Ok(())
}

fn persist_replica_predecessor_index(directory: &Path, index: &ReplicaIndex) -> Result<()> {
    persist_exact(&directory.join("root.json"), &index.root_body)?;
    for page in &index.pages {
        persist_exact(
            &directory
                .join("pages")
                .join(format!("{}.json", page.descriptor.page_sha256)),
            &page.body,
        )?;
    }
    for shard in &index.shards {
        persist_exact(
            &directory
                .join("shards")
                .join(format!("{}.jsonl.zst", shard.descriptor.stored_sha256)),
            &shard.stored_body,
        )?;
    }
    Ok(())
}

fn validate_actual_budget(
    budget: &PublicationExecutionBudget,
    contract: &ReplicaContentPlanArtifact,
    index_objects: &[IndexUploadObject],
    capabilities: &AdapterCapabilities,
) -> Result<()> {
    let index_bytes = index_objects.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(object.stored_bytes)
            .context("replica-index byte reservation overflow")
    })?;
    let destination_bytes = contract
        .plan
        .total_stored_bytes
        .checked_add(index_bytes)
        .context("destination byte reservation overflow")?;
    let maximum_range = capabilities
        .maximum_exact_range_read_bytes
        .context("production verification lacks a proven exact Range bound")?;
    let level = verification_level(contract);
    let content_readback =
        contract
            .plan
            .content_objects
            .iter()
            .try_fold(0_u64, |total, object| {
                total
                    .checked_add(planned_verification_bytes(
                        level,
                        object.stored_bytes,
                        &object.stored_sha256,
                        maximum_range,
                    )?)
                    .context("content verification byte reservation overflow")
            })?;
    let index_readback = index_objects.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(planned_verification_bytes(
                level,
                object.stored_bytes,
                &object.stored_sha256,
                maximum_range,
            )?)
            .context("replica-index verification byte reservation overflow")
    })?;
    let network_bytes = destination_bytes
        .checked_add(content_readback)
        .and_then(|bytes| bytes.checked_add(index_readback))
        .context("network byte reservation overflow")?;
    ensure!(
        destination_bytes <= budget.destination_bytes_limit
            && network_bytes <= budget.network_bytes_limit,
        "actual content plus replica-index publication exceeds its frozen task budget"
    );
    Ok(())
}

async fn upload_index_objects(
    adapter: &dyn CloudDriveAdapter,
    capabilities: &AdapterCapabilities,
    concurrency: usize,
    budget: &PublicationExecutionBudget,
    contract: &ReplicaContentPlanArtifact,
    attempt_root: &Path,
    objects: Vec<IndexUploadObject>,
) -> Result<(
    Vec<PublishedReplicaIndexObjectReceipt>,
    Vec<JournalAcceptance>,
)> {
    let mut completed = stream::iter(objects)
        .map(|object| async move {
            let upload_plan = index_upload_plan(budget, contract, capabilities, &object)?;
            let evidence_root = attempt_root
                .join("replica-index-uploads")
                .join(format!("{:?}-{}", object.kind, object.plan_identity).to_lowercase());
            let journal_path = evidence_root.join("upload.sqlite");
            let receipt = upload_file(
                adapter,
                upload_plan.clone(),
                object.path,
                &journal_path,
                &evidence_root,
            )
            .await?;
            Ok::<_, anyhow::Error>((
                PublishedReplicaIndexObjectReceipt {
                    kind: object.kind,
                    plan_identity: object.plan_identity,
                    stored_sha256: object.stored_sha256,
                    stored_bytes: object.stored_bytes,
                    remote_object_id: receipt.remote_object_id,
                    provider_version: receipt.provider_version,
                    remote_identity_digest: receipt.remote_identity_digest,
                    part_size_bytes: receipt.part_size_bytes,
                    parts_uploaded: receipt.parts_uploaded,
                    ordered_part_receipts_digest: receipt.ordered_part_receipts_digest,
                    verification: receipt.verification,
                },
                JournalAcceptance {
                    path: journal_path,
                    attempt_id: upload_plan.attempt_id,
                },
            ))
        })
        .buffer_unordered(concurrency)
        .try_collect::<Vec<_>>()
        .await?;
    completed.sort_by(|(left, _), (right, _)| {
        (left.kind, left.plan_identity.as_str()).cmp(&(right.kind, right.plan_identity.as_str()))
    });
    let receipts = completed
        .iter()
        .map(|(receipt, _)| receipt.clone())
        .collect();
    let journals = completed.into_iter().map(|(_, journal)| journal).collect();
    Ok((receipts, journals))
}

fn index_upload_plan(
    budget: &PublicationExecutionBudget,
    contract: &ReplicaContentPlanArtifact,
    capabilities: &AdapterCapabilities,
    object: &IndexUploadObject,
) -> Result<UploadPlan> {
    let identity = format!("{:?}-{}", object.kind, object.plan_identity).to_lowercase();
    let plan = UploadPlan {
        schema: carrack_cloud_drive::UPLOAD_PLAN_SCHEMA.to_owned(),
        attempt_id: upload_attempt_id(
            &budget.task_id,
            budget.task_attempt,
            &contract.sha256,
            &identity,
        ),
        destination_id: contract.plan.destination.destination_id.clone(),
        destination_generation: contract.plan.destination.destination_generation.clone(),
        backup_set_id: contract.plan.backup_set.backup_set_id.clone(),
        content_object_id: format!("index-{}", sha256(identity.as_bytes())[..24].to_owned()),
        object_kind: if object.kind == ReplicaIndexObjectKind::ReplicaRoot {
            UploadObjectKind::Root
        } else {
            UploadObjectKind::ReplicaIndex
        },
        remote_key: replica_index_remote_key(
            object.kind,
            &object.stored_sha256,
            &contract.plan.destination.destination_id,
            &contract.plan.backup_set.backup_set_id,
        ),
        source_version: contract.sha256.clone(),
        bytes: object.stored_bytes,
        sha256: object.stored_sha256.clone(),
        part_bytes: capabilities.maximum_part_bytes,
        parts: plan_parts(object.stored_bytes, capabilities.maximum_part_bytes)?,
        verification: verification_level(contract),
    };
    capabilities.validate_for(&plan)?;
    Ok(plan)
}

async fn submit_evidence(
    arguments: &RunBackupPublishArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    execution: &ExecutedPublication,
) -> Result<()> {
    let vfs_path = format!(
        "/api/v1/executors/{}/tasks/{}:backup-vfs-evidence-page",
        arguments.executor_id, lease.task_id
    );
    stream::iter(compile_vfs_evidence_pages(&execution.vfs)?)
        .map(|page| {
            let vfs_path = vfs_path.as_str();
            async move {
                submit_json(
                    control,
                    vfs_path,
                    &json!({
                        "attempt":lease.attempt,
                        "lease_token":lease.lease_token,
                        "page":page.page,
                    }),
                    "VFS evidence page",
                    lease.task.deadline_ms,
                )
                .await
            }
        })
        .buffer_unordered(VFS_EVIDENCE_SUBMISSION_CONCURRENCY)
        .try_collect::<Vec<_>>()
        .await?;
    for page in &execution.compilation.content_receipt_pages {
        submit_json(
            control,
            &format!(
                "/api/v1/executors/{}/tasks/{}:backup-content-receipt-page",
                arguments.executor_id, lease.task_id
            ),
            &json!({
                "attempt":lease.attempt,
                "lease_token":lease.lease_token,
                "page":page.page,
            }),
            "content receipt page",
            lease.task.deadline_ms,
        )
        .await?;
    }
    for page in &execution.replica.pages {
        submit_json(
            control,
            &format!(
                "/api/v1/executors/{}/tasks/{}:backup-replica-index-page",
                arguments.executor_id, lease.task_id
            ),
            &json!({
                "attempt":lease.attempt,
                "lease_token":lease.lease_token,
                "page":page.page,
            }),
            "replica index page",
            lease.task.deadline_ms,
        )
        .await?;
    }
    for page in &execution.compilation.replica_index_receipt_pages {
        submit_json(
            control,
            &format!(
                "/api/v1/executors/{}/tasks/{}:backup-replica-index-receipt-page",
                arguments.executor_id, lease.task_id
            ),
            &json!({
                "attempt":lease.attempt,
                "lease_token":lease.lease_token,
                "page":page.page,
            }),
            "replica index receipt page",
            lease.task.deadline_ms,
        )
        .await?;
    }
    submit_json(
        control,
        &format!(
            "/api/v1/executors/{}/tasks/{}:backup-replica-root",
            arguments.executor_id, lease.task_id
        ),
        &json!({
            "attempt":lease.attempt,
            "lease_token":lease.lease_token,
            "root_shell":replica_index_root_shell(&execution.replica.root),
        }),
        "replica root",
        lease.task.deadline_ms,
    )
    .await
}

async fn submit_json(
    control: &SignedHttpClient,
    path: &str,
    body: &Value,
    name: &str,
    deadline_ms: u64,
) -> Result<()> {
    let body = serde_json::to_vec(body)?;
    let mut attempts = 0_u32;
    loop {
        attempts = attempts.saturating_add(1);
        let response = match control
            .send(Method::POST, path, Some("application/json"), body.clone())
            .await
        {
            Ok(response) => response,
            Err(error) => {
                let Some(delay) = control_submission_retry_delay(attempts, now_ms()?, deadline_ms)
                else {
                    return Err(error.into());
                };
                tokio::time::sleep(delay).await;
                continue;
            }
        };
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        if retryable_control_status(status)
            && let Some(delay) = control_submission_retry_delay(attempts, now_ms()?, deadline_ms)
        {
            tokio::time::sleep(delay).await;
            continue;
        }
        bail!("control plane rejected {name} with HTTP {status}");
    }
}

async fn report_failure(
    arguments: &RunBackupPublishArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    failure_class: &str,
    error: &anyhow::Error,
) -> Result<()> {
    report_task_result(
        arguments,
        control,
        lease,
        "failed",
        None,
        "carrack-backup-replica-publish-error/v1",
        json!({"failure_class":failure_class,"message":bounded(error)}),
    )
    .await
    .map(|_| ())
}

#[expect(
    clippy::too_many_arguments,
    reason = "single bounded submission attempt keeps transport, body read timeout, and status classification together"
)]
async fn send_task_result_once(
    arguments: &RunBackupPublishArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    outcome: &str,
    receipt_digest_hex: Option<&str>,
    report_schema: &str,
    report: Value,
    submission_deadline: tokio::time::Instant,
) -> SingleSubmissionOutcome {
    let path = format!(
        "/api/v1/executors/{}/tasks/{}:result",
        arguments.executor_id, lease.task_id
    );
    let body = match serde_json::to_vec(&json!({
        "attempt":lease.attempt,
        "lease_token":lease.lease_token,
        "outcome":outcome,
        "receipt_digest_hex":receipt_digest_hex,
        "report_schema":report_schema,
        "report":report,
    })) {
        Ok(bytes) => bytes,
        Err(error) => return SingleSubmissionOutcome::PermanentError(error.into()),
    };
    let response = match tokio::time::timeout_at(
        submission_deadline,
        control.send(Method::POST, &path, Some("application/json"), body),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => return SingleSubmissionOutcome::TransientError(error.into()),
        Err(_) => {
            return SingleSubmissionOutcome::DeadlineExceeded(anyhow::anyhow!(
                "backup publish result send exceeded task deadline"
            ));
        }
    };
    let status = response.status();
    let response_body = match tokio::time::timeout_at(submission_deadline, response.bytes()).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return SingleSubmissionOutcome::TransientError(error.into()),
        Err(_) => {
            return SingleSubmissionOutcome::DeadlineExceeded(anyhow::anyhow!(
                "backup publish result response body read exceeded task deadline"
            ));
        }
    };
    if status.is_success() {
        let value: Value = match serde_json::from_slice(&response_body) {
            Ok(parsed) => parsed,
            Err(error) => return SingleSubmissionOutcome::PermanentError(error.into()),
        };
        let Some(digest) = value
            .get("report_sha256_hex")
            .and_then(Value::as_str)
            .filter(|digest| valid_sha256(digest))
            .map(str::to_owned)
        else {
            return SingleSubmissionOutcome::PermanentError(anyhow::anyhow!(
                "backup publish acceptance omitted its digest"
            ));
        };
        return SingleSubmissionOutcome::Accepted(digest);
    }
    if matches!(status, StatusCode::CONFLICT | StatusCode::NOT_FOUND) {
        return SingleSubmissionOutcome::TerminalRejected(status);
    }
    if retryable_control_status(status) {
        return SingleSubmissionOutcome::TransientError(anyhow::anyhow!(
            "control plane temporarily rejected backup publish result with HTTP {status}"
        ));
    }
    SingleSubmissionOutcome::PermanentError(anyhow::anyhow!(
        "control plane rejected backup publish result with HTTP {status}"
    ))
}

async fn report_task_result_outcome(
    arguments: &RunBackupPublishArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    outcome: &str,
    receipt_digest_hex: Option<&str>,
    report_schema: &str,
    report: Value,
) -> Result<ResultSubmissionOutcome> {
    let mut noop_renewal = std::pin::pin!(std::future::pending::<Result<()>>());
    let mut renewal_active = false;
    let deadline = submission_deadline_instant(lease.task.deadline_ms);
    let mut attempt = 0_u32;
    loop {
        if tokio::time::Instant::now() >= deadline {
            bail!("backup publish result submission deadline reached");
        }
        attempt = attempt.saturating_add(1);
        match send_task_result_once(
            arguments,
            control,
            lease,
            outcome,
            receipt_digest_hex,
            report_schema,
            report.clone(),
            deadline,
        )
        .await
        {
            SingleSubmissionOutcome::Accepted(digest) => {
                return Ok(ResultSubmissionOutcome::Accepted(digest));
            }
            SingleSubmissionOutcome::TerminalRejected(status) => {
                return Ok(ResultSubmissionOutcome::TerminalRejected(status));
            }
            SingleSubmissionOutcome::DeadlineExceeded(error)
            | SingleSubmissionOutcome::PermanentError(error) => return Err(error),
            SingleSubmissionOutcome::TransientError(error) => {
                let RetryWaitDecision::Sleep(delay) =
                    bounded_retry_wait_until(attempt, tokio::time::Instant::now(), deadline)
                else {
                    return Err(error);
                };
                let _ = (&mut noop_renewal, &mut renewal_active);
                tokio::time::sleep(delay).await;
            }
        }
    }
}

async fn report_task_result(
    arguments: &RunBackupPublishArguments,
    control: &SignedHttpClient,
    lease: &TaskLease,
    outcome: &str,
    receipt_digest_hex: Option<&str>,
    report_schema: &str,
    report: Value,
) -> Result<String> {
    match report_task_result_outcome(
        arguments,
        control,
        lease,
        outcome,
        receipt_digest_hex,
        report_schema,
        report,
    )
    .await?
    {
        ResultSubmissionOutcome::Accepted(digest) => Ok(digest),
        ResultSubmissionOutcome::TerminalRejected(status) => {
            bail!("control plane rejected backup publish result with HTTP {status}");
        }
    }
}

fn retryable_control_status(status: StatusCode) -> bool {
    status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

fn control_submission_retry_delay(attempts: u32, now: u64, deadline: u64) -> Option<Duration> {
    if attempts >= MAX_CONTROL_SUBMISSION_ATTEMPTS {
        return None;
    }
    let exponent = attempts.saturating_sub(1).min(3);
    let delay_ms = 200_u64.checked_mul(1_u64 << exponent)?.min(1_000);
    (now.checked_add(delay_ms)? < deadline).then(|| Duration::from_millis(delay_ms))
}

async fn renew_lease_once(
    arguments: &RunBackupPublishArguments,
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
                "lease_duration_ms":arguments.lease_duration_ms,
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
        bail!("control plane rejected backup publish lease renewal");
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    let lease_expires_at_ms = value
        .get("lease_expires_at_ms")
        .and_then(Value::as_u64)
        .context("backup publish lease renewal omitted expiry")?;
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
    arguments: &RunBackupPublishArguments,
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
        write_replace_json(&persist_path, &snapshot)
    });
    let mut next_renewal_at = initial_next_renewal_at;
    loop {
        tokio::time::sleep_until(next_renewal_at).await;
        match renew_lease_once(arguments, control, lease).await? {
            ResumeRenewal::Rejected => {
                bail!("control plane rejected backup publish lease renewal");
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
                .context("backup publish lease monotonic hard stop reached after renewal")?;
                if !publish_monotonic_hard_stop_extension(&deadline_tx, next_window.hard_stop) {
                    bail!(
                        "backup publish lease monotonic hard stop already elapsed before renewal"
                    );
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

fn verification_level(contract: &ReplicaContentPlanArtifact) -> VerificationLevel {
    match contract.plan.verification.content_level {
        carrack_backup_contract::ObjectVerificationLevel::ProviderStat => {
            VerificationLevel::ProviderStat
        }
        carrack_backup_contract::ObjectVerificationLevel::DeterministicRanges => {
            VerificationLevel::DeterministicRanges
        }
        carrack_backup_contract::ObjectVerificationLevel::FullReadback => {
            VerificationLevel::FullReadback
        }
    }
}

fn production_failure_class(error: &anyhow::Error) -> String {
    match classify_transfer_error(error).as_str() {
        "local_source_changed" => "local_snapshot_changed".to_owned(),
        class => class.to_owned(),
    }
}

fn upload_attempt_id(
    task_id: &str,
    task_attempt: u64,
    contract_digest: &str,
    object_identity: &str,
) -> String {
    format!(
        "publish-{}",
        &sha256(
            format!("{task_id}\0{task_attempt}\0{contract_digest}\0{object_identity}").as_bytes()
        )[..40]
    )
}

fn read_metadata_object(
    object_paths: &[PathBuf],
    sequence: usize,
    object: &carrack_backup_contract::ContentObjectPlan,
) -> Result<Vec<u8>> {
    ensure!(
        object.stored_bytes <= MAX_METADATA_OBJECT_BYTES,
        "portable metadata object exceeds the agent memory bound"
    );
    let path = object_paths
        .get(sequence)
        .context("bundle source mapping omitted a metadata object")?;
    let body = read_regular_bounded(path, object.stored_bytes)?;
    ensure!(
        sha256(&body) == object.stored_sha256,
        "portable metadata object digest drifted"
    );
    Ok(body)
}

fn resolve_bundle_object_paths(
    bundle: &Path,
    source_root: &Path,
    manifest: &ProductionBundleManifestArtifact,
) -> Result<Vec<PathBuf>> {
    manifest
        .manifest
        .objects
        .iter()
        .map(|object| match &object.source {
            BundleObjectSource::BundleFile { relative_path } => resolve_regular_child(
                bundle,
                relative_path,
                object.stored_bytes,
                "sealed bundle object",
            ),
            BundleObjectSource::SnapshotFile { relative_path } => resolve_regular_child(
                source_root,
                relative_path,
                object.stored_bytes,
                "snapshot object",
            ),
        })
        .collect()
}

fn resolve_regular_child(
    root: &Path,
    relative_path: &str,
    exact_bytes: u64,
    description: &str,
) -> Result<PathBuf> {
    ensure!(
        !relative_path.is_empty()
            && !relative_path.starts_with('/')
            && !relative_path.ends_with('/')
            && !relative_path.contains('\\')
            && relative_path
                .split('/')
                .all(|segment| !segment.is_empty() && segment != "." && segment != ".."),
        "{description} path is not a safe relative path"
    );
    validate_directory_root(root, description)?;
    let segments = relative_path.split('/').collect::<Vec<_>>();
    let mut path = root.to_path_buf();
    for (index, segment) in segments.iter().enumerate() {
        path.push(segment);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect {description} {}", path.display()))?;
        if index + 1 == segments.len() {
            ensure!(
                metadata.file_type().is_file()
                    && !metadata.file_type().is_symlink()
                    && metadata.len() == exact_bytes,
                "{description} is not an exact regular non-symlink file"
            );
        } else {
            ensure!(
                metadata.file_type().is_dir() && !metadata.file_type().is_symlink(),
                "{description} path crosses a non-directory or symlink"
            );
        }
    }
    Ok(path)
}

fn validate_directory_root(path: &Path, description: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect {description} root {}", path.display()))?;
    ensure!(
        metadata.file_type().is_dir() && !metadata.file_type().is_symlink(),
        "{description} root must be a real directory"
    );
    Ok(())
}

fn read_regular_at_most(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect bounded bundle artifact {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() > 0
            && metadata.len() <= maximum_bytes,
        "bundle artifact is not a bounded regular non-symlink file"
    );
    read_regular_bounded(path, metadata.len())
}

fn read_regular_bounded(path: &Path, exact_bytes: u64) -> Result<Vec<u8>> {
    let path_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect immutable bundle object {}", path.display()))?;
    ensure!(
        path_metadata.file_type().is_file()
            && !path_metadata.file_type().is_symlink()
            && path_metadata.len() == exact_bytes,
        "immutable bundle object is not an exact regular file"
    );
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    ensure!(
        opened.dev() == path_metadata.dev()
            && opened.ino() == path_metadata.ino()
            && opened.len() == exact_bytes,
        "immutable bundle object changed while opening"
    );
    let capacity = usize::try_from(exact_bytes).context("bundle object byte length")?;
    let mut body = Vec::with_capacity(capacity);
    std::io::Read::by_ref(&mut file)
        .take(exact_bytes + 1)
        .read_to_end(&mut body)?;
    ensure!(
        body.len() == capacity && file.metadata()?.len() == exact_bytes,
        "immutable bundle object changed while reading"
    );
    Ok(body)
}

fn persist_exact(path: &Path, body: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(body)?;
            file.sync_all()?;
            File::open(path.parent().context("output has no parent")?)?.sync_all()?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure!(fs::read(path)? == body, "immutable local output conflicts");
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn write_replace_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("lease file has no parent")?;
    let temporary = parent.join(format!(
        ".active-production-lease-{}.partial",
        uuid::Uuid::new_v4().simple()
    ));
    write_new_json(&temporary, value)?;
    fs::rename(&temporary, path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_new_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn sha256(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_attempt_identity_is_stable_and_object_specific() {
        let first = upload_attempt_id("task-1", 1, &"a".repeat(64), "content-0");
        assert_eq!(
            first,
            upload_attempt_id("task-1", 1, &"a".repeat(64), "content-0")
        );
        assert_ne!(
            first,
            upload_attempt_id("task-1", 1, &"a".repeat(64), "content-1")
        );
        assert!(first.starts_with("publish-"));
    }

    #[test]
    fn control_submission_retry_is_short_bounded_and_only_for_transient_statuses() {
        assert!(retryable_control_status(StatusCode::REQUEST_TIMEOUT));
        assert!(retryable_control_status(StatusCode::SERVICE_UNAVAILABLE));
        assert!(retryable_control_status(StatusCode::TOO_MANY_REQUESTS));
        assert!(!retryable_control_status(StatusCode::CONFLICT));
        assert_eq!(
            control_submission_retry_delay(1, 1_000, 10_000),
            Some(Duration::from_millis(200))
        );
        assert_eq!(
            control_submission_retry_delay(4, 1_000, 10_000),
            Some(Duration::from_secs(1))
        );
        assert_eq!(control_submission_retry_delay(8, 1_000, 10_000), None);
        assert_eq!(control_submission_retry_delay(1, 9_900, 10_000), None);
    }

    #[test]
    fn production_failure_uses_the_control_plane_snapshot_class() {
        let error = anyhow::Error::new(AdapterError::Rejected(FailureClass::LocalSourceChanged));
        assert_eq!(production_failure_class(&error), "local_snapshot_changed");
    }

    #[test]
    fn bundle_drill_state_is_non_authoritative_and_root_bound() {
        let contract_digest = "a".repeat(64);
        let state = BundleTransferDrillState {
            schema: BUNDLE_TRANSFER_DRILL_STATE_SCHEMA,
            authoritative: false,
            contract_digest: &contract_digest,
            endpoint_binding_digest: "b".repeat(64),
            pool_binding_digest: "c".repeat(64),
        };
        let value = serde_json::to_value(state).expect("state JSON");
        assert_eq!(value["authoritative"], false);
        assert_eq!(value["contract_digest"], "a".repeat(64));
        assert_eq!(value["endpoint_binding_digest"], "b".repeat(64));
        assert_eq!(value["pool_binding_digest"], "c".repeat(64));
    }

    #[test]
    fn pending_result_round_trips_and_binds_exact_attempt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pending_path = dir
            .path()
            .join("attempts")
            .join("task_bp_1-3")
            .join("pending-result.json");
        fs::create_dir_all(pending_path.parent().expect("parent")).expect("mkdir");
        let pending = PendingBackupResult {
            task_id: "task_bp_1".to_owned(),
            attempt: 3,
            receipt_digest_hex: "a".repeat(64),
            report_schema: carrack_backup_contract::REPLICA_PUBLISH_RESULT_SCHEMA.to_owned(),
            report: json!({"ok": true}),
            content_receipt_pages: 2,
            replica_root_sha256: "b".repeat(64),
            journals: vec![PendingJournalAcceptance {
                path: dir.path().join("upload.sqlite"),
                attempt_id: "att-1".to_owned(),
            }],
        };
        write_replace_json(&pending_path, &pending).expect("persist pending result");
        let decoded: PendingBackupResult = read_json(&pending_path).expect("reload pending result");
        assert_eq!(decoded, pending);
    }

    #[tokio::test]
    async fn submission_timeout_after_pending_persist_preserves_pending_result_and_lease() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lease_path = dir.path().join("active-production-lease.json");
        let pending_path = dir.path().join("pending-result.json");
        let lease = TaskLease {
            task_id: "task_bp_timeout".to_owned(),
            attempt: 2,
            lease_token: "a".repeat(64),
            lease_expires_at_ms: 9_000_000,
            server_now_ms: Some(8_000_000),
            archive_id: "arch-1".to_owned(),
            task: LeasedTask {
                task_kind: carrack_backup_contract::REPLICA_PUBLISH_TASK_KIND.to_owned(),
                task_schema: 1,
                source: "s".to_owned(),
                dataset: "d".to_owned(),
                source_region: "r".to_owned(),
                observation_id: "o".to_owned(),
                member_set_root_hex: "b".repeat(64),
                member_count: 1,
                source_bytes: 100,
                destination_bytes_limit: 200,
                network_bytes_limit: 400,
                runtime_limit_ms: 60_000,
                deadline_ms: 10_000_000,
                members: vec![],
                spec: None,
            },
        };
        write_replace_json(&lease_path, &lease).expect("persist lease");
        write_replace_json(&pending_path, &json!({"ok": true})).expect("persist pending");

        let err = submit_completed_pending_result(
            dir.path(),
            &pending_path,
            &lease_path,
            &lease,
            async { Err(anyhow::anyhow!("result HTTP request timed out")) },
        )
        .await
        .expect_err("transient submission timeout must return Err without deleting state");
        assert!(err.to_string().contains("timed out"));
        assert!(
            pending_path.exists(),
            "pending-result.json must survive submission timeout"
        );
        assert!(
            lease_path.exists(),
            "active-production-lease.json must survive submission timeout"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end mock HTTP server test exercising concurrent renewal and final idempotent result replay"
    )]
    async fn renewal_continues_during_pending_result_retry_and_preserves_idempotent_replay_on_renew_409()
     {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let renew_ticks = Arc::new(AtomicUsize::new(0));
        let renew_ticks_clone = Arc::clone(&renew_ticks);
        let mut renewal = std::pin::pin!(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(15)).await;
                renew_ticks_clone.fetch_add(1, Ordering::SeqCst);
            }
            #[allow(unreachable_code)]
            Ok(())
        });
        let mut renewal_active = true;
        let submit_attempts = Arc::new(AtomicUsize::new(0));
        let submit_attempts_clone = Arc::clone(&submit_attempts);
        let deadline = tokio::time::Instant::now() + Duration::from_mins(1);
        let outcome = submit_with_best_effort_renewal(
            renewal.as_mut(),
            &mut renewal_active,
            |_| {
                let tries = Arc::clone(&submit_attempts_clone);
                async move {
                    let n = tries.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    if n == 1 {
                        return SingleSubmissionOutcome::TransientError(anyhow::anyhow!(
                            "transient 503 during result submit"
                        ));
                    }
                    SingleSubmissionOutcome::Accepted("acc-ok-1".to_owned())
                }
            },
            deadline,
        )
        .await
        .expect("bounded retry with live renewal must succeed");
        assert!(matches!(
            outcome,
            ResultSubmissionOutcome::Accepted(ref id) if id == "acc-ok-1"
        ));
        assert_eq!(submit_attempts.load(Ordering::SeqCst), 2);
        assert!(
            renew_ticks.load(Ordering::SeqCst) >= 2,
            "lease renewal must keep ticking across pending-result submission and retry backoff"
        );

        // F21: Permanent error MUST fail immediately on attempt 1 without retrying!
        let perm_attempts = Arc::new(AtomicUsize::new(0));
        let perm_attempts_clone = Arc::clone(&perm_attempts);
        let mut noop = std::pin::pin!(std::future::pending::<Result<()>>());
        let mut perm_active = true;
        let _ = submit_with_best_effort_renewal(
            noop.as_mut(),
            &mut perm_active,
            |_| {
                let tries = Arc::clone(&perm_attempts_clone);
                async move {
                    tries.fetch_add(1, Ordering::SeqCst);
                    SingleSubmissionOutcome::PermanentError(anyhow::anyhow!("HTTP 422 permanent"))
                }
            },
            deadline,
        )
        .await
        .expect_err("permanent error must not retry");
        assert_eq!(perm_attempts.load(Ordering::SeqCst), 1);

        // F21 + R3-6: Permanently stalled submission MUST abort once deadline + single
        // bounded replay grace elapse (never hanging for 5s).
        let short_deadline = tokio::time::Instant::now() + Duration::from_millis(25);
        let mut noop2 = std::pin::pin!(std::future::pending::<Result<()>>());
        let mut stalled_active = true;
        let stalled_attempts = Arc::new(AtomicUsize::new(0));
        let stalled_attempts_clone = Arc::clone(&stalled_attempts);
        let _ = submit_with_best_effort_renewal_and_grace(
            noop2.as_mut(),
            &mut stalled_active,
            |_| {
                let tries = Arc::clone(&stalled_attempts_clone);
                async move {
                    tries.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    SingleSubmissionOutcome::Accepted("never".to_owned())
                }
            },
            short_deadline,
            Duration::from_millis(25),
        )
        .await
        .expect_err("permanently stalled submission must abort after deadline plus single grace");
        assert_eq!(stalled_attempts.load(Ordering::SeqCst), 2);

        let mut rejecting_renewal = std::pin::pin!(async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            bail!("control plane rejected backup publish lease renewal")
        });
        let mut active2 = true;
        let outcome2 = submit_with_best_effort_renewal(
            rejecting_renewal.as_mut(),
            &mut active2,
            |_| async {
                tokio::time::sleep(Duration::from_millis(35)).await;
                SingleSubmissionOutcome::Accepted("acc-already-committed".to_owned())
            },
            deadline,
        )
        .await
        .expect(
            "renewal rejection must not abort idempotent replay of already-committed acceptance",
        );
        assert!(!active2);
        assert!(matches!(
            outcome2,
            ResultSubmissionOutcome::Accepted(ref id) if id == "acc-already-committed"
        ));

        // R2-16: After task.deadline_ms has already elapsed and renewal is inactive,
        // persisted exact-result replay MUST still send one bounded replay attempt!
        let expired_deadline = tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(5))
            .unwrap_or_else(tokio::time::Instant::now);
        let mut noop_expired = std::pin::pin!(std::future::pending::<Result<()>>());
        let mut expired_active = false;
        let outcome3 = submit_with_best_effort_renewal(
            noop_expired.as_mut(),
            &mut expired_active,
            |_| async { SingleSubmissionOutcome::Accepted("acc-after-deadline".to_owned()) },
            expired_deadline,
        )
        .await
        .expect("R2-16: exact-result replay must get one bounded attempt after task expiry");
        assert!(matches!(
            outcome3,
            ResultSubmissionOutcome::Accepted(ref id) if id == "acc-after-deadline"
        ));
    }

    #[tokio::test]
    async fn inflight_submission_hitting_deadline_transitions_once_into_bounded_replay_grace() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let inflight_deadline = tokio::time::Instant::now() + Duration::from_millis(25);
        let mut noop = std::pin::pin!(std::future::pending::<Result<()>>());
        let mut active = true;
        let tries = Arc::new(AtomicUsize::new(0));
        let tries_clone = Arc::clone(&tries);
        let outcome = submit_with_best_effort_renewal_and_grace(
            noop.as_mut(),
            &mut active,
            |_| {
                let c = Arc::clone(&tries_clone);
                async move {
                    if c.fetch_add(1, Ordering::SeqCst) == 0 {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        SingleSubmissionOutcome::Accepted("timed-out-first".to_owned())
                    } else {
                        SingleSubmissionOutcome::Accepted("acc-recovered-on-grace".to_owned())
                    }
                }
            },
            inflight_deadline,
            Duration::from_millis(200),
        )
        .await
        .expect("R3-6: in-flight deadline hit must trigger one bounded exact-result replay");
        assert_eq!(tries.load(Ordering::SeqCst), 2);
        assert!(!active);
        assert!(matches!(
            outcome,
            ResultSubmissionOutcome::Accepted(ref id) if id == "acc-recovered-on-grace"
        ));
    }

    #[tokio::test]
    async fn inner_deadline_exceeded_enters_grace_once_and_retry_exhaustion_does_not_grant_extra_grace()
     {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // F11: Inner send/body DeadlineExceeded MUST enter grace once and recover!
        let future_deadline = tokio::time::Instant::now() + Duration::from_mins(1);
        let mut noop = std::pin::pin!(std::future::pending::<Result<()>>());
        let mut active = true;
        let tries = Arc::new(AtomicUsize::new(0));
        let tries_clone = Arc::clone(&tries);
        let outcome = submit_with_best_effort_renewal_and_grace(
            noop.as_mut(),
            &mut active,
            |_| {
                let c = Arc::clone(&tries_clone);
                async move {
                    if c.fetch_add(1, Ordering::SeqCst) == 0 {
                        SingleSubmissionOutcome::DeadlineExceeded(anyhow::anyhow!(
                            "inner send timeout"
                        ))
                    } else {
                        SingleSubmissionOutcome::Accepted("acc-inner-timeout-grace".to_owned())
                    }
                }
            },
            future_deadline,
            Duration::from_millis(200),
        )
        .await
        .expect("F11: inner DeadlineExceeded must enter single replay grace");
        assert_eq!(tries.load(Ordering::SeqCst), 2);
        assert!(!active);
        assert!(matches!(
            outcome,
            ResultSubmissionOutcome::Accepted(ref id) if id == "acc-inner-timeout-grace"
        ));

        // F10: Reaching MAX_CONTROL_SUBMISSION_ATTEMPTS while deadline is still in
        // the future MUST return RetryBudgetExhausted without dropping renewal or
        // adding a 9th grace attempt!
        let now = tokio::time::Instant::now();
        assert_eq!(
            bounded_retry_wait_until(
                MAX_CONTROL_SUBMISSION_ATTEMPTS,
                now,
                now + Duration::from_mins(1)
            ),
            RetryWaitDecision::RetryBudgetExhausted
        );
        assert_eq!(
            bounded_retry_wait_until(1, now, now + Duration::from_millis(50)),
            RetryWaitDecision::Sleep(Duration::from_millis(200)),
            "G11: pre-deadline backoff crossing deadline must sleep until deadline expires"
        );
        assert_eq!(
            bounded_retry_wait_until(1, now, now),
            RetryWaitDecision::DeadlineReached
        );

        // F10: Restart path starting with an already-expired deadline gets strictly
        // ONE grace attempt (if it times out, fails cleanly without a second grace).
        let expired = tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(5))
            .unwrap_or_else(tokio::time::Instant::now);
        let mut noop2 = std::pin::pin!(std::future::pending::<Result<()>>());
        let mut active2 = false;
        let restart_tries = Arc::new(AtomicUsize::new(0));
        let restart_tries_clone = Arc::clone(&restart_tries);
        let _ = submit_with_best_effort_renewal_and_grace(
            noop2.as_mut(),
            &mut active2,
            |_| {
                let c = Arc::clone(&restart_tries_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    SingleSubmissionOutcome::Accepted("never".to_owned())
                }
            },
            expired,
            Duration::from_millis(25),
        )
        .await
        .expect_err("expired restart must get at most one grace attempt");
        assert_eq!(restart_tries.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn transient_error_near_deadline_keeps_renewal_active_until_deadline_before_grace() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_millis(80);
        let renewal_polled_past_halfway = Arc::new(AtomicBool::new(false));
        let renewal_flag = Arc::clone(&renewal_polled_past_halfway);
        let mut renewal = std::pin::pin!(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            renewal_flag.store(true, Ordering::SeqCst);
            std::future::pending::<Result<()>>().await
        });
        let mut renewal_active = true;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let second_attempt_at = Arc::new(std::sync::Mutex::new(None));
        let second_ref = Arc::clone(&second_attempt_at);

        let outcome = submit_with_best_effort_renewal_and_grace(
            renewal.as_mut(),
            &mut renewal_active,
            move |_attempt_deadline| {
                let n = calls_ref.fetch_add(1, Ordering::SeqCst) + 1;
                let second_ref = Arc::clone(&second_ref);
                async move {
                    if n == 1 {
                        // Immediate transient failure 80ms before deadline (< 200ms backoff).
                        SingleSubmissionOutcome::TransientError(anyhow::anyhow!(
                            "transient 503 shortly before deadline"
                        ))
                    } else {
                        *second_ref.lock().expect("lock") = Some(tokio::time::Instant::now());
                        SingleSubmissionOutcome::Accepted("b".repeat(64))
                    }
                }
            },
            deadline,
            Duration::from_millis(200),
        )
        .await
        .expect("post-deadline grace replay must fire after deadline expires");

        assert!(matches!(outcome, ResultSubmissionOutcome::Accepted(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(
            renewal_polled_past_halfway.load(Ordering::SeqCst),
            "G11: lease renewal must remain active until deadline actually expires"
        );
        let grace_started = second_attempt_at
            .lock()
            .expect("lock")
            .expect("second attempt timestamp");
        assert!(
            grace_started >= deadline,
            "G11: single replay grace must not be spent before task deadline expires"
        );
        assert!(
            !renewal_active,
            "renewal stops only once post-deadline grace begins"
        );
    }
}
