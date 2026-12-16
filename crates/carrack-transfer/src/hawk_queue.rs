//! Finite, crash-resumable R2-to-Hawk materialization queue.

use crate::materialize::{
    MaterializeObject, PerformanceSummary, analyze_events, diff_manifests, extend_manifest,
    load_manifest,
};
use crate::{DESTINATION_OBJECT_SET_SCHEMA, destination_object_set_root};
use anyhow::{Context as _, Result, ensure};
use chrono::Utc;
use fs2::FileExt as _;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const QUEUE_SCHEMA: &str = "carrack-hawk-materialization-queue/v1";
const EVENT_SCHEMA: &str = "carrack-hawk-materialization-queue-event/v1";

/// Declarative finite queue whose windows become eligible only after R2 acceptance.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HawkQueue {
    /// Stable schema discriminator.
    pub schema: String,
    /// Stable queue identity.
    pub queue_id: String,
    /// R2 bucket accessed through its native S3-compatible endpoint.
    pub bucket: String,
    /// Native R2 S3-compatible endpoint. When omitted, derive it from
    /// `CARRACK_R2_ACCOUNT_ID` at runtime.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Dataset prefix removed from local paths.
    pub strip_prefix: String,
    /// Final dataset-scoped local root.
    pub destination: PathBuf,
    /// Exact mounted filesystem that must own the destination before any write.
    pub destination_mount: HawkDestinationMount,
    /// Controller state root on the system disk.
    pub state_root: PathBuf,
    /// Evidence-backed materializer profile.
    pub transport_profile: String,
    /// Ordered non-authoritative phases applied to each not-yet-accepted delta.
    #[serde(default)]
    pub pre_materialization_phases: Vec<HawkQueuePhase>,
    /// Ordered cumulative windows.
    pub windows: Vec<HawkQueueWindow>,
}

/// Host filesystem identity required for a materialization destination.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HawkDestinationMount {
    /// Exact mountpoint that must contain the destination.
    pub mountpoint: PathBuf,
    /// Exact source reported by `findmnt`, such as an `OpenZFS` dataset name.
    pub source: String,
    /// Exact filesystem type reported by `findmnt`.
    pub filesystem: String,
}

/// One bounded optimization phase whose outputs require the later exact-tree gate.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HawkQueuePhase {
    /// Stable filesystem-safe phase identity.
    pub phase_id: String,
    /// Inclusive lower object-size bound; omitted means zero.
    #[serde(default)]
    pub minimum_size_bytes: u64,
    /// Exclusive upper object-size bound; omitted means unbounded.
    #[serde(default)]
    pub maximum_size_bytes_exclusive: Option<u64>,
    /// Require a frozen destination `ETag` before assigning an object to the phase.
    #[serde(default)]
    pub require_destination_etag: bool,
    /// Evidence-backed materializer profile for this size class.
    pub transport_profile: String,
}

/// One append-only R2 acceptance and its cumulative Hawk target.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HawkQueueWindow {
    /// Contiguous zero-based queue sequence.
    pub sequence: usize,
    /// S3-to-R2 finite run identity.
    pub source_run_id: String,
    /// R2-to-Hawk finite run identity.
    pub materialization_run_id: String,
    /// Accepted S3-to-R2 completion receipt.
    pub completion: PathBuf,
    /// Complete cumulative R2 inventory summary.
    pub r2_inventory_summary: PathBuf,
    /// Exact verified delta ledger.
    pub verified_ledger: PathBuf,
    /// Previously accepted cumulative Hawk manifest.
    pub previous_manifest: PathBuf,
    /// Current cumulative manifest, generated atomically when absent.
    pub manifest: PathBuf,
    /// Optional dated transport override for this finite incident-recovery run.
    pub transport_profile: Option<String>,
}

/// Current finite queue observation.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HawkQueueOutcome {
    /// Stable schema discriminator.
    pub schema: &'static str,
    /// Queue identity.
    pub queue_id: String,
    /// Queue state.
    pub state: &'static str,
    /// Next or last processed sequence.
    pub sequence: Option<usize>,
    /// Source window associated with the state.
    pub source_run_id: Option<String>,
    /// Independently verified cumulative Hawk objects.
    pub verified_objects: u64,
    /// Independently verified cumulative Hawk bytes.
    pub verified_bytes: u64,
    /// Typed evidence explaining why progress is currently blocked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocker: Option<HawkQueueBlocker>,
}

/// Machine-readable reason why a finite queue cannot currently advance.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HawkQueueBlocker {
    /// Stable reason code suitable for automation and alert grouping.
    pub code: &'static str,
    /// Time at which the controller observed the blocking condition.
    pub observed_at: String,
    /// Known provider or policy deadline; absent when no deadline exists.
    pub deadline_at: Option<String>,
    /// Exact local evidence path whose absence or state caused the blocker.
    pub evidence_path: PathBuf,
}

/// Read-only projection of the pool pinned for every finite queue window.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HawkQueuePlan {
    /// Stable schema discriminator.
    pub schema: &'static str,
    /// Queue identity.
    pub queue_id: String,
    /// Ordered finite direct-R2 windows.
    pub windows: Vec<HawkQueuePlanWindow>,
}

/// One finite window in a read-only Hawk queue plan.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HawkQueuePlanWindow {
    /// Contiguous queue sequence.
    pub sequence: usize,
    /// Materialization run identity.
    pub materialization_run_id: String,
    /// Non-authoritative size phases that run before the cumulative exact gate.
    pub pre_materialization_phases: Vec<HawkQueuePlanPhase>,
}

/// One read-only projection of a bounded pre-materialization phase.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HawkQueuePlanPhase {
    /// Stable phase identity.
    pub phase_id: String,
    /// Inclusive lower object-size bound.
    pub minimum_size_bytes: u64,
    /// Exclusive upper object-size bound.
    pub maximum_size_bytes_exclusive: Option<u64>,
    /// Whether the phase requires a frozen destination `ETag`.
    pub require_destination_etag: bool,
    /// Evidence-backed transport profile.
    pub transport_profile: String,
}

/// Non-authoritative performance evaluation written after correctness succeeds.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerformanceAssessment {
    /// Stable schema discriminator.
    pub schema: &'static str,
    /// Evidence-backed profile found in the immutable event stream.
    pub resolved_profile: String,
    /// `meets_expected_floor`, `needs_optimization_review`, or `insufficient_evidence`.
    pub status: &'static str,
    /// Complete post-warm-up windows used by the decision.
    pub windows: usize,
    /// Aggregate verified response throughput.
    pub aggregate_mib_per_second: f64,
    /// Workload-specific dated floor when one exists.
    pub expected_floor_mib_per_second: Option<f64>,
    /// Fraction of HTTP attempts that failed before eventual recovery.
    pub failed_attempt_fraction: f64,
}

#[derive(Debug, Deserialize)]
struct CompletionReceipt {
    schema: String,
    transfer_run_id: String,
    objects: u64,
    bytes: u64,
    object_set_schema: String,
    all_reservations_released: bool,
}

#[derive(Debug, Deserialize)]
struct R2InventorySummary {
    schema: String,
    bucket: String,
    prefix: String,
    pagination_complete: bool,
    object_count: u64,
    body_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MaterializerSummary {
    schema: String,
    run_id: String,
    objects: u64,
    bytes: u64,
    object_set_schema: String,
    object_set_sha256: String,
    exact_tree_verified: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QueueEvent<'a> {
    schema: &'static str,
    timestamp: String,
    queue_id: &'a str,
    state: &'a str,
    sequence: Option<usize>,
    source_run_id: Option<&'a str>,
    materialization_run_id: Option<&'a str>,
    detail: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocker: Option<&'a HawkQueueBlocker>,
}

/// Runs every currently eligible queue window and stops at the first missing receipt.
///
/// # Errors
///
/// Fails closed for queue drift, incomplete R2 evidence, a non-append transition,
/// materializer failure, or a final summary that does not match the frozen manifest.
pub fn run_queue(queue_path: &Path) -> Result<HawkQueueOutcome> {
    let queue: HawkQueue = read_json(queue_path)?;
    validate_queue(&queue)?;
    verify_destination_mount(&queue)?;
    std::fs::create_dir_all(&queue.state_root)?;
    let lock = open_private_append(&queue.state_root.join("queue.lock"))?;
    lock.try_lock_exclusive()
        .context("another Hawk materialization controller is active")?;
    let materializer = std::env::current_exe()
        .context("resolve Hawk queue executable")?
        .with_file_name("carrack-r2-materialize");
    ensure!(materializer.is_file(), "materializer sibling is missing");

    let mut verified_objects = 0_u64;
    let mut verified_bytes = 0_u64;
    for window in &queue.windows {
        if !window.completion.is_file() {
            let blocker = completion_blocker(window);
            let outcome = HawkQueueOutcome {
                schema: "carrack-hawk-materialization-queue-outcome/v1",
                queue_id: queue.queue_id.clone(),
                state: "waiting_for_r2_completion",
                sequence: Some(window.sequence),
                source_run_id: Some(window.source_run_id.clone()),
                verified_objects,
                verified_bytes,
                blocker: Some(blocker.clone()),
            };
            record_event(
                &queue,
                window,
                outcome.state,
                "completion receipt is absent",
                Some(&blocker),
            )?;
            write_json_atomic(&queue.state_root.join("latest.json"), &outcome)?;
            return Ok(outcome);
        }

        let objects = prepare_window(&queue, window)?;
        let expected_objects = u64::try_from(objects.len()).context("manifest object count")?;
        let expected_bytes = objects
            .iter()
            .try_fold(0_u64, |total, object| total.checked_add(object.size))
            .context("manifest byte total overflow")?;
        let expected_root = manifest_root(&objects);
        let state = queue.state_root.join(&window.materialization_run_id);
        let summary_path = state.join("summary.json");
        if summary_path.is_file() {
            validate_local_summary(
                &summary_path,
                window,
                expected_objects,
                expected_bytes,
                &expected_root,
            )?;
        } else {
            std::fs::create_dir_all(&state)?;
            run_pre_materialization_phases(&queue, window, &objects, &state, &materializer)?;
            record_event(
                &queue,
                window,
                "materializing",
                "starting or resuming finite run",
                None,
            )?;
            run_materializer(&queue, window, &state, &materializer)?;
            validate_local_summary(
                &summary_path,
                window,
                expected_objects,
                expected_bytes,
                &expected_root,
            )?;
            record_event(
                &queue,
                window,
                "window_verified",
                "full tree and canonical object-set root accepted",
                None,
            )?;
        }
        write_performance_evidence(&state)?;
        verified_objects = expected_objects;
        verified_bytes = expected_bytes;
    }

    let outcome = HawkQueueOutcome {
        schema: "carrack-hawk-materialization-queue-outcome/v1",
        queue_id: queue.queue_id.clone(),
        state: "complete",
        sequence: queue.windows.last().map(|window| window.sequence),
        source_run_id: queue
            .windows
            .last()
            .map(|window| window.source_run_id.clone()),
        verified_objects,
        verified_bytes,
        blocker: None,
    };
    write_json_atomic(&queue.state_root.join("latest.json"), &outcome)?;
    Ok(outcome)
}

fn completion_blocker(window: &HawkQueueWindow) -> HawkQueueBlocker {
    HawkQueueBlocker {
        code: "completion_receipt_absent",
        observed_at: Utc::now().to_rfc3339(),
        deadline_at: None,
        evidence_path: window.completion.clone(),
    }
}

/// Builds a local queue plan without contacting R2 or starting a materializer.
/// The local destination mount identity is still verified with `findmnt`.
///
/// # Errors
///
/// Fails when the queue structure is invalid.
pub fn plan_queue(queue_path: &Path) -> Result<HawkQueuePlan> {
    let queue: HawkQueue = read_json(queue_path)?;
    validate_queue(&queue)?;
    verify_destination_mount(&queue)?;
    let mut windows = Vec::with_capacity(queue.windows.len());
    for window in &queue.windows {
        let pre_materialization_phases = queue
            .pre_materialization_phases
            .iter()
            .map(|phase| {
                Ok(HawkQueuePlanPhase {
                    phase_id: phase.phase_id.clone(),
                    minimum_size_bytes: phase.minimum_size_bytes,
                    maximum_size_bytes_exclusive: phase.maximum_size_bytes_exclusive,
                    require_destination_etag: phase.require_destination_etag,
                    transport_profile: phase.transport_profile.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        windows.push(HawkQueuePlanWindow {
            sequence: window.sequence,
            materialization_run_id: window.materialization_run_id.clone(),
            pre_materialization_phases,
        });
    }
    Ok(HawkQueuePlan {
        schema: "carrack-hawk-materialization-queue-plan/v1",
        queue_id: queue.queue_id,
        windows,
    })
}

fn write_performance_evidence(state: &Path) -> Result<()> {
    let analysis = analyze_events(&state.join("events.jsonl"))?;
    write_json_atomic(&state.join("analysis.json"), &analysis)?;
    let assessment = assess_performance(&analysis);
    write_json_atomic(&state.join("performance-assessment.json"), &assessment)
}

fn assess_performance(analysis: &PerformanceSummary) -> PerformanceAssessment {
    let resolved_profile = analysis
        .transport
        .as_ref()
        .map_or("unknown", |transport| transport.resolved_profile.as_str());
    let expected_floor_mib_per_second = match resolved_profile {
        "verified-large-20260718" => Some(100.0),
        "verified-mixed-20260718" => Some(26.0),
        _ => None,
    };
    let windows = analysis.verified_10s_windows.windows;
    let aggregate = analysis.verified_10s_windows.aggregate_mib_per_second;
    let failed_attempt_parts_per_million = if analysis.attempts == 0 {
        0
    } else {
        analysis
            .failed_attempts
            .saturating_mul(1_000_000)
            .checked_div(analysis.attempts)
            .unwrap_or_default()
    };
    let failed_attempt_fraction = f64::from(
        u32::try_from(failed_attempt_parts_per_million.min(1_000_000))
            .expect("bounded failure fraction"),
    ) / 1_000_000.0;
    let status = if windows < 6 || expected_floor_mib_per_second.is_none() {
        "insufficient_evidence"
    } else if aggregate >= expected_floor_mib_per_second.unwrap_or_default()
        && failed_attempt_fraction <= 0.01
    {
        "meets_expected_floor"
    } else {
        "needs_optimization_review"
    };
    PerformanceAssessment {
        schema: "carrack-hawk-materialization-performance-assessment/v1",
        resolved_profile: resolved_profile.to_owned(),
        status,
        windows,
        aggregate_mib_per_second: aggregate,
        expected_floor_mib_per_second,
        failed_attempt_fraction,
    }
}

fn prepare_window(queue: &HawkQueue, window: &HawkQueueWindow) -> Result<Vec<MaterializeObject>> {
    let receipt: CompletionReceipt = read_json(&window.completion)?;
    ensure!(
        receipt.schema == "carrack-lightsail-window-completion/v2",
        "unsupported completion schema"
    );
    ensure!(
        receipt.transfer_run_id == window.source_run_id,
        "completion run mismatch"
    );
    ensure!(
        receipt.object_set_schema == DESTINATION_OBJECT_SET_SCHEMA,
        "completion object-set schema mismatch"
    );
    ensure!(
        receipt.all_reservations_released,
        "window reservations remain active"
    );

    let previous = load_manifest(&window.previous_manifest)?;
    let objects = extend_manifest(
        previous.clone(),
        std::slice::from_ref(&window.verified_ledger),
        &queue.strip_prefix,
    )?;
    let diff = diff_manifests(&previous, &objects);
    ensure!(diff.append_only, "cumulative manifest is not append-only");
    ensure!(
        diff.added.objects == receipt.objects,
        "completion object count mismatch"
    );
    ensure!(
        diff.added.bytes == receipt.bytes,
        "completion byte count mismatch"
    );

    let inventory: R2InventorySummary = read_json(&window.r2_inventory_summary)?;
    ensure!(
        inventory.schema == "carrack-r2-inventory/v1",
        "unsupported R2 inventory schema"
    );
    ensure!(
        inventory.bucket == queue.bucket,
        "R2 inventory bucket mismatch"
    );
    ensure!(
        inventory.prefix == queue.strip_prefix,
        "R2 inventory prefix mismatch"
    );
    ensure!(
        inventory.pagination_complete,
        "R2 inventory pagination is incomplete"
    );
    ensure!(
        inventory.object_count == u64::try_from(objects.len())?,
        "R2 cumulative object count mismatch"
    );
    let bytes = objects
        .iter()
        .try_fold(0_u64, |total, object| total.checked_add(object.size))
        .context("manifest byte total overflow")?;
    ensure!(
        inventory.body_bytes == bytes,
        "R2 cumulative byte count mismatch"
    );

    if window.manifest.is_file() {
        ensure!(
            load_manifest(&window.manifest)? == objects,
            "existing cumulative manifest drifted"
        );
    } else {
        write_manifest_atomic(&window.manifest, &objects)?;
    }
    Ok(objects)
}

fn run_pre_materialization_phases(
    queue: &HawkQueue,
    window: &HawkQueueWindow,
    objects: &[MaterializeObject],
    authoritative_state: &Path,
    materializer: &Path,
) -> Result<()> {
    if queue.pre_materialization_phases.is_empty() {
        return Ok(());
    }
    let previous = load_manifest(&window.previous_manifest)?;
    let previous_keys = previous
        .iter()
        .map(|object| object.destination_key.as_str())
        .collect::<HashSet<_>>();
    let delta = objects
        .iter()
        .filter(|object| !previous_keys.contains(object.destination_key.as_str()))
        .collect::<Vec<_>>();

    for phase in &queue.pre_materialization_phases {
        let phase_objects = delta
            .iter()
            .copied()
            .filter(|object| phase_contains(phase, object))
            .cloned()
            .collect::<Vec<_>>();
        if phase_objects.is_empty() {
            continue;
        }
        let phase_state = authoritative_state.join("phases").join(&phase.phase_id);
        std::fs::create_dir_all(&phase_state)?;
        let manifest = phase_state.join("manifest.jsonl");
        if manifest.is_file() {
            ensure!(
                load_manifest(&manifest)? == phase_objects,
                "existing phase manifest drifted for {}",
                phase.phase_id
            );
        } else {
            write_manifest_atomic(&manifest, &phase_objects)?;
        }
        let run_id = format!("{}-phase-{}", window.materialization_run_id, phase.phase_id);
        let expected_objects = u64::try_from(phase_objects.len())?;
        let expected_bytes = phase_objects
            .iter()
            .try_fold(0_u64, |total, object| total.checked_add(object.size))
            .context("phase byte total overflow")?;
        let expected_root = manifest_root(&phase_objects);
        let summary = phase_state.join("summary.json");
        if summary.is_file() {
            validate_phase_summary(
                &summary,
                &run_id,
                expected_objects,
                expected_bytes,
                &expected_root,
            )?;
        } else {
            record_event(
                queue,
                window,
                "pre_materializing",
                &format!("starting or resuming phase {}", phase.phase_id),
                None,
            )?;
            run_phase_materializer(queue, phase, &manifest, &phase_state, &run_id, materializer)?;
            validate_phase_summary(
                &summary,
                &run_id,
                expected_objects,
                expected_bytes,
                &expected_root,
            )?;
        }
        write_performance_evidence(&phase_state)?;
        record_event(
            queue,
            window,
            "pre_materialization_verified",
            &format!(
                "phase {} accepted {} objects and {} bytes",
                phase.phase_id, expected_objects, expected_bytes
            ),
            None,
        )?;
    }
    Ok(())
}

fn phase_contains(phase: &HawkQueuePhase, object: &MaterializeObject) -> bool {
    object.size >= phase.minimum_size_bytes
        && phase
            .maximum_size_bytes_exclusive
            .is_none_or(|maximum| object.size < maximum)
        && (!phase.require_destination_etag || object.destination_etag.is_some())
}

fn run_phase_materializer(
    queue: &HawkQueue,
    phase: &HawkQueuePhase,
    manifest: &Path,
    state: &Path,
    run_id: &str,
    materializer: &Path,
) -> Result<()> {
    let stdout = open_private_append(&state.join("controller.stdout.log"))?;
    let stderr = open_private_append(&state.join("controller.stderr.log"))?;
    let mut command = Command::new(materializer);
    command
        .arg("run")
        .arg("--manifest")
        .arg(manifest)
        .arg("--destination")
        .arg(&queue.destination)
        .arg("--state")
        .arg(state)
        .arg("--run-id")
        .arg(run_id)
        .arg("--endpoint")
        .arg(queue_endpoint(queue)?)
        .arg("--bucket")
        .arg(&queue.bucket)
        .arg("--transport-profile")
        .arg(&phase.transport_profile)
        .arg("--verification-scope")
        .arg("manifest-members")
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    let status = command
        .status()
        .with_context(|| format!("execute pre-materialization phase {}", phase.phase_id))?;
    ensure!(
        status.success(),
        "pre-materialization phase {} exited with {status}",
        phase.phase_id
    );
    Ok(())
}

fn run_materializer(
    queue: &HawkQueue,
    window: &HawkQueueWindow,
    state: &Path,
    materializer: &Path,
) -> Result<()> {
    let stdout = open_private_append(&state.join("controller.stdout.log"))?;
    let stderr = open_private_append(&state.join("controller.stderr.log"))?;
    let mut command = Command::new(materializer);
    command
        .arg("run")
        .arg("--manifest")
        .arg(&window.manifest)
        .arg("--previous-manifest")
        .arg(&window.previous_manifest)
        .arg("--destination")
        .arg(&queue.destination)
        .arg("--state")
        .arg(state)
        .arg("--run-id")
        .arg(&window.materialization_run_id)
        .arg("--endpoint")
        .arg(queue_endpoint(queue)?)
        .arg("--bucket")
        .arg(&queue.bucket)
        .arg("--transport-profile")
        .arg(
            window
                .transport_profile
                .as_deref()
                .unwrap_or(&queue.transport_profile),
        )
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    let status = command.status().context("execute finite materializer")?;
    ensure!(status.success(), "materializer exited with {status}");
    Ok(())
}

fn queue_endpoint(queue: &HawkQueue) -> Result<String> {
    if let Some(endpoint) = &queue.endpoint {
        return Ok(endpoint.clone());
    }
    let account = std::env::var("CARRACK_R2_ACCOUNT_ID")
        .context("CARRACK_R2_ACCOUNT_ID is required for direct R2")?;
    ensure!(!account.is_empty(), "R2 account id is empty");
    Ok(format!("https://{account}.r2.cloudflarestorage.com"))
}

fn validate_phase_summary(
    path: &Path,
    run_id: &str,
    objects: u64,
    bytes: u64,
    root: &str,
) -> Result<()> {
    let summary: MaterializerSummary = read_json(path)?;
    ensure!(
        summary.schema == "carrack-r2-materializer-summary/v1",
        "phase summary schema mismatch"
    );
    ensure!(summary.run_id == run_id, "phase summary run mismatch");
    ensure!(
        summary.objects == objects,
        "phase summary object count mismatch"
    );
    ensure!(summary.bytes == bytes, "phase summary byte count mismatch");
    ensure!(
        summary.object_set_schema == DESTINATION_OBJECT_SET_SCHEMA,
        "phase summary root schema mismatch"
    );
    ensure!(
        summary.object_set_sha256 == root,
        "phase summary object-set root mismatch"
    );
    ensure!(
        !summary.exact_tree_verified,
        "pre-materialization phase unexpectedly claimed exact tree membership"
    );
    Ok(())
}

fn validate_local_summary(
    path: &Path,
    window: &HawkQueueWindow,
    objects: u64,
    bytes: u64,
    root: &str,
) -> Result<()> {
    let summary: MaterializerSummary = read_json(path)?;
    ensure!(
        summary.schema == "carrack-r2-materializer-summary/v1",
        "summary schema mismatch"
    );
    ensure!(
        summary.run_id == window.materialization_run_id,
        "summary run mismatch"
    );
    ensure!(summary.objects == objects, "summary object count mismatch");
    ensure!(summary.bytes == bytes, "summary byte count mismatch");
    ensure!(
        summary.object_set_schema == DESTINATION_OBJECT_SET_SCHEMA,
        "summary root schema mismatch"
    );
    ensure!(
        summary.object_set_sha256 == root,
        "summary object-set root mismatch"
    );
    ensure!(
        summary.exact_tree_verified,
        "summary did not verify exact destination membership"
    );
    Ok(())
}

fn validate_queue(queue: &HawkQueue) -> Result<()> {
    ensure!(
        queue.schema == QUEUE_SCHEMA,
        "unsupported Hawk queue schema"
    );
    ensure!(!queue.queue_id.is_empty(), "queue id is empty");
    ensure!(!queue.windows.is_empty(), "queue is empty");
    ensure!(
        queue.destination.is_absolute() && queue.destination_mount.mountpoint.is_absolute(),
        "destination and destination mountpoint must be absolute"
    );
    ensure!(
        queue
            .destination
            .starts_with(&queue.destination_mount.mountpoint),
        "destination is outside its required mountpoint"
    );
    ensure!(
        !queue
            .state_root
            .starts_with(&queue.destination_mount.mountpoint),
        "controller state must remain outside the destination filesystem"
    );
    ensure!(
        !queue.destination_mount.source.is_empty()
            && !queue.destination_mount.filesystem.is_empty(),
        "destination mount identity is incomplete"
    );
    let mut phase_ids = HashSet::new();
    for phase in &queue.pre_materialization_phases {
        ensure!(
            !phase.phase_id.is_empty()
                && phase
                    .phase_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "phase id must be filesystem safe"
        );
        ensure!(
            phase_ids.insert(phase.phase_id.as_str()),
            "duplicate pre-materialization phase id"
        );
        ensure!(
            !phase.transport_profile.is_empty(),
            "phase transport profile is empty"
        );
        if let Some(maximum) = phase.maximum_size_bytes_exclusive {
            ensure!(
                phase.minimum_size_bytes < maximum,
                "phase size interval is empty"
            );
        }
    }
    for (index, phase) in queue.pre_materialization_phases.iter().enumerate() {
        for other in queue.pre_materialization_phases.iter().skip(index + 1) {
            let phase_maximum = phase.maximum_size_bytes_exclusive.unwrap_or(u64::MAX);
            let other_maximum = other.maximum_size_bytes_exclusive.unwrap_or(u64::MAX);
            ensure!(
                phase_maximum <= other.minimum_size_bytes
                    || other_maximum <= phase.minimum_size_bytes,
                "pre-materialization phase size intervals overlap"
            );
        }
    }
    for (expected, window) in queue.windows.iter().enumerate() {
        ensure!(
            window.sequence == expected,
            "queue sequences are not contiguous"
        );
        ensure!(!window.source_run_id.is_empty(), "source run id is empty");
        ensure!(
            !window.materialization_run_id.is_empty(),
            "materialization run id is empty"
        );
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct FindmntOutput {
    filesystems: Vec<FindmntFilesystem>,
}

#[derive(Debug, Deserialize)]
struct FindmntFilesystem {
    target: PathBuf,
    source: String,
    fstype: String,
}

fn verify_destination_mount(queue: &HawkQueue) -> Result<()> {
    let output = Command::new("findmnt")
        .args(["--json", "--mountpoint"])
        .arg(&queue.destination_mount.mountpoint)
        .args(["--output", "TARGET,SOURCE,FSTYPE"])
        .output()
        .context("inspect destination mount with findmnt")?;
    ensure!(
        output.status.success(),
        "required destination mount is absent"
    );
    let observed: FindmntOutput =
        serde_json::from_slice(&output.stdout).context("decode findmnt output")?;
    ensure!(
        observed.filesystems.len() == 1,
        "findmnt returned an ambiguous destination mount"
    );
    validate_destination_mount_identity(&queue.destination_mount, &observed.filesystems[0])
}

fn validate_destination_mount_identity(
    expected: &HawkDestinationMount,
    filesystem: &FindmntFilesystem,
) -> Result<()> {
    ensure!(
        filesystem.target == expected.mountpoint,
        "destination mountpoint identity changed"
    );
    ensure!(
        filesystem.source == expected.source,
        "destination mount source changed"
    );
    ensure!(
        filesystem.fstype == expected.filesystem,
        "destination filesystem type changed"
    );
    Ok(())
}

fn manifest_root(objects: &[MaterializeObject]) -> String {
    destination_object_set_root(objects.iter().map(|object| {
        (
            object.destination_key.as_str(),
            object.size,
            object.sha256.as_str(),
        )
    }))
}

fn record_event(
    queue: &HawkQueue,
    window: &HawkQueueWindow,
    state: &str,
    detail: &str,
    blocker: Option<&HawkQueueBlocker>,
) -> Result<()> {
    let event = QueueEvent {
        schema: EVENT_SCHEMA,
        timestamp: Utc::now().to_rfc3339(),
        queue_id: &queue.queue_id,
        state,
        sequence: Some(window.sequence),
        source_run_id: Some(&window.source_run_id),
        materialization_run_id: Some(&window.materialization_run_id),
        detail,
        blocker,
    };
    let mut file = open_private_append(&queue.state_root.join("events.jsonl"))?;
    serde_json::to_writer(&mut file, &event)?;
    file.write_all(b"\n")?;
    file.sync_data()?;
    Ok(())
}

fn write_manifest_atomic(path: &Path, objects: &[MaterializeObject]) -> Result<()> {
    let parent = path.parent().context("manifest path has no parent")?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".manifest.tmp-{}", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = File::create(&temporary)?;
        for object in objects {
            serde_json::to_writer(&mut file, object)?;
            file.write_all(b"\n")?;
        }
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn write_json_atomic(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("JSON path has no parent")?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".json.tmp-{}", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = File::create(&temporary)?;
        serde_json::to_writer_pretty(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    serde_json::from_reader(File::open(path).with_context(|| format!("open {}", path.display()))?)
        .with_context(|| format!("parse {}", path.display()))
}

fn open_private_append(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("open {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{
        FindmntFilesystem, HawkDestinationMount, HawkQueue, HawkQueueBlocker, HawkQueueOutcome,
        HawkQueuePhase, assess_performance, manifest_root, phase_contains,
        validate_destination_mount_identity, validate_queue,
    };
    use crate::destination_object_set_root;
    use crate::materialize::{
        MaterializeObject, PerformanceSummary, ThroughputWindows, TransportEvidence,
    };
    use std::path::PathBuf;

    #[test]
    fn waiting_outcome_exposes_a_typed_blocker() {
        let outcome = HawkQueueOutcome {
            schema: "carrack-hawk-materialization-queue-outcome/v1",
            queue_id: "queue".to_owned(),
            state: "waiting_for_r2_completion",
            sequence: Some(2),
            source_run_id: Some("source".to_owned()),
            verified_objects: 10,
            verified_bytes: 20,
            blocker: Some(HawkQueueBlocker {
                code: "completion_receipt_absent",
                observed_at: "2026-07-22T00:00:00Z".to_owned(),
                deadline_at: None,
                evidence_path: PathBuf::from("runs/completed.json"),
            }),
        };
        let value = serde_json::to_value(outcome).expect("serialize outcome");
        assert_eq!(value["blocker"]["code"], "completion_receipt_absent");
        assert_eq!(value["blocker"]["evidencePath"], "runs/completed.json");
        assert!(value["blocker"]["deadlineAt"].is_null());
    }

    #[test]
    fn queue_summary_root_uses_remote_destination_identity() {
        let object = MaterializeObject {
            destination_key: "sources/provider/a".to_owned(),
            local_path: Some("a".to_owned()),
            source_last_modified: None,
            size: 4,
            sha256: "digest".to_owned(),
            destination_etag: None,
        };
        let expected = destination_object_set_root([("sources/provider/a", 4, "digest")]);
        assert_eq!(manifest_root(&[object]), expected);
    }

    #[test]
    fn destination_mount_identity_fails_closed_on_dataset_drift() {
        let expected = HawkDestinationMount {
            mountpoint: "/srv/storage/nvme0".into(),
            source: "nvme0/data".to_owned(),
            filesystem: "zfs".to_owned(),
        };
        let mut observed = FindmntFilesystem {
            target: expected.mountpoint.clone(),
            source: expected.source.clone(),
            fstype: expected.filesystem.clone(),
        };
        assert!(validate_destination_mount_identity(&expected, &observed).is_ok());

        observed.source = "rootfs".to_owned();
        assert!(validate_destination_mount_identity(&expected, &observed).is_err());
    }

    #[test]
    fn queue_requires_contiguous_finite_windows() {
        let queue: HawkQueue = serde_json::from_value(serde_json::json!({
            "schema": "carrack-hawk-materialization-queue/v1",
            "queue_id": "queue",
            "bucket": "bucket",
            "endpoint": "https://example.com",
            "strip_prefix": "sources/provider/",
            "destination": "/tmp/final",
            "destination_mount": {
                "mountpoint": "/tmp",
                "source": "fixture",
                "filesystem": "tmpfs"
            },
            "state_root": "/tmp/state",
            "transport_profile": "auto",
            "windows": [{
                "sequence": 1,
                "source_run_id": "source",
                "materialization_run_id": "hawk",
                "completion": "completion.json",
                "r2_inventory_summary": "inventory.json",
                "verified_ledger": "ledger.jsonl",
                "previous_manifest": "previous.jsonl",
                "manifest": "current.jsonl"
            }]
        }))
        .expect("queue fixture");
        assert!(validate_queue(&queue).is_err());
    }

    #[test]
    fn phase_size_bounds_are_inclusive_then_exclusive() {
        let phase = HawkQueuePhase {
            phase_id: "small".to_owned(),
            minimum_size_bytes: 1,
            maximum_size_bytes_exclusive: Some(4 * 1024 * 1024 + 1),
            require_destination_etag: true,
            transport_profile: "verified-small-batch-20260718".to_owned(),
        };
        let object = |size: u64, destination_etag: Option<String>| MaterializeObject {
            destination_key: format!("sources/provider/{size}"),
            local_path: Some(size.to_string()),
            source_last_modified: None,
            size,
            sha256: "digest".to_owned(),
            destination_etag,
        };
        assert!(!phase_contains(&phase, &object(0, Some("etag".to_owned()))));
        assert!(phase_contains(&phase, &object(1, Some("etag".to_owned()))));
        assert!(phase_contains(
            &phase,
            &object(4 * 1024 * 1024, Some("etag".to_owned()))
        ));
        assert!(!phase_contains(
            &phase,
            &object(4 * 1024 * 1024 + 1, Some("etag".to_owned()))
        ));
        assert!(!phase_contains(&phase, &object(1, None)));
    }

    #[test]
    fn queue_rejects_overlapping_pre_materialization_phases() {
        let queue: HawkQueue = serde_json::from_value(serde_json::json!({
            "schema": "carrack-hawk-materialization-queue/v1",
            "queue_id": "queue",
            "bucket": "bucket",
            "endpoint": "https://example.com",
            "strip_prefix": "sources/provider/",
            "destination": "/tmp/final",
            "destination_mount": {
                "mountpoint": "/tmp",
                "source": "fixture",
                "filesystem": "tmpfs"
            },
            "state_root": "/tmp/state",
            "transport_profile": "auto",
            "pre_materialization_phases": [{
                "phase_id": "small",
                "minimum_size_bytes": 1,
                "maximum_size_bytes_exclusive": 10,
                "transport_profile": "manual"
            }, {
                "phase_id": "medium",
                "minimum_size_bytes": 9,
                "maximum_size_bytes_exclusive": 20,
                "transport_profile": "manual"
            }],
            "windows": [{
                "sequence": 0,
                "source_run_id": "source",
                "materialization_run_id": "hawk",
                "completion": "completion.json",
                "r2_inventory_summary": "inventory.json",
                "verified_ledger": "ledger.jsonl",
                "previous_manifest": "previous.jsonl",
                "manifest": "current.jsonl"
            }]
        }))
        .expect("queue fixture");
        assert!(validate_queue(&queue).is_err());
    }

    #[test]
    fn performance_assessment_never_replaces_the_correctness_gate() {
        let summary = PerformanceSummary {
            schema: "carrack-r2-materializer-performance/v1",
            run_id: "run".to_owned(),
            transport: Some(TransportEvidence {
                endpoint_mode: "kyle".to_owned(),
                direct_s3_connection_pools: 1,
                requested_profile: "auto".to_owned(),
                resolved_profile: "verified-mixed-20260718".to_owned(),
                profile_reason: "fixture".to_owned(),
                range_eligible_objects: 1,
                range_eligible_bytes: 1,
                http2_adaptive_window: false,
                http1_only: false,
                rejected_execution_colos: vec!["HKG".to_owned()],
                initial_concurrency: 32,
                maximum_concurrency: 32,
                maximum_objects_per_shard: 1,
                small_batch_size: 1,
                range_threshold_bytes: 64 * 1024 * 1024,
                range_chunk_bytes: 16 * 1024 * 1024,
                maximum_ranges_per_object: 16,
                range_deadline_ms: 120_000,
            }),
            attempts: 100,
            failed_attempts: 2,
            incomplete_reads: 0,
            frozen_objects: Some(1),
            frozen_bytes: Some(1),
            accepted_objects: 1,
            accepted_bytes: 1,
            remaining_objects: Some(0),
            remaining_bytes: Some(0),
            adopted_objects: 0,
            adopted_bytes: 0,
            promoted_objects: 1,
            promoted_bytes: 1,
            received_bytes: 1,
            failed_received_bytes: 0,
            unpromoted_received_bytes: 0,
            attempt_p50_ms: 1,
            attempt_p95_ms: 1,
            final_verified_mib_per_second: Some(1.0),
            transfer_verified_mib_per_second: Some(1.0),
            verified_10s_windows: ThroughputWindows {
                window_seconds: 10,
                warmup_seconds: 30,
                windows: 6,
                verified_bytes: 1,
                aggregate_mib_per_second: 20.0,
                minimum_mib_per_second: 10.0,
                p10_mib_per_second: 10.0,
                p50_mib_per_second: 20.0,
                maximum_mib_per_second: 30.0,
            },
            shards: Vec::new(),
        };
        let assessment = assess_performance(&summary);
        assert_eq!(assessment.status, "needs_optimization_review");
        assert_eq!(summary.remaining_objects, Some(0));
    }
}
