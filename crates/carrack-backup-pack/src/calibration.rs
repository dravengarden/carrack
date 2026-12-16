use crate::planner::plan_physical_members;
use crate::{
    PackError, PhysicalPlan, PhysicalPlanArtifact, PhysicalPlanPolicy, PhysicalPlanRequest,
};
use serde::Serialize;
use std::collections::BTreeSet;

/// Evidence describing how a finite physical plan was shaped for parallel upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UploadLaneCalibration {
    /// Calibration result: already parallel, calibrated, or semantic-batch limited.
    pub outcome: String,
    /// Desired independently useful data objects.
    pub requested_parallel_data_objects: u64,
    /// Initial preferred complete pack size.
    pub baseline_target_pack_bytes: u64,
    /// All baseline physical data objects, including singleton fallbacks.
    pub baseline_content_object_count: u64,
    /// Baseline objects large enough to materially occupy one requested lane.
    pub baseline_parallel_data_object_count: u64,
    /// Selected preferred complete pack size.
    pub selected_target_pack_bytes: u64,
    /// All selected physical data objects, including singleton fallbacks.
    pub selected_content_object_count: u64,
    /// Selected objects large enough to materially occupy one requested lane.
    pub selected_parallel_data_object_count: u64,
    /// Whether the selected plan exposes the requested lanes without another object wave.
    pub target_satisfied: bool,
    /// Number of exact deterministic physical plans evaluated.
    pub plan_evaluations: u64,
}

/// Selected frozen policy, physical plan, and reproducible calibration evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadLanePlanArtifact {
    /// Exact policy whose digest is bound by the selected physical plan.
    pub policy: PhysicalPlanPolicy,
    /// Canonical selected physical plan.
    pub physical: PhysicalPlanArtifact,
    /// Evidence comparing the ceiling plan with the selected plan.
    pub calibration: UploadLaneCalibration,
}

#[derive(Clone, Copy)]
struct PlanSummary {
    target_pack_bytes: u64,
    content_object_count: u64,
    parallel_data_object_count: u64,
}

struct SearchResult {
    lower_failure_target: u64,
    success: Option<(u64, PhysicalPlanArtifact)>,
    best_unsatisfied_target: u64,
    best_unsatisfied: PhysicalPlanArtifact,
    plan_evaluations: u64,
}

struct RefineState {
    requested: u64,
    success_target: u64,
    success_plan: PhysicalPlanArtifact,
    lower_failure_target: u64,
    plan_evaluations: u64,
}

/// Plans one exact finite member set while exposing useful upload parallelism.
///
/// The caller supplies a maximum preferred pack target in `request.policy`.
/// Calibration lowers only that soft target. Provider affinity, semantic usage
/// batches, hard object/member bounds, standalone hints, and destination
/// capabilities remain unchanged. The selected target is the smallest value
/// that yields the requested useful objects without creating a second upload
/// wave, which avoids both a dominant pack and a tiny counted tail object.
///
/// # Errors
///
/// Returns an error when the target is zero, the physical request is invalid,
/// or a deterministic candidate cannot be planned or counted safely.
pub fn plan_physical_members_for_upload_lanes(
    request: &PhysicalPlanRequest,
    target_upload_objects: u32,
) -> Result<UploadLanePlanArtifact, PackError> {
    if target_upload_objects == 0 {
        return invalid("target upload objects must be positive");
    }
    let requested = u64::from(target_upload_objects);
    let baseline = plan_physical_members(request)?;
    let baseline_summary = plan_summary(&request.policy, &baseline, requested)?;
    if baseline_summary.parallel_data_object_count >= requested {
        return Ok(result(
            request.policy.clone(),
            baseline,
            "already_parallel",
            requested,
            baseline_summary,
            baseline_summary,
            true,
            1,
        ));
    }
    if baseline.plan.packs.is_empty()
        || baseline_summary.target_pack_bytes == 1
        || !request.policy.allow_cross_usage_batch_packs
        || !request.policy.destination.exact_range_reads
    {
        return Ok(result(
            request.policy.clone(),
            baseline,
            "semantic_batch_limited",
            requested,
            baseline_summary,
            baseline_summary,
            false,
            1,
        ));
    }
    calibrate(request, baseline, baseline_summary, requested)
}

fn calibrate(
    request: &PhysicalPlanRequest,
    baseline: PhysicalPlanArtifact,
    baseline_summary: PlanSummary,
    requested: u64,
) -> Result<UploadLanePlanArtifact, PackError> {
    let baseline_parallel_pack_count = parallel_pack_object_count(&baseline.plan, requested)?;
    let fixed_parallel_object_count = baseline_summary
        .parallel_data_object_count
        .checked_sub(baseline_parallel_pack_count)
        .ok_or_else(|| {
            PackError::InvalidInput(
                "parallel pack count exceeds parallel data object count".to_owned(),
            )
        })?;
    let desired_pack_count = requested.saturating_sub(fixed_parallel_object_count).max(1);
    let baseline_pack_bytes = sum(
        baseline
            .plan
            .packs
            .iter()
            .map(|pack| pack.complete_pack_bytes),
        "baseline pack bytes",
    )?;
    let average_target = baseline_pack_bytes
        .checked_add(desired_pack_count - 1)
        .ok_or_else(|| PackError::InvalidInput("upload-lane target overflow".to_owned()))?
        / desired_pack_count;
    let candidate_target = average_target
        .saturating_mul(2)
        .max(1)
        .min(baseline_summary.target_pack_bytes - 1);
    let mut policy = request.policy.clone();
    let search = search(
        request,
        &mut policy,
        baseline,
        baseline_summary,
        requested,
        candidate_target,
    )?;
    let Some((success_target, success_plan)) = search.success else {
        policy.target_pack_bytes = search.best_unsatisfied_target;
        let selected = plan_summary(&policy, &search.best_unsatisfied, requested)?;
        return Ok(result(
            policy,
            search.best_unsatisfied,
            "semantic_batch_limited",
            requested,
            baseline_summary,
            selected,
            false,
            search.plan_evaluations,
        ));
    };
    let refined = refine(
        request,
        &mut policy,
        RefineState {
            requested,
            success_target,
            success_plan,
            lower_failure_target: search.lower_failure_target,
            plan_evaluations: search.plan_evaluations,
        },
    )?;
    policy.target_pack_bytes = refined.success_target;
    let selected = plan_summary(&policy, &refined.success_plan, requested)?;
    Ok(result(
        policy,
        refined.success_plan,
        "calibrated",
        requested,
        baseline_summary,
        selected,
        true,
        refined.plan_evaluations,
    ))
}

fn search(
    request: &PhysicalPlanRequest,
    policy: &mut PhysicalPlanPolicy,
    baseline: PhysicalPlanArtifact,
    baseline_summary: PlanSummary,
    requested: u64,
    mut candidate_target: u64,
) -> Result<SearchResult, PackError> {
    let mut result = SearchResult {
        lower_failure_target: 0,
        success: None,
        best_unsatisfied_target: baseline_summary.target_pack_bytes,
        best_unsatisfied: baseline,
        plan_evaluations: 1,
    };
    let mut best_parallel_count = baseline_summary.parallel_data_object_count;
    loop {
        policy.target_pack_bytes = candidate_target;
        let candidate = plan_once(request, policy)?;
        result.plan_evaluations = checked_increment(result.plan_evaluations)?;
        let summary = plan_summary(policy, &candidate, requested)?;
        if meets_target(summary, requested) {
            result.success = Some((candidate_target, candidate));
        } else if result.success.is_some() {
            result.lower_failure_target = candidate_target;
            return Ok(result);
        } else if summary.parallel_data_object_count > best_parallel_count
            || (summary.parallel_data_object_count == best_parallel_count
                && candidate_target > result.best_unsatisfied_target)
        {
            result.best_unsatisfied_target = candidate_target;
            result.best_unsatisfied = candidate;
            best_parallel_count = summary.parallel_data_object_count;
        }
        if candidate_target == 1 {
            return Ok(result);
        }
        candidate_target = candidate_target
            .saturating_sub((candidate_target / 4).max(1))
            .max(1);
    }
}

fn refine(
    request: &PhysicalPlanRequest,
    policy: &mut PhysicalPlanPolicy,
    mut state: RefineState,
) -> Result<RefineState, PackError> {
    while state.success_target - state.lower_failure_target > 1 {
        let target =
            state.lower_failure_target + (state.success_target - state.lower_failure_target) / 2;
        policy.target_pack_bytes = target;
        let candidate = plan_once(request, policy)?;
        state.plan_evaluations = checked_increment(state.plan_evaluations)?;
        let summary = plan_summary(policy, &candidate, state.requested)?;
        if meets_target(summary, state.requested) {
            state.success_target = target;
            state.success_plan = candidate;
        } else {
            state.lower_failure_target = target;
        }
    }
    Ok(state)
}

fn plan_once(
    request: &PhysicalPlanRequest,
    policy: &PhysicalPlanPolicy,
) -> Result<PhysicalPlanArtifact, PackError> {
    let mut candidate = request.clone();
    candidate.policy = policy.clone();
    plan_physical_members(&candidate)
}

fn plan_summary(
    policy: &PhysicalPlanPolicy,
    physical: &PhysicalPlanArtifact,
    requested: u64,
) -> Result<PlanSummary, PackError> {
    Ok(PlanSummary {
        target_pack_bytes: policy.target_pack_bytes,
        content_object_count: physical.plan.content_object_count,
        parallel_data_object_count: parallel_data_object_count_for_requested(
            &physical.plan,
            requested,
        )?,
    })
}

/// Counts objects that provide useful independent upload work.
///
/// An object must exceed half of one equal-share lane payload. This includes
/// substantial packs, extents, and content-deduplicated standalone objects,
/// while excluding tiny boundary tails that cannot materially occupy a lane.
///
/// # Errors
///
/// Returns an error for a zero lane target or arithmetic/count overflow.
pub fn parallel_data_object_count(
    plan: &PhysicalPlan,
    target_upload_objects: u32,
) -> Result<u64, PackError> {
    if target_upload_objects == 0 {
        return invalid("target upload objects must be positive");
    }
    parallel_data_object_count_for_requested(plan, u64::from(target_upload_objects))
}

fn parallel_data_object_count_for_requested(
    plan: &PhysicalPlan,
    requested: u64,
) -> Result<u64, PackError> {
    let minimum_exclusive_bytes = minimum_parallel_object_bytes(plan, requested)?;
    let pack_count = parallel_pack_object_count(plan, requested)?;
    let extent_count = count(
        plan.extent_objects
            .iter()
            .filter(|extent| extent.length > minimum_exclusive_bytes)
            .count(),
        "parallel extent objects",
    )?;
    let standalone_count = count(
        plan.standalone_objects
            .iter()
            .filter(|object| object.bytes > minimum_exclusive_bytes)
            .map(|object| (object.sha256.as_str(), object.bytes))
            .collect::<BTreeSet<_>>()
            .len(),
        "parallel standalone objects",
    )?;
    pack_count
        .checked_add(extent_count)
        .and_then(|objects| objects.checked_add(standalone_count))
        .ok_or_else(|| PackError::InvalidInput("parallel object count overflow".to_owned()))
}

fn parallel_pack_object_count(plan: &PhysicalPlan, requested: u64) -> Result<u64, PackError> {
    let minimum_exclusive_bytes = minimum_parallel_object_bytes(plan, requested)?;
    count(
        plan.packs
            .iter()
            .filter(|pack| pack.complete_pack_bytes > minimum_exclusive_bytes)
            .count(),
        "parallel pack objects",
    )
}

fn minimum_parallel_object_bytes(plan: &PhysicalPlan, requested: u64) -> Result<u64, PackError> {
    let denominator = requested
        .checked_mul(2)
        .ok_or_else(|| PackError::InvalidInput("parallel lane denominator overflow".to_owned()))?;
    Ok(plan.new_logical_bytes / denominator)
}

#[allow(clippy::too_many_arguments)]
fn result(
    policy: PhysicalPlanPolicy,
    physical: PhysicalPlanArtifact,
    outcome: &str,
    requested: u64,
    baseline: PlanSummary,
    selected: PlanSummary,
    target_satisfied: bool,
    plan_evaluations: u64,
) -> UploadLanePlanArtifact {
    UploadLanePlanArtifact {
        policy,
        physical,
        calibration: UploadLaneCalibration {
            outcome: outcome.to_owned(),
            requested_parallel_data_objects: requested,
            baseline_target_pack_bytes: baseline.target_pack_bytes,
            baseline_content_object_count: baseline.content_object_count,
            baseline_parallel_data_object_count: baseline.parallel_data_object_count,
            selected_target_pack_bytes: selected.target_pack_bytes,
            selected_content_object_count: selected.content_object_count,
            selected_parallel_data_object_count: selected.parallel_data_object_count,
            target_satisfied,
            plan_evaluations,
        },
    }
}

fn meets_target(summary: PlanSummary, requested: u64) -> bool {
    summary.parallel_data_object_count >= requested && summary.content_object_count <= requested
}

fn checked_increment(value: u64) -> Result<u64, PackError> {
    value
        .checked_add(1)
        .ok_or_else(|| PackError::InvalidInput("plan evaluation count overflow".to_owned()))
}

fn count(value: usize, name: &str) -> Result<u64, PackError> {
    u64::try_from(value)
        .map_err(|error| PackError::InvalidInput(format!("{name} count conversion: {error}")))
}

fn sum(values: impl IntoIterator<Item = u64>, name: &str) -> Result<u64, PackError> {
    values.into_iter().try_fold(0_u64, |total, value| {
        total
            .checked_add(value)
            .ok_or_else(|| PackError::InvalidInput(format!("{name} overflow")))
    })
}

fn invalid<T>(message: &str) -> Result<T, PackError> {
    Err(PackError::InvalidInput(message.to_owned()))
}
