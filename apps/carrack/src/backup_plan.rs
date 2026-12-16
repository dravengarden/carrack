//! Local evidence-producing dry plans for the cloud-drive backup path.

use anyhow::{Context as _, Result, ensure};
use carrack_backup_index::{
    ContentObjectRef, FetchMember, FetchPlanPolicy, LayoutGroup, LogicalIndex, LogicalIndexPolicy,
    LogicalIndexRequest, MemberStorageLocation, StoredExtent, build_logical_index,
    plan_member_fetches, read_logical_members,
};
use carrack_backup_pack::{
    DestinationCapabilities, PhysicalPlan, PhysicalPlanArtifact, PhysicalPlanPolicy,
    PhysicalPlanRequest, UploadLaneCalibration, parallel_data_object_count,
    physical_new_member_root, plan_physical_members, plan_physical_members_for_upload_lanes,
};
use carrack_core::generation::{GenerationManifest, GenerationStatus};
use chrono::Utc;
use clap::Args;
use hyperliquid_provider::backup_layout::{evaluate_generation_layout_groups, layout_registry};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const REPORT_SCHEMA: &str = "carrack-backup-dry-plan-report/v3";
const COMPLETE_SCHEMA: &str = "carrack-backup-dry-plan-complete/v2";
const MAX_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
const MAX_UPLOAD_OBJECT_TARGET: u32 = 16;

/// Operator-selected local dry-plan inputs and frozen physical assumptions.
#[derive(Debug, Args)]
pub(super) struct DryPlanOptions {
    /// Exact explicit generation manifest.
    #[arg(long)]
    pub(super) manifest: PathBuf,
    /// New evidence directory.
    #[arg(long)]
    pub(super) output_dir: PathBuf,
    /// Fixed preferred complete pack size in MiB; bypasses upload-lane calibration.
    #[arg(long)]
    pub(super) target_pack_mib: Option<u64>,
    /// Desired independent data objects for the measured upload concurrency.
    #[arg(long, default_value_t = 4)]
    pub(super) target_upload_objects: u32,
    /// Hard complete pack size in MiB.
    #[arg(long, default_value_t = 1024)]
    pub(super) maximum_pack_mib: u64,
    /// Hard destination object size in MiB.
    #[arg(long, default_value_t = 1024)]
    pub(super) maximum_object_mib: u64,
    /// Standalone threshold in MiB.
    #[arg(long, default_value_t = 256)]
    pub(super) standalone_threshold_mib: u64,
    /// Hard member count in one pack.
    #[arg(long, default_value_t = 65_536)]
    pub(super) maximum_pack_members: u32,
    /// Largest exact destination Range read in MiB.
    #[arg(long, default_value_t = 4)]
    pub(super) maximum_range_mib: u64,
    /// Whether this local scenario assumes unverified exact Range behavior.
    #[arg(long)]
    pub(super) assume_exact_range_reads: bool,
}

#[derive(Serialize)]
struct DryPlanReport {
    schema: String,
    generated_at: String,
    scenario: ScenarioReport,
    source: SourceReport,
    timing: TimingReport,
    process: ProcessReport,
    logical_index: LogicalIndexReport,
    physical_plan: PhysicalPlanReport,
    upload_lane_calibration: UploadLaneCalibrationReport,
    access_workloads: Option<Vec<AccessWorkloadReport>>,
    physical_policy: PhysicalPlanPolicy,
}

#[derive(Serialize)]
struct UploadLaneCalibrationReport {
    mode: String,
    outcome: String,
    requested_parallel_data_objects: Option<u64>,
    baseline_target_pack_bytes: u64,
    baseline_content_object_count: u64,
    baseline_parallel_data_object_count: u64,
    selected_target_pack_bytes: u64,
    selected_content_object_count: u64,
    selected_parallel_data_object_count: u64,
    target_satisfied: Option<bool>,
    plan_evaluations: u64,
}

#[derive(Serialize)]
struct ScenarioReport {
    provider: String,
    destination_capability_generation: String,
    destination_capability_digest: String,
    exact_range_reads_assumed_not_verified: bool,
    cloud_io_performed: bool,
    lifecycle_authority_exercised: bool,
}

#[derive(Serialize)]
struct DryCapabilityProjection<'a> {
    schema: &'static str,
    generation: &'a str,
    maximum_object_bytes: u64,
    exact_range_reads: bool,
    maximum_range_bytes: Option<u64>,
}

#[derive(Serialize)]
struct SourceReport {
    generation_manifest_schema: String,
    generation_id: String,
    generation_status: String,
    generation_manifest_sha256: String,
    generation_manifest_bytes: u64,
    source_code_revision: String,
    source_code_dirty: bool,
    member_count: u64,
    logical_bytes: u64,
    member_bytes: Option<Distribution>,
}

#[derive(Serialize)]
struct TimingReport {
    unit: String,
    layout: u64,
    logical_index: u64,
    physical_plan: u64,
    access_workloads: u64,
    total_planning: u64,
}

#[derive(Serialize)]
struct ProcessReport {
    linux_peak_rss_bytes: Option<u64>,
}

#[derive(Serialize)]
struct LogicalIndexReport {
    root_sha256: String,
    source_membership_root: String,
    layout_registry_root: String,
    logical_manifest_root: String,
    provider_layouts: Vec<ProviderLayoutReport>,
    member_count: u64,
    logical_bytes: u64,
    shard_count: u64,
    page_count: u64,
    root_bytes: u64,
    page_bytes: u64,
    compressed_shard_bytes: u64,
    uncompressed_shard_bytes: u64,
    complete_portable_index_bytes: u64,
    shard_compression_bps: u64,
}

#[derive(Serialize)]
struct ProviderLayoutReport {
    provider_id: String,
    source_dataset_id: String,
    provider_schema_id: String,
    layout_revision: String,
    layout_spec_digest: String,
}

#[derive(Serialize)]
struct PhysicalPlanReport {
    plan_sha256: String,
    plan_bytes: u64,
    new_member_root: String,
    new_member_count: u64,
    logical_bytes: u64,
    content_object_count: u64,
    standalone_object_count: u64,
    standalone_bytes: u64,
    extent_object_count: u64,
    extent_member_count: u64,
    extent_bytes: u64,
    pack_count: u64,
    packed_member_count: u64,
    packed_logical_bytes: u64,
    stored_pack_bytes: u64,
    pack_metadata_bytes: u64,
    total_physical_bytes: u64,
    storage_amplification_bps: u64,
    total_usage_batch_count: u64,
    packed_usage_batch_count: u64,
    whole_object_fallback_amplification_bps: Option<Distribution>,
    pack_bytes: Option<Distribution>,
    pack_members: Option<Distribution>,
}

struct PhysicalDistributions {
    total_usage_batch_count: u64,
    packed_usage_batch_count: u64,
    whole_object_fallback_amplification_bps: Option<Distribution>,
    pack_bytes: Option<Distribution>,
    pack_members: Option<Distribution>,
}

#[derive(Serialize)]
struct AccessWorkloadReport {
    access_shape_name: String,
    event_window: String,
    selection_count: u64,
    selected_logical_bytes: Option<Distribution>,
    request_count: Option<Distribution>,
    fetched_bytes: Option<Distribution>,
    fetch_amplification_bps: Option<Distribution>,
}

#[derive(Serialize)]
struct Distribution {
    count: u64,
    total: u64,
    minimum: u64,
    p50: u64,
    p90: u64,
    p99: u64,
    maximum: u64,
}

#[derive(Serialize)]
struct CompleteMarker {
    schema: String,
    report_sha256: String,
    logical_root_sha256: String,
    physical_plan_sha256: String,
    physical_policy_sha256: String,
    persisted_file_count_before_marker: u64,
    persisted_bytes_before_marker: u64,
}

/// Builds and persists one complete local dry-plan evidence directory.
///
/// No raw body is opened and no network, credential, D1, R2, cloud-drive, or
/// lifecycle operation is available on this path.
pub(super) fn run(options: &DryPlanOptions) -> Result<PathBuf> {
    let started = Instant::now();
    let (manifest, manifest_body, manifest_sha256) = read_manifest(&options.manifest)?;

    let layout_started = Instant::now();
    let registry = layout_registry().context("build Hyperliquid backup layout registry")?;
    let layout_groups = evaluate_generation_layout_groups(&manifest)
        .context("evaluate exact Hyperliquid generation layouts")?
        .into_iter()
        .map(|group| LayoutGroup {
            plan: group.plan,
            members: group.members,
        })
        .collect();
    let layout_elapsed = layout_started.elapsed();

    let index_started = Instant::now();
    let logical_index = build_logical_index(
        &LogicalIndexRequest {
            backup_set_id: manifest.generation_id.clone(),
            layout_registry: registry,
            layout_groups,
            policy: LogicalIndexPolicy::production_v1(),
        },
        None,
    )
    .context("build complete portable logical index")?;
    let logical_members =
        read_logical_members(&logical_index).context("read validated complete logical members")?;
    let index_elapsed = index_started.elapsed();

    let physical_started = Instant::now();
    let base_policy = physical_policy(options)?;
    let expected_new_member_root = physical_new_member_root(&logical_members)
        .context("compute exact physical new-member root")?;
    let (policy, physical, upload_lane_calibration) = plan_for_upload_lanes(
        &logical_index.root_sha256,
        &expected_new_member_root,
        &logical_members,
        base_policy,
        options.target_pack_mib,
        options.target_upload_objects,
    )?;
    let physical_elapsed = physical_started.elapsed();

    let access_started = Instant::now();
    let access_workloads = if options.assume_exact_range_reads {
        Some(access_workload_reports(
            &physical.plan,
            &logical_members,
            &policy,
        )?)
    } else {
        None
    };
    let access_elapsed = access_started.elapsed();

    let report = build_report(
        &manifest,
        &manifest_body,
        manifest_sha256,
        &logical_members,
        &logical_index,
        &physical,
        policy.clone(),
        upload_lane_calibration,
        access_workloads,
        TimingReport {
            unit: "milliseconds".to_owned(),
            layout: millis(layout_elapsed)?,
            logical_index: millis(index_elapsed)?,
            physical_plan: millis(physical_elapsed)?,
            access_workloads: millis(access_elapsed)?,
            total_planning: millis(started.elapsed())?,
        },
        options.assume_exact_range_reads,
    )?;
    persist_evidence(
        &options.output_dir,
        &manifest_body,
        &logical_index,
        &physical,
        &policy,
        &report,
    )?;
    Ok(options.output_dir.join("report.json"))
}

fn physical_policy(options: &DryPlanOptions) -> Result<PhysicalPlanPolicy> {
    let capability_generation = if options.assume_exact_range_reads {
        "dry-calibration/assumed-exact-range-v2"
    } else {
        "dry-calibration/whole-fetch-v2"
    };
    let maximum_object_bytes = mib(options.maximum_object_mib, "maximum object")?;
    let maximum_range_bytes = mib(options.maximum_range_mib, "maximum range")?;
    let capability_body = serde_json::to_vec(&DryCapabilityProjection {
        schema: "carrack-dry-destination-capability/v2",
        generation: capability_generation,
        maximum_object_bytes,
        exact_range_reads: options.assume_exact_range_reads,
        maximum_range_bytes: options
            .assume_exact_range_reads
            .then_some(maximum_range_bytes),
    })
    .context("encode dry destination capability projection")?;
    let mut policy = PhysicalPlanPolicy::range_aware_v5(DestinationCapabilities {
        generation: capability_generation.to_owned(),
        capability_digest: sha256(&capability_body),
        maximum_object_bytes,
        exact_range_reads: options.assume_exact_range_reads,
        maximum_range_bytes: options
            .assume_exact_range_reads
            .then_some(maximum_range_bytes),
    });
    policy.maximum_pack_bytes = mib(options.maximum_pack_mib, "maximum pack")?;
    policy.target_pack_bytes = policy.target_pack_bytes.min(policy.maximum_pack_bytes);
    policy.maximum_pack_members = options.maximum_pack_members;
    policy.standalone_threshold_bytes =
        mib(options.standalone_threshold_mib, "standalone threshold")?;
    policy.allow_cross_usage_batch_packs = options.assume_exact_range_reads;
    Ok(policy)
}

fn plan_for_upload_lanes(
    logical_root_sha256: &str,
    expected_new_member_root: &str,
    members: &[carrack_backup_index::LogicalMemberRecord],
    mut policy: PhysicalPlanPolicy,
    fixed_target_pack_mib: Option<u64>,
    target_upload_objects: u32,
) -> Result<(
    PhysicalPlanPolicy,
    PhysicalPlanArtifact,
    UploadLaneCalibrationReport,
)> {
    ensure!(
        (1..=MAX_UPLOAD_OBJECT_TARGET).contains(&target_upload_objects),
        "target upload objects must be between 1 and {MAX_UPLOAD_OBJECT_TARGET}"
    );
    if let Some(target_pack_mib) = fixed_target_pack_mib {
        policy.target_pack_bytes = mib(target_pack_mib, "target pack")?;
        let physical = plan_physical_members(&PhysicalPlanRequest {
            logical_root_sha256: logical_root_sha256.to_owned(),
            predecessor_replica_root_sha256: None,
            expected_new_member_root: expected_new_member_root.to_owned(),
            new_members: members.to_vec(),
            policy: policy.clone(),
        })
        .context("build fixed-target physical plan")?;
        let count = physical.plan.content_object_count;
        let parallel_count = parallel_data_object_count(&physical.plan, target_upload_objects)
            .context("count fixed-target parallel data objects")?;
        return Ok((
            policy.clone(),
            physical,
            UploadLaneCalibrationReport {
                mode: "fixed_pack_target".to_owned(),
                outcome: "fixed_override".to_owned(),
                requested_parallel_data_objects: None,
                baseline_target_pack_bytes: policy.target_pack_bytes,
                baseline_content_object_count: count,
                baseline_parallel_data_object_count: parallel_count,
                selected_target_pack_bytes: policy.target_pack_bytes,
                selected_content_object_count: count,
                selected_parallel_data_object_count: parallel_count,
                target_satisfied: None,
                plan_evaluations: 1,
            },
        ));
    }

    let calibrated = plan_physical_members_for_upload_lanes(
        &PhysicalPlanRequest {
            logical_root_sha256: logical_root_sha256.to_owned(),
            predecessor_replica_root_sha256: None,
            expected_new_member_root: expected_new_member_root.to_owned(),
            new_members: members.to_vec(),
            policy,
        },
        target_upload_objects,
    )
    .context("calibrate deterministic physical plan for upload lanes")?;
    let report = adaptive_calibration_report(&calibrated.calibration);
    Ok((calibrated.policy, calibrated.physical, report))
}

fn adaptive_calibration_report(calibration: &UploadLaneCalibration) -> UploadLaneCalibrationReport {
    UploadLaneCalibrationReport {
        mode: "adaptive_upload_lanes".to_owned(),
        outcome: calibration.outcome.clone(),
        requested_parallel_data_objects: Some(calibration.requested_parallel_data_objects),
        baseline_target_pack_bytes: calibration.baseline_target_pack_bytes,
        baseline_content_object_count: calibration.baseline_content_object_count,
        baseline_parallel_data_object_count: calibration.baseline_parallel_data_object_count,
        selected_target_pack_bytes: calibration.selected_target_pack_bytes,
        selected_content_object_count: calibration.selected_content_object_count,
        selected_parallel_data_object_count: calibration.selected_parallel_data_object_count,
        target_satisfied: Some(calibration.target_satisfied),
        plan_evaluations: calibration.plan_evaluations,
    }
}
#[allow(clippy::too_many_arguments)]
fn build_report(
    manifest: &GenerationManifest,
    manifest_body: &[u8],
    manifest_sha256: String,
    members: &[carrack_backup_index::LogicalMemberRecord],
    logical_index: &LogicalIndex,
    physical: &PhysicalPlanArtifact,
    policy: PhysicalPlanPolicy,
    upload_lane_calibration: UploadLaneCalibrationReport,
    access_workloads: Option<Vec<AccessWorkloadReport>>,
    timing: TimingReport,
    assumed_exact_range: bool,
) -> Result<DryPlanReport> {
    let manifest_bytes = len_u64(manifest_body.len(), "manifest")?;
    let member_bytes = distribution(members.iter().map(|member| member.bytes).collect())?;
    let logical_index_report = logical_index_report(logical_index, members)?;
    let physical_plan_report = physical_plan_report(&physical.plan, physical.body.len(), members)?;
    Ok(DryPlanReport {
        schema: REPORT_SCHEMA.to_owned(),
        generated_at: Utc::now().to_rfc3339(),
        scenario: ScenarioReport {
            provider: "hyperliquid".to_owned(),
            destination_capability_generation: policy.destination.generation.clone(),
            destination_capability_digest: policy.destination.capability_digest.clone(),
            exact_range_reads_assumed_not_verified: assumed_exact_range,
            cloud_io_performed: false,
            lifecycle_authority_exercised: false,
        },
        source: SourceReport {
            generation_manifest_schema: manifest.schema.clone(),
            generation_id: manifest.generation_id.clone(),
            generation_status: generation_status(manifest.status).to_owned(),
            generation_manifest_sha256: manifest_sha256,
            generation_manifest_bytes: manifest_bytes,
            source_code_revision: manifest.code_revision.clone(),
            source_code_dirty: manifest.code_dirty,
            member_count: manifest.verification.artifact_count,
            logical_bytes: manifest.verification.total_bytes,
            member_bytes,
        },
        timing,
        process: ProcessReport {
            linux_peak_rss_bytes: linux_peak_rss_bytes(),
        },
        logical_index: logical_index_report,
        physical_plan: PhysicalPlanReport {
            plan_sha256: physical.sha256.clone(),
            ..physical_plan_report
        },
        upload_lane_calibration,
        access_workloads,
        physical_policy: policy,
    })
}

fn logical_index_report(
    index: &LogicalIndex,
    members: &[carrack_backup_index::LogicalMemberRecord],
) -> Result<LogicalIndexReport> {
    let root_bytes = len_u64(index.root_body.len(), "logical root")?;
    let page_bytes = sum_usize_lengths(index.pages.iter().map(|page| page.body.len()), "pages")?;
    let compressed_shard_bytes = sum_usize_lengths(
        index.shards.iter().map(|shard| shard.stored_body.len()),
        "compressed shards",
    )?;
    let uncompressed_shard_bytes = index.shards.iter().try_fold(0_u64, |total, shard| {
        total
            .checked_add(shard.descriptor.uncompressed_bytes)
            .context("uncompressed shard byte total overflow")
    })?;
    let complete_portable_index_bytes = root_bytes
        .checked_add(page_bytes)
        .and_then(|bytes| bytes.checked_add(compressed_shard_bytes))
        .context("portable index byte total overflow")?;
    let provider_layouts = members
        .iter()
        .map(|member| {
            (
                member.provider_id.clone(),
                member.source_dataset_id.clone(),
                member.provider_schema_id.clone(),
                member.layout_revision.clone(),
                member.layout_spec_digest.clone(),
            )
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(
            |(
                provider_id,
                source_dataset_id,
                provider_schema_id,
                layout_revision,
                layout_spec_digest,
            )| ProviderLayoutReport {
                provider_id,
                source_dataset_id,
                provider_schema_id,
                layout_revision,
                layout_spec_digest,
            },
        )
        .collect();
    Ok(LogicalIndexReport {
        root_sha256: index.root_sha256.clone(),
        source_membership_root: index.root.source_membership_root.clone(),
        layout_registry_root: index.root.layout_registry_root.clone(),
        logical_manifest_root: index.root.logical_manifest_root.clone(),
        provider_layouts,
        member_count: index.root.member_count,
        logical_bytes: index.root.total_logical_bytes,
        shard_count: index.root.shard_count,
        page_count: index.root.page_count,
        root_bytes,
        page_bytes,
        compressed_shard_bytes,
        uncompressed_shard_bytes,
        complete_portable_index_bytes,
        shard_compression_bps: ratio_bps(compressed_shard_bytes, uncompressed_shard_bytes)?,
    })
}

fn physical_plan_report(
    plan: &PhysicalPlan,
    plan_bytes: usize,
    members: &[carrack_backup_index::LogicalMemberRecord],
) -> Result<PhysicalPlanReport> {
    let standalone_bytes = sum_u64(
        plan.standalone_objects.iter().map(|object| object.bytes),
        "standalone bytes",
    )?;
    let extent_bytes = sum_u64(
        plan.extent_objects.iter().map(|extent| extent.length),
        "extent bytes",
    )?;
    let extent_members: BTreeSet<_> = plan
        .extent_objects
        .iter()
        .map(|extent| extent.logical_member_id.as_str())
        .collect();
    let packed_member_count = plan.packs.iter().try_fold(0_u64, |total, pack| {
        total
            .checked_add(len_u64(pack.members.len(), "packed members")?)
            .context("packed member count overflow")
    })?;
    let packed_logical_bytes = sum_u64(
        plan.packs.iter().map(|pack| pack.member_payload_bytes),
        "packed logical bytes",
    )?;
    let stored_pack_bytes = sum_u64(
        plan.packs.iter().map(|pack| pack.complete_pack_bytes),
        "stored pack bytes",
    )?;
    let pack_metadata_bytes = stored_pack_bytes
        .checked_sub(packed_logical_bytes)
        .context("stored pack bytes are smaller than member payloads")?;
    let total_physical_bytes = standalone_bytes
        .checked_add(extent_bytes)
        .and_then(|bytes| bytes.checked_add(stored_pack_bytes))
        .context("total physical bytes overflow")?;

    let distributions = physical_distributions(plan, members)?;

    Ok(PhysicalPlanReport {
        plan_sha256: String::new(),
        plan_bytes: len_u64(plan_bytes, "physical plan")?,
        new_member_root: plan.new_member_root.clone(),
        new_member_count: plan.new_member_count,
        logical_bytes: plan.new_logical_bytes,
        content_object_count: plan.content_object_count,
        standalone_object_count: len_u64(plan.standalone_objects.len(), "standalone objects")?,
        standalone_bytes,
        extent_object_count: len_u64(plan.extent_objects.len(), "extent objects")?,
        extent_member_count: len_u64(extent_members.len(), "extent members")?,
        extent_bytes,
        pack_count: len_u64(plan.packs.len(), "packs")?,
        packed_member_count,
        packed_logical_bytes,
        stored_pack_bytes,
        pack_metadata_bytes,
        total_physical_bytes,
        storage_amplification_bps: ratio_bps(total_physical_bytes, plan.new_logical_bytes)?,
        total_usage_batch_count: distributions.total_usage_batch_count,
        packed_usage_batch_count: distributions.packed_usage_batch_count,
        whole_object_fallback_amplification_bps: distributions
            .whole_object_fallback_amplification_bps,
        pack_bytes: distributions.pack_bytes,
        pack_members: distributions.pack_members,
    })
}

fn physical_distributions(
    plan: &PhysicalPlan,
    members: &[carrack_backup_index::LogicalMemberRecord],
) -> Result<PhysicalDistributions> {
    let mut packed_usage: BTreeMap<Vec<_>, (u64, u64)> = BTreeMap::new();
    for pack in &plan.packs {
        let mut in_pack: BTreeMap<Vec<_>, u64> = BTreeMap::new();
        for member in &pack.members {
            let bytes = in_pack.entry(member.usage_batch_tuple.clone()).or_insert(0);
            *bytes = bytes
                .checked_add(member.length)
                .context("per-pack usage bytes overflow")?;
        }
        for (usage, logical_bytes) in in_pack {
            let aggregate = packed_usage.entry(usage).or_insert((0, 0));
            aggregate.0 = aggregate
                .0
                .checked_add(pack.complete_pack_bytes)
                .context("usage fallback bytes overflow")?;
            aggregate.1 = aggregate
                .1
                .checked_add(logical_bytes)
                .context("usage logical bytes overflow")?;
        }
    }
    let all_usage: BTreeSet<_> = members
        .iter()
        .map(|member| member.usage_batch_tuple.clone())
        .collect();
    Ok(PhysicalDistributions {
        total_usage_batch_count: len_u64(all_usage.len(), "usage batches")?,
        packed_usage_batch_count: len_u64(packed_usage.len(), "packed usage batches")?,
        whole_object_fallback_amplification_bps: distribution(
            packed_usage
                .values()
                .map(|(fetched, logical)| ratio_bps(*fetched, *logical))
                .collect::<Result<Vec<_>>>()?,
        )?,
        pack_bytes: distribution(
            plan.packs
                .iter()
                .map(|pack| pack.complete_pack_bytes)
                .collect(),
        )?,
        pack_members: distribution(
            plan.packs
                .iter()
                .map(|pack| len_u64(pack.members.len(), "pack members"))
                .collect::<Result<Vec<_>>>()?,
        )?,
    })
}

fn access_workload_reports(
    plan: &PhysicalPlan,
    members: &[carrack_backup_index::LogicalMemberRecord],
    physical_policy: &PhysicalPlanPolicy,
) -> Result<Vec<AccessWorkloadReport>> {
    let fetch_members = planned_fetch_members(plan, members)?;
    let mut groups: BTreeMap<
        (String, String, Vec<carrack_backup_layout::ScalarValue>, i64),
        Vec<FetchMember>,
    > = BTreeMap::new();
    for member in members {
        let fetch = fetch_members
            .get(&member.logical_member_id)
            .context("physical plan omitted a logical member from fetch calibration")?;
        let utc_day = member.event_start_utc_ns.div_euclid(86_400_000_000_000);
        for access in &member.access_keys {
            groups
                .entry((
                    member.layout_revision.clone(),
                    access.name.clone(),
                    access.exact_match_tuple.clone(),
                    utc_day,
                ))
                .or_default()
                .push(fetch.clone());
        }
    }
    let fetch_policy = FetchPlanPolicy::exact_range_v1(
        physical_policy.destination.generation.clone(),
        physical_policy.destination.capability_digest.clone(),
        physical_policy
            .destination
            .maximum_range_bytes
            .context("exact-Range fetch calibration requires a maximum Range length")?,
    );
    let mut by_shape: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for ((_, shape, _, _), selected) in groups {
        let artifact = plan_member_fetches(&selected, &fetch_policy)
            .context("plan provider-declared access workload")?;
        by_shape.entry(shape).or_default().push((
            artifact.plan.selected_logical_bytes,
            artifact.plan.request_count,
            artifact.plan.fetched_bytes,
            u64::from(artifact.plan.fetch_amplification_bps),
        ));
    }
    by_shape
        .into_iter()
        .map(|(access_shape_name, selections)| {
            Ok(AccessWorkloadReport {
                access_shape_name,
                event_window: "one_utc_day".to_owned(),
                selection_count: len_u64(selections.len(), "access selections")?,
                selected_logical_bytes: distribution(
                    selections.iter().map(|selection| selection.0).collect(),
                )?,
                request_count: distribution(
                    selections.iter().map(|selection| selection.1).collect(),
                )?,
                fetched_bytes: distribution(
                    selections.iter().map(|selection| selection.2).collect(),
                )?,
                fetch_amplification_bps: distribution(
                    selections.iter().map(|selection| selection.3).collect(),
                )?,
            })
        })
        .collect()
}

fn planned_fetch_members(
    plan: &PhysicalPlan,
    members: &[carrack_backup_index::LogicalMemberRecord],
) -> Result<BTreeMap<String, FetchMember>> {
    let mut locations = BTreeMap::new();
    for empty in &plan.empty_members {
        insert_fetch_member(
            &mut locations,
            FetchMember {
                logical_member_id: empty.logical_member_id.clone(),
                logical_bytes: 0,
                storage: MemberStorageLocation::Empty,
            },
        )?;
    }
    for standalone in &plan.standalone_objects {
        insert_fetch_member(
            &mut locations,
            FetchMember {
                logical_member_id: standalone.logical_member_id.clone(),
                logical_bytes: standalone.bytes,
                storage: MemberStorageLocation::Standalone {
                    object: ContentObjectRef {
                        stored_sha256: standalone.sha256.clone(),
                        stored_bytes: standalone.bytes,
                        remote_identity_digest: standalone.sha256.clone(),
                    },
                },
            },
        )?;
    }
    for pack in &plan.packs {
        let object = ContentObjectRef {
            stored_sha256: pack.pack_plan_digest.clone(),
            stored_bytes: pack.complete_pack_bytes,
            remote_identity_digest: pack.pack_plan_digest.clone(),
        };
        for member in &pack.members {
            insert_fetch_member(
                &mut locations,
                FetchMember {
                    logical_member_id: member.logical_member_id.clone(),
                    logical_bytes: member.length,
                    storage: MemberStorageLocation::PackRange {
                        object: object.clone(),
                        offset: member.offset,
                        length: member.length,
                    },
                },
            )?;
        }
    }
    let mut extents_by_member = BTreeMap::new();
    for extent in &plan.extent_objects {
        extents_by_member
            .entry(extent.logical_member_id.clone())
            .or_insert_with(Vec::new)
            .push(extent);
    }
    let bytes_by_member: BTreeMap<_, _> = members
        .iter()
        .map(|member| (member.logical_member_id.as_str(), member.bytes))
        .collect();
    for (logical_member_id, mut extents) in extents_by_member {
        extents.sort_by_key(|extent| extent.ordinal);
        let logical_bytes = *bytes_by_member
            .get(logical_member_id.as_str())
            .context("extent plan references an unknown logical member")?;
        insert_fetch_member(
            &mut locations,
            FetchMember {
                logical_member_id,
                logical_bytes,
                storage: MemberStorageLocation::OrderedExtents {
                    extents: extents
                        .into_iter()
                        .map(|extent| StoredExtent {
                            object: ContentObjectRef {
                                stored_sha256: extent.extent_plan_digest.clone(),
                                stored_bytes: extent.length,
                                remote_identity_digest: extent.extent_plan_digest.clone(),
                            },
                            offset: 0,
                            length: extent.length,
                        })
                        .collect(),
                },
            },
        )?;
    }
    ensure!(
        locations.len() == members.len(),
        "physical plan does not cover exact logical membership for fetch calibration"
    );
    Ok(locations)
}

fn insert_fetch_member(
    locations: &mut BTreeMap<String, FetchMember>,
    member: FetchMember,
) -> Result<()> {
    ensure!(
        locations
            .insert(member.logical_member_id.clone(), member)
            .is_none(),
        "physical plan assigns one logical member more than once"
    );
    Ok(())
}

fn persist_evidence(
    output_dir: &Path,
    manifest_body: &[u8],
    logical_index: &LogicalIndex,
    physical: &PhysicalPlanArtifact,
    physical_policy: &PhysicalPlanPolicy,
    report: &DryPlanReport,
) -> Result<()> {
    if let Some(parent) = output_dir.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create dry-plan parent {}", parent.display()))?;
    }
    fs::create_dir(output_dir).with_context(|| {
        format!(
            "create new dry-plan evidence directory {}",
            output_dir.display()
        )
    })?;
    let pages_dir = output_dir.join("logical/pages");
    let shards_dir = output_dir.join("logical/shards");
    fs::create_dir_all(&pages_dir).context("create logical page evidence directory")?;
    fs::create_dir_all(&shards_dir).context("create logical shard evidence directory")?;

    let mut persisted_file_count = 0_u64;
    let mut persisted_bytes = 0_u64;
    persist_counted(
        &output_dir.join("source-manifest.json"),
        manifest_body,
        &mut persisted_file_count,
        &mut persisted_bytes,
    )?;
    persist_counted(
        &output_dir.join("logical/root.json"),
        &logical_index.root_body,
        &mut persisted_file_count,
        &mut persisted_bytes,
    )?;
    for page in &logical_index.pages {
        persist_counted(
            &pages_dir.join(format!(
                "{:08}-{}.json",
                page.descriptor.sequence, page.descriptor.page_sha256
            )),
            &page.body,
            &mut persisted_file_count,
            &mut persisted_bytes,
        )?;
    }
    for shard in &logical_index.shards {
        persist_counted(
            &shards_dir.join(format!("{}.jsonl.zst", shard.descriptor.stored_sha256)),
            &shard.stored_body,
            &mut persisted_file_count,
            &mut persisted_bytes,
        )?;
    }
    persist_counted(
        &output_dir.join("physical-plan.json"),
        &physical.body,
        &mut persisted_file_count,
        &mut persisted_bytes,
    )?;
    let physical_policy_body =
        serde_json::to_vec(physical_policy).context("encode exact physical policy")?;
    persist_counted(
        &output_dir.join("physical-policy.json"),
        &physical_policy_body,
        &mut persisted_file_count,
        &mut persisted_bytes,
    )?;
    let report_body = pretty_json(report)?;
    persist_counted(
        &output_dir.join("report.json"),
        &report_body,
        &mut persisted_file_count,
        &mut persisted_bytes,
    )?;
    let marker = CompleteMarker {
        schema: COMPLETE_SCHEMA.to_owned(),
        report_sha256: sha256(&report_body),
        logical_root_sha256: logical_index.root_sha256.clone(),
        physical_plan_sha256: physical.sha256.clone(),
        physical_policy_sha256: sha256(&physical_policy_body),
        persisted_file_count_before_marker: persisted_file_count,
        persisted_bytes_before_marker: persisted_bytes,
    };
    write_new(&output_dir.join("COMPLETE.json"), &pretty_json(&marker)?)?;
    sync_directory(&pages_dir)?;
    sync_directory(&shards_dir)?;
    sync_directory(&output_dir.join("logical"))?;
    sync_directory(output_dir)?;
    Ok(())
}

fn read_manifest(path: &Path) -> Result<(GenerationManifest, Vec<u8>, String)> {
    let path_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect generation manifest {}", path.display()))?;
    ensure!(
        path_metadata.file_type().is_file() && !path_metadata.file_type().is_symlink(),
        "generation manifest must be a regular non-symlink file"
    );
    ensure!(
        path_metadata.len() <= MAX_MANIFEST_BYTES,
        "generation manifest exceeds {MAX_MANIFEST_BYTES} bytes"
    );
    let mut file =
        File::open(path).with_context(|| format!("open generation manifest {}", path.display()))?;
    let mut body = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut body)
        .with_context(|| format!("read generation manifest {}", path.display()))?;
    ensure!(
        len_u64(body.len(), "generation manifest")? <= MAX_MANIFEST_BYTES,
        "generation manifest grew beyond the hard bound while reading"
    );
    ensure!(
        file.metadata()?.len() == path_metadata.len()
            && len_u64(body.len(), "generation manifest")? == path_metadata.len(),
        "generation manifest changed while reading"
    );
    let digest = sha256(&body);
    let manifest = serde_json::from_slice(&body).context("decode exact generation manifest")?;
    Ok((manifest, body, digest))
}

fn persist_counted(
    path: &Path,
    body: &[u8],
    file_count: &mut u64,
    byte_count: &mut u64,
) -> Result<()> {
    write_new(path, body)?;
    *file_count = file_count
        .checked_add(1)
        .context("persisted evidence file count overflow")?;
    *byte_count = byte_count
        .checked_add(len_u64(body.len(), "persisted evidence")?)
        .context("persisted evidence byte count overflow")?;
    Ok(())
}

fn write_new(path: &Path, body: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create immutable dry-plan artifact {}", path.display()))?;
    file.write_all(body)
        .with_context(|| format!("write dry-plan artifact {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("fsync dry-plan artifact {}", path.display()))?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("open evidence directory {}", path.display()))?
        .sync_all()
        .with_context(|| format!("fsync evidence directory {}", path.display()))
}

fn pretty_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut body = serde_json::to_vec_pretty(value).context("encode dry-plan evidence")?;
    body.push(b'\n');
    Ok(body)
}

fn distribution(mut values: Vec<u64>) -> Result<Option<Distribution>> {
    if values.is_empty() {
        return Ok(None);
    }
    values.sort_unstable();
    let total = sum_u64(values.iter().copied(), "distribution total")?;
    let count = len_u64(values.len(), "distribution count")?;
    Ok(Some(Distribution {
        count,
        total,
        minimum: values[0],
        p50: percentile(&values, 50),
        p90: percentile(&values, 90),
        p99: percentile(&values, 99),
        maximum: values[values.len() - 1],
    }))
}

fn percentile(values: &[u64], percentile: usize) -> u64 {
    let index = values.len().saturating_sub(1).saturating_mul(percentile) / 100;
    values[index]
}

fn ratio_bps(numerator: u64, denominator: u64) -> Result<u64> {
    ensure!(denominator > 0, "ratio denominator must be positive");
    let scaled = u128::from(numerator)
        .checked_mul(10_000)
        .context("basis-point numerator overflow")?;
    let rounded = scaled
        .checked_add(u128::from(denominator) - 1)
        .context("basis-point rounding overflow")?
        / u128::from(denominator);
    u64::try_from(rounded).context("basis-point ratio conversion overflow")
}

fn sum_u64(mut values: impl Iterator<Item = u64>, context: &str) -> Result<u64> {
    values.try_fold(0_u64, |total, value| {
        total
            .checked_add(value)
            .with_context(|| format!("{context} overflow"))
    })
}

fn sum_usize_lengths(mut values: impl Iterator<Item = usize>, context: &str) -> Result<u64> {
    values.try_fold(0_u64, |total, value| {
        total
            .checked_add(len_u64(value, context)?)
            .with_context(|| format!("{context} overflow"))
    })
}

fn len_u64(length: usize, context: &str) -> Result<u64> {
    u64::try_from(length).with_context(|| format!("{context} length conversion overflow"))
}

fn mib(value: u64, context: &str) -> Result<u64> {
    value
        .checked_mul(MIB)
        .with_context(|| format!("{context} MiB conversion overflow"))
}

fn millis(duration: Duration) -> Result<u64> {
    u64::try_from(duration.as_millis()).context("planning duration conversion overflow")
}

const fn generation_status(status: GenerationStatus) -> &'static str {
    match status {
        GenerationStatus::Exploratory => "exploratory",
        GenerationStatus::Qualified => "qualified",
    }
}

fn linux_peak_rss_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let kib = status.lines().find_map(|line| {
        let value = line.strip_prefix("VmHWM:")?.trim();
        value.strip_suffix("kB")?.trim().parse::<u64>().ok()
    })?;
    kib.checked_mul(1024)
}

fn sha256(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

#[cfg(test)]
mod tests {
    use super::{DryPlanOptions, physical_policy, run, sha256};
    use carrack_core::generation::{
        GenerationArtifact, GenerationManifest, GenerationStatus, GenerationVerification,
        MANIFEST_SCHEMA,
    };
    use std::fs;

    fn artifact(market: &str, digest: char) -> GenerationArtifact {
        GenerationArtifact {
            dataset: "hyperliquid_all_dex_perp_orderbook_1m".to_owned(),
            relative_path: format!(
                "hydromancer-reservoir/by_dex/xyz/orderbook/1m/perps/date=2026-08-01/{market}.parquet"
            ),
            format: "parquet".to_owned(),
            schema_id: "hydromancer-hyperliquid-perp-orderbook-1m/v1".to_owned(),
            event_start: "2026-08-01T00:00:00Z".to_owned(),
            event_end: "2026-08-02T00:00:00Z".to_owned(),
            bytes: 10_000,
            sha256: digest.to_string().repeat(64),
        }
    }

    #[test]
    fn dry_capability_digest_binds_the_complete_projection() {
        let mut options = DryPlanOptions {
            manifest: "unused-manifest".into(),
            output_dir: "unused-output".into(),
            target_pack_mib: Some(1),
            target_upload_objects: 4,
            maximum_pack_mib: 1,
            maximum_object_mib: 1,
            standalone_threshold_mib: 1,
            maximum_pack_members: 100,
            maximum_range_mib: 1,
            assume_exact_range_reads: true,
        };
        let first = physical_policy(&options).expect("first dry policy");
        options.maximum_object_mib = 2;
        options.maximum_pack_mib = 2;
        let second = physical_policy(&options).expect("second dry policy");

        assert_ne!(
            first.destination.capability_digest,
            second.destination.capability_digest
        );
    }

    #[test]
    fn dry_plan_persists_complete_self_contained_evidence_without_raw_io() {
        let temp = tempfile::tempdir().expect("temp directory");
        let manifest_path = temp.path().join("manifest.json");
        let artifacts = vec![artifact("AAA", 'a'), artifact("BBB", 'b')];
        let manifest = GenerationManifest {
            schema: MANIFEST_SCHEMA.to_owned(),
            generation_id: "dry-plan-fixture".to_owned(),
            provider: "hyperliquid".to_owned(),
            status: GenerationStatus::Exploratory,
            code_revision: "0".repeat(40),
            code_dirty: false,
            knowledge_cutoff: "2026-08-02T00:00:00Z".to_owned(),
            verification: GenerationVerification {
                digest_algorithm: "sha256".to_owned(),
                artifact_count: 2,
                total_bytes: 20_000,
            },
            artifacts,
        };
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).expect("manifest JSON"),
        )
        .expect("write manifest");
        let output_dir = temp.path().join("evidence");
        let report_path = run(&DryPlanOptions {
            manifest: manifest_path,
            output_dir: output_dir.clone(),
            target_pack_mib: Some(1),
            target_upload_objects: 4,
            maximum_pack_mib: 1,
            maximum_object_mib: 1,
            standalone_threshold_mib: 1,
            maximum_pack_members: 100,
            maximum_range_mib: 1,
            assume_exact_range_reads: true,
        })
        .expect("dry plan");
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(report_path).expect("report body"))
                .expect("report JSON");
        assert_eq!(report["source"]["member_count"], 2);
        assert_eq!(report["physical_plan"]["pack_count"], 1);
        assert_eq!(
            report["upload_lane_calibration"]["mode"],
            "fixed_pack_target"
        );
        assert_eq!(report["scenario"]["cloud_io_performed"], false);
        assert_eq!(
            report["scenario"]["destination_capability_generation"],
            "dry-calibration/assumed-exact-range-v2"
        );
        assert_eq!(
            report["scenario"]["exact_range_reads_assumed_not_verified"],
            true
        );
        assert_eq!(
            report["access_workloads"][1]["access_shape_name"],
            "time_major"
        );
        assert_eq!(report["access_workloads"][1]["selection_count"], 1);
        assert_eq!(report["access_workloads"][1]["request_count"]["p50"], 1);
        assert_eq!(
            report["scenario"]["destination_capability_digest"]
                .as_str()
                .map(str::len),
            Some(64)
        );
        assert_eq!(
            report["logical_index"]["layout_registry_root"]
                .as_str()
                .map(str::len),
            Some(64)
        );
        assert_eq!(
            report["logical_index"]["provider_layouts"][0]["source_dataset_id"],
            "hyperliquid_all_dex_perp_orderbook_1m"
        );
        assert!(output_dir.join("source-manifest.json").is_file());
        assert!(output_dir.join("logical/root.json").is_file());
        assert!(output_dir.join("physical-plan.json").is_file());
        assert!(output_dir.join("physical-policy.json").is_file());
        assert!(output_dir.join("COMPLETE.json").is_file());

        let second = run(&DryPlanOptions {
            manifest: output_dir.join("source-manifest.json"),
            output_dir,
            target_pack_mib: Some(1),
            target_upload_objects: 4,
            maximum_pack_mib: 1,
            maximum_object_mib: 1,
            standalone_threshold_mib: 1,
            maximum_pack_members: 100,
            maximum_range_mib: 1,
            assume_exact_range_reads: true,
        });
        assert!(second.is_err());
    }

    #[test]
    fn adaptive_plan_exposes_the_requested_parallel_upload_objects() {
        let temp = tempfile::tempdir().expect("temp directory");
        let manifest_path = temp.path().join("manifest.json");
        let artifacts = "01234567"
            .chars()
            .enumerate()
            .map(|(index, digest)| artifact(&format!("MARKET-{index}"), digest))
            .collect::<Vec<_>>();
        let manifest = GenerationManifest {
            schema: MANIFEST_SCHEMA.to_owned(),
            generation_id: "adaptive-dry-plan-fixture".to_owned(),
            provider: "hyperliquid".to_owned(),
            status: GenerationStatus::Exploratory,
            code_revision: "0".repeat(40),
            code_dirty: false,
            knowledge_cutoff: "2026-08-02T00:00:00Z".to_owned(),
            verification: GenerationVerification {
                digest_algorithm: "sha256".to_owned(),
                artifact_count: 8,
                total_bytes: 80_000,
            },
            artifacts,
        };
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).expect("manifest JSON"),
        )
        .expect("write manifest");
        let output_dir = temp.path().join("adaptive-evidence");
        let report_path = run(&DryPlanOptions {
            manifest: manifest_path,
            output_dir: output_dir.clone(),
            target_pack_mib: None,
            target_upload_objects: 4,
            maximum_pack_mib: 1,
            maximum_object_mib: 1,
            standalone_threshold_mib: 1,
            maximum_pack_members: 100,
            maximum_range_mib: 1,
            assume_exact_range_reads: true,
        })
        .expect("adaptive dry plan");
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(report_path).expect("report body"))
                .expect("report JSON");
        let policy_body = fs::read(output_dir.join("physical-policy.json")).expect("policy body");
        let policy: serde_json::Value = serde_json::from_slice(&policy_body).expect("policy JSON");
        let marker: serde_json::Value = serde_json::from_slice(
            &fs::read(output_dir.join("COMPLETE.json")).expect("complete marker"),
        )
        .expect("complete marker JSON");
        assert_eq!(report["schema"], "carrack-backup-dry-plan-report/v3");
        assert_eq!(report["physical_plan"]["content_object_count"], 4);
        assert_eq!(report["physical_plan"]["pack_count"], 4);
        assert_eq!(report["physical_plan"]["pack_members"]["minimum"], 2);
        assert_eq!(report["upload_lane_calibration"]["outcome"], "calibrated");
        assert_eq!(report["upload_lane_calibration"]["target_satisfied"], true);
        assert_eq!(
            report["upload_lane_calibration"]["baseline_content_object_count"],
            1
        );
        assert_eq!(
            policy["target_pack_bytes"],
            report["upload_lane_calibration"]["selected_target_pack_bytes"]
        );
        assert_eq!(report["access_workloads"][0]["request_count"]["maximum"], 1);
        assert_eq!(marker["physical_policy_sha256"], sha256(&policy_body));
    }
}
