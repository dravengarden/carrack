//! Publish-time compilation, deterministic merge, constraint-first sink
//! placement solver, and `plan_envelope/v2` builder for Dataset policies.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use carrack_backup_pack::{
    carrenc1_max_plaintext_for_encoded_ceiling, validate_physical_root_slug,
};
use serde::Serialize;

use super::bounds::{
    canonical_digest, resolve_tunable_bounds, validate_identifier, validate_non_empty_ascii,
};
use super::{
    ApprovedSinkPrincipal, ArchiveLifecycleMode, BackupPlacementPolicy,
    ConsumerLeaseOverflowPolicy, DATASET_POLICY_PRESET_SCHEMA, DATASET_SPEC_SCHEMA,
    DatasetPolicyError, DatasetPolicyOverrides, DatasetPolicyPreset, DatasetPolicyTemplate,
    DatasetSpec, DeliverySubscriptionPolicy, DiscardPolicyMode, EFFECTIVE_DATASET_POLICY_SCHEMA,
    EffectiveDatasetPolicy, LegDirection, MAX_ASYNC_MIRRORS, MAX_CARRENC1_ENCODED_PACK_BYTES,
    MAX_CATALOG_IDS, MAX_D1_SAFE_INTEGER, MAX_DELIVERY_SUBSCRIPTIONS, MAX_EFFECTIVE_POLICY_BYTES,
    MAX_GATING_SINKS, MAX_INVENTORY_CADENCE_DAYS, MAX_SCRUB_CYCLE_DAYS, MAX_TOPOLOGY_LEGS,
    MIN_CARRENC1_ENCODED_PACK_BYTES, NullableOverride, PLAN_ENVELOPE_V2_SCHEMA, PackingPolicy,
    PlanEnvelopeV2, Replayability, SchedulingPolicy, ScrubPolicy, SingleSinkBackupRepairMode,
    SinkAuthorityClass, SinkInventoryEntry, SinkTransportClass, StagingRetentionPolicy,
    TopologyLegPolicy,
};

const MAX_CONSUMER_LEASE_HOLD_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const CHUNK_ALIGNMENT_UNIT_BYTES: u64 = 256 * 1024;
const MAX_PACK_MEMBERS: u32 = 65_536;

/// Computes the canonical domain-separated SHA-256 digest of a `DatasetPolicyPreset`.
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if preset metadata or template invariants fail.
pub fn compile_preset_digest(preset: &DatasetPolicyPreset) -> Result<String, DatasetPolicyError> {
    validate_preset_envelope(preset)?;
    validate_merged_policy(&preset.template)?;
    let _ = resolve_tunable_bounds(
        &preset.template,
        preset
            .template
            .packing
            .compaction_target
            .max_encoded_pack_bytes,
    )?;
    canonical_digest("carrack-dataset-policy-preset/v1", preset)
}

/// Computes the canonical SHA-256 digest over every data-access destination
/// authorized by one compiled [`EffectiveDatasetPolicy`] (approved gating
/// archive principals, frozen placement sinks, async mirrors, and delivery
/// subscriptions) for cryptographic binding to out-of-band approvals.
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if serialization fails.
pub fn compute_approved_destinations_digest(
    effective: &EffectiveDatasetPolicy,
) -> Result<String, DatasetPolicyError> {
    #[derive(Serialize)]
    struct DestinationsProjection<'a> {
        approved_sink_principals: &'a [ApprovedSinkPrincipal],
        selected_placement_sinks: &'a [String],
        async_mirrors: &'a [String],
        delivery_subscriptions: &'a [DeliverySubscriptionPolicy],
    }
    canonical_digest(
        "carrack-dataset-approved-destinations/v1",
        &DestinationsProjection {
            approved_sink_principals: &effective.approved_sink_principals,
            selected_placement_sinks: &effective.selected_placement_sinks,
            async_mirrors: &effective.policy.backup.async_mirrors,
            delivery_subscriptions: &effective.policy.delivery_subscriptions,
        },
    )
}

/// Compiles a declarative [`DatasetSpec`] + pinned [`DatasetPolicyPreset`]
/// against an authoritative sink inventory snapshot into an immutable,
/// self-contained [`EffectiveDatasetPolicy`].
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if any schema, identifier, preset digest,
/// inventory integrity, cardinality, topology, quorum feasibility, CARRENC1
/// geometry, tunable bounds, or 64 KiB payload invariant fails.
pub fn compile_effective_dataset_policy(
    spec: &DatasetSpec,
    preset: &DatasetPolicyPreset,
    inventory: &[SinkInventoryEntry],
) -> Result<EffectiveDatasetPolicy, DatasetPolicyError> {
    validate_dataset_spec(spec)?;
    let actual_preset_digest = compile_preset_digest(preset)?;
    if spec.pinned_preset.preset_id != preset.preset_id
        || spec.pinned_preset.preset_revision != preset.preset_revision
        || spec.pinned_preset.preset_digest_hex != actual_preset_digest
    {
        return Err(DatasetPolicyError::PresetMismatch(format!(
            "expected ({}, rev {}, {}) but got ({}, rev {}, {})",
            spec.pinned_preset.preset_id,
            spec.pinned_preset.preset_revision,
            spec.pinned_preset.preset_digest_hex,
            preset.preset_id,
            preset.preset_revision,
            actual_preset_digest
        )));
    }

    let override_digest_hex =
        canonical_digest("carrack-dataset-policy-overrides/v1", &spec.overrides)?;
    let policy = merge_template_and_overrides(&preset.template, &spec.overrides)?;
    validate_merged_policy(&policy)?;
    validate_inventory_integrity(inventory)?;
    validate_topology_against_endpoints(&policy, inventory)?;

    let approved_sink_principals =
        resolve_approved_sink_principals(&policy.backup, &spec.physical_root_slug, inventory)?;
    let (selected_placement_sinks, effective_max_encoded_pack_bytes) =
        select_frozen_placement(&policy, &approved_sink_principals)?;
    let resolved_tunable_bounds =
        resolve_tunable_bounds(&policy, effective_max_encoded_pack_bytes)?;

    let mut catalog_ids = spec.catalog_ids.clone();
    catalog_ids.sort();

    let hard_policy_digest_hex = compute_hard_policy_digest(
        spec,
        &catalog_ids,
        &policy,
        &approved_sink_principals,
        &selected_placement_sinks,
        effective_max_encoded_pack_bytes,
    )?;
    let allowed_envelope_digest_hex = canonical_digest(
        "carrack-dataset-allowed-envelope/v1",
        &resolved_tunable_bounds,
    )?;

    let mut effective = EffectiveDatasetPolicy {
        schema: EFFECTIVE_DATASET_POLICY_SCHEMA.to_owned(),
        dataset_id: spec.dataset_id.clone(),
        archive_id: spec.archive_id.clone(),
        physical_root_slug: spec.physical_root_slug.clone(),
        catalog_ids,
        source_preset_ref: spec.pinned_preset.clone(),
        override_digest_hex,
        policy,
        resolved_tunable_bounds,
        approved_sink_principals,
        selected_placement_sinks,
        effective_max_encoded_pack_bytes,
        hard_policy_digest_hex,
        allowed_envelope_digest_hex,
        policy_content_digest_hex: String::new(),
    };
    effective.policy_content_digest_hex =
        canonical_digest("carrack-effective-dataset-policy/v1", &effective)?;
    let encoded_len = serde_json::to_vec(&effective)
        .map_err(|err| DatasetPolicyError::Serialization(err.to_string()))?
        .len();
    if encoded_len > MAX_EFFECTIVE_POLICY_BYTES {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "effective_dataset_policy_json",
            actual: encoded_len,
            limit: MAX_EFFECTIVE_POLICY_BYTES,
        });
    }
    Ok(effective)
}

/// Exact constraint-first placement solver treating `min_authoritative_replicas`,
/// `required_sinks`, `min_distinct_failure_domains`, and
/// `min_non_deletable_or_local_domains` as independent lower-bound constraints.
///
/// Searches all feasible subset sizes `k` up to [`MAX_GATING_SINKS`] (`8`) and
/// validates `CARRENC1` geometry against `compaction_target` before returning
/// the deterministically ranked winning sink IDs.
///
/// # Errors
///
/// Returns [`DatasetPolicyError::UnsatisfiableQuorum`] when no feasible subset
/// exists across the approved principals.
pub fn resolve_generation_placement(
    policy: &DatasetPolicyTemplate,
    approved_principals: &[ApprovedSinkPrincipal],
) -> Result<Vec<String>, DatasetPolicyError> {
    let (selected, _) = select_frozen_placement(policy, approved_principals)?;
    Ok(selected)
}

/// Builds a cryptographically sealed `plan_envelope/v2` outer wrapper binding
/// an existing `transfer-binding/v1` digest to one `(dataset_id, activation_seq)`
/// and its separate hard/tunable policy digests.
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if inputs fail validation or serialization fails.
pub fn compile_plan_envelope_v2(
    effective: &EffectiveDatasetPolicy,
    activation_seq: u64,
    transfer_binding_schema: &str,
    transfer_binding_digest_hex: &str,
) -> Result<PlanEnvelopeV2, DatasetPolicyError> {
    if activation_seq == 0 || activation_seq > MAX_D1_SAFE_INTEGER {
        return Err(DatasetPolicyError::InvalidField {
            field: "activation_seq",
            reason: "must be in 1..=MAX_D1_SAFE_INTEGER".to_owned(),
        });
    }
    validate_non_empty_ascii("transfer_binding_schema", transfer_binding_schema, 128)?;
    validate_sha256_hex("transfer_binding_digest_hex", transfer_binding_digest_hex)?;

    let mut env = PlanEnvelopeV2 {
        schema: PLAN_ENVELOPE_V2_SCHEMA.to_owned(),
        dataset_id: effective.dataset_id.clone(),
        activation_seq,
        hard_policy_digest_hex: effective.hard_policy_digest_hex.clone(),
        allowed_envelope_digest_hex: effective.allowed_envelope_digest_hex.clone(),
        transfer_binding_schema: transfer_binding_schema.to_owned(),
        transfer_binding_digest_hex: transfer_binding_digest_hex.to_owned(),
        envelope_digest_hex: String::new(),
    };
    env.envelope_digest_hex = canonical_digest("carrack-plan-envelope/v2", &env)?;
    Ok(env)
}

fn effective_min_replicas(backup: &BackupPlacementPolicy) -> usize {
    if backup.min_authoritative_replicas == 0 {
        return 0;
    }
    usize::from(backup.min_authoritative_replicas)
        .max(backup.required_sinks.len())
        .max(usize::from(backup.min_distinct_failure_domains))
        .max(usize::from(backup.min_non_deletable_or_local_domains))
}

fn select_frozen_placement(
    policy: &DatasetPolicyTemplate,
    approved_principals: &[ApprovedSinkPrincipal],
) -> Result<(Vec<String>, u64), DatasetPolicyError> {
    let backup = &policy.backup;
    let dataset_ceiling = policy.packing.compaction_target.max_encoded_pack_bytes;
    if backup.min_authoritative_replicas == 0 {
        return Ok((Vec::new(), dataset_ceiling));
    }
    let min_k = effective_min_replicas(backup);
    let max_k = approved_principals.len().min(MAX_GATING_SINKS);
    if min_k > max_k {
        return Err(DatasetPolicyError::UnsatisfiableQuorum(format!(
            "effective minimum replicas ({min_k}) exceeds available approved principals ({max_k})"
        )));
    }
    let req_set: BTreeSet<&str> = backup.required_sinks.iter().map(String::as_str).collect();
    let mut best: Option<(PlacementKey, Vec<String>, u64)> = None;
    let mut chosen = Vec::with_capacity(max_k);
    for target_k in min_k..=max_k {
        search_subsets(
            approved_principals,
            0,
            target_k,
            &mut chosen,
            &mut |subset| {
                if let Some((key, ids, eff_ceiling)) = evaluate_subset(policy, &req_set, subset) {
                    let replace = best.as_ref().is_none_or(|(best_key, _, _)| key < *best_key);
                    if replace {
                        best = Some((key, ids, eff_ceiling));
                    }
                }
            },
        );
    }
    best.map(|(_, ids, eff_ceiling)| (ids, eff_ceiling))
        .ok_or_else(|| {
            DatasetPolicyError::UnsatisfiableQuorum(format!(
                "no feasible placement subset satisfies required_sinks={:?}, min_replicas={}, min_domains={}, min_local_or_worm={}, and CARRENC1 pack target={}",
                backup.required_sinks,
                backup.min_authoritative_replicas,
                backup.min_distinct_failure_domains,
                backup.min_non_deletable_or_local_domains,
                policy.packing.compaction_target.target_pack_bytes
            ))
        })
}

type PlacementKey = (
    usize,
    Reverse<u64>,
    Reverse<usize>,
    Reverse<usize>,
    Vec<String>,
);

fn evaluate_subset(
    policy: &DatasetPolicyTemplate,
    req_set: &BTreeSet<&str>,
    subset: &[&ApprovedSinkPrincipal],
) -> Option<(PlacementKey, Vec<String>, u64)> {
    let backup = &policy.backup;
    if subset.len() < usize::from(backup.min_authoritative_replicas) {
        return None;
    }
    if !req_set
        .iter()
        .all(|req| subset.iter().any(|p| p.sink_id == *req))
    {
        return None;
    }
    let mut phys_keys = BTreeSet::new();
    let mut domains = BTreeSet::new();
    let mut local_or_worm_domains = BTreeSet::new();
    let mut eff_ceiling = policy.packing.compaction_target.max_encoded_pack_bytes;
    for p in subset {
        if !phys_keys.insert(p.physical_destination_key.as_str()) {
            return None;
        }
        domains.insert(p.failure_domain.as_str());
        if p.is_non_deletable_or_local {
            local_or_worm_domains.insert(p.failure_domain.as_str());
        }
        eff_ceiling = eff_ceiling.min(p.max_encoded_pack_bytes);
    }
    if domains.len() < usize::from(backup.min_distinct_failure_domains)
        || local_or_worm_domains.len() < usize::from(backup.min_non_deletable_or_local_domains)
    {
        return None;
    }
    if !(MIN_CARRENC1_ENCODED_PACK_BYTES..=MAX_CARRENC1_ENCODED_PACK_BYTES).contains(&eff_ceiling) {
        return None;
    }
    let Ok(max_plaintext) = carrenc1_max_plaintext_for_encoded_ceiling(eff_ceiling) else {
        return None;
    };
    if policy.packing.compaction_target.min_pack_bytes > max_plaintext
        || policy.packing.compaction_target.target_pack_bytes > max_plaintext
    {
        return None;
    }
    let mut ids: Vec<String> = subset.iter().map(|p| p.sink_id.clone()).collect();
    ids.sort();
    let key = (
        ids.len(),
        Reverse(eff_ceiling),
        Reverse(domains.len()),
        Reverse(local_or_worm_domains.len()),
        ids.clone(),
    );
    Some((key, ids, eff_ceiling))
}

fn search_subsets<'a, F>(
    items: &'a [ApprovedSinkPrincipal],
    start: usize,
    target_k: usize,
    chosen: &mut Vec<&'a ApprovedSinkPrincipal>,
    visit: &mut F,
) where
    F: FnMut(&[&'a ApprovedSinkPrincipal]),
{
    if chosen.len() == target_k {
        visit(chosen);
        return;
    }
    let remaining_needed = target_k - chosen.len();
    if items.len().saturating_sub(start) < remaining_needed {
        return;
    }
    for idx in start..=items.len() - remaining_needed {
        chosen.push(&items[idx]);
        search_subsets(items, idx + 1, target_k, chosen, visit);
        chosen.pop();
    }
}

fn validate_preset_envelope(preset: &DatasetPolicyPreset) -> Result<(), DatasetPolicyError> {
    if preset.schema != DATASET_POLICY_PRESET_SCHEMA {
        return Err(DatasetPolicyError::InvalidSchema {
            expected: DATASET_POLICY_PRESET_SCHEMA,
            actual: preset.schema.clone(),
        });
    }
    validate_identifier("preset_id", &preset.preset_id, 128)?;
    if preset.preset_revision == 0 || preset.preset_revision > MAX_D1_SAFE_INTEGER {
        return Err(DatasetPolicyError::InvalidField {
            field: "preset_revision",
            reason: "must be in 1..=MAX_D1_SAFE_INTEGER".to_owned(),
        });
    }
    Ok(())
}

fn validate_dataset_spec(spec: &DatasetSpec) -> Result<(), DatasetPolicyError> {
    if spec.schema != DATASET_SPEC_SCHEMA {
        return Err(DatasetPolicyError::InvalidSchema {
            expected: DATASET_SPEC_SCHEMA,
            actual: spec.schema.clone(),
        });
    }
    validate_identifier("dataset_id", &spec.dataset_id, 128)?;
    validate_archive_id(&spec.archive_id)?;
    validate_physical_root_slug(&spec.physical_root_slug).map_err(|err| {
        DatasetPolicyError::InvalidField {
            field: "physical_root_slug",
            reason: err.to_string(),
        }
    })?;
    if spec.catalog_ids.len() > MAX_CATALOG_IDS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "catalog_ids",
            actual: spec.catalog_ids.len(),
            limit: MAX_CATALOG_IDS,
        });
    }
    let mut seen_catalogs = BTreeSet::new();
    for cat in &spec.catalog_ids {
        validate_identifier("catalog_ids", cat, 128)?;
        if !seen_catalogs.insert(cat.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "catalog_ids",
                reason: format!("duplicate catalog_id [{cat}]"),
            });
        }
    }
    validate_identifier(
        "pinned_preset.preset_id",
        &spec.pinned_preset.preset_id,
        128,
    )?;
    if spec.pinned_preset.preset_revision == 0
        || spec.pinned_preset.preset_revision > MAX_D1_SAFE_INTEGER
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "pinned_preset.preset_revision",
            reason: "must be in 1..=MAX_D1_SAFE_INTEGER".to_owned(),
        });
    }
    validate_sha256_hex(
        "pinned_preset.preset_digest_hex",
        &spec.pinned_preset.preset_digest_hex,
    )
}

fn merge_template_and_overrides(
    base: &DatasetPolicyTemplate,
    ov: &DatasetPolicyOverrides,
) -> Result<DatasetPolicyTemplate, DatasetPolicyError> {
    let mut out = base.clone();
    if let Some(v) = ov.replayability {
        out.replayability = v;
    }
    if let Some(v) = ov.ingest_mode {
        out.ingest_mode = v;
    }
    if let Some(ref v) = ov.layout_spec_ref {
        out.layout_spec_ref.clone_from(v);
    }
    if let Some(ref v) = ov.packing {
        out.packing = v.clone();
    }
    apply_backup_overrides(&mut out.backup, ov);
    apply_scheduling_overrides(&mut out.scheduling, ov)?;
    apply_delivery_overrides(&mut out.delivery_subscriptions, ov)?;
    if let Some(ref v) = ov.retention {
        out.retention = v.clone();
    }
    if let Some(ref v) = ov.scrub {
        out.scrub = v.clone();
    }
    if let Some(ref v) = ov.slo_cost {
        out.slo_cost = v.clone();
    }
    match ov.tunable_bounds {
        NullableOverride::Keep => {}
        NullableOverride::Clear => out.tunable_bounds = None,
        NullableOverride::Set { ref value } => out.tunable_bounds = Some(value.clone()),
    }
    Ok(out)
}

fn apply_backup_overrides(backup: &mut BackupPlacementPolicy, ov: &DatasetPolicyOverrides) {
    if let Some(ref v) = ov.required_sinks {
        backup.required_sinks.clone_from(v);
    }
    match ov.candidate_selector {
        NullableOverride::Keep => {}
        NullableOverride::Clear => backup.candidate_selector = None,
        NullableOverride::Set { ref value } => backup.candidate_selector = Some(value.clone()),
    }
    if let Some(v) = ov.min_authoritative_replicas {
        backup.min_authoritative_replicas = v;
    }
    if let Some(v) = ov.min_distinct_failure_domains {
        backup.min_distinct_failure_domains = v;
    }
    if let Some(v) = ov.min_non_deletable_or_local_domains {
        backup.min_non_deletable_or_local_domains = v;
    }
    if let Some(v) = ov.allow_managed_third_party_issuer {
        backup.allow_managed_third_party_issuer = v;
    }
    if let Some(v) = ov.drive_checksum_plus_envelope_verify {
        backup.drive_checksum_plus_envelope_verify = v;
    }
    match ov.discard_policy {
        NullableOverride::Keep => {}
        NullableOverride::Clear => backup.discard_policy = None,
        NullableOverride::Set { ref value } => backup.discard_policy = Some(value.clone()),
    }
    match ov.single_sink_recovery {
        NullableOverride::Keep => {}
        NullableOverride::Clear => backup.single_sink_recovery = None,
        NullableOverride::Set { ref value } => backup.single_sink_recovery = Some(value.clone()),
    }
    if let Some(ref v) = ov.async_mirrors {
        backup.async_mirrors.clone_from(v);
    }
    if let Some(ref v) = ov.read_preference {
        backup.read_preference.clone_from(v);
    }
    backup.required_sinks.sort();
    backup.async_mirrors.sort();
}

fn apply_scheduling_overrides(
    sched: &mut SchedulingPolicy,
    ov: &DatasetPolicyOverrides,
) -> Result<(), DatasetPolicyError> {
    if let Some(ref v) = ov.executor_pool_id {
        sched.executor_pool_id.clone_from(v);
    }
    if let Some(v) = ov.priority_class {
        sched.priority_class = v;
    }
    if let Some(ref v) = ov.quota_share {
        sched.quota_share = v.clone();
    }
    let mut legs: BTreeMap<String, TopologyLegPolicy> = BTreeMap::new();
    for leg in sched.topology_legs.drain(..) {
        let id = leg.leg_id().to_owned();
        if legs.insert(id.clone(), leg).is_some() {
            return Err(DatasetPolicyError::InvalidField {
                field: "topology_legs",
                reason: format!("duplicate leg_id [{id}]"),
            });
        }
    }
    for remove_id in &ov.topology_legs_remove {
        legs.remove(remove_id);
    }
    for upsert in &ov.topology_legs_upsert {
        legs.insert(upsert.leg_id().to_owned(), upsert.clone());
    }
    sched.topology_legs = legs.into_values().collect();
    Ok(())
}

fn apply_delivery_overrides(
    subs: &mut Vec<DeliverySubscriptionPolicy>,
    ov: &DatasetPolicyOverrides,
) -> Result<(), DatasetPolicyError> {
    let mut map: BTreeMap<String, DeliverySubscriptionPolicy> = BTreeMap::new();
    for sub in subs.drain(..) {
        let id = sub.delivery_sink_id.clone();
        if map.insert(id.clone(), sub).is_some() {
            return Err(DatasetPolicyError::InvalidField {
                field: "delivery_subscriptions",
                reason: format!("duplicate delivery_sink_id [{id}]"),
            });
        }
    }
    for remove_id in &ov.delivery_subscriptions_remove {
        map.remove(remove_id);
    }
    for upsert in &ov.delivery_subscriptions_upsert {
        map.insert(upsert.delivery_sink_id.clone(), upsert.clone());
    }
    *subs = map.into_values().collect();
    Ok(())
}

fn validate_merged_policy(p: &DatasetPolicyTemplate) -> Result<(), DatasetPolicyError> {
    validate_non_empty_ascii("layout_spec_ref", &p.layout_spec_ref, 128)?;
    validate_packing(&p.packing)?;
    validate_backup_structure(p.replayability, &p.backup)?;
    validate_scheduling(&p.scheduling)?;
    validate_delivery_subscriptions(
        &p.delivery_subscriptions,
        p.backup.min_authoritative_replicas,
    )?;
    validate_retention(&p.retention)?;
    validate_scrub(&p.scrub)?;
    validate_slo_cost(&p.slo_cost)?;
    Ok(())
}

pub(super) fn validate_packing(p: &PackingPolicy) -> Result<(), DatasetPolicyError> {
    let valid_codec_controls = if p.pack_format == super::PackFormat::Carrpkv2MemberCodecsV4 {
        matches!(p.member_zstd_level, Some(1 | 3))
            && p.extent_bytes
                .is_some_and(|bytes| (64 * 1024 * 1024..=512 * 1024 * 1024).contains(&bytes))
    } else {
        p.member_zstd_level.is_none() && p.extent_bytes.is_none()
    };
    if !valid_codec_controls {
        return Err(DatasetPolicyError::InvalidField {
            field: "packing",
            reason: "v4 requires zstd level 1 or 3 and extents in 64..=512 MiB; legacy formats forbid v4 controls".to_owned(),
        });
    }
    if p.ingest_flush.max_flush_age_ms == 0
        || p.ingest_flush.target_ingest_bytes == 0
        || p.ingest_flush.max_members == 0
        || p.ingest_flush.max_members > MAX_PACK_MEMBERS
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "packing.ingest_flush",
            reason: "flush bounds must be positive and max_members <= 65536".to_owned(),
        });
    }
    let c = &p.compaction_target;
    if c.max_encoded_pack_bytes < MIN_CARRENC1_ENCODED_PACK_BYTES
        || c.max_encoded_pack_bytes > MAX_CARRENC1_ENCODED_PACK_BYTES
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "packing.compaction_target.max_encoded_pack_bytes",
            reason: "must be in 2 MiB..=1 GiB".to_owned(),
        });
    }
    let max_plaintext = carrenc1_max_plaintext_for_encoded_ceiling(c.max_encoded_pack_bytes)
        .map_err(|err| DatasetPolicyError::InvalidField {
            field: "packing.compaction_target.max_encoded_pack_bytes",
            reason: err.to_string(),
        })?;
    if c.min_pack_bytes == 0
        || c.min_pack_bytes > c.target_pack_bytes
        || c.target_pack_bytes > max_plaintext
        || c.max_flush_age_ms == 0
        || c.max_members == 0
        || c.max_members > MAX_PACK_MEMBERS
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "packing.compaction_target",
            reason: "requires 0 < min <= target <= CARRENC1 max_plaintext and 1..=65536 members"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_backup_structure(
    replayability: Replayability,
    b: &BackupPlacementPolicy,
) -> Result<(), DatasetPolicyError> {
    if b.required_sinks.len() > MAX_GATING_SINKS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "required_sinks",
            actual: b.required_sinks.len(),
            limit: MAX_GATING_SINKS,
        });
    }
    if b.async_mirrors.len() > MAX_ASYNC_MIRRORS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "async_mirrors",
            actual: b.async_mirrors.len(),
            limit: MAX_ASYNC_MIRRORS,
        });
    }
    let mut req_set = BTreeSet::new();
    for s in &b.required_sinks {
        validate_identifier("required_sinks", s, 128)?;
        if !req_set.insert(s.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "required_sinks",
                reason: format!("duplicate required sink [{s}]"),
            });
        }
    }
    let mut mirror_set = BTreeSet::new();
    for m in &b.async_mirrors {
        validate_identifier("async_mirrors", m, 128)?;
        if !mirror_set.insert(m.as_str()) || req_set.contains(m.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "async_mirrors",
                reason: format!("async_mirror [{m}] duplicates another mirror or required_sink"),
            });
        }
    }
    if b.min_authoritative_replicas == 0 {
        return validate_zero_replica_branch(replayability, b);
    }
    validate_positive_quorum_branch(replayability, b)
}

fn validate_zero_replica_branch(
    replayability: Replayability,
    b: &BackupPlacementPolicy,
) -> Result<(), DatasetPolicyError> {
    if replayability == Replayability::UnreplayableRealtime {
        return Err(DatasetPolicyError::UnsatisfiableQuorum(
            "unreplayable_realtime datasets cannot use 0-replica discard mode".to_owned(),
        ));
    }
    if !b.required_sinks.is_empty()
        || b.candidate_selector.is_some()
        || b.min_distinct_failure_domains != 0
        || b.min_non_deletable_or_local_domains != 0
        || b.single_sink_recovery.is_some()
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "backup",
            reason: "0-replica mode forbids required_sinks, candidate_selector, domain floors, and single_sink_recovery"
                .to_owned(),
        });
    }
    let Some(ref discard) = b.discard_policy else {
        return Err(DatasetPolicyError::InvalidField {
            field: "backup.discard_policy",
            reason: "min_authoritative_replicas == 0 requires an explicit discard_policy"
                .to_owned(),
        });
    };
    if replayability == Replayability::DerivedRecomputable {
        let Some(ref digest) = discard.recompute_spec_digest_hex else {
            return Err(DatasetPolicyError::InvalidField {
                field: "backup.discard_policy.recompute_spec_digest_hex",
                reason: "derived_recomputable discard requires recompute_spec_digest_hex"
                    .to_owned(),
            });
        };
        validate_sha256_hex("recompute_spec_digest_hex", digest)?;
    } else if let Some(ref digest) = discard.recompute_spec_digest_hex {
        validate_sha256_hex("recompute_spec_digest_hex", digest)?;
    }
    if matches!(
        discard.mode,
        DiscardPolicyMode::DeliveryAckThenDiscard | DiscardPolicyMode::DeliveryAckOrTtlDiscard
    ) && discard.required_delivery_ack_sinks.is_empty()
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "backup.discard_policy.required_delivery_ack_sinks",
            reason: "delivery-ack discard mode requires at least one delivery sink".to_owned(),
        });
    }
    Ok(())
}

fn validate_positive_quorum_branch(
    replayability: Replayability,
    b: &BackupPlacementPolicy,
) -> Result<(), DatasetPolicyError> {
    if b.discard_policy.is_some() {
        return Err(DatasetPolicyError::InvalidField {
            field: "backup.discard_policy",
            reason: "discard_policy is strictly forbidden when min_authoritative_replicas >= 1"
                .to_owned(),
        });
    }
    let min_k = effective_min_replicas(b);
    if min_k > MAX_GATING_SINKS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "effective_min_replicas",
            actual: min_k,
            limit: MAX_GATING_SINKS,
        });
    }
    if b.min_distinct_failure_domains == 0 {
        return Err(DatasetPolicyError::InvalidField {
            field: "backup.min_distinct_failure_domains",
            reason: "must be >= 1 when min_authoritative_replicas >= 1".to_owned(),
        });
    }
    if replayability == Replayability::UnreplayableRealtime
        && (min_k < 2
            || b.min_distinct_failure_domains < 2
            || b.min_non_deletable_or_local_domains < 1)
    {
        return Err(DatasetPolicyError::UnsatisfiableQuorum(
            "unreplayable_realtime datasets require >= 2 replicas, >= 2 distinct failure domains, and >= 1 non-deletable/local domain"
                .to_owned(),
        ));
    }
    if min_k == 1 {
        let Some(ref single) = b.single_sink_recovery else {
            return Err(DatasetPolicyError::InvalidField {
                field: "backup.single_sink_recovery",
                reason: "effective single-replica policy requires explicit single_sink_recovery"
                    .to_owned(),
            });
        };
        validate_non_empty_ascii(
            "single_sink_recovery.checkpoint_anchor",
            &single.checkpoint_anchor,
            128,
        )?;
        if single.backup_repair_mode == SingleSinkBackupRepairMode::VerifiedUpstreamReplay {
            let Some(ref src) = single.verified_replay_source else {
                return Err(DatasetPolicyError::InvalidField {
                    field: "single_sink_recovery.verified_replay_source",
                    reason: "verified_upstream_replay mode requires verified_replay_source"
                        .to_owned(),
                });
            };
            validate_non_empty_ascii("verified_replay_source", src, 256)?;
        }
    }
    Ok(())
}

pub(super) fn validate_scheduling(s: &SchedulingPolicy) -> Result<(), DatasetPolicyError> {
    validate_identifier("scheduling.executor_pool_id", &s.executor_pool_id, 128)?;
    if s.quota_share.weight == 0 || s.quota_share.weight > 1_000 {
        return Err(DatasetPolicyError::InvalidField {
            field: "scheduling.quota_share.weight",
            reason: "must be in 1..=1000".to_owned(),
        });
    }
    if s.topology_legs.len() > MAX_TOPOLOGY_LEGS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "scheduling.topology_legs",
            actual: s.topology_legs.len(),
            limit: MAX_TOPOLOGY_LEGS,
        });
    }
    let mut seen = BTreeSet::new();
    for leg in &s.topology_legs {
        validate_identifier("topology_legs.leg_id", leg.leg_id(), 128)?;
        if !seen.insert(leg.leg_id()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "scheduling.topology_legs",
                reason: format!("duplicate leg_id [{}]", leg.leg_id()),
            });
        }
        match leg {
            TopologyLegPolicy::Direct {
                source_pool,
                target_sink,
                topology_revision_digest_hex,
                transfer_strategy_ref,
                ..
            } => {
                validate_identifier("topology_legs.source_pool", source_pool, 128)?;
                validate_identifier("topology_legs.target_sink", target_sink, 128)?;
                validate_sha256_hex("topology_revision_digest_hex", topology_revision_digest_hex)?;
                validate_non_empty_ascii("transfer_strategy_ref", transfer_strategy_ref, 128)?;
            }
            TopologyLegPolicy::CfProxy {
                source_pool,
                target_sink,
                direction,
                topology_revision_digest_hex,
                chunk_alignment_bytes,
                max_concurrent_shards,
                ..
            } => {
                if *direction != LegDirection::Upload {
                    return Err(DatasetPolicyError::InvalidField {
                        field: "topology_legs.direction",
                        reason: "cf_proxy legs are strictly upload-only (never downloads)"
                            .to_owned(),
                    });
                }
                validate_identifier("topology_legs.source_pool", source_pool, 128)?;
                validate_identifier("topology_legs.target_sink", target_sink, 128)?;
                validate_sha256_hex("topology_revision_digest_hex", topology_revision_digest_hex)?;
                if *chunk_alignment_bytes == 0
                    || !chunk_alignment_bytes.is_multiple_of(CHUNK_ALIGNMENT_UNIT_BYTES)
                    || *max_concurrent_shards == 0
                    || *max_concurrent_shards > 64
                {
                    return Err(DatasetPolicyError::InvalidField {
                        field: "topology_legs.cf_proxy",
                        reason: "chunk_alignment_bytes must be a positive multiple of 256 KiB and shards in 1..=64"
                            .to_owned(),
                    });
                }
            }
            TopologyLegPolicy::LocalOnly {
                target_sink,
                topology_revision_digest_hex,
                ..
            } => {
                validate_identifier("topology_legs.target_sink", target_sink, 128)?;
                validate_sha256_hex("topology_revision_digest_hex", topology_revision_digest_hex)?;
            }
        }
    }
    Ok(())
}

pub(super) fn validate_inventory_integrity(
    inventory: &[SinkInventoryEntry],
) -> Result<(), DatasetPolicyError> {
    let mut seen_ids = BTreeSet::new();
    let mut seen_physical_active = BTreeSet::new();
    for entry in inventory {
        validate_identifier("inventory.sink_id", &entry.sink_id, 128)?;
        validate_non_empty_ascii("inventory.account_id", &entry.account_id, 128)?;
        validate_non_empty_ascii(
            "inventory.physical_destination_key",
            &entry.physical_destination_key,
            256,
        )?;
        validate_non_empty_ascii(
            "inventory.endpoint_generation",
            &entry.endpoint_generation,
            128,
        )?;
        validate_sha256_hex("inventory.capability_revision", &entry.capability_revision)?;
        validate_non_empty_ascii("inventory.failure_domain", &entry.failure_domain, 128)?;
        if !seen_ids.insert(entry.sink_id.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "inventory.sink_id",
                reason: format!("duplicate sink_id [{}] in inventory", entry.sink_id),
            });
        }
        if entry.active && !seen_physical_active.insert(entry.physical_destination_key.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "inventory.physical_destination_key",
                reason: format!(
                    "duplicate active physical_destination_key [{}] across distinct logical sinks",
                    entry.physical_destination_key
                ),
            });
        }
    }
    Ok(())
}

fn is_hawk_or_local_target(
    target_sink: &str,
    by_id: &BTreeMap<&str, &SinkInventoryEntry>,
    delivery_ids: &BTreeSet<&str>,
) -> bool {
    if let Some(entry) = by_id.get(target_sink) {
        return entry.transport_class == SinkTransportClass::LocalArchive
            || entry.failure_domain.starts_with("local:")
            || entry.failure_domain.contains("hawk");
    }
    delivery_ids.contains(target_sink)
        && (target_sink.contains("hawk") || target_sink.starts_with("local"))
}

pub(super) fn validate_topology_against_endpoints(
    policy: &DatasetPolicyTemplate,
    inventory: &[SinkInventoryEntry],
) -> Result<(), DatasetPolicyError> {
    let by_id: BTreeMap<&str, &SinkInventoryEntry> =
        inventory.iter().map(|e| (e.sink_id.as_str(), e)).collect();
    let delivery_ids: BTreeSet<&str> = policy
        .delivery_subscriptions
        .iter()
        .map(|d| d.delivery_sink_id.as_str())
        .collect();
    for leg in &policy.scheduling.topology_legs {
        match leg {
            TopologyLegPolicy::CfProxy {
                leg_id,
                target_sink,
                ..
            } => {
                let Some(entry) = by_id.get(target_sink.as_str()) else {
                    return Err(DatasetPolicyError::InvalidField {
                        field: "topology_legs.target_sink",
                        reason: format!(
                            "cf_proxy leg [{leg_id}] targets unknown sink [{target_sink}]"
                        ),
                    });
                };
                if entry.authority_class != SinkAuthorityClass::AuthoritativeBackup
                    || is_hawk_or_local_target(target_sink, &by_id, &delivery_ids)
                {
                    return Err(DatasetPolicyError::InvalidField {
                        field: "topology_legs.target_sink",
                        reason: format!(
                            "cf_proxy leg [{leg_id}] cannot target Hawk/local or non-archive sink [{target_sink}]"
                        ),
                    });
                }
            }
            TopologyLegPolicy::Direct {
                leg_id,
                target_sink,
                direct_only,
                ..
            } => {
                if !by_id.contains_key(target_sink.as_str())
                    && !delivery_ids.contains(target_sink.as_str())
                {
                    return Err(DatasetPolicyError::InvalidField {
                        field: "topology_legs.target_sink",
                        reason: format!(
                            "direct leg [{leg_id}] targets unknown sink [{target_sink}]"
                        ),
                    });
                }
                if is_hawk_or_local_target(target_sink, &by_id, &delivery_ids) && !*direct_only {
                    return Err(DatasetPolicyError::InvalidField {
                        field: "topology_legs.direct_only",
                        reason: format!(
                            "direct leg [{leg_id}] targeting Hawk/local [{target_sink}] requires direct_only=true"
                        ),
                    });
                }
            }
            TopologyLegPolicy::LocalOnly {
                leg_id,
                target_sink,
                ..
            } => {
                if !is_hawk_or_local_target(target_sink, &by_id, &delivery_ids) {
                    return Err(DatasetPolicyError::InvalidField {
                        field: "topology_legs.target_sink",
                        reason: format!(
                            "local_only leg [{leg_id}] must target a local/Hawk sink, got [{target_sink}]"
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn validate_delivery_subscriptions(
    subs: &[DeliverySubscriptionPolicy],
    min_authoritative_replicas: u8,
) -> Result<(), DatasetPolicyError> {
    if subs.len() > MAX_DELIVERY_SUBSCRIPTIONS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "delivery_subscriptions",
            actual: subs.len(),
            limit: MAX_DELIVERY_SUBSCRIPTIONS,
        });
    }
    let mut seen = BTreeSet::new();
    for sub in subs {
        validate_identifier("delivery_sink_id", &sub.delivery_sink_id, 128)?;
        if !seen.insert(sub.delivery_sink_id.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "delivery_subscriptions",
                reason: format!("duplicate delivery_sink_id [{}]", sub.delivery_sink_id),
            });
        }
        if sub.authority_class != SinkAuthorityClass::ConsumerOnly {
            return Err(DatasetPolicyError::InvalidField {
                field: "delivery_subscriptions.authority_class",
                reason: "DeliverySink subscriptions MUST have authority_class = consumer_only"
                    .to_owned(),
            });
        }
        if sub.consumer_lease.max_hold_age_ms == 0
            || sub.consumer_lease.max_hold_age_ms > MAX_CONSUMER_LEASE_HOLD_AGE_MS
            || sub.consumer_lease.max_hold_bytes == 0
        {
            return Err(DatasetPolicyError::InvalidField {
                field: "delivery_subscriptions.consumer_lease",
                reason: "max_hold_age_ms must be in 1..=7d and max_hold_bytes > 0".to_owned(),
            });
        }
        if sub.consumer_lease.overflow_policy
            == ConsumerLeaseOverflowPolicy::DropLeaseFallbackToBackup
            && min_authoritative_replicas == 0
        {
            return Err(DatasetPolicyError::InvalidField {
                field: "delivery_subscriptions.consumer_lease.overflow_policy",
                reason: "drop_lease_fallback_to_backup requires min_authoritative_replicas >= 1"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_retention(r: &StagingRetentionPolicy) -> Result<(), DatasetPolicyError> {
    if r.max_staging_bytes == 0 {
        return Err(DatasetPolicyError::InvalidField {
            field: "retention.max_staging_bytes",
            reason: "must be positive".to_owned(),
        });
    }
    if let ArchiveLifecycleMode::LogicalExpiryOnly { ttl_ms } = r.archive_lifecycle
        && ttl_ms == 0
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "retention.archive_lifecycle.ttl_ms",
            reason: "logical_expiry_only ttl_ms must be positive".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_scrub(s: &ScrubPolicy) -> Result<(), DatasetPolicyError> {
    if s.inventory_cadence_days == 0
        || s.inventory_cadence_days > MAX_INVENTORY_CADENCE_DAYS
        || s.full_scrub_cycle_days == 0
        || s.full_scrub_cycle_days > MAX_SCRUB_CYCLE_DAYS
        || s.inventory_cadence_days > s.full_scrub_cycle_days
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "scrub",
            reason: "requires 1 <= inventory_cadence_days <= 7, 1 <= full_scrub_cycle_days <= 30, and inventory <= full cycle"
                .to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_slo_cost(sc: &super::SloCostPolicy) -> Result<(), DatasetPolicyError> {
    if sc.freshness_slo.max_ingest_lag_ms == 0
        || sc.freshness_slo.max_backup_rpo_lag_ms == 0
        || sc.freshness_slo.max_consumer_lag_ms == 0
        || sc.cost_guardrails.monthly_staging_budget_cents == 0
        || sc.cost_guardrails.monthly_transfer_budget_cents == 0
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "slo_cost",
            reason: "SLO lag thresholds and monthly budget guardrails must be positive".to_owned(),
        });
    }
    Ok(())
}

fn resolve_approved_sink_principals(
    backup: &BackupPlacementPolicy,
    physical_root_slug: &str,
    inventory: &[SinkInventoryEntry],
) -> Result<Vec<ApprovedSinkPrincipal>, DatasetPolicyError> {
    if backup.min_authoritative_replicas == 0 {
        return Ok(Vec::new());
    }
    let by_id: BTreeMap<&str, &SinkInventoryEntry> =
        inventory.iter().map(|e| (e.sink_id.as_str(), e)).collect();

    let mirror_set: BTreeSet<&str> = backup.async_mirrors.iter().map(String::as_str).collect();
    let mut selected_ids = BTreeSet::new();

    for req in &backup.required_sinks {
        let entry = by_id.get(req.as_str()).ok_or_else(|| {
            DatasetPolicyError::UnsatisfiableQuorum(format!(
                "required sink [{req}] is missing from sink inventory"
            ))
        })?;
        ensure_sink_eligible_for_gating(entry, backup.allow_managed_third_party_issuer)?;
        selected_ids.insert(entry.sink_id.as_str());
    }
    if let Some(ref sel) = backup.candidate_selector {
        for entry in inventory {
            if !entry.active
                || entry.authority_class != SinkAuthorityClass::AuthoritativeBackup
                || !entry.carrenc1_supported
                || mirror_set.contains(entry.sink_id.as_str())
                || sel.exclude_sinks.contains(&entry.sink_id)
            {
                continue;
            }
            if entry.uses_managed_third_party_issuer && !backup.allow_managed_third_party_issuer {
                continue;
            }
            if !sel.transport_classes.is_empty()
                && !sel.transport_classes.contains(&entry.transport_class)
            {
                continue;
            }
            if sel
                .match_labels
                .iter()
                .all(|(k, v)| entry.tags.get(k) == Some(v))
            {
                selected_ids.insert(entry.sink_id.as_str());
            }
        }
    }
    if selected_ids.len() > MAX_GATING_SINKS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "approved_sink_principals",
            actual: selected_ids.len(),
            limit: MAX_GATING_SINKS,
        });
    }
    let root_path = format!("datasets/{physical_root_slug}");
    let mut principals = Vec::with_capacity(selected_ids.len());
    for id in selected_ids {
        let entry = by_id[id];
        if mirror_set.contains(id) {
            return Err(DatasetPolicyError::InvalidField {
                field: "async_mirrors",
                reason: format!(
                    "sink [{id}] cannot be both an approved gating sink and async_mirror"
                ),
            });
        }
        principals.push(ApprovedSinkPrincipal {
            sink_id: entry.sink_id.clone(),
            account_id: entry.account_id.clone(),
            physical_destination_key: entry.physical_destination_key.clone(),
            endpoint_generation: entry.endpoint_generation.clone(),
            root_path: root_path.clone(),
            capability_revision: entry.capability_revision.clone(),
            transport_class: entry.transport_class,
            failure_domain: entry.failure_domain.clone(),
            is_non_deletable_or_local: entry.is_non_deletable_or_local,
            uses_managed_third_party_issuer: entry.uses_managed_third_party_issuer,
            max_encoded_pack_bytes: entry.max_encoded_pack_bytes,
        });
    }
    principals.sort();
    Ok(principals)
}

pub(super) fn ensure_sink_eligible_for_gating(
    entry: &SinkInventoryEntry,
    allow_managed_third_party_issuer: bool,
) -> Result<(), DatasetPolicyError> {
    if !entry.active {
        return Err(DatasetPolicyError::UnsatisfiableQuorum(format!(
            "sink [{}] is not active",
            entry.sink_id
        )));
    }
    if entry.authority_class != SinkAuthorityClass::AuthoritativeBackup {
        return Err(DatasetPolicyError::UnsatisfiableQuorum(format!(
            "sink [{}] is not an authoritative_backup ArchiveSink",
            entry.sink_id
        )));
    }
    if !entry.carrenc1_supported {
        return Err(DatasetPolicyError::UnsatisfiableQuorum(format!(
            "sink [{}] capability_revision does not support mandatory CARRENC1 encryption",
            entry.sink_id
        )));
    }
    if entry.uses_managed_third_party_issuer && !allow_managed_third_party_issuer {
        return Err(DatasetPolicyError::UnsatisfiableQuorum(format!(
            "sink [{}] uses managed third-party OAuth issuer without allow_managed_third_party_issuer=true",
            entry.sink_id
        )));
    }
    Ok(())
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires &T"
)]
const fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "canonical hard-sealed policy projection mirrors independent boolean policy flags"
)]
struct HardSealedProjection<'a> {
    dataset_id: &'a str,
    archive_id: &'a str,
    physical_root_slug: &'a str,
    catalog_ids: &'a [String],
    replayability: Replayability,
    ingest_mode: super::IngestMode,
    layout_spec_ref: &'a str,
    pack_format: super::PackFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    member_zstd_level: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extent_bytes: Option<u64>,
    compaction_enabled: bool,
    dataset_max_encoded_pack_bytes: u64,
    effective_max_encoded_pack_bytes: u64,
    encryption_mode: super::EncryptionMode,
    required_sinks: &'a [String],
    approved_sink_principals: &'a [ApprovedSinkPrincipal],
    selected_placement_sinks: &'a [String],
    min_authoritative_replicas: u8,
    min_distinct_failure_domains: u8,
    min_non_deletable_or_local_domains: u8,
    allow_managed_third_party_issuer: bool,
    #[serde(skip_serializing_if = "is_false")]
    drive_checksum_plus_envelope_verify: bool,
    discard_policy: &'a Option<super::DiscardPolicy>,
    single_sink_recovery: &'a Option<super::SingleSinkRecoveryPolicy>,
    async_mirrors: &'a [String],
    hard_topology_legs: Vec<HardTopologyLegProjection<'a>>,
    executor_pool_id: &'a str,
    delivery_subscriptions: &'a [DeliverySubscriptionPolicy],
    safety_delay_ms: u64,
    archive_lifecycle: ArchiveLifecycleMode,
    deletion_protection: bool,
    over_budget_action: super::CostOverBudgetAction,
}

#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum HardTopologyLegProjection<'a> {
    Direct {
        leg_id: &'a str,
        source_pool: &'a str,
        target_sink: &'a str,
        direction: LegDirection,
        topology_revision_digest_hex: &'a str,
        transfer_strategy_ref: &'a str,
        direct_only: bool,
    },
    CfProxy {
        leg_id: &'a str,
        source_pool: &'a str,
        target_sink: &'a str,
        direction: LegDirection,
        topology_revision_digest_hex: &'a str,
        chunk_alignment_bytes: u64,
    },
    LocalOnly {
        leg_id: &'a str,
        target_sink: &'a str,
        topology_revision_digest_hex: &'a str,
        verify_volume_uuid: bool,
    },
}

fn compute_hard_policy_digest(
    spec: &DatasetSpec,
    catalog_ids: &[String],
    p: &DatasetPolicyTemplate,
    approved: &[ApprovedSinkPrincipal],
    selected_placement_sinks: &[String],
    effective_max_encoded_pack_bytes: u64,
) -> Result<String, DatasetPolicyError> {
    let hard_topology_legs = p
        .scheduling
        .topology_legs
        .iter()
        .map(|leg| match leg {
            TopologyLegPolicy::Direct {
                leg_id,
                source_pool,
                target_sink,
                direction,
                topology_revision_digest_hex,
                transfer_strategy_ref,
                direct_only,
            } => HardTopologyLegProjection::Direct {
                leg_id,
                source_pool,
                target_sink,
                direction: *direction,
                topology_revision_digest_hex,
                transfer_strategy_ref,
                direct_only: *direct_only,
            },
            TopologyLegPolicy::CfProxy {
                leg_id,
                source_pool,
                target_sink,
                direction,
                topology_revision_digest_hex,
                chunk_alignment_bytes,
                ..
            } => HardTopologyLegProjection::CfProxy {
                leg_id,
                source_pool,
                target_sink,
                direction: *direction,
                topology_revision_digest_hex,
                chunk_alignment_bytes: *chunk_alignment_bytes,
            },
            TopologyLegPolicy::LocalOnly {
                leg_id,
                target_sink,
                topology_revision_digest_hex,
                verify_volume_uuid,
            } => HardTopologyLegProjection::LocalOnly {
                leg_id,
                target_sink,
                topology_revision_digest_hex,
                verify_volume_uuid: *verify_volume_uuid,
            },
        })
        .collect();
    let proj = HardSealedProjection {
        dataset_id: &spec.dataset_id,
        archive_id: &spec.archive_id,
        physical_root_slug: &spec.physical_root_slug,
        catalog_ids,
        replayability: p.replayability,
        ingest_mode: p.ingest_mode,
        layout_spec_ref: &p.layout_spec_ref,
        pack_format: p.packing.pack_format,
        member_zstd_level: p.packing.member_zstd_level,
        extent_bytes: p.packing.extent_bytes,
        compaction_enabled: p.packing.compaction_enabled,
        dataset_max_encoded_pack_bytes: p.packing.compaction_target.max_encoded_pack_bytes,
        effective_max_encoded_pack_bytes,
        encryption_mode: p.encryption_mode,
        required_sinks: &p.backup.required_sinks,
        approved_sink_principals: approved,
        selected_placement_sinks,
        min_authoritative_replicas: p.backup.min_authoritative_replicas,
        min_distinct_failure_domains: p.backup.min_distinct_failure_domains,
        min_non_deletable_or_local_domains: p.backup.min_non_deletable_or_local_domains,
        allow_managed_third_party_issuer: p.backup.allow_managed_third_party_issuer,
        drive_checksum_plus_envelope_verify: p.backup.drive_checksum_plus_envelope_verify,
        discard_policy: &p.backup.discard_policy,
        single_sink_recovery: &p.backup.single_sink_recovery,
        async_mirrors: &p.backup.async_mirrors,
        hard_topology_legs,
        executor_pool_id: &p.scheduling.executor_pool_id,
        delivery_subscriptions: &p.delivery_subscriptions,
        safety_delay_ms: p.retention.safety_delay_ms,
        archive_lifecycle: p.retention.archive_lifecycle,
        deletion_protection: p.retention.deletion_protection,
        over_budget_action: p.slo_cost.cost_guardrails.over_budget_action,
    };
    canonical_digest("carrack-dataset-hard-policy/v1", &proj)
}

pub(super) fn validate_archive_id(value: &str) -> Result<(), DatasetPolicyError> {
    if value.trim().is_empty() || value.len() > 128 || value.bytes().any(|b| b <= 0x1f || b == 0x7f)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "archive_id",
            reason: "must be non-blank, <= 128 UTF-8 bytes, without control characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_sha256_hex(field: &'static str, value: &str) -> Result<(), DatasetPolicyError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DatasetPolicyError::InvalidField {
            field,
            reason: "must be 64 lowercase hex characters".to_owned(),
        });
    }
    Ok(())
}
