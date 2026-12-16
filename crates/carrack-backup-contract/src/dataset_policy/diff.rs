//! Exhaustive fail-closed 5-class change classifier over compiled
//! [`EffectiveDatasetPolicy`] diffs (Carrack Architecture V2 Revision 12, §4.3).
//!
//! Uses Rust exhaustive struct and enum destructuring WITHOUT `..` wildcards
//! across EVERY nested policy type so adding any future field forces an
//! explicit classification decision at compile time.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{
    ArchiveLifecycleMode, BackupPlacementPolicy, CompactionTargetPolicy, ConsumerLeasePolicy,
    CostGuardrailsPolicy, DatasetPolicyTemplate, DeliverySubscriptionPolicy,
    EffectiveDatasetPolicy, PackingPolicy, SchedulingPolicy, ScrubPolicy, SloCostPolicy,
    StagingRetentionPolicy, TopologyLegPolicy, TunableEnvelopeBounds, TunableRangeU16,
    TunableRangeU32, TunableRangeU64,
};

/// Ordered severity classification of a compiled policy transition.
///
/// Mixed diffs ALWAYS evaluate to the strictest (`max`) class observed across
/// all changed fields.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyChangeClass {
    /// Compiled effective policy is bit-for-bit identical (metadata-only).
    NoChange,
    /// Only allowlisted `TUNABLE_ENVELOPE` scalar knobs changed within existing bounds.
    TunableScalarOnly,
    /// Strictly removing a `DeliverySink` or `async_mirror` (fast-track revocation).
    ImmediateReaderRevocation,
    /// Strictly stronger quorum/domain/scrub/delay/bounds floors with zero new readers.
    SafetyTighteningExistingPrincipals,
    /// Forward-only structural change (`layout_spec_ref` or `compaction_enabled`).
    AuditedStructuralChange,
    /// Any new destination/reader/principal, any safety floor relaxation, or envelope widening.
    PrivilegedAuthorizationOrRelaxation,
}

impl PolicyChangeClass {
    /// Returns the canonical `snake_case` wire label stored in D1.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoChange => "no_change",
            Self::TunableScalarOnly => "tunable_scalar_only",
            Self::ImmediateReaderRevocation => "immediate_reader_revocation",
            Self::SafetyTighteningExistingPrincipals => "safety_tightening_existing_principals",
            Self::AuditedStructuralChange => "audited_structural_change",
            Self::PrivilegedAuthorizationOrRelaxation => "privileged_authorization_or_relaxation",
        }
    }
}

/// Complete deterministic classification report for an activation diff.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PolicyDiffReport {
    /// Strictest change class across all changed fields.
    pub class: PolicyChangeClass,
    /// Human-readable audit reasons for every non-trivial field change.
    pub reasons: Vec<String>,
    /// True iff activation requires explicit out-of-band approval (`approval_ref`).
    pub requires_out_of_band_approval: bool,
    /// Delivery sink IDs removed in this transition (must fence leases immediately).
    pub revoked_delivery_sinks: Vec<String>,
    /// Async mirror IDs removed in this transition.
    pub revoked_async_mirrors: Vec<String>,
}

struct DiffAcc {
    class: PolicyChangeClass,
    reasons: Vec<String>,
    revoked_delivery_sinks: Vec<String>,
    revoked_async_mirrors: Vec<String>,
}

impl DiffAcc {
    fn new() -> Self {
        Self {
            class: PolicyChangeClass::NoChange,
            reasons: Vec::new(),
            revoked_delivery_sinks: Vec::new(),
            revoked_async_mirrors: Vec::new(),
        }
    }

    fn bump(&mut self, class: PolicyChangeClass, reason: impl Into<String>) {
        if class > self.class {
            self.class = class;
        }
        self.reasons.push(reason.into());
    }
}

/// Exhaustively classifies the complete effective diff between two compiled
/// [`EffectiveDatasetPolicy`] revisions.
#[must_use]
pub fn classify_effective_policy_diff(
    old: &EffectiveDatasetPolicy,
    new: &EffectiveDatasetPolicy,
) -> PolicyDiffReport {
    let mut acc = DiffAcc::new();
    let EffectiveDatasetPolicy {
        schema: old_schema,
        dataset_id: old_dataset_id,
        archive_id: old_archive_id,
        physical_root_slug: old_slug,
        catalog_ids: old_catalogs,
        source_preset_ref: _,
        override_digest_hex: _,
        policy: old_policy,
        resolved_tunable_bounds: old_bounds,
        approved_sink_principals: old_principals,
        selected_placement_sinks: old_selected,
        effective_max_encoded_pack_bytes: old_eff_max,
        hard_policy_digest_hex: _,
        allowed_envelope_digest_hex: _,
        policy_content_digest_hex: _,
    } = old;
    let EffectiveDatasetPolicy {
        schema: new_schema,
        dataset_id: new_dataset_id,
        archive_id: new_archive_id,
        physical_root_slug: new_slug,
        catalog_ids: new_catalogs,
        source_preset_ref: _,
        override_digest_hex: _,
        policy: new_policy,
        resolved_tunable_bounds: new_bounds,
        approved_sink_principals: new_principals,
        selected_placement_sinks: new_selected,
        effective_max_encoded_pack_bytes: new_eff_max,
        hard_policy_digest_hex: _,
        allowed_envelope_digest_hex: _,
        policy_content_digest_hex: _,
    } = new;

    if old_schema != new_schema
        || old_dataset_id != new_dataset_id
        || old_archive_id != new_archive_id
        || old_slug != new_slug
    {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "immutable dataset identity fields changed",
        );
    }
    if old_catalogs != new_catalogs {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "dataset catalog_ids membership changed",
        );
    }
    if old_principals != new_principals {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "approved_sink_principals changed (new or altered data-access principals)",
        );
    }
    if old_selected != new_selected {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "selected_placement_sinks changed",
        );
    }
    if old_eff_max != new_eff_max {
        acc.bump(
            PolicyChangeClass::AuditedStructuralChange,
            "effective_max_encoded_pack_bytes changed",
        );
    }
    classify_tunable_bounds_diff(old_bounds, new_bounds, &mut acc);
    classify_template_diff(old_policy, new_policy, &mut acc);

    acc.revoked_delivery_sinks.sort();
    acc.revoked_async_mirrors.sort();
    let requires_out_of_band_approval =
        acc.class == PolicyChangeClass::PrivilegedAuthorizationOrRelaxation;
    PolicyDiffReport {
        class: acc.class,
        reasons: acc.reasons,
        requires_out_of_band_approval,
        revoked_delivery_sinks: acc.revoked_delivery_sinks,
        revoked_async_mirrors: acc.revoked_async_mirrors,
    }
}

fn classify_range_u64(label: &str, old: TunableRangeU64, new: TunableRangeU64, acc: &mut DiffAcc) {
    if old == new {
        return;
    }
    if new.min < old.min || new.max > old.max {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            format!("tunable_bounds.{label} widened"),
        );
    } else {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            format!("tunable_bounds.{label} tightened"),
        );
    }
}

fn classify_range_u32(label: &str, old: TunableRangeU32, new: TunableRangeU32, acc: &mut DiffAcc) {
    if old == new {
        return;
    }
    if new.min < old.min || new.max > old.max {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            format!("tunable_bounds.{label} widened"),
        );
    } else {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            format!("tunable_bounds.{label} tightened"),
        );
    }
}

fn classify_range_u16(label: &str, old: TunableRangeU16, new: TunableRangeU16, acc: &mut DiffAcc) {
    if old == new {
        return;
    }
    if new.min < old.min || new.max > old.max {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            format!("tunable_bounds.{label} widened"),
        );
    } else {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            format!("tunable_bounds.{label} tightened"),
        );
    }
}

fn classify_tunable_bounds_diff(
    old: &TunableEnvelopeBounds,
    new: &TunableEnvelopeBounds,
    acc: &mut DiffAcc,
) {
    let TunableEnvelopeBounds {
        ingest_max_flush_age_ms: o_ifa,
        ingest_target_bytes: o_itb,
        ingest_max_members: o_imm,
        compaction_min_pack_bytes: o_cmin,
        compaction_target_pack_bytes: o_ctgt,
        compaction_max_flush_age_ms: o_cage,
        compaction_max_members: o_cmem,
        cf_proxy_max_concurrent_shards: o_cf,
        allowed_priority_classes: o_prio,
        quota_weight: o_qw,
        warm_cache_ttl_ms: o_warm,
        max_staging_bytes: o_msb,
        scrub_inventory_cadence_days: o_sinv,
        scrub_full_cycle_days: o_sfull,
        monthly_staging_budget_cents: o_stage_cents,
        monthly_transfer_budget_cents: o_xfer_cents,
    } = old;
    let TunableEnvelopeBounds {
        ingest_max_flush_age_ms: n_ifa,
        ingest_target_bytes: n_itb,
        ingest_max_members: n_imm,
        compaction_min_pack_bytes: n_cmin,
        compaction_target_pack_bytes: n_ctgt,
        compaction_max_flush_age_ms: n_cage,
        compaction_max_members: n_cmem,
        cf_proxy_max_concurrent_shards: n_cf,
        allowed_priority_classes: n_prio,
        quota_weight: n_qw,
        warm_cache_ttl_ms: n_warm,
        max_staging_bytes: n_msb,
        scrub_inventory_cadence_days: n_sinv,
        scrub_full_cycle_days: n_sfull,
        monthly_staging_budget_cents: n_stage_cents,
        monthly_transfer_budget_cents: n_xfer_cents,
    } = new;

    classify_range_u64("ingest_max_flush_age_ms", *o_ifa, *n_ifa, acc);
    classify_range_u64("ingest_target_bytes", *o_itb, *n_itb, acc);
    classify_range_u32("ingest_max_members", *o_imm, *n_imm, acc);
    classify_range_u64("compaction_min_pack_bytes", *o_cmin, *n_cmin, acc);
    classify_range_u64("compaction_target_pack_bytes", *o_ctgt, *n_ctgt, acc);
    classify_range_u64("compaction_max_flush_age_ms", *o_cage, *n_cage, acc);
    classify_range_u32("compaction_max_members", *o_cmem, *n_cmem, acc);
    classify_range_u16("cf_proxy_max_concurrent_shards", *o_cf, *n_cf, acc);
    classify_range_u16("quota_weight", *o_qw, *n_qw, acc);
    classify_range_u64("warm_cache_ttl_ms", *o_warm, *n_warm, acc);
    classify_range_u64("max_staging_bytes", *o_msb, *n_msb, acc);
    classify_range_u16("scrub_inventory_cadence_days", *o_sinv, *n_sinv, acc);
    classify_range_u16("scrub_full_cycle_days", *o_sfull, *n_sfull, acc);
    classify_range_u64(
        "monthly_staging_budget_cents",
        *o_stage_cents,
        *n_stage_cents,
        acc,
    );
    classify_range_u64(
        "monthly_transfer_budget_cents",
        *o_xfer_cents,
        *n_xfer_cents,
        acc,
    );

    if o_prio != n_prio {
        if n_prio.is_subset(o_prio) {
            acc.bump(
                PolicyChangeClass::SafetyTighteningExistingPrincipals,
                "tunable_bounds.allowed_priority_classes tightened",
            );
        } else {
            acc.bump(
                PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
                "tunable_bounds.allowed_priority_classes widened",
            );
        }
    }
}

fn classify_template_diff(
    old: &DatasetPolicyTemplate,
    new: &DatasetPolicyTemplate,
    acc: &mut DiffAcc,
) {
    let DatasetPolicyTemplate {
        replayability: old_rep,
        ingest_mode: old_ing,
        layout_spec_ref: old_layout,
        packing: old_pack,
        encryption_mode: old_enc,
        backup: old_backup,
        scheduling: old_sched,
        delivery_subscriptions: old_deliv,
        retention: old_retention,
        scrub: old_scrub,
        slo_cost: old_slo,
        tunable_bounds: _,
    } = old;
    let DatasetPolicyTemplate {
        replayability: new_rep,
        ingest_mode: new_ing,
        layout_spec_ref: new_layout,
        packing: new_pack,
        encryption_mode: new_enc,
        backup: new_backup,
        scheduling: new_sched,
        delivery_subscriptions: new_deliv,
        retention: new_retention,
        scrub: new_scrub,
        slo_cost: new_slo,
        tunable_bounds: _,
    } = new;

    if old_rep != new_rep {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "replayability classification changed",
        );
    }
    if old_ing != new_ing {
        acc.bump(
            PolicyChangeClass::AuditedStructuralChange,
            "ingest_mode changed",
        );
    }
    if old_layout != new_layout {
        acc.bump(
            PolicyChangeClass::AuditedStructuralChange,
            "layout_spec_ref changed (forward-only structural change)",
        );
    }
    if old_enc != new_enc {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "encryption_mode changed",
        );
    }
    classify_packing_diff(old_pack, new_pack, acc);
    classify_backup_diff(old_backup, new_backup, acc);
    classify_scheduling_diff(old_sched, new_sched, acc);
    classify_delivery_diff(old_deliv, new_deliv, acc);
    classify_retention_diff(old_retention, new_retention, acc);
    classify_scrub_diff(old_scrub, new_scrub, acc);
    classify_slo_cost_diff(old_slo, new_slo, acc);
}

fn classify_packing_diff(old: &PackingPolicy, new: &PackingPolicy, acc: &mut DiffAcc) {
    let PackingPolicy {
        pack_format: old_fmt,
        member_zstd_level: old_level,
        extent_bytes: old_extent,
        compaction_enabled: old_comp,
        ingest_flush: old_flush,
        compaction_target:
            CompactionTargetPolicy {
                min_pack_bytes: old_min,
                target_pack_bytes: old_target,
                max_encoded_pack_bytes: old_max,
                max_flush_age_ms: old_age,
                max_members: old_members,
            },
    } = old;
    let PackingPolicy {
        pack_format: new_fmt,
        member_zstd_level: new_level,
        extent_bytes: new_extent,
        compaction_enabled: new_comp,
        ingest_flush: new_flush,
        compaction_target:
            CompactionTargetPolicy {
                min_pack_bytes: new_min,
                target_pack_bytes: new_target,
                max_encoded_pack_bytes: new_max,
                max_flush_age_ms: new_age,
                max_members: new_members,
            },
    } = new;

    if old_fmt != new_fmt {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "pack_format changed",
        );
    }
    if old_comp != new_comp || old_max != new_max {
        acc.bump(
            PolicyChangeClass::AuditedStructuralChange,
            "compaction_enabled or max_encoded_pack_bytes changed",
        );
    }
    if old_level != new_level || old_extent != new_extent {
        acc.bump(
            PolicyChangeClass::AuditedStructuralChange,
            "v4 member codec or extent geometry changed",
        );
    }
    if old_flush != new_flush
        || old_min != new_min
        || old_target != new_target
        || old_age != new_age
        || old_members != new_members
    {
        acc.bump(
            PolicyChangeClass::TunableScalarOnly,
            "packing flush/target tunable scalars changed",
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "evaluates every independent backup placement and verification policy diff rule in one pass"
)]
fn classify_backup_diff(
    old: &BackupPlacementPolicy,
    new: &BackupPlacementPolicy,
    acc: &mut DiffAcc,
) {
    let BackupPlacementPolicy {
        required_sinks: old_req,
        candidate_selector: old_sel,
        min_authoritative_replicas: old_replicas,
        min_distinct_failure_domains: old_dom,
        min_non_deletable_or_local_domains: old_local,
        allow_managed_third_party_issuer: old_issuer,
        drive_checksum_plus_envelope_verify: old_lookup_verify,
        discard_policy: old_discard,
        single_sink_recovery: old_single,
        async_mirrors: old_mirrors,
        read_preference: old_read,
    } = old;
    let BackupPlacementPolicy {
        required_sinks: new_req,
        candidate_selector: new_sel,
        min_authoritative_replicas: new_replicas,
        min_distinct_failure_domains: new_dom,
        min_non_deletable_or_local_domains: new_local,
        allow_managed_third_party_issuer: new_issuer,
        drive_checksum_plus_envelope_verify: new_lookup_verify,
        discard_policy: new_discard,
        single_sink_recovery: new_single,
        async_mirrors: new_mirrors,
        read_preference: new_read,
    } = new;

    let old_req_set: BTreeSet<&str> = old_req.iter().map(String::as_str).collect();
    let new_req_set: BTreeSet<&str> = new_req.iter().map(String::as_str).collect();
    if old_req_set != new_req_set {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "required_sinks membership changed",
        );
    }
    if old_sel != new_sel {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "candidate_selector changed",
        );
    }
    if new_replicas < old_replicas || new_dom < old_dom || new_local < old_local {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "quorum replica or failure-domain floor relaxed",
        );
    } else if new_replicas > old_replicas || new_dom > old_dom || new_local > old_local {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            "quorum replica or failure-domain floor tightened",
        );
    }
    if !old_issuer && *new_issuer {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "allow_managed_third_party_issuer enabled",
        );
    } else if *old_issuer && !new_issuer {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            "allow_managed_third_party_issuer disabled",
        );
    }
    if !old_lookup_verify && *new_lookup_verify {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "drive_checksum_plus_envelope_verify enabled",
        );
    } else if *old_lookup_verify && !new_lookup_verify {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            "drive_checksum_plus_envelope_verify disabled",
        );
    }
    if old_discard != new_discard {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "discard_policy changed",
        );
    }
    if old_single != new_single {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "single_sink_recovery changed",
        );
    }
    let old_m: BTreeSet<&str> = old_mirrors.iter().map(String::as_str).collect();
    let new_m: BTreeSet<&str> = new_mirrors.iter().map(String::as_str).collect();
    for removed in old_m.difference(&new_m) {
        acc.revoked_async_mirrors.push((*removed).to_owned());
        acc.bump(
            PolicyChangeClass::ImmediateReaderRevocation,
            format!("async_mirror [{removed}] revoked"),
        );
    }
    for added in new_m.difference(&old_m) {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            format!("async_mirror [{added}] added (new data-access destination)"),
        );
    }
    if old_read != new_read {
        acc.bump(
            PolicyChangeClass::TunableScalarOnly,
            "read_preference routing hint changed",
        );
    }
}

fn classify_scheduling_diff(old: &SchedulingPolicy, new: &SchedulingPolicy, acc: &mut DiffAcc) {
    let SchedulingPolicy {
        topology_legs: old_legs,
        executor_pool_id: old_pool,
        priority_class: old_prio,
        quota_share: old_quota,
    } = old;
    let SchedulingPolicy {
        topology_legs: new_legs,
        executor_pool_id: new_pool,
        priority_class: new_prio,
        quota_share: new_quota,
    } = new;

    if old_pool != new_pool {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "executor_pool_id changed",
        );
    }
    if old_prio != new_prio || old_quota != new_quota {
        acc.bump(
            PolicyChangeClass::TunableScalarOnly,
            "scheduling priority_class or quota_share changed",
        );
    }
    let old_map: BTreeMap<&str, &TopologyLegPolicy> =
        old_legs.iter().map(|l| (l.leg_id(), l)).collect();
    let new_map: BTreeMap<&str, &TopologyLegPolicy> =
        new_legs.iter().map(|l| (l.leg_id(), l)).collect();
    for (id, leg) in &new_map {
        match old_map.get(id) {
            None => acc.bump(
                PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
                format!("topology leg [{id}] added"),
            ),
            Some(prev) if prev != leg => classify_single_leg_diff(id, prev, leg, acc),
            Some(_) => {}
        }
    }
    for id in old_map.keys() {
        if !new_map.contains_key(id) {
            acc.bump(
                PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
                format!("topology leg [{id}] removed"),
            );
        }
    }
}

fn classify_single_leg_diff(
    id: &str,
    prev: &TopologyLegPolicy,
    next: &TopologyLegPolicy,
    acc: &mut DiffAcc,
) {
    match (prev, next) {
        (
            TopologyLegPolicy::CfProxy {
                leg_id: o_id,
                source_pool: o_src,
                target_sink: o_tgt,
                direction: o_dir,
                topology_revision_digest_hex: o_rev,
                chunk_alignment_bytes: o_align,
                max_concurrent_shards: o_shards,
            },
            TopologyLegPolicy::CfProxy {
                leg_id: n_id,
                source_pool: n_src,
                target_sink: n_tgt,
                direction: n_dir,
                topology_revision_digest_hex: n_rev,
                chunk_alignment_bytes: n_align,
                max_concurrent_shards: n_shards,
            },
        ) => {
            if o_id != n_id
                || o_src != n_src
                || o_tgt != n_tgt
                || o_dir != n_dir
                || o_rev != n_rev
                || o_align != n_align
            {
                acc.bump(
                    PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
                    format!("cf_proxy topology leg [{id}] hard routing or alignment changed"),
                );
            } else if o_shards != n_shards {
                acc.bump(
                    PolicyChangeClass::TunableScalarOnly,
                    format!("cf_proxy leg [{id}] max_concurrent_shards tuned"),
                );
            }
        }
        _ => acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            format!("topology leg [{id}] mode or hard routing changed"),
        ),
    }
}

fn classify_delivery_diff(
    old: &[DeliverySubscriptionPolicy],
    new: &[DeliverySubscriptionPolicy],
    acc: &mut DiffAcc,
) {
    let old_map: BTreeMap<&str, &DeliverySubscriptionPolicy> = old
        .iter()
        .map(|s| (s.delivery_sink_id.as_str(), s))
        .collect();
    let new_map: BTreeMap<&str, &DeliverySubscriptionPolicy> = new
        .iter()
        .map(|s| (s.delivery_sink_id.as_str(), s))
        .collect();
    for id in old_map.keys() {
        if !new_map.contains_key(id) {
            acc.revoked_delivery_sinks.push((*id).to_owned());
            acc.bump(
                PolicyChangeClass::ImmediateReaderRevocation,
                format!("delivery subscription [{id}] revoked"),
            );
        }
    }
    for (id, sub) in &new_map {
        match old_map.get(id) {
            None => acc.bump(
                PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
                format!("delivery subscription [{id}] added (new plaintext consumer)"),
            ),
            Some(prev) => classify_single_delivery_diff(id, prev, sub, acc),
        }
    }
}

fn classify_single_delivery_diff(
    id: &str,
    prev: &DeliverySubscriptionPolicy,
    next: &DeliverySubscriptionPolicy,
    acc: &mut DiffAcc,
) {
    let DeliverySubscriptionPolicy {
        delivery_sink_id: o_id,
        authority_class: o_auth,
        require_sink_idempotency_ack: o_ack,
        consumer_lease:
            ConsumerLeasePolicy {
                max_hold_age_ms: o_age,
                max_hold_bytes: o_bytes,
                overflow_policy: o_overflow,
            },
    } = prev;
    let DeliverySubscriptionPolicy {
        delivery_sink_id: n_id,
        authority_class: n_auth,
        require_sink_idempotency_ack: n_ack,
        consumer_lease:
            ConsumerLeasePolicy {
                max_hold_age_ms: n_age,
                max_hold_bytes: n_bytes,
                overflow_policy: n_overflow,
            },
    } = next;

    if o_id != n_id || o_auth != n_auth || o_overflow != n_overflow {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            format!("delivery subscription [{id}] authority or overflow policy changed"),
        );
    }
    if o_age != n_age || o_bytes != n_bytes {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            format!("delivery subscription [{id}] hard consumer_lease cap changed"),
        );
    }
    if *o_ack && !*n_ack {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            format!("delivery subscription [{id}] relaxed require_sink_idempotency_ack"),
        );
    } else if !*o_ack && *n_ack {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            format!("delivery subscription [{id}] enabled require_sink_idempotency_ack"),
        );
    }
}

fn classify_retention_diff(
    old: &StagingRetentionPolicy,
    new: &StagingRetentionPolicy,
    acc: &mut DiffAcc,
) {
    let StagingRetentionPolicy {
        safety_delay_ms: old_delay,
        warm_cache_ttl_ms: old_warm,
        max_staging_bytes: old_max,
        archive_lifecycle: old_life,
        deletion_protection: old_prot,
    } = old;
    let StagingRetentionPolicy {
        safety_delay_ms: new_delay,
        warm_cache_ttl_ms: new_warm,
        max_staging_bytes: new_max,
        archive_lifecycle: new_life,
        deletion_protection: new_prot,
    } = new;

    if new_delay < old_delay {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "retention.safety_delay_ms reduced",
        );
    } else if new_delay > old_delay {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            "retention.safety_delay_ms increased",
        );
    }
    if *old_prot && !*new_prot {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "retention.deletion_protection disabled",
        );
    } else if !*old_prot && *new_prot {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            "retention.deletion_protection enabled",
        );
    }
    if old_life != new_life {
        match (old_life, new_life) {
            (ArchiveLifecycleMode::LogicalExpiryOnly { .. }, ArchiveLifecycleMode::Permanent) => {
                acc.bump(
                    PolicyChangeClass::SafetyTighteningExistingPrincipals,
                    "archive_lifecycle tightened to permanent",
                );
            }
            (
                ArchiveLifecycleMode::LogicalExpiryOnly { ttl_ms: a },
                ArchiveLifecycleMode::LogicalExpiryOnly { ttl_ms: b },
            ) if b > a => {
                acc.bump(
                    PolicyChangeClass::SafetyTighteningExistingPrincipals,
                    "archive_lifecycle presentation TTL increased",
                );
            }
            _ => {
                acc.bump(
                    PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
                    "archive_lifecycle relaxed",
                );
            }
        }
    }
    if old_warm != new_warm || old_max != new_max {
        acc.bump(
            PolicyChangeClass::TunableScalarOnly,
            "warm_cache_ttl_ms or max_staging_bytes tuned",
        );
    }
}

fn classify_scrub_diff(old: &ScrubPolicy, new: &ScrubPolicy, acc: &mut DiffAcc) {
    let ScrubPolicy {
        inventory_cadence_days: old_inv,
        full_scrub_cycle_days: old_full,
    } = old;
    let ScrubPolicy {
        inventory_cadence_days: new_inv,
        full_scrub_cycle_days: new_full,
    } = new;

    if new_inv > old_inv || new_full > old_full {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "scrub cadence relaxed (longer interval)",
        );
    } else if new_inv < old_inv || new_full < old_full {
        acc.bump(
            PolicyChangeClass::SafetyTighteningExistingPrincipals,
            "scrub cadence tightened (more frequent verification)",
        );
    }
}

fn classify_slo_cost_diff(old: &SloCostPolicy, new: &SloCostPolicy, acc: &mut DiffAcc) {
    let SloCostPolicy {
        freshness_alert_tier: old_tier,
        freshness_slo: old_slo,
        cost_guardrails:
            CostGuardrailsPolicy {
                monthly_staging_budget_cents: old_stage_cents,
                monthly_transfer_budget_cents: old_xfer_cents,
                over_budget_action: old_act,
            },
    } = old;
    let SloCostPolicy {
        freshness_alert_tier: new_tier,
        freshness_slo: new_slo,
        cost_guardrails:
            CostGuardrailsPolicy {
                monthly_staging_budget_cents: new_stage_cents,
                monthly_transfer_budget_cents: new_xfer_cents,
                over_budget_action: new_act,
            },
    } = new;

    if old_act != new_act {
        acc.bump(
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation,
            "cost_guardrails.over_budget_action changed",
        );
    }
    if old_tier != new_tier
        || old_slo != new_slo
        || old_stage_cents != new_stage_cents
        || old_xfer_cents != new_xfer_cents
    {
        acc.bump(
            PolicyChangeClass::TunableScalarOnly,
            "freshness alert tier, SLO lag, or monthly budget guardrail tuned",
        );
    }
}
