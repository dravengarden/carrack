//! Validation and canonical digests for bounded tunable envelopes, closed
//! `RetrospectiveScope`, and authoritative `TopologySpec` revisions.

use std::collections::{BTreeMap, BTreeSet};

use carrack_backup_pack::carrenc1_max_plaintext_for_encoded_ceiling;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use super::{
    APPLIED_TUNABLE_SCALARS_SCHEMA, AppliedTunableScalars, DatasetPolicyError,
    DatasetPolicyTemplate, EffectiveDatasetPolicy, LegDirection, MAX_D1_SAFE_INTEGER,
    MAX_INVENTORY_CADENCE_DAYS, MAX_RETROSPECTIVE_GENERATION_IDS, MAX_SCRUB_CYCLE_DAYS,
    RETROSPECTIVE_SCOPE_SCHEMA, RetrospectiveScope, TOPOLOGY_SPEC_SCHEMA, TopologyEndpointRole,
    TopologyLegPolicy, TopologySpec, TunableEnvelopeBounds, TunableRangeU16, TunableRangeU32,
    TunableRangeU64,
};

const MAX_PACK_MEMBERS: u32 = 65_536;
const MAX_CF_PROXY_SHARDS: u16 = 64;
const MAX_QUOTA_WEIGHT: u16 = 1_000;
const MAX_TOPOLOGY_ENDPOINTS: usize = 64;
const MAX_TOPOLOGY_STRATEGIES: usize = 32;

pub(super) fn canonical_digest(
    domain_tag: &str,
    value: &impl Serialize,
) -> Result<String, DatasetPolicyError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|err| DatasetPolicyError::Serialization(err.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(domain_tag.as_bytes());
    hasher.update(b"\0");
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

pub(super) fn validate_identifier(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), DatasetPolicyError> {
    if value.is_empty()
        || value.len() > max_len
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DatasetPolicyError::InvalidField {
            field,
            reason: format!("must be 1..={max_len} ASCII [A-Za-z0-9._-]"),
        });
    }
    Ok(())
}

pub(super) fn validate_non_empty_ascii(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), DatasetPolicyError> {
    if value.trim().is_empty()
        || value.len() > max_len
        || value.bytes().any(|b| b <= 0x1f || b >= 0x7f)
    {
        return Err(DatasetPolicyError::InvalidField {
            field,
            reason: format!("must be 1..={max_len} printable ASCII bytes"),
        });
    }
    Ok(())
}

/// Validates a closed [`RetrospectiveScope`] payload, ensuring at least one
/// bounded, well-ordered, D1-safe-integer population selector is present.
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if the schema, range ordering, bounds, or
/// generation identifiers are invalid.
pub fn validate_retrospective_scope(scope: &RetrospectiveScope) -> Result<(), DatasetPolicyError> {
    if scope.schema != RETROSPECTIVE_SCOPE_SCHEMA {
        return Err(DatasetPolicyError::InvalidSchema {
            expected: RETROSPECTIVE_SCOPE_SCHEMA,
            actual: scope.schema.clone(),
        });
    }
    let has_range = match (scope.min_generation_number, scope.max_generation_number) {
        (Some(min_g), Some(max_g)) => {
            if min_g == 0 || max_g < min_g || max_g > MAX_D1_SAFE_INTEGER {
                return Err(DatasetPolicyError::InvalidField {
                    field: "retrospective_scope.generation_range",
                    reason: "requires 1 <= min_generation_number <= max_generation_number <= MAX_D1_SAFE_INTEGER"
                        .to_owned(),
                });
            }
            true
        }
        (None, None) => false,
        _ => {
            return Err(DatasetPolicyError::InvalidField {
                field: "retrospective_scope.generation_range",
                reason: "min_generation_number and max_generation_number must both be provided or both omitted"
                    .to_owned(),
            });
        }
    };
    if scope.explicit_generation_ids.len() > MAX_RETROSPECTIVE_GENERATION_IDS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "retrospective_scope.explicit_generation_ids",
            actual: scope.explicit_generation_ids.len(),
            limit: MAX_RETROSPECTIVE_GENERATION_IDS,
        });
    }
    let mut seen = BTreeSet::new();
    for gen_id in &scope.explicit_generation_ids {
        validate_identifier("retrospective_scope.explicit_generation_ids", gen_id, 128)?;
        if !seen.insert(gen_id.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "retrospective_scope.explicit_generation_ids",
                reason: format!("duplicate explicit generation id [{gen_id}]"),
            });
        }
    }
    let has_timestamp = match scope.max_copy_created_at_ms {
        Some(ts) if ts == 0 || ts > MAX_D1_SAFE_INTEGER => {
            return Err(DatasetPolicyError::InvalidField {
                field: "retrospective_scope.max_copy_created_at_ms",
                reason: "must be in 1..=MAX_D1_SAFE_INTEGER".to_owned(),
            });
        }
        Some(_) => true,
        None => false,
    };
    if !has_range && scope.explicit_generation_ids.is_empty() && !has_timestamp {
        return Err(DatasetPolicyError::InvalidField {
            field: "retrospective_scope",
            reason: "retrospective_scope must specify at least one bounded selector".to_owned(),
        });
    }
    Ok(())
}

/// Validates and computes the canonical SHA-256 digest of a [`RetrospectiveScope`].
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if validation or serialization fails.
pub fn compile_retrospective_scope_digest(
    scope: &RetrospectiveScope,
) -> Result<(RetrospectiveScope, String), DatasetPolicyError> {
    validate_retrospective_scope(scope)?;
    let mut normalized = scope.clone();
    normalized.explicit_generation_ids.sort();
    let digest = canonical_digest("carrack-retrospective-policy-scope/v1", &normalized)?;
    Ok((normalized, digest))
}

/// Validates an immutable [`TopologySpec`] and computes its canonical SHA-256 digest.
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if schema, bounds, duplicate endpoints/strategies,
/// or field syntax fail.
pub fn compile_topology_spec_digest(spec: &TopologySpec) -> Result<String, DatasetPolicyError> {
    if spec.schema != TOPOLOGY_SPEC_SCHEMA {
        return Err(DatasetPolicyError::InvalidSchema {
            expected: TOPOLOGY_SPEC_SCHEMA,
            actual: spec.schema.clone(),
        });
    }
    validate_identifier("spec_id", &spec.spec_id, 128)?;
    if spec.spec_revision == 0 || spec.spec_revision > MAX_D1_SAFE_INTEGER {
        return Err(DatasetPolicyError::InvalidField {
            field: "spec_revision",
            reason: "must be in 1..=MAX_D1_SAFE_INTEGER".to_owned(),
        });
    }
    if spec.endpoints.is_empty() || spec.endpoints.len() > MAX_TOPOLOGY_ENDPOINTS {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "topology_spec.endpoints",
            actual: spec.endpoints.len(),
            limit: MAX_TOPOLOGY_ENDPOINTS,
        });
    }
    if spec.transfer_strategies.len() > MAX_TOPOLOGY_STRATEGIES {
        return Err(DatasetPolicyError::BoundExceeded {
            field: "topology_spec.transfer_strategies",
            actual: spec.transfer_strategies.len(),
            limit: MAX_TOPOLOGY_STRATEGIES,
        });
    }
    let mut ep_ids = BTreeSet::new();
    for ep in &spec.endpoints {
        validate_identifier("topology_spec.endpoints.endpoint_id", &ep.endpoint_id, 128)?;
        validate_non_empty_ascii(
            "topology_spec.endpoints.failure_domain",
            &ep.failure_domain,
            128,
        )?;
        if !ep_ids.insert(ep.endpoint_id.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "topology_spec.endpoints",
                reason: format!("duplicate endpoint_id [{}]", ep.endpoint_id),
            });
        }
    }
    let mut strat_refs = BTreeSet::new();
    for strat in &spec.transfer_strategies {
        validate_non_empty_ascii(
            "topology_spec.transfer_strategies.strategy_ref",
            &strat.strategy_ref,
            128,
        )?;
        if strat.max_chunk_bytes == 0 || strat.max_chunk_bytes > MAX_D1_SAFE_INTEGER {
            return Err(DatasetPolicyError::InvalidField {
                field: "topology_spec.transfer_strategies.max_chunk_bytes",
                reason: "must be positive and D1-safe".to_owned(),
            });
        }
        if !strat_refs.insert(strat.strategy_ref.as_str()) {
            return Err(DatasetPolicyError::InvalidField {
                field: "topology_spec.transfer_strategies",
                reason: format!("duplicate strategy_ref [{}]", strat.strategy_ref),
            });
        }
    }
    canonical_digest("carrack-topology-spec/v1", spec)
}

/// Validates every [`TopologyLegPolicy`] against resolved authoritative
/// [`TopologySpec`] revisions keyed by `topology_revision_digest_hex`.
///
/// Enforces Rev 12's mandatory R2-to-Hawk direct-route invariant using the
/// authoritative endpoint roles and measured `transfer_strategies` declared in
/// the pinned `TopologySpec`.
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if any leg references a missing topology
/// revision, unknown endpoint/strategy, proxy route to Hawk/downloads, or
/// non-`direct_only` strategy on an R2-to-Hawk payload leg.
pub fn validate_topology_legs_against_specs(
    legs: &[TopologyLegPolicy],
    specs_by_digest: &BTreeMap<String, TopologySpec>,
) -> Result<(), DatasetPolicyError> {
    for leg in legs {
        let digest = leg.topology_revision_digest_hex();
        let spec = specs_by_digest
            .get(digest)
            .ok_or_else(|| DatasetPolicyError::InvalidField {
                field: "topology_legs.topology_revision_digest_hex",
                reason: format!("unknown topology_spec revision digest [{digest}]"),
            })?;
        validate_single_leg_against_spec(leg, spec)?;
    }
    Ok(())
}

fn validate_single_leg_against_spec(
    leg: &TopologyLegPolicy,
    spec: &TopologySpec,
) -> Result<(), DatasetPolicyError> {
    let endpoints: BTreeMap<&str, TopologyEndpointRole> = spec
        .endpoints
        .iter()
        .map(|e| (e.endpoint_id.as_str(), e.role))
        .collect();
    let strategies: BTreeMap<&str, bool> = spec
        .transfer_strategies
        .iter()
        .map(|s| (s.strategy_ref.as_str(), s.direct_only))
        .collect();
    match leg {
        TopologyLegPolicy::CfProxy {
            leg_id,
            source_pool,
            target_sink,
            direction,
            ..
        } => {
            if *direction != LegDirection::Upload {
                return Err(DatasetPolicyError::InvalidField {
                    field: "topology_legs",
                    reason: format!("cf_proxy leg [{leg_id}] is strictly upload-only"),
                });
            }
            if endpoints.get(source_pool.as_str()) != Some(&TopologyEndpointRole::StagingPool) {
                return Err(DatasetPolicyError::InvalidField {
                    field: "topology_legs.source_pool",
                    reason: format!(
                        "cf_proxy leg [{leg_id}] source_pool [{source_pool}] must be a staging_pool in topology_spec"
                    ),
                });
            }
            if endpoints.get(target_sink.as_str()) != Some(&TopologyEndpointRole::CloudArchiveSink)
            {
                return Err(DatasetPolicyError::InvalidField {
                    field: "topology_legs.target_sink",
                    reason: format!(
                        "cf_proxy leg [{leg_id}] target_sink [{target_sink}] must be a cloud_archive_sink (forbidden for Hawk/local payloads)"
                    ),
                });
            }
        }
        TopologyLegPolicy::Direct {
            leg_id,
            source_pool,
            target_sink,
            transfer_strategy_ref,
            direct_only,
            ..
        } => validate_direct_leg_against_spec(
            leg_id,
            source_pool,
            target_sink,
            transfer_strategy_ref,
            *direct_only,
            &endpoints,
            &strategies,
        )?,
        TopologyLegPolicy::LocalOnly {
            leg_id,
            target_sink,
            ..
        } => {
            if !matches!(
                endpoints.get(target_sink.as_str()),
                Some(
                    TopologyEndpointRole::LocalHawkArchive
                        | TopologyEndpointRole::LocalHawkDelivery
                )
            ) {
                return Err(DatasetPolicyError::InvalidField {
                    field: "topology_legs.target_sink",
                    reason: format!(
                        "local_only leg [{leg_id}] target_sink [{target_sink}] must be local_hawk_archive or local_hawk_delivery"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_direct_leg_against_spec(
    leg_id: &str,
    source_pool: &str,
    target_sink: &str,
    transfer_strategy_ref: &str,
    direct_only: bool,
    endpoints: &BTreeMap<&str, TopologyEndpointRole>,
    strategies: &BTreeMap<&str, bool>,
) -> Result<(), DatasetPolicyError> {
    let src_role =
        endpoints
            .get(source_pool)
            .copied()
            .ok_or_else(|| DatasetPolicyError::InvalidField {
                field: "topology_legs.source_pool",
                reason: format!("direct leg [{leg_id}] unknown source_pool [{source_pool}]"),
            })?;
    let tgt_role =
        endpoints
            .get(target_sink)
            .copied()
            .ok_or_else(|| DatasetPolicyError::InvalidField {
                field: "topology_legs.target_sink",
                reason: format!("direct leg [{leg_id}] unknown target_sink [{target_sink}]"),
            })?;
    let Some(&strat_direct_only) = strategies.get(transfer_strategy_ref) else {
        return Err(DatasetPolicyError::InvalidField {
            field: "topology_legs.transfer_strategy_ref",
            reason: format!(
                "direct leg [{leg_id}] references unknown transfer_strategy_ref [{transfer_strategy_ref}]"
            ),
        });
    };
    let touches_hawk = matches!(
        tgt_role,
        TopologyEndpointRole::LocalHawkArchive | TopologyEndpointRole::LocalHawkDelivery
    ) || matches!(
        src_role,
        TopologyEndpointRole::LocalHawkArchive | TopologyEndpointRole::LocalHawkDelivery
    );
    if touches_hawk && (!direct_only || !strat_direct_only) {
        return Err(DatasetPolicyError::InvalidField {
            field: "topology_legs.direct_only",
            reason: format!(
                "direct leg [{leg_id}] involving Hawk MUST set direct_only=true and bind a direct_only measured transfer strategy"
            ),
        });
    }
    Ok(())
}

pub(super) fn resolve_tunable_bounds(
    p: &DatasetPolicyTemplate,
    effective_max_encoded_pack_bytes: u64,
) -> Result<TunableEnvelopeBounds, DatasetPolicyError> {
    let max_plaintext = carrenc1_max_plaintext_for_encoded_ceiling(
        effective_max_encoded_pack_bytes,
    )
    .map_err(|err| DatasetPolicyError::InvalidField {
        field: "effective_max_encoded_pack_bytes",
        reason: err.to_string(),
    })?;
    let bounds = match p.tunable_bounds {
        Some(ref explicit) => explicit.clone(),
        None => derive_locked_tunable_bounds(p),
    };
    validate_tunable_bounds(&bounds, max_plaintext)?;
    validate_template_within_bounds(p, &bounds)?;
    Ok(bounds)
}

fn derive_locked_tunable_bounds(p: &DatasetPolicyTemplate) -> TunableEnvelopeBounds {
    let shards_min = p
        .scheduling
        .topology_legs
        .iter()
        .filter_map(|l| match l {
            TopologyLegPolicy::CfProxy {
                max_concurrent_shards,
                ..
            } => Some(*max_concurrent_shards),
            _ => None,
        })
        .min()
        .unwrap_or(1);
    let shards_max = p
        .scheduling
        .topology_legs
        .iter()
        .filter_map(|l| match l {
            TopologyLegPolicy::CfProxy {
                max_concurrent_shards,
                ..
            } => Some(*max_concurrent_shards),
            _ => None,
        })
        .max()
        .unwrap_or(1);
    TunableEnvelopeBounds {
        ingest_max_flush_age_ms: TunableRangeU64::exact(p.packing.ingest_flush.max_flush_age_ms),
        ingest_target_bytes: TunableRangeU64::exact(p.packing.ingest_flush.target_ingest_bytes),
        ingest_max_members: TunableRangeU32::exact(p.packing.ingest_flush.max_members),
        compaction_min_pack_bytes: TunableRangeU64::exact(
            p.packing.compaction_target.min_pack_bytes,
        ),
        compaction_target_pack_bytes: TunableRangeU64::exact(
            p.packing.compaction_target.target_pack_bytes,
        ),
        compaction_max_flush_age_ms: TunableRangeU64::exact(
            p.packing.compaction_target.max_flush_age_ms,
        ),
        compaction_max_members: TunableRangeU32::exact(p.packing.compaction_target.max_members),
        cf_proxy_max_concurrent_shards: TunableRangeU16 {
            min: shards_min,
            max: shards_max,
        },
        allowed_priority_classes: BTreeSet::from([p.scheduling.priority_class]),
        quota_weight: TunableRangeU16::exact(p.scheduling.quota_share.weight),
        warm_cache_ttl_ms: TunableRangeU64::exact(p.retention.warm_cache_ttl_ms),
        max_staging_bytes: TunableRangeU64::exact(p.retention.max_staging_bytes),
        scrub_inventory_cadence_days: TunableRangeU16::exact(p.scrub.inventory_cadence_days),
        scrub_full_cycle_days: TunableRangeU16::exact(p.scrub.full_scrub_cycle_days),
        monthly_staging_budget_cents: TunableRangeU64::exact(
            p.slo_cost.cost_guardrails.monthly_staging_budget_cents,
        ),
        monthly_transfer_budget_cents: TunableRangeU64::exact(
            p.slo_cost.cost_guardrails.monthly_transfer_budget_cents,
        ),
    }
}

fn check_u64_range(
    field: &'static str,
    r: TunableRangeU64,
    floor: u64,
    ceiling: u64,
) -> Result<(), DatasetPolicyError> {
    if r.min < floor || r.max < r.min || r.max > ceiling {
        return Err(DatasetPolicyError::InvalidField {
            field,
            reason: format!(
                "tunable range [{}, {}] outside [{floor}, {ceiling}]",
                r.min, r.max
            ),
        });
    }
    Ok(())
}

fn check_u32_range(
    field: &'static str,
    r: TunableRangeU32,
    floor: u32,
    ceiling: u32,
) -> Result<(), DatasetPolicyError> {
    if r.min < floor || r.max < r.min || r.max > ceiling {
        return Err(DatasetPolicyError::InvalidField {
            field,
            reason: format!(
                "tunable range [{}, {}] outside [{floor}, {ceiling}]",
                r.min, r.max
            ),
        });
    }
    Ok(())
}

fn check_u16_range(
    field: &'static str,
    r: TunableRangeU16,
    floor: u16,
    ceiling: u16,
) -> Result<(), DatasetPolicyError> {
    if r.min < floor || r.max < r.min || r.max > ceiling {
        return Err(DatasetPolicyError::InvalidField {
            field,
            reason: format!(
                "tunable range [{}, {}] outside [{floor}, {ceiling}]",
                r.min, r.max
            ),
        });
    }
    Ok(())
}

fn validate_tunable_bounds(
    b: &TunableEnvelopeBounds,
    max_plaintext_pack_bytes: u64,
) -> Result<(), DatasetPolicyError> {
    check_u64_range(
        "tunable_bounds.ingest_max_flush_age_ms",
        b.ingest_max_flush_age_ms,
        1,
        MAX_D1_SAFE_INTEGER,
    )?;
    check_u64_range(
        "tunable_bounds.ingest_target_bytes",
        b.ingest_target_bytes,
        1,
        max_plaintext_pack_bytes,
    )?;
    check_u32_range(
        "tunable_bounds.ingest_max_members",
        b.ingest_max_members,
        1,
        MAX_PACK_MEMBERS,
    )?;
    check_u64_range(
        "tunable_bounds.compaction_min_pack_bytes",
        b.compaction_min_pack_bytes,
        1,
        max_plaintext_pack_bytes,
    )?;
    check_u64_range(
        "tunable_bounds.compaction_target_pack_bytes",
        b.compaction_target_pack_bytes,
        b.compaction_min_pack_bytes.min,
        max_plaintext_pack_bytes,
    )?;
    check_u64_range(
        "tunable_bounds.compaction_max_flush_age_ms",
        b.compaction_max_flush_age_ms,
        1,
        MAX_D1_SAFE_INTEGER,
    )?;
    check_u32_range(
        "tunable_bounds.compaction_max_members",
        b.compaction_max_members,
        1,
        MAX_PACK_MEMBERS,
    )?;
    check_u16_range(
        "tunable_bounds.cf_proxy_max_concurrent_shards",
        b.cf_proxy_max_concurrent_shards,
        1,
        MAX_CF_PROXY_SHARDS,
    )?;
    if b.allowed_priority_classes.is_empty() {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunable_bounds.allowed_priority_classes",
            reason: "must contain at least one allowed priority class".to_owned(),
        });
    }
    check_u16_range(
        "tunable_bounds.quota_weight",
        b.quota_weight,
        1,
        MAX_QUOTA_WEIGHT,
    )?;
    check_u64_range(
        "tunable_bounds.warm_cache_ttl_ms",
        b.warm_cache_ttl_ms,
        0,
        MAX_D1_SAFE_INTEGER,
    )?;
    check_u64_range(
        "tunable_bounds.max_staging_bytes",
        b.max_staging_bytes,
        1,
        MAX_D1_SAFE_INTEGER,
    )?;
    check_u16_range(
        "tunable_bounds.scrub_inventory_cadence_days",
        b.scrub_inventory_cadence_days,
        1,
        MAX_INVENTORY_CADENCE_DAYS,
    )?;
    check_u16_range(
        "tunable_bounds.scrub_full_cycle_days",
        b.scrub_full_cycle_days,
        b.scrub_inventory_cadence_days.min,
        MAX_SCRUB_CYCLE_DAYS,
    )?;
    check_u64_range(
        "tunable_bounds.monthly_staging_budget_cents",
        b.monthly_staging_budget_cents,
        1,
        MAX_D1_SAFE_INTEGER,
    )?;
    check_u64_range(
        "tunable_bounds.monthly_transfer_budget_cents",
        b.monthly_transfer_budget_cents,
        1,
        MAX_D1_SAFE_INTEGER,
    )?;
    Ok(())
}

fn validate_template_within_bounds(
    p: &DatasetPolicyTemplate,
    b: &TunableEnvelopeBounds,
) -> Result<(), DatasetPolicyError> {
    let f = &p.packing.ingest_flush;
    let c = &p.packing.compaction_target;
    if !b.ingest_max_flush_age_ms.contains(f.max_flush_age_ms)
        || !b.ingest_target_bytes.contains(f.target_ingest_bytes)
        || !b.ingest_max_members.contains(f.max_members)
        || !b.compaction_min_pack_bytes.contains(c.min_pack_bytes)
        || !b.compaction_target_pack_bytes.contains(c.target_pack_bytes)
        || !b.compaction_max_flush_age_ms.contains(c.max_flush_age_ms)
        || !b.compaction_max_members.contains(c.max_members)
        || !b
            .allowed_priority_classes
            .contains(&p.scheduling.priority_class)
        || !b.quota_weight.contains(p.scheduling.quota_share.weight)
        || !b.warm_cache_ttl_ms.contains(p.retention.warm_cache_ttl_ms)
        || !b.max_staging_bytes.contains(p.retention.max_staging_bytes)
        || !b
            .scrub_inventory_cadence_days
            .contains(p.scrub.inventory_cadence_days)
        || !b
            .scrub_full_cycle_days
            .contains(p.scrub.full_scrub_cycle_days)
        || !b
            .monthly_staging_budget_cents
            .contains(p.slo_cost.cost_guardrails.monthly_staging_budget_cents)
        || !b
            .monthly_transfer_budget_cents
            .contains(p.slo_cost.cost_guardrails.monthly_transfer_budget_cents)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunable_bounds",
            reason: "initial applied policy scalar values fall outside resolved tunable_bounds"
                .to_owned(),
        });
    }
    for leg in &p.scheduling.topology_legs {
        if let TopologyLegPolicy::CfProxy {
            max_concurrent_shards,
            ..
        } = leg
            && !b
                .cf_proxy_max_concurrent_shards
                .contains(*max_concurrent_shards)
        {
            return Err(DatasetPolicyError::InvalidField {
                field: "tunable_bounds.cf_proxy_max_concurrent_shards",
                reason: "cf_proxy max_concurrent_shards falls outside tunable_bounds".to_owned(),
            });
        }
    }
    Ok(())
}

/// Validates routine commit-confirmed [`AppliedTunableScalars`] against an
/// active [`EffectiveDatasetPolicy`]'s frozen `resolved_tunable_bounds`.
///
/// # Errors
///
/// Returns [`DatasetPolicyError`] if any scalar exceeds the pinned tunable
/// envelope, violates pack geometry (`min <= target <= CARRENC1 plaintext`),
/// references an unknown `CfProxy` leg, or references an unapproved sink in
/// `read_preference`.
pub fn validate_applied_tunables_against_policy(
    effective: &EffectiveDatasetPolicy,
    tunables: &AppliedTunableScalars,
) -> Result<(), DatasetPolicyError> {
    if tunables.schema != APPLIED_TUNABLE_SCALARS_SCHEMA {
        return Err(DatasetPolicyError::InvalidSchema {
            expected: APPLIED_TUNABLE_SCALARS_SCHEMA,
            actual: tunables.schema.clone(),
        });
    }
    let b = &effective.resolved_tunable_bounds;
    if let Some(ref f) = tunables.ingest_flush
        && (!b.ingest_max_flush_age_ms.contains(f.max_flush_age_ms)
            || !b.ingest_target_bytes.contains(f.target_ingest_bytes)
            || !b.ingest_max_members.contains(f.max_members))
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.ingest_flush",
            reason: "outside active tunable_bounds".to_owned(),
        });
    }
    let eff_min = tunables
        .compaction_min_pack_bytes
        .unwrap_or(effective.policy.packing.compaction_target.min_pack_bytes);
    let eff_target = tunables
        .compaction_target_pack_bytes
        .unwrap_or(effective.policy.packing.compaction_target.target_pack_bytes);
    if !b.compaction_min_pack_bytes.contains(eff_min)
        || !b.compaction_target_pack_bytes.contains(eff_target)
        || eff_min > eff_target
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.compaction_pack_bytes",
            reason: "compaction min/target bytes violate active tunable_bounds or min <= target"
                .to_owned(),
        });
    }
    if let Some(age) = tunables.compaction_max_flush_age_ms
        && !b.compaction_max_flush_age_ms.contains(age)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.compaction_max_flush_age_ms",
            reason: "outside active tunable_bounds".to_owned(),
        });
    }
    if let Some(members) = tunables.compaction_max_members
        && !b.compaction_max_members.contains(members)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.compaction_max_members",
            reason: "outside active tunable_bounds".to_owned(),
        });
    }
    validate_applied_tunables_routing_and_slo(effective, tunables)
}

fn validate_applied_tunables_routing_and_slo(
    effective: &EffectiveDatasetPolicy,
    tunables: &AppliedTunableScalars,
) -> Result<(), DatasetPolicyError> {
    let b = &effective.resolved_tunable_bounds;
    let cf_legs: BTreeSet<&str> = effective
        .policy
        .scheduling
        .topology_legs
        .iter()
        .filter_map(|leg| match leg {
            TopologyLegPolicy::CfProxy { leg_id, .. } => Some(leg_id.as_str()),
            _ => None,
        })
        .collect();
    for (leg_id, shards) in &tunables.cf_proxy_max_concurrent_shards {
        if !cf_legs.contains(leg_id.as_str()) || !b.cf_proxy_max_concurrent_shards.contains(*shards)
        {
            return Err(DatasetPolicyError::InvalidField {
                field: "tunables.cf_proxy_max_concurrent_shards",
                reason: format!(
                    "unknown cf_proxy leg [{leg_id}] or shards [{shards}] outside bounds"
                ),
            });
        }
    }
    if let Some(prio) = tunables.priority_class
        && !b.allowed_priority_classes.contains(&prio)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.priority_class",
            reason: "priority_class outside allowed_priority_classes".to_owned(),
        });
    }
    if let Some(w) = tunables.quota_weight
        && !b.quota_weight.contains(w)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.quota_weight",
            reason: "quota_weight outside active tunable_bounds".to_owned(),
        });
    }
    validate_applied_tunables_retention_and_slo(effective, tunables)
}

fn validate_applied_tunables_retention_and_slo(
    effective: &EffectiveDatasetPolicy,
    tunables: &AppliedTunableScalars,
) -> Result<(), DatasetPolicyError> {
    let b = &effective.resolved_tunable_bounds;
    if let Some(ttl) = tunables.warm_cache_ttl_ms
        && !b.warm_cache_ttl_ms.contains(ttl)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.warm_cache_ttl_ms",
            reason: "warm_cache_ttl_ms outside active tunable_bounds".to_owned(),
        });
    }
    if let Some(bytes) = tunables.max_staging_bytes
        && !b.max_staging_bytes.contains(bytes)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.max_staging_bytes",
            reason: "max_staging_bytes outside active tunable_bounds".to_owned(),
        });
    }
    if let Some(ref scrub) = tunables.scrub
        && (!b
            .scrub_inventory_cadence_days
            .contains(scrub.inventory_cadence_days)
            || !b
                .scrub_full_cycle_days
                .contains(scrub.full_scrub_cycle_days)
            || scrub.inventory_cadence_days > scrub.full_scrub_cycle_days)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.scrub",
            reason: "scrub cadence outside active tunable_bounds or inventory > full cycle"
                .to_owned(),
        });
    }
    if let Some(v) = tunables.monthly_staging_budget_cents
        && !b.monthly_staging_budget_cents.contains(v)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.monthly_staging_budget_cents",
            reason: "outside active tunable_bounds".to_owned(),
        });
    }
    if let Some(v) = tunables.monthly_transfer_budget_cents
        && !b.monthly_transfer_budget_cents.contains(v)
    {
        return Err(DatasetPolicyError::InvalidField {
            field: "tunables.monthly_transfer_budget_cents",
            reason: "outside active tunable_bounds".to_owned(),
        });
    }
    if let Some(ref prefs) = tunables.read_preference {
        let allowed: BTreeSet<&str> = effective
            .approved_sink_principals
            .iter()
            .map(|p| p.sink_id.as_str())
            .chain(
                effective
                    .policy
                    .backup
                    .async_mirrors
                    .iter()
                    .map(String::as_str),
            )
            .collect();
        let mut seen = BTreeSet::new();
        for s in prefs {
            if !allowed.contains(s.as_str()) || !seen.insert(s.as_str()) {
                return Err(DatasetPolicyError::InvalidField {
                    field: "tunables.read_preference",
                    reason: format!("sink [{s}] is duplicate or not an approved archive sink"),
                });
            }
        }
    }
    Ok(())
}
