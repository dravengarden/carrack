//! D1 persistence and operator HTTP handlers for First-Class `Dataset`
//! policies (`DatasetPolicyPreset` revisions, approval-gated compiled
//! `EffectiveDatasetPolicy` activations with durable reader revocation fences,
//! single-snapshot active reads, and monotonic `activation_seq` history).

use carrack_backup_contract::dataset_policy::{
    DATASET_POLICY_PRESET_SCHEMA, DatasetPolicyPreset, DatasetSpec,
    EFFECTIVE_DATASET_POLICY_SCHEMA, EffectiveDatasetPolicy, MAX_D1_SAFE_INTEGER,
    MAX_EFFECTIVE_POLICY_BYTES, PolicyDiffReport, RetrospectiveScope,
    classify_effective_policy_diff, compile_preset_digest, compile_retrospective_scope_digest,
    compute_approved_destinations_digest,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::{Date, Request, Response, Result};

use crate::d1_compat;
use crate::dataset_policy_support::{
    IDEMPOTENCY_TTL_MS, MAX_ACTIVATE_REQUEST_BYTES, MAX_PRESET_REQUEST_BYTES, PendingFenceView,
    RevisionRow, compile_against_authoritative_state, conflict_or_replay, dataset_exists,
    effective_policy_record_key, find_idempotency, json_response, preset_record_key,
    read_idempotent_json, replay_idempotency, revision_digest_exists, revision_exists, sha256_hex,
    valid_approval_ref, valid_audit_reason, value_opt_string, value_string, value_u64,
};
use crate::http::error_response;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishDatasetPolicyPresetRequest {
    expected_revision: u64,
    preset: DatasetPolicyPreset,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivateDatasetPolicyRequest {
    expected_activation_seq: u64,
    spec: DatasetSpec,
    #[serde(default)]
    retrospective_scope: Option<RetrospectiveScope>,
    #[serde(default)]
    approval_ref: Option<String>,
    audit_reason: String,
}

#[derive(Deserialize)]
struct RetentionOwnerRow {
    retention_owner: String,
}

#[derive(Deserialize)]
struct LegacyAliasRow {
    dataset_id: String,
    legacy_archive_id: String,
    canonical_physical_root_slug: String,
}

#[derive(Deserialize)]
struct IdentityReservationRow {
    dataset_id: String,
    archive_id: String,
    physical_root_slug: String,
    v2_alias_eligible: u64,
}

#[derive(Deserialize)]
struct ActivePolicyDigestRow {
    archive_id: String,
    physical_root_slug: String,
    active_activation_seq: u64,
    active_policy_content_digest_hex: String,
}

#[derive(Deserialize)]
struct ApprovalGrantRow {
    dataset_id: String,
    expected_predecessor_seq: u64,
    proposed_policy_content_digest_hex: String,
    approved_destinations_digest_hex: String,
    retrospective_scope_digest_hex: Option<String>,
    approved_by: String,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct ActiveSnapshotRow {
    hold_epoch: u64,
    policy_epoch: u64,
    retention_owner: String,
    retention_owner_explicit: u64,
    archive_id: Option<String>,
    physical_root_slug: Option<String>,
    active_activation_seq: Option<u64>,
    active_policy_content_digest_hex: Option<String>,
    active_hard_policy_digest_hex: Option<String>,
    active_allowed_envelope_digest_hex: Option<String>,
    updated_at_ms: Option<u64>,
    payload_json: Option<String>,
    tunable_config_revision: u64,
    tunable_activation_seq: Option<u64>,
    tunables_json: Option<String>,
    tier1_config_revision: u64,
    tier1_active_tunables_json: Option<String>,
    tier1_active_digest_hex: Option<String>,
    tier1_policy_activation_seq: Option<u64>,
    tier1_policy_envelope_digest_hex: Option<String>,
    tier1_synced_tunable_revision: Option<u64>,
    pending_fences_json: String,
}

#[derive(Deserialize, Serialize)]
struct ActivationHistoryRow {
    dataset_id: String,
    activation_seq: u64,
    predecessor_seq: u64,
    archive_id: String,
    physical_root_slug: String,
    policy_content_digest_hex: String,
    hard_policy_digest_hex: String,
    allowed_envelope_digest_hex: String,
    approved_destinations_digest_hex: String,
    change_class: String,
    retrospective_scope_json: Option<String>,
    retrospective_scope_digest_hex: Option<String>,
    approval_ref: Option<String>,
    audit_reason: String,
    activated_by: String,
    activated_at_ms: u64,
}

struct PresetEnvelope<'a> {
    preset_id: &'a str,
    revision: u64,
    record_key: &'a str,
    content_digest_hex: &'a str,
    schema_id: &'a str,
    created_by: &'a str,
    audit_reason: &'a str,
    created_at_ms: u64,
    preset: &'a Value,
}

struct PresetPublishRecord<'a> {
    preset_id: &'a str,
    revision: u64,
    record_key: &'a str,
    content_digest_hex: &'a str,
    payload_json: &'a str,
    audit_reason: &'a str,
    scope: &'a str,
    idempotency_key: &'a str,
    request_hash: &'a str,
    preset: &'a DatasetPolicyPreset,
}

struct ValidatedPresetPublish {
    next_revision: u64,
    content_digest_hex: String,
    payload_json: String,
}

struct TransitionClassification {
    change_class: String,
    diff_reasons: Vec<String>,
    revoked_delivery_sinks: Vec<String>,
    revoked_async_mirrors: Vec<String>,
    needs_approval: bool,
}

struct ActivationPlan {
    next_seq: u64,
    compiled: EffectiveDatasetPolicy,
    effective_json: String,
    approved_destinations_digest_hex: String,
    needs_identity_insert: bool,
    transition: TransitionClassification,
    retrospective_scope_json: Option<String>,
    retrospective_scope_digest_hex: Option<String>,
    approval_ref: Option<String>,
    audit_reason: String,
    fence_ids: Vec<(String, &'static str, String)>,
}

struct ActivationWriteContext<'a> {
    dataset_id: &'a str,
    scope: &'a str,
    idempotency_key: &'a str,
    request_hash: &'a str,
    now_ms: u64,
}

fn preset_envelope_json(env: &PresetEnvelope<'_>) -> Value {
    json!({
        "dataset_policy_preset": {
            "preset_id": env.preset_id,
            "preset_revision": env.revision,
            "record_key": env.record_key,
            "content_digest_hex": env.content_digest_hex,
            "schema_id": env.schema_id,
            "created_by": env.created_by,
            "audit_reason": env.audit_reason,
            "created_at_ms": env.created_at_ms,
            "preset": env.preset
        }
    })
}

fn validate_preset_publish(
    preset_id: &str,
    input: &PublishDatasetPolicyPresetRequest,
) -> Result<std::result::Result<ValidatedPresetPublish, Response>> {
    let Some(next_revision) = input.expected_revision.checked_add(1) else {
        return Ok(Err(error_response(
            "invalid_dataset_policy_preset",
            "expected_revision overflow",
            400,
        )?));
    };
    if next_revision > MAX_D1_SAFE_INTEGER
        || input.preset.preset_id != preset_id
        || input.preset.preset_revision != next_revision
    {
        return Ok(Err(error_response(
            "invalid_dataset_policy_preset",
            "preset_id and preset_revision must match the route and expected_revision + 1",
            400,
        )?));
    }
    if !valid_audit_reason(&input.audit_reason) {
        return Ok(Err(error_response(
            "invalid_audit_reason",
            "audit_reason must be 8-512 printable bytes",
            400,
        )?));
    }
    let content_digest_hex = match compile_preset_digest(&input.preset) {
        Ok(digest) => digest,
        Err(error) => {
            return Ok(Err(error_response(
                "invalid_dataset_policy_preset",
                &error.to_string(),
                400,
            )?));
        }
    };
    let payload_json = serde_json::to_string(&input.preset)?;
    if payload_json.len() > MAX_EFFECTIVE_POLICY_BYTES {
        return Ok(Err(error_response(
            "invalid_dataset_policy_preset",
            "Compiled preset JSON exceeds the 64 KiB D1 payload ceiling",
            400,
        )?));
    }
    Ok(Ok(ValidatedPresetPublish {
        next_revision,
        content_digest_hex,
        payload_json,
    }))
}

async fn persist_preset_revision(
    database: &D1Database,
    record: &PresetPublishRecord<'_>,
) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let preset_value = serde_json::to_value(record.preset)?;
    let response_value = preset_envelope_json(&PresetEnvelope {
        preset_id: record.preset_id,
        revision: record.revision,
        record_key: record.record_key,
        content_digest_hex: record.content_digest_hex,
        schema_id: DATASET_POLICY_PRESET_SCHEMA,
        created_by: "control-api-token",
        audit_reason: record.audit_reason,
        created_at_ms: now_ms,
        preset: &preset_value,
    });
    let response_json = serde_json::to_string(&response_value)?;
    let expires_at_ms = now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{}:{}", record.scope, record.idempotency_key))[..40]
    );
    let audit_detail = serde_json::to_string(&json!({
        "preset_id": record.preset_id,
        "preset_revision": record.revision,
        "content_digest_hex": record.content_digest_hex,
        "audit_reason": record.audit_reason,
    }))?;
    let statements = vec![
        database
            .prepare(
                "INSERT INTO policy_and_topology_revisions (
                     record_kind, record_key, content_digest_hex, schema_id,
                     payload_json, created_by, audit_reason, created_at_ms
                 ) VALUES ('dataset_policy_preset', ?1, ?2, ?3, ?4, 'control-api-token', ?5, ?6)",
            )
            .bind(&[
                value_string(record.record_key),
                value_string(record.content_digest_hex),
                value_string(DATASET_POLICY_PRESET_SCHEMA),
                value_string(record.payload_json),
                value_string(record.audit_reason),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 ) VALUES (?1, 'control-api-token', 'publish_dataset_policy_preset',
                           'dataset_policy_preset', ?2, ?3, ?4)",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(record.record_key),
                value_string(&audit_detail),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records (
                     scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)",
            )
            .bind(&[
                value_string(record.scope),
                value_string(record.idempotency_key),
                value_string(record.request_hash),
                value_string(&response_json),
                value_u64(now_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
    ];
    match d1_compat::batch_changes(database, statements).await {
        Ok(_) => json_response(&response_value, 201),
        Err(error) => {
            if let Some(existing) =
                find_idempotency(database, record.scope, record.idempotency_key).await?
            {
                return replay_idempotency(&existing, record.request_hash);
            }
            let message = error.to_string();
            if message.contains("policy_and_topology_revisions")
                || message.contains("UNIQUE constraint")
            {
                return error_response(
                    "dataset_policy_preset_conflict",
                    "Concurrent dataset policy preset publication conflicted",
                    409,
                );
            }
            Err(error)
        }
    }
}

/// Publish one immutable `DatasetPolicyPreset` revision without mutating any
/// dataset's active policy.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or serialization failures.
pub async fn publish_preset(
    request: &mut Request,
    database: &D1Database,
    preset_id: &str,
) -> Result<Response> {
    let (idempotency_key, input) = match read_idempotent_json::<PublishDatasetPolicyPresetRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_dataset_policy_preset",
        "Dataset policy preset payload is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    let ValidatedPresetPublish {
        next_revision,
        content_digest_hex,
        payload_json,
    } = match validate_preset_publish(preset_id, &input)? {
        Ok(validated) => validated,
        Err(response) => return Ok(response),
    };
    let scope = format!("dataset-policy-preset-publish:{preset_id}");
    let request_hash = sha256_hex(serde_json::to_string(&json!({
        "preset_id": preset_id,
        "expected_revision": input.expected_revision,
        "content_digest_hex": content_digest_hex,
        "audit_reason": input.audit_reason,
    }))?);
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if input.expected_revision > 0
        && !revision_exists(
            database,
            "dataset_policy_preset",
            &preset_record_key(preset_id, input.expected_revision),
        )
        .await?
    {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "dataset_policy_preset_conflict",
            "expected_revision does not exist for this dataset policy preset",
        )
        .await;
    }
    let record_key = preset_record_key(preset_id, next_revision);
    if revision_exists(database, "dataset_policy_preset", &record_key).await?
        || revision_digest_exists(database, "dataset_policy_preset", &content_digest_hex).await?
    {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "dataset_policy_preset_conflict",
            "Target dataset policy preset revision already exists",
        )
        .await;
    }
    persist_preset_revision(
        database,
        &PresetPublishRecord {
            preset_id,
            revision: next_revision,
            record_key: &record_key,
            content_digest_hex: &content_digest_hex,
            payload_json: &payload_json,
            audit_reason: &input.audit_reason,
            scope: &scope,
            idempotency_key: &idempotency_key,
            request_hash: &request_hash,
            preset: &input.preset,
        },
    )
    .await
}

/// Read one immutable published `DatasetPolicyPreset` revision.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON deserialization failures.
pub async fn get_preset(database: &D1Database, preset_id: &str, revision: u64) -> Result<Response> {
    let record_key = preset_record_key(preset_id, revision);
    let Some(row) = database
        .prepare(
            "SELECT record_key, content_digest_hex, schema_id, payload_json,
                    created_by, audit_reason, created_at_ms
               FROM policy_and_topology_revisions
              WHERE record_kind = 'dataset_policy_preset' AND record_key = ?1",
        )
        .bind(&[value_string(&record_key)])?
        .first::<RevisionRow>(None)
        .await?
    else {
        return error_response(
            "dataset_policy_preset_not_found",
            "Dataset policy preset revision was not found",
            404,
        );
    };
    let preset: Value = serde_json::from_str(&row.payload_json)?;
    json_response(
        &preset_envelope_json(&PresetEnvelope {
            preset_id,
            revision,
            record_key: &row.record_key,
            content_digest_hex: &row.content_digest_hex,
            schema_id: &row.schema_id,
            created_by: &row.created_by,
            audit_reason: &row.audit_reason,
            created_at_ms: row.created_at_ms,
            preset: &preset,
        }),
        200,
    )
}

async fn verify_legacy_alias_ownership(
    database: &D1Database,
    dataset_id: &str,
    archive_id: &str,
) -> Result<std::result::Result<(), Response>> {
    if archive_id == dataset_id {
        return Ok(Ok(()));
    }
    let sibling_or_unowned = database
        .prepare(
            "SELECT 1 AS flag FROM dataset_identity_reservations
              WHERE reservation_kind = 'dataset_archive'
                AND scope_id = '*'
                AND dataset_id = ?1
                AND archive_id != ?2
             UNION ALL
             SELECT 1 AS flag WHERE NOT EXISTS (
                 SELECT 1 FROM dataset_identity_reservations
                  WHERE reservation_kind = 'dataset_archive'
                    AND scope_id = '*'
                    AND dataset_id = ?1
                    AND archive_id = ?2
             )
             LIMIT 1",
        )
        .bind(&[value_string(dataset_id), value_string(archive_id)])?
        .first::<serde_json::Value>(None)
        .await?
        .is_some();
    if !sibling_or_unowned {
        return Ok(Ok(()));
    }
    let owner = database
        .prepare("SELECT retention_owner FROM dataset_retention_owners WHERE dataset_id = ?1")
        .bind(&[value_string(dataset_id)])?
        .first::<RetentionOwnerRow>(None)
        .await?;
    if owner.as_ref().map(|r| r.retention_owner.as_str()) != Some("v2_quorum_controller") {
        return Ok(Err(error_response(
            "dataset_archive_alias_requires_v2_owner",
            "Adopting a legacy archive_id != dataset_id without sole legacy binding requires v2_quorum_controller ownership",
            409,
        )?));
    }
    Ok(Ok(()))
}

async fn check_legacy_identity_alias(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    archive_id: &str,
    physical_root_slug: &str,
) -> Result<Option<std::result::Result<bool, Response>>> {
    let Some(alias) = database
        .prepare(
            "SELECT dataset_id, legacy_archive_id, canonical_physical_root_slug
               FROM dataset_legacy_identity_aliases
              WHERE dataset_id = ?1
                 OR legacy_archive_id = ?2
                 OR canonical_physical_root_slug = ?3",
        )
        .bind(&[
            value_string(ctx.dataset_id),
            value_string(archive_id),
            value_string(physical_root_slug),
        ])?
        .first::<LegacyAliasRow>(None)
        .await?
    else {
        return Ok(None);
    };
    if alias.dataset_id == ctx.dataset_id
        && alias.legacy_archive_id == archive_id
        && alias.canonical_physical_root_slug == physical_root_slug
    {
        if let Err(resp) =
            verify_legacy_alias_ownership(database, ctx.dataset_id, archive_id).await?
        {
            return Ok(Some(Err(resp)));
        }
        return Ok(Some(Ok(false)));
    }
    Ok(Some(Err(conflict_or_replay(
        database,
        ctx.scope,
        ctx.idempotency_key,
        ctx.request_hash,
        "dataset_identity_conflict",
        "dataset_id, archive_id, or physical_root_slug conflicts with an audited legacy identity alias",
    )
    .await?)))
}

async fn check_identity_reservation(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    archive_id: &str,
    physical_root_slug: &str,
) -> Result<std::result::Result<bool, Response>> {
    if let Some(outcome) =
        check_legacy_identity_alias(database, ctx, archive_id, physical_root_slug).await?
    {
        return Ok(outcome);
    }
    let rows = database
        .prepare(
            "SELECT dataset_id, archive_id, physical_root_slug, v2_alias_eligible
               FROM dataset_identity_reservations
              WHERE reservation_kind = 'dataset_archive'
                AND scope_id = '*'
                AND (dataset_id = ?1 OR archive_id = ?2 OR physical_root_slug = ?3)",
        )
        .bind(&[
            value_string(ctx.dataset_id),
            value_string(archive_id),
            value_string(physical_root_slug),
        ])?
        .all()
        .await?
        .results::<IdentityReservationRow>()?;
    if rows.is_empty() {
        if archive_id != ctx.dataset_id {
            let owner = database
                .prepare(
                    "SELECT retention_owner FROM dataset_retention_owners WHERE dataset_id = ?1",
                )
                .bind(&[value_string(ctx.dataset_id)])?
                .first::<RetentionOwnerRow>(None)
                .await?;
            if owner.as_ref().map(|r| r.retention_owner.as_str()) != Some("v2_quorum_controller") {
                return Ok(Err(error_response(
                    "dataset_archive_alias_requires_v2_owner",
                    "archive_id != dataset_id is permitted only after the dataset is owned by v2_quorum_controller",
                    409,
                )?));
            }
        }
        return Ok(Ok(true));
    }
    if rows.len() == 1 {
        let row = &rows[0];
        if row.dataset_id == ctx.dataset_id
            && row.archive_id == archive_id
            && row.physical_root_slug == physical_root_slug
        {
            if row.v2_alias_eligible != 1 {
                return Ok(Err(error_response(
                    "dataset_identity_ineligible",
                    "Legacy dataset identity reservation requires audited adoption via legacy-identity:adopt",
                    409,
                )?));
            }
            return Ok(Ok(false));
        }
    }
    Ok(Err(conflict_or_replay(
        database,
        ctx.scope,
        ctx.idempotency_key,
        ctx.request_hash,
        "dataset_identity_conflict",
        "dataset_id, archive_id, or physical_root_slug conflicts with an existing identity reservation",
    )
    .await?))
}

async fn classify_transition(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    expected_activation_seq: u64,
    compiled: &EffectiveDatasetPolicy,
) -> Result<std::result::Result<TransitionClassification, Response>> {
    let active = database
        .prepare(
            "SELECT archive_id, physical_root_slug, active_activation_seq,
                    active_policy_content_digest_hex
               FROM dataset_active_policies
              WHERE dataset_id = ?1",
        )
        .bind(&[value_string(ctx.dataset_id)])?
        .first::<ActivePolicyDigestRow>(None)
        .await?;
    let current_seq = active.as_ref().map_or(0, |row| row.active_activation_seq);
    if current_seq != expected_activation_seq {
        return Ok(Err(conflict_or_replay(
            database,
            ctx.scope,
            ctx.idempotency_key,
            ctx.request_hash,
            "dataset_policy_activation_conflict",
            "expected_activation_seq does not match the dataset's active policy sequence",
        )
        .await?));
    }
    let Some(active_row) = active else {
        return Ok(Ok(TransitionClassification {
            change_class: "initial_activation".to_owned(),
            diff_reasons: vec!["initial dataset policy activation granting data access".to_owned()],
            revoked_delivery_sinks: Vec::new(),
            revoked_async_mirrors: Vec::new(),
            needs_approval: true,
        }));
    };
    if active_row.archive_id != compiled.archive_id
        || active_row.physical_root_slug != compiled.physical_root_slug
    {
        return Ok(Err(error_response(
            "dataset_identity_conflict",
            "archive_id and physical_root_slug are immutable once bound to a dataset",
            409,
        )?));
    }
    let prev_row = database
        .prepare(
            "SELECT record_key, content_digest_hex, schema_id, payload_json,
                    created_by, audit_reason, created_at_ms
               FROM policy_and_topology_revisions
              WHERE record_kind = 'effective_dataset_policy'
                AND content_digest_hex = ?1",
        )
        .bind(&[value_string(&active_row.active_policy_content_digest_hex)])?
        .first::<RevisionRow>(None)
        .await?
        .ok_or_else(|| {
            worker::Error::RustError(
                "active effective_dataset_policy revision row is missing".to_owned(),
            )
        })?;
    let prev_policy: EffectiveDatasetPolicy = serde_json::from_str(&prev_row.payload_json)?;
    let PolicyDiffReport {
        class,
        reasons,
        requires_out_of_band_approval,
        revoked_delivery_sinks,
        revoked_async_mirrors,
    } = classify_effective_policy_diff(&prev_policy, compiled);
    Ok(Ok(TransitionClassification {
        change_class: class.as_str().to_owned(),
        diff_reasons: reasons,
        revoked_delivery_sinks,
        revoked_async_mirrors,
        needs_approval: requires_out_of_band_approval,
    }))
}

async fn verify_bound_approval(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    predecessor_seq: u64,
    approval_ref: &str,
    policy_digest: &str,
    destinations_digest: &str,
    retrospective_scope_digest: Option<&str>,
) -> Result<std::result::Result<(), Response>> {
    let Some(grant) = database
        .prepare(
            "SELECT dataset_id, expected_predecessor_seq,
                    proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                    retrospective_scope_digest_hex, approved_by, expires_at_ms
               FROM dataset_policy_approvals
              WHERE approval_ref = ?1",
        )
        .bind(&[value_string(approval_ref)])?
        .first::<ApprovalGrantRow>(None)
        .await?
    else {
        return Ok(Err(error_response(
            "dataset_policy_approval_not_found",
            "Referenced approval_ref does not exist in dataset_policy_approvals",
            409,
        )?));
    };
    if grant.dataset_id != ctx.dataset_id
        || grant.expected_predecessor_seq != predecessor_seq
        || grant.proposed_policy_content_digest_hex != policy_digest
        || grant.approved_destinations_digest_hex != destinations_digest
        || grant.retrospective_scope_digest_hex.as_deref() != retrospective_scope_digest
        || grant.approved_by == "control-api-token"
        || grant.expires_at_ms < ctx.now_ms
    {
        return Ok(Err(error_response(
            "dataset_policy_approval_mismatch",
            "Approval grant is expired or does not match dataset, predecessor, policy digest, destinations, or retrospective scope",
            409,
        )?));
    }
    Ok(Ok(()))
}

async fn prepare_activation_plan(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    input: ActivateDatasetPolicyRequest,
    retrospective_pair: Option<(String, String)>,
) -> Result<std::result::Result<ActivationPlan, Response>> {
    let Some(next_seq) = input.expected_activation_seq.checked_add(1) else {
        return Ok(Err(error_response(
            "invalid_dataset_policy",
            "expected_activation_seq overflow",
            400,
        )?));
    };
    if next_seq > MAX_D1_SAFE_INTEGER {
        return Ok(Err(error_response(
            "invalid_dataset_policy",
            "expected_activation_seq exceeds D1 safe integer range",
            400,
        )?));
    }
    let (compiled, effective_json) = match compile_against_authoritative_state(
        database,
        ctx.dataset_id,
        &input.spec,
        ctx.now_ms,
    )
    .await?
    {
        Ok(pair) => pair,
        Err(response) => return Ok(Err(response)),
    };
    let approved_destinations_digest_hex = compute_approved_destinations_digest(&compiled)
        .map_err(|err| worker::Error::RustError(err.to_string()))?;
    let needs_identity_insert = match check_identity_reservation(
        database,
        ctx,
        &compiled.archive_id,
        &compiled.physical_root_slug,
    )
    .await?
    {
        Ok(needs_insert) => needs_insert,
        Err(response) => return Ok(Err(response)),
    };
    let transition =
        match classify_transition(database, ctx, input.expected_activation_seq, &compiled).await? {
            Ok(transition) => transition,
            Err(response) => return Ok(Err(response)),
        };
    let (retrospective_scope_json, retrospective_scope_digest_hex) = match retrospective_pair {
        Some((json_str, digest)) => (Some(json_str), Some(digest)),
        None => (None, None),
    };
    if let Err(resp) = enforce_activation_approval(
        database,
        ctx,
        input.expected_activation_seq,
        transition.needs_approval || retrospective_scope_json.is_some(),
        input.approval_ref.as_deref(),
        &compiled.policy_content_digest_hex,
        &approved_destinations_digest_hex,
        retrospective_scope_digest_hex.as_deref(),
    )
    .await?
    {
        return Ok(Err(resp));
    }
    let fence_ids = build_revocation_fence_ids(ctx.dataset_id, next_seq, &transition);
    Ok(Ok(ActivationPlan {
        next_seq,
        compiled,
        effective_json,
        approved_destinations_digest_hex,
        needs_identity_insert,
        transition,
        retrospective_scope_json,
        retrospective_scope_digest_hex,
        approval_ref: input.approval_ref,
        audit_reason: input.audit_reason,
        fence_ids,
    }))
}

#[expect(
    clippy::too_many_arguments,
    reason = "single internal approval gate binding dataset, predecessor, digests, and scope"
)]
async fn enforce_activation_approval(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    expected_predecessor_seq: u64,
    approval_required: bool,
    approval_ref: Option<&str>,
    policy_digest: &str,
    destinations_digest: &str,
    scope_digest: Option<&str>,
) -> Result<std::result::Result<(), Response>> {
    match (approval_required, approval_ref) {
        (true, None) => Ok(Err(error_response(
            "dataset_policy_approval_required",
            "Verified out-of-band approval_ref is required for initial access grants, privileged changes, or retrospective_scope",
            409,
        )?)),
        (_, Some(reference)) => {
            verify_bound_approval(
                database,
                ctx,
                expected_predecessor_seq,
                reference,
                policy_digest,
                destinations_digest,
                scope_digest,
            )
            .await
        }
        (false, None) => Ok(Ok(())),
    }
}

fn build_revocation_fence_ids(
    dataset_id: &str,
    activation_seq: u64,
    transition: &TransitionClassification,
) -> Vec<(String, &'static str, String)> {
    let mut fences = Vec::new();
    for sink_id in &transition.revoked_delivery_sinks {
        let digest = sha256_hex(format!(
            "revocation-fence:v1\0{dataset_id}\0{activation_seq}\0delivery_sink\0{sink_id}"
        ));
        fences.push((
            format!("fence_{}", &digest[..40]),
            "delivery_sink",
            sink_id.clone(),
        ));
    }
    for mirror_id in &transition.revoked_async_mirrors {
        let digest = sha256_hex(format!(
            "revocation-fence:v1\0{dataset_id}\0{activation_seq}\0async_mirror\0{mirror_id}"
        ));
        fences.push((
            format!("fence_{}", &digest[..40]),
            "async_mirror",
            mirror_id.clone(),
        ));
    }
    fences
}

fn build_activation_response(
    dataset_id: &str,
    plan: &ActivationPlan,
    now_ms: u64,
) -> Result<Value> {
    let effective_value = serde_json::to_value(&plan.compiled)?;
    let retrospective_value = plan
        .retrospective_scope_json
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()?;
    let pending_reconcile_cursor = if plan.fence_ids.is_empty() {
        Value::Null
    } else {
        json!({
            "dataset_id": dataset_id,
            "activation_seq": plan.next_seq,
            "fence_ids": plan.fence_ids.iter().map(|(id, _, _)| id).collect::<Vec<_>>()
        })
    };
    Ok(json!({
        "dataset_policy_activation": {
            "dataset_id": dataset_id,
            "archive_id": plan.compiled.archive_id,
            "physical_root_slug": plan.compiled.physical_root_slug,
            "activation_seq": plan.next_seq,
            "predecessor_seq": plan.next_seq - 1,
            "policy_content_digest_hex": plan.compiled.policy_content_digest_hex,
            "hard_policy_digest_hex": plan.compiled.hard_policy_digest_hex,
            "allowed_envelope_digest_hex": plan.compiled.allowed_envelope_digest_hex,
            "approved_destinations_digest_hex": plan.approved_destinations_digest_hex,
            "effective_max_encoded_pack_bytes": plan.compiled.effective_max_encoded_pack_bytes,
            "selected_placement_sinks": plan.compiled.selected_placement_sinks,
            "change_class": plan.transition.change_class,
            "diff_reasons": plan.transition.diff_reasons,
            "revoked_delivery_sinks": plan.transition.revoked_delivery_sinks,
            "revoked_async_mirrors": plan.transition.revoked_async_mirrors,
            "pending_reconcile_cursor": pending_reconcile_cursor,
            "retrospective_scope": retrospective_value,
            "retrospective_scope_digest_hex": plan.retrospective_scope_digest_hex,
            "approval_ref": plan.approval_ref,
            "audit_reason": plan.audit_reason,
            "activated_by": "control-api-token",
            "activated_at_ms": now_ms,
            "effective_policy": effective_value
        }
    }))
}

fn build_activation_statements(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    plan: &ActivationPlan,
    response_json: &str,
) -> Result<Vec<D1PreparedStatement>> {
    let eff_key =
        effective_policy_record_key(ctx.dataset_id, &plan.compiled.policy_content_digest_hex);
    let mut statements = Vec::with_capacity(5 + plan.fence_ids.len());
    if plan.needs_identity_insert {
        statements.push(
            database
                .prepare(
                    "INSERT INTO dataset_identity_reservations (
                         reservation_kind, scope_id, identity_value, dataset_id,
                         archive_id, physical_root_slug, v2_alias_eligible,
                         origin, reserved_at_ms
                     ) VALUES ('dataset_archive', '*', ?1, ?2, ?1, ?3, 1, 'v2_dataset_registry', ?4)",
                )
                .bind(&[
                    value_string(&plan.compiled.archive_id),
                    value_string(ctx.dataset_id),
                    value_string(&plan.compiled.physical_root_slug),
                    value_u64(ctx.now_ms)?,
                ])?,
        );
    }
    statements.push(
        database
            .prepare(
                "INSERT INTO policy_and_topology_revisions (
                     record_kind, record_key, content_digest_hex, schema_id,
                     payload_json, created_by, audit_reason, created_at_ms
                 )
                 SELECT 'effective_dataset_policy', ?1, ?2, ?3, ?4, 'control-api-token', ?5, ?6
                  WHERE NOT EXISTS (
                      SELECT 1 FROM policy_and_topology_revisions
                       WHERE record_kind = 'effective_dataset_policy'
                         AND content_digest_hex = ?2
                  )",
            )
            .bind(&[
                value_string(&eff_key),
                value_string(&plan.compiled.policy_content_digest_hex),
                value_string(EFFECTIVE_DATASET_POLICY_SCHEMA),
                value_string(&plan.effective_json),
                value_string(&plan.audit_reason),
                value_u64(ctx.now_ms)?,
            ])?,
    );
    statements.push(
        database
            .prepare(
                "INSERT INTO dataset_policy_activations (
                     dataset_id, activation_seq, predecessor_seq, archive_id,
                     physical_root_slug, policy_content_digest_hex,
                     hard_policy_digest_hex, allowed_envelope_digest_hex,
                     approved_destinations_digest_hex, change_class,
                     retrospective_scope_json, retrospective_scope_digest_hex,
                     approval_ref, audit_reason, activated_by, activated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                           'control-api-token', ?15)",
            )
            .bind(&[
                value_string(ctx.dataset_id),
                value_u64(plan.next_seq)?,
                value_u64(plan.next_seq - 1)?,
                value_string(&plan.compiled.archive_id),
                value_string(&plan.compiled.physical_root_slug),
                value_string(&plan.compiled.policy_content_digest_hex),
                value_string(&plan.compiled.hard_policy_digest_hex),
                value_string(&plan.compiled.allowed_envelope_digest_hex),
                value_string(&plan.approved_destinations_digest_hex),
                value_string(&plan.transition.change_class),
                value_opt_string(plan.retrospective_scope_json.as_deref()),
                value_opt_string(plan.retrospective_scope_digest_hex.as_deref()),
                value_opt_string(plan.approval_ref.as_deref()),
                value_string(&plan.audit_reason),
                value_u64(ctx.now_ms)?,
            ])?,
    );
    for (fence_id, reader_kind, reader_id) in &plan.fence_ids {
        statements.push(
            database
                .prepare(
                    "INSERT INTO dataset_policy_revocation_fences (
                         fence_id, dataset_id, activation_seq, policy_epoch_at_commit,
                         reader_kind, reader_id, state, created_at_ms, reconciled_at_ms
                     ) SELECT ?1, ?2, ?3, h.policy_epoch, ?4, ?5, 'fenced_pending_reconcile', ?6, NULL
                         FROM control_hold_state h WHERE h.singleton = 1",
                )
                .bind(&[
                    value_string(fence_id),
                    value_string(ctx.dataset_id),
                    value_u64(plan.next_seq)?,
                    value_string(reader_kind),
                    value_string(reader_id),
                    value_u64(ctx.now_ms)?,
                ])?,
        );
    }
    append_activation_audit_and_idempotency(database, ctx, plan, response_json, &mut statements)?;
    Ok(statements)
}

fn append_activation_audit_and_idempotency(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    plan: &ActivationPlan,
    response_json: &str,
    statements: &mut Vec<D1PreparedStatement>,
) -> Result<()> {
    let expires_at_ms = ctx
        .now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{}:{}", ctx.scope, ctx.idempotency_key))[..40]
    );
    let audit_detail = serde_json::to_string(&json!({
        "dataset_id": ctx.dataset_id,
        "archive_id": plan.compiled.archive_id,
        "physical_root_slug": plan.compiled.physical_root_slug,
        "activation_seq": plan.next_seq,
        "policy_content_digest_hex": plan.compiled.policy_content_digest_hex,
        "hard_policy_digest_hex": plan.compiled.hard_policy_digest_hex,
        "allowed_envelope_digest_hex": plan.compiled.allowed_envelope_digest_hex,
        "approved_destinations_digest_hex": plan.approved_destinations_digest_hex,
        "change_class": plan.transition.change_class,
        "fence_count": plan.fence_ids.len(),
        "approval_ref": plan.approval_ref,
        "audit_reason": plan.audit_reason
    }))?;
    statements.push(
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 ) VALUES (?1, 'control-api-token', 'activate_dataset_policy',
                           'dataset', ?2, ?3, ?4)",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(ctx.dataset_id),
                value_string(&audit_detail),
                value_u64(ctx.now_ms)?,
            ])?,
    );
    statements.push(
        database
            .prepare(
                "INSERT INTO idempotency_records (
                     scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)",
            )
            .bind(&[
                value_string(ctx.scope),
                value_string(ctx.idempotency_key),
                value_string(ctx.request_hash),
                value_string(response_json),
                value_u64(ctx.now_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
    );
    Ok(())
}

async fn persist_activation(
    database: &D1Database,
    ctx: &ActivationWriteContext<'_>,
    plan: &ActivationPlan,
) -> Result<Response> {
    let response_value = build_activation_response(ctx.dataset_id, plan, ctx.now_ms)?;
    let response_json = serde_json::to_string(&response_value)?;
    let statements = build_activation_statements(database, ctx, plan, &response_json)?;
    match d1_compat::batch_changes(database, statements).await {
        Ok(_) => {
            let mut enriched = response_value;
            let live_cursor = crate::v2_linearized_delete::pending_reconcile_cursor_value(
                database,
                Some(ctx.dataset_id),
                None,
                25,
            )
            .await?;
            let fence_ids: Vec<&str> = plan
                .fence_ids
                .iter()
                .map(|(id, _, _)| id.as_str())
                .collect();
            if let Some(obj) = enriched
                .get_mut("dataset_policy_activation")
                .and_then(Value::as_object_mut)
            {
                let mut cursor_val = live_cursor;
                if let Some(c_obj) = cursor_val.as_object_mut() {
                    c_obj.insert("activation_seq".to_owned(), json!(plan.next_seq));
                    c_obj.insert("fence_ids".to_owned(), json!(fence_ids));
                }
                obj.insert("pending_reconcile_cursor".to_owned(), cursor_val);
            }
            let enriched_json = serde_json::to_string(&enriched)?;
            let upd = database
                .prepare(
                    "UPDATE idempotency_records
                        SET response_json = ?1
                      WHERE scope = ?2 AND idempotency_key = ?3",
                )
                .bind(&[
                    value_string(&enriched_json),
                    value_string(ctx.scope),
                    value_string(ctx.idempotency_key),
                ])?;
            let _ = d1_compat::run_changes(&upd).await?;
            json_response(&enriched, 201)
        }
        Err(error) => {
            if let Some(existing) =
                find_idempotency(database, ctx.scope, ctx.idempotency_key).await?
            {
                return replay_idempotency(&existing, ctx.request_hash);
            }
            let message = error.to_string();
            if message.contains("dataset_identity_reservations")
                || message.contains("V2 identity reservation conflicts")
            {
                return error_response(
                    "dataset_identity_conflict",
                    "Dataset identity reservation conflicted with existing ownership",
                    409,
                );
            }
            if message.contains("dataset_policy_activations")
                || message.contains("UNIQUE constraint")
            {
                return error_response(
                    "dataset_policy_activation_conflict",
                    "Concurrent dataset policy activation or D1 invariant check conflicted",
                    409,
                );
            }
            Err(error)
        }
    }
}

/// Compile against live authoritative D1 state, diff-classify, verify bound
/// approvals, commit durable reader revocation fences, and atomically activate
/// one immutable `EffectiveDatasetPolicy` for `dataset_id`.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn activate_dataset_policy(
    request: &mut Request,
    env: &worker::Env,
    database: &D1Database,
    dataset_id: &str,
) -> Result<Response> {
    let (idempotency_key, input) = match read_idempotent_json::<ActivateDatasetPolicyRequest>(
        request,
        MAX_ACTIVATE_REQUEST_BYTES,
        "invalid_dataset_policy",
        "Dataset policy activation request is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    if !valid_audit_reason(&input.audit_reason) {
        return error_response(
            "invalid_audit_reason",
            "audit_reason must be 8-512 printable bytes",
            400,
        );
    }
    if let Some(ref approval) = input.approval_ref
        && !valid_approval_ref(approval)
    {
        return error_response(
            "invalid_approval_ref",
            "approval_ref must be 1-256 printable bytes",
            400,
        );
    }
    let retrospective_pair = match input.retrospective_scope {
        None => None,
        Some(ref rs) => match compile_retrospective_scope_digest(rs) {
            Ok((normalized, digest)) => Some((serde_json::to_string(&normalized)?, digest)),
            Err(err) => {
                return error_response("invalid_retrospective_scope", &err.to_string(), 400);
            }
        },
    };
    let scope = format!("dataset-policy-activate:{dataset_id}");
    let request_hash = sha256_hex(serde_json::to_string(&json!({
        "dataset_id": dataset_id,
        "expected_activation_seq": input.expected_activation_seq,
        "spec": input.spec,
        "retrospective_scope_digest_hex": retrospective_pair.as_ref().map(|(_, d)| d),
        "approval_ref": input.approval_ref,
        "audit_reason": input.audit_reason,
    }))?);
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if !dataset_exists(database, dataset_id).await? {
        return error_response("dataset_not_found", "Dataset was not found", 404);
    }
    let ctx = ActivationWriteContext {
        dataset_id,
        scope: &scope,
        idempotency_key: &idempotency_key,
        request_hash: &request_hash,
        now_ms: Date::now().as_millis(),
    };
    let plan = match prepare_activation_plan(database, &ctx, input, retrospective_pair).await? {
        Ok(plan) => plan,
        Err(response) => return Ok(response),
    };
    let packing = &plan.compiled.policy.packing;
    if packing.pack_format
        == carrack_backup_contract::dataset_policy::PackFormat::Carrpkv2MemberCodecsV4
        && (!crate::cf_v2_phase1_common::enabled(env, dataset_id)
            || packing.member_zstd_level != Some(3)
            || packing.extent_bytes != Some(512 << 20))
    {
        return error_response(
            "v4_policy_activation_scope",
            "V4 activation requires the exact configured canary and approved level/extent geometry",
            409,
        );
    }
    persist_activation(database, &ctx, &plan).await
}

/// Read a dataset's active compiled `EffectiveDatasetPolicy`, global hold and
/// policy epochs, canonical `retention_owner`, active commit-confirmed
/// tunables, and pending reader revocation fences from ONE atomic SQL snapshot.
///
/// Fails closed if the `control_hold_state` singleton is missing.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, missing singleton, or JSON failures.
pub async fn get_active_dataset_policy(
    database: &D1Database,
    dataset_id: &str,
) -> Result<Response> {
    let snapshot = database
        .prepare(
            "SELECT h.hold_epoch,
                    h.policy_epoch,
                    COALESCE(o.retention_owner, 'v1_hawk_only') AS retention_owner,
                    CASE WHEN o.retention_owner IS NOT NULL THEN 1 ELSE 0 END AS retention_owner_explicit,
                    a.archive_id,
                    a.physical_root_slug,
                    a.active_activation_seq,
                    a.active_policy_content_digest_hex,
                    a.active_hard_policy_digest_hex,
                    a.active_allowed_envelope_digest_hex,
                    a.updated_at_ms,
                    r.payload_json,
                    COALESCE(t.config_revision, 0) AS tunable_config_revision,
                    t.activation_seq AS tunable_activation_seq,
                    t.tunables_json,
                    COALESCE(ts.config_revision, 0) AS tier1_config_revision,
                    ts.active_tunables_json AS tier1_active_tunables_json,
                    ts.active_digest_hex AS tier1_active_digest_hex,
                    ts.policy_activation_seq AS tier1_policy_activation_seq,
                    ts.policy_envelope_digest_hex AS tier1_policy_envelope_digest_hex,
                    ts.synced_tunable_revision AS tier1_synced_tunable_revision,
                    COALESCE(
                        (
                            SELECT json_group_array(
                                json_object(
                                    'fence_id', f.fence_id,
                                    'activation_seq', f.activation_seq,
                                    'policy_epoch_at_commit', f.policy_epoch_at_commit,
                                    'reader_kind', f.reader_kind,
                                    'reader_id', f.reader_id,
                                    'state', f.state
                                )
                            )
                              FROM dataset_policy_revocation_fences f
                             WHERE f.dataset_id = d.dataset_id
                               AND f.state = 'fenced_pending_reconcile'
                        ),
                        '[]'
                    ) AS pending_fences_json
               FROM datasets d
               JOIN control_hold_state h ON h.singleton = 1
               LEFT JOIN dataset_retention_owners o ON o.dataset_id = d.dataset_id
               LEFT JOIN dataset_active_policies a ON a.dataset_id = d.dataset_id
               LEFT JOIN policy_and_topology_revisions r
                 ON r.record_kind = 'effective_dataset_policy'
                AND r.content_digest_hex = a.active_policy_content_digest_hex
               LEFT JOIN dataset_tunable_configs t
                 ON t.dataset_id = d.dataset_id
               LEFT JOIN tier1_tuning_scopes ts
                 ON ts.scope_kind = 'dataset'
                AND ts.scope_id = d.dataset_id
              WHERE d.dataset_id = ?1",
        )
        .bind(&[value_string(dataset_id)])?
        .first::<ActiveSnapshotRow>(None)
        .await?;
    let Some(row) = snapshot else {
        if dataset_exists(database, dataset_id).await? {
            return Err(worker::Error::RustError(
                "control_hold_state singleton row is missing".to_owned(),
            ));
        }
        return error_response("dataset_not_found", "Dataset was not found", 404);
    };
    let payload = format_active_snapshot(dataset_id, row)?;
    json_response(&payload, 200)
}

fn format_active_snapshot(dataset_id: &str, row: ActiveSnapshotRow) -> Result<Value> {
    let active_seq = row.active_activation_seq;
    let active_json = match (
        row.archive_id,
        row.physical_root_slug,
        active_seq,
        row.active_policy_content_digest_hex,
        row.active_hard_policy_digest_hex,
        row.active_allowed_envelope_digest_hex,
        row.updated_at_ms,
        row.payload_json,
    ) {
        (
            Some(archive_id),
            Some(slug),
            Some(seq),
            Some(content_digest),
            Some(hard_digest),
            Some(env_digest),
            Some(updated_at_ms),
            Some(payload_json),
        ) => json!({
            "archive_id": archive_id,
            "physical_root_slug": slug,
            "active_activation_seq": seq,
            "active_policy_content_digest_hex": content_digest,
            "active_hard_policy_digest_hex": hard_digest,
            "active_allowed_envelope_digest_hex": env_digest,
            "updated_at_ms": updated_at_ms,
            "effective_policy": serde_json::from_str::<Value>(&payload_json)?
        }),
        _ => Value::Null,
    };
    let active_tunables = match (active_seq, row.tunable_activation_seq, row.tunables_json) {
        (Some(cur), Some(tuned_seq), Some(raw)) if cur == tuned_seq => json!({
            "config_revision": row.tunable_config_revision,
            "tunables": serde_json::from_str::<Value>(&raw)?
        }),
        _ => Value::Null,
    };
    let active_env_digest_ref = active_json
        .get("active_allowed_envelope_digest_hex")
        .and_then(Value::as_str);
    let active_tier1_tunables = match (
        active_seq,
        active_env_digest_ref,
        row.tier1_policy_activation_seq,
        row.tier1_policy_envelope_digest_hex.as_deref(),
        row.tier1_active_tunables_json,
        row.tier1_active_digest_hex,
    ) {
        (Some(cur_seq), Some(cur_env), Some(t1_seq), Some(t1_env), Some(raw), Some(digest))
            if cur_seq == t1_seq && cur_env == t1_env =>
        {
            let verified = crate::ai_tuning_routes::decode_verified_scope_config(
                &raw,
                carrack_backup_contract::ai_tuning::Tier1ScopeKind::Dataset,
                &digest,
                dataset_id,
            )?;
            let carrack_backup_contract::ai_tuning::Tier1ScopeConfig::Dataset(ds_cfg) = verified
            else {
                return Err(worker::Error::RustError(format!(
                    "corrupt dataset:{dataset_id} tier1_tuning_scopes variant"
                )));
            };
            // R4-M9: Compare against the current activation's effective tunable revision
            // (0 when no tunable row exists for `cur_seq` after policy rotation), while
            // preserving top-level `tunable_config_revision` for operator CAS.
            let active_activation_tunable_rev = match row.tunable_activation_seq {
                Some(tuned_seq) if tuned_seq == cur_seq => row.tunable_config_revision,
                _ => 0,
            };
            let scalars_synchronized =
                row.tier1_synced_tunable_revision == Some(active_activation_tunable_rev);
            json!({
                "config_revision": row.tier1_config_revision,
                "active_digest_hex": digest,
                "synced_tunable_revision": row.tier1_synced_tunable_revision,
                "scalars_synchronized": scalars_synchronized,
                // R3-M10: Never expose stale cached read_preference after out-of-band
                // operator updates to dataset_tunable_configs; callers use active_tunables.
                "read_preference": if scalars_synchronized { ds_cfg.read_preference } else { None }
            })
        }
        _ => Value::Null,
    };
    let pending_fences: Vec<PendingFenceView> = serde_json::from_str(&row.pending_fences_json)?;
    Ok(json!({
        "dataset_id": dataset_id,
        "retention_owner": row.retention_owner,
        "retention_owner_explicit": row.retention_owner_explicit == 1,
        "hold_epoch": row.hold_epoch,
        "policy_epoch": row.policy_epoch,
        "tunable_config_revision": row.tunable_config_revision,
        "active_policy": active_json,
        "active_tunables": active_tunables,
        "active_tier1_tunables": active_tier1_tunables,
        "pending_revocation_fences": pending_fences
    }))
}

/// List a dataset's monotonic `dataset_policy_activations` ledger in descending
/// sequence order.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, or JSON failures.
pub async fn list_dataset_policy_activations(
    request: &Request,
    database: &D1Database,
    dataset_id: &str,
) -> Result<Response> {
    let url = request.url()?;
    let mut limit = 50_u64;
    let mut seen_limit = false;
    for (name, value) in url.query_pairs() {
        if name != "limit" || seen_limit {
            return error_response(
                "invalid_dataset_policy_query",
                "Dataset policy activations query is invalid",
                400,
            );
        }
        let Ok(parsed) = value.parse::<u64>() else {
            return error_response(
                "invalid_dataset_policy_query",
                "Dataset policy activations query is invalid",
                400,
            );
        };
        if !(1..=100).contains(&parsed) {
            return error_response(
                "invalid_dataset_policy_query",
                "Dataset policy activations query limit must be between 1 and 100",
                400,
            );
        }
        limit = parsed;
        seen_limit = true;
    }
    if !dataset_exists(database, dataset_id).await? {
        return error_response("dataset_not_found", "Dataset was not found", 404);
    }
    let activations = database
        .prepare(
            "SELECT dataset_id, activation_seq, predecessor_seq, archive_id,
                    physical_root_slug, policy_content_digest_hex,
                    hard_policy_digest_hex, allowed_envelope_digest_hex,
                    approved_destinations_digest_hex, change_class,
                    retrospective_scope_json, retrospective_scope_digest_hex,
                    approval_ref, audit_reason, activated_by, activated_at_ms
               FROM dataset_policy_activations
              WHERE dataset_id = ?1
              ORDER BY activation_seq DESC
              LIMIT ?2",
        )
        .bind(&[value_string(dataset_id), value_u64(limit)?])?
        .all()
        .await?
        .results::<ActivationHistoryRow>()?;
    json_response(
        &json!({
            "dataset_id": dataset_id,
            "activations": activations,
            "page_limit": limit
        }),
        200,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataset_policy_support::valid_idempotency_key;

    #[test]
    fn validates_dataset_policy_repository_guards() {
        assert!(valid_idempotency_key("dataset-policy-act-0001"));
        assert!(!valid_idempotency_key("short"));
        assert!(!valid_idempotency_key("-leading-dash-0001"));
        assert!(valid_audit_reason("Activate gold policy rev 1"));
        assert!(!valid_audit_reason("short"));
        assert!(!valid_audit_reason("contains\nnewline-audit"));
        assert!(valid_approval_ref("approval:ticket:01J9XYZ"));
        assert!(!valid_approval_ref("   "));
        assert!(!valid_approval_ref("bad\x00ref"));
        assert_eq!(
            preset_record_key("gold-unreplayable", 2),
            "preset:gold-unreplayable:2"
        );
        assert_eq!(
            effective_policy_record_key("hyperliquid-main", "aa"),
            "effective:hyperliquid-main:aa"
        );
    }
}

/// Shadow-only policy persistence. No endpoint invokes it during M0; the
/// caller must authenticate the operator and check the independent default-off
/// feature switches before constructing an approval/activation batch.
#[allow(
    dead_code,
    reason = "consumed by the separately owned shadow enrollment route"
)]
pub(crate) mod shadow {
    use super::{
        D1Database, D1PreparedStatement, Deserialize, Result, Serialize, sha256_hex,
        valid_approval_ref, valid_audit_reason, value_string, value_u64,
    };
    use crate::dataset_policy_support::shadow::{ShadowPolicyPreview, compile_shadow_preview};
    use carrack_backup_contract::dataset_policy::ShadowDatasetPolicySpec;

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ShadowPolicyApproval {
        pub(crate) approval_id: String,
        pub(crate) preview_digest_hex: String,
        pub(crate) actor: String,
        pub(crate) audit_reason: String,
        pub(crate) approved_at_ms: u64,
        pub(crate) expires_at_ms: u64,
    }

    /// Prepare a statement for a separately authenticated approval. Approval
    /// and activation use the exact independent digests and revision CAS.
    pub(crate) fn approval_statement(
        database: &D1Database,
        preview: &ShadowPolicyPreview,
        approval: &ShadowPolicyApproval,
    ) -> Result<D1PreparedStatement> {
        if preview.digest_hex()? != approval.preview_digest_hex
            || !valid_approval_ref(&approval.approval_id)
            || !valid_audit_reason(&approval.audit_reason)
            || approval.actor.trim().is_empty()
            || approval.expires_at_ms <= approval.approved_at_ms
            || approval.expires_at_ms - approval.approved_at_ms > 86_400_000
        {
            return Err(worker::Error::RustError(
                "shadow approval does not bind exact preview, actor and expiry".to_owned(),
            ));
        }
        let policy = &preview.compiled;
        database
            .prepare(
                "INSERT INTO v2_shadow_policy_approvals
                    (approval_id,enrollment_id,expected_activation_seq,expected_policy_revision,
                     policy_content_digest_hex,allowed_envelope_digest_hex,approved_destinations_digest_hex,
                     max_baseline_pairs,request_sha256_hex,actor,audit_reason,approved_at_ms,expires_at_ms,extra_pairs)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,min(?8,4096),?9,?10,?11,?12,?13,max(?8-4096,0))",
            )
            .bind(&[
                value_string(&approval.approval_id),
                value_string(&preview.enrollment_id),
                value_u64(preview.expected_activation_seq)?,
                value_u64(preview.expected_policy_revision)?,
                value_string(&policy.policy_content_digest_hex),
                value_string(&policy.allowed_envelope_digest_hex),
                value_string(&policy.approved_destinations_digest_hex),
                value_u64(preview.max_baseline_pairs)?,
                value_string(&approval.preview_digest_hex),
                value_string(&approval.actor),
                value_string(&approval.audit_reason),
                value_u64(approval.approved_at_ms)?,
                value_u64(approval.expires_at_ms)?,
            ])
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ShadowActivationRequest {
        pub(crate) enrollment_id: String,
        pub(crate) operation_id: String,
        pub(crate) approval_id: String,
        pub(crate) preview_digest_hex: String,
        pub(crate) expected_activation_seq: u64,
        pub(crate) expected_policy_revision: u64,
        pub(crate) spec: ShadowDatasetPolicySpec,
        pub(crate) audit_reason: String,
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    pub(crate) struct ShadowActivationRecord {
        pub(crate) enrollment_id: String,
        pub(crate) activation_seq: u64,
        pub(crate) request_sha256_hex: String,
        pub(crate) policy_content_digest_hex: String,
        pub(crate) approved_destinations_digest_hex: String,
    }

    async fn replay_activation(
        database: &D1Database,
        request: &ShadowActivationRequest,
        request_digest: &str,
    ) -> Result<Option<ShadowActivationRecord>> {
        let row = database
            .prepare(
                "SELECT enrollment_id,activation_seq,request_sha256_hex,
                        policy_content_digest_hex,approved_destinations_digest_hex
                   FROM v2_shadow_policy_activations WHERE operation_id=?1",
            )
            .bind(&[value_string(&request.operation_id)])?
            .first::<ShadowActivationRecord>(None)
            .await?;
        if row.as_ref().is_some_and(|existing| {
            existing.enrollment_id != request.enrollment_id
                || existing.request_sha256_hex != request_digest
        }) {
            return Err(worker::Error::RustError(
                "shadow activation operation replay conflicts with original request".to_owned(),
            ));
        }
        Ok(row)
    }

    fn activation_statement(
        database: &D1Database,
        request: &ShadowActivationRequest,
        preview: &ShadowPolicyPreview,
        request_digest: &str,
        actor: &str,
        now_ms: u64,
    ) -> Result<D1PreparedStatement> {
        let policy = &preview.compiled;
        let scope = &policy.destination;
        let next = request
            .expected_activation_seq
            .checked_add(1)
            .ok_or_else(|| {
                worker::Error::RustError("shadow activation sequence overflow".to_owned())
            })?;
        database
            .prepare(
                "INSERT INTO v2_shadow_policy_activations
                    (enrollment_id,activation_seq,predecessor_seq,expected_policy_revision,
                     approval_id,operation_id,request_sha256_hex,policy_content_digest_hex,
                     allowed_envelope_digest_hex,approved_destinations_digest_hex,compiled_policy_json,
                     sink_id,account_id,physical_destination_key,endpoint_generation,capability_revision,
                     drive_id,root_folder_id,object_prefix,grant_id,max_generation_objects,
                     max_generation_stored_bytes,max_encoded_object_bytes,activated_at_ms,actor,audit_reason)
                 SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,
                        ?20,?21,?22,?23,?24,?25,?26
                   WHERE EXISTS(SELECT 1 FROM v2_shadow_policy_approvals
                     WHERE approval_id=?5 AND enrollment_id=?1 AND request_sha256_hex=?27)",
            )
            .bind(&[
                value_string(&request.enrollment_id),
                value_u64(next)?,
                value_u64(request.expected_activation_seq)?,
                value_u64(request.expected_policy_revision)?,
                value_string(&request.approval_id),
                value_string(&request.operation_id),
                value_string(request_digest),
                value_string(&policy.policy_content_digest_hex),
                value_string(&policy.allowed_envelope_digest_hex),
                value_string(&policy.approved_destinations_digest_hex),
                value_string(&serde_json::to_string(policy)?),
                value_string(&scope.sink_id),
                value_string(&scope.account_id),
                value_string(&scope.physical_destination_key),
                value_string(&scope.endpoint_generation),
                value_string(&scope.capability_revision),
                value_string(&scope.drive_id),
                value_string(&scope.root_folder_id),
                value_string(&scope.object_prefix),
                value_string(&scope.grant_id),
                value_u64(policy.spec.max_generation_objects)?,
                value_u64(policy.spec.max_generation_stored_bytes)?,
                value_u64(policy.effective_max_encoded_pack_bytes)?,
                value_u64(now_ms)?,
                value_string(actor),
                value_string(&request.audit_reason),
                value_string(&request.preview_digest_hex),
            ])
    }

    /// Persist an approved activation. The first insert's D1 trigger freezes
    /// the receipt frontier and captures the first bounded page in the same
    /// transaction. Nothing in this helper enables intake or writes a legacy
    /// policy/owner row; capability and snapshot sealing are separate gates.
    pub(crate) async fn activate(
        database: &D1Database,
        request: &ShadowActivationRequest,
        actor: &str,
        now_ms: u64,
    ) -> Result<ShadowActivationRecord> {
        if !crate::dataset_policy_support::valid_idempotency_key(&request.operation_id)
            || !valid_approval_ref(&request.approval_id)
            || !valid_audit_reason(&request.audit_reason)
            || actor.trim().is_empty()
        {
            return Err(worker::Error::RustError(
                "invalid shadow activation audit".to_owned(),
            ));
        }
        let request_digest = sha256_hex(serde_json::to_vec(request)?);
        if let Some(row) = replay_activation(database, request, &request_digest).await? {
            return Ok(row);
        }
        let preview =
            compile_shadow_preview(database, &request.enrollment_id, &request.spec, now_ms).await?;
        if preview.expected_activation_seq != request.expected_activation_seq
            || preview.expected_policy_revision != request.expected_policy_revision
            || preview.digest_hex()? != request.preview_digest_hex
        {
            return Err(worker::Error::RustError(
                "shadow activation preview/revision no longer matches".to_owned(),
            ));
        }
        let result =
            activation_statement(database, request, &preview, &request_digest, actor, now_ms)?
                .run()
                .await;
        // Only immutable exact replay is a successful response, including a
        // concurrent identical insertion or a previously lost acknowledgement.
        if let Some(row) = replay_activation(database, request, &request_digest).await? {
            return Ok(row);
        }
        result?;
        Err(worker::Error::RustError(
            "shadow activation did not commit exact approval".to_owned(),
        ))
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    pub(crate) struct ShadowBaselineMember {
        pub(crate) member_ordinal: u64,
        pub(crate) stream_id: String,
        pub(crate) receipt_key: String,
        pub(crate) receipt_sha256_hex: String,
        pub(crate) batch_task_id: String,
        pub(crate) materialization_attempt: u64,
        pub(crate) materialization_receipt_sha256_hex: String,
    }

    /// Page the captured snapshot, never the live V1 receipt tables.
    pub(crate) async fn captured_baseline_page(
        database: &D1Database,
        enrollment_id: &str,
        after_ordinal: u64,
    ) -> Result<Vec<ShadowBaselineMember>> {
        database
            .prepare(
                "SELECT member_ordinal,stream_id,receipt_key,receipt_sha256_hex,batch_task_id,
                        materialization_attempt,materialization_receipt_sha256_hex
                   FROM v2_shadow_baseline_members
                  WHERE enrollment_id=?1 AND member_ordinal>?2
                  ORDER BY member_ordinal LIMIT 256",
            )
            .bind(&[value_string(enrollment_id), value_u64(after_ordinal)?])?
            .all()
            .await?
            .results()
    }
}
