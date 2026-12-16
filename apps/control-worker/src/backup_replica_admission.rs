//! Operator admission of one exact production replica plan and publish task.

use carrack_backup_contract::{
    GENERIC_INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA, GENERIC_REPLICA_CONTENT_PLAN_SCHEMA,
    MAXIMUM_REPLICA_CONTENT_PLAN_BYTES, ObjectVerificationLevel, ReplicaContentPlanArtifact,
    parse_replica_content_plan,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::preset::valid_identifier;

const ADMISSION_SCHEMA: &str = "carrack-backup-replica-plan-admission/v1";
const RESPONSE_SCHEMA: &str = "carrack-backup-replica-plan-admitted/v1";
const MAX_REQUEST_BYTES: usize = MAXIMUM_REPLICA_CONTENT_PLAN_BYTES + 512 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_DEADLINE_HORIZON_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const MAX_RUNTIME_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const AUTHORITY_AVAILABLE_SQL: &str = "SELECT COUNT(*) AS count
   FROM backup_sets backup_set
   JOIN hawk_materialization_receipts materialization
     ON materialization.materialization_receipt_id =
        backup_set.materialization_receipt_id
   JOIN backup_set_materialization_sources live_source
     ON live_source.backup_set_id = backup_set.backup_set_id
    AND live_source.materialization_receipt_id =
        materialization.materialization_receipt_id
   JOIN task_materialization_receipts current_materialization
     ON current_materialization.task_id = live_source.source_task_id
    AND current_materialization.attempt = live_source.source_attempt
   JOIN tasks producer ON producer.task_id = live_source.source_task_id
   JOIN backup_set_source_manifests source
     ON source.backup_set_id = backup_set.backup_set_id
   JOIN backup_set_logical_indexes logical
     ON logical.backup_set_id = backup_set.backup_set_id
   JOIN backup_policies policy ON policy.backup_policy_id = ?1
   JOIN backup_destinations destination
     ON destination.backup_destination_id = ?2
    AND destination.destination_generation = ?3
   JOIN backup_destination_contract_bindings destination_contract
     ON destination_contract.backup_destination_id = ?2
    AND destination_contract.destination_generation = ?3
   JOIN backup_destination_transfer_bindings destination_transfer
     ON destination_transfer.backup_destination_id = ?2
    AND destination_transfer.destination_generation = ?3
   JOIN backup_credential_observations credential
     ON credential.backup_credential_observation_id = (
        SELECT newest.backup_credential_observation_id
          FROM backup_credential_observations newest
         WHERE newest.backup_destination_id = ?2
           AND newest.destination_generation = ?3
         ORDER BY newest.observed_at_ms DESC,
                  newest.backup_credential_observation_id DESC
         LIMIT 1
     )
   JOIN executors executor ON executor.executor_id = ?4
   JOIN executor_work_kinds work ON work.executor_id = executor.executor_id
    AND work.work_kind = 'hawk.backup.publish'
    AND work.minimum_schema <= 1 AND work.maximum_schema >= 1
  WHERE backup_set.backup_set_id = ?5
    AND backup_set.state = 'verified'
    AND backup_set.source_authority_kind = 'task_materialization'
    AND backup_set.dataset_id = policy.dataset_id
    AND backup_set.materialization_receipt_id = ?6
    AND backup_set.zfs_snapshot_guid = ?7
    AND backup_set.artifact_membership_root_hex = ?8
    AND materialization.authority_kind = 'task_materialization'
    AND materialization.state = 'accepted'
    AND materialization.task_id = live_source.source_task_id
    AND materialization.source_attempt = live_source.source_attempt
    AND materialization.receipt_digest_hex =
        current_materialization.receipt_sha256_hex
    AND producer.state IN ('verified', 'committed')
    AND producer.dataset = policy.dataset_id
    AND producer.member_set_root_hex = live_source.producer_member_set_root_hex
    AND producer.member_count = ?10
    AND producer.source_bytes = ?11
    AND current_materialization.segment_count = ?10
    AND current_materialization.materialized_bytes = ?11
    AND current_materialization.hawk_executor_id =
        live_source.accepted_by_executor_id
    AND current_materialization.hawk_executor_generation =
        live_source.accepted_by_executor_generation
    AND source.accepted_member_manifest_digest_hex = ?9
    AND source.source_membership_root_hex = ?8
    AND source.member_count = ?10
    AND source.total_logical_bytes = ?11
    AND logical.layout_registry_root_hex = ?12
    AND logical.logical_index_root_hex = ?13
    AND logical.logical_manifest_root_hex = ?14
    AND logical.logical_index_policy_digest_hex = ?15
    AND logical.member_count = ?10
    AND logical.total_logical_bytes = ?11
    AND policy.status = 'active'
    AND policy.policy_purpose IN ('publication_only', 'retention')
    AND destination.status = 'active'
    AND destination.adapter_kind = ?16
    AND destination.account_identity_digest_hex = ?17
    AND destination.root_identity_digest_hex = ?18
    AND destination.capability_digest_hex = ?19
    AND destination_contract.adapter_kind = ?16
    AND destination_contract.adapter_version = ?20
    AND destination_contract.capability_digest_hex = ?19
    AND destination_transfer.endpoint_binding_digest_hex = ?23
    AND credential.authorization_state = 'healthy'
    AND credential.observer_executor_id = ?4
    AND credential.observer_executor_generation = ?21
    AND credential.observed_at_ms <= ?22
    AND credential.observed_at_ms >=
        ?22 - policy.object_observation_max_age_ms
    AND (credential.refresh_expires_at_ms IS NULL
         OR credential.refresh_expires_at_ms > ?22)
    AND executor.kind = 'hawk' AND executor.status = 'ready'
    AND executor.generation = ?21
    AND NOT EXISTS (
        SELECT 1 FROM archive_vfs_sunset sunset
         WHERE COALESCE(backup_set.dataset_id, backup_set.backup_set_id) IN (
                   sunset.v1_publication_key, sunset.archive_id, sunset.dataset_id
               )
            OR EXISTS (
                SELECT 1 FROM dataset_legacy_identity_aliases a
                 WHERE a.dataset_id = sunset.dataset_id
                   AND a.legacy_archive_id = COALESCE(backup_set.dataset_id, backup_set.backup_set_id)
            )
    )";
const PREDECESSOR_AVAILABLE_SQL: &str = "SELECT COUNT(*) AS count
   FROM backup_verified_replica_authority authority
   JOIN backup_replica_plans prior
     ON prior.backup_replica_plan_id = authority.backup_replica_plan_id
   JOIN backup_sets prior_set ON prior_set.backup_set_id = prior.backup_set_id
   JOIN backup_sets current_set ON current_set.backup_set_id = ?2
   JOIN backup_publish_finalizations finalization
     ON finalization.backup_replica_plan_id = prior.backup_replica_plan_id
   JOIN backup_publish_replica_root_shells root
     ON root.task_id = finalization.task_id
    AND root.attempt = finalization.attempt
  WHERE prior.backup_replica_plan_id = ?1
    AND authority.full_readback_verified = 1
    AND current_set.dataset_id = prior_set.dataset_id
    AND current_set.backup_set_id != prior.backup_set_id
    AND prior.backup_destination_id = ?3
    AND prior.destination_generation = ?4
    AND prior.backup_set_id = ?5
    AND prior.contract_digest_hex = ?6
    AND finalization.result_receipt_digest_hex = ?7
    AND prior.logical_index_root_hex = ?8
    AND finalization.replica_root_hex = ?9
    AND finalization.remote_identity_root_hex = ?10
    AND prior.member_count = ?11
    AND prior.total_logical_bytes = ?12
    AND json_extract(root.shell_json, '$.member_count') = ?11
    AND json_extract(root.shell_json, '$.total_logical_bytes') = ?12
    AND json_extract(root.shell_json, '$.content_object_count') = ?13
    AND json_extract(root.shell_json, '$.total_stored_bytes') = ?14
    AND (SELECT COUNT(*) FROM backup_replica_content_authority content
          WHERE content.backup_replica_plan_id = prior.backup_replica_plan_id) = ?13
    AND (SELECT COALESCE(SUM(content.stored_bytes), 0)
           FROM backup_replica_content_authority content
          WHERE content.backup_replica_plan_id = prior.backup_replica_plan_id) = ?14
    AND ?15 > ?11 AND ?16 > ?12";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionRequest {
    schema: String,
    contract_digest: String,
    contract: Value,
    backup_policy_id: String,
    executor_id: String,
    executor_generation: u64,
    budget: PublishBudget,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishBudget {
    #[serde(default)]
    not_before_ms: Option<u64>,
    deadline_ms: u64,
    runtime_limit_ms: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
}

#[derive(Serialize)]
struct AdmissionResponse {
    schema: &'static str,
    backup_replica_plan_id: String,
    contract_digest: String,
    task_id: String,
    state: &'static str,
    selected_executor_id: String,
    selected_executor_generation: u64,
    not_before_ms: u64,
    deadline_ms: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
    minimum_destination_bytes: u64,
    minimum_network_bytes: u64,
}

#[derive(Deserialize)]
struct ExistingAdmission {
    request_sha256_hex: String,
    response_json: String,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Deserialize)]
struct ConflictingPlan {
    contract_digest_hex: String,
}

struct AcceptedInput {
    key: String,
    body: String,
    request: AdmissionRequest,
    plan: ReplicaContentPlanArtifact,
    not_before_ms: u64,
    minimum_destination_bytes: u64,
    minimum_network_bytes: u64,
}

/// Atomically admits one exact contract, object manifest, placement, and task.
#[expect(
    clippy::too_many_lines,
    reason = "production replica admission keeps idempotency, VFS sunset, authority, and persist checks ordered"
)]
pub async fn admit(request: &mut Request, database: &D1Database, now_ms: u64) -> Result<Response> {
    let input = match parse_request(request, now_ms).await? {
        Ok(input) => input,
        Err(response) => return Ok(response),
    };
    let request_digest = sha256_hex(&input.body);
    if let Some(existing) = existing_admission(database, &input.key).await? {
        if existing.request_sha256_hex != request_digest {
            return error_response(
                "idempotency_conflict",
                "Idempotency-Key identifies another replica admission",
                409,
            );
        }
        let response: Value = serde_json::from_str(&existing.response_json)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        return Ok(Response::from_json(&response)?.with_headers(no_store_headers()?));
    }

    if let Some(conflict) = conflicting_plan(database, &input).await? {
        let message = if conflict.contract_digest_hex == input.plan.sha256 {
            "Replica contract already exists outside this idempotency request"
        } else {
            "Backup set already has another live plan for this destination generation"
        };
        return error_response("backup_replica_plan_conflict", message, 409);
    }
    if archive_vfs_sunset_active(database, &input.plan.plan.backup_set.backup_set_id).await? {
        return error_response(
            "archive_vfs_sunset_active",
            "Archive D1 browse VFS writes are sunset; new V1 backup replica plans are forbidden",
            409,
        );
    }
    if !authority_available(database, &input, now_ms).await? {
        return error_response(
            "backup_replica_authority_unavailable",
            "Exact source, policy, destination, or Hawk generation is not live",
            409,
        );
    }
    if !predecessor_available(database, &input).await? {
        return error_response(
            "backup_replica_predecessor_unavailable",
            "Exact verified predecessor authority is not live for this destination generation",
            409,
        );
    }

    let plan_id = stable_id("brplan_", "backup-replica-plan/v1", &input.plan.sha256);
    let task_id = stable_id(
        "task_",
        "backup-replica-publish-task/v1",
        &input.plan.sha256,
    );
    let placement_id = stable_id(
        "placement_",
        "backup-replica-publish-placement/v1",
        &input.plan.sha256,
    );
    let response = AdmissionResponse {
        schema: RESPONSE_SCHEMA,
        backup_replica_plan_id: plan_id.clone(),
        contract_digest: input.plan.sha256.clone(),
        task_id: task_id.clone(),
        state: "pending",
        selected_executor_id: input.request.executor_id.clone(),
        selected_executor_generation: input.request.executor_generation,
        not_before_ms: input.not_before_ms,
        deadline_ms: input.request.budget.deadline_ms,
        destination_bytes_limit: input.request.budget.destination_bytes_limit,
        network_bytes_limit: input.request.budget.network_bytes_limit,
        minimum_destination_bytes: input.minimum_destination_bytes,
        minimum_network_bytes: input.minimum_network_bytes,
    };
    let response_json = serde_json::to_string(&response)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if let Err(err) = persist(
        database,
        &input,
        &request_digest,
        &plan_id,
        &task_id,
        &placement_id,
        &response_json,
        now_ms,
    )
    .await
    {
        if archive_vfs_sunset_active(database, &input.plan.plan.backup_set.backup_set_id).await? {
            return error_response(
                "archive_vfs_sunset_active",
                "Archive D1 browse VFS writes are sunset; new V1 backup replica plans are forbidden",
                409,
            );
        }
        return Err(err);
    }
    if !persisted_exactly(database, &input, &plan_id, &task_id, &request_digest).await? {
        return error_response(
            "backup_replica_admission_conflict",
            "Replica admission did not persist the exact transaction",
            409,
        );
    }
    Ok(Response::from_json(&response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

async fn parse_request(
    request: &mut Request,
    now_ms: u64,
) -> Result<std::result::Result<AcceptedInput, Response>> {
    if request
        .headers()
        .get("content-type")?
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Ok(Err(error_response(
            "unsupported_media_type",
            "Content-Type must be application/json",
            415,
        )?));
    }
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_idempotency_key(&key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    }
    let body = request.text().await?;
    if body.len() > MAX_REQUEST_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Replica admission exceeds the bounded contract request",
            413,
        )?));
    }
    let input = match serde_json::from_str::<AdmissionRequest>(&body) {
        Ok(input) => input,
        Err(error) if error.is_syntax() || error.is_eof() => {
            return Ok(Err(error_response(
                "invalid_json",
                "Request body must be valid JSON",
                400,
            )?));
        }
        Err(_) => {
            return Ok(Err(error_response(
                "invalid_backup_replica_admission",
                "Replica admission request is invalid",
                400,
            )?));
        }
    };
    let contract_body = serde_json::to_vec(&input.contract)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let Ok(plan) = parse_replica_content_plan(&contract_body) else {
        return Ok(Err(error_response(
            "invalid_backup_replica_contract",
            "Production replica contract is invalid",
            400,
        )?));
    };
    let Some((not_before_ms, minimum_destination_bytes, minimum_network_bytes)) =
        validate_input(&input, &plan, now_ms)
    else {
        return Ok(Err(error_response(
            "invalid_backup_replica_admission",
            "Replica authority, executor, verification, deadline, or budget is invalid",
            400,
        )?));
    };
    Ok(Ok(AcceptedInput {
        key,
        body,
        request: input,
        plan,
        not_before_ms,
        minimum_destination_bytes,
        minimum_network_bytes,
    }))
}

fn validate_input(
    input: &AdmissionRequest,
    plan: &ReplicaContentPlanArtifact,
    now_ms: u64,
) -> Option<(u64, u64, u64)> {
    let not_before_ms = input.budget.not_before_ms.unwrap_or(now_ms).max(now_ms);
    let minimum_destination = plan
        .plan
        .total_stored_bytes
        .checked_add(plan.plan.replica_index_reservation_bytes)?;
    let minimum_network = minimum_destination.checked_mul(2)?;
    let maximum_deadline = now_ms.checked_add(MAX_DEADLINE_HORIZON_MS)?;
    let available_runtime = input.budget.deadline_ms.checked_sub(not_before_ms)?;
    let generic_transfer = plan.plan.transfer.as_ref()?;
    let destination_endpoint = plan.plan.destination.transfer_endpoint.as_ref()?;
    (input.schema == ADMISSION_SCHEMA
        && input.contract_digest == plan.sha256
        && valid_lower_sha256(&input.contract_digest)
        && valid_identifier(&input.backup_policy_id)
        && valid_identifier(&input.executor_id)
        && input.executor_generation > 0
        && input.executor_generation <= MAX_D1_SAFE_INTEGER
        && matches!(
            plan.plan.schema.as_str(),
            GENERIC_REPLICA_CONTENT_PLAN_SCHEMA | GENERIC_INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA
        )
        && generic_transfer.endpoints.last() == Some(destination_endpoint)
        && matches!(
            plan.plan.verification.content_level,
            ObjectVerificationLevel::FullReadback
        )
        && !plan.plan.verification.restore_drill_required
        && (8..=512).contains(&input.audit_reason.chars().count())
        && input.budget.deadline_ms > now_ms
        && input.budget.deadline_ms <= maximum_deadline
        && input.budget.runtime_limit_ms > 0
        && input.budget.runtime_limit_ms <= MAX_RUNTIME_MS
        && input.budget.runtime_limit_ms <= available_runtime
        && input.budget.destination_bytes_limit >= minimum_destination
        && input.budget.network_bytes_limit >= minimum_network
        && input.budget.destination_bytes_limit <= MAX_D1_SAFE_INTEGER
        && input.budget.network_bytes_limit <= MAX_D1_SAFE_INTEGER
        && plan.plan.content_object_count <= MAX_D1_SAFE_INTEGER
        && plan.plan.total_stored_bytes <= MAX_D1_SAFE_INTEGER
        && plan.plan.replica_index_reservation_bytes <= MAX_D1_SAFE_INTEGER)
        .then_some((not_before_ms, minimum_destination, minimum_network))
}

async fn existing_admission(database: &D1Database, key: &str) -> Result<Option<ExistingAdmission>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_json
               FROM backup_replica_plan_admissions WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<ExistingAdmission>(None)
        .await
}

async fn conflicting_plan(
    database: &D1Database,
    input: &AcceptedInput,
) -> Result<Option<ConflictingPlan>> {
    database
        .prepare(
            "SELECT contract_digest_hex FROM backup_replica_plans
              WHERE backup_set_id = ?1 AND backup_destination_id = ?2
                AND destination_generation = ?3
                AND state IN ('prepared', 'accepted') LIMIT 1",
        )
        .bind(&[
            JsValue::from_str(&input.plan.plan.backup_set.backup_set_id),
            JsValue::from_str(&input.plan.plan.destination.destination_id),
            JsValue::from_str(&input.plan.plan.destination.destination_generation),
        ])?
        .first::<ConflictingPlan>(None)
        .await
}

async fn archive_vfs_sunset_active(database: &D1Database, backup_set_id: &str) -> Result<bool> {
    let row = database
        .prepare(
            "SELECT COUNT(*) AS count
               FROM backup_sets bs
               JOIN archive_vfs_sunset s
                 ON bs.dataset_id = s.dataset_id
                 OR (
                     bs.dataset_id IS NULL
                     AND (
                         EXISTS (
                             SELECT 1
                               FROM dataset_identity_reservations r
                              WHERE r.reservation_kind = 'dataset_archive'
                                AND r.scope_id = '*'
                                AND r.dataset_id = s.dataset_id
                                AND r.identity_value = bs.backup_set_id
                         )
                         OR EXISTS (
                             SELECT 1
                               FROM dataset_legacy_identity_aliases a
                              WHERE a.dataset_id = s.dataset_id
                                AND a.legacy_archive_id = bs.backup_set_id
                         )
                     )
                 )
              WHERE bs.backup_set_id = ?1",
        )
        .bind(&[JsValue::from_str(backup_set_id)])?
        .first::<CountRow>(None)
        .await?;
    Ok(row.is_some_and(|row| row.count > 0))
}

async fn authority_available(
    database: &D1Database,
    input: &AcceptedInput,
    now_ms: u64,
) -> Result<bool> {
    let plan = &input.plan.plan;
    let endpoint_digest = plan
        .destination
        .transfer_endpoint
        .as_ref()
        .ok_or_else(|| worker::Error::RustError("generic destination endpoint missing".to_owned()))?
        .digest()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let row = database
        .prepare(AUTHORITY_AVAILABLE_SQL)
        .bind(&[
            JsValue::from_str(&input.request.backup_policy_id),
            JsValue::from_str(&plan.destination.destination_id),
            JsValue::from_str(&plan.destination.destination_generation),
            JsValue::from_str(&input.request.executor_id),
            JsValue::from_str(&plan.backup_set.backup_set_id),
            JsValue::from_str(&plan.backup_set.materialization_receipt_id),
            JsValue::from_str(&plan.backup_set.zfs_snapshot_guid),
            JsValue::from_str(&plan.backup_set.source_membership_root),
            JsValue::from_str(&plan.backup_set.accepted_member_manifest_sha256),
            value_u64(plan.backup_set.member_count)?,
            value_u64(plan.backup_set.total_logical_bytes)?,
            JsValue::from_str(&plan.backup_set.layout_registry_root),
            JsValue::from_str(&plan.backup_set.logical_index_root_sha256),
            JsValue::from_str(&plan.logical_manifest_root),
            JsValue::from_str(&plan.logical_index_policy_digest),
            JsValue::from_str(&plan.destination.adapter_kind),
            JsValue::from_str(&plan.destination.account_identity_digest),
            JsValue::from_str(&plan.destination.root_identity_digest),
            JsValue::from_str(&plan.destination.capability_digest),
            JsValue::from_str(&plan.destination.adapter_version),
            value_u64(input.request.executor_generation)?,
            value_u64(now_ms)?,
            JsValue::from_str(&endpoint_digest),
        ])?
        .first::<CountRow>(None)
        .await?;
    Ok(row.is_some_and(|row| row.count == 1))
}

async fn predecessor_available(database: &D1Database, input: &AcceptedInput) -> Result<bool> {
    let Some(predecessor) = &input.plan.plan.predecessor else {
        return Ok(true);
    };
    let plan = &input.plan.plan;
    let row = database
        .prepare(PREDECESSOR_AVAILABLE_SQL)
        .bind(&[
            JsValue::from_str(&predecessor.backup_replica_plan_id),
            JsValue::from_str(&plan.backup_set.backup_set_id),
            JsValue::from_str(&plan.destination.destination_id),
            JsValue::from_str(&plan.destination.destination_generation),
            JsValue::from_str(&predecessor.backup_set_id),
            JsValue::from_str(&predecessor.contract_digest),
            JsValue::from_str(&predecessor.publish_result_digest),
            JsValue::from_str(&predecessor.logical_root_sha256),
            JsValue::from_str(&predecessor.replica_root_sha256),
            JsValue::from_str(&predecessor.remote_identity_root),
            value_u64(predecessor.member_count)?,
            value_u64(predecessor.total_logical_bytes)?,
            value_u64(predecessor.content_object_count)?,
            value_u64(predecessor.total_stored_bytes)?,
            value_u64(plan.backup_set.member_count)?,
            value_u64(plan.backup_set.total_logical_bytes)?,
        ])?
        .first::<CountRow>(None)
        .await?;
    Ok(row.is_some_and(|row| row.count == 1))
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one transaction visibly binds every production authority row"
)]
async fn persist(
    database: &D1Database,
    input: &AcceptedInput,
    request_digest: &str,
    plan_id: &str,
    task_id: &str,
    placement_id: &str,
    response_json: &str,
    now_ms: u64,
) -> Result<()> {
    let plan = &input.plan.plan;
    let contract_json = String::from_utf8(input.plan.body.clone())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let transfer = plan.transfer.as_ref().ok_or_else(|| {
        worker::Error::RustError("generic replica transfer binding missing".to_owned())
    })?;
    let transfer_json = serde_json::to_string(transfer)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let transfer_digest = transfer
        .digest()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let endpoint_digest = plan
        .destination
        .transfer_endpoint
        .as_ref()
        .ok_or_else(|| worker::Error::RustError("generic endpoint binding missing".to_owned()))?
        .digest()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let objects_json = serde_json::to_string(&plan.content_objects)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let verification_level = match plan.verification.content_level {
        ObjectVerificationLevel::ProviderStat => "provider_stat",
        ObjectVerificationLevel::DeterministicRanges => "deterministic_ranges",
        ObjectVerificationLevel::FullReadback => "full_readback",
    };
    let task_idempotency = format!("backup-replica-publish:{}", input.key);
    let explanation = json!({
        "reason":"accepted_exact_production_replica_contract",
        "backup_replica_plan_id":plan_id,
        "contract_digest":input.plan.sha256,
        "replica_index_reservation_bytes":plan.replica_index_reservation_bytes,
    })
    .to_string();
    let audit_detail = json!({
        "schema":"carrack-backup-replica-plan-admission-audit/v1",
        "backup_replica_plan_id":plan_id,
        "task_id":task_id,
        "contract_digest":input.plan.sha256,
        "executor_id":input.request.executor_id,
        "executor_generation":input.request.executor_generation,
        "audit_reason":input.request.audit_reason,
    })
    .to_string();
    let audit_digest = sha256_hex(&audit_detail);
    let audit_id = stable_id(
        "baudit_",
        "backup-replica-plan-admission-audit/v1",
        &audit_digest,
    );

    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO backup_replica_plans
                    (backup_replica_plan_id, contract_schema, contract_digest_hex,
                     backup_set_id, materialization_receipt_id, zfs_snapshot_guid,
                     backup_policy_id, backup_destination_id, destination_generation,
                     destination_account_identity_digest_hex,
                     destination_root_identity_digest_hex,
                     destination_capability_digest_hex,
                     accepted_member_manifest_digest_hex, source_membership_root_hex,
                     layout_registry_root_hex, logical_index_root_hex,
                     logical_manifest_root_hex, logical_index_policy_digest_hex,
                     replica_index_reservation_bytes, physical_plan_digest_hex,
                     physical_policy_digest_hex, content_manifest_root_hex,
                     member_count, total_logical_bytes, content_object_count,
                     total_stored_bytes, adapter_kind, adapter_version,
                     physical_planner_revision, packer_revision,
                     content_verification_level, restore_drill_required,
                     verification_policy_revision, state,
                     prepared_by_executor_id, prepared_by_executor_generation,
                     prepared_at_ms, accepted_at_ms, rejection_reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                         ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21,
                         ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31,
                         ?32, ?33, 'prepared', ?34, ?35, ?36, NULL, NULL)",
                )
                .bind(&[
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&plan.schema),
                    JsValue::from_str(&input.plan.sha256),
                    JsValue::from_str(&plan.backup_set.backup_set_id),
                    JsValue::from_str(&plan.backup_set.materialization_receipt_id),
                    JsValue::from_str(&plan.backup_set.zfs_snapshot_guid),
                    JsValue::from_str(&input.request.backup_policy_id),
                    JsValue::from_str(&plan.destination.destination_id),
                    JsValue::from_str(&plan.destination.destination_generation),
                    JsValue::from_str(&plan.destination.account_identity_digest),
                    JsValue::from_str(&plan.destination.root_identity_digest),
                    JsValue::from_str(&plan.destination.capability_digest),
                    JsValue::from_str(&plan.backup_set.accepted_member_manifest_sha256),
                    JsValue::from_str(&plan.backup_set.source_membership_root),
                    JsValue::from_str(&plan.backup_set.layout_registry_root),
                    JsValue::from_str(&plan.backup_set.logical_index_root_sha256),
                    JsValue::from_str(&plan.logical_manifest_root),
                    JsValue::from_str(&plan.logical_index_policy_digest),
                    value_u64(plan.replica_index_reservation_bytes)?,
                    JsValue::from_str(&plan.physical_plan_sha256),
                    JsValue::from_str(&plan.physical_policy_digest),
                    JsValue::from_str(&plan.content_manifest_root),
                    value_u64(plan.backup_set.member_count)?,
                    value_u64(plan.backup_set.total_logical_bytes)?,
                    value_u64(plan.content_object_count)?,
                    value_u64(plan.total_stored_bytes)?,
                    JsValue::from_str(&plan.destination.adapter_kind),
                    JsValue::from_str(&plan.destination.adapter_version),
                    JsValue::from_str(&plan.physical_planner_revision),
                    JsValue::from_str(&plan.packer_revision),
                    JsValue::from_str(verification_level),
                    JsValue::from_f64(if plan.verification.restore_drill_required {
                        1.0
                    } else {
                        0.0
                    }),
                    JsValue::from_str(&plan.verification.policy_revision),
                    JsValue::from_str(&input.request.executor_id),
                    value_u64(input.request.executor_generation)?,
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO backup_replica_plan_objects
                        (backup_replica_plan_id, object_sequence, storage_kind,
                         plan_identity, content_object_digest_hex, object_bytes)
                     SELECT ?1, CAST(item.key AS INTEGER),
                            json_extract(item.value, '$.kind'),
                            json_extract(item.value, '$.plan_identity'),
                            json_extract(item.value, '$.stored_sha256'),
                            CAST(json_extract(item.value, '$.stored_bytes') AS INTEGER)
                       FROM json_each(?2) item",
                )
                .bind(&[JsValue::from_str(plan_id), JsValue::from_str(&objects_json)])?,
            database
                .prepare(
                    "INSERT INTO backup_replica_plan_predecessors
                        (backup_replica_plan_id,
                         predecessor_backup_replica_plan_id,
                         predecessor_backup_set_id,
                         predecessor_contract_digest_hex,
                         predecessor_publish_result_digest_hex,
                         predecessor_logical_root_hex,
                         predecessor_replica_root_hex,
                         destination_generation,
                         predecessor_remote_identity_root_hex,
                         predecessor_member_count,
                         predecessor_total_logical_bytes,
                         predecessor_content_object_count,
                         predecessor_total_stored_bytes)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                            ?11, ?12, ?13
                      WHERE ?2 IS NOT NULL",
                )
                .bind(&[
                    JsValue::from_str(plan_id),
                    plan.predecessor.as_ref().map_or(JsValue::NULL, |value| {
                        JsValue::from_str(&value.backup_replica_plan_id)
                    }),
                    plan.predecessor.as_ref().map_or(JsValue::NULL, |value| {
                        JsValue::from_str(&value.backup_set_id)
                    }),
                    plan.predecessor.as_ref().map_or(JsValue::NULL, |value| {
                        JsValue::from_str(&value.contract_digest)
                    }),
                    plan.predecessor.as_ref().map_or(JsValue::NULL, |value| {
                        JsValue::from_str(&value.publish_result_digest)
                    }),
                    plan.predecessor.as_ref().map_or(JsValue::NULL, |value| {
                        JsValue::from_str(&value.logical_root_sha256)
                    }),
                    plan.predecessor.as_ref().map_or(JsValue::NULL, |value| {
                        JsValue::from_str(&value.replica_root_sha256)
                    }),
                    plan.predecessor.as_ref().map_or(JsValue::NULL, |value| {
                        JsValue::from_str(&value.destination_generation)
                    }),
                    plan.predecessor.as_ref().map_or(JsValue::NULL, |value| {
                        JsValue::from_str(&value.remote_identity_root)
                    }),
                    plan.predecessor
                        .as_ref()
                        .map_or(Ok(JsValue::NULL), |value| value_u64(value.member_count))?,
                    plan.predecessor
                        .as_ref()
                        .map_or(Ok(JsValue::NULL), |value| {
                            value_u64(value.total_logical_bytes)
                        })?,
                    plan.predecessor
                        .as_ref()
                        .map_or(Ok(JsValue::NULL), |value| {
                            value_u64(value.content_object_count)
                        })?,
                    plan.predecessor
                        .as_ref()
                        .map_or(Ok(JsValue::NULL), |value| {
                            value_u64(value.total_stored_bytes)
                        })?,
                ])?,
            database
                .prepare(
                    "UPDATE backup_replica_plans
                        SET state = 'accepted', accepted_at_ms = ?2
                      WHERE backup_replica_plan_id = ?1 AND state = 'prepared'",
                )
                .bind(&[JsValue::from_str(plan_id), value_u64(now_ms)?])?,
            database
                .prepare(
                    "INSERT INTO tasks
                    (task_id, task_kind, task_schema, source, dataset, source_region,
                     observation_id, member_set_root_hex, member_count, source_bytes,
                     destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                     not_before_ms, deadline_ms, state, selected_executor_id,
                     selected_executor_generation, placement_plan_digest_hex,
                     idempotency_key, created_by, audit_reason, created_at_ms, updated_at_ms)
                 VALUES (?1, 'hawk.backup.publish', 1, ?2, ?3, ?4, ?5, ?6,
                         ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'pending', ?14, ?15,
                         ?16, ?17, 'backup-replica-plan-admission', ?18, ?19, ?19)",
                )
                .bind(&[
                    JsValue::from_str(task_id),
                    JsValue::from_str(&plan.backup_set.backup_set_id),
                    JsValue::from_str(&plan.destination.destination_id),
                    JsValue::from_str(&plan.destination.destination_generation),
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&plan.content_manifest_root),
                    value_u64(plan.content_object_count)?,
                    value_u64(plan.total_stored_bytes)?,
                    value_u64(input.request.budget.destination_bytes_limit)?,
                    value_u64(input.request.budget.network_bytes_limit)?,
                    value_u64(input.request.budget.runtime_limit_ms)?,
                    value_u64(input.not_before_ms)?,
                    value_u64(input.request.budget.deadline_ms)?,
                    JsValue::from_str(&input.request.executor_id),
                    value_u64(input.request.executor_generation)?,
                    JsValue::from_str(&input.plan.sha256),
                    JsValue::from_str(&task_idempotency),
                    JsValue::from_str(&input.request.audit_reason),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO task_specs
                        (task_id, spec_kind, spec_schema, spec_json, spec_sha256_hex)
                     VALUES (?1, 'hawk.backup.publish', 1, ?2, ?3)",
                )
                .bind(&[
                    JsValue::from_str(task_id),
                    JsValue::from_str(&contract_json),
                    JsValue::from_str(&input.plan.sha256),
                ])?,
            database
                .prepare(
                    "INSERT INTO placement_plans
                        (placement_plan_id, task_id, planner_revision, input_digest_hex,
                         selected_executor_id, selected_executor_generation,
                         decision, explanation_json, created_at_ms, expires_at_ms,
                         allowance_requirement)
                     VALUES (?1, ?2, 'backup-replica-placement/v1', ?3, ?4, ?5,
                             'selected', ?6, ?7, ?8, 'none')",
                )
                .bind(&[
                    JsValue::from_str(placement_id),
                    JsValue::from_str(task_id),
                    JsValue::from_str(&input.plan.sha256),
                    JsValue::from_str(&input.request.executor_id),
                    value_u64(input.request.executor_generation)?,
                    JsValue::from_str(&explanation),
                    value_u64(now_ms)?,
                    value_u64(input.request.budget.deadline_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO backup_replica_transfer_bindings (
                        backup_replica_plan_id, transfer_binding_json,
                        transfer_binding_digest_hex,
                        destination_endpoint_binding_digest_hex,
                        credential_revision_digest_hex, admitted_at_ms
                     )
                     SELECT ?1, ?2, ?3, ?4,
                            credential.credential_revision_digest_hex, ?5
                       FROM backup_destination_transfer_bindings destination
                       JOIN backup_credential_observations credential
                         ON credential.backup_credential_observation_id = (
                            SELECT newest.backup_credential_observation_id
                              FROM backup_credential_observations newest
                             WHERE newest.backup_destination_id = ?6
                               AND newest.destination_generation = ?7
                             ORDER BY newest.observed_at_ms DESC,
                                      newest.backup_credential_observation_id DESC
                             LIMIT 1
                         )
                      WHERE destination.backup_destination_id = ?6
                        AND destination.destination_generation = ?7
                        AND destination.endpoint_binding_digest_hex = ?4
                        AND credential.authorization_state = 'healthy'",
                )
                .bind(&[
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&transfer_json),
                    JsValue::from_str(&transfer_digest),
                    JsValue::from_str(&endpoint_digest),
                    value_u64(now_ms)?,
                    JsValue::from_str(&plan.destination.destination_id),
                    JsValue::from_str(&plan.destination.destination_generation),
                ])?,
            database
                .prepare(
                    "INSERT INTO backup_replica_publish_tasks
                        (task_id, backup_replica_plan_id, created_at_ms)
                     VALUES (?1, ?2, ?3)",
                )
                .bind(&[
                    JsValue::from_str(task_id),
                    JsValue::from_str(plan_id),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO backup_audit_events
                        (backup_audit_event_id, event_kind, scope_kind, scope_id,
                         detail_json, actor, event_digest_hex, created_at_ms)
                     VALUES (?1, 'task_created', 'backup_replica_plan', ?2,
                             ?3, 'operator', ?4, ?5)",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&audit_detail),
                    JsValue::from_str(&audit_digest),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO backup_replica_plan_admissions
                        (idempotency_key, request_sha256_hex, backup_replica_plan_id,
                         task_id, response_json, admitted_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .bind(&[
                    JsValue::from_str(&input.key),
                    JsValue::from_str(request_digest),
                    JsValue::from_str(plan_id),
                    JsValue::from_str(task_id),
                    JsValue::from_str(response_json),
                    value_u64(now_ms)?,
                ])?,
        ])
        .await?;
    Ok(())
}

async fn persisted_exactly(
    database: &D1Database,
    input: &AcceptedInput,
    plan_id: &str,
    task_id: &str,
    request_digest: &str,
) -> Result<bool> {
    let transfer = input.plan.plan.transfer.as_ref().ok_or_else(|| {
        worker::Error::RustError("persisted generic transfer binding missing".to_owned())
    })?;
    let transfer_digest = transfer
        .digest()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let endpoint_digest = input
        .plan
        .plan
        .destination
        .transfer_endpoint
        .as_ref()
        .ok_or_else(|| worker::Error::RustError("persisted generic endpoint missing".to_owned()))?
        .digest()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let row = database
        .prepare(
            "SELECT COUNT(*) AS count
               FROM backup_replica_plan_admissions admission
               JOIN backup_replica_plans plan
                 ON plan.backup_replica_plan_id = admission.backup_replica_plan_id
               JOIN backup_replica_publish_tasks publish
                 ON publish.task_id = admission.task_id
                AND publish.backup_replica_plan_id = plan.backup_replica_plan_id
               JOIN backup_replica_transfer_bindings transfer
                 ON transfer.backup_replica_plan_id = plan.backup_replica_plan_id
               JOIN tasks task ON task.task_id = publish.task_id
               JOIN task_specs spec ON spec.task_id = task.task_id
              WHERE admission.idempotency_key = ?1
                AND admission.request_sha256_hex = ?2
                AND plan.backup_replica_plan_id = ?3
                AND plan.contract_digest_hex = ?4 AND plan.state = 'accepted'
                AND plan.replica_index_reservation_bytes = ?5
                AND task.task_id = ?6 AND task.state = 'pending'
                AND task.destination_bytes_limit = ?7
                AND task.network_bytes_limit = ?8
                AND task.selected_executor_id = ?9
                AND task.selected_executor_generation = ?10
                AND spec.spec_sha256_hex = ?4
                AND transfer.transfer_binding_digest_hex = ?12
                AND transfer.destination_endpoint_binding_digest_hex = ?13
                AND (SELECT COUNT(*) FROM backup_replica_plan_objects object
                      WHERE object.backup_replica_plan_id = plan.backup_replica_plan_id)
                    = plan.content_object_count
                AND ((?11 IS NULL AND NOT EXISTS (
                          SELECT 1 FROM backup_replica_plan_predecessors predecessor
                           WHERE predecessor.backup_replica_plan_id =
                                 plan.backup_replica_plan_id
                     )) OR (?11 IS NOT NULL AND EXISTS (
                          SELECT 1 FROM backup_replica_plan_predecessors predecessor
                           WHERE predecessor.backup_replica_plan_id =
                                 plan.backup_replica_plan_id
                             AND predecessor.predecessor_backup_replica_plan_id = ?11
                     )))",
        )
        .bind(&[
            JsValue::from_str(&input.key),
            JsValue::from_str(request_digest),
            JsValue::from_str(plan_id),
            JsValue::from_str(&input.plan.sha256),
            value_u64(input.plan.plan.replica_index_reservation_bytes)?,
            JsValue::from_str(task_id),
            value_u64(input.request.budget.destination_bytes_limit)?,
            value_u64(input.request.budget.network_bytes_limit)?,
            JsValue::from_str(&input.request.executor_id),
            value_u64(input.request.executor_generation)?,
            input
                .plan
                .plan
                .predecessor
                .as_ref()
                .map_or(JsValue::NULL, |value| {
                    JsValue::from_str(&value.backup_replica_plan_id)
                }),
            JsValue::from_str(&transfer_digest),
            JsValue::from_str(&endpoint_digest),
        ])?
        .first::<CountRow>(None)
        .await?;
    Ok(row.is_some_and(|row| row.count == 1))
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn valid_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn stable_id(prefix: &str, domain: &str, identity: &str) -> String {
    format!(
        "{prefix}{}",
        &sha256_hex(format!("{domain}\0{identity}"))[..40]
    )
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "backup replica admission integer exceeds D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::{stable_id, valid_idempotency_key};

    #[test]
    fn admission_identity_is_stable_and_domain_separated() {
        let digest = "a".repeat(64);
        assert_eq!(
            stable_id("brplan_", "backup-replica-plan/v1", &digest),
            stable_id("brplan_", "backup-replica-plan/v1", &digest)
        );
        assert_ne!(
            stable_id("brplan_", "backup-replica-plan/v1", &digest),
            stable_id("brplan_", "another-domain/v1", &digest)
        );
    }

    #[test]
    fn admission_idempotency_key_is_bounded_and_header_safe() {
        assert!(valid_idempotency_key("backup-plan:20260809:1"));
        assert!(!valid_idempotency_key("short"));
        assert!(!valid_idempotency_key("backup-plan:line\nfeed"));
    }
}
