//! Signed executor task lease HTTP surface.

use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest as _;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Headers, Method, Request, RequestInit, Response, Result};

use crate::executor_auth::{
    AuthenticatedExecutorRequest, ExecutorAuthResult, verify_executor_request,
    verify_executor_request_with_limit,
};
use crate::http::{ExecutorTaskAction, error_response, no_store_headers};
use crate::r2_temporary_credentials::CredentialIssuer;
use crate::task_lease_repository::{
    LeaseAcquisition, LeaseRenewal, LeaseRenewalRequest, LeaseRequest, acquire, renew,
};
use crate::task_materialization_repository::{
    MaterializationAcceptance, MaterializationClaimRequest, MaterializationCredentialRequest,
    MaterializationRequest, accept as accept_materialization, claim as claim_materialization,
    recover_credentials as recover_materialization_credentials,
};
use crate::task_result_repository::{
    TaskResultAcceptance, TaskResultOutcome, TaskResultRequest, accept, record_fenced_only,
};
use crate::{catalog_raw_transfer_admission, catalog_raw_transfer_task_compiler};

const MIN_LEASE_MS: u64 = 10_000;
const MAX_LEASE_MS: u64 = 10 * 60 * 1_000;
const CAPABILITY_MAX_AGE_MS: u64 = 5 * 60 * 1_000;
const MAX_R2_CREDENTIAL_LIFETIME_MS: u64 = 6 * 60 * 60 * 1_000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAXIMUM_INLINE_MANIFEST_BYTES: u64 = 1_024 * 1_024;
const MAXIMUM_VFS_EVIDENCE_REQUEST_BYTES: usize = 800 * 1024;
const BACKUP_REPAIR_RESULT_SCHEMA: &str = "carrack-backup-repair-result/v1";
const BACKUP_REPAIR_ERROR_SCHEMA: &str = "carrack-backup-repair-error/v1";
const MAX_ACCEPTED_TASK_KINDS: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcquireBody {
    lease_duration_ms: u64,
    #[serde(default)]
    shadow_side_spec_sha256_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimBody {
    lease_duration_ms: u64,
    #[serde(default)]
    accepted_task_kinds: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewBody {
    lease_duration_ms: u64,
    lease_token: String,
    #[serde(default)]
    shadow_side_spec_sha256_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultBody {
    attempt: u64,
    lease_token: String,
    #[serde(default)]
    frozen_plan_digest_hex: Option<String>,
    outcome: ResultOutcome,
    receipt_digest_hex: Option<String>,
    report_schema: String,
    report: Value,
    #[serde(default)]
    seal_input: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsBody {
    attempt: u64,
    lease_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterializationBody {
    attempt: u64,
    claim_token: String,
    materialization_kind: String,
    receipt_schema: String,
    upload_set_bucket: String,
    upload_set_object_key: String,
    upload_set_bytes: u64,
    upload_set_sha256_hex: String,
    segment_count: u64,
    materialized_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterializationClaimBody {
    claim_duration_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterializationCredentialsBody {
    attempt: u64,
    claim_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ResultOutcome {
    Succeeded,
    Failed,
}

#[derive(Deserialize, Serialize)]
struct ExecutionTaskRow {
    task_kind: String,
    task_schema: u32,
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
    state: String,
    attempt_count: u64,
    frozen_plan_digest_hex: Option<String>,
}

#[derive(Deserialize)]
struct BackupRepairSpecRow {
    dataset_id: String,
    generation_seq: u64,
    target_sink_id: String,
    source_sink_id: String,
    frozen_plan_digest_hex: String,
    missing_pack_count: u64,
    missing_pack_manifest_sha256: String,
    source_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupRepairSuccessReport {
    schema: String,
    frozen_plan_digest_hex: String,
    dataset_id: String,
    generation_seq: u64,
    target_sink_id: String,
    source_sink_id: String,
    repaired_pack_count: u64,
    repaired_pack_manifest_sha256: String,
    repaired_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupRepairErrorReport {
    schema: String,
    frozen_plan_digest_hex: String,
    error_code: String,
    error_message: String,
}

#[derive(Deserialize, Serialize)]
struct ExecutionMemberRow {
    member_sequence: u64,
    source_identity: String,
    source_bytes: u64,
    source_digest_hex: Option<String>,
    destination_identity: String,
}

#[derive(Deserialize)]
struct ExecutionSpecRow {
    #[serde(rename = "spec_kind")]
    kind: String,
    #[serde(rename = "spec_schema")]
    schema: u32,
    #[serde(rename = "spec_json")]
    json: String,
    #[serde(rename = "spec_sha256_hex")]
    sha256_hex: String,
}

#[derive(Deserialize)]
struct TaskIdRow {
    task_id: String,
}

#[derive(Deserialize)]
struct CredentialLeaseRow {
    task_kind: String,
    lease_expires_at_ms: u64,
    deadline_ms: u64,
    spec_json: String,
}

enum InlineManifest {
    Available(Vec<u8>),
    Missing,
    Disagrees,
}

struct CredentialResponseContext<'a> {
    task_id: &'a str,
    attempt: u64,
    manifest_bucket: &'a str,
    destination_bucket: &'a str,
    lease_expires_at_ms: u64,
    task_deadline_ms: u64,
    now_ms: u64,
}

fn credential_expires_at_ms(now_ms: u64, task_deadline_ms: u64) -> Option<u64> {
    let hard_limit = now_ms.checked_add(MAX_R2_CREDENTIAL_LIFETIME_MS)?;
    let expires_at_ms = task_deadline_ms.min(hard_limit);
    (expires_at_ms > now_ms).then_some(expires_at_ms)
}

fn valid_duration(duration_ms: u64) -> bool {
    (MIN_LEASE_MS..=MAX_LEASE_MS).contains(&duration_ms)
}

async fn record_materialization_credential_issued(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "INSERT INTO materialization_credential_health
                (executor_id, executor_generation, issued_count,
                 consecutive_rejections, last_issued_at_ms, updated_at_ms)
             VALUES (?1, ?2, 1, 0, ?3, ?3)
             ON CONFLICT(executor_id, executor_generation) DO UPDATE SET
                issued_count = issued_count + 1,
                consecutive_rejections = 0,
                last_issued_at_ms = excluded.last_issued_at_ms,
                updated_at_ms = excluded.updated_at_ms",
        )
        .bind(&[
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

async fn record_materialization_credential_rejected(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    code: &str,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "INSERT INTO materialization_credential_health
                (executor_id, executor_generation, rejected_count,
                 consecutive_rejections, last_rejected_at_ms,
                 last_rejection_code, updated_at_ms)
             VALUES (?1, ?2, 1, 1, ?3, ?4, ?3)
             ON CONFLICT(executor_id, executor_generation) DO UPDATE SET
                rejected_count = rejected_count + 1,
                consecutive_rejections = consecutive_rejections + 1,
                last_rejected_at_ms = excluded.last_rejected_at_ms,
                last_rejection_code = excluded.last_rejection_code,
                updated_at_ms = excluded.updated_at_ms",
        )
        .bind(&[
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            value_u64(now_ms)?,
            JsValue::from_str(code),
        ])?
        .run()
        .await?;
    Ok(())
}

async fn record_materialization_receipt_replay(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "INSERT INTO materialization_credential_health
                (executor_id, executor_generation, receipt_replay_count,
                 consecutive_rejections, last_receipt_replay_at_ms, updated_at_ms)
             VALUES (?1, ?2, 1, 0, ?3, ?3)
             ON CONFLICT(executor_id, executor_generation) DO UPDATE SET
                receipt_replay_count = receipt_replay_count + 1,
                consecutive_rejections = 0,
                last_receipt_replay_at_ms = excluded.last_receipt_replay_at_ms,
                updated_at_ms = excluded.updated_at_ms",
        )
        .bind(&[
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

fn log_credential_health_failure(error: &worker::Error) {
    worker::console_error!("materialization credential health persistence failed: {error}");
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn valid_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_report_schema(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'/' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_storage_identity(value: &str, maximum: usize) -> bool {
    (1..=maximum).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
        && !value.contains("..")
}

fn report_is_secret_free(value: &Value) -> bool {
    match value {
        Value::Array(values) => values.iter().all(report_is_secret_free),
        Value::Object(values) => values.iter().all(|(key, value)| {
            let key = key.to_ascii_lowercase();
            !matches!(
                key.as_str(),
                "lease_token"
                    | "token"
                    | "secret"
                    | "credential"
                    | "credentials"
                    | "signed_url"
                    | "authorization"
            ) && key != "url"
                && !key.ends_with("_url")
                && report_is_secret_free(value)
        }),
        Value::String(value) => {
            !value.starts_with("http://")
                && !value.starts_with("https://")
                && !value.contains("BEGIN PRIVATE KEY")
        }
        _ => true,
    }
}

fn json_response(value: &impl Serialize, status: u16) -> Result<Response> {
    Ok(Response::from_json(value)?
        .with_status(status)
        .with_headers(no_store_headers()?))
}

async fn execution_manifest(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
) -> Result<Option<(ExecutionTaskRow, Vec<ExecutionMemberRow>)>> {
    let task = database
        .prepare(
            "SELECT task_kind, task_schema, source, dataset, source_region,
                    observation_id, member_set_root_hex, member_count, source_bytes,
                    destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                    deadline_ms, state, attempt_count, frozen_plan_digest_hex
               FROM tasks WHERE task_id = ?1",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<ExecutionTaskRow>(None)
        .await?;
    let Some(task) = task else {
        return Ok(None);
    };
    if task.state != "leased" || task.attempt_count != attempt {
        return Ok(None);
    }
    let result = database
        .prepare(
            "SELECT member_sequence, source_identity, source_bytes, source_digest_hex,
                    destination_identity
               FROM task_members WHERE task_id = ?1 ORDER BY member_sequence",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .all()
        .await?;
    Ok(Some((task, result.results::<ExecutionMemberRow>()?)))
}

async fn execution_spec(
    database: &D1Database,
    task_id: &str,
    task_kind: &str,
) -> Result<Option<Value>> {
    let table = if task_kind == "v2.stage" {
        "v2_stage_task_specs"
    } else {
        "task_specs"
    };
    if let Some(spec) = database
        .prepare(format!(
            "SELECT spec_kind, spec_schema, spec_json, spec_sha256_hex
               FROM {table} WHERE task_id = ?1",
        ))
        .bind(&[JsValue::from_str(task_id)])?
        .first::<ExecutionSpecRow>(None)
        .await?
    {
        return Ok(Some(json!({
            "spec_kind": spec.kind,
            "spec_schema": spec.schema,
            "spec": serde_json::from_str::<Value>(&spec.json)
                .map_err(|error| worker::Error::RustError(error.to_string()))?,
            "spec_sha256_hex": spec.sha256_hex
        })));
    }
    if task_kind == "backup.repair"
        && let Some(repair) = load_backup_repair_spec(database, task_id).await?
    {
        let spec_doc = json!({
            "schema": "carrack-backup-repair-plan/v1",
            "dataset_id": repair.dataset_id,
            "generation_seq": repair.generation_seq,
            "target_sink_id": repair.target_sink_id,
            "source_sink_id": repair.source_sink_id,
            "missing_pack_count": repair.missing_pack_count,
            "missing_pack_manifest_sha256": repair.missing_pack_manifest_sha256,
            "source_bytes": repair.source_bytes,
        });
        return Ok(Some(json!({
            "spec_kind": "backup.repair",
            "spec_schema": 1,
            "spec": spec_doc,
            "spec_sha256_hex": repair.frozen_plan_digest_hex
        })));
    }
    Ok(None)
}

async fn load_backup_repair_spec(
    database: &D1Database,
    task_id: &str,
) -> Result<Option<BackupRepairSpecRow>> {
    database
        .prepare(
            "SELECT r.dataset_id, r.generation_seq, r.target_sink_id, r.source_sink_id,
                    r.frozen_plan_digest_hex, r.missing_pack_count,
                    r.missing_pack_manifest_sha256, t.source_bytes
               FROM v2_backup_repair_tasks r
               JOIN tasks t ON t.task_id = r.task_id
              WHERE r.task_id = ?1",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<BackupRepairSpecRow>(None)
        .await
}

fn valid_repair_error_code(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn valid_repair_error_message(value: &str) -> bool {
    let trimmed = value.trim();
    (1..=512).contains(&trimmed.len()) && !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

fn validate_backup_repair_report(
    succeeded: bool,
    report_schema: &str,
    body_frozen_plan_digest_hex: Option<&str>,
    receipt_digest_hex: Option<&str>,
    report: &Value,
    spec: &BackupRepairSpecRow,
) -> bool {
    if succeeded {
        if report_schema != BACKUP_REPAIR_RESULT_SCHEMA {
            return false;
        }
        let Ok(parsed) = serde_json::from_value::<BackupRepairSuccessReport>(report.clone()) else {
            return false;
        };
        if parsed.schema != BACKUP_REPAIR_RESULT_SCHEMA
            || !valid_lower_sha256(&parsed.frozen_plan_digest_hex)
            || body_frozen_plan_digest_hex != Some(parsed.frozen_plan_digest_hex.as_str())
            || parsed.dataset_id.is_empty()
            || parsed.dataset_id.len() > 128
            || parsed.generation_seq == 0
            || parsed.generation_seq > MAX_D1_SAFE_INTEGER
            || parsed.target_sink_id.is_empty()
            || parsed.target_sink_id.len() > 128
            || parsed.source_sink_id.is_empty()
            || parsed.source_sink_id.len() > 128
            || parsed.source_sink_id == parsed.target_sink_id
            || parsed.repaired_pack_count == 0
            || parsed.repaired_pack_count > MAX_D1_SAFE_INTEGER
            || !valid_lower_sha256(&parsed.repaired_pack_manifest_sha256)
            || parsed.repaired_bytes == 0
            || parsed.repaired_bytes > MAX_D1_SAFE_INTEGER
        {
            return false;
        }
        let canonical_report = crate::sample_campaign::canonical(report);
        let expected_receipt = hex::encode(sha2::Sha256::digest(canonical_report.as_bytes()));
        if receipt_digest_hex != Some(expected_receipt.as_str()) {
            return false;
        }
        if parsed.frozen_plan_digest_hex == spec.frozen_plan_digest_hex {
            return parsed.dataset_id == spec.dataset_id
                && parsed.generation_seq == spec.generation_seq
                && parsed.target_sink_id == spec.target_sink_id
                && parsed.source_sink_id == spec.source_sink_id
                && parsed.repaired_pack_count == spec.missing_pack_count
                && parsed.repaired_pack_manifest_sha256 == spec.missing_pack_manifest_sha256
                && parsed.repaired_bytes == spec.source_bytes;
        }
        true
    } else {
        if report_schema != BACKUP_REPAIR_ERROR_SCHEMA {
            return false;
        }
        let Ok(parsed) = serde_json::from_value::<BackupRepairErrorReport>(report.clone()) else {
            return false;
        };
        parsed.schema == BACKUP_REPAIR_ERROR_SCHEMA
            && valid_lower_sha256(&parsed.frozen_plan_digest_hex)
            && body_frozen_plan_digest_hex == Some(parsed.frozen_plan_digest_hex.as_str())
            && valid_repair_error_code(&parsed.error_code)
            && valid_repair_error_message(&parsed.error_message)
    }
}

async fn execution_archive_id(
    database: &D1Database,
    task_id: &str,
    task_kind: &str,
) -> Result<Option<String>> {
    if task_kind != "hawk.backup.publish" {
        return Ok(None);
    }
    database
        .prepare(
            "SELECT COALESCE(backup_set.dataset_id, backup_set.backup_set_id)
                    AS archive_id
               FROM backup_replica_publish_tasks publish
               JOIN backup_replica_plans plan
                 ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
               JOIN backup_sets backup_set
                 ON backup_set.backup_set_id = plan.backup_set_id
              WHERE publish.task_id = ?1",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<String>(Some("archive_id"))
        .await
}

async fn leased_response(
    database: &D1Database,
    task_id: &str,
    lease: crate::task_lease_repository::AcquiredLease,
) -> Result<Response> {
    let Some((task, members)) = execution_manifest(database, task_id, lease.attempt).await? else {
        return error_response(
            "leased_task_unavailable",
            "Leased task manifest is unavailable",
            503,
        );
    };
    let spec = execution_spec(database, task_id, &task.task_kind).await?;
    if matches!(task.task_kind.as_str(), "backup.repair" | "v2.stage") && spec.is_none() {
        return error_response(
            "leased_task_unavailable",
            "Leased typed task has no durable execution specification",
            503,
        );
    }
    let archive_id = execution_archive_id(database, task_id, &task.task_kind).await?;
    if task.task_kind == "hawk.backup.publish" && archive_id.is_none() {
        return error_response(
            "leased_task_unavailable",
            "Leased backup task has no stable archive identity",
            503,
        );
    }
    let mut payload = json!({
        "task_id": task_id,
        "attempt": lease.attempt,
        "lease_token": lease.lease_token,
        "lease_expires_at_ms": lease.lease_expires_at_ms,
        "server_now_ms": lease.server_now_ms,
        "task": {
            "task_kind": task.task_kind,
            "task_schema": task.task_schema,
            "source": task.source,
            "dataset": task.dataset,
            "source_region": task.source_region,
            "observation_id": task.observation_id,
            "member_set_root_hex": task.member_set_root_hex,
            "member_count": task.member_count,
            "source_bytes": task.source_bytes,
            "destination_bytes_limit": task.destination_bytes_limit,
            "network_bytes_limit": task.network_bytes_limit,
            "runtime_limit_ms": task.runtime_limit_ms,
            "deadline_ms": task.deadline_ms,
            "members": members,
            "spec": spec
        }
    });
    if let Some(digest) = task.frozen_plan_digest_hex {
        if let Some(task_obj) = payload.get_mut("task").and_then(Value::as_object_mut) {
            task_obj.insert(
                "frozen_plan_digest_hex".to_owned(),
                Value::String(digest.clone()),
            );
        }
        payload
            .as_object_mut()
            .ok_or_else(|| {
                worker::Error::RustError("lease response is not a JSON object".to_owned())
            })?
            .insert("frozen_plan_digest_hex".to_owned(), Value::String(digest));
    }
    if let Some(archive_id) = archive_id {
        payload
            .as_object_mut()
            .ok_or_else(|| {
                worker::Error::RustError("lease response is not a JSON object".to_owned())
            })?
            .insert("archive_id".to_owned(), Value::String(archive_id));
    }
    json_response_with_server_time(&payload, 201, lease.server_now_ms)
}

fn json_response_with_server_time(
    payload: &Value,
    status: u16,
    server_now_ms: u64,
) -> Result<Response> {
    let mut response = json_response(payload, status)?;
    response
        .headers_mut()
        .set("carrack-server-time-ms", &server_now_ms.to_string())?;
    Ok(response)
}

fn valid_task_kind_filter(kind: &str) -> bool {
    (1..=64).contains(&kind.len())
        && kind.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn fenced_superseded_response(
    fenced_reason: &str,
    report_sha256_hex: &str,
    audit_recorded: bool,
    audit_disposition: crate::task_result_repository::FencedAuditDisposition,
    stored_report_sha256_hex: &str,
) -> Result<Response> {
    json_response(
        &json!({
            "error": {
                "code": "task_result_fenced",
                "message": if audit_recorded {
                    "Superseded or mismatched attempt evidence was fenced and recorded for audit without advancing task state"
                } else {
                    "Superseded or mismatched attempt evidence was fenced; an earlier conflicting fenced audit record was preserved without overwrite"
                }
            },
            "fenced_reason": fenced_reason,
            "audit_recorded": audit_recorded,
            "audit_disposition": audit_disposition,
            "report_sha256_hex": report_sha256_hex,
            "stored_report_sha256_hex": stored_report_sha256_hex
        }),
        409,
    )
}

async fn handle_acquire(
    env: &Env,
    database: &D1Database,
    task_id: &str,
    executor_id: String,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(body) = serde_json::from_str::<AcquireBody>(body) else {
        return error_response("invalid_lease_request", "Lease request is invalid", 400);
    };
    if !valid_duration(body.lease_duration_ms) {
        return error_response("invalid_lease_request", "Lease request is invalid", 400);
    }
    let request = LeaseRequest {
        task_id: task_id.to_owned(),
        executor_id,
        executor_generation,
        now_ms,
        capability_max_age_ms: CAPABILITY_MAX_AGE_MS,
        lease_duration_ms: body.lease_duration_ms,
    };
    let result = if let Some(digest) = body.shadow_side_spec_sha256_hex.as_deref() {
        let Some(spec) = crate::cf_v2_orchestrator::work_spec(database, task_id).await? else {
            return error_response("lease_rejected", "Exact selected shadow task required", 409);
        };
        if !valid_lower_sha256(digest)
            || digest != spec.side_spec_sha256_hex
            || (spec.reservation_id.is_none()
                && !(crate::cf_v2_phase1_common::shadow::admission_enabled(env)
                    || (spec.kind
                        == crate::task_placement_repository::shadow::Kind::RepairPrepare
                        && crate::cf_v2_phase1_common::shadow::repair_enabled(env))))
        {
            return error_response(
                "lease_rejected",
                "Shadow admission or side spec changed",
                409,
            );
        }
        crate::task_lease_repository::acquire_shadow(
            database,
            &request,
            digest,
            crate::cf_v2_phase1_common::shadow::repair_enabled(env),
        )
        .await?
    } else {
        acquire(database, &request).await?
    };
    let LeaseAcquisition::Acquired(lease) = result else {
        return match result {
            LeaseAcquisition::NotFound => {
                error_response("task_not_found", "No such leaseable task", 404)
            }
            LeaseAcquisition::Rejected(evaluation) => json_response(
                &json!({
                    "error": {
                        "code": "lease_rejected",
                        "message": "Lease gates are not satisfied"
                    },
                    "blockers": evaluation.blockers
                }),
                409,
            ),
            LeaseAcquisition::ConcurrentLeaseLost => error_response(
                "lease_rejected",
                "Another executor request acquired the task",
                409,
            ),
            LeaseAcquisition::Acquired(_) => unreachable!(),
        };
    };
    if body.shadow_side_spec_sha256_hex.is_some() {
        let spec = crate::cf_v2_orchestrator::work_spec(database, task_id)
            .await?
            .ok_or_else(|| worker::Error::RustError("Selected shadow side spec missing".into()))?;
        return shadow_lease_response(env, database, &spec, &lease).await;
    }
    leased_response(database, task_id, lease).await
}

async fn handle_renew(
    env: &Env,
    database: &D1Database,
    task_id: &str,
    executor_id: String,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(body) = serde_json::from_str::<RenewBody>(body) else {
        return error_response("invalid_lease_request", "Lease request is invalid", 400);
    };
    if !valid_duration(body.lease_duration_ms) {
        return error_response("invalid_lease_request", "Lease request is invalid", 400);
    }
    let request = LeaseRenewalRequest {
        task_id: task_id.into(),
        executor_id,
        executor_generation,
        lease_token: body.lease_token,
        now_ms,
        capability_max_age_ms: CAPABILITY_MAX_AGE_MS,
        lease_duration_ms: body.lease_duration_ms,
    };
    let result = if let Some(digest) = body.shadow_side_spec_sha256_hex.as_deref() {
        let Some(spec) = crate::cf_v2_orchestrator::work_spec(database, task_id).await? else {
            return error_response(
                "lease_renewal_rejected",
                "Exact selected shadow task required",
                409,
            );
        };
        if !valid_lower_sha256(digest)
            || digest != spec.side_spec_sha256_hex
            || (spec.reservation_id.is_none()
                && !(crate::cf_v2_phase1_common::shadow::admission_enabled(env)
                    || (spec.kind
                        == crate::task_placement_repository::shadow::Kind::RepairPrepare
                        && crate::cf_v2_phase1_common::shadow::repair_enabled(env))))
        {
            return error_response(
                "lease_renewal_rejected",
                "Shadow admission or side spec changed",
                409,
            );
        }
        crate::task_lease_repository::renew_shadow(
            database,
            &request,
            digest,
            crate::cf_v2_phase1_common::shadow::repair_enabled(env),
        )
        .await?
    } else {
        renew(database, &request).await?
    };
    match result {
        LeaseRenewal::Renewed {
            lease_expires_at_ms,
            server_now_ms,
            leased_at_ms,
        } => json_response_with_server_time(
            &json!({
                "task_id": task_id,
                "lease_expires_at_ms": lease_expires_at_ms,
                "server_now_ms": server_now_ms,
                "leased_at_ms": leased_at_ms
            }),
            200,
            server_now_ms,
        ),
        LeaseRenewal::Rejected => error_response(
            "lease_renewal_rejected",
            "Lease renewal gates are not satisfied",
            409,
        ),
    }
}

const CATALOG_RESULT_SCHEMA: &str = "carrack-catalog-version/v1";

fn catalog_result_matches_spec(report: &Value, spec: &Value) -> bool {
    let predecessor = spec["predecessor_sequence"].as_u64();
    report["catalog_id"].as_str().is_some()
        && report["catalog_id"] == spec["catalog_id"]
        && report["discovery_run_id"].as_str().is_some()
        && report["discovery_run_id"] == spec["discovery_run_id"]
        && report["generation"].as_u64().is_some()
        && report["generation"] == spec["catalog_generation"]
        && predecessor.is_some()
        && report["predecessor_sequence"] == spec["predecessor_sequence"]
        && predecessor.and_then(|v| v.checked_add(1)) == report["sequence"].as_u64()
        && report["predecessor_state_root_hex"] == spec["predecessor_state_root_hex"]
}

pub(crate) async fn catalog_result_bound(
    database: &D1Database,
    task_id: &str,
    report: &Value,
) -> Result<bool> {
    let spec = database
        .prepare(
            "SELECT s.spec_json FROM task_specs s JOIN tasks t USING(task_id)
        WHERE t.task_id=?1 AND t.task_kind='catalog.scan' AND s.spec_kind='catalog.scan'",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<String>(Some("spec_json"))
        .await?;
    Ok(spec
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .is_some_and(|spec| catalog_result_matches_spec(report, &spec)))
}

#[expect(
    clippy::too_many_lines,
    reason = "lease acceptance and catalog staging remain visibly ordered in one coordinator"
)]
async fn handle_result(
    env: &Env,
    database: &D1Database,
    task_id: &str,
    executor_id: String,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(body) = serde_json::from_str::<ResultBody>(body) else {
        return error_response("invalid_task_result", "Task result is invalid", 400);
    };
    let kind = database
        .prepare("SELECT task_kind FROM tasks WHERE task_id=?1")
        .bind(&[JsValue::from_str(task_id)])?
        .first::<String>(Some("task_kind"))
        .await?;
    if kind.as_deref().is_some_and(|k| k.starts_with("v2.shadow.")) {
        return handle_shadow_result(
            env,
            database,
            task_id,
            executor_id,
            executor_generation,
            body,
            now_ms,
        )
        .await;
    }
    if body.seal_input.is_some() {
        return error_response(
            "invalid_task_result",
            "Legacy result cannot contain shadow metadata",
            400,
        );
    }
    let succeeded = matches!(body.outcome, ResultOutcome::Succeeded);
    let valid_receipt = if succeeded {
        body.receipt_digest_hex
            .as_deref()
            .is_some_and(valid_lower_sha256)
    } else {
        body.receipt_digest_hex.is_none()
    };
    if body.attempt == 0
        || !valid_lower_sha256(&body.lease_token)
        || !valid_report_schema(&body.report_schema)
        || !body.report.is_object()
        || serde_json::to_vec(&body.report).map_or(true, |encoded| encoded.len() > 64 * 1024)
        || !report_is_secret_free(&body.report)
        || !valid_receipt
    {
        return error_response("invalid_task_result", "Task result is invalid", 400);
    }
    if body
        .frozen_plan_digest_hex
        .as_deref()
        .is_some_and(|digest| !valid_lower_sha256(digest))
    {
        return error_response("invalid_task_result", "Task result is invalid", 400);
    }
    let task_kind = kind;
    let stage_task = task_kind.as_deref() == Some("v2.stage");
    let stage_schema = body.report_schema == crate::cf_v2_phase1_stage_results::SCHEMA;
    if (stage_task != stage_schema)
        || (stage_task
            && !crate::cf_v2_phase1_stage_results::validate(
                env,
                database,
                task_id,
                succeeded,
                body.frozen_plan_digest_hex.as_deref(),
                body.receipt_digest_hex.as_deref(),
                &body.report,
            )
            .await?)
        || (body.report_schema == CATALOG_RESULT_SCHEMA
            && (!succeeded
                || task_kind.as_deref() != Some("catalog.scan")
                || !catalog_result_bound(database, task_id, &body.report).await?))
    {
        return error_response(
            "invalid_task_result",
            "Task result schema or exact frozen authority mismatch",
            400,
        );
    }
    let repair_task = task_kind.as_deref() == Some("backup.repair");
    let repair_schema = body.report_schema == BACKUP_REPAIR_RESULT_SCHEMA;
    let repair_error_schema = body.report_schema == BACKUP_REPAIR_ERROR_SCHEMA;
    if repair_task {
        let Some(spec) = load_backup_repair_spec(database, task_id).await? else {
            return error_response("invalid_task_result", "Task result is invalid", 400);
        };
        if !validate_backup_repair_report(
            succeeded,
            &body.report_schema,
            body.frozen_plan_digest_hex.as_deref(),
            body.receipt_digest_hex.as_deref(),
            &body.report,
            &spec,
        ) {
            return error_response("invalid_task_result", "Task result is invalid", 400);
        }
    } else if repair_schema || repair_error_schema {
        return error_response("invalid_task_result", "Task result is invalid", 400);
    }
    let production_task = crate::backup_replica_publish::is_publish_task(database, task_id).await?;
    let production_schema =
        body.report_schema == carrack_backup_contract::REPLICA_PUBLISH_RESULT_SCHEMA;
    let production_error_schema = body.report_schema == "carrack-backup-replica-publish-error/v1";
    if !production_task && (production_schema || production_error_schema) {
        return error_response("invalid_task_result", "Task result is invalid", 400);
    }
    let validated_publication = if production_task && succeeded {
        if !production_schema {
            return error_response("invalid_task_result", "Task result is invalid", 400);
        }
        if let Some(publication) = crate::backup_replica_publish::validate_success(
            database,
            task_id,
            body.attempt,
            &executor_id,
            executor_generation,
            body.receipt_digest_hex
                .as_deref()
                .expect("successful result receipt validated above"),
            &body.report,
        )
        .await?
        {
            Some(publication)
        } else {
            // Never call accept() when publication validation failed: a concurrent
            // :renew could revive the attempt between preflight and write and allow
            // an unvalidated publication to advance to output_uploaded. Use the
            // atomic audit-only path instead.
            let fenced_request = TaskResultRequest {
                task_id: task_id.to_owned(),
                attempt: body.attempt,
                executor_id,
                executor_generation,
                lease_token: body.lease_token,
                frozen_plan_digest_hex: body.frozen_plan_digest_hex,
                outcome: TaskResultOutcome::Succeeded,
                receipt_digest_hex: body.receipt_digest_hex,
                report_schema: body.report_schema,
                report: body.report,
                now_ms,
            };
            if let TaskResultAcceptance::FencedSuperseded {
                fenced_reason,
                report_sha256_hex,
                audit_recorded,
                audit_disposition,
                stored_report_sha256_hex,
            } = record_fenced_only(database, &fenced_request).await?
            {
                return fenced_superseded_response(
                    fenced_reason,
                    &report_sha256_hex,
                    audit_recorded,
                    audit_disposition,
                    &stored_report_sha256_hex,
                );
            }
            return error_response(
                "backup_publication_incomplete",
                "Staged backup publication evidence is incomplete or inconsistent",
                409,
            );
        }
    } else {
        None
    };
    let production_failure_class = if production_task && !succeeded {
        let Some(failure_class) =
            crate::backup_replica_publish::failure_class(&body.report_schema, &body.report)
        else {
            return error_response("invalid_task_result", "Task result is invalid", 400);
        };
        Some(failure_class)
    } else {
        None
    };
    let request = TaskResultRequest {
        task_id: task_id.to_owned(),
        attempt: body.attempt,
        executor_id,
        executor_generation,
        lease_token: body.lease_token,
        frozen_plan_digest_hex: body.frozen_plan_digest_hex,
        outcome: if succeeded {
            TaskResultOutcome::Succeeded
        } else {
            TaskResultOutcome::Failed
        },
        receipt_digest_hex: body.receipt_digest_hex,
        report_schema: body.report_schema,
        report: body.report,
        now_ms,
    };
    let acceptance = accept(database, &request).await?;
    if matches!(
        &acceptance,
        TaskResultAcceptance::Accepted { .. } | TaskResultAcceptance::AlreadyAccepted { .. }
    ) {
        let finalized = if let Some(publication) = &validated_publication {
            crate::backup_replica_publish::finalize_success(
                database,
                task_id,
                request.attempt,
                &request.executor_id,
                request.executor_generation,
                publication,
            )
            .await?
        } else if let Some(failure_class) = &production_failure_class {
            crate::backup_replica_publish::finalize_failure(
                database,
                task_id,
                request.attempt,
                &request.executor_id,
                request.executor_generation,
                failure_class,
            )
            .await?
        } else {
            true
        };
        if !finalized {
            return error_response(
                "backup_publication_deferred",
                "Backup result is durable but publication finalization must be retried",
                503,
            );
        }
    }
    if succeeded
        && task_kind.as_deref() == Some("catalog.scan")
        && request.report_schema == CATALOG_RESULT_SCHEMA
        && matches!(
            acceptance,
            TaskResultAcceptance::Accepted { .. } | TaskResultAcceptance::AlreadyAccepted { .. }
        )
    {
        let Some(catalog_id) = request.report.get("catalog_id").and_then(Value::as_str) else {
            return error_response("invalid_task_result", "Catalog result is invalid", 400);
        };
        database
            .prepare(
                "INSERT INTO discovery_runs
                    (discovery_run_id, catalog_id, generation, predecessor_sequence,
                     executor_id, generator_release_digest_hex, state,
                     started_at_ms, deadline_at_ms)
                 SELECT json_extract(s.spec_json, '$.discovery_run_id'),
                        json_extract(s.spec_json, '$.catalog_id'),
                        json_extract(s.spec_json, '$.catalog_generation'),
                        json_extract(s.spec_json, '$.predecessor_sequence'),
                        ?2, json_extract(s.spec_json, '$.generator_release_digest_hex'),
                        'planned', ?3, t.deadline_ms
                   FROM tasks t JOIN task_specs s USING (task_id)
                  WHERE t.task_id = ?1 AND t.task_kind = 'catalog.scan'
                    AND json_extract(s.spec_json, '$.catalog_id') = ?4
                 ON CONFLICT(discovery_run_id) DO NOTHING",
            )
            .bind(&[
                JsValue::from_str(task_id),
                JsValue::from_str(&request.executor_id),
                value_u64(now_ms)?,
                JsValue::from_str(catalog_id),
            ])?
            .run()
            .await?;
        let mut stage_report = request.report.clone();
        stage_report
            .as_object_mut()
            .map(|value| value.remove("catalog_id"));
        let headers = Headers::new();
        headers.set("content-type", "application/json")?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&serde_json::to_string(
                &stage_report,
            )?)));
        let mut stage_request =
            Request::new_with_init("https://control.internal/catalog-stage", &init)?;
        let staged =
            crate::catalog_stage::stage(&mut stage_request, database, catalog_id, now_ms).await?;
        if staged.status_code() == 201 {
            database
                .prepare(
                    "UPDATE tasks SET state = 'verified', updated_at_ms = ?2
                      WHERE task_id = ?1 AND state = 'output_uploaded'",
                )
                .bind(&[JsValue::from_str(task_id), value_u64(now_ms)?])?
                .run()
                .await?;
        } else {
            worker::console_error!(
                "catalog result staging deferred task_id={} status={}",
                task_id,
                staged.status_code()
            );
        }
    }
    let should_replenish = matches!(&acceptance, TaskResultAcceptance::Accepted { .. })
        && database
            .prepare(
                "SELECT 1 AS is_raw_transfer FROM tasks
              WHERE task_id = ?1 AND task_kind = 'catalog.raw_transfer'
                AND state IN ('output_uploaded', 'failed')",
            )
            .bind(&[JsValue::from_str(task_id)])?
            .first::<u8>(Some("is_raw_transfer"))
            .await?
            .is_some();
    if should_replenish {
        if let Err(error) = catalog_raw_transfer_task_compiler::compile_next(database, now_ms).await
        {
            worker::console_error!("catalog raw transfer callback compilation failed: {error}");
        }
        if let Err(error) = catalog_raw_transfer_admission::reconcile(database, now_ms).await {
            worker::console_error!("catalog raw transfer callback admission failed: {error}");
        }
    }
    let stage_state = if stage_task
        && matches!(
            &acceptance,
            TaskResultAcceptance::Accepted { .. } | TaskResultAcceptance::AlreadyAccepted { .. }
        ) {
        database
            .prepare("SELECT state FROM tasks WHERE task_id=?1 AND task_kind='v2.stage'")
            .bind(&[JsValue::from_str(task_id)])?
            .first::<String>(Some("state"))
            .await?
    } else {
        None
    };
    match acceptance {
        TaskResultAcceptance::Accepted {
            report_sha256_hex,
            task_state,
        } => json_response(
            &json!({
                "task_id":task_id,
                "attempt":request.attempt,
                "state":stage_state.as_deref().unwrap_or(task_state),
                "report_sha256_hex":report_sha256_hex,
                "disposition":"accepted"
            }),
            201,
        ),
        TaskResultAcceptance::AlreadyAccepted {
            report_sha256_hex,
            task_state,
        } => json_response(
            &json!({
                "task_id":task_id,
                "attempt":request.attempt,
                "state":stage_state.as_deref().unwrap_or(&task_state),
                "report_sha256_hex":report_sha256_hex,
                "disposition":"already_accepted"
            }),
            200,
        ),
        TaskResultAcceptance::FencedSuperseded {
            fenced_reason,
            report_sha256_hex,
            audit_recorded,
            audit_disposition,
            stored_report_sha256_hex,
        } => fenced_superseded_response(
            fenced_reason,
            &report_sha256_hex,
            audit_recorded,
            audit_disposition,
            &stored_report_sha256_hex,
        ),
        TaskResultAcceptance::Rejected => error_response(
            "task_result_rejected",
            "Task result gates are not satisfied",
            409,
        ),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "credential gates for both finite task kinds remain explicit and fail closed"
)]
async fn handle_credentials(
    env: &Env,
    database: &D1Database,
    task_id: &str,
    executor_id: String,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(body) = serde_json::from_str::<CredentialsBody>(body) else {
        return invalid_credentials_request();
    };
    if body.attempt == 0 || !valid_lower_sha256(&body.lease_token) {
        return invalid_credentials_request();
    }
    let token_hash = hex::encode(sha2::Sha256::digest(body.lease_token.as_bytes()));
    let row = database
        .prepare(
            "SELECT task.task_kind, task.lease_expires_at_ms, task.deadline_ms, spec.spec_json
               FROM tasks task
               JOIN task_specs spec USING (task_id)
              WHERE task.task_id = ?1
                AND task.task_kind IN ('catalog.raw_transfer', 'catalog.scan')
                AND spec.spec_kind = task.task_kind
                AND task.state IN ('leased', 'running')
                AND task.attempt_count = ?2
                AND task.selected_executor_id = ?3
                AND task.selected_executor_generation = ?4
                AND task.lease_token_hash_hex = ?5
                AND task.lease_expires_at_ms > ?6
                AND task.deadline_ms > ?6",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(body.attempt)?,
            JsValue::from_str(&executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(&token_hash),
            value_u64(now_ms)?,
        ])?
        .first::<CredentialLeaseRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "task_credentials_rejected",
            "Task credential gates are not satisfied",
            409,
        );
    };
    let Ok(spec) = serde_json::from_str::<Value>(&row.spec_json) else {
        return error_response(
            "task_credentials_unavailable",
            "Task credentials are unavailable",
            503,
        );
    };
    if row.task_kind == "catalog.scan" {
        let Some(bucket) = spec
            .get("storage_bucket")
            .and_then(Value::as_str)
            .filter(|bucket| valid_storage_identity(bucket, 128))
        else {
            return error_response(
                "task_credentials_unavailable",
                "Task credentials are unavailable",
                503,
            );
        };
        let Some(expires_at_ms) = credential_expires_at_ms(now_ms, row.deadline_ms) else {
            return error_response(
                "task_credentials_unavailable",
                "Task credentials are unavailable",
                503,
            );
        };
        let Some(issuer) = CredentialIssuer::catalog_from_env(env) else {
            return error_response(
                "task_credentials_unavailable",
                "Task credentials are unavailable",
                503,
            );
        };
        let Ok(credentials) = issuer.mint_catalog_write(bucket, now_ms, expires_at_ms) else {
            return error_response(
                "task_credentials_unavailable",
                "Task credentials are unavailable",
                503,
            );
        };
        return json_response(
            &json!({
                "task_id": task_id,
                "attempt": body.attempt,
                "lease_expires_at_ms": row.lease_expires_at_ms,
                "bucket": bucket,
                "r2_credentials": credentials
            }),
            200,
        );
    }
    let Some((manifest_bucket, destination_bucket, manifest_key, manifest_bytes, manifest_sha256)) =
        credential_scope(&spec)
    else {
        return error_response(
            "task_credentials_unavailable",
            "Task credentials are unavailable",
            503,
        );
    };
    let manifest = match read_inline_manifest(
        env,
        manifest_bucket,
        manifest_key,
        manifest_bytes,
        manifest_sha256,
    )
    .await?
    {
        InlineManifest::Available(manifest) => manifest,
        InlineManifest::Missing => {
            return error_response(
                "task_manifest_unavailable",
                "Task manifest is unavailable",
                503,
            );
        }
        InlineManifest::Disagrees => {
            return error_response(
                "task_manifest_disagrees",
                "Task manifest disagrees with the exact lease",
                409,
            );
        }
    };
    raw_transfer_credentials_response(
        env,
        &CredentialResponseContext {
            task_id,
            attempt: body.attempt,
            manifest_bucket,
            destination_bucket,
            lease_expires_at_ms: row.lease_expires_at_ms,
            task_deadline_ms: row.deadline_ms,
            now_ms,
        },
        &manifest,
    )
}

fn invalid_credentials_request() -> Result<Response> {
    error_response(
        "invalid_task_credentials_request",
        "Task credentials request is invalid",
        400,
    )
}

fn credential_scope(spec: &Value) -> Option<(&str, &str, &str, u64, &str)> {
    let manifest = spec
        .get("manifest_bucket")
        .and_then(Value::as_str)
        .filter(|bucket| valid_storage_identity(bucket, 128))?;
    let destination = spec
        .get("destination_bucket")
        .and_then(Value::as_str)
        .filter(|bucket| valid_storage_identity(bucket, 128))?;
    let key = spec
        .get("manifest_object_key")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty() && key.len() <= 1_024 && !key.contains(".."))?;
    let bytes = spec
        .get("manifest_bytes")
        .and_then(Value::as_u64)
        .filter(|bytes| *bytes > 0 && *bytes <= MAXIMUM_INLINE_MANIFEST_BYTES)?;
    let sha256 = spec
        .get("manifest_sha256_hex")
        .and_then(Value::as_str)
        .filter(|digest| valid_lower_sha256(digest))?;
    Some((manifest, destination, key, bytes, sha256))
}

async fn read_inline_manifest(
    env: &Env,
    bucket_name: &str,
    object_key: &str,
    expected_bytes: u64,
    expected_sha256: &str,
) -> Result<InlineManifest> {
    let bucket = crate::catalog_artifact_proxy::regional_bucket(env, bucket_name)?;
    let Some(object) = bucket.get(object_key).execute().await? else {
        return Ok(InlineManifest::Missing);
    };
    if object.size() != expected_bytes || object.size() > MAXIMUM_INLINE_MANIFEST_BYTES {
        return Ok(InlineManifest::Disagrees);
    }
    let Some(body) = object.body() else {
        return Ok(InlineManifest::Missing);
    };
    let bytes = body.bytes().await?;
    if u64::try_from(bytes.len()).ok() != Some(expected_bytes)
        || hex::encode(sha2::Sha256::digest(&bytes)) != expected_sha256
    {
        return Ok(InlineManifest::Disagrees);
    }
    Ok(InlineManifest::Available(bytes))
}

fn raw_transfer_credentials_response(
    env: &Env,
    context: &CredentialResponseContext<'_>,
    manifest: &[u8],
) -> Result<Response> {
    let Some(issuer) = CredentialIssuer::catalog_from_env(env) else {
        return error_response(
            "task_credentials_unavailable",
            "Task credentials are unavailable",
            503,
        );
    };
    let Some(credential_expires_at_ms) =
        credential_expires_at_ms(context.now_ms, context.task_deadline_ms)
    else {
        return error_response(
            "task_credentials_unavailable",
            "Task credentials are unavailable",
            503,
        );
    };
    let (Ok(manifest_credentials), Ok(destination_credentials)) = (
        issuer.mint_catalog_read(
            context.manifest_bucket,
            context.now_ms,
            credential_expires_at_ms,
        ),
        issuer.mint_raw_write(
            context.destination_bucket,
            context.now_ms,
            credential_expires_at_ms,
        ),
    ) else {
        return error_response(
            "task_credentials_unavailable",
            "Task credentials are unavailable",
            503,
        );
    };
    json_response(
        &json!({
            "task_id": context.task_id,
            "attempt": context.attempt,
            "manifest_bucket": context.manifest_bucket,
            "destination_bucket": context.destination_bucket,
            "lease_expires_at_ms": context.lease_expires_at_ms,
            "manifest_base64": general_purpose::STANDARD.encode(manifest),
            "manifest_r2_credentials": manifest_credentials,
            "destination_r2_credentials": destination_credentials
        }),
        200,
    )
}

#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "materialization object keys are canonical protocol identities, not local paths"
)]
fn valid_materialization_body(body: &MaterializationBody) -> bool {
    let valid_protocol = matches!(
        (
            body.materialization_kind.as_str(),
            body.receipt_schema.as_str()
        ),
        ("segment_upload_set", "carrack-segment-materialization/v1")
            | (
                "direct_mirror_ledger",
                "carrack-direct-mirror-materialization/v1"
            )
            | (
                "sui_checkpoint_batch",
                "carrack-sui-batch-materialization/v1"
            )
    );
    body.attempt > 0
        && valid_protocol
        && valid_storage_identity(&body.upload_set_bucket, 128)
        && valid_storage_identity(&body.upload_set_object_key, 1024)
        && (body.materialization_kind != "segment_upload_set"
            || body.upload_set_object_key.ends_with(".upload-set.json"))
        && (body.materialization_kind != "sui_checkpoint_batch"
            || body.upload_set_object_key.ends_with(".json"))
        && body.upload_set_bytes > 0
        && valid_lower_sha256(&body.upload_set_sha256_hex)
        && body.segment_count > 0
        && body.materialized_bytes > 0
}

async fn handle_materialization(
    database: &D1Database,
    task_id: &str,
    executor_id: String,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(body) = serde_json::from_str::<MaterializationBody>(body) else {
        return error_response(
            "invalid_materialization_receipt",
            "Materialization receipt is invalid",
            400,
        );
    };
    if !valid_materialization_body(&body) {
        return error_response(
            "invalid_materialization_receipt",
            "Materialization receipt is invalid",
            400,
        );
    }
    let request = MaterializationRequest {
        task_id: task_id.to_owned(),
        attempt: body.attempt,
        hawk_executor_id: executor_id,
        hawk_executor_generation: executor_generation,
        claim_token: body.claim_token,
        materialization_kind: body.materialization_kind,
        receipt_schema: body.receipt_schema,
        upload_set_bucket: body.upload_set_bucket,
        upload_set_object_key: body.upload_set_object_key,
        upload_set_bytes: body.upload_set_bytes,
        upload_set_sha256_hex: body.upload_set_sha256_hex,
        segment_count: body.segment_count,
        materialized_bytes: body.materialized_bytes,
        now_ms,
    };
    match accept_materialization(database, &request).await? {
        MaterializationAcceptance::Accepted { receipt_sha256_hex } => json_response(
            &json!({
                "task_id": task_id,
                "attempt": request.attempt,
                "state": "verified",
                "receipt_sha256_hex": receipt_sha256_hex,
                "disposition": "accepted"
            }),
            201,
        ),
        MaterializationAcceptance::AlreadyAccepted {
            receipt_sha256_hex,
            task_state,
        } => {
            if let Err(error) = record_materialization_receipt_replay(
                database,
                &request.hawk_executor_id,
                request.hawk_executor_generation,
                now_ms,
            )
            .await
            {
                log_credential_health_failure(&error);
            }
            json_response(
                &json!({
                    "task_id": task_id,
                    "attempt": request.attempt,
                    "state": task_state,
                    "receipt_sha256_hex": receipt_sha256_hex,
                    "disposition": "already_accepted"
                }),
                200,
            )
        }
        MaterializationAcceptance::Rejected => error_response(
            "materialization_receipt_rejected",
            "Materialization receipt gates are not satisfied",
            409,
        ),
    }
}

async fn handle_materialization_credentials(
    env: &Env,
    database: &D1Database,
    task_id: &str,
    executor_id: String,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(body) = serde_json::from_str::<MaterializationCredentialsBody>(body) else {
        return error_response(
            "invalid_materialization_credentials_request",
            "Materialization credentials request is invalid",
            400,
        );
    };
    if body.attempt == 0 || !valid_lower_sha256(&body.claim_token) {
        return error_response(
            "invalid_materialization_credentials_request",
            "Materialization credentials request is invalid",
            400,
        );
    }
    let claim = recover_materialization_credentials(
        database,
        &MaterializationCredentialRequest {
            task_id: task_id.to_owned(),
            attempt: body.attempt,
            hawk_executor_id: executor_id.clone(),
            hawk_executor_generation: executor_generation,
            claim_token: body.claim_token,
            now_ms,
        },
    )
    .await?;
    let Some(claim) = claim else {
        record_credential_rejection(
            database,
            &executor_id,
            executor_generation,
            "claim_gates_rejected",
            now_ms,
        )
        .await;
        return error_response(
            "materialization_credentials_rejected",
            "Materialization credential gates are not satisfied",
            409,
        );
    };
    let Some(credential_issuer) =
        CredentialIssuer::materialization_profile_from_env(env, &claim.credential_profile)
    else {
        record_credential_rejection(
            database,
            &executor_id,
            executor_generation,
            "issuer_unavailable",
            now_ms,
        )
        .await;
        return error_response(
            "materialization_credentials_unavailable",
            "Materialization credentials are unavailable",
            503,
        );
    };
    let Ok(credentials) =
        credential_issuer.mint(&claim.upload_set_bucket, now_ms, claim.claim_expires_at_ms)
    else {
        record_credential_rejection(
            database,
            &executor_id,
            executor_generation,
            "issuer_unavailable",
            now_ms,
        )
        .await;
        return error_response(
            "materialization_credentials_unavailable",
            "Materialization credentials are unavailable",
            503,
        );
    };
    record_credential_issuance(database, &executor_id, executor_generation, now_ms).await;
    json_response(
        &json!({
            "task_id": claim.task_id,
            "attempt": claim.attempt,
            "materialization_kind": claim.materialization_kind,
            "claim_token": claim.claim_token,
            "claim_expires_at_ms": claim.claim_expires_at_ms,
            "upload_set_bucket": claim.upload_set_bucket,
            "upload_set_object_key": claim.upload_set_object_key,
            "upload_set_bytes": claim.upload_set_bytes,
            "upload_set_sha256_hex": claim.upload_set_sha256_hex,
            "segment_count": claim.segment_count,
            "materialized_bytes": claim.materialized_bytes,
            "r2_credentials": credentials,
        }),
        200,
    )
}

async fn record_credential_rejection(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    code: &str,
    now_ms: u64,
) {
    if let Err(error) = record_materialization_credential_rejected(
        database,
        executor_id,
        executor_generation,
        code,
        now_ms,
    )
    .await
    {
        log_credential_health_failure(&error);
    }
}

async fn record_credential_issuance(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    now_ms: u64,
) {
    if let Err(error) =
        record_materialization_credential_issued(database, executor_id, executor_generation, now_ms)
            .await
    {
        log_credential_health_failure(&error);
    }
}

/// Authenticate Hawk and claim one exact pending materialization.
///
/// # Errors
///
/// Returns a Worker error for authentication, D1, randomness, or response
/// serialization failures.
#[expect(
    clippy::too_many_lines,
    reason = "authentication, exact claim, credential minting, and response stay visibly coupled"
)]
pub async fn handle_materialization_claim(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    path_executor_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let auth = verify_executor_request(request, database, now_ms).await?;
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return error_response(
            "executor_unauthorized",
            "Executor request authentication failed",
            401,
        );
    };
    if auth.executor_id != path_executor_id {
        return error_response(
            "executor_unauthorized",
            "Executor request authentication failed",
            401,
        );
    }
    let Ok(body) = serde_json::from_str::<MaterializationClaimBody>(&auth.body) else {
        return error_response(
            "invalid_materialization_claim",
            "Materialization claim is invalid",
            400,
        );
    };
    if !(60_000..=6 * 60 * 60 * 1_000).contains(&body.claim_duration_ms) {
        return error_response(
            "invalid_materialization_claim",
            "Materialization claim is invalid",
            400,
        );
    }
    let claim = claim_materialization(
        database,
        &MaterializationClaimRequest {
            hawk_executor_id: auth.executor_id.clone(),
            hawk_executor_generation: auth.executor_generation,
            claim_duration_ms: body.claim_duration_ms,
            now_ms,
        },
    )
    .await?;
    match claim {
        Some(claim) => {
            let Some(credential_issuer) =
                CredentialIssuer::materialization_profile_from_env(env, &claim.credential_profile)
            else {
                return error_response(
                    "materialization_credentials_unavailable",
                    "Materialization credentials are unavailable",
                    503,
                );
            };
            let Ok(credentials) =
                credential_issuer.mint(&claim.upload_set_bucket, now_ms, claim.claim_expires_at_ms)
            else {
                if let Err(error) = record_materialization_credential_rejected(
                    database,
                    &auth.executor_id,
                    auth.executor_generation,
                    "issuer_unavailable",
                    now_ms,
                )
                .await
                {
                    log_credential_health_failure(&error);
                }
                return error_response(
                    "materialization_credentials_unavailable",
                    "Materialization credentials are unavailable",
                    503,
                );
            };
            if let Err(error) = record_materialization_credential_issued(
                database,
                &auth.executor_id,
                auth.executor_generation,
                now_ms,
            )
            .await
            {
                log_credential_health_failure(&error);
            }
            json_response(
                &json!({
                    "task_id": claim.task_id,
                    "attempt": claim.attempt,
                    "materialization_kind": claim.materialization_kind,
                    "claim_token": claim.claim_token,
                    "claim_expires_at_ms": claim.claim_expires_at_ms,
                    "upload_set_bucket": claim.upload_set_bucket,
                    "upload_set_object_key": claim.upload_set_object_key,
                    "upload_set_bytes": claim.upload_set_bytes,
                    "upload_set_sha256_hex": claim.upload_set_sha256_hex,
                    "segment_count": claim.segment_count,
                    "materialized_bytes": claim.materialized_bytes,
                    "r2_credentials": credentials,
                }),
                201,
            )
        }
        None => json_response(&json!({"disposition":"no_work"}), 200),
    }
}

const CLAIM_CANDIDATES_FILTERED_SQL: &str = "SELECT t.task_id
   FROM tasks t
   JOIN placement_plans p
     ON p.task_id = t.task_id
    AND p.decision = 'selected'
    AND p.input_digest_hex = t.placement_plan_digest_hex
    AND p.selected_executor_id = t.selected_executor_id
    AND p.selected_executor_generation = t.selected_executor_generation
    AND p.expires_at_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
   JOIN executors e
     ON e.executor_id = p.selected_executor_id
    AND e.generation = p.selected_executor_generation
    AND e.status = 'ready'
   LEFT JOIN allowance_reservations r
     ON r.reservation_id = p.allowance_reservation_id
   LEFT JOIN lightsail_allowance_pools a
     ON a.allowance_pool_id = r.allowance_pool_id
  WHERE t.selected_executor_id = ?1
    AND t.selected_executor_generation = ?2
    AND t.state IN ('pending', 'retry_wait')
    AND t.task_kind != 'v2.stage'
    AND t.task_kind NOT GLOB 'v2.shadow.*'
    AND t.task_kind IN (SELECT value FROM json_each(?4))
    AND t.not_before_ms <= MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND t.deadline_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND (
        (p.allowance_requirement = 'none'
         AND p.allowance_reservation_id IS NULL
         AND (t.task_kind != 'backup.repair'
              OR (e.kind != 'lightsail'
                  AND e.provider NOT IN ('lightsail', 'aws-lightsail'))))
        OR (
            p.allowance_requirement = 'lightsail_transfer'
            AND r.state = 'active'
            AND a.state = 'open'
            AND a.billing_month = strftime(
                '%Y-%m',
                MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                'unixepoch'
            )
            AND NOT EXISTS (
                SELECT 1 FROM lightsail_network_observations overage
                 WHERE overage.allowance_pool_id = a.allowance_pool_id
                   AND COALESCE(overage.billed_overage_microusd, 0) > 0
            )
            AND (
                t.task_kind != 'backup.repair'
                OR t.attempt_count = 0
                OR (
                    EXISTS (
                        SELECT 1 FROM task_attempts prev_a
                         WHERE prev_a.task_id = t.task_id
                           AND prev_a.attempt = t.attempt_count
                           AND prev_a.finished_at_ms IS NOT NULL
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM task_attempts prev_a
                         WHERE prev_a.task_id = t.task_id
                           AND (
                               prev_a.finished_at_ms IS NULL
                               OR r.reserved_at_ms <= MAX(COALESCE(prev_a.max_granted_lease_expires_at_ms, prev_a.lease_expires_at_ms), prev_a.lease_expires_at_ms, prev_a.finished_at_ms)
                           )
                    )
                )
            )
        )
    )
    AND NOT EXISTS (
        SELECT 1 FROM task_dependencies d
        JOIN tasks prerequisite ON prerequisite.task_id = d.depends_on_task_id
       WHERE d.task_id = t.task_id
         AND ((d.required_state = 'verified'
               AND prerequisite.state NOT IN ('verified', 'committed'))
           OR (d.required_state = 'committed'
               AND prerequisite.state != 'committed'))
    )
    AND (
        t.task_kind NOT IN ('hawk.backup.canary', 'hawk.backup.publish')
        OR EXISTS (
            SELECT 1 FROM backup_task_execution_authority_facts authority
             WHERE authority.task_id = t.task_id
               AND authority.credential_authorization_state = 'healthy'
               AND authority.credential_observed_at_ms <= ?3
               AND authority.credential_observed_at_ms >=
                   ?3 - authority.credential_max_age_ms
               AND (authority.credential_refresh_expires_at_ms IS NULL
                    OR authority.credential_refresh_expires_at_ms > ?3)
        )
    )
    AND (
        t.task_kind != 'backup.repair'
        OR (
            EXISTS (
                SELECT 1
                  FROM v2_backup_repair_tasks br
                  JOIN archive_generations_v2 g
                    ON g.dataset_id = br.dataset_id
                   AND g.generation_seq = br.generation_seq
                  JOIN replica_proofs_v2 rp
                    ON rp.dataset_id = g.dataset_id
                   AND rp.generation_seq = g.generation_seq
                   AND rp.sink_id = br.source_sink_id
                  JOIN v2_archive_sink_inventory src_s
                    ON src_s.sink_id = rp.sink_id
                   AND src_s.account_id = rp.account_id
                   AND src_s.endpoint_generation = rp.endpoint_generation
                   AND src_s.status = 'active'
                 WHERE br.task_id = t.task_id
                   AND g.state = 'committed'
                   AND g.generation_kind != 'discard_only'
                   AND rp.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
                   AND rp.namespace_root_sha256 = g.namespace_root_sha256
                   AND rp.logical_membership_root_sha256 = g.logical_membership_root_sha256
            )
            AND EXISTS (
                SELECT 1 FROM executor_work_kinds wk
                 WHERE wk.executor_id = ?1
                   AND wk.work_kind = 'backup.repair'
                   AND wk.minimum_schema <= t.task_schema
                   AND wk.maximum_schema >= t.task_schema
            )
            AND NOT EXISTS (
                SELECT 1
                  FROM v2_backup_repair_tasks br
                  JOIN v2_archive_sink_inventory s
                    ON s.sink_id = br.target_sink_id OR s.sink_id = br.source_sink_id
                 WHERE br.task_id = t.task_id
                   AND (
                       s.status != 'active'
                       OR s.observed_at_ms + s.observation_ttl_ms <= MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                       OR s.circuit_state IN ('tripped_open', 'quarantined')
                       OR (
                           s.circuit_state = 'half_open'
                           AND EXISTS (
                               SELECT 1
                                 FROM v2_backup_repair_tasks other_br
                                 JOIN tasks other_t ON other_t.task_id = other_br.task_id
                                WHERE other_t.task_id != t.task_id
                                  AND other_t.task_kind = 'backup.repair'
                                  AND other_t.state IN ('leased', 'running')
                                  AND (other_br.target_sink_id = s.sink_id OR other_br.source_sink_id = s.sink_id)
                           )
                       )
                       OR EXISTS (
                           SELECT 1 FROM v2_extended_holds h
                            WHERE h.scope_kind = 'sink'
                              AND h.scope_id = s.sink_id
                              AND h.released_at_ms IS NULL
                              AND (h.expires_at_ms IS NULL
                                   OR h.expires_at_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                       )
                       OR EXISTS (
                           SELECT 1 FROM credential_health ch
                            WHERE ch.sink_id = s.sink_id
                              AND ch.auth_state IN ('reauthorization_required', 'rotation_outcome_unknown')
                       )
                       OR NOT EXISTS (
                           SELECT 1 FROM credential_health ch
                            WHERE ch.sink_id = s.sink_id
                              AND ch.account_id = s.account_id
                              AND ch.endpoint_generation = s.endpoint_generation
                              AND ch.auth_state = 'healthy'
                              AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                              AND ch.observer_seen_at_ms + ch.probe_max_age_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                              AND (ch.refresh_expires_at_ms IS NULL
                                   OR ch.refresh_expires_at_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                              AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
                       )
                   )
            )
        )
    )
  ORDER BY t.not_before_ms, t.task_id
  LIMIT 8";

const CLAIM_CANDIDATES_DEFAULT_SQL: &str = "SELECT t.task_id
   FROM tasks t
   JOIN placement_plans p
     ON p.task_id = t.task_id
    AND p.decision = 'selected'
    AND p.input_digest_hex = t.placement_plan_digest_hex
    AND p.selected_executor_id = t.selected_executor_id
    AND p.selected_executor_generation = t.selected_executor_generation
    AND p.expires_at_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
   JOIN executors e
     ON e.executor_id = p.selected_executor_id
    AND e.generation = p.selected_executor_generation
    AND e.status = 'ready'
   LEFT JOIN allowance_reservations r
     ON r.reservation_id = p.allowance_reservation_id
   LEFT JOIN lightsail_allowance_pools a
     ON a.allowance_pool_id = r.allowance_pool_id
  WHERE t.selected_executor_id = ?1
    AND t.selected_executor_generation = ?2
    AND t.state IN ('pending', 'retry_wait')
    AND t.task_kind NOT IN ('backup.repair','v2.stage')
    AND t.task_kind NOT GLOB 'v2.shadow.*'
    AND t.not_before_ms <= MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND t.deadline_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND (
        (p.allowance_requirement = 'none'
         AND p.allowance_reservation_id IS NULL)
        OR (
            p.allowance_requirement = 'lightsail_transfer'
            AND r.state = 'active'
            AND a.state = 'open'
            AND a.billing_month = strftime(
                '%Y-%m',
                MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                'unixepoch'
            )
            AND NOT EXISTS (
                SELECT 1 FROM lightsail_network_observations overage
                 WHERE overage.allowance_pool_id = a.allowance_pool_id
                   AND COALESCE(overage.billed_overage_microusd, 0) > 0
            )
        )
    )
    AND NOT EXISTS (
        SELECT 1 FROM task_dependencies d
        JOIN tasks prerequisite ON prerequisite.task_id = d.depends_on_task_id
       WHERE d.task_id = t.task_id
         AND ((d.required_state = 'verified'
               AND prerequisite.state NOT IN ('verified', 'committed'))
           OR (d.required_state = 'committed'
               AND prerequisite.state != 'committed'))
    )
    AND (
        t.task_kind NOT IN ('hawk.backup.canary', 'hawk.backup.publish')
        OR EXISTS (
            SELECT 1 FROM backup_task_execution_authority_facts authority
             WHERE authority.task_id = t.task_id
               AND authority.credential_authorization_state = 'healthy'
               AND authority.credential_observed_at_ms <= ?3
               AND authority.credential_observed_at_ms >=
                   ?3 - authority.credential_max_age_ms
               AND (authority.credential_refresh_expires_at_ms IS NULL
                    OR authority.credential_refresh_expires_at_ms > ?3)
        )
    )
  ORDER BY t.not_before_ms, t.task_id
  LIMIT 8";

/// Authenticate an executor and atomically claim its oldest eligible finite task.
///
/// # Errors
///
/// Returns a Worker error for authentication, D1, randomness, or response
/// serialization failures.
pub async fn handle_claim(
    request: &mut Request,
    database: &D1Database,
    path_executor_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let auth = verify_executor_request(request, database, now_ms).await?;
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return error_response(
            "executor_unauthorized",
            "Executor request authentication failed",
            401,
        );
    };
    if auth.executor_id != path_executor_id {
        return error_response(
            "executor_unauthorized",
            "Executor request authentication failed",
            401,
        );
    }
    let Ok(body) = serde_json::from_str::<ClaimBody>(&auth.body) else {
        return error_response("invalid_lease_request", "Lease request is invalid", 400);
    };
    if !valid_duration(body.lease_duration_ms) {
        return error_response("invalid_lease_request", "Lease request is invalid", 400);
    }
    let candidates = if let Some(kinds) = body.accepted_task_kinds.as_ref() {
        if kinds.is_empty()
            || kinds.len() > MAX_ACCEPTED_TASK_KINDS
            || kinds.iter().any(|kind| !valid_task_kind_filter(kind))
        {
            return error_response("invalid_lease_request", "Lease request is invalid", 400);
        }
        let kinds_json = serde_json::to_string(kinds)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        database
            .prepare(CLAIM_CANDIDATES_FILTERED_SQL)
            .bind(&[
                JsValue::from_str(&auth.executor_id),
                value_u64(auth.executor_generation)?,
                value_u64(now_ms)?,
                JsValue::from_str(&kinds_json),
            ])?
            .all()
            .await?
            .results::<TaskIdRow>()?
    } else {
        // Legacy pollers without explicit task-kind capability filter MUST NOT
        // claim V2 backup.repair tasks before LIMIT 8, avoiding burned attempts
        // and starvation of ordinary backup jobs.
        database
            .prepare(CLAIM_CANDIDATES_DEFAULT_SQL)
            .bind(&[
                JsValue::from_str(&auth.executor_id),
                value_u64(auth.executor_generation)?,
                value_u64(now_ms)?,
            ])?
            .all()
            .await?
            .results::<TaskIdRow>()?
    };
    for candidate in candidates {
        let result = acquire(
            database,
            &LeaseRequest {
                task_id: candidate.task_id.clone(),
                executor_id: auth.executor_id.clone(),
                executor_generation: auth.executor_generation,
                now_ms,
                capability_max_age_ms: CAPABILITY_MAX_AGE_MS,
                lease_duration_ms: body.lease_duration_ms,
            },
        )
        .await?;
        if let LeaseAcquisition::Acquired(lease) = result {
            return leased_response(database, &candidate.task_id, lease).await;
        }
    }
    json_response(&json!({"disposition":"no_work"}), 200)
}

async fn shadow_lease_response(
    env: &Env,
    db: &D1Database,
    spec: &crate::cf_v2_orchestrator::WorkSpec,
    lease: &crate::task_lease_repository::AcquiredLease,
) -> Result<Response> {
    match crate::cf_v2_orchestrator::delivery(env, db, spec, lease).await {
        Ok(doc) => json_response_with_server_time(&doc, 201, lease.server_now_ms),
        Err(_) => error_response(
            "shadow_delivery_pending",
            "Exact leased shadow work delivery unavailable; reconcile its lease",
            503,
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowNext {
    lease_duration_ms: u64,
    /// Executors may decline additional body work while one selected
    /// body operation is in flight. This never selects arbitrary tasks.
    #[serde(default = "allow_body_work_default")]
    allow_body_work: bool,
}
const fn allow_body_work_default() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ShadowNextRequest {
    Next(ShadowNext),
    AnchorPage(crate::cf_v2_orchestrator::AnchorPageRequest),
}

/// Dedicated executor-signed finite selected-work lane. No arbitrary
/// dataset, reservation, grant, or source selection appears in this request.
/// The sole metadata page action is bound to a selected live anchor lease.
#[allow(dead_code, reason = "P2-11 attaches the dedicated signed route")]
pub(crate) async fn handle_shadow_work_next(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    path_executor_id: &str,
    now_ms: u64,
) -> Result<Response> {
    if request.method() != worker::Method::Post {
        return error_response("method_not_allowed", "Selected work requires POST", 405);
    }
    let ExecutorAuthResult::Authenticated(auth) =
        verify_executor_request(request, db, now_ms).await?
    else {
        return error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        );
    };
    if auth.executor_id != path_executor_id {
        return error_response("executor_unauthorized", "Executor identity mismatch", 401);
    }
    let Ok(body) = serde_json::from_str::<ShadowNextRequest>(&auth.body) else {
        return error_response(
            "invalid_shadow_work_request",
            "Invalid finite selected-work request",
            400,
        );
    };
    match body {
        ShadowNextRequest::AnchorPage(page) => {
            if !valid_lower_sha256(&page.lease_token)
                || !valid_lower_sha256(&page.side_spec_sha256_hex)
                || page.attempt == 0
            {
                return error_response(
                    "invalid_shadow_work_request",
                    "Invalid selected-work page binding",
                    400,
                );
            }
            match crate::cf_v2_orchestrator::anchor_page(
                db,
                &auth.executor_id,
                auth.executor_generation,
                &page,
                now_ms,
                crate::cf_v2_phase1_common::shadow::repair_enabled(env),
            )
            .await
            {
                Ok(value) => json_response(&value, 200),
                Err(_) => error_response(
                    "shadow_page_rejected",
                    "Exact live selected export lease required",
                    409,
                ),
            }
        }
        ShadowNextRequest::Next(body) => {
            if !valid_duration(body.lease_duration_ms) {
                return error_response("invalid_lease_request", "Invalid lease duration", 400);
            }
            let enabled = crate::cf_v2_phase1_common::shadow::admission_enabled(env);
            let specs = crate::cf_v2_orchestrator::selected_work(
                db,
                &auth.executor_id,
                auth.executor_generation,
                enabled,
                body.allow_body_work,
                now_ms,
                crate::cf_v2_phase1_common::shadow::repair_enabled(env),
            )
            .await?;
            for spec in specs {
                let result = crate::task_lease_repository::acquire_shadow(
                    db,
                    &LeaseRequest {
                        task_id: spec.task_id.clone(),
                        executor_id: auth.executor_id.clone(),
                        executor_generation: auth.executor_generation,
                        now_ms,
                        capability_max_age_ms: CAPABILITY_MAX_AGE_MS,
                        lease_duration_ms: body.lease_duration_ms,
                    },
                    &spec.side_spec_sha256_hex,
                    crate::cf_v2_phase1_common::shadow::repair_enabled(env),
                )
                .await?;
                if let LeaseAcquisition::Acquired(lease) = result {
                    return shadow_lease_response(env, db, &spec, &lease).await;
                }
            }
            json_response(&json!({"disposition":"no_work"}), 200)
        }
    }
}

async fn handle_shadow_result(
    env: &Env,
    db: &D1Database,
    task_id: &str,
    executor_id: String,
    executor_generation: u64,
    body: ResultBody,
    now_ms: u64,
) -> Result<Response> {
    use crate::task_result_repository::ShadowResultDisposition;
    let success = matches!(body.outcome, ResultOutcome::Succeeded);
    if body.attempt == 0
        || !valid_lower_sha256(&body.lease_token)
        || !valid_report_schema(&body.report_schema)
        || !body.report.is_object()
        || !report_is_secret_free(&body.report)
        || body
            .seal_input
            .as_ref()
            .is_some_and(|v| !success || !v.is_object() || !report_is_secret_free(v))
        || !body
            .frozen_plan_digest_hex
            .as_deref()
            .is_some_and(valid_lower_sha256)
        || (if success {
            !body
                .receipt_digest_hex
                .as_deref()
                .is_some_and(valid_lower_sha256)
        } else {
            body.receipt_digest_hex.is_some()
        })
    {
        return error_response("invalid_task_result", "Invalid finite shadow result", 400);
    }
    let Some(spec) = crate::cf_v2_orchestrator::work_spec(db, task_id).await? else {
        return error_response(
            "task_result_rejected",
            "Missing exact selected side spec",
            409,
        );
    };
    let request = TaskResultRequest {
        task_id: task_id.into(),
        attempt: body.attempt,
        executor_id,
        executor_generation,
        lease_token: body.lease_token,
        frozen_plan_digest_hex: body.frozen_plan_digest_hex,
        outcome: if success {
            TaskResultOutcome::Succeeded
        } else {
            TaskResultOutcome::Failed
        },
        receipt_digest_hex: body.receipt_digest_hex,
        report_schema: body.report_schema,
        report: body.report,
        now_ms,
    };
    let (valid, stage) = crate::cf_v2_orchestrator::validate_result(
        env,
        db,
        &spec,
        &request,
        body.seal_input.as_ref(),
    )
    .await?;
    let disposition = crate::task_result_repository::accept_shadow(
        db,
        &request,
        stage.as_ref(),
        body.seal_input.as_ref(),
        valid,
        crate::cf_v2_phase1_common::shadow::repair_enabled(env),
    )
    .await?;
    match disposition {
        ShadowResultDisposition::Accepted | ShadowResultDisposition::AlreadyAccepted => {
            // Control alone applies domain authority; the immutable finite
            // result survives a crash or an unavailable domain mutation.
            let applied =
                crate::cf_v2_orchestrator::apply_task_result(env, db, task_id, request.attempt)
                    .await
                    .is_ok();
            json_response(
                &json!({"task_id":task_id,"attempt":request.attempt,"disposition":disposition,
                "state":"committed","domain_pending":!applied}),
                if disposition == ShadowResultDisposition::Accepted {
                    201
                } else {
                    200
                },
            )
        }
        ShadowResultDisposition::ReconciliationOnly => json_response(
            &json!({"task_id":task_id,"attempt":request.attempt,"disposition":disposition}),
            409,
        ),
        ShadowResultDisposition::Rejected => error_response(
            "task_result_rejected",
            "Exact shadow result or replay disagreed",
            409,
        ),
    }
}

async fn dispatch_authenticated_action(
    env: &Env,
    database: &D1Database,
    task_id: &str,
    action: ExecutorTaskAction,
    now_ms: u64,
    auth: &AuthenticatedExecutorRequest,
) -> Result<Response> {
    match action {
        ExecutorTaskAction::Lease => {
            handle_acquire(
                env,
                database,
                task_id,
                auth.executor_id.clone(),
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::Renew => {
            handle_renew(
                env,
                database,
                task_id,
                auth.executor_id.clone(),
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::Result => {
            handle_result(
                env,
                database,
                task_id,
                auth.executor_id.clone(),
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::Credentials => {
            handle_credentials(
                env,
                database,
                task_id,
                auth.executor_id.clone(),
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::MaterializationCredentials => {
            handle_materialization_credentials(
                env,
                database,
                task_id,
                auth.executor_id.clone(),
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::Materialization => {
            handle_materialization(
                database,
                task_id,
                auth.executor_id.clone(),
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::BackupContentReceiptPage
        | ExecutorTaskAction::BackupReplicaIndexPage
        | ExecutorTaskAction::BackupReplicaIndexReceiptPage
        | ExecutorTaskAction::BackupReplicaRoot
        | ExecutorTaskAction::BackupVfsEvidencePage => {
            crate::backup_replica_publish::stage(
                database,
                task_id,
                &auth.executor_id,
                auth.executor_generation,
                action,
                &auth.body,
                now_ms,
            )
            .await
        }
    }
}

/// Authenticate and execute one signed task lease action.
///
/// # Errors
///
/// Returns a Workers runtime error for authentication storage, D1, or response
/// serialization failures.
pub async fn handle(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    path_executor_id: &str,
    task_id: &str,
    action: ExecutorTaskAction,
    now_ms: u64,
) -> Result<Response> {
    let shadow_result = action == ExecutorTaskAction::Result
        && database
            .prepare(
                "SELECT 1 AS shadow FROM tasks WHERE task_id=?1 AND task_kind GLOB 'v2.shadow.*'",
            )
            .bind(&[JsValue::from_str(task_id)])?
            .first::<u64>(Some("shadow"))
            .await?
            .is_some();
    let auth = if action == ExecutorTaskAction::BackupVfsEvidencePage || shadow_result {
        verify_executor_request_with_limit(
            request,
            database,
            now_ms,
            MAXIMUM_VFS_EVIDENCE_REQUEST_BYTES,
        )
        .await?
    } else {
        verify_executor_request(request, database, now_ms).await?
    };
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return error_response(
            "executor_unauthorized",
            "Executor request authentication failed",
            401,
        );
    };
    if auth.executor_id != path_executor_id {
        return error_response(
            "executor_unauthorized",
            "Executor request authentication failed",
            401,
        );
    }
    dispatch_authenticated_action(env, database, task_id, action, now_ms, &auth).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn catalog_callback_cannot_cross_the_immutable_discovery_spec() {
        let spec = serde_json::json!({"catalog_id":"catalog-a","discovery_run_id":"run-a","catalog_generation":2,"predecessor_sequence":7,
            "predecessor_state_root_hex":"a".repeat(64)});
        let report = serde_json::json!({"catalog_id":"catalog-a","discovery_run_id":"run-a","generation":2,"predecessor_sequence":7,"sequence":8,
            "predecessor_state_root_hex":"a".repeat(64)});
        assert!(super::catalog_result_matches_spec(&report, &spec));
        for field in [
            "catalog_id",
            "discovery_run_id",
            "generation",
            "predecessor_sequence",
            "sequence",
            "predecessor_state_root_hex",
        ] {
            let mut bad = report.clone();
            bad[field] = serde_json::json!("unbound");
            assert!(!super::catalog_result_matches_spec(&bad, &spec));
        }
    }

    use super::*;

    #[test]
    fn bodies_are_action_specific_and_bounded() {
        assert!(serde_json::from_str::<AcquireBody>(r#"{"lease_duration_ms":10000}"#).is_ok());
        assert!(
            serde_json::from_str::<AcquireBody>(
                r#"{"lease_duration_ms":10000,"lease_token":"secret"}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<RenewBody>(r#"{"lease_duration_ms":10000}"#).is_err());
        assert!(valid_duration(10_000));
        assert!(valid_duration(600_000));
        assert!(!valid_duration(600_001));
        assert!(!valid_duration(9_999));
        assert!(
            serde_json::from_str::<ResultBody>(
                r#"{"attempt":1,"lease_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","outcome":"succeeded","receipt_digest_hex":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","report_schema":"carrack-task-result/v1","report":{"objects":2}}"#
            )
            .is_ok()
        );
        assert!(
            serde_json::from_str::<CredentialsBody>(
                r#"{"attempt":1,"lease_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#
            )
            .is_ok()
        );
        assert!(!report_is_secret_free(
            &serde_json::json!({"nested":{"signed_url":"https://example.com"}})
        ));
        assert!(
            serde_json::from_str::<MaterializationBody>(
                r#"{"attempt":1,"claim_token":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","materialization_kind":"segment_upload_set","receipt_schema":"carrack-segment-materialization/v1","upload_set_bucket":"carrack-raw-apac","upload_set_object_key":"raw/manifests/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.upload-set.json","upload_set_bytes":1024,"upload_set_sha256_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","segment_count":2,"materialized_bytes":4096}"#
            )
            .is_ok()
        );
        assert!(
            serde_json::from_str::<MaterializationBody>(
                r#"{"attempt":1,"claim_token":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","materialization_kind":"sui_checkpoint_batch","receipt_schema":"carrack-sui-batch-materialization/v1","upload_set_bucket":"carrack-example-legacy-checkpoints","upload_set_object_key":"sui-mainnet-batches/v1/manifests/291373738-291389738.json","upload_set_bytes":1024,"upload_set_sha256_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","segment_count":16000,"materialized_bytes":4096}"#
            )
            .is_ok()
        );
        assert!(
            serde_json::from_str::<MaterializationCredentialsBody>(
                r#"{"attempt":1,"claim_token":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#
            )
            .is_ok()
        );
    }

    #[test]
    fn raw_transfer_credential_scope_is_exact_and_bounded() {
        let digest = "a".repeat(64);
        let mut spec = json!({
            "manifest_bucket":"catalog-apac",
            "destination_bucket":"raw-apac",
            "manifest_object_key":"catalogs/source/revision/manifest.jsonl",
            "manifest_bytes":231,
            "manifest_sha256_hex":digest,
        });
        assert_eq!(
            credential_scope(&spec),
            Some((
                "catalog-apac",
                "raw-apac",
                "catalogs/source/revision/manifest.jsonl",
                231,
                digest.as_str()
            ))
        );
        spec["manifest_bytes"] = json!(MAXIMUM_INLINE_MANIFEST_BYTES + 1);
        assert!(credential_scope(&spec).is_none());
        spec["manifest_bytes"] = json!(231);
        spec["manifest_object_key"] = json!("../other-object");
        assert!(credential_scope(&spec).is_none());
    }

    #[test]
    fn raw_transfer_credentials_cover_the_task_without_exceeding_r2_limit() {
        let now_ms = 1_000;
        assert_eq!(
            credential_expires_at_ms(now_ms, now_ms + 60 * 60 * 1_000),
            Some(now_ms + 60 * 60 * 1_000)
        );
        assert_eq!(
            credential_expires_at_ms(now_ms, now_ms + 7 * 60 * 60 * 1_000),
            Some(now_ms + MAX_R2_CREDENTIAL_LIFETIME_MS)
        );
        assert_eq!(credential_expires_at_ms(now_ms, now_ms), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers closed schema, receipt digest, plan field binding, unknown fields, and error schema"
    )]
    fn backup_repair_reports_enforce_closed_schema_plan_binding_and_receipt_digest() {
        let plan_digest = "11".repeat(32);
        let manifest_digest = "aa".repeat(32);
        let spec = BackupRepairSpecRow {
            dataset_id: "ds-1".to_owned(),
            generation_seq: 7,
            target_sink_id: "gdrive-main".to_owned(),
            source_sink_id: "local-hdd-1".to_owned(),
            frozen_plan_digest_hex: plan_digest.clone(),
            missing_pack_count: 2,
            missing_pack_manifest_sha256: manifest_digest.clone(),
            source_bytes: 134_217_728,
        };
        let valid_report = json!({
            "schema": BACKUP_REPAIR_RESULT_SCHEMA,
            "frozen_plan_digest_hex": plan_digest,
            "dataset_id": "ds-1",
            "generation_seq": 7,
            "target_sink_id": "gdrive-main",
            "source_sink_id": "local-hdd-1",
            "repaired_pack_count": 2,
            "repaired_pack_manifest_sha256": manifest_digest,
            "repaired_bytes": 134_217_728,
        });
        let receipt = hex::encode(sha2::Sha256::digest(
            crate::sample_campaign::canonical(&valid_report).as_bytes(),
        ));
        assert!(validate_backup_repair_report(
            true,
            BACKUP_REPAIR_RESULT_SCHEMA,
            Some(&plan_digest),
            Some(&receipt),
            &valid_report,
            &spec,
        ));
        // Empty {} MUST fail!
        let empty = json!({});
        let empty_receipt = hex::encode(sha2::Sha256::digest(
            crate::sample_campaign::canonical(&empty).as_bytes(),
        ));
        assert!(!validate_backup_repair_report(
            true,
            BACKUP_REPAIR_RESULT_SCHEMA,
            Some(&plan_digest),
            Some(&empty_receipt),
            &empty,
            &spec,
        ));
        // Wrong receipt_digest_hex MUST fail!
        assert!(!validate_backup_repair_report(
            true,
            BACKUP_REPAIR_RESULT_SCHEMA,
            Some(&plan_digest),
            Some(&"cc".repeat(32)),
            &valid_report,
            &spec,
        ));
        // Wrong repaired_pack_count against matching plan MUST fail!
        let mut wrong_count = valid_report.clone();
        wrong_count["repaired_pack_count"] = json!(1);
        let wrong_count_receipt = hex::encode(sha2::Sha256::digest(
            crate::sample_campaign::canonical(&wrong_count).as_bytes(),
        ));
        assert!(!validate_backup_repair_report(
            true,
            BACKUP_REPAIR_RESULT_SCHEMA,
            Some(&plan_digest),
            Some(&wrong_count_receipt),
            &wrong_count,
            &spec,
        ));
        // Wrong repaired_bytes (e.g. 1 byte for a larger frozen plan) MUST fail
        // on matching plan while keeping stale-plan digest eligible for 409 fencing!
        let mut wrong_bytes = valid_report.clone();
        wrong_bytes["repaired_bytes"] = json!(1);
        let wrong_bytes_receipt = hex::encode(sha2::Sha256::digest(
            crate::sample_campaign::canonical(&wrong_bytes).as_bytes(),
        ));
        assert!(!validate_backup_repair_report(
            true,
            BACKUP_REPAIR_RESULT_SCHEMA,
            Some(&plan_digest),
            Some(&wrong_bytes_receipt),
            &wrong_bytes,
            &spec,
        ));
        let stale_digest = "dd".repeat(32);
        let mut stale_bytes = wrong_bytes;
        stale_bytes["frozen_plan_digest_hex"] = json!(stale_digest);
        let stale_bytes_receipt = hex::encode(sha2::Sha256::digest(
            crate::sample_campaign::canonical(&stale_bytes).as_bytes(),
        ));
        assert!(validate_backup_repair_report(
            true,
            BACKUP_REPAIR_RESULT_SCHEMA,
            Some(&stale_digest),
            Some(&stale_bytes_receipt),
            &stale_bytes,
            &spec,
        ));
        // Unknown extra field MUST fail (deny_unknown_fields)!
        let mut extra_field = valid_report;
        extra_field["unexpected"] = json!(true);
        let extra_receipt = hex::encode(sha2::Sha256::digest(
            crate::sample_campaign::canonical(&extra_field).as_bytes(),
        ));
        assert!(!validate_backup_repair_report(
            true,
            BACKUP_REPAIR_RESULT_SCHEMA,
            Some(&plan_digest),
            Some(&extra_receipt),
            &extra_field,
            &spec,
        ));
        // Valid error report passes; empty error report fails.
        let valid_err = json!({
            "schema": BACKUP_REPAIR_ERROR_SCHEMA,
            "frozen_plan_digest_hex": plan_digest,
            "error_code": "target_quota_exceeded",
            "error_message": "Remote sink rejected pack upload with 507",
        });
        assert!(validate_backup_repair_report(
            false,
            BACKUP_REPAIR_ERROR_SCHEMA,
            Some(&plan_digest),
            None,
            &valid_err,
            &spec,
        ));
        assert!(!validate_backup_repair_report(
            false,
            BACKUP_REPAIR_ERROR_SCHEMA,
            Some(&plan_digest),
            None,
            &empty,
            &spec,
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "SQLite fixture proves F11 pre-LIMIT eligibility projection across repair sinks, stale credentials, and unmet dependencies"
    )]
    fn claim_candidates_filter_tripped_and_stale_placements_before_limit_8() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE executors (
                 executor_id TEXT PRIMARY KEY,
                 generation INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 provider TEXT NOT NULL,
                 status TEXT NOT NULL
             );
             CREATE TABLE executor_work_kinds (
                 executor_id TEXT NOT NULL,
                 work_kind TEXT NOT NULL,
                 minimum_schema INTEGER NOT NULL,
                 maximum_schema INTEGER NOT NULL
             );
             CREATE TABLE tasks (
                 task_id TEXT PRIMARY KEY,
                 task_kind TEXT NOT NULL,
                 task_schema INTEGER NOT NULL DEFAULT 1,
                 state TEXT NOT NULL,
                 attempt_count INTEGER NOT NULL DEFAULT 0,
                 selected_executor_id TEXT,
                 selected_executor_generation INTEGER,
                 placement_plan_digest_hex TEXT,
                 not_before_ms INTEGER NOT NULL,
                 deadline_ms INTEGER NOT NULL
             );
             CREATE TABLE task_attempts (
                 task_id TEXT NOT NULL,
                 attempt INTEGER NOT NULL,
                 lease_expires_at_ms INTEGER NOT NULL,
                 max_granted_lease_expires_at_ms INTEGER,
                 finished_at_ms INTEGER,
                 PRIMARY KEY (task_id, attempt)
             );
             CREATE TABLE task_dependencies (
                 task_id TEXT NOT NULL,
                 depends_on_task_id TEXT NOT NULL,
                 required_state TEXT NOT NULL
             );
             CREATE TABLE backup_task_execution_authority_facts (
                 task_id TEXT PRIMARY KEY,
                 credential_authorization_state TEXT NOT NULL,
                 credential_observed_at_ms INTEGER NOT NULL,
                 credential_max_age_ms INTEGER NOT NULL,
                 credential_refresh_expires_at_ms INTEGER
             );
             CREATE TABLE placement_plans (
                 placement_plan_id TEXT PRIMARY KEY,
                 task_id TEXT NOT NULL UNIQUE,
                 decision TEXT NOT NULL,
                 input_digest_hex TEXT NOT NULL,
                 selected_executor_id TEXT,
                 selected_executor_generation INTEGER,
                 allowance_reservation_id TEXT,
                 expires_at_ms INTEGER NOT NULL,
                 allowance_requirement TEXT NOT NULL
             );
             CREATE TABLE allowance_reservations (
                 reservation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 state TEXT NOT NULL,
                 reserved_at_ms INTEGER NOT NULL DEFAULT 1
             );
             CREATE TABLE lightsail_allowance_pools (
                 allowance_pool_id TEXT PRIMARY KEY,
                 billing_month TEXT NOT NULL,
                 state TEXT NOT NULL
             );
             CREATE TABLE lightsail_network_observations (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 billed_overage_microusd INTEGER
             );
             CREATE TABLE archive_generations_v2 (
                 dataset_id TEXT NOT NULL,
                 generation_seq INTEGER NOT NULL,
                 state TEXT NOT NULL,
                 generation_kind TEXT NOT NULL,
                 reserved_checkpoint_sha256 TEXT NOT NULL,
                 namespace_root_sha256 TEXT NOT NULL,
                 logical_membership_root_sha256 TEXT NOT NULL,
                 PRIMARY KEY (dataset_id, generation_seq)
             );
             CREATE TABLE replica_proofs_v2 (
                 dataset_id TEXT NOT NULL,
                 generation_seq INTEGER NOT NULL,
                 sink_id TEXT NOT NULL,
                 account_id TEXT NOT NULL,
                 endpoint_generation TEXT NOT NULL,
                 reserved_checkpoint_sha256 TEXT NOT NULL,
                 namespace_root_sha256 TEXT NOT NULL,
                 logical_membership_root_sha256 TEXT NOT NULL
             );
             CREATE TABLE v2_backup_repair_tasks (
                 task_id TEXT PRIMARY KEY,
                 dataset_id TEXT NOT NULL DEFAULT 'ds-1',
                 generation_seq INTEGER NOT NULL DEFAULT 1,
                 target_sink_id TEXT NOT NULL,
                 source_sink_id TEXT NOT NULL
             );
             CREATE TABLE v2_archive_sink_inventory (
                 sink_id TEXT PRIMARY KEY,
                 account_id TEXT NOT NULL,
                 endpoint_generation TEXT NOT NULL,
                 transport_class TEXT NOT NULL,
                 status TEXT NOT NULL,
                 circuit_state TEXT NOT NULL,
                 observed_at_ms INTEGER NOT NULL,
                 observation_ttl_ms INTEGER NOT NULL
             );
             CREATE TABLE v2_extended_holds (
                 hold_id TEXT PRIMARY KEY,
                 scope_kind TEXT NOT NULL,
                 scope_id TEXT NOT NULL,
                 released_at_ms INTEGER,
                 expires_at_ms INTEGER
             );
             CREATE TABLE credential_health (
                 sink_id TEXT NOT NULL,
                 account_id TEXT NOT NULL,
                 endpoint_generation TEXT NOT NULL,
                 auth_state TEXT NOT NULL,
                 last_probe_ok_at_ms INTEGER NOT NULL,
                 observer_seen_at_ms INTEGER NOT NULL,
                 probe_max_age_ms INTEGER NOT NULL,
                 refresh_expires_at_ms INTEGER,
                 volume_uuid_matched INTEGER NOT NULL
             );",
        )
        .unwrap();

        let now_live: i64 = db
            .query_row(
                "SELECT CAST(unixepoch('subsec') * 1000 AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let digest = "11".repeat(32);
        db.execute(
            "INSERT INTO executors VALUES ('hawk-1', 1, 'hawk', 'local', 'ready')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO executor_work_kinds VALUES ('hawk-1', 'backup.repair', 1, 1)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO archive_generations_v2 VALUES ('ds-1', 1, 'committed', 'standard', ?1, ?1, ?1)",
            params![digest],
        )
        .unwrap();
        db.execute(
            "INSERT INTO replica_proofs_v2 VALUES ('ds-1', 1, 'sink-src', 'acc-1', 'eg-1', ?1, ?1, ?1)",
            params![digest],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_archive_sink_inventory VALUES
               ('sink-src', 'acc-1', 'eg-1', 'r2_s3', 'active', 'healthy', ?1, 3600000),
               ('sink-good', 'acc-2', 'eg-1', 'r2_s3', 'active', 'healthy', ?1, 3600000),
               ('sink-tripped', 'acc-3', 'eg-1', 'r2_s3', 'active', 'tripped_open', ?1, 3600000)",
            params![now_live],
        )
        .unwrap();
        db.execute(
            "INSERT INTO credential_health VALUES
               ('sink-src', 'acc-1', 'eg-1', 'healthy', ?1, ?1, 3600000, NULL, 1),
               ('sink-good', 'acc-2', 'eg-1', 'healthy', ?1, ?1, 3600000, NULL, 1),
               ('sink-tripped', 'acc-3', 'eg-1', 'healthy', ?1, ?1, 3600000, NULL, 1)",
            params![now_live],
        )
        .unwrap();

        // Insert 8 older ineligible repair tasks (4 tripped in retry_wait + 4 expired placements).
        for idx in 0..8_i64 {
            let tid = format!("task-old-{idx}");
            let pid = format!("plan-old-{idx}");
            let sink = if idx < 4 { "sink-tripped" } else { "sink-good" };
            let plan_exp = if idx < 4 {
                now_live + 3_600_000
            } else {
                now_live - 1_000
            };
            db.execute(
                "INSERT INTO tasks VALUES (?1, 'backup.repair', 1, 'retry_wait', 0, 'hawk-1', 1, ?2, ?3, ?4)",
                params![tid, digest, 100 + idx, now_live + 3_600_000],
            )
            .unwrap();
            db.execute(
                "INSERT INTO placement_plans VALUES (?1, ?2, 'selected', ?3, 'hawk-1', 1, NULL, ?4, 'none')",
                params![pid, tid, digest, plan_exp],
            )
            .unwrap();
            db.execute(
                "INSERT INTO v2_backup_repair_tasks VALUES (?1, 'ds-1', 1, ?2, 'sink-src')",
                params![tid, sink],
            )
            .unwrap();
        }
        // Insert a 9th newer healthy repair task behind all 8 ineligible ones.
        db.execute(
            "INSERT INTO tasks VALUES ('task-healthy-9', 'backup.repair', 1, 'pending', 0, 'hawk-1', 1, ?1, 500, ?2)",
            params![digest, now_live + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans VALUES ('plan-healthy-9', 'task-healthy-9', 'selected', ?1, 'hawk-1', 1, NULL, ?2, 'none')",
            params![digest, now_live + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_backup_repair_tasks VALUES ('task-healthy-9', 'ds-1', 1, 'sink-good', 'sink-src')",
            [],
        )
        .unwrap();

        let selected: Vec<String> = {
            let mut stmt = db.prepare(CLAIM_CANDIDATES_FILTERED_SQL).unwrap();
            stmt.query_map(
                params!["hawk-1", 1_i64, now_live, r#"["backup.repair"]"#],
                |r| r.get::<_, String>(0),
            )
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
        };
        assert_eq!(
            selected,
            vec!["task-healthy-9".to_owned()],
            "8 older tripped/stale-placement repairs must not starve a healthy repair behind them"
        );

        // F11: 8 earlier production publishes with stale credentials + 2 tasks with unmet
        // dependencies MUST NOT starve an eligible catalog task behind them in DEFAULT claim!
        db.execute(
            "INSERT INTO tasks VALUES ('prereq-incomplete', 'catalog.scan', 1, 'running', 1, 'hawk-1', 1, ?1, 1, ?2)",
            params![digest, now_live + 3_600_000],
        )
        .unwrap();
        for idx in 0..8_i64 {
            let tid = format!("pub-stale-{idx}");
            let pid = format!("plan-pub-stale-{idx}");
            db.execute(
                "INSERT INTO tasks VALUES (?1, 'hawk.backup.publish', 1, 'pending', 0, 'hawk-1', 1, ?2, ?3, ?4)",
                params![tid, digest, 10 + idx, now_live + 3_600_000],
            )
            .unwrap();
            db.execute(
                "INSERT INTO placement_plans VALUES (?1, ?2, 'selected', ?3, 'hawk-1', 1, NULL, ?4, 'none')",
                params![pid, tid, digest, now_live + 3_600_000],
            )
            .unwrap();
            // Stale credentials (observed 10 minutes ago with 60s max age).
            db.execute(
                "INSERT INTO backup_task_execution_authority_facts VALUES (?1, 'healthy', ?2, 60000, NULL)",
                params![tid, now_live - 600_000],
            )
            .unwrap();
        }
        for idx in 0..2_i64 {
            let tid = format!("dep-blocked-{idx}");
            let pid = format!("plan-dep-blocked-{idx}");
            db.execute(
                "INSERT INTO tasks VALUES (?1, 'catalog.scan', 1, 'pending', 0, 'hawk-1', 1, ?2, ?3, ?4)",
                params![tid, digest, 20 + idx, now_live + 3_600_000],
            )
            .unwrap();
            db.execute(
                "INSERT INTO placement_plans VALUES (?1, ?2, 'selected', ?3, 'hawk-1', 1, NULL, ?4, 'none')",
                params![pid, tid, digest, now_live + 3_600_000],
            )
            .unwrap();
            db.execute(
                "INSERT INTO task_dependencies VALUES (?1, 'prereq-incomplete', 'committed')",
                params![tid],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO tasks VALUES ('catalog-eligible-11', 'catalog.scan', 1, 'pending', 0, 'hawk-1', 1, ?1, 900, ?2)",
            params![digest, now_live + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans VALUES ('plan-catalog-11', 'catalog-eligible-11', 'selected', ?1, 'hawk-1', 1, NULL, ?2, 'none')",
            params![digest, now_live + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tasks VALUES ('v2-stage-explicit-only','v2.stage',1,'pending',0,'hawk-1',1,?1,1,?2)",
            params![digest,now_live+3_600_000],
        ).unwrap();
        db.execute(
            "INSERT INTO placement_plans VALUES ('plan-v2-stage','v2-stage-explicit-only','selected',?1,'hawk-1',1,NULL,?2,'none')",
            params![digest,now_live+3_600_000],
        ).unwrap();
        db.execute(
            "INSERT INTO executor_work_kinds VALUES ('hawk-1','v2.stage',1,1)",
            [],
        )
        .unwrap();
        let explicit_only_count = db
            .prepare(CLAIM_CANDIDATES_FILTERED_SQL)
            .unwrap()
            .query_map(
                params!["hawk-1", 1_i64, now_live, "[\"v2.stage\"]"],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
            .count();
        assert_eq!(
            explicit_only_count, 0,
            "v2.stage cannot be claimed by filtering"
        );
        assert_shadow_claim_exclusion(&db, &digest, now_live);
        let default_selected: Vec<String> = {
            let mut stmt = db.prepare(CLAIM_CANDIDATES_DEFAULT_SQL).unwrap();
            stmt.query_map(params!["hawk-1", 1_i64, now_live], |r| {
                r.get::<_, String>(0)
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
        };
        assert_eq!(
            default_selected,
            vec!["catalog-eligible-11".to_owned()],
            "stale-credential publishes and unmet-dependency tasks must be filtered before LIMIT 8"
        );
    }

    fn assert_shadow_claim_exclusion(db: &rusqlite::Connection, digest: &str, now: i64) {
        use rusqlite::params;

        let mut kinds = Vec::new();
        for suffix in [
            "prepare",
            "sign",
            "stage",
            "marker",
            "anchor",
            "drill",
            "scrub",
            "repair-prepare",
            "repair-stage",
            "future-kind",
        ] {
            let kind = format!("v2.shadow.{suffix}");
            db.execute(
                "INSERT INTO tasks VALUES (?1,?1,1,'pending',0,'hawk-1',1,?2,1,?3)",
                params![kind, digest, now + 3_600_000],
            )
            .unwrap();
            db.execute(
                "INSERT INTO placement_plans VALUES (?1,?1,'selected',?2,'hawk-1',1,NULL,?3,'none')",
                params![kind, digest, now + 3_600_000],
            )
            .unwrap();
            db.execute(
                "INSERT INTO executor_work_kinds VALUES ('hawk-1',?1,1,1)",
                [&kind],
            )
            .unwrap();
            kinds.push(kind);
        }
        let mut stmt = db.prepare(CLAIM_CANDIDATES_FILTERED_SQL).unwrap();
        let excluded = serde_json::to_string(&kinds).unwrap();
        assert_eq!(
            stmt.query_map(params!["hawk-1", 1_i64, now, excluded], |r| r
                .get::<_, String>(0))
                .unwrap()
                .count(),
            0,
            "Even an explicitly advertised shadow kind cannot use the legacy claim path"
        );
        kinds.extend(["catalog.scan".to_owned(), "backup.repair".to_owned()]);
        let included = serde_json::to_string(&kinds).unwrap();
        assert_eq!(
            stmt.query_map(params!["hawk-1", 1_i64, now, included], |r| r
                .get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap(),
            ["task-healthy-9", "catalog-eligible-11"],
            "Shadow tasks are excluded before LIMIT, preserving catalog and peer repair claims"
        );
    }
}
