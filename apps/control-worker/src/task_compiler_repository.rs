//! D1 persistence for deterministic relay-task compilation.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Headers, Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::{
    DeltaState, FrozenDelta, FrozenDeltaMember, RelayTaskBudget, RelayTaskSpec, compile_relay_task,
    relay_task_identity,
};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const IDEMPOTENCY_TTL_MS: u64 = 604_800_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompileRequest {
    budget: RelayTaskBudget,
    audit_reason: String,
}

#[derive(Deserialize)]
struct DeltaRow {
    delta_set_id: String,
    dataset_id: String,
    source: String,
    source_region: String,
    current_observation_id: String,
    member_set_root_hex: String,
    member_count: u64,
    source_bytes: u64,
    state: DeltaState,
}

#[derive(Deserialize)]
struct MemberRow {
    member_sequence: u64,
    source_identity: String,
    body_bytes: u64,
    transfer_identity_digest_hex: String,
    destination_identity: String,
}

#[derive(Deserialize)]
struct IdempotencyRow {
    request_sha256_hex: String,
    response_status: u16,
    response_json: String,
}

#[derive(Deserialize, Serialize)]
struct PersistedTaskRow {
    task_id: String,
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
    not_before_ms: u64,
    deadline_ms: u64,
    state: String,
    idempotency_key: String,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
struct PersistedMemberRow {
    member_sequence: u64,
    source_identity: String,
    source_bytes: u64,
    source_digest_hex: Option<String>,
    destination_identity: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn value_string(value: &str) -> JsValue {
    JsValue::from_str(value)
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

fn with_json_content_type(headers: Headers) -> Result<Headers> {
    headers.set("content-type", "application/json")?;
    Ok(headers)
}

fn replay_response(row: IdempotencyRow, request_hash: &str) -> Result<Response> {
    if row.request_sha256_hex != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        );
    }
    Ok(Response::ok(row.response_json)?
        .with_status(row.response_status)
        .with_headers(with_json_content_type(no_store_headers()?)?))
}

async fn find_idempotency(
    database: &D1Database,
    scope: &str,
    key: &str,
) -> Result<Option<IdempotencyRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[value_string(scope), value_string(key)])?
        .first::<IdempotencyRow>(None)
        .await
}

async fn load_delta(database: &D1Database, delta_set_id: &str) -> Result<Option<DeltaRow>> {
    database
        .prepare(
            "SELECT d.delta_set_id, d.dataset_id, s.name AS source,
                    ds.source_region, d.current_observation_id,
                    d.member_set_root_hex, d.member_count, d.source_bytes, d.state
               FROM delta_sets d
               JOIN datasets ds ON ds.dataset_id = d.dataset_id
               JOIN sources s ON s.source_id = ds.source_id
              WHERE d.delta_set_id = ?1",
        )
        .bind(&[value_string(delta_set_id)])?
        .first::<DeltaRow>(None)
        .await
}

async fn load_members(database: &D1Database, delta_set_id: &str) -> Result<Vec<FrozenDeltaMember>> {
    Ok(database
        .prepare(
            "SELECT member_sequence, source_identity, body_bytes,
                    transfer_identity_digest_hex, destination_identity
               FROM delta_members WHERE delta_set_id = ?1
              ORDER BY member_sequence, source_identity",
        )
        .bind(&[value_string(delta_set_id)])?
        .all()
        .await?
        .results::<MemberRow>()?
        .into_iter()
        .map(|row| FrozenDeltaMember {
            member_sequence: row.member_sequence,
            source_identity: row.source_identity,
            body_bytes: row.body_bytes,
            transfer_identity_digest_hex: row.transfer_identity_digest_hex,
            destination_identity: row.destination_identity,
        })
        .collect())
}

fn task_response(spec: &RelayTaskSpec) -> Value {
    json!({
        "task": {
            "task_id": spec.task_id,
            "task_kind": spec.task_kind,
            "task_schema": spec.task_schema,
            "source": spec.source,
            "dataset": spec.dataset,
            "source_region": spec.source_region,
            "observation_id": spec.observation_id,
            "member_set_root_hex": spec.member_set_root_hex,
            "member_count": spec.member_count,
            "source_bytes": spec.source_bytes,
            "destination_bytes_limit": spec.destination_bytes_limit,
            "network_bytes_limit": spec.network_bytes_limit,
            "runtime_limit_ms": spec.runtime_limit_ms,
            "not_before_ms": spec.not_before_ms,
            "deadline_ms": spec.deadline_ms,
            "state": "pending",
            "idempotency_key": spec.idempotency_key,
            "members": spec.members.iter().map(|member| json!({
                "member_sequence": member.member_sequence,
                "source_identity": member.source_identity,
                "source_bytes": member.body_bytes,
                "source_digest_hex": member.transfer_identity_digest_hex,
                "destination_identity": member.destination_identity
            })).collect::<Vec<_>>()
        }
    })
}

async fn persisted_exactly(database: &D1Database, spec: &RelayTaskSpec) -> Result<bool> {
    let task = database
        .prepare(
            "SELECT task_id, task_kind, task_schema, source, dataset, source_region,
                    observation_id, member_set_root_hex, member_count, source_bytes,
                    destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                    not_before_ms, deadline_ms, state, idempotency_key
               FROM tasks WHERE task_id = ?1",
        )
        .bind(&[value_string(&spec.task_id)])?
        .first::<PersistedTaskRow>(None)
        .await?;
    let members = database
        .prepare(
            "SELECT member_sequence, source_identity, source_bytes, source_digest_hex,
                    destination_identity
               FROM task_members WHERE task_id = ?1 ORDER BY member_sequence",
        )
        .bind(&[value_string(&spec.task_id)])?
        .all()
        .await?
        .results::<PersistedMemberRow>()?;
    let expected_members = spec
        .members
        .iter()
        .map(|member| PersistedMemberRow {
            member_sequence: member.member_sequence,
            source_identity: member.source_identity.clone(),
            source_bytes: member.body_bytes,
            source_digest_hex: Some(member.transfer_identity_digest_hex.clone()),
            destination_identity: member.destination_identity.clone(),
        })
        .collect::<Vec<_>>();
    Ok(task.is_some_and(|task| {
        task.task_id == spec.task_id
            && task.task_kind == spec.task_kind
            && task.task_schema == spec.task_schema
            && task.source == spec.source
            && task.dataset == spec.dataset
            && task.source_region == spec.source_region
            && task.observation_id == spec.observation_id
            && task.member_set_root_hex == spec.member_set_root_hex
            && task.member_count == spec.member_count
            && task.source_bytes == spec.source_bytes
            && task.destination_bytes_limit == spec.destination_bytes_limit
            && task.network_bytes_limit == spec.network_bytes_limit
            && task.runtime_limit_ms == spec.runtime_limit_ms
            && task.not_before_ms == spec.not_before_ms
            && task.deadline_ms == spec.deadline_ms
            && task.state == "pending"
            && task.idempotency_key == spec.idempotency_key
    }) && members == expected_members)
}

struct PersistRequest<'a> {
    delta_set_id: &'a str,
    spec: &'a RelayTaskSpec,
    audit_reason: &'a str,
    external_idempotency_key: &'a str,
    scope: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    now_ms: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "the complete D1 batch is kept together so task creation and delta dispatch remain auditable as one atomic protocol transition"
)]
async fn persist(database: &D1Database, record: &PersistRequest<'_>) -> Result<()> {
    let spec = record.spec;
    let expires_at_ms = record
        .now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!(
            "{}:{}",
            record.scope, record.external_idempotency_key
        ))[..40]
    );
    let audit_detail = serde_json::to_string(&json!({
        "delta_set_id": record.delta_set_id,
        "task_id": spec.task_id,
        "task_idempotency_key": spec.idempotency_key,
        "member_set_root_hex": spec.member_set_root_hex,
        "member_count": spec.member_count,
        "source_bytes": spec.source_bytes,
        "audit_reason": record.audit_reason
    }))?;
    let mut statements = vec![
        database
            .prepare(
                "INSERT INTO tasks
                    (task_id, task_kind, task_schema, source, dataset, source_region,
                     observation_id, member_set_root_hex, member_count, source_bytes,
                     destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                     not_before_ms, deadline_ms, state, idempotency_key, created_by,
                     audit_reason, created_at_ms, updated_at_ms)
                 SELECT ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                        ?14, ?15, ?16, 'pending', ?17, 'control-api-token', ?18,
                        ?19, ?19
                   FROM delta_sets
                  WHERE delta_set_id = ?1 AND state = 'dispatchable'
                    AND member_set_root_hex = ?9 AND member_count = ?10
                    AND source_bytes = ?11
                 ON CONFLICT(idempotency_key) DO NOTHING",
            )
            .bind(&[
                value_string(record.delta_set_id),
                value_string(&spec.task_id),
                value_string(spec.task_kind),
                value_u64(u64::from(spec.task_schema))?,
                value_string(&spec.source),
                value_string(&spec.dataset),
                value_string(&spec.source_region),
                value_string(&spec.observation_id),
                value_string(&spec.member_set_root_hex),
                value_u64(spec.member_count)?,
                value_u64(spec.source_bytes)?,
                value_u64(spec.destination_bytes_limit)?,
                value_u64(spec.network_bytes_limit)?,
                value_u64(spec.runtime_limit_ms)?,
                value_u64(spec.not_before_ms)?,
                value_u64(spec.deadline_ms)?,
                value_string(&spec.idempotency_key),
                value_string(record.audit_reason),
                value_u64(record.now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO task_members
                    (task_id, member_sequence, source_identity, source_bytes,
                     source_digest_hex, destination_identity)
                 SELECT ?2, member_sequence, source_identity, body_bytes,
                        transfer_identity_digest_hex, destination_identity
                   FROM delta_members
                  WHERE delta_set_id = ?1
                    AND EXISTS (
                        SELECT 1 FROM tasks
                         WHERE task_id = ?2 AND idempotency_key = ?3
                    )
                 ON CONFLICT(task_id, member_sequence) DO NOTHING",
            )
            .bind(&[
                value_string(record.delta_set_id),
                value_string(&spec.task_id),
                value_string(&spec.idempotency_key),
            ])?,
    ];
    statements.extend([
        database
            .prepare(
                "UPDATE delta_sets SET state = 'dispatched'
                  WHERE delta_set_id = ?1 AND state = 'dispatchable'
                    AND EXISTS (
                        SELECT 1 FROM tasks t
                         WHERE t.task_id = ?2 AND t.idempotency_key = ?3
                           AND t.member_set_root_hex = ?4 AND t.member_count = ?5
                           AND t.source_bytes = ?6
                           AND t.destination_bytes_limit = ?7
                           AND t.network_bytes_limit = ?8
                           AND t.runtime_limit_ms = ?9
                           AND t.not_before_ms = ?10 AND t.deadline_ms = ?11
                    )
                    AND (SELECT COUNT(*) FROM task_members WHERE task_id = ?2) = ?5",
            )
            .bind(&[
                value_string(record.delta_set_id),
                value_string(&spec.task_id),
                value_string(&spec.idempotency_key),
                value_string(&spec.member_set_root_hex),
                value_u64(spec.member_count)?,
                value_u64(spec.source_bytes)?,
                value_u64(spec.destination_bytes_limit)?,
                value_u64(spec.network_bytes_limit)?,
                value_u64(spec.runtime_limit_ms)?,
                value_u64(spec.not_before_ms)?,
                value_u64(spec.deadline_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records
                    (scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, 201, ?4, ?5, ?6
                  WHERE EXISTS (
                    SELECT 1 FROM delta_sets
                     WHERE delta_set_id = ?7 AND state = 'dispatched'
                  )
                    AND EXISTS (
                    SELECT 1 FROM tasks
                     WHERE task_id = ?8 AND idempotency_key = ?9
                  )",
            )
            .bind(&[
                value_string(record.scope),
                value_string(record.external_idempotency_key),
                value_string(record.request_hash),
                value_string(record.response_json),
                value_u64(record.now_ms)?,
                value_u64(expires_at_ms)?,
                value_string(record.delta_set_id),
                value_string(&spec.task_id),
                value_string(&spec.idempotency_key),
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events
                    (audit_event_id, actor, action, resource_kind, resource_id,
                     detail_json, created_at_ms)
                 SELECT ?1, 'control-api-token', 'compile_relay_task',
                        'task', ?2, ?3, ?4
                  WHERE EXISTS (
                    SELECT 1 FROM idempotency_records
                     WHERE scope = ?5 AND idempotency_key = ?6
                  )
                 ON CONFLICT(audit_event_id) DO NOTHING",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(&spec.task_id),
                value_string(&audit_detail),
                value_u64(record.now_ms)?,
                value_string(record.scope),
                value_string(record.external_idempotency_key),
            ])?,
    ]);
    database.batch(statements).await?;
    Ok(())
}

/// Compile and atomically persist one exact dispatchable delta.
///
/// # Errors
///
/// Returns a Worker runtime error for request, D1, or response failures.
#[expect(
    clippy::too_many_lines,
    reason = "admission, deterministic compilation, idempotency replay, persistence, and exact postcondition verification form one fail-closed HTTP operation"
)]
pub async fn create(
    request: &mut Request,
    database: &D1Database,
    delta_set_id: &str,
    now_ms: u64,
) -> Result<Response> {
    if request
        .headers()
        .get("content-type")?
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return error_response(
            "unsupported_media_type",
            "Content-Type must be application/json",
            415,
        );
    }
    let Some(external_idempotency_key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        );
    };
    if !valid_idempotency_key(&external_idempotency_key) {
        return error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        );
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response("request_too_large", "Request is limited to 64 KiB", 413);
    }
    let Ok(input) = serde_json::from_str::<CompileRequest>(&body) else {
        return error_response(
            "invalid_relay_task",
            "Relay task compilation request is invalid",
            400,
        );
    };
    if !(8..=512).contains(&input.audit_reason.chars().count()) {
        return error_response(
            "invalid_relay_task",
            "Relay task compilation request is invalid",
            400,
        );
    }
    let scope = format!("relay-task:{delta_set_id}");
    let request_hash = sha256_hex(&body);
    if let Some(row) = find_idempotency(database, &scope, &external_idempotency_key).await? {
        return replay_response(row, &request_hash);
    }
    let Some(delta) = load_delta(database, delta_set_id).await? else {
        return error_response("delta_set_not_found", "No such delta set", 404);
    };
    let expected_task_id = relay_task_identity(&format!(
        "delta:{}:{}",
        delta.delta_set_id, input.budget.policy_revision
    ));
    if delta.state == DeltaState::Dispatched {
        return error_response(
            "delta_set_already_dispatched",
            &format!("Delta set already belongs to task {expected_task_id}"),
            409,
        );
    }
    let members = load_members(database, delta_set_id).await?;
    let spec = match compile_relay_task(
        FrozenDelta {
            delta_set_id: delta.delta_set_id,
            dataset_id: delta.dataset_id,
            source: delta.source,
            source_region: delta.source_region,
            observation_id: delta.current_observation_id,
            member_set_root_hex: delta.member_set_root_hex,
            member_count: delta.member_count,
            source_bytes: delta.source_bytes,
            state: delta.state,
        },
        &members,
        &input.budget,
    ) {
        Ok(spec) => spec,
        Err(error) => {
            return error_response(
                "relay_task_compile_rejected",
                &format!("Relay task compilation rejected: {error}"),
                409,
            );
        }
    };
    let response = task_response(&spec);
    let response_json = serde_json::to_string(&response)?;
    persist(
        database,
        &PersistRequest {
            delta_set_id,
            spec: &spec,
            audit_reason: &input.audit_reason,
            external_idempotency_key: &external_idempotency_key,
            scope: &scope,
            request_hash: &request_hash,
            response_json: &response_json,
            now_ms,
        },
    )
    .await?;
    if !persisted_exactly(database, &spec).await? {
        return error_response(
            "relay_task_persistence_conflict",
            "Relay task persistence conflicted with durable state",
            409,
        );
    }
    Ok(Response::from_json(&response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}
