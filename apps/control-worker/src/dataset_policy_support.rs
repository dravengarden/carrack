//! Supporting D1 persistence and operator handlers for First-Class `Dataset`
//! policies: authoritative `v2_archive_sink_inventory`, immutable `TopologySpec`
//! revisions, cryptographically bound `dataset_policy_approvals`, catalog
//! ownership verification, and commit-confirmed `dataset_tunable_configs`.

use std::collections::{BTreeMap, BTreeSet};

use carrack_backup_contract::dataset_policy::{
    AppliedTunableScalars, ApprovedSinkPrincipal, DatasetPolicyError, DatasetPolicyPreset,
    DatasetSpec, EffectiveDatasetPolicy, MAX_D1_SAFE_INTEGER, MAX_EFFECTIVE_POLICY_BYTES,
    RetrospectiveScope, SinkAuthorityClass, SinkInventoryEntry, SinkTransportClass,
    TOPOLOGY_SPEC_SCHEMA, TopologyLegPolicy, TopologySpec, compile_effective_dataset_policy,
    compile_retrospective_scope_digest, compile_topology_spec_digest,
    compute_approved_destinations_digest, validate_applied_tunables_against_policy,
    validate_topology_legs_against_specs,
};
use carrack_backup_pack::{canonical_physical_root_slug, validate_physical_root_slug};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Date, Request, Response, Result};

use crate::d1_compat;
use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::{error_response, no_store_headers};

pub(crate) const MAX_PRESET_REQUEST_BYTES: usize = 96 * 1024;
pub(crate) const MAX_ACTIVATE_REQUEST_BYTES: usize = 128 * 1024;
pub(crate) const MAX_TUNABLES_BYTES: usize = 16 * 1024;
pub(crate) const IDEMPOTENCY_TTL_MS: u64 = 604_800_000;
const MIN_APPROVAL_TTL_SECS: u64 = 60;
const MAX_APPROVAL_TTL_SECS: u64 = 86_400;
const MIN_SINK_OBSERVATION_TTL_MS: u64 = 60_000;
const MAX_SINK_OBSERVATION_TTL_MS: u64 = 86_400_000;
const MAX_CLOCK_SKEW_MS: u64 = 60_000;

#[derive(Deserialize)]
pub(crate) struct IdempotencyRow {
    pub(crate) request_sha256_hex: String,
    pub(crate) response_status: u16,
    pub(crate) response_json: String,
}

#[derive(Deserialize)]
pub(crate) struct RevisionRow {
    pub(crate) record_key: String,
    pub(crate) content_digest_hex: String,
    pub(crate) schema_id: String,
    pub(crate) payload_json: String,
    pub(crate) created_by: String,
    pub(crate) audit_reason: String,
    pub(crate) created_at_ms: u64,
}

#[derive(Deserialize)]
pub(crate) struct ExistsRow {
    #[expect(dead_code, reason = "selected only to test row existence")]
    pub(crate) present: u64,
}

#[derive(Deserialize)]
struct SinkInventoryDbRow {
    sink_id: String,
    account_id: String,
    physical_destination_key: String,
    endpoint_generation: String,
    capability_revision: String,
    authority_class: String,
    transport_class: String,
    failure_domain: String,
    is_non_deletable_or_local: u64,
    uses_managed_third_party_issuer: u64,
    carrenc1_supported: u64,
    max_encoded_pack_bytes: u64,
    tags_json: String,
}

#[derive(Deserialize)]
struct CatalogOwnerRow {
    catalog_id: String,
    dataset_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishTopologySpecRequest {
    expected_revision: u64,
    spec: TopologySpec,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveArchiveSinkRequest {
    account_id: String,
    physical_destination_key: String,
    endpoint_generation: String,
    #[serde(default)]
    capability_revision: Option<String>,
    authority_class: SinkAuthorityClass,
    transport_class: SinkTransportClass,
    failure_domain: String,
    is_non_deletable_or_local: bool,
    uses_managed_third_party_issuer: bool,
    carrenc1_supported: bool,
    max_encoded_pack_bytes: u64,
    #[serde(default)]
    tags: BTreeMap<String, String>,
    observation_ttl_ms: u64,
    #[serde(default)]
    source_backup_destination_id: Option<String>,
    #[serde(default)]
    source_destination_generation: Option<String>,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivateArchiveSinkRequest {
    expected_physical_destination_key: String,
    expected_capability_revision: String,
    target_status: String,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewDatasetPolicyRequest {
    spec: DatasetSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveDatasetPolicyRequest {
    approval_ref: String,
    expected_predecessor_seq: u64,
    expected_approved_destinations_digest_hex: String,
    spec: DatasetSpec,
    #[serde(default)]
    retrospective_scope: Option<RetrospectiveScope>,
    approved_by: String,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptLegacyIdentityRequest {
    legacy_archive_id: String,
    #[serde(default)]
    expected_physical_root_slug: Option<String>,
    approval_ref: String,
    approved_by: String,
    audit_reason: String,
}

#[derive(Deserialize)]
struct ExecutorKindRow {
    kind: String,
}

#[derive(Deserialize)]
struct ExistingSinkRow {
    observed_by_executor_id: String,
    observed_by_executor_generation: u64,
    account_id: String,
    physical_destination_key: String,
    endpoint_generation: String,
    capability_revision: String,
    authority_class: String,
    transport_class: String,
    failure_domain: String,
    is_non_deletable_or_local: u64,
    uses_managed_third_party_issuer: u64,
    carrenc1_supported: u64,
    max_encoded_pack_bytes: u64,
    status: String,
    tags_json: String,
    observed_at_ms: u64,
    observation_ttl_ms: u64,
    source_backup_destination_id: Option<String>,
    source_destination_generation: Option<String>,
    updated_at_ms: u64,
}

#[derive(Deserialize)]
struct BackupDestStatusRow {
    status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateDatasetTunablesRequest {
    expected_activation_seq: u64,
    expected_config_revision: u64,
    tunables: AppliedTunableScalars,
    audit_reason: String,
}

#[derive(Deserialize)]
struct ActiveTunablesTargetRow {
    active_activation_seq: u64,
    active_allowed_envelope_digest_hex: String,
    payload_json: String,
    current_config_revision: u64,
}

#[derive(Deserialize)]
struct ActiveSeqRow {
    active_activation_seq: u64,
}

pub(crate) fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

pub(crate) fn value_string(value: &str) -> JsValue {
    JsValue::from_str(value)
}

pub(crate) fn value_opt_string(value: Option<&str>) -> JsValue {
    value.map_or(JsValue::NULL, JsValue::from_str)
}

pub(crate) fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(format!(
            "integer {value} exceeds the D1 JavaScript safe-integer range"
        )));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

pub(crate) fn json_response(value: &Value, status: u16) -> Result<Response> {
    Ok(Response::from_json(value)?
        .with_status(status)
        .with_headers(no_store_headers()?))
}

pub(crate) fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| {
            matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'-')
                && (index > 0 || byte.is_ascii_alphanumeric())
        })
}

pub(crate) fn valid_audit_reason(value: &str) -> bool {
    let trimmed = value.trim();
    (8..=512).contains(&trimmed.len())
        && value.len() <= 512
        && !value.bytes().any(|byte| byte <= 0x1f || byte == 0x7f)
}

pub(crate) fn valid_approval_ref(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && value.len() <= 256
        && !value.bytes().any(|byte| byte <= 0x1f || byte == 0x7f)
}

pub(crate) fn preset_record_key(preset_id: &str, revision: u64) -> String {
    format!("preset:{preset_id}:{revision}")
}

pub(crate) fn topology_record_key(spec_id: &str, revision: u64) -> String {
    format!("topology:{spec_id}:{revision}")
}

pub(crate) fn effective_policy_record_key(dataset_id: &str, digest_hex: &str) -> String {
    format!("effective:{dataset_id}:{digest_hex}")
}

pub(crate) async fn find_idempotency(
    database: &D1Database,
    scope: &str,
    idempotency_key: &str,
) -> Result<Option<IdempotencyRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[value_string(scope), value_string(idempotency_key)])?
        .first::<IdempotencyRow>(None)
        .await
}

pub(crate) fn replay_idempotency(row: &IdempotencyRow, request_hash: &str) -> Result<Response> {
    if row.request_sha256_hex != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key was already used with a different request payload",
            409,
        );
    }
    let parsed: Value = serde_json::from_str(&row.response_json)?;
    json_response(&parsed, row.response_status)
}

/// Re-checks `idempotency_records` before returning any state-dependent
/// preflight `409` so concurrent identical retries replay cleanly instead of
/// observing a spurious conflict.
pub(crate) async fn conflict_or_replay(
    database: &D1Database,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    code: &str,
    message: &str,
) -> Result<Response> {
    if let Some(existing) = find_idempotency(database, scope, idempotency_key).await? {
        return replay_idempotency(&existing, request_hash);
    }
    error_response(code, message, 409)
}

pub(crate) async fn read_idempotent_json<T: serde::de::DeserializeOwned>(
    request: &mut Request,
    max_bytes: usize,
    invalid_code: &str,
    invalid_message: &str,
) -> Result<std::result::Result<(String, T), Response>> {
    let content_type = request.headers().get("content-type")?;
    if content_type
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
    let Some(idempotency_key) = request.headers().get("idempotency-key")? else {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    };
    if !valid_idempotency_key(&idempotency_key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    }
    let body = request.text().await?;
    if body.len() > max_bytes {
        return Ok(Err(error_response(
            "request_too_large",
            "Request body exceeds maximum allowed size",
            413,
        )?));
    }
    let Ok(value) = serde_json::from_str::<Value>(&body) else {
        return Ok(Err(error_response(
            "invalid_json",
            "Request body must be valid JSON",
            400,
        )?));
    };
    let Ok(parsed) = serde_json::from_value::<T>(value) else {
        return Ok(Err(error_response(invalid_code, invalid_message, 400)?));
    };
    Ok(Ok((idempotency_key, parsed)))
}

pub(crate) async fn revision_exists(
    database: &D1Database,
    record_kind: &str,
    record_key: &str,
) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT 1 AS present FROM policy_and_topology_revisions
              WHERE record_kind = ?1 AND record_key = ?2",
        )
        .bind(&[value_string(record_kind), value_string(record_key)])?
        .first::<ExistsRow>(None)
        .await?
        .is_some())
}

pub(crate) async fn revision_digest_exists(
    database: &D1Database,
    record_kind: &str,
    content_digest_hex: &str,
) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT 1 AS present FROM policy_and_topology_revisions
              WHERE record_kind = ?1 AND content_digest_hex = ?2",
        )
        .bind(&[value_string(record_kind), value_string(content_digest_hex)])?
        .first::<ExistsRow>(None)
        .await?
        .is_some())
}

pub(crate) async fn dataset_exists(database: &D1Database, dataset_id: &str) -> Result<bool> {
    Ok(database
        .prepare("SELECT 1 AS present FROM datasets WHERE dataset_id = ?1")
        .bind(&[value_string(dataset_id)])?
        .first::<ExistsRow>(None)
        .await?
        .is_some())
}

/// Loads strictly fresh, active authoritative sink inventory observations from
/// D1 `v2_archive_sink_inventory` (never trusting caller-supplied inventory).
pub(crate) async fn load_fresh_authoritative_inventory(
    database: &D1Database,
    now_ms: u64,
) -> Result<Vec<SinkInventoryEntry>> {
    let max_observed = now_ms.saturating_add(MAX_CLOCK_SKEW_MS);
    let rows = database
        .prepare(
            "SELECT sink_id, account_id, physical_destination_key, endpoint_generation,
                    capability_revision, authority_class, transport_class, failure_domain,
                    is_non_deletable_or_local, uses_managed_third_party_issuer,
                    carrenc1_supported, max_encoded_pack_bytes, tags_json
               FROM v2_archive_sink_inventory
              WHERE status = 'active'
                AND observed_at_ms <= ?1
                AND (observed_at_ms + observation_ttl_ms) >= ?2
              ORDER BY sink_id",
        )
        .bind(&[value_u64(max_observed)?, value_u64(now_ms)?])?
        .all()
        .await?
        .results::<SinkInventoryDbRow>()?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let authority_class: SinkAuthorityClass =
            serde_json::from_value(Value::String(row.authority_class))?;
        let transport_class: SinkTransportClass =
            serde_json::from_value(Value::String(row.transport_class))?;
        let tags: BTreeMap<String, String> = serde_json::from_str(&row.tags_json)?;
        entries.push(SinkInventoryEntry {
            sink_id: row.sink_id,
            account_id: row.account_id,
            physical_destination_key: row.physical_destination_key,
            endpoint_generation: row.endpoint_generation,
            capability_revision: row.capability_revision,
            authority_class,
            transport_class,
            failure_domain: row.failure_domain,
            is_non_deletable_or_local: row.is_non_deletable_or_local == 1,
            uses_managed_third_party_issuer: row.uses_managed_third_party_issuer == 1,
            carrenc1_supported: row.carrenc1_supported == 1,
            max_encoded_pack_bytes: row.max_encoded_pack_bytes,
            active: true,
            tags,
        });
    }
    Ok(entries)
}

/// Verifies every catalog in `catalog_ids` exists in D1 `catalogs` AND belongs
/// exclusively to `dataset_id`.
pub(crate) async fn verify_catalog_ownership(
    database: &D1Database,
    dataset_id: &str,
    catalog_ids: &[String],
) -> Result<std::result::Result<(), Response>> {
    if catalog_ids.is_empty() {
        return Ok(Ok(()));
    }
    let encoded = serde_json::to_string(catalog_ids)?;
    let rows = database
        .prepare(
            "SELECT catalog_id, dataset_id
               FROM catalogs
              WHERE catalog_id IN (SELECT value FROM json_each(?1))",
        )
        .bind(&[value_string(&encoded)])?
        .all()
        .await?
        .results::<CatalogOwnerRow>()?;
    let owners: BTreeMap<&str, &str> = rows
        .iter()
        .map(|r| (r.catalog_id.as_str(), r.dataset_id.as_str()))
        .collect();
    for cat in catalog_ids {
        match owners.get(cat.as_str()) {
            None => {
                return Ok(Err(error_response(
                    "catalog_not_found",
                    &format!("Referenced catalog [{cat}] does not exist"),
                    404,
                )?));
            }
            Some(&owner) if owner != dataset_id => {
                return Ok(Err(error_response(
                    "catalog_ownership_conflict",
                    &format!("Catalog [{cat}] belongs to another dataset"),
                    409,
                )?));
            }
            Some(_) => {}
        }
    }
    Ok(Ok(()))
}

/// Loads all authoritative `TopologySpec` revisions referenced by `compiled`
/// from `policy_and_topology_revisions` and verifies every topology leg.
pub(crate) async fn verify_topology_revisions(
    database: &D1Database,
    compiled: &EffectiveDatasetPolicy,
) -> Result<std::result::Result<(), Response>> {
    let digests: BTreeSet<&str> = compiled
        .policy
        .scheduling
        .topology_legs
        .iter()
        .map(TopologyLegPolicy::topology_revision_digest_hex)
        .collect();
    if digests.is_empty() {
        return Ok(Ok(()));
    }
    let encoded = serde_json::to_string(&digests)?;
    let rows = database
        .prepare(
            "SELECT record_key, content_digest_hex, schema_id, payload_json,
                    created_by, audit_reason, created_at_ms
               FROM policy_and_topology_revisions
              WHERE record_kind = 'topology_spec'
                AND content_digest_hex IN (SELECT value FROM json_each(?1))",
        )
        .bind(&[value_string(&encoded)])?
        .all()
        .await?
        .results::<RevisionRow>()?;
    let mut specs = BTreeMap::new();
    for row in rows {
        let spec: TopologySpec = serde_json::from_str(&row.payload_json)?;
        specs.insert(row.content_digest_hex, spec);
    }
    if let Err(err) =
        validate_topology_legs_against_specs(&compiled.policy.scheduling.topology_legs, &specs)
    {
        return Ok(Err(error_response(
            "invalid_topology_spec_binding",
            &err.to_string(),
            400,
        )?));
    }
    Ok(Ok(()))
}

/// Loads pinned preset + live authoritative inventory from D1, compiles
/// `EffectiveDatasetPolicy`, and verifies canonical slug, catalog ownership,
/// and authoritative `TopologySpec` revisions.
pub(crate) async fn compile_against_authoritative_state(
    database: &D1Database,
    dataset_id: &str,
    spec: &DatasetSpec,
    now_ms: u64,
) -> Result<std::result::Result<(EffectiveDatasetPolicy, String), Response>> {
    if spec.dataset_id != dataset_id {
        return Ok(Err(error_response(
            "dataset_id_mismatch",
            "spec.dataset_id must match the route dataset_id",
            400,
        )?));
    }
    let expected_slug = match canonical_physical_root_slug(&spec.archive_id) {
        Ok(slug) => slug,
        Err(err) => {
            return Ok(Err(error_response(
                "invalid_dataset_policy",
                &err.to_string(),
                400,
            )?));
        }
    };
    if spec.physical_root_slug != expected_slug {
        return Ok(Err(error_response(
            "non_canonical_physical_root_slug",
            "physical_root_slug must equal canonical_physical_root_slug(archive_id)",
            400,
        )?));
    }
    let preset_key = preset_record_key(
        &spec.pinned_preset.preset_id,
        spec.pinned_preset.preset_revision,
    );
    let Some(preset_row) = database
        .prepare(
            "SELECT record_key, content_digest_hex, schema_id, payload_json,
                    created_by, audit_reason, created_at_ms
               FROM policy_and_topology_revisions
              WHERE record_kind = 'dataset_policy_preset' AND record_key = ?1",
        )
        .bind(&[value_string(&preset_key)])?
        .first::<RevisionRow>(None)
        .await?
    else {
        return Ok(Err(error_response(
            "dataset_policy_preset_not_found",
            "Pinned dataset policy preset revision was not found",
            404,
        )?));
    };
    if preset_row.content_digest_hex != spec.pinned_preset.preset_digest_hex {
        return Ok(Err(error_response(
            "dataset_policy_preset_digest_mismatch",
            "Pinned preset_digest_hex does not match stored immutable preset revision",
            409,
        )?));
    }
    let preset: DatasetPolicyPreset = serde_json::from_str(&preset_row.payload_json)?;
    let inventory = load_fresh_authoritative_inventory(database, now_ms).await?;
    let compiled = match compile_effective_dataset_policy(spec, &preset, &inventory) {
        Ok(compiled) => compiled,
        Err(DatasetPolicyError::UnsatisfiableQuorum(message)) => {
            return Ok(Err(error_response(
                "unsatisfiable_dataset_policy",
                &message,
                400,
            )?));
        }
        Err(error) => {
            return Ok(Err(error_response(
                "invalid_dataset_policy",
                &error.to_string(),
                400,
            )?));
        }
    };
    if let Err(resp) = verify_catalog_ownership(database, dataset_id, &compiled.catalog_ids).await?
    {
        return Ok(Err(resp));
    }
    if let Err(resp) = verify_topology_revisions(database, &compiled).await? {
        return Ok(Err(resp));
    }
    let effective_json = serde_json::to_string(&compiled)?;
    if effective_json.len() > MAX_EFFECTIVE_POLICY_BYTES {
        return Ok(Err(error_response(
            "invalid_dataset_policy",
            "Compiled EffectiveDatasetPolicy exceeds 64 KiB D1 ceiling",
            400,
        )?));
    }
    Ok(Ok((compiled, effective_json)))
}

/// Publish one immutable `TopologySpec` revision to `policy_and_topology_revisions`.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn publish_topology_spec(
    request: &mut Request,
    database: &D1Database,
    spec_id: &str,
) -> Result<Response> {
    let (idempotency_key, input) = match read_idempotent_json::<PublishTopologySpecRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_topology_spec",
        "TopologySpec payload is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(resp) => return Ok(resp),
    };
    let Some(next_rev) = input.expected_revision.checked_add(1) else {
        return error_response("invalid_topology_spec", "expected_revision overflow", 400);
    };
    if next_rev > MAX_D1_SAFE_INTEGER
        || input.spec.spec_id != spec_id
        || input.spec.spec_revision != next_rev
        || !valid_audit_reason(&input.audit_reason)
    {
        return error_response(
            "invalid_topology_spec",
            "spec_id, spec_revision, or audit_reason is invalid",
            400,
        );
    }
    let digest = match compile_topology_spec_digest(&input.spec) {
        Ok(d) => d,
        Err(err) => return error_response("invalid_topology_spec", &err.to_string(), 400),
    };
    let payload_json = serde_json::to_string(&input.spec)?;
    if payload_json.len() > MAX_EFFECTIVE_POLICY_BYTES {
        return error_response("invalid_topology_spec", "TopologySpec exceeds 64 KiB", 400);
    }
    let scope = format!("topology-spec-publish:{spec_id}");
    let request_hash = sha256_hex(serde_json::to_string(&json!({
        "spec_id": spec_id,
        "expected_revision": input.expected_revision,
        "content_digest_hex": digest,
        "audit_reason": input.audit_reason
    }))?);
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    let record_key = topology_record_key(spec_id, next_rev);
    if (input.expected_revision > 0
        && !revision_exists(
            database,
            "topology_spec",
            &topology_record_key(spec_id, input.expected_revision),
        )
        .await?)
        || revision_exists(database, "topology_spec", &record_key).await?
        || revision_digest_exists(database, "topology_spec", &digest).await?
    {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "topology_spec_conflict",
            "TopologySpec revision conflicts with existing immutable history",
        )
        .await;
    }
    persist_topology_spec(
        database,
        spec_id,
        next_rev,
        &record_key,
        &digest,
        &payload_json,
        &input,
        &scope,
        &idempotency_key,
        &request_hash,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "single internal persistence helper for topology_spec publish"
)]
async fn persist_topology_spec(
    database: &D1Database,
    spec_id: &str,
    revision: u64,
    record_key: &str,
    digest: &str,
    payload_json: &str,
    input: &PublishTopologySpecRequest,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let expires_at_ms = now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let response_value = json!({
        "topology_spec": {
            "spec_id": spec_id,
            "spec_revision": revision,
            "record_key": record_key,
            "content_digest_hex": digest,
            "schema_id": TOPOLOGY_SPEC_SCHEMA,
            "created_by": "control-api-token",
            "audit_reason": input.audit_reason,
            "created_at_ms": now_ms,
            "spec": serde_json::to_value(&input.spec)?
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{scope}:{idempotency_key}"))[..40]
    );
    let statements = vec![
        database
            .prepare(
                "INSERT INTO policy_and_topology_revisions (
                     record_kind, record_key, content_digest_hex, schema_id,
                     payload_json, created_by, audit_reason, created_at_ms
                 ) VALUES ('topology_spec', ?1, ?2, ?3, ?4, 'control-api-token', ?5, ?6)",
            )
            .bind(&[
                value_string(record_key),
                value_string(digest),
                value_string(TOPOLOGY_SPEC_SCHEMA),
                value_string(payload_json),
                value_string(&input.audit_reason),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 ) VALUES (?1, 'control-api-token', 'publish_topology_spec',
                           'topology_spec', ?2, ?3, ?4)",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(record_key),
                value_string(&serde_json::to_string(&json!({
                    "spec_id": spec_id,
                    "spec_revision": revision,
                    "content_digest_hex": digest,
                    "audit_reason": input.audit_reason
                }))?),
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
                value_string(scope),
                value_string(idempotency_key),
                value_string(request_hash),
                value_string(&response_json),
                value_u64(now_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
    ];
    match d1_compat::batch_changes(database, statements).await {
        Ok(_) => json_response(&response_value, 201),
        Err(error) => {
            if let Some(existing) = find_idempotency(database, scope, idempotency_key).await? {
                return replay_idempotency(&existing, request_hash);
            }
            if error.to_string().contains("policy_and_topology_revisions") {
                return error_response(
                    "topology_spec_conflict",
                    "Concurrent TopologySpec publication conflicted",
                    409,
                );
            }
            Err(error)
        }
    }
}

/// Read one immutable `TopologySpec` revision.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn get_topology_spec(
    database: &D1Database,
    spec_id: &str,
    revision: u64,
) -> Result<Response> {
    let record_key = topology_record_key(spec_id, revision);
    let Some(row) = database
        .prepare(
            "SELECT record_key, content_digest_hex, schema_id, payload_json,
                    created_by, audit_reason, created_at_ms
               FROM policy_and_topology_revisions
              WHERE record_kind = 'topology_spec' AND record_key = ?1",
        )
        .bind(&[value_string(&record_key)])?
        .first::<RevisionRow>(None)
        .await?
    else {
        return error_response(
            "topology_spec_not_found",
            "TopologySpec revision was not found",
            404,
        );
    };
    json_response(
        &json!({
            "topology_spec": {
                "spec_id": spec_id,
                "spec_revision": revision,
                "record_key": row.record_key,
                "content_digest_hex": row.content_digest_hex,
                "schema_id": row.schema_id,
                "created_by": row.created_by,
                "audit_reason": row.audit_reason,
                "created_at_ms": row.created_at_ms,
                "spec": serde_json::from_str::<Value>(&row.payload_json)?
            }
        }),
        200,
    )
}

/// Record one freshness-bounded authoritative control-plane observation for a
/// V2 archive sink in `v2_archive_sink_inventory`.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
fn valid_text_col(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.as_bytes().contains(&0)
}

fn valid_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_sink_observation(input: &ObserveArchiveSinkRequest) -> bool {
    valid_audit_reason(&input.audit_reason)
        && valid_text_col(&input.account_id, 128)
        && valid_text_col(&input.physical_destination_key, 256)
        && valid_text_col(&input.endpoint_generation, 128)
        && valid_text_col(&input.failure_domain, 128)
        && (2_097_152..=1_073_741_824).contains(&input.max_encoded_pack_bytes)
        && (MIN_SINK_OBSERVATION_TTL_MS..=MAX_SINK_OBSERVATION_TTL_MS)
            .contains(&input.observation_ttl_ms)
        && input.capability_revision.as_deref().is_none_or(valid_hex64)
        && input.source_backup_destination_id.is_some()
            == input.source_destination_generation.is_some()
}

#[derive(Serialize)]
struct SinkCapabilityDigestInput<'a> {
    account_id: &'a str,
    authority_class: &'a str,
    carrenc1_supported: bool,
    endpoint_generation: &'a str,
    failure_domain: &'a str,
    is_non_deletable_or_local: bool,
    max_encoded_pack_bytes: u64,
    physical_destination_key: &'a str,
    sink_id: &'a str,
    source_backup_destination_id: Option<&'a str>,
    source_destination_generation: Option<&'a str>,
    tags: &'a BTreeMap<String, String>,
    transport_class: &'a str,
    uses_managed_third_party_issuer: bool,
}

/// Computes the canonical server-derived SHA-256 digest over every identity,
/// capability, tag, and linked-destination field of a V2 archive sink
/// observation so operator `:activate` pinning cryptographically covers the
/// entire capability set.
fn compute_sink_capability_revision(
    sink_id: &str,
    input: &ObserveArchiveSinkRequest,
    authority_str: &str,
    transport_str: &str,
) -> Result<String> {
    let canonical = serde_json::to_string(&SinkCapabilityDigestInput {
        account_id: &input.account_id,
        authority_class: authority_str,
        carrenc1_supported: input.carrenc1_supported,
        endpoint_generation: &input.endpoint_generation,
        failure_domain: &input.failure_domain,
        is_non_deletable_or_local: input.is_non_deletable_or_local,
        max_encoded_pack_bytes: input.max_encoded_pack_bytes,
        physical_destination_key: &input.physical_destination_key,
        sink_id,
        source_backup_destination_id: input.source_backup_destination_id.as_deref(),
        source_destination_generation: input.source_destination_generation.as_deref(),
        tags: &input.tags,
        transport_class: transport_str,
        uses_managed_third_party_issuer: input.uses_managed_third_party_issuer,
    })?;
    Ok(sha256_hex(format!(
        "carrack-v2-archive-sink-capabilities/v1\n{canonical}"
    )))
}

/// Record one Hawk-executor-signed, freshness-bounded V2 archive sink
/// observation in `v2_archive_sink_inventory`. The server derives a canonical
/// `capability_revision` over all capability fields. New rows enter
/// `status = 'observed'` and require explicit operator activation before
/// participating in policy compilation; active rows only accept
/// identical-capability freshness refreshes from their owning observer executor.
///
/// # Errors
///
/// Returns a Workers runtime error for auth, D1, or JSON failures.
pub async fn observe_archive_sink(
    request: &mut Request,
    database: &D1Database,
    path_executor_id: &str,
    sink_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let ExecutorAuthResult::Authenticated(auth) =
        verify_executor_request(request, database, now_ms).await?
    else {
        return error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        );
    };
    if auth.executor_id != path_executor_id {
        return error_response(
            "executor_identity_mismatch",
            "Signed executor does not match the v2 archive sink route",
            403,
        );
    }
    let exec_kind = database
        .prepare("SELECT kind FROM executors WHERE executor_id = ?1")
        .bind(&[value_string(&auth.executor_id)])?
        .first::<ExecutorKindRow>(None)
        .await?;
    if exec_kind.as_ref().map(|r| r.kind.as_str()) != Some("hawk") {
        return error_response(
            "sink_observer_role_forbidden",
            "Only Hawk-class observer executors may submit V2 archive sink observations",
            403,
        );
    }
    let idempotency_key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_idempotency_key(&idempotency_key) {
        return error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key header is required",
            400,
        );
    }
    if auth.body.len() > MAX_PRESET_REQUEST_BYTES {
        return error_response(
            "request_too_large",
            "Archive sink observation payload exceeds limit",
            413,
        );
    }
    let Ok(input) = serde_json::from_str::<ObserveArchiveSinkRequest>(&auth.body) else {
        return error_response(
            "invalid_sink_observation",
            "Archive sink observation payload is invalid",
            400,
        );
    };
    if !validate_sink_observation(&input) {
        return error_response(
            "invalid_sink_observation",
            "Archive sink observation failed field validation (TTL must be 60s..=24h)",
            400,
        );
    }
    persist_sink_observation(
        database,
        &auth.executor_id,
        auth.executor_generation,
        sink_id,
        &idempotency_key,
        &input,
        now_ms,
    )
    .await
}

fn tags_json_matches(existing_tags_json: &str, expected: &BTreeMap<String, String>) -> bool {
    serde_json::from_str::<BTreeMap<String, String>>(existing_tags_json)
        .is_ok_and(|parsed| parsed == *expected)
}

fn active_sink_fields_match(
    existing: &ExistingSinkRow,
    input: &ObserveArchiveSinkRequest,
    computed_capability_revision: &str,
    authority_str: &str,
    transport_str: &str,
) -> bool {
    existing.account_id == input.account_id
        && existing.physical_destination_key == input.physical_destination_key
        && existing.endpoint_generation == input.endpoint_generation
        && existing.capability_revision == computed_capability_revision
        && existing.authority_class == authority_str
        && existing.transport_class == transport_str
        && existing.failure_domain == input.failure_domain
        && existing.is_non_deletable_or_local == u64::from(input.is_non_deletable_or_local)
        && existing.uses_managed_third_party_issuer
            == u64::from(input.uses_managed_third_party_issuer)
        && existing.carrenc1_supported == u64::from(input.carrenc1_supported)
        && existing.max_encoded_pack_bytes == input.max_encoded_pack_bytes
        && tags_json_matches(&existing.tags_json, &input.tags)
        && existing.source_backup_destination_id == input.source_backup_destination_id
        && existing.source_destination_generation == input.source_destination_generation
}

async fn load_existing_sink(
    database: &D1Database,
    sink_id: &str,
) -> Result<Option<ExistingSinkRow>> {
    database
        .prepare(
            "SELECT observed_by_executor_id, observed_by_executor_generation,
                    account_id, physical_destination_key, endpoint_generation,
                    capability_revision, authority_class, transport_class,
                    failure_domain, is_non_deletable_or_local,
                    uses_managed_third_party_issuer, carrenc1_supported,
                    max_encoded_pack_bytes, status, tags_json,
                    observed_at_ms, observation_ttl_ms,
                    source_backup_destination_id, source_destination_generation,
                    updated_at_ms
               FROM v2_archive_sink_inventory
              WHERE sink_id = ?1",
        )
        .bind(&[value_string(sink_id)])?
        .first::<ExistingSinkRow>(None)
        .await
}

enum SinkObserveMode {
    InsertObserved,
    UpdateObserved { prev_updated_at_ms: u64 },
    RefreshActiveOnly { prev_updated_at_ms: u64 },
}

struct ObservedSinkFields<'a> {
    input: &'a ObserveArchiveSinkRequest,
    capability_revision: &'a str,
    authority_str: &'a str,
    transport_str: &'a str,
}

fn select_observe_mode(
    existing: Option<ExistingSinkRow>,
    executor_id: &str,
    executor_generation: u64,
    fields: &ObservedSinkFields<'_>,
) -> Result<std::result::Result<SinkObserveMode, Response>> {
    let Some(existing) = existing else {
        return Ok(Ok(SinkObserveMode::InsertObserved));
    };
    if existing.observed_by_executor_id != executor_id {
        return Ok(Err(error_response(
            "sink_observer_mismatch",
            "Sink is owned by a different observer executor",
            403,
        )?));
    }
    if executor_generation < existing.observed_by_executor_generation {
        return Ok(Err(error_response(
            "sink_observer_generation_stale",
            "Observer executor generation cannot move backward",
            409,
        )?));
    }
    match existing.status.as_str() {
        "observed" => Ok(Ok(SinkObserveMode::UpdateObserved {
            prev_updated_at_ms: existing.updated_at_ms,
        })),
        "active" => {
            if !active_sink_fields_match(
                &existing,
                fields.input,
                fields.capability_revision,
                fields.authority_str,
                fields.transport_str,
            ) {
                return Ok(Err(error_response(
                    "active_sink_drift_requires_reactivation",
                    "Active sink identity or capabilities changed; operator must transition sink via draining/quarantined to observed before re-observation",
                    409,
                )?));
            }
            Ok(Ok(SinkObserveMode::RefreshActiveOnly {
                prev_updated_at_ms: existing.updated_at_ms,
            }))
        }
        "retired" => Ok(Err(error_response(
            "sink_retired_terminal",
            "Retired archive sinks are terminal and cannot accept observations",
            409,
        )?)),
        _ => Ok(Err(error_response(
            "sink_not_observable_in_current_status",
            "Draining or quarantined sinks must be transitioned to observed via :activate before re-observation",
            409,
        )?)),
    }
}

async fn persist_sink_observation(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    sink_id: &str,
    idempotency_key: &str,
    input: &ObserveArchiveSinkRequest,
    now_ms: u64,
) -> Result<Response> {
    let scope = format!("v2-archive-sink-observe:{sink_id}");
    let tags_json = serde_json::to_string(&input.tags)?;
    let authority_str = serde_json::to_value(input.authority_class)?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let transport_str = serde_json::to_value(input.transport_class)?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let computed_capability_revision =
        compute_sink_capability_revision(sink_id, input, &authority_str, &transport_str)?;
    if let Some(ref claimed) = input.capability_revision
        && claimed != &computed_capability_revision
    {
        return error_response(
            "invalid_sink_observation",
            "capability_revision must match server-computed canonical capability SHA-256 or be omitted",
            400,
        );
    }
    let request_hash = sha256_hex(serde_json::to_string(&json!({
        "executor_id": executor_id,
        "executor_generation": executor_generation,
        "sink_id": sink_id,
        "account_id": input.account_id,
        "physical_destination_key": input.physical_destination_key,
        "endpoint_generation": input.endpoint_generation,
        "capability_revision": computed_capability_revision,
        "authority_class": authority_str,
        "transport_class": transport_str,
        "failure_domain": input.failure_domain,
        "is_non_deletable_or_local": input.is_non_deletable_or_local,
        "uses_managed_third_party_issuer": input.uses_managed_third_party_issuer,
        "carrenc1_supported": input.carrenc1_supported,
        "max_encoded_pack_bytes": input.max_encoded_pack_bytes,
        "tags_json": tags_json,
        "observation_ttl_ms": input.observation_ttl_ms,
        "source_backup_destination_id": input.source_backup_destination_id,
        "source_destination_generation": input.source_destination_generation,
        "audit_reason": input.audit_reason
    }))?);
    if let Some(existing_idem) = find_idempotency(database, &scope, idempotency_key).await? {
        return replay_idempotency(&existing_idem, &request_hash);
    }
    let existing = load_existing_sink(database, sink_id).await?;
    let fields = ObservedSinkFields {
        input,
        capability_revision: &computed_capability_revision,
        authority_str: &authority_str,
        transport_str: &transport_str,
    };
    let mode = match select_observe_mode(existing, executor_id, executor_generation, &fields)? {
        Ok(mode) => mode,
        Err(resp) => return Ok(resp),
    };
    let write_ts_ms = match mode {
        SinkObserveMode::InsertObserved => now_ms,
        SinkObserveMode::UpdateObserved { prev_updated_at_ms }
        | SinkObserveMode::RefreshActiveOnly { prev_updated_at_ms } => {
            now_ms.max(prev_updated_at_ms.saturating_add(1))
        }
    };
    commit_sink_observation(
        database,
        &SinkObservationWrite {
            sink_id,
            executor_id,
            executor_generation,
            scope: &scope,
            idempotency_key,
            request_hash: &request_hash,
            capability_revision: &computed_capability_revision,
            authority_str: &authority_str,
            transport_str: &transport_str,
            tags_json: &tags_json,
            write_ts_ms,
            input,
            mode,
        },
    )
    .await
}

struct SinkObservationWrite<'a> {
    sink_id: &'a str,
    executor_id: &'a str,
    executor_generation: u64,
    scope: &'a str,
    idempotency_key: &'a str,
    request_hash: &'a str,
    capability_revision: &'a str,
    authority_str: &'a str,
    transport_str: &'a str,
    tags_json: &'a str,
    write_ts_ms: u64,
    input: &'a ObserveArchiveSinkRequest,
    mode: SinkObserveMode,
}

fn build_sink_observation_batch(
    database: &D1Database,
    w: &SinkObservationWrite<'_>,
    resulting_status: &str,
    response_json: &str,
    expires_at_ms: u64,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{}:{}", w.scope, w.idempotency_key))[..40]
    );
    let actor = format!("executor:{}", w.executor_id);
    Ok(vec![
        build_sink_observation_mutate_stmt(database, w)?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 )
                 SELECT ?1, ?2, 'observe_v2_archive_sink', 'v2_archive_sink', ?3, ?4, ?5
                  WHERE EXISTS (
                      SELECT 1 FROM v2_archive_sink_inventory
                       WHERE sink_id = ?3
                         AND status = ?6
                         AND capability_revision = ?7
                         AND updated_at_ms = ?5
                  )",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(&actor),
                value_string(w.sink_id),
                value_string(response_json),
                value_u64(w.write_ts_ms)?,
                value_string(resulting_status),
                value_string(w.capability_revision),
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records (
                     scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 )
                 SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                  WHERE EXISTS (
                      SELECT 1 FROM v2_archive_sink_inventory
                       WHERE sink_id = ?7
                         AND status = ?8
                         AND capability_revision = ?9
                         AND updated_at_ms = ?5
                  )",
            )
            .bind(&[
                value_string(w.scope),
                value_string(w.idempotency_key),
                value_string(w.request_hash),
                value_string(response_json),
                value_u64(w.write_ts_ms)?,
                value_u64(expires_at_ms)?,
                value_string(w.sink_id),
                value_string(resulting_status),
                value_string(w.capability_revision),
            ])?,
    ])
}

async fn commit_sink_observation(
    database: &D1Database,
    w: &SinkObservationWrite<'_>,
) -> Result<Response> {
    let resulting_status = match w.mode {
        SinkObserveMode::InsertObserved | SinkObserveMode::UpdateObserved { .. } => "observed",
        SinkObserveMode::RefreshActiveOnly { .. } => "active",
    };
    let expires_at_ms = w
        .write_ts_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let response_value = json!({
        "archive_sink_inventory": {
            "sink_id": w.sink_id,
            "observed_by_executor_id": w.executor_id,
            "observed_by_executor_generation": w.executor_generation,
            "physical_destination_key": w.input.physical_destination_key,
            "capability_revision": w.capability_revision,
            "status": resulting_status,
            "carrenc1_supported": w.input.carrenc1_supported,
            "observed_at_ms": w.write_ts_ms,
            "observation_ttl_ms": w.input.observation_ttl_ms
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let statements =
        build_sink_observation_batch(database, w, resulting_status, &response_json, expires_at_ms)?;
    match d1_compat::batch_changes(database, statements).await {
        Ok(changes) => {
            if changes.first().copied().unwrap_or(0) == 0 {
                return conflict_or_replay(
                    database,
                    w.scope,
                    w.idempotency_key,
                    w.request_hash,
                    "sink_observation_conflict",
                    "Concurrent archive sink transition or observation conflicted; re-read and retry",
                )
                .await;
            }
            json_response(&response_value, 200)
        }
        Err(error) => {
            if let Some(existing) = find_idempotency(database, w.scope, w.idempotency_key).await? {
                return replay_idempotency(&existing, w.request_hash);
            }
            let message = error.to_string();
            if message.contains("FOREIGN KEY") {
                return error_response(
                    "sink_source_destination_not_found",
                    "Referenced backup_destinations generation does not exist",
                    409,
                );
            }
            if message.contains("v2_archive_sink_inventory") || message.contains("UNIQUE") {
                return error_response(
                    "sink_observation_conflict",
                    "Concurrent archive sink observation conflicted",
                    409,
                );
            }
            Err(error)
        }
    }
}

fn build_sink_insert_stmt(
    database: &D1Database,
    w: &SinkObservationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO v2_archive_sink_inventory (
                 sink_id, observed_by_executor_id, observed_by_executor_generation,
                 account_id, physical_destination_key, endpoint_generation,
                 capability_revision, authority_class, transport_class, failure_domain,
                 is_non_deletable_or_local, uses_managed_third_party_issuer,
                 carrenc1_supported, max_encoded_pack_bytes, status, tags_json,
                 observed_at_ms, observation_ttl_ms, source_backup_destination_id,
                 source_destination_generation, activated_by, activated_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                       'observed', ?15, ?16, ?17, ?18, ?19, NULL, NULL, ?16)",
        )
        .bind(&[
            value_string(w.sink_id),
            value_string(w.executor_id),
            value_u64(w.executor_generation)?,
            value_string(&w.input.account_id),
            value_string(&w.input.physical_destination_key),
            value_string(&w.input.endpoint_generation),
            value_string(w.capability_revision),
            value_string(w.authority_str),
            value_string(w.transport_str),
            value_string(&w.input.failure_domain),
            value_u64(u64::from(w.input.is_non_deletable_or_local))?,
            value_u64(u64::from(w.input.uses_managed_third_party_issuer))?,
            value_u64(u64::from(w.input.carrenc1_supported))?,
            value_u64(w.input.max_encoded_pack_bytes)?,
            value_string(w.tags_json),
            value_u64(w.write_ts_ms)?,
            value_u64(w.input.observation_ttl_ms)?,
            value_opt_string(w.input.source_backup_destination_id.as_deref()),
            value_opt_string(w.input.source_destination_generation.as_deref()),
        ])
}

fn build_sink_update_observed_stmt(
    database: &D1Database,
    w: &SinkObservationWrite<'_>,
    prev_updated_at_ms: u64,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "UPDATE v2_archive_sink_inventory
                SET observed_by_executor_generation = ?2,
                    account_id = ?3,
                    physical_destination_key = ?4,
                    endpoint_generation = ?5,
                    capability_revision = ?6,
                    authority_class = ?7,
                    transport_class = ?8,
                    failure_domain = ?9,
                    is_non_deletable_or_local = ?10,
                    uses_managed_third_party_issuer = ?11,
                    carrenc1_supported = ?12,
                    max_encoded_pack_bytes = ?13,
                    tags_json = ?14,
                    observed_at_ms = ?15,
                    observation_ttl_ms = ?16,
                    source_backup_destination_id = ?17,
                    source_destination_generation = ?18,
                    updated_at_ms = ?15
              WHERE sink_id = ?1
                AND status = 'observed'
                AND observed_by_executor_id = ?19
                AND observed_by_executor_generation <= ?2
                AND updated_at_ms = ?20",
        )
        .bind(&[
            value_string(w.sink_id),
            value_u64(w.executor_generation)?,
            value_string(&w.input.account_id),
            value_string(&w.input.physical_destination_key),
            value_string(&w.input.endpoint_generation),
            value_string(w.capability_revision),
            value_string(w.authority_str),
            value_string(w.transport_str),
            value_string(&w.input.failure_domain),
            value_u64(u64::from(w.input.is_non_deletable_or_local))?,
            value_u64(u64::from(w.input.uses_managed_third_party_issuer))?,
            value_u64(u64::from(w.input.carrenc1_supported))?,
            value_u64(w.input.max_encoded_pack_bytes)?,
            value_string(w.tags_json),
            value_u64(w.write_ts_ms)?,
            value_u64(w.input.observation_ttl_ms)?,
            value_opt_string(w.input.source_backup_destination_id.as_deref()),
            value_opt_string(w.input.source_destination_generation.as_deref()),
            value_string(w.executor_id),
            value_u64(prev_updated_at_ms)?,
        ])
}

fn build_sink_observation_mutate_stmt(
    database: &D1Database,
    w: &SinkObservationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    match w.mode {
        SinkObserveMode::InsertObserved => build_sink_insert_stmt(database, w),
        SinkObserveMode::UpdateObserved { prev_updated_at_ms } => {
            build_sink_update_observed_stmt(database, w, prev_updated_at_ms)
        }
        SinkObserveMode::RefreshActiveOnly { prev_updated_at_ms } => database
            .prepare(
                "UPDATE v2_archive_sink_inventory
                    SET observed_by_executor_generation = ?2,
                        observed_at_ms = ?3,
                        observation_ttl_ms = ?4,
                        updated_at_ms = ?3
                  WHERE sink_id = ?1
                    AND status = 'active'
                    AND observed_by_executor_id = ?5
                    AND observed_by_executor_generation <= ?2
                    AND physical_destination_key = ?6
                    AND capability_revision = ?7
                    AND updated_at_ms = ?8",
            )
            .bind(&[
                value_string(w.sink_id),
                value_u64(w.executor_generation)?,
                value_u64(w.write_ts_ms)?,
                value_u64(w.input.observation_ttl_ms)?,
                value_string(w.executor_id),
                value_string(&w.input.physical_destination_key),
                value_string(w.capability_revision),
                value_u64(prev_updated_at_ms)?,
            ]),
    }
}

/// Validates the explicit finite state machine for operator transitions on
/// `v2_archive_sink_inventory`.
fn validate_sink_status_transition(
    current: &str,
    target: &str,
) -> std::result::Result<(), (&'static str, &'static str)> {
    if current == "retired" {
        return Err((
            "sink_retired_terminal",
            "Retired archive sinks are terminal and cannot transition to another status",
        ));
    }
    match (current, target) {
        ("observed" | "active", "active" | "draining" | "quarantined" | "retired")
        | (
            "draining" | "quarantined",
            "active" | "draining" | "quarantined" | "retired" | "observed",
        ) => Ok(()),
        _ => Err((
            "invalid_sink_status_transition",
            "Invalid archive sink status transition (transition active sinks via draining or quarantined before returning to observed)",
        )),
    }
}

async fn verify_sink_ready_for_activation(
    database: &D1Database,
    existing: &ExistingSinkRow,
    now_ms: u64,
) -> Result<std::result::Result<(), Response>> {
    if existing
        .observed_at_ms
        .saturating_add(existing.observation_ttl_ms)
        < now_ms
    {
        return Ok(Err(error_response(
            "sink_observation_stale",
            "Observed archive sink TTL has expired; fresh Hawk observation is required before activation",
            409,
        )?));
    }
    if let (Some(dest_id), Some(dest_gen)) = (
        existing.source_backup_destination_id.as_deref(),
        existing.source_destination_generation.as_deref(),
    ) {
        let dest = database
            .prepare(
                "SELECT status FROM backup_destinations
                  WHERE backup_destination_id = ?1 AND destination_generation = ?2",
            )
            .bind(&[value_string(dest_id), value_string(dest_gen)])?
            .first::<BackupDestStatusRow>(None)
            .await?;
        if dest.as_ref().map(|d| d.status.as_str()) != Some("active") {
            return Ok(Err(error_response(
                "sink_source_destination_inactive",
                "Linked backup_destinations generation is not active",
                409,
            )?));
        }
    }
    Ok(Ok(()))
}

/// Explicitly activate or transition an executor-observed V2 archive sink row
/// via atomic CAS after verifying its exact pinned
/// `(physical_destination_key, capability_revision)`, transition rules, and
/// observation freshness.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn activate_archive_sink(
    request: &mut Request,
    database: &D1Database,
    sink_id: &str,
) -> Result<Response> {
    let (idempotency_key, input) = match read_idempotent_json::<ActivateArchiveSinkRequest>(
        request,
        MAX_TUNABLES_BYTES,
        "invalid_sink_activation",
        "Archive sink activation payload is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(resp) => return Ok(resp),
    };
    if !matches!(
        input.target_status.as_str(),
        "active" | "draining" | "quarantined" | "retired" | "observed"
    ) || !valid_text_col(&input.expected_physical_destination_key, 256)
        || !valid_hex64(&input.expected_capability_revision)
        || !valid_audit_reason(&input.audit_reason)
    {
        return error_response(
            "invalid_sink_activation",
            "expected_physical_destination_key, expected_capability_revision, target_status, or audit_reason is invalid",
            400,
        );
    }
    let scope = format!("v2-archive-sink-activate:{sink_id}");
    let request_hash = sha256_hex(serde_json::to_string(&json!({
        "sink_id": sink_id,
        "expected_physical_destination_key": input.expected_physical_destination_key,
        "expected_capability_revision": input.expected_capability_revision,
        "target_status": input.target_status,
        "audit_reason": input.audit_reason
    }))?);
    if let Some(existing_idem) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing_idem, &request_hash);
    }
    let Some(existing) = load_existing_sink(database, sink_id).await? else {
        return error_response(
            "v2_archive_sink_not_found",
            "Archive sink has not been observed by an authorized executor",
            404,
        );
    };
    if let Err((code, msg)) =
        validate_sink_status_transition(&existing.status, &input.target_status)
    {
        return error_response(code, msg, 409);
    }
    if existing.physical_destination_key != input.expected_physical_destination_key
        || existing.capability_revision != input.expected_capability_revision
    {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "sink_activation_expectation_mismatch",
            "Observed physical_destination_key or capability_revision does not match pinned activation expectations",
        )
        .await;
    }
    let now_ms = Date::now().as_millis();
    if input.target_status == "active"
        && let Err(resp) = verify_sink_ready_for_activation(database, &existing, now_ms).await?
    {
        return Ok(resp);
    }
    commit_sink_activation(
        database,
        sink_id,
        &existing,
        &input,
        &scope,
        &idempotency_key,
        &request_hash,
        now_ms,
    )
    .await
}

struct SinkActivationBatch<'a> {
    sink_id: &'a str,
    existing: &'a ExistingSinkRow,
    input: &'a ActivateArchiveSinkRequest,
    scope: &'a str,
    idempotency_key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    write_ts_ms: u64,
    expires_at_ms: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "single atomic D1 batch updates sink status, audit, idempotency, and queued repair blocking"
)]
fn build_sink_activation_batch(
    database: &D1Database,
    b: &SinkActivationBatch<'_>,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{}:{}", b.scope, b.idempotency_key))[..40]
    );
    let mut statements = vec![
        database
            .prepare(
                "UPDATE v2_archive_sink_inventory
                    SET status = ?2,
                        activated_by = CASE WHEN ?2 = 'observed' THEN NULL ELSE 'control-api-token' END,
                        activated_at_ms = CASE WHEN ?2 = 'observed' THEN NULL ELSE ?3 END,
                        updated_at_ms = ?3
                  WHERE sink_id = ?1
                    AND status = ?4
                    AND physical_destination_key = ?5
                    AND capability_revision = ?6
                    AND observed_at_ms = ?7
                    AND observed_by_executor_id = ?8
                    AND observed_by_executor_generation = ?9
                    AND updated_at_ms = ?10",
            )
            .bind(&[
                value_string(b.sink_id),
                value_string(&b.input.target_status),
                value_u64(b.write_ts_ms)?,
                value_string(&b.existing.status),
                value_string(&b.input.expected_physical_destination_key),
                value_string(&b.input.expected_capability_revision),
                value_u64(b.existing.observed_at_ms)?,
                value_string(&b.existing.observed_by_executor_id),
                value_u64(b.existing.observed_by_executor_generation)?,
                value_u64(b.existing.updated_at_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 )
                 SELECT ?1, 'control-api-token', 'activate_v2_archive_sink',
                        'v2_archive_sink', ?2, ?3, ?4
                  WHERE EXISTS (
                      SELECT 1 FROM v2_archive_sink_inventory
                       WHERE sink_id = ?2
                         AND status = ?5
                         AND physical_destination_key = ?6
                         AND capability_revision = ?7
                         AND observed_at_ms = ?8
                         AND updated_at_ms = ?4
                  )",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(b.sink_id),
                value_string(b.response_json),
                value_u64(b.write_ts_ms)?,
                value_string(&b.input.target_status),
                value_string(&b.input.expected_physical_destination_key),
                value_string(&b.input.expected_capability_revision),
                value_u64(b.existing.observed_at_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records (
                     scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 )
                 SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                  WHERE EXISTS (
                      SELECT 1 FROM v2_archive_sink_inventory
                       WHERE sink_id = ?7
                         AND status = ?8
                         AND physical_destination_key = ?9
                         AND capability_revision = ?10
                         AND observed_at_ms = ?11
                         AND updated_at_ms = ?5
                  )",
            )
            .bind(&[
                value_string(b.scope),
                value_string(b.idempotency_key),
                value_string(b.request_hash),
                value_string(b.response_json),
                value_u64(b.write_ts_ms)?,
                value_u64(b.expires_at_ms)?,
                value_string(b.sink_id),
                value_string(&b.input.target_status),
                value_string(&b.input.expected_physical_destination_key),
                value_string(&b.input.expected_capability_revision),
                value_u64(b.existing.observed_at_ms)?,
            ])?,
    ];
    if b.input.target_status != "active" {
        let blocked_reason = format!("sink_status_{}", b.input.target_status);
        statements.push(
            database
                .prepare(
                    "UPDATE tasks
                        SET state = 'blocked',
                            blocked_reason = ?2,
                            blocked_sink_id = ?1,
                            blocked_at_ms = ?3,
                            updated_at_ms = ?3
                      WHERE task_kind = 'backup.repair'
                        AND state IN ('pending', 'retry_wait')
                        AND EXISTS (
                            SELECT 1 FROM v2_backup_repair_tasks r
                             WHERE r.task_id = tasks.task_id
                               AND (r.target_sink_id = ?1 OR r.source_sink_id = ?1)
                        )
                        AND EXISTS (
                            SELECT 1 FROM v2_archive_sink_inventory s
                             WHERE s.sink_id = ?1
                               AND s.status = ?4
                               AND s.updated_at_ms = ?3
                        )",
                )
                .bind(&[
                    value_string(b.sink_id),
                    value_string(&blocked_reason),
                    value_u64(b.write_ts_ms)?,
                    value_string(&b.input.target_status),
                ])?,
        );
    }
    Ok(statements)
}

#[expect(
    clippy::too_many_arguments,
    reason = "single internal persistence helper for operator sink activation"
)]
async fn commit_sink_activation(
    database: &D1Database,
    sink_id: &str,
    existing: &ExistingSinkRow,
    input: &ActivateArchiveSinkRequest,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    now_ms: u64,
) -> Result<Response> {
    let write_ts_ms = now_ms.max(existing.updated_at_ms.saturating_add(1));
    let expires_at_ms = write_ts_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let returning_to_observed = input.target_status == "observed";
    let response_value = json!({
        "archive_sink_inventory": {
            "sink_id": sink_id,
            "observed_by_executor_id": existing.observed_by_executor_id,
            "physical_destination_key": existing.physical_destination_key,
            "capability_revision": existing.capability_revision,
            "status": input.target_status,
            "activated_by": if returning_to_observed { Value::Null } else { json!("control-api-token") },
            "activated_at_ms": if returning_to_observed { Value::Null } else { json!(write_ts_ms) }
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let statements = build_sink_activation_batch(
        database,
        &SinkActivationBatch {
            sink_id,
            existing,
            input,
            scope,
            idempotency_key,
            request_hash,
            response_json: &response_json,
            write_ts_ms,
            expires_at_ms,
        },
    )?;
    match d1_compat::batch_changes(database, statements).await {
        Ok(changes) => {
            if changes.first().copied().unwrap_or(0) == 0 {
                return conflict_or_replay(
                    database,
                    scope,
                    idempotency_key,
                    request_hash,
                    "sink_inventory_concurrent_conflict",
                    "Archive sink observation changed concurrently; re-read observation and retry activation",
                )
                .await;
            }
            json_response(&response_value, 200)
        }
        Err(error) => {
            if let Some(existing_idem) = find_idempotency(database, scope, idempotency_key).await? {
                return replay_idempotency(&existing_idem, request_hash);
            }
            if error.to_string().contains("UNIQUE")
                || error.to_string().contains("v2_archive_sink_inventory")
            {
                return error_response(
                    "sink_physical_identity_conflict",
                    "Another active logical sink already owns this physical_destination_key",
                    409,
                );
            }
            Err(error)
        }
    }
}

/// Read-only dry-run compiler preview returning the exact resolved principals,
/// selected placement sinks, and `approved_destinations_digest_hex` for review
/// prior to out-of-band approval. Performs zero D1 mutations.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn preview_dataset_policy(
    request: &mut Request,
    database: &D1Database,
    dataset_id: &str,
) -> Result<Response> {
    let body = request.text().await?;
    if body.len() > MAX_ACTIVATE_REQUEST_BYTES {
        return error_response(
            "request_too_large",
            "Dataset policy preview request exceeds size limit",
            413,
        );
    }
    let Ok(input) = serde_json::from_str::<PreviewDatasetPolicyRequest>(&body) else {
        return error_response(
            "invalid_dataset_policy",
            "Dataset policy preview payload is invalid",
            400,
        );
    };
    if !dataset_exists(database, dataset_id).await? {
        return error_response("dataset_not_found", "Dataset was not found", 404);
    }
    let now_ms = Date::now().as_millis();
    let (compiled, _) =
        match compile_against_authoritative_state(database, dataset_id, &input.spec, now_ms).await?
        {
            Ok(pair) => pair,
            Err(resp) => return Ok(resp),
        };
    let destinations_digest = compute_approved_destinations_digest(&compiled)
        .map_err(|err| worker::Error::RustError(err.to_string()))?;
    json_response(
        &json!({
            "dataset_policy_preview": {
                "dataset_id": dataset_id,
                "policy_content_digest_hex": compiled.policy_content_digest_hex,
                "hard_policy_digest_hex": compiled.hard_policy_digest_hex,
                "allowed_envelope_digest_hex": compiled.allowed_envelope_digest_hex,
                "approved_destinations_digest_hex": destinations_digest,
                "approved_sink_principals": compiled.approved_sink_principals,
                "selected_placement_sinks": compiled.selected_placement_sinks,
                "effective_policy": serde_json::to_value(&compiled)?
            }
        }),
        200,
    )
}

fn valid_approver_identity(value: &str) -> bool {
    let trimmed = value.trim();
    (3..=128).contains(&trimmed.len())
        && value.len() <= 128
        && trimmed != "control-api-token"
        && value != "control-api-token"
        && !value.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn validate_approval_request(
    input: &ApproveDatasetPolicyRequest,
) -> Result<std::result::Result<Option<String>, Response>> {
    if !valid_approval_ref(&input.approval_ref)
        || !valid_hex64(&input.expected_approved_destinations_digest_hex)
        || !valid_audit_reason(&input.audit_reason)
        || !valid_approver_identity(&input.approved_by)
        || !(MIN_APPROVAL_TTL_SECS..=MAX_APPROVAL_TTL_SECS).contains(&input.ttl_seconds)
        || input.expected_predecessor_seq > MAX_D1_SAFE_INTEGER
    {
        return Ok(Err(error_response(
            "invalid_dataset_policy_approval",
            "approval_ref, expected_approved_destinations_digest_hex, distinct approved_by (3..=128 chars), ttl_seconds (60..=86400), or audit_reason is invalid",
            400,
        )?));
    }
    match input.retrospective_scope {
        None => Ok(Ok(None)),
        Some(ref rs) => match compile_retrospective_scope_digest(rs) {
            Ok((_, d)) => Ok(Ok(Some(d))),
            Err(err) => Ok(Err(error_response(
                "invalid_retrospective_scope",
                &err.to_string(),
                400,
            )?)),
        },
    }
}

/// Record one cryptographically bound, append-only out-of-band approval grant
/// in `dataset_policy_approvals` tied to `(dataset_id, expected_predecessor_seq,
/// policy_content_digest_hex, approved_destinations_digest_hex,
/// retrospective_scope_digest_hex)` with distinct `approved_by`. Requires the
/// approver to pin `expected_approved_destinations_digest_hex` and echoes the
/// full `approved_sink_principals` and `selected_placement_sinks`.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn approve_dataset_policy(
    request: &mut Request,
    database: &D1Database,
    dataset_id: &str,
) -> Result<Response> {
    let (idempotency_key, input) = match read_idempotent_json::<ApproveDatasetPolicyRequest>(
        request,
        MAX_ACTIVATE_REQUEST_BYTES,
        "invalid_dataset_policy_approval",
        "Dataset policy approval payload is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(resp) => return Ok(resp),
    };
    let scope_digest = match validate_approval_request(&input)? {
        Ok(digest) => digest,
        Err(resp) => return Ok(resp),
    };
    let scope = format!("dataset-policy-approve:{dataset_id}");
    let request_hash = sha256_hex(serde_json::to_string(&json!({
        "dataset_id": dataset_id,
        "approval_ref": input.approval_ref,
        "expected_predecessor_seq": input.expected_predecessor_seq,
        "expected_approved_destinations_digest_hex": input.expected_approved_destinations_digest_hex,
        "spec": input.spec,
        "retrospective_scope_digest_hex": scope_digest,
        "approved_by": input.approved_by,
        "ttl_seconds": input.ttl_seconds,
        "audit_reason": input.audit_reason
    }))?);
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if !dataset_exists(database, dataset_id).await? {
        return error_response("dataset_not_found", "Dataset was not found", 404);
    }
    let current_seq = database
        .prepare("SELECT active_activation_seq FROM dataset_active_policies WHERE dataset_id = ?1")
        .bind(&[value_string(dataset_id)])?
        .first::<ActiveSeqRow>(None)
        .await?
        .map_or(0, |row| row.active_activation_seq);
    if current_seq != input.expected_predecessor_seq {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "dataset_policy_approval_predecessor_conflict",
            "expected_predecessor_seq does not match the dataset's active activation sequence",
        )
        .await;
    }
    let now_ms = Date::now().as_millis();
    let (compiled, _) =
        match compile_against_authoritative_state(database, dataset_id, &input.spec, now_ms).await?
        {
            Ok(pair) => pair,
            Err(resp) => return Ok(resp),
        };
    let destinations_digest = compute_approved_destinations_digest(&compiled)
        .map_err(|err| worker::Error::RustError(err.to_string()))?;
    if destinations_digest != input.expected_approved_destinations_digest_hex {
        return error_response(
            "approval_destinations_mismatch",
            "Live compiled approved_destinations_digest_hex does not match expected_approved_destinations_digest_hex",
            409,
        );
    }
    persist_dataset_policy_approval(
        database,
        &ApprovalPersist {
            dataset_id,
            scope: &scope,
            idempotency_key: &idempotency_key,
            request_hash: &request_hash,
            compiled_digest: &compiled.policy_content_digest_hex,
            destinations_digest: &destinations_digest,
            scope_digest: scope_digest.as_deref(),
            approved_sink_principals: &compiled.approved_sink_principals,
            selected_placement_sinks: &compiled.selected_placement_sinks,
            now_ms,
            input: &input,
        },
    )
    .await
}

struct ApprovalPersist<'a> {
    dataset_id: &'a str,
    scope: &'a str,
    idempotency_key: &'a str,
    request_hash: &'a str,
    compiled_digest: &'a str,
    destinations_digest: &'a str,
    scope_digest: Option<&'a str>,
    approved_sink_principals: &'a [ApprovedSinkPrincipal],
    selected_placement_sinks: &'a [String],
    now_ms: u64,
    input: &'a ApproveDatasetPolicyRequest,
}

async fn persist_dataset_policy_approval(
    database: &D1Database,
    p: &ApprovalPersist<'_>,
) -> Result<Response> {
    let approval_expires_ms = p
        .now_ms
        .checked_add(p.input.ttl_seconds.saturating_mul(1_000))
        .ok_or_else(|| worker::Error::RustError("approval expiry overflow".to_owned()))?;
    let idem_expires_ms = p
        .now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let response_value = json!({
        "dataset_policy_approval": {
            "approval_ref": p.input.approval_ref,
            "dataset_id": p.dataset_id,
            "expected_predecessor_seq": p.input.expected_predecessor_seq,
            "proposed_policy_content_digest_hex": p.compiled_digest,
            "approved_destinations_digest_hex": p.destinations_digest,
            "approved_sink_principals": p.approved_sink_principals,
            "selected_placement_sinks": p.selected_placement_sinks,
            "retrospective_scope_digest_hex": p.scope_digest,
            "approved_by": p.input.approved_by,
            "audit_reason": p.input.audit_reason,
            "approved_at_ms": p.now_ms,
            "expires_at_ms": approval_expires_ms
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{}:{}", p.scope, p.idempotency_key))[..40]
    );
    let statements = vec![
        database
            .prepare(
                "INSERT INTO dataset_policy_approvals (
                     approval_ref, dataset_id, expected_predecessor_seq,
                     proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                     retrospective_scope_digest_hex, approved_by, audit_reason,
                     approved_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .bind(&[
                value_string(&p.input.approval_ref),
                value_string(p.dataset_id),
                value_u64(p.input.expected_predecessor_seq)?,
                value_string(p.compiled_digest),
                value_string(p.destinations_digest),
                value_opt_string(p.scope_digest),
                value_string(&p.input.approved_by),
                value_string(&p.input.audit_reason),
                value_u64(p.now_ms)?,
                value_u64(approval_expires_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 ) VALUES (?1, ?2, 'approve_dataset_policy', 'dataset', ?3, ?4, ?5)",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(&p.input.approved_by),
                value_string(p.dataset_id),
                value_string(&response_json),
                value_u64(p.now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records (
                     scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)",
            )
            .bind(&[
                value_string(p.scope),
                value_string(p.idempotency_key),
                value_string(p.request_hash),
                value_string(&response_json),
                value_u64(p.now_ms)?,
                value_u64(idem_expires_ms)?,
            ])?,
    ];
    match d1_compat::batch_changes(database, statements).await {
        Ok(_) => json_response(&response_value, 201),
        Err(error) => {
            if let Some(existing) = find_idempotency(database, p.scope, p.idempotency_key).await? {
                return replay_idempotency(&existing, p.request_hash);
            }
            if error.to_string().contains("dataset_policy_approvals") {
                return error_response(
                    "dataset_policy_approval_conflict",
                    "approval_ref already exists",
                    409,
                );
            }
            Err(error)
        }
    }
}

/// Record an append-only audited legacy identity alias in
/// `dataset_legacy_identity_aliases`, binding an ineligible backfilled legacy
/// `archive_id` to its deterministic canonical `arch-<sha256[0..16]>` slug
/// (or audited slug for >128-byte IDs) so the dataset can cleanly adopt V2.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn adopt_legacy_dataset_identity(
    request: &mut Request,
    database: &D1Database,
    dataset_id: &str,
) -> Result<Response> {
    let (idempotency_key, input) = match read_idempotent_json::<AdoptLegacyIdentityRequest>(
        request,
        MAX_TUNABLES_BYTES,
        "invalid_legacy_identity_adoption",
        "Legacy identity adoption payload is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(resp) => return Ok(resp),
    };
    if !valid_approval_ref(&input.approval_ref)
        || !valid_approver_identity(&input.approved_by)
        || !valid_audit_reason(&input.audit_reason)
        || input.legacy_archive_id.trim().is_empty()
        || input.legacy_archive_id.chars().count() > 192
    {
        return error_response(
            "invalid_legacy_identity_adoption",
            "legacy_archive_id, approval_ref, distinct approved_by, or audit_reason is invalid",
            400,
        );
    }
    let canonical_slug = match resolve_legacy_alias_slug(&input) {
        Ok(slug) => slug,
        Err(resp) => return Ok(resp),
    };
    let scope = format!("dataset-legacy-identity-adopt:{dataset_id}");
    let request_hash = sha256_hex(serde_json::to_string(&json!({
        "dataset_id": dataset_id,
        "legacy_archive_id": input.legacy_archive_id,
        "canonical_physical_root_slug": canonical_slug,
        "approval_ref": input.approval_ref,
        "approved_by": input.approved_by,
        "audit_reason": input.audit_reason
    }))?);
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if !dataset_exists(database, dataset_id).await? {
        return error_response("dataset_not_found", "Dataset was not found", 404);
    }
    commit_legacy_identity_adoption(
        database,
        dataset_id,
        &canonical_slug,
        &input,
        &scope,
        &idempotency_key,
        &request_hash,
    )
    .await
}

fn resolve_legacy_alias_slug(
    input: &AdoptLegacyIdentityRequest,
) -> std::result::Result<String, Response> {
    if let Ok(derived) = canonical_physical_root_slug(&input.legacy_archive_id) {
        if let Some(ref expected) = input.expected_physical_root_slug
            && expected != &derived
        {
            return Err(error_response(
                "non_canonical_physical_root_slug",
                "expected_physical_root_slug must equal canonical_physical_root_slug(legacy_archive_id)",
                400,
            )
            .expect("error response"));
        }
        return Ok(derived);
    }
    let Some(ref explicit) = input.expected_physical_root_slug else {
        return Err(error_response(
            "invalid_legacy_identity_adoption",
            "Oversize or non-canonical legacy_archive_id requires explicit expected_physical_root_slug",
            400,
        )
        .expect("error response"));
    };
    if let Err(err) = validate_physical_root_slug(explicit) {
        return Err(
            error_response("invalid_physical_root_slug", &err.to_string(), 400)
                .expect("error response"),
        );
    }
    Ok(explicit.clone())
}

async fn commit_legacy_identity_adoption(
    database: &D1Database,
    dataset_id: &str,
    canonical_slug: &str,
    input: &AdoptLegacyIdentityRequest,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let expires_at_ms = now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let response_value = json!({
        "dataset_legacy_identity_alias": {
            "dataset_id": dataset_id,
            "legacy_archive_id": input.legacy_archive_id,
            "canonical_physical_root_slug": canonical_slug,
            "approval_ref": input.approval_ref,
            "approved_by": input.approved_by,
            "audit_reason": input.audit_reason,
            "created_at_ms": now_ms
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{scope}:{idempotency_key}"))[..40]
    );
    let statements = vec![
        database
            .prepare(
                "INSERT INTO dataset_legacy_identity_aliases (
                     dataset_id, legacy_archive_id, canonical_physical_root_slug,
                     approval_ref, approved_by, audit_reason, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .bind(&[
                value_string(dataset_id),
                value_string(&input.legacy_archive_id),
                value_string(canonical_slug),
                value_string(&input.approval_ref),
                value_string(&input.approved_by),
                value_string(&input.audit_reason),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 ) VALUES (?1, ?2, 'adopt_legacy_dataset_identity', 'dataset', ?3, ?4, ?5)",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(&input.approved_by),
                value_string(dataset_id),
                value_string(&response_json),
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
                value_string(scope),
                value_string(idempotency_key),
                value_string(request_hash),
                value_string(&response_json),
                value_u64(now_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
    ];
    match d1_compat::batch_changes(database, statements).await {
        Ok(_) => json_response(&response_value, 201),
        Err(error) => {
            if let Some(existing) = find_idempotency(database, scope, idempotency_key).await? {
                return replay_idempotency(&existing, request_hash);
            }
            if error
                .to_string()
                .contains("dataset_legacy_identity_aliases")
                || error.to_string().contains("UNIQUE")
            {
                return error_response(
                    "legacy_identity_adoption_conflict",
                    "Legacy archive is not an ineligible reservation, or alias conflicts with an existing identity",
                    409,
                );
            }
            Err(error)
        }
    }
}

/// Apply commit-confirmed routine scalar tuning strictly within the active
/// activation's `resolved_tunable_bounds`, updating `dataset_tunable_configs`
/// without growing `dataset_policy_activations` or changing digests.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn update_dataset_tunables(
    request: &mut Request,
    database: &D1Database,
    dataset_id: &str,
) -> Result<Response> {
    let (idempotency_key, input) = match read_idempotent_json::<UpdateDatasetTunablesRequest>(
        request,
        MAX_TUNABLES_BYTES,
        "invalid_dataset_tunables",
        "Dataset tunables payload is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(resp) => return Ok(resp),
    };
    if !valid_audit_reason(&input.audit_reason)
        || input.expected_activation_seq == 0
        || input.expected_config_revision >= MAX_D1_SAFE_INTEGER
    {
        return error_response(
            "invalid_dataset_tunables",
            "expected_activation_seq, expected_config_revision, or audit_reason is invalid",
            400,
        );
    }
    let tunables_json = serde_json::to_string(&input.tunables)?;
    if tunables_json.len() > MAX_TUNABLES_BYTES {
        return error_response(
            "invalid_dataset_tunables",
            "tunables payload exceeds 16 KiB limit",
            400,
        );
    }
    let scope = format!("dataset-policy-tunables:{dataset_id}");
    let request_hash = sha256_hex(serde_json::to_string(&json!({
        "dataset_id": dataset_id,
        "expected_activation_seq": input.expected_activation_seq,
        "expected_config_revision": input.expected_config_revision,
        "tunables_json": tunables_json,
        "audit_reason": input.audit_reason
    }))?);
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if !dataset_exists(database, dataset_id).await? {
        return error_response("dataset_not_found", "Dataset was not found", 404);
    }
    let Some(target) = database
        .prepare(
            "SELECT a.active_activation_seq, a.active_allowed_envelope_digest_hex,
                    r.payload_json,
                    COALESCE(t.config_revision, 0) AS current_config_revision
               FROM dataset_active_policies a
               JOIN policy_and_topology_revisions r
                 ON r.record_kind = 'effective_dataset_policy'
                AND r.content_digest_hex = a.active_policy_content_digest_hex
               LEFT JOIN dataset_tunable_configs t
                 ON t.dataset_id = a.dataset_id
              WHERE a.dataset_id = ?1",
        )
        .bind(&[value_string(dataset_id)])?
        .first::<ActiveTunablesTargetRow>(None)
        .await?
    else {
        return error_response(
            "dataset_policy_not_active",
            "Dataset has no active V2 policy to tune",
            409,
        );
    };
    if target.active_activation_seq != input.expected_activation_seq
        || target.current_config_revision != input.expected_config_revision
    {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "dataset_tunables_conflict",
            "expected_activation_seq or expected_config_revision does not match active state",
        )
        .await;
    }
    let effective: EffectiveDatasetPolicy = serde_json::from_str(&target.payload_json)?;
    if let Err(err) = validate_applied_tunables_against_policy(&effective, &input.tunables) {
        return error_response("tunable_out_of_envelope", &err.to_string(), 400);
    }
    persist_tunables(
        database,
        dataset_id,
        &target,
        &tunables_json,
        &input,
        &scope,
        &idempotency_key,
        &request_hash,
    )
    .await
}

fn build_tunables_mutate_statement(
    database: &D1Database,
    dataset_id: &str,
    target: &ActiveTunablesTargetRow,
    next_rev: u64,
    tunables_json: &str,
    audit_reason: &str,
    now_ms: u64,
) -> Result<worker::d1::D1PreparedStatement> {
    let sql = if next_rev == 1 {
        "INSERT INTO dataset_tunable_configs (
             dataset_id, activation_seq, allowed_envelope_digest_hex,
             config_revision, tunables_json, updated_by, audit_reason, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'control-api-token', ?6, ?7)"
    } else {
        "UPDATE dataset_tunable_configs
            SET activation_seq = ?2,
                allowed_envelope_digest_hex = ?3,
                config_revision = ?4,
                tunables_json = ?5,
                updated_by = 'control-api-token',
                audit_reason = ?6,
                updated_at_ms = ?7
          WHERE dataset_id = ?1"
    };
    database.prepare(sql).bind(&[
        value_string(dataset_id),
        value_u64(target.active_activation_seq)?,
        value_string(&target.active_allowed_envelope_digest_hex),
        value_u64(next_rev)?,
        value_string(tunables_json),
        value_string(audit_reason),
        value_u64(now_ms)?,
    ])
}

#[expect(
    clippy::too_many_arguments,
    reason = "single internal persistence helper for commit-confirmed dataset_tunable_configs"
)]
async fn persist_tunables(
    database: &D1Database,
    dataset_id: &str,
    target: &ActiveTunablesTargetRow,
    tunables_json: &str,
    input: &UpdateDatasetTunablesRequest,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
) -> Result<Response> {
    let next_rev = input.expected_config_revision + 1;
    let now_ms = Date::now().as_millis();
    let expires_at_ms = now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let response_value = json!({
        "dataset_tunable_config": {
            "dataset_id": dataset_id,
            "activation_seq": target.active_activation_seq,
            "allowed_envelope_digest_hex": target.active_allowed_envelope_digest_hex,
            "config_revision": next_rev,
            "tunables": serde_json::to_value(&input.tunables)?,
            "audit_reason": input.audit_reason,
            "updated_at_ms": now_ms
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{scope}:{idempotency_key}"))[..40]
    );
    let mutate_stmt = build_tunables_mutate_statement(
        database,
        dataset_id,
        target,
        next_rev,
        tunables_json,
        &input.audit_reason,
        now_ms,
    )?;
    let statements = vec![
        mutate_stmt,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 ) VALUES (?1, 'control-api-token', 'update_dataset_tunables',
                           'dataset', ?2, ?3, ?4)",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(dataset_id),
                value_string(&response_json),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records (
                     scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, 200, ?4, ?5, ?6)",
            )
            .bind(&[
                value_string(scope),
                value_string(idempotency_key),
                value_string(request_hash),
                value_string(&response_json),
                value_u64(now_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
    ];
    match d1_compat::batch_changes(database, statements).await {
        Ok(_) => json_response(&response_value, 200),
        Err(error) => {
            if let Some(existing) = find_idempotency(database, scope, idempotency_key).await? {
                return replay_idempotency(&existing, request_hash);
            }
            if error.to_string().contains("dataset_tunable_configs") {
                return error_response(
                    "dataset_tunables_conflict",
                    "Concurrent dataset tunables update conflicted",
                    409,
                );
            }
            Err(error)
        }
    }
}

/// Serializable pending revocation fence item returned by `GET active`.
#[derive(Deserialize, Serialize)]
pub(crate) struct PendingFenceView {
    pub(crate) fence_id: String,
    pub(crate) activation_seq: u64,
    pub(crate) policy_epoch_at_commit: u64,
    pub(crate) reader_kind: String,
    pub(crate) reader_id: String,
    pub(crate) state: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_observe_request() -> ObserveArchiveSinkRequest {
        let mut tags = BTreeMap::new();
        tags.insert("tier".to_owned(), "cloud".to_owned());
        tags.insert("region".to_owned(), "global".to_owned());
        ObserveArchiveSinkRequest {
            account_id: "acct-google-01".to_owned(),
            physical_destination_key: "gdrive:drive-01:root-main".to_owned(),
            endpoint_generation: "gen-g1".to_owned(),
            capability_revision: None,
            authority_class: SinkAuthorityClass::AuthoritativeBackup,
            transport_class: SinkTransportClass::CloudApi,
            failure_domain: "cloud:google".to_owned(),
            is_non_deletable_or_local: false,
            uses_managed_third_party_issuer: false,
            carrenc1_supported: true,
            max_encoded_pack_bytes: 1_073_741_824,
            tags,
            observation_ttl_ms: 3_600_000,
            source_backup_destination_id: None,
            source_destination_generation: None,
            audit_reason: "Unit test observation for gdrive-main".to_owned(),
        }
    }

    #[test]
    fn capability_revision_is_deterministic_and_covers_all_capability_fields() {
        let base = sample_observe_request();
        let d_base = compute_sink_capability_revision(
            "gdrive-main",
            &base,
            "authoritative_backup",
            "cloud_api",
        )
        .expect("digest");
        assert!(valid_hex64(&d_base));

        // Identical fields with different TTL/audit_reason keep same capability_revision
        let mut same = sample_observe_request();
        same.observation_ttl_ms = 600_000;
        same.audit_reason = "Different refresh audit reason text".to_owned();
        assert_eq!(
            d_base,
            compute_sink_capability_revision(
                "gdrive-main",
                &same,
                "authoritative_backup",
                "cloud_api"
            )
            .expect("digest")
        );

        // Mutating ANY capability/identity/tag/linked-destination field MUST change digest
        let mutations: [fn(&mut ObserveArchiveSinkRequest); 10] = [
            |r| r.account_id = "acct-google-02".to_owned(),
            |r| r.physical_destination_key = "gdrive:drive-02:root-main".to_owned(),
            |r| r.endpoint_generation = "gen-g2".to_owned(),
            |r| r.failure_domain = "cloud:other".to_owned(),
            |r| r.is_non_deletable_or_local = true,
            |r| r.uses_managed_third_party_issuer = true,
            |r| r.carrenc1_supported = false,
            |r| r.max_encoded_pack_bytes = 536_870_912,
            |r| {
                r.tags.insert("tier".to_owned(), "cold".to_owned());
            },
            |r| {
                r.source_backup_destination_id = Some("dest-1".to_owned());
                r.source_destination_generation = Some("gen-1".to_owned());
            },
        ];
        for mutate in mutations {
            let mut m = sample_observe_request();
            mutate(&mut m);
            let dm = compute_sink_capability_revision(
                "gdrive-main",
                &m,
                "authoritative_backup",
                "cloud_api",
            )
            .expect("digest");
            assert_ne!(
                d_base, dm,
                "capability digest must change on capability drift"
            );
        }
        assert_ne!(
            d_base,
            compute_sink_capability_revision("gdrive-main", &base, "consumer_only", "cloud_api")
                .expect("digest")
        );
        assert_ne!(
            d_base,
            compute_sink_capability_revision(
                "gdrive-main",
                &base,
                "authoritative_backup",
                "local_archive"
            )
            .expect("digest")
        );
    }

    #[test]
    fn active_sink_fields_match_accepts_reordered_tags_json_and_rejects_drift() {
        let input = sample_observe_request();
        let cap_rev = compute_sink_capability_revision(
            "gdrive-main",
            &input,
            "authoritative_backup",
            "cloud_api",
        )
        .expect("digest");
        let make_row = |tags_json: &str| ExistingSinkRow {
            observed_by_executor_id: "hawk".to_owned(),
            observed_by_executor_generation: 1,
            account_id: input.account_id.clone(),
            physical_destination_key: input.physical_destination_key.clone(),
            endpoint_generation: input.endpoint_generation.clone(),
            capability_revision: cap_rev.clone(),
            authority_class: "authoritative_backup".to_owned(),
            transport_class: "cloud_api".to_owned(),
            failure_domain: input.failure_domain.clone(),
            is_non_deletable_or_local: 0,
            uses_managed_third_party_issuer: 0,
            carrenc1_supported: 1,
            max_encoded_pack_bytes: input.max_encoded_pack_bytes,
            status: "active".to_owned(),
            tags_json: tags_json.to_owned(),
            observed_at_ms: 1_000,
            observation_ttl_ms: 86_400_000,
            source_backup_destination_id: None,
            source_destination_generation: None,
            updated_at_ms: 1_000,
        };

        // Canonical key order matches.
        assert!(active_sink_fields_match(
            &make_row(r#"{"region":"global","tier":"cloud"}"#),
            &input,
            &cap_rev,
            "authoritative_backup",
            "cloud_api",
        ));
        // Equivalent JSON object with non-alphabetical key order also matches.
        assert!(active_sink_fields_match(
            &make_row(r#"{"tier":"cloud","region":"global"}"#),
            &input,
            &cap_rev,
            "authoritative_backup",
            "cloud_api",
        ));
        // Drift in values, keys, or malformed JSON fails closed.
        for bad in [
            r#"{"tier":"cold","region":"global"}"#,
            r#"{"tier":"cloud"}"#,
            r#"{"tier":"cloud","region":"global","extra":"1"}"#,
            "not-json",
            r#"["region","tier"]"#,
        ] {
            assert!(
                !active_sink_fields_match(
                    &make_row(bad),
                    &input,
                    &cap_rev,
                    "authoritative_backup",
                    "cloud_api",
                ),
                "expected mismatch for tags_json={bad}"
            );
        }
    }

    #[test]
    fn sink_status_transition_matrix_enforces_terminal_retired_and_reobserve_path() {
        // Observed can transition to active/draining/quarantined/retired, not self
        for target in ["active", "draining", "quarantined", "retired"] {
            assert!(validate_sink_status_transition("observed", target).is_ok());
        }
        assert!(validate_sink_status_transition("observed", "observed").is_err());

        // Active cannot jump straight to observed without draining/quarantining first
        assert!(validate_sink_status_transition("active", "observed").is_err());
        for target in ["active", "draining", "quarantined", "retired"] {
            assert!(validate_sink_status_transition("active", target).is_ok());
        }

        // Draining and quarantined CAN transition to observed to unlock re-observation
        for cur in ["draining", "quarantined"] {
            for target in ["active", "draining", "quarantined", "retired", "observed"] {
                assert!(validate_sink_status_transition(cur, target).is_ok());
            }
        }

        // Retired is strictly terminal
        for target in ["observed", "active", "draining", "quarantined", "retired"] {
            let err = validate_sink_status_transition("retired", target).unwrap_err();
            assert_eq!(err.0, "sink_retired_terminal");
        }
    }
}

/// Default-off Phase 2 policy helpers. P2-03/P2-11 will call these through the
/// separate shadow enrollment interface; the live authoritative handlers
/// intentionally never dispatch to this module.
#[allow(
    dead_code,
    reason = "consumed by the separately owned shadow enrollment route"
)]
pub(crate) mod shadow {
    use super::{
        BTreeMap, BTreeSet, D1Database, Deserialize, Result, RevisionRow, Serialize, Sha256,
        TopologyLegPolicy, TopologySpec, canonical_physical_root_slug,
        compile_topology_spec_digest, load_fresh_authoritative_inventory, value_string,
    };
    use carrack_backup_contract::dataset_policy::{
        CompiledShadowPolicy, Replayability, ShadowArchiveIdentity, ShadowDatasetPolicySpec,
        ShadowSourceIdentity, compile_shadow_dataset_policy,
    };
    use sha2::Digest as _;

    #[derive(Deserialize)]
    struct EnrollmentRow {
        dataset_id: String,
        archive_id: String,
        physical_root_slug: String,
        source_dataset_id: String,
        source_archive_id: String,
        source_root_slug: String,
        stream_id: String,
        replayability: Replayability,
        max_baseline_pairs: u64,
        activation_seq: u64,
        policy_revision: u64,
    }

    /// Approval scope for a preview of the independent compiler. The capture
    /// limit and current revision are part of the reviewed request, not
    /// inferred from the later observed baseline count.
    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ShadowPolicyPreview {
        pub(crate) enrollment_id: String,
        pub(crate) expected_activation_seq: u64,
        pub(crate) expected_policy_revision: u64,
        pub(crate) max_baseline_pairs: u64,
        pub(crate) compiled: CompiledShadowPolicy,
    }

    impl ShadowPolicyPreview {
        pub(crate) fn digest_hex(&self) -> Result<String> {
            let mut hash = Sha256::new();
            hash.update(b"carrack-shadow-policy-preview/v1\0");
            hash.update(serde_json::to_vec(self)?);
            Ok(hex::encode(hash.finalize()))
        }
    }

    async fn load_shadow_topologies(
        database: &D1Database,
        legs: &[TopologyLegPolicy],
    ) -> Result<BTreeMap<String, TopologySpec>> {
        let digests: BTreeSet<&str> = legs
            .iter()
            .map(TopologyLegPolicy::topology_revision_digest_hex)
            .collect();
        if digests.is_empty() {
            return Ok(BTreeMap::new());
        }
        let rows = database
            .prepare(
                "SELECT record_key,content_digest_hex,schema_id,payload_json,
                        created_by,audit_reason,created_at_ms
                   FROM policy_and_topology_revisions
                  WHERE record_kind='topology_spec'
                    AND content_digest_hex IN (SELECT value FROM json_each(?1))",
            )
            .bind(&[value_string(&serde_json::to_string(&digests)?)])?
            .all()
            .await?
            .results::<RevisionRow>()?;
        let mut specs = BTreeMap::new();
        for row in rows {
            let spec: TopologySpec = serde_json::from_str(&row.payload_json)?;
            let digest = compile_topology_spec_digest(&spec)
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            if digest != row.content_digest_hex {
                return Err(worker::Error::RustError(
                    "shadow topology revision digest drift".to_owned(),
                ));
            }
            specs.insert(digest, spec);
        }
        Ok(specs)
    }

    /// Recompile from current D1 identities, verified source registration,
    /// sink inventory and immutable topology revisions. This is a read only
    /// preview; it does not capture receipts, activate policy or enable work.
    pub(crate) async fn compile_shadow_preview(
        database: &D1Database,
        enrollment_id: &str,
        spec: &ShadowDatasetPolicySpec,
        now_ms: u64,
    ) -> Result<ShadowPolicyPreview> {
        const SHADOW_PREVIEW_SQL: &str = "SELECT e.dataset_id,e.archive_id,e.physical_root_slug,e.source_dataset_id,
                        e.source_archive_id,e.source_root_slug,e.stream_id,e.replayability,
                        e.max_baseline_pairs+e.extra_pairs AS max_baseline_pairs,COALESCE(c.activation_seq,0) AS activation_seq,
                        COALESCE(c.revision,0) AS policy_revision
                   FROM v2_shadow_enrollments e
                   JOIN segment_stream_sources s ON s.stream_id=e.stream_id AND s.dataset_id=e.source_dataset_id
                   JOIN datasets d ON d.dataset_id=s.dataset_id
                   JOIN sources p ON p.source_id=d.source_id
                   JOIN dataset_identity_reservations r ON r.reservation_kind='dataset_archive'
                        AND r.scope_id='*' AND r.dataset_id=e.dataset_id AND r.archive_id=e.archive_id
                        AND r.physical_root_slug=e.physical_root_slug
                   LEFT JOIN v2_shadow_current_policies c USING(enrollment_id)
                  WHERE e.enrollment_id=?1 AND s.state='active' AND d.status='active'
                    AND (p.provider_kind='hyperliquid' OR (p.source_id='hyperliquid' AND p.provider_kind='s3-compatible')) AND p.status='active'
                    AND COALESCE(c.state,'active')!='closed'";
        let row = database
            .prepare(SHADOW_PREVIEW_SQL)
            .bind(&[value_string(enrollment_id)])?
            .first::<EnrollmentRow>(None)
            .await?
            .ok_or_else(|| {
                worker::Error::RustError("unregistered or closed shadow enrollment".to_owned())
            })?;
        let identity = ShadowArchiveIdentity {
            dataset_id: row.dataset_id,
            archive_id: row.archive_id,
            physical_root_slug: row.physical_root_slug,
        };
        let expected_slug = canonical_physical_root_slug(&identity.archive_id)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        if identity.physical_root_slug != expected_slug {
            return Err(worker::Error::RustError(
                "shadow reservation must use canonical physical root".to_owned(),
            ));
        }
        let source = ShadowSourceIdentity {
            identity: ShadowArchiveIdentity {
                dataset_id: row.source_dataset_id,
                archive_id: row.source_archive_id,
                physical_root_slug: row.source_root_slug,
            },
            stream_id: row.stream_id,
            replayability: row.replayability,
        };
        let inventory = load_fresh_authoritative_inventory(database, now_ms).await?;
        let topologies = load_shadow_topologies(database, &spec.scheduling.topology_legs).await?;
        let compiled =
            compile_shadow_dataset_policy(spec, &source, &identity, &inventory, &topologies)
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
        Ok(ShadowPolicyPreview {
            enrollment_id: enrollment_id.to_owned(),
            expected_activation_seq: row.activation_seq,
            expected_policy_revision: row.policy_revision,
            max_baseline_pairs: row.max_baseline_pairs,
            compiled,
        })
    }
}
