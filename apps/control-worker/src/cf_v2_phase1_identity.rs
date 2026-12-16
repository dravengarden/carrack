//! Canary-only identity, staging task and metadata health surfaces.

use carrack_backup_pack::{KeyringDriftReport, key_id_set_digest_from_parts};
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::{Env, Request, Response, Result};

use crate::cf_v2_phase1_common::{
    CANARY_ID, DAY_MS, Mutation, Presence, digest, enabled, invalid, object_plan,
};
use crate::cf_v2_rollout_budget::{self as budget, Charge};
use crate::dataset_policy_support::{
    json_response, sha256_hex, valid_audit_reason, value_string, value_u64,
};
use crate::http::error_response;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapRequest {
    dataset_id: String,
    audit_reason: String,
}

pub(crate) async fn bootstrap(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (m, input) = match Mutation::read::<BootstrapRequest>(request, "v2:identity", 8192).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !enabled(env, &input.dataset_id) || !valid_audit_reason(&input.audit_reason) {
        return error_response(
            "canary_identity_scope",
            "Only the exact configured canary identity may be created",
            409,
        );
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    let scope_digest = sha256_hex("carrack-v2-canary-local-source/v1");
    let existing = db
        .prepare(
            "SELECT
        (SELECT COUNT(*) FROM sources WHERE source_id='src-canary-v2-google-001')+
        (SELECT COUNT(*) FROM datasets WHERE dataset_id='canary-v2-google-001')+
        (SELECT COUNT(*) FROM catalogs WHERE catalog_id='cat-canary-v2-google-001') AS count",
        )
        .first::<u64>(Some("count"))
        .await?
        .ok_or_else(|| invalid("Cannot inspect canary identity"))?;
    if existing > 0 {
        let exact=db.prepare("SELECT 1 AS allowed FROM sources s JOIN datasets d USING(source_id) JOIN catalogs c USING(dataset_id)
            WHERE s.source_id='src-canary-v2-google-001' AND s.name=s.source_id AND s.provider_kind='fixture' AND s.status='active'
            AND d.dataset_id='canary-v2-google-001' AND d.name=d.dataset_id AND d.source_region='hawk'
            AND d.sync_policy_json='{}' AND d.policy_generation=1 AND d.status='active'
            AND c.catalog_id='cat-canary-v2-google-001' AND c.source_bucket='local-canary'
            AND c.source_scope_digest_hex=?1 AND c.policy_generation=1 AND c.active_generation=1
            AND c.committed_sequence=0 AND c.committed_state_root_hex IS NULL AND c.state='active'
            AND NOT EXISTS (SELECT 1 FROM backup_sets b WHERE b.dataset_id=d.dataset_id)
            AND NOT EXISTS (SELECT 1 FROM dataset_retention_owners o WHERE o.dataset_id=d.dataset_id)")
            .bind(&[value_string(&scope_digest)])?.first::<Presence>(None).await?.is_some();
        if existing != 3 || !exact {
            return error_response(
                "canary_identity_conflict",
                "A preexisting identity differs from the approved fixture",
                409,
            );
        }
    }
    let mut writes = Vec::new();
    if existing == 0 {
        writes.push(db.prepare("INSERT INTO sources(source_id,name,provider_kind,status,created_at_ms,updated_at_ms)
            VALUES ('src-canary-v2-google-001','src-canary-v2-google-001','fixture','active',?1,?1)")
            .bind(&[value_u64(now)?])?);
        writes.push(db.prepare("INSERT INTO datasets(dataset_id,source_id,name,source_region,sync_policy_json,policy_generation,status,created_at_ms,updated_at_ms)
            VALUES ('canary-v2-google-001','src-canary-v2-google-001','canary-v2-google-001','hawk','{}',1,'active',?1,?1)")
            .bind(&[value_u64(now)?])?);
        writes.push(db.prepare("INSERT INTO catalogs(catalog_id,dataset_id,source_bucket,source_scope_digest_hex,policy_generation,active_generation,committed_sequence,committed_state_root_hex,state,created_at_ms,updated_at_ms)
            VALUES ('cat-canary-v2-google-001','canary-v2-google-001','local-canary',?1,1,1,0,NULL,'active',?2,?2)")
            .bind(&[value_string(&scope_digest),value_u64(now)?])?);
    }
    writes.push(budget::operation_statement(
        db,
        1,
        &format!("bootstrap:{}", m.identity()),
        &Charge::coordination()?,
        now,
    )?);
    m.complete(db,writes,"v2_canary_identity_bootstrapped",CANARY_ID,&input.audit_reason,now,
        &json!({"source_id":"src-canary-v2-google-001","dataset_id":CANARY_ID,"catalog_id":"cat-canary-v2-google-001",
        "archive_id":CANARY_ID,"physical_root_slug":CANARY_ID,"created":existing==0})).await
}

pub(crate) async fn canary_grants_enabled(
    env: &Env,
    db: &D1Database,
    dataset: &str,
) -> Result<bool> {
    if !enabled(env, dataset)
        || !env
            .var("CARRACK_V2_CANARY_TRACKED_GRANTS_ENABLED")
            .is_ok_and(|v| v.to_string() == "true")
    {
        return Ok(false);
    }
    Ok(db.prepare("SELECT 1 AS allowed FROM v2_canary_grant_capability WHERE dataset_id='canary-v2-google-001'").first::<Presence>(None).await?.is_some())
}

pub(crate) async fn get_canary_capability(env: &Env, db: &D1Database) -> Result<Response> {
    let row=db.prepare("SELECT enabled_at_ms FROM v2_canary_grant_capability WHERE dataset_id='canary-v2-google-001'")
        .first::<u64>(Some("enabled_at_ms")).await?;
    json_response(
        &json!({"dataset_id":CANARY_ID,"enabled":canary_grants_enabled(env,db,CANARY_ID).await?,"enabled_at_ms":row}),
        200,
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EnableCapability {
    audit_reason: String,
}
pub(crate) async fn enable_canary_capability(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (m, input) =
        match Mutation::read::<EnableCapability>(request, "v2:canary:enable-grants", 4096).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    if !enabled(env, CANARY_ID)
        || !env
            .var("CARRACK_V2_CANARY_TRACKED_GRANTS_ENABLED")
            .is_ok_and(|v| v.to_string() == "true")
        || !valid_audit_reason(&input.audit_reason)
    {
        return error_response(
            "canary_capability_scope",
            "Fixed canary capability configuration and reason required",
            409,
        );
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    let write = db
        .prepare(
            "INSERT INTO v2_canary_grant_capability(dataset_id,enabled_at_ms,actor,audit_reason)
        VALUES('canary-v2-google-001',?1,'control-api-token',?2)",
        )
        .bind(&[value_u64(now)?, value_string(&input.audit_reason)])?;
    m.complete(
        db,
        vec![write],
        "v2_canary_tracked_grants_enabled",
        CANARY_ID,
        &input.audit_reason,
        now,
        &json!({"dataset_id":CANARY_ID,"enabled":true,"enabled_at_ms":now}),
    )
    .await
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OpenTaskRequest {
    ordinals: Vec<String>,
    audit_reason: String,
}

#[derive(Serialize)]
struct PlanBinding {
    ordinal: String,
    plan_binding_digest_hex: String,
}

#[derive(Serialize)]
struct StageSpec {
    dataset_id: String,
    generation_seq: u64,
    ordinals: Vec<String>,
    plan_bindings: Vec<PlanBinding>,
}

#[expect(
    clippy::too_many_lines,
    reason = "task, placement and immutable side spec are inserted atomically"
)]
pub(crate) async fn open_staging_task(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    dataset: &str,
    seq: u64,
    now: u64,
) -> Result<Response> {
    let scope = format!("v2:stage-task:{dataset}:{seq}");
    let (m, input) = match Mutation::read::<OpenTaskRequest>(request, &scope, 32_768).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !enabled(env, dataset)
        || seq != 1
        || !valid_audit_reason(&input.audit_reason)
        || input.ordinals.is_empty()
        || input.ordinals.len() > 24
        || input
            .ordinals
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != input.ordinals.len()
    {
        return error_response(
            "invalid_canary_staging_task",
            "Exact 1–24 distinct frozen ordinals required",
            409,
        );
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    let Some(executor_generation)=db.prepare("SELECT generation FROM executors WHERE executor_id='hawk' AND status='ready' AND kind='hawk'")
        .first::<u64>(Some("generation")).await? else {
        return error_response("hawk_unavailable","Current Hawk executor must be ready",409);
    };
    let mut plan_bindings = Vec::with_capacity(input.ordinals.len());
    let mut source_bytes = 0u64;
    for ordinal in &input.ordinals {
        let Some(p) = object_plan(db, dataset, seq, ordinal).await? else {
            return error_response("canary_ordinal_missing", "Ordinal not in frozen plan", 409);
        };
        source_bytes = source_bytes
            .checked_add(p.plaintext_bytes)
            .ok_or_else(|| invalid("V2 staging size overflow"))?;
        plan_bindings.push(PlanBinding {
            ordinal: ordinal.clone(),
            plan_binding_digest_hex: p.plan_binding_digest_hex,
        });
    }
    let spec = StageSpec {
        dataset_id: dataset.to_owned(),
        generation_seq: seq,
        ordinals: input.ordinals.clone(),
        plan_bindings,
    };
    let spec_json = serde_json::to_string(&spec)?;
    let task_digest = sha256_hex(&spec_json);
    let deadline = now
        .checked_add(2 * DAY_MS)
        .ok_or_else(|| invalid("V2 task deadline overflow"))?;
    let task_id = format!("task_{}", &m.identity()[..40]);
    let task=db.prepare("INSERT INTO tasks(task_id,task_kind,task_schema,source,dataset,source_region,observation_id,
        member_set_root_hex,member_count,source_bytes,destination_bytes_limit,network_bytes_limit,runtime_limit_ms,not_before_ms,
        deadline_ms,state,selected_executor_id,selected_executor_generation,placement_plan_digest_hex,frozen_plan_digest_hex,
        idempotency_key,created_by,audit_reason,created_at_ms,updated_at_ms)
        VALUES(?1,'v2.stage',1,'src-canary-v2-google-001',?2,'hawk',?3,?4,?5,?6,?6,?7,172800000,?8,?9,
            'pending','hawk',?10,?4,?4,?11,'control-api-token',?12,?8,?8)")
        .bind(&[value_string(&task_id),value_string(dataset),value_string(&format!("v2-generation:{seq}")),
            value_string(&task_digest),value_u64(u64::try_from(spec.ordinals.len()).unwrap_or(0))?,value_u64(source_bytes)?,
            value_u64(source_bytes.saturating_mul(2))?,value_u64(now)?,value_u64(deadline)?,value_u64(executor_generation)?,
            value_string(&m.identity()),value_string(&input.audit_reason)])?;
    let placement=db.prepare("INSERT INTO placement_plans(placement_plan_id,task_id,planner_revision,input_digest_hex,
        selected_executor_id,selected_executor_generation,allowance_reservation_id,allowance_requirement,decision,explanation_json,created_at_ms,expires_at_ms)
        VALUES(?1,?2,'v2-phase1',?3,'hawk',?4,NULL,'none','selected','{}',?5,?6)")
        .bind(&[value_string(&format!("placement_{}",&m.identity()[..40])),value_string(&task_id),value_string(&task_digest),
            value_u64(executor_generation)?,value_u64(now)?,value_u64(deadline)?])?;
    let side=db.prepare("INSERT INTO v2_stage_task_specs(task_id,dataset_id,generation_seq,executor_id,executor_generation,deadline_ms,
        spec_kind,spec_schema,spec_json,spec_sha256_hex,created_at_ms)
        VALUES(?1,?2,?3,'hawk',?4,?5,'v2.stage',1,?6,?7,?8)")
        .bind(&[value_string(&task_id),value_string(dataset),value_u64(seq)?,value_u64(executor_generation)?,value_u64(deadline)?,
            value_string(&spec_json),value_string(&task_digest),value_u64(now)?])?;
    let charge = match budget::admit(
        db,
        env,
        dataset,
        Some(seq),
        &format!("stage-task:{}", m.identity()),
        &Charge::coordination()?,
        now,
    )
    .await?
    {
        Ok(Some(v)) => v,
        Ok(None) => return Err(invalid("Canary task needs admitted charge")),
        Err(r) => return Ok(r),
    };
    m.complete(
        db,
        vec![charge, task, placement, side],
        "v2_staging_task_opened",
        &task_id,
        &input.audit_reason,
        now,
        &json!({
            "task_id":task_id,"dataset_id":dataset,"generation_seq":seq,"ordinals":spec.ordinals,
            "deadline_ms":deadline,"frozen_plan_digest_hex":task_digest
        }),
    )
    .await
}

#[derive(Serialize, Deserialize)]
struct AttestedKey {
    key_id: String,
    status: String,
    created_at_ms: u64,
    attested_at_ms: u64,
    issuer_pubkey_hex: String,
}
#[derive(Serialize, Deserialize)]
struct KeyMode {
    mode: String,
    cutover_epoch: u64,
    attestation_issuer_pubkey_hex: Option<String>,
}

async fn attested(db: &D1Database) -> Result<(KeyMode, Vec<AttestedKey>)> {
    let mode=db.prepare("SELECT mode,cutover_epoch,attestation_issuer_pubkey_hex FROM crypto_keyring_cutover_state WHERE singleton=1")
        .first::<KeyMode>(None).await?.ok_or_else(||invalid("Keyring mode unavailable"))?;
    let keys = db
        .prepare(
            "SELECT key_id,status,created_at_ms,attested_at_ms,issuer_pubkey_hex
        FROM crypto_attested_archive_keys WHERE archive_id='canary-v2-google-001' ORDER BY key_id",
        )
        .all()
        .await?
        .results::<AttestedKey>()?;
    Ok((mode, keys))
}

pub(crate) async fn get_attested_keys(
    request: &Request,
    env: &Env,
    db: &D1Database,
) -> Result<Response> {
    let url = request.url()?;
    let query = url.query_pairs().collect::<Vec<_>>();
    if !matches!(query.as_slice(),[(name,id)] if name=="archive_id"&&enabled(env,id)) {
        return error_response(
            "invalid_keyring_archive",
            "Exact configured canary archive required",
            409,
        );
    }
    let (mode, keys) = attested(db).await?;
    json_response(
        &json!({"archive_id":CANARY_ID,"mode":mode.mode,"cutover_epoch":mode.cutover_epoch,"keys":keys}),
        200,
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyAuditRequest {
    archive_id: String,
    anchor: carrack_backup_pack::recovery_v2::KeyringAnchor,
    anchor_sha256_hex: String,
    control_key_id_set_digest_hex: String,
    crypto_drift_result: Option<KeyringDriftReport>,
    status: String,
    observed_at_ms: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
struct AuditHead {
    anchor_seq: u64,
    anchor_sha256_hex: String,
    observed_at_ms: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "metadata-only audit establishes exact escrow, attested key set and fresh head"
)]
pub(crate) async fn post_keyring_audit(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (m, input) =
        match Mutation::read::<KeyAuditRequest>(request, "v2:keyring-audit", 65_536).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    let a = &input.anchor;
    if !enabled(env, &input.archive_id)
        || a.archive_id != input.archive_id
        || !valid_audit_reason(&input.audit_reason)
        || a.anchor_seq == 0
        || a.key_ids.is_empty()
        || a.key_ids.len() > 128
        || a.key_ids.windows(2).any(|pair| pair[0] >= pair[1])
        || !digest(&a.key_id_set_digest)
        || !digest(&a.export_sha256_hex)
        || !digest(&input.control_key_id_set_digest_hex)
        || input.anchor_sha256_hex != sha256_hex(serde_json::to_vec(a)?)
        || !matches!(input.status.as_str(), "clean" | "failed")
        || input.observed_at_ms == 0
        || input.observed_at_ms > now.saturating_add(15_000)
        || input.observed_at_ms.saturating_add(900_000) < now
    {
        if enabled(env, &input.archive_id) {
            crate::d1_compat::batch_changes(
                db,
                budget::hold_statements(
                    db,
                    "keyring_audit",
                    Some(CANARY_ID),
                    "Invalid or mismatched offline keyring anchor observation",
                    "control-api-token",
                    now,
                    Some(&format!("keyring-invalid:{}", m.identity())),
                )?,
            )
            .await?;
        }
        return error_response(
            "invalid_keyring_audit",
            "Malformed anchor metadata or observation timestamp",
            400,
        );
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    let anchor_digest = key_id_set_digest_from_parts(
        CANARY_ID,
        &a.ed25519_verify_public_key_b64,
        &a.key_ids.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .ok();
    let (mode, keys) = attested(db).await?;
    let key_ids = keys.iter().map(|k| k.key_id.as_str()).collect::<Vec<_>>();
    let control_digest =
        key_id_set_digest_from_parts(CANARY_ID, &a.ed25519_verify_public_key_b64, &key_ids).ok();
    let issuer = mode.attestation_issuer_pubkey_hex.unwrap_or_default();
    let head=db.prepare("SELECT anchor_seq,anchor_sha256_hex,observed_at_ms FROM v2_keyring_audits
        WHERE archive_id='canary-v2-google-001' AND status='clean' ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1").first::<AuditHead>(None).await?;
    let monotonic = head.map_or(a.anchor_seq == 1, |h| {
        a.anchor_seq >= h.anchor_seq
            && a.anchor_seq <= h.anchor_seq + 1
            && input.observed_at_ms > h.observed_at_ms
            && (a.anchor_seq != h.anchor_seq || input.anchor_sha256_hex == h.anchor_sha256_hex)
    });
    let ids_json = serde_json::to_string(&a.key_ids)?;
    let escrow=db.prepare("SELECT receipt_id FROM recovery_verification_receipts r WHERE archive_id='canary-v2-google-001'
        AND receipt_kind='key_backup_verified_receipt' AND export_bundle_sha256=?1 AND key_id_set_digest_hex=?2 AND key_ids_json=?3
        AND offline_copy_count>=2 AND EXISTS (SELECT 1 FROM json_each(offline_failure_domains_json) WHERE lower(value)='falcon')
        AND EXISTS (SELECT 1 FROM json_each(offline_failure_domains_json) WHERE lower(value)='macbook-air')
        AND NOT EXISTS (SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=r.archive_id AND k.created_at_ms>r.verified_at_ms)
        ORDER BY verified_at_ms,receipt_id LIMIT 1").bind(&[value_string(&a.export_sha256_hex),value_string(&a.key_id_set_digest),value_string(&ids_json)])?
        .first::<String>(Some("receipt_id")).await?;
    let drift_clean = input.crypto_drift_result.as_ref().is_some_and(|r| {
        r.archive_id == CANARY_ID
            && r.is_clean
            && r.missing_key_ids.is_empty()
            && r.unexpected_key_ids.is_empty()
            && r.corrupted_key_ids.is_empty()
            && r.observed_key_id_set_digest_hex.as_ref() == Some(&a.key_id_set_digest)
            && r.expected_key_id_set_digest_hex == a.key_id_set_digest
    });
    let clean = input.status == "clean"
        && monotonic
        && escrow.is_some()
        && mode.mode == "crypto_attested_only"
        && carrack_cf_data_plane::auth::decode_p256_verifying_key_hex(&issuer).is_ok()
        && keys.iter().all(|k| k.issuer_pubkey_hex == issuer)
        && anchor_digest.as_ref() == Some(&a.key_id_set_digest)
        && control_digest.as_ref() == Some(&a.key_id_set_digest)
        && input.control_key_id_set_digest_hex == a.key_id_set_digest
        && drift_clean;
    let status = if clean { "clean" } else { "failed" };
    // A failed attempt cannot replace an already accepted anchor sequence.
    // Keep failure evidence and hold, but never establish a new trusted head.
    let audit_id = format!("audit_keyring_{}", m.identity());
    let insert=db.prepare("INSERT INTO v2_keyring_audits(audit_id,archive_id,anchor_seq,anchor_sha256_hex,key_ids_json,
        anchor_key_id_set_digest_hex,control_key_id_set_digest_hex,issuer_pubkey_hex,crypto_drift_json,status,observed_at_ms,recorded_at_ms,actor,audit_reason,export_sha256_hex,key_backup_receipt_id)
        VALUES(?1,'canary-v2-google-001',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'control-api-token',?12,?13,?14)")
        .bind(&[value_string(&audit_id),value_u64(a.anchor_seq)?,value_string(&input.anchor_sha256_hex),value_string(&ids_json),
            value_string(&a.key_id_set_digest),value_string(control_digest.as_deref().unwrap_or(&input.control_key_id_set_digest_hex)),
            value_string(&issuer),value_string(&serde_json::to_string(&input.crypto_drift_result)?),value_string(status),
            value_u64(input.observed_at_ms)?,value_u64(now)?,value_string(&input.audit_reason),value_string(&a.export_sha256_hex),
            crate::dataset_policy_support::value_opt_string(if clean {escrow.as_deref()} else {None})])?;
    let charge = budget::operation_statement(
        db,
        1,
        &format!("keyring-audit:{}", m.identity()),
        &Charge::coordination()?,
        now,
    )?;
    let mut writes = vec![insert, charge];
    if !clean {
        writes.extend(budget::hold_statements(
            db,
            "keyring_audit",
            Some(CANARY_ID),
            "Control, escrow anchor, or Crypto key audit disagrees",
            "control-api-token",
            now,
            Some(&format!("keyring-audit:{}", m.identity())),
        )?);
    }
    m.complete(db,writes,"v2_keyring_audit",CANARY_ID,&input.audit_reason,now,&json!({
        "audit_id":audit_id,"status":status,"anchor_seq":a.anchor_seq,"observed_at_ms":input.observed_at_ms,
        "key_backup_receipt_id":if clean {escrow.as_deref()} else {None},"export_sha256_hex":a.export_sha256_hex
    })).await
}

#[derive(Serialize, Deserialize)]
pub(crate) struct V1Health {
    pub server_now_ms: u64,
    pub reconcile_telemetry_age_ms: Option<u64>,
    pub v1_automation_failures_2h: u64,
    pub oldest_queued_v1_task_age_ms: u64,
    pub v1_deadline_at_risk_count: u64,
}

impl V1Health {
    pub(crate) fn clear(&self) -> bool {
        self.reconcile_telemetry_age_ms
            .is_some_and(|age| age <= 900_000)
            && self.v1_automation_failures_2h == 0
            && self.oldest_queued_v1_task_age_ms <= 1_800_000
            && self.v1_deadline_at_risk_count == 0
    }
}

// Plan v3.1 G5: count only *unleased queued* V1 work (`pending`,
// `retry_wait`) for both the oldest-queued age and the imminent-or-overdue
// deadline risk. Parked `blocked` rows and resting `verified`/
// `output_uploaded` results are not starved work, and leased/running tasks
// are already being served; counting them wedged the gate permanently.
pub(crate) const V1_HEALTH_SQL: &str = "SELECT ?1 AS server_now_ms,
        (SELECT CASE WHEN MAX(reconciled_at_ms)<=?1 THEN ?1-MAX(reconciled_at_ms) ELSE NULL END FROM telemetry_reconciliation_runs) AS reconcile_telemetry_age_ms,
        (SELECT COUNT(*) FROM automation_runs WHERE state='failed' AND COALESCE(completed_at_ms,created_at_ms)>=?1-7200000) AS v1_automation_failures_2h,
        COALESCE((SELECT ?1-MIN(created_at_ms) FROM tasks WHERE task_kind NOT LIKE 'v2.%' AND task_kind!='backup.repair' AND dataset!='canary-v2-google-001'
            AND state IN ('pending','retry_wait') AND not_before_ms<=?1 AND created_at_ms<=?1),0) AS oldest_queued_v1_task_age_ms,
        (SELECT COUNT(*) FROM tasks WHERE task_kind NOT LIKE 'v2.%' AND task_kind!='backup.repair' AND dataset!='canary-v2-google-001'
            AND state IN ('pending','retry_wait') AND deadline_ms<=?1+3600000) AS v1_deadline_at_risk_count";

pub(crate) async fn v1_health(db: &D1Database, now: u64) -> Result<V1Health> {
    db.prepare(V1_HEALTH_SQL)
        .bind(&[value_u64(now)?])?
        .first(None)
        .await?
        .ok_or_else(|| invalid("V1 health facts unavailable"))
}

pub(crate) async fn executor_v1_health(
    request: &mut Request,
    db: &D1Database,
    executor_id: &str,
    now: u64,
) -> Result<Response> {
    if request.method() != worker::Method::Get {
        return error_response("method_not_allowed", "V1 health is read only", 405);
    }
    let crate::executor_auth::ExecutorAuthResult::Authenticated(auth) =
        crate::executor_auth::verify_executor_request(request, db, now).await?
    else {
        return error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        );
    };
    if auth.executor_id != executor_id {
        return error_response(
            "executor_identity_mismatch",
            "Executor identity mismatch",
            403,
        );
    }
    let facts = v1_health(db, now).await?;
    json_response(&serde_json::to_value(facts)?, 200)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v1_health_counts_only_unleased_queued_v1_work() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE telemetry_reconciliation_runs(reconciled_at_ms);
            INSERT INTO telemetry_reconciliation_runs VALUES(10000000);
            CREATE TABLE automation_runs(state,completed_at_ms,created_at_ms);
            CREATE TABLE tasks(task_kind,dataset,state,created_at_ms,not_before_ms,deadline_ms);",
        )
        .unwrap();
        let facts = || {
            db.query_row(V1_HEALTH_SQL, [10_000_000i64], |r| {
                Ok(V1Health {
                    server_now_ms: u64::try_from(r.get::<_, i64>(0)?).unwrap(),
                    reconcile_telemetry_age_ms: r
                        .get::<_, Option<i64>>(1)?
                        .map(|v| u64::try_from(v).unwrap()),
                    v1_automation_failures_2h: u64::try_from(r.get::<_, i64>(2)?).unwrap(),
                    oldest_queued_v1_task_age_ms: u64::try_from(r.get::<_, i64>(3)?).unwrap(),
                    v1_deadline_at_risk_count: u64::try_from(r.get::<_, i64>(4)?).unwrap(),
                })
            })
            .unwrap()
        };
        assert!(facts().clear());
        // Historical parked, resting and already-served rows (including long
        // overdue ones) are neither queued nor unleased deadline risk.
        for state in [
            "blocked",
            "verified",
            "output_uploaded",
            "leased",
            "running",
            "committed",
            "failed",
        ] {
            db.execute(
                "INSERT INTO tasks VALUES('catalog.raw_transfer','v1',?1,1000,1000,2000)",
                [state],
            )
            .unwrap();
            db.execute(
                "INSERT INTO tasks VALUES('segment.stream.seal','v1',?1,9000000,9000000,10000001)",
                [state],
            )
            .unwrap();
        }
        let f = facts();
        assert_eq!(f.oldest_queued_v1_task_age_ms, 0);
        assert_eq!(f.v1_deadline_at_risk_count, 0);
        assert!(f.clear());
        // Unleased queued work counts for age once eligible, and for both
        // imminent (within 1 h) and overdue deadlines.
        for state in ["pending", "retry_wait"] {
            db.execute(
                "DELETE FROM tasks WHERE state IN ('pending','retry_wait')",
                [],
            )
            .unwrap();
            db.execute(
                "INSERT INTO tasks VALUES('catalog.raw_transfer','v1',?1,8000000,8000000,20000000)",
                [state],
            )
            .unwrap();
            assert_eq!(facts().oldest_queued_v1_task_age_ms, 2_000_000);
            assert_eq!(facts().v1_deadline_at_risk_count, 0);
            assert!(!facts().clear());
            db.execute(
                "UPDATE tasks SET deadline_ms=13600000 WHERE state=?1",
                [state],
            )
            .unwrap();
            assert_eq!(facts().v1_deadline_at_risk_count, 1);
            db.execute(
                "UPDATE tasks SET deadline_ms=5000000 WHERE state=?1",
                [state],
            )
            .unwrap();
            assert_eq!(facts().v1_deadline_at_risk_count, 1);
            assert!(!facts().clear());
            // Not yet eligible (future not_before): no queue age, but a
            // deadline within the hour still pauses V2.
            db.execute(
                "UPDATE tasks SET not_before_ms=10000500, created_at_ms=9999000, deadline_ms=10000600 WHERE state=?1",
                [state],
            )
            .unwrap();
            assert_eq!(facts().oldest_queued_v1_task_age_ms, 0);
            assert_eq!(facts().v1_deadline_at_risk_count, 1);
            db.execute(
                "UPDATE tasks SET deadline_ms=13600001 WHERE state=?1",
                [state],
            )
            .unwrap();
            assert!(facts().clear());
        }
        // V2 and canary work never counts.
        db.execute(
            "DELETE FROM tasks WHERE state IN ('pending','retry_wait')",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO tasks VALUES('v2.stage','canary-v2-google-001','pending',8000000,8000000,10000001)",[]).unwrap();
        db.execute(
            "INSERT INTO tasks VALUES('backup.repair','v1','pending',8000000,8000000,10000001)",
            [],
        )
        .unwrap();
        assert!(facts().clear());
    }
}

/// Shared attested metadata, but independent shadow escrow and capability
/// authority. Never fall back to the historical plaintext key registry.
#[allow(
    dead_code,
    reason = "P2-11 wires shadow health; P2-05/P2-08 use exact escrow bindings"
)]
pub(crate) mod shadow {
    use super::{AttestedKey, KeyMode, KeyringDriftReport, key_id_set_digest_from_parts};
    use crate::cf_v2_phase1_common::{
        digest, invalid,
        shadow::{self as common, ACTOR, Operation, require, safe_id},
    };
    use crate::dataset_policy_support::{value_opt_string, value_string, value_u64};
    use carrack_backup_pack::recovery_v2::KeyringAnchor;
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use worker::{Request, Response, Result, d1::D1Database};

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct KeyringAuditRequest {
        pub(crate) enrollment_id: String,
        pub(crate) expected_latest_audit_id: Option<String>,
        pub(crate) key_backup_receipt_id: String,
        pub(crate) anchor: KeyringAnchor,
        pub(crate) anchor_sha256_hex: String,
        pub(crate) crypto_drift_result: KeyringDriftReport,
        pub(crate) observed_at_ms: u64,
        pub(crate) audit_reason: String,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    pub(crate) struct EscrowBinding {
        pub(crate) audit_id: String,
        pub(crate) key_backup_receipt_id: String,
        pub(crate) key_id_set_digest_hex: String,
        pub(crate) key_ids_json: String,
        pub(crate) export_sha256_hex: String,
        pub(crate) issuer_pubkey_hex: String,
        pub(crate) grant_revision: u64,
    }

    impl EscrowBinding {
        pub(crate) fn key_ids(&self) -> Result<Vec<String>> {
            Ok(serde_json::from_str(&self.key_ids_json)?)
        }

        pub(crate) fn bind_reservation(
            &self,
            db: &D1Database,
            reservation_id: &str,
        ) -> Result<worker::d1::D1PreparedStatement> {
            db.prepare("INSERT INTO v2_shadow_generation_escrow_bindings(reservation_id,audit_id,key_backup_receipt_id,key_id_set_digest_hex,grant_revision)
                VALUES(?1,?2,?3,?4,?5)")
                .bind(&[value_string(reservation_id),value_string(&self.audit_id),value_string(&self.key_backup_receipt_id),
                    value_string(&self.key_id_set_digest_hex),value_u64(self.grant_revision)?])
        }
    }

    /// Strictly fresh (<36 h and <24 h, never future), exact current
    /// metadata. The D1 reservation/commit guards repeat these probes in
    /// the accepting transaction.
    pub(crate) async fn fresh_escrow(
        db: &D1Database,
        enrollment: &str,
        activation_seq: u64,
    ) -> Result<EscrowBinding> {
        db.prepare("SELECT k.audit_id,k.key_backup_receipt_id,k.key_id_set_digest_hex,k.key_ids_json,k.export_sha256_hex,k.issuer_pubkey_hex,s.grant_revision
             FROM v2_shadow_fresh_keyring k JOIN v2_shadow_fresh_sink s USING(enrollment_id)
             JOIN recovery_verification_receipts r ON r.receipt_id=k.key_backup_receipt_id
             JOIN v2_shadow_policy_activations a ON a.enrollment_id=k.enrollment_id AND a.activation_seq=s.activation_seq
             JOIN v2_archive_sink_inventory inventory ON inventory.sink_id=a.sink_id
             WHERE k.enrollment_id=?1 AND s.activation_seq=?2 AND r.offline_copy_count>=2
               AND inventory.uses_managed_third_party_issuer=0 AND inventory.max_encoded_pack_bytes>=a.max_encoded_object_bytes
               AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.kind='health' AND (h.enrollment_id=?1 OR h.enrollment_id IS NULL))")
            .bind(&[value_string(enrollment),value_u64(activation_seq)?])?.first::<EscrowBinding>(None).await?
            .ok_or_else(||invalid("Fresh shadow keyring, two-domain escrow and credential health required"))
    }

    #[derive(Deserialize)]
    struct PreviousAudit {
        audit_id: String,
        key_id_set_digest_hex: String,
        key_ids_json: String,
        observed_at_ms: u64,
        anchor_sha256_hex: String,
        anchor_seq: Option<u64>,
    }

    fn fresh_observation(observed: u64, now: u64, max_age: u64) -> bool {
        observed > 0 && observed <= now && now - observed < max_age
    }

    fn drift_clean(input: &KeyringAuditRequest) -> bool {
        let drift = &input.crypto_drift_result;
        let anchor = &input.anchor;
        drift.archive_id == anchor.archive_id
            && drift.is_clean
            && drift.missing_key_ids.is_empty()
            && drift.unexpected_key_ids.is_empty()
            && drift.corrupted_key_ids.is_empty()
            && drift.observed_key_id_set_digest_hex.as_deref()
                == Some(anchor.key_id_set_digest.as_str())
            && drift.expected_key_id_set_digest_hex == anchor.key_id_set_digest
    }

    fn stable_anchor(prior: Option<PreviousAudit>, input: &KeyringAuditRequest) -> Result<bool> {
        let anchor = &input.anchor;
        Ok(if let Some(prior) = prior {
            let ids: Vec<String> = serde_json::from_str(&prior.key_ids_json)?;
            let refs = ids.iter().map(String::as_str).collect::<Vec<_>>();
            let monotonic = prior.anchor_seq.map_or(
                input.anchor_sha256_hex == prior.anchor_sha256_hex,
                |seq| {
                    (anchor.anchor_seq == seq && input.anchor_sha256_hex == prior.anchor_sha256_hex)
                        || seq.checked_add(1) == Some(anchor.anchor_seq)
                },
            );
            monotonic
                && ids.iter().all(|id| anchor.key_ids.contains(id))
                && key_id_set_digest_from_parts(
                    &anchor.archive_id,
                    &anchor.ed25519_verify_public_key_b64,
                    &refs,
                )
                .ok()
                .as_ref()
                    == Some(&prior.key_id_set_digest_hex)
        } else {
            true
        })
    }

    /// Authenticated operator records the result of the independent Crypto
    /// two-way audit against the offline anchor, not an arbitrary key list.
    /// Failed drift evidence becomes a latest held audit (not clean).
    pub(crate) async fn record_audit(
        db: &D1Database,
        key: &str,
        input: &KeyringAuditRequest,
    ) -> Result<Value> {
        let op = Operation::new(
            &format!("keyring:audit:{}", input.enrollment_id),
            key,
            input,
        )?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        common::valid_reason(&input.audit_reason)?;
        let now = common::now(db).await?;
        let anchor = &input.anchor;
        require(
            safe_id(&input.enrollment_id)
                && safe_id(&input.key_backup_receipt_id)
                && anchor.validate().is_ok()
                && anchor.key_ids.len() <= 256
                && digest(&input.anchor_sha256_hex)
                && common::canonical_digest(anchor)? == input.anchor_sha256_hex
                && fresh_observation(input.observed_at_ms, now, 15 * 60_000),
            "Invalid shadow offline anchor or drift observation timestamp",
        )?;
        let ids_json = serde_json::to_string(&anchor.key_ids)?;
        // This lookup does not contain key bytes. The key-set digest also
        // commits the independently escrowed archive signing public key.
        require(db.prepare("SELECT r.receipt_id FROM v2_shadow_enrollments e
          JOIN recovery_verification_receipts r ON r.archive_id=e.archive_id
          WHERE e.enrollment_id=?1 AND e.archive_id=?2 AND r.receipt_id=?3 AND r.receipt_kind='key_backup_verified_receipt'
              AND r.key_id_set_digest_hex=?4 AND r.export_bundle_sha256=?5 AND r.key_ids_json=?6 AND r.offline_copy_count>=2
              AND e.custody_domain_a IN (SELECT lower(trim(value)) FROM json_each(r.offline_failure_domains_json))
              AND e.custody_domain_b IN (SELECT lower(trim(value)) FROM json_each(r.offline_failure_domains_json))
              AND NOT EXISTS(SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=e.archive_id AND k.key_id IN (SELECT value FROM json_each(?6)) AND k.created_at_ms>r.verified_at_ms)")
            .bind(&[value_string(&input.enrollment_id),value_string(&anchor.archive_id),value_string(&input.key_backup_receipt_id),
                value_string(&anchor.key_id_set_digest),value_string(&anchor.export_sha256_hex),value_string(&ids_json)])?
            .first::<String>(Some("receipt_id")).await?.is_some(),
            "Shadow escrow does not bind exact historical keys, signer and independent custody")?;
        let mode=db.prepare("SELECT mode,cutover_epoch,attestation_issuer_pubkey_hex FROM crypto_keyring_cutover_state WHERE singleton=1")
            .first::<KeyMode>(None).await?.ok_or_else(||invalid("Attested keyring is unavailable"))?;
        let issuer = mode
            .attestation_issuer_pubkey_hex
            .as_deref()
            .unwrap_or_default();
        require(
            mode.mode == "crypto_attested_only"
                && carrack_cf_data_plane::auth::decode_p256_verifying_key_hex(issuer).is_ok(),
            "Shadow escrow requires pinned attested keyring",
        )?;
        let keys=db.prepare("SELECT key_id,status,created_at_ms,attested_at_ms,issuer_pubkey_hex FROM crypto_attested_archive_keys WHERE archive_id=?1 ORDER BY key_id LIMIT 257")
            .bind(&[value_string(&anchor.archive_id)])?.all().await?.results::<AttestedKey>()?;
        let prior=db.prepare("SELECT a.audit_id,a.key_id_set_digest_hex,a.key_ids_json,a.observed_at_ms,a.anchor_sha256_hex,json_extract(e.detail_json,'$.disposition.anchor_seq') AS anchor_seq
            FROM v2_shadow_keyring_audits a LEFT JOIN audit_events e ON e.audit_event_id='audit_shadow_'||substr(a.audit_id,16)
            WHERE a.enrollment_id=?1 ORDER BY a.recorded_at_ms DESC,a.audit_id DESC LIMIT 1")
            .bind(&[value_string(&input.enrollment_id)])?.first::<PreviousAudit>(None).await?;
        require(
            prior.as_ref().map(|p| p.audit_id.as_str())
                == input.expected_latest_audit_id.as_deref()
                && prior
                    .as_ref()
                    .is_none_or(|p| p.observed_at_ms < input.observed_at_ms),
            "Stale shadow keyring audit CAS",
        )?;
        let last_clean=db.prepare("SELECT a.audit_id,a.key_id_set_digest_hex,a.key_ids_json,a.observed_at_ms,a.anchor_sha256_hex,json_extract(e.detail_json,'$.disposition.anchor_seq') AS anchor_seq
            FROM v2_shadow_keyring_audits a LEFT JOIN audit_events e ON e.audit_event_id='audit_shadow_'||substr(a.audit_id,16)
            WHERE a.enrollment_id=?1 AND a.status='clean' ORDER BY a.recorded_at_ms DESC,a.audit_id DESC LIMIT 1")
            .bind(&[value_string(&input.enrollment_id)])?.first::<PreviousAudit>(None).await?;
        let signer_stable = stable_anchor(last_clean, input)?;
        let clean = signer_stable
            && drift_clean(input)
            && keys.len() == anchor.key_ids.len()
            && keys
                .iter()
                .zip(&anchor.key_ids)
                .all(|(a, b)| a.key_id == *b && a.issuer_pubkey_hex == issuer);
        let status = if clean { "clean" } else { "held" };
        let audit_id = format!("shadow-keyring-{}", op.id());
        // Clean rows are guarded against changed metadata and issuer by
        // 0127; recorded timestamps are strictly ordered to avoid tie
        // ambiguity in selecting the latest audit.
        let write=db.prepare("INSERT INTO v2_shadow_keyring_audits(audit_id,enrollment_id,key_backup_receipt_id,key_id_set_digest_hex,key_ids_json,
            export_sha256_hex,issuer_pubkey_hex,anchor_sha256_hex,status,observed_at_ms,recorded_at_ms,actor,audit_reason)
            SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13
            WHERE (SELECT audit_id FROM v2_shadow_keyring_audits WHERE enrollment_id=?2 ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1) IS ?14
              AND NOT EXISTS(SELECT 1 FROM v2_shadow_keyring_audits WHERE enrollment_id=?2 AND recorded_at_ms>=?11)")
            .bind(&[value_string(&audit_id),value_string(&input.enrollment_id),value_string(&input.key_backup_receipt_id),
                value_string(&anchor.key_id_set_digest),value_string(&ids_json),value_string(&anchor.export_sha256_hex),value_string(issuer),
                value_string(&input.anchor_sha256_hex),value_string(status),value_u64(input.observed_at_ms)?,value_u64(now)?,value_string(ACTOR),
                value_string(&input.audit_reason),value_opt_string(input.expected_latest_audit_id.as_deref())])?;
        op.complete_checked(db,&mut vec![write],"shadow_keyring_audited",&input.enrollment_id,&input.audit_reason,now,
            json!({"enrollment_id":input.enrollment_id,"audit_id":audit_id,"status":status,"observed_at_ms":input.observed_at_ms,
              "key_backup_receipt_id":input.key_backup_receipt_id,"anchor_sha256_hex":input.anchor_sha256_hex,"anchor_seq":anchor.anchor_seq}),Some(1)).await
    }

    pub(crate) async fn keyring_audit_handler(
        request: &mut Request,
        db: &D1Database,
    ) -> Result<Response> {
        let (key, input) = match common::read::<KeyringAuditRequest>(request, 65_536).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        common::response(record_audit(db, &key, &input).await)
    }

    /// Current health is metadata only. Export bundles and secret material
    /// stay in the independently authenticated Crypto/custody paths.
    pub(crate) async fn health(db: &D1Database, enrollment: &str) -> Result<Value> {
        db.prepare("SELECT e.enrollment_id,e.archive_id,p.activation_seq,
           EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring k WHERE k.enrollment_id=e.enrollment_id) AS keyring_clean,
           EXISTS(SELECT 1 FROM v2_shadow_fresh_sink s WHERE s.enrollment_id=e.enrollment_id AND s.activation_seq=p.activation_seq) AS sink_healthy,
           (SELECT audit_id FROM v2_shadow_keyring_audits WHERE enrollment_id=e.enrollment_id ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1) AS latest_audit_id
           FROM v2_shadow_enrollments e LEFT JOIN v2_shadow_current_policies p USING(enrollment_id) WHERE e.enrollment_id=?1")
            .bind(&[value_string(enrollment)])?.first::<Value>(None).await?.ok_or_else(||invalid("Unknown enrollment"))
    }

    pub(crate) async fn health_handler(db: &D1Database, enrollment: &str) -> Result<Response> {
        common::response(health(db, enrollment).await)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn shadow_health_time_bounds_are_strict_and_never_future() {
            use crate::cf_v2_phase1_common::DAY_MS;
            let now = 100 * DAY_MS;
            for bound in [DAY_MS, 36 * 60 * 60 * 1000] {
                assert!(fresh_observation(now - bound + 1, now, bound));
                assert!(!fresh_observation(now - bound, now, bound));
                assert!(!fresh_observation(now + 1, now, bound));
            }
        }
    }
}
