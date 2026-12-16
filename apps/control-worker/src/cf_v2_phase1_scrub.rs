//! Exact pinned-revision scrub authority. Scrub is read-only and independent
//! of write grants, including while admission is held.

use crate::cf_v2_phase1_common::{self as phase1, CANARY_ID, DAY_MS, Mutation};
use crate::cf_v2_rollout_budget::{self as budget, Charge, RolloutMeters};
use crate::d1_compat::batch_changes;
use crate::dataset_policy_support::{
    json_response, sha256_hex, valid_audit_reason, value_string, value_u64,
};
use crate::http::error_response;
use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, ENV_CONTROL_GRANT_SIGNING_KEY_HEX, MAX_SINK_SCRUB_GRANT_TTL_MS,
    SignedAttemptGrant, SinkScrubMode, sign_attempt_grant, signed_attempt_grant_digest_hex,
};
use carrack_cf_data_plane::auth::{decode_p256_signing_key_hex, decode_p256_verifying_key_hex};
use carrack_cf_data_plane::sink_scrub_receipt::{
    SignedSinkScrubReceipt, SinkScrubOutcome, verify_sink_scrub_receipt,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::{Env, Request, Response, Result};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ScrubIssueRequest {
    dataset_id: String,
    generation_seq: u64,
    ordinal: String,
    mode: SinkScrubMode,
    #[serde(default)]
    ttl_ms: Option<u64>,
    audit_reason: String,
}

#[derive(Deserialize)]
struct ScrubPin {
    #[serde(rename = "sink_attempt_id")]
    _sink_attempt_id: String,
    provider_file_id: String,
    head_revision_id: String,
    remote_parent_id: String,
    encoded_bytes: u64,
    cipher_sha256_hex: String,
    grant_id: String,
    grant_revision: u64,
    verifier_pubkey_hex: String,
}

async fn live_pin(db: &D1Database, seq: u64, ordinal: &str) -> Result<Option<ScrubPin>> {
    db.prepare("SELECT q.sink_attempt_id,q.provider_file_id,q.head_revision_id,e.remote_parent_id,e.encoded_bytes,e.cipher_sha256_hex,
        h.grant_id,h.grant_revision,json_extract(s.tags_json,'$.cf_verifier_pubkey_hex') AS verifier_pubkey_hex
        FROM v2_replica_scrub_schedule q JOIN v2_sink_publication_evidence e ON e.attempt_id=q.sink_attempt_id
        JOIN archive_generations_v2 g ON g.dataset_id=q.dataset_id AND g.generation_seq=q.generation_seq
        JOIN v2_archive_sink_inventory s ON s.sink_id=e.sink_id AND s.account_id=e.account_id AND s.endpoint_generation=e.endpoint_generation
        JOIN credential_health h ON h.sink_id=s.sink_id AND h.account_id=s.account_id AND h.endpoint_generation=s.endpoint_generation
        WHERE q.dataset_id='canary-v2-google-001' AND q.generation_seq=?1 AND q.ordinal=?2 AND g.state='committed'
        AND e.sink_id='gdrive-canary' AND e.account_id='gdrive-acct-1' AND e.endpoint_generation='gdrive-canary-eg1'
        AND h.grant_id='gdrive-grant-1' AND json_extract(s.tags_json,'$.cf_root_folder_id')=e.remote_parent_id
        AND EXISTS (SELECT 1 FROM v2_canary_generation_live_sink l WHERE l.dataset_id=q.dataset_id AND l.generation_seq=q.generation_seq)
        AND NOT EXISTS (SELECT 1 FROM credential_refresh_interlocks r WHERE r.sink_id=s.sink_id AND r.cleared_at_ms IS NULL)")
        .bind(&[value_u64(seq)?,value_string(ordinal)])?.first(None).await
}

#[derive(Serialize)]
pub(crate) struct IssuedScrub {
    pub scrub_id: String,
    pub grant: SignedAttemptGrant,
    pub expires_at_ms: u64,
}

#[expect(
    clippy::too_many_arguments,
    reason = "one exact scrub capability includes mode, object, lifetime and durable execution identity"
)]
pub(crate) async fn prepare_issue(
    db: &D1Database,
    env: &Env,
    seq: u64,
    ordinal: &str,
    mode: SinkScrubMode,
    ttl: Option<u64>,
    scrub_id: String,
    now: u64,
) -> Result<Option<(IssuedScrub, Vec<D1PreparedStatement>)>> {
    if !phase1::enabled(env, CANARY_ID) {
        return Ok(None);
    }
    if db.prepare("SELECT 1 AS allowed FROM v2_scrub_executions WHERE dataset_id=?1 AND generation_seq=?2 AND ordinal=?3 AND mode=?4 AND outcome IS NULL")
        .bind(&[value_string(CANARY_ID),value_u64(seq)?,value_string(ordinal),value_string(mode.as_str())])?
        .first::<phase1::Presence>(None).await?.is_some() {return Ok(None);}
    let Some(pin) = live_pin(db, seq, ordinal).await? else {
        return Ok(None);
    };
    let verifier = env
        .var("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")
        .ok()
        .map(|v| v.to_string())
        .or_else(|| {
            env.secret("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")
                .ok()
                .map(|v| v.to_string())
        });
    if verifier.as_deref() != Some(&pin.verifier_pubkey_hex)
        || decode_p256_verifying_key_hex(&pin.verifier_pubkey_hex).is_err()
    {
        return Ok(None);
    }
    let key = env.secret(ENV_CONTROL_GRANT_SIGNING_KEY_HEX)?;
    let key = decode_p256_signing_key_hex(&key.to_string()).map_err(phase1::invalid)?;
    let expires = now.saturating_add(
        ttl.unwrap_or(600_000)
            .clamp(1_000, MAX_SINK_SCRUB_GRANT_TTL_MS),
    );
    let grant = sign_attempt_grant(
        &key,
        AttemptGrantPayload::SinkScrubVerify {
            scrub_id: scrub_id.clone(),
            dataset_id: CANARY_ID.to_owned(),
            generation_seq: seq,
            ordinal: ordinal.to_owned(),
            account_id: phase1::ACCOUNT_ID.to_owned(),
            sink_id: phase1::SINK_ID.to_owned(),
            endpoint_generation: phase1::ENDPOINT.to_owned(),
            grant_id: pin.grant_id.clone(),
            grant_revision: pin.grant_revision,
            provider_file_id: pin.provider_file_id.clone(),
            head_revision_id: pin.head_revision_id.clone(),
            remote_parent_id: pin.remote_parent_id.clone(),
            encoded_bytes: pin.encoded_bytes,
            cipher_sha256_hex: pin.cipher_sha256_hex.clone(),
            mode,
        },
        now,
        expires,
    )
    .map_err(phase1::invalid)?;
    let digest = signed_attempt_grant_digest_hex(&grant).map_err(phase1::invalid)?;
    let insert=db.prepare("INSERT INTO v2_scrub_executions(scrub_id,dataset_id,generation_seq,ordinal,sink_id,endpoint_generation,
        grant_json,attempt_grant_digest_hex,verifier_pubkey_hex,mode,issued_at_ms,expires_at_ms)
        VALUES(?1,'canary-v2-google-001',?2,?3,'gdrive-canary','gdrive-canary-eg1',?4,?5,?6,?7,?8,?9)")
        .bind(&[value_string(&scrub_id),value_u64(seq)?,value_string(ordinal),value_string(&serde_json::to_string(&grant)?),
            value_string(&digest),value_string(&pin.verifier_pubkey_hex),value_string(mode.as_str()),value_u64(now)?,value_u64(expires)?])?;
    let bytes = if mode == SinkScrubMode::Full {
        pin.encoded_bytes
    } else {
        0
    };
    let charge = budget::operation_statement(
        db,
        seq,
        &format!("scrub:{scrub_id}"),
        &Charge::operation(RolloutMeters {
            worker_requests: 1,
            do_requests: 2,
            worker_cpu_ms: bytes.div_ceil(1 << 20) * 2 + 100,
            do_duration_gb_ms: bytes.div_ceil(1 << 20) * 350 + 2_000,
            do_rows_read: 10,
            do_rows_written: 4,
            ..Default::default()
        })?,
        now,
    )?;
    let issued = IssuedScrub {
        scrub_id,
        grant,
        expires_at_ms: expires,
    };
    Ok(Some((issued, vec![insert, charge])))
}

pub(crate) async fn issue(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (m, input) =
        match Mutation::read::<ScrubIssueRequest>(request, "v2:scrub:issue", 8192).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    if input.dataset_id != CANARY_ID
        || !phase1::enabled(env, &input.dataset_id)
        || !valid_audit_reason(&input.audit_reason)
        || input.generation_seq != 1
        || input
            .ttl_ms
            .is_some_and(|v| v == 0 || v > MAX_SINK_SCRUB_GRANT_TTL_MS)
    {
        return error_response(
            "invalid_scrub_scope",
            "Exact committed Phase 1 object required",
            409,
        );
    }
    let scrub_id = format!("scrub_{}", m.identity());
    if let Some(old) = execution(db, &scrub_id).await? {
        if old.outcome.is_some() || old.expires_at_ms <= now {
            if old.outcome.is_none() {
                record_inconclusive(db, &scrub_id, "Scrub execution expired", now).await?;
            }
            return error_response(
                "scrub_execution_closed",
                "Use a new per-execution Idempotency-Key for a new scrub",
                409,
            );
        }
        if let Some(r) = m.replay(db).await? {
            return Ok(r);
        }
        return error_response(
            "scrub_execution_identity_used",
            "Permanent scrub execution already exists",
            409,
        );
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    if db.prepare("SELECT 1 AS allowed FROM v2_scrub_executions WHERE dataset_id=?1 AND generation_seq=?2 AND ordinal=?3 AND mode=?4 AND outcome IS NULL")
        .bind(&[value_string(CANARY_ID),value_u64(input.generation_seq)?,value_string(&input.ordinal),value_string(input.mode.as_str())])?
        .first::<phase1::Presence>(None).await?.is_some() {
        return error_response("scrub_execution_unresolved","Reconcile prior execution before issuing another",409);
    }
    let Some((issued, writes)) = prepare_issue(
        db,
        env,
        input.generation_seq,
        &input.ordinal,
        input.mode,
        input.ttl_ms,
        scrub_id,
        now,
    )
    .await?
    else {
        return error_response(
            "scrub_not_eligible",
            "Pinned verified object, current account revision and fresh sink health required",
            409,
        );
    };
    m.complete(
        db,
        writes,
        "v2_scrub_issued",
        &issued.scrub_id,
        &input.audit_reason,
        now,
        &serde_json::to_value(&issued)?,
    )
    .await
}

pub(crate) async fn list(
    request: &Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let url = request.url()?;
    let args = url.query_pairs().collect::<Vec<_>>();
    let dataset = args
        .iter()
        .find(|(k, _)| k == "dataset_id")
        .map(|(_, v)| v.as_ref());
    let seq = args
        .iter()
        .find(|(k, _)| k == "generation_seq")
        .and_then(|(_, v)| v.parse::<u64>().ok());
    if args.len() != 2
        || dataset != Some(CANARY_ID)
        || seq != Some(1)
        || !phase1::enabled(env, CANARY_ID)
    {
        return error_response(
            "invalid_scrub_scope",
            "Exact Phase 1 generation required",
            409,
        );
    }
    let rows=db.prepare("SELECT *,CASE WHEN next_lookup_at_ms<=?1 THEN 1 ELSE 0 END AS lookup_due,
        CASE WHEN next_full_at_ms<=?1 THEN 1 ELSE 0 END AS full_due FROM v2_replica_scrub_schedule
        WHERE dataset_id='canary-v2-google-001' AND generation_seq=1 ORDER BY substr(ordinal,1,1),CAST(substr(ordinal,2) AS INTEGER)")
        .bind(&[value_u64(now)?])?.all().await?.results::<Value>()?;
    json_response(
        &json!({"dataset_id":CANARY_ID,"generation_seq":1,"scrubs":rows}),
        200,
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScrubReply {
    pub receipt: SignedSinkScrubReceipt,
}

#[derive(Deserialize)]
struct Execution {
    grant_json: String,
    verifier_pubkey_hex: String,
    result_receipt_sha256_hex: Option<String>,
    result_origin: Option<String>,
    outcome: Option<String>,
    verified_at_ms: Option<u64>,
    expires_at_ms: u64,
}
async fn execution(db: &D1Database, id: &str) -> Result<Option<Execution>> {
    db.prepare("SELECT grant_json,verifier_pubkey_hex,result_receipt_sha256_hex,result_origin,outcome,verified_at_ms,expires_at_ms
        FROM v2_scrub_executions WHERE scrub_id=?1")
        .bind(&[value_string(id)])?.first(None).await
}

impl Execution {
    fn disposition(&self, id: &str) -> Option<Value> {
        self.outcome.as_ref().map(|outcome|json!({"scrub_id":id,"outcome":outcome,
            "verified_at_ms":self.verified_at_ms,"result_receipt_sha256_hex":self.result_receipt_sha256_hex,"result_origin":self.result_origin}))
    }
}

struct ResultEvidence {
    document: String,
    digest: String,
    origin: &'static str,
    outcome: SinkScrubOutcome,
    verified_at_ms: u64,
}

async fn finalize(
    db: &D1Database,
    expected_id: &str,
    signed: &SignedAttemptGrant,
    evidence: &ResultEvidence,
    now: u64,
) -> Result<Option<Value>> {
    let AttemptGrantPayload::SinkScrubVerify {
        generation_seq,
        ordinal,
        provider_file_id,
        mode,
        ..
    } = &signed.payload
    else {
        return Ok(None);
    };
    let result=db.prepare("UPDATE v2_scrub_executions SET result_json=?2,result_receipt_sha256_hex=?3,outcome=?4,verified_at_ms=?5,
        result_origin=?6,result_recorded_at_ms=?7 WHERE scrub_id=?1 AND result_json IS NULL")
        .bind(&[value_string(expected_id),value_string(&evidence.document),value_string(&evidence.digest),value_string(evidence.outcome.as_str()),
            value_u64(evidence.verified_at_ms)?,value_string(evidence.origin),value_u64(now)?])?;
    let (time, outcome, hash, due, period) = match mode {
        SinkScrubMode::Lookup => (
            "last_lookup_at_ms",
            "last_lookup_outcome",
            "last_lookup_receipt_sha256_hex",
            "next_lookup_at_ms",
            7 * DAY_MS,
        ),
        SinkScrubMode::Full => (
            "last_full_at_ms",
            "last_full_outcome",
            "last_full_receipt_sha256_hex",
            "next_full_at_ms",
            30 * DAY_MS,
        ),
    };
    let next =
        evidence
            .verified_at_ms
            .saturating_add(if evidence.outcome == SinkScrubOutcome::Ok {
                period
            } else {
                0
            });
    let schedule=db.prepare(format!("UPDATE v2_replica_scrub_schedule SET {time}=?4,{outcome}=?5,{hash}=?6,{due}=?7
        WHERE dataset_id='canary-v2-google-001' AND generation_seq=?1 AND ordinal=?2 AND endpoint_generation='gdrive-canary-eg1'
        AND provider_file_id=?3 AND ({time} IS NULL OR {time}<?4 OR ({time}=?4 AND ({outcome}='ok' OR ?5!='ok')))
        AND EXISTS(SELECT 1 FROM v2_scrub_executions WHERE scrub_id=?8 AND result_receipt_sha256_hex=?6)"))
        .bind(&[value_u64(*generation_seq)?,value_string(ordinal),value_string(provider_file_id),value_u64(evidence.verified_at_ms)?,
            value_string(evidence.outcome.as_str()),value_string(&evidence.digest),value_u64(next)?,value_string(expected_id)])?;
    let charge = budget::operation_statement(
        db,
        *generation_seq,
        &format!("scrub-result:{expected_id}"),
        &Charge::coordination()?,
        now,
    )?;
    let mut writes = vec![result, schedule, charge];
    if evidence.outcome != SinkScrubOutcome::Ok {
        // The negative result and its admission/retirement hold are one
        // transaction. Never leave an unresolved failed execution unheld.
        writes.extend(budget::hold_statements(
            db,
            "scrub_failure",
            Some(CANARY_ID),
            "Pinned Google revision is missing, mismatched or unverified",
            "control-scrub",
            now,
            Some(&format!("scrub-failure:{expected_id}")),
        )?);
    }
    let _ = batch_changes(db, writes).await;
    // The immutable execution ledger is the response authority even when a
    // submit response is lost or another reconciler won the transaction.
    Ok(execution(db, expected_id)
        .await?
        .and_then(|r| r.disposition(expected_id)))
}

pub(crate) async fn record_inconclusive(
    db: &D1Database,
    id: &str,
    reason: &str,
    now: u64,
) -> Result<Option<Value>> {
    let Some(old) = execution(db, id).await? else {
        return Ok(None);
    };
    if let Some(outcome) = old.disposition(id) {
        return Ok(Some(outcome));
    }
    let signed: SignedAttemptGrant = serde_json::from_str(&old.grant_json)?;
    let document = serde_json::to_string(
        &json!({"schema":"carrack-v2-scrub-inconclusive/v1","scrub_id":id,
        "outcome":"inconclusive","audit_reason":reason,"recorded_at_ms":now}),
    )?;
    let evidence = ResultEvidence {
        digest: sha256_hex(&document),
        document,
        origin: "control_inconclusive",
        outcome: SinkScrubOutcome::Inconclusive,
        verified_at_ms: now,
    };
    finalize(db, id, &signed, &evidence, now).await
}

pub(crate) async fn accept_result(
    db: &D1Database,
    receipt: &SignedSinkScrubReceipt,
    expected_id: &str,
    now: u64,
) -> Result<Option<Value>> {
    let Some(old) = execution(db, expected_id).await? else {
        return Ok(None);
    };
    let signed: SignedAttemptGrant = serde_json::from_str(&old.grant_json)?;
    let document = serde_json::to_string(receipt)?;
    let digest = sha256_hex(&document);
    if old.outcome.is_some() {
        return Ok(
            if old.result_origin.as_deref() == Some("signed_receipt")
                && old.result_receipt_sha256_hex.as_deref() == Some(&digest)
            {
                old.disposition(expected_id)
            } else {
                None
            },
        );
    }
    if verify_sink_scrub_receipt(receipt, &old.verifier_pubkey_hex, &signed).is_err()
        || receipt.verified_at_ms > now.saturating_add(15_000)
        || now > old.expires_at_ms
        || receipt.scrub_id != expected_id
    {
        record_inconclusive(
            db,
            expected_id,
            "Invalid or expired signed scrub receipt",
            now,
        )
        .await?;
        return Ok(None);
    }
    let AttemptGrantPayload::SinkScrubVerify {
        generation_seq,
        ordinal,
        grant_revision,
        provider_file_id,
        head_revision_id,
        remote_parent_id,
        encoded_bytes,
        cipher_sha256_hex,
        ..
    } = &signed.payload
    else {
        return Ok(None);
    };
    let matches = live_pin(db, *generation_seq, ordinal)
        .await?
        .is_some_and(|p| {
            p.grant_revision == *grant_revision
                && p.provider_file_id == *provider_file_id
                && p.head_revision_id == *head_revision_id
                && p.remote_parent_id == *remote_parent_id
                && p.encoded_bytes == *encoded_bytes
                && p.cipher_sha256_hex == *cipher_sha256_hex
                && p.verifier_pubkey_hex == old.verifier_pubkey_hex
        });
    if !matches && receipt.outcome == SinkScrubOutcome::Ok {
        record_inconclusive(
            db,
            expected_id,
            "Scrub no longer binds current pinned credential and revision",
            now,
        )
        .await?;
        return Ok(None);
    }
    let evidence = ResultEvidence {
        document,
        digest: digest.clone(),
        origin: "signed_receipt",
        outcome: receipt.outcome,
        verified_at_ms: receipt.verified_at_ms,
    };
    let recorded = finalize(db, expected_id, &signed, &evidence, now).await?;
    if recorded.is_none() {
        record_inconclusive(
            db,
            expected_id,
            "Signed scrub result could not be committed",
            now,
        )
        .await?;
    }
    Ok(recorded.filter(|r| r["result_receipt_sha256_hex"].as_str() == Some(&digest)))
}

pub(crate) async fn result(
    request: &mut Request,
    db: &D1Database,
    expected_id: &str,
    now: u64,
) -> Result<Response> {
    let Ok(input) = request.json::<ScrubReply>().await else {
        record_inconclusive(db, expected_id, "Malformed signed scrub result", now).await?;
        return error_response("invalid_scrub_receipt", "Invalid signed scrub result", 400);
    };
    if let Some(result) = accept_result(db, &input.receipt, expected_id, now).await? {
        json_response(&result, 200)
    } else {
        error_response(
            "scrub_result_conflict",
            "Receipt fails exact issued-grant, sink or result replay binding",
            409,
        )
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InconclusiveRequest {
    audit_reason: String,
}

pub(crate) async fn inconclusive(
    request: &mut Request,
    db: &D1Database,
    id: &str,
    now: u64,
) -> Result<Response> {
    let (_, input) = match Mutation::read::<InconclusiveRequest>(
        request,
        &format!("v2:scrub:{id}:inconclusive"),
        8192,
    )
    .await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !valid_audit_reason(&input.audit_reason) {
        return error_response(
            "invalid_audit_reason",
            "Explicit inconclusive observation required",
            400,
        );
    }
    match record_inconclusive(db, id, &input.audit_reason, now).await? {
        Some(r) => json_response(&r, 200),
        None => error_response(
            "scrub_unresolved",
            "Execution missing or result could not be recorded",
            409,
        ),
    }
}

pub(crate) async fn reconcile_expired(db: &D1Database, now: u64) -> Result<()> {
    #[derive(Deserialize)]
    struct Expired {
        scrub_id: String,
    }
    let rows=db.prepare("SELECT scrub_id FROM v2_scrub_executions WHERE outcome IS NULL AND expires_at_ms<=?1 ORDER BY expires_at_ms,scrub_id LIMIT 24")
        .bind(&[value_u64(now)?])?.all().await?.results::<Expired>()?;
    for row in rows {
        if record_inconclusive(db, &row.scrub_id, "Unresolved scrub execution expired", now)
            .await?
            .is_none()
        {
            return Err(phase1::invalid(
                "Expired scrub evidence could not be recorded",
            ));
        }
    }
    Ok(())
}

/// Independent shadow integrity lane. P2-08 consumes these finite
/// helpers; no new public route or discretionary admission is enabled.
#[allow(dead_code, reason = "P2-08 schedules the shadow integrity work")]
pub(crate) mod shadow {
    use super::{SinkScrubMode, SinkScrubOutcome, phase1};
    use crate::{
        cf_data_plane_ops_routes::shadow as grants,
        cf_v2_phase1_common::shadow::{
            self as common, Operation, ReservationRef, canonical_digest, require,
        },
        cf_v2_rollout_budget::{Charge, shadow::CampaignBudget},
        d1_compat::batch_changes,
        dataset_policy_support::{value_string, value_u64},
    };
    use carrack_cf_data_plane::{
        attempt_grant::{
            AttemptGrantPayload, SignedAttemptGrant,
            shadow::{
                Attempt, GoogleScope, Grant, KeyScope, MAX_TTL_MS, Plan, RemotePin, Scope, Work,
            },
            signed_attempt_grant_digest_hex,
        },
        sink_scrub_receipt::SignedShadowVerificationReceipt,
    };
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use worker::{Env, Result, d1::D1Database};

    const PAGE: u64 = 24;
    const RETRY_MS: u64 = 300_000;
    /// Refresh with enough margin to run the delay/drain and lookups before
    /// a full readback ceases to be retirement evidence.
    const TARGET_REFRESH_MS: u64 = 18 * 60 * 60 * 1000;

    #[derive(Debug, Deserialize)]
    pub(crate) struct DueScrub {
        pub(crate) enrollment_id: String,
        pub(crate) reservation_id: String,
        pub(crate) generation_seq: u64,
        pub(crate) ordinal: String,
        pub(crate) schedule_revision: u64,
        pub(crate) mode: SinkScrubMode,
    }

    impl DueScrub {
        fn reservation(&self) -> ReservationRef {
            ReservationRef {
                enrollment_id: self.enrollment_id.clone(),
                reservation_id: self.reservation_id.clone(),
                generation_seq: self.generation_seq,
            }
        }
    }

    // The two ordinary due ranges can use their separate due-time indexes.
    // Rank the least recently dispatched generations/enrollments first.
    // Repeated negative evidence never consumes the whole page; it gets a
    // bounded backoff, not a false successful schedule advance. Target
    // refresh is an additional finite lane, scoped to pending retirements
    // whose exact target already has a batch or a dual qualification.
    const DUE_SQL: &str = "
      WITH due AS (
        SELECT reservation_id,ordinal,next_lookup_at_ms AS due_at,'lookup' AS mode
          FROM v2_shadow_scrub_schedule WHERE next_lookup_at_ms<=?1
        UNION ALL
        SELECT reservation_id,ordinal,next_full_at_ms,'full'
          FROM v2_shadow_scrub_schedule WHERE next_full_at_ms<=?1
        UNION ALL
        SELECT s.reservation_id,s.ordinal,COALESCE(s.last_full_at_ms,g.terminal_at_ms),'full'
          FROM v2_shadow_scrub_schedule s JOIN v2_shadow_generations g USING(reservation_id)
          WHERE (s.last_full_at_ms IS NULL OR s.last_full_at_ms<=?2)
           AND (EXISTS(SELECT 1 FROM v2_shadow_drill_targets t JOIN v2_shadow_drill_batch_seals z USING(batch_id)
                  WHERE t.reservation_id=s.reservation_id
                    AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=t.batch_id))
                OR (EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.reservation_id=s.reservation_id AND o.released_at_ms IS NULL)
                    AND EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=s.reservation_id))
                OR (s.ordinal='marker' AND EXISTS(SELECT 1 FROM v2_shadow_heads h WHERE h.reservation_id=s.reservation_id)
                    AND NOT EXISTS(SELECT 1 FROM v2_shadow_marker_verifications v WHERE v.reservation_id=s.reservation_id
                         AND v.verified_at_ms>?2)))
      ), merged AS (
        SELECT reservation_id,ordinal,MIN(due_at) AS due_at,
          CASE WHEN MAX(mode='full')=1 THEN 'full' ELSE 'lookup' END AS mode
          FROM due GROUP BY reservation_id,ordinal
      ), eligible AS (
        SELECT g.enrollment_id,g.reservation_id,g.generation_seq,s.ordinal,s.revision AS schedule_revision,d.mode,d.due_at,
          COALESCE((SELECT MAX(x.issued_at_ms) FROM v2_shadow_scrub_executions x WHERE x.reservation_id=g.reservation_id AND x.ordinal=s.ordinal),0) AS last_object,
          COALESCE((SELECT MAX(x.issued_at_ms) FROM v2_shadow_scrub_executions x WHERE x.reservation_id=g.reservation_id),0) AS last_generation
        FROM merged d JOIN v2_shadow_scrub_schedule s USING(reservation_id,ordinal)
        JOIN v2_shadow_generations g USING(reservation_id)
        JOIN v2_shadow_capabilities cap ON cap.enrollment_id=g.enrollment_id
        JOIN v2_shadow_attempts x ON x.attempt_id=s.copy_attempt_id
        JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
        JOIN v2_shadow_fresh_keyring k USING(enrollment_id)
        WHERE g.state='committed'
          AND ((cap.wave=1 AND g.kind='ordinary' AND x.attempt_set_revision=1)
            OR (cap.wave=2 AND g.kind IN ('ordinary','successor_repair') AND x.attempt_set_revision>=1))
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_supersession_links l
            JOIN v2_shadow_generations successor ON successor.reservation_id=l.successor_reservation_id
            WHERE l.affected_reservation_id=g.reservation_id AND successor.state='committed')
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.affected_reservation_id=g.reservation_id AND i.kind='committed_loss'
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id))
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_executions x WHERE x.reservation_id=s.reservation_id AND x.ordinal=s.ordinal
            AND (NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_results r WHERE r.scrub_id=x.scrub_id)
              OR EXISTS(SELECT 1 FROM v2_shadow_scrub_results r WHERE r.scrub_id=x.scrub_id AND r.outcome!='verified' AND r.recorded_at_ms>?3)))
      ), generations AS (
        SELECT eligible.*, ROW_NUMBER() OVER(PARTITION BY reservation_id ORDER BY last_object,due_at,ordinal) AS object_rank
          FROM eligible
      ), enrollments AS (
        SELECT generations.*, ROW_NUMBER() OVER(PARTITION BY enrollment_id
          ORDER BY object_rank,last_generation,last_object,due_at,reservation_id,ordinal) AS enrollment_rank
          FROM generations
      )
      SELECT enrollment_id,reservation_id,generation_seq,ordinal,schedule_revision,mode FROM enrollments
        ORDER BY enrollment_rank,last_generation,last_object,due_at,enrollment_id,reservation_id,ordinal LIMIT ?4";

    pub(crate) async fn due(db: &D1Database, now: u64) -> Result<Vec<DueScrub>> {
        db.prepare(DUE_SQL)
            .bind(&[
                value_u64(now)?,
                value_u64(now.saturating_sub(TARGET_REFRESH_MS))?,
                value_u64(now.saturating_sub(RETRY_MS))?,
                value_u64(PAGE)?,
            ])?
            .all()
            .await?
            .results()
    }

    // Build a read capability solely from immutable D1 object metadata, the
    // current pinned credential and current attested keyring. The grant
    // issuer repeats the live scope, plan and pin guards in its D1 batch.
    // Never derive authority from a current provider listing or caller URL.
    const READ_SCOPE_SQL: &str = "
      SELECT json_object(
        'enrollment_id',g.enrollment_id,'activation_seq',g.activation_seq,
        'policy_content_digest_hex',a.policy_content_digest_hex,'allowed_envelope_digest_hex',a.allowed_envelope_digest_hex,
        'approved_destinations_digest_hex',a.approved_destinations_digest_hex,
        'dataset_id',e.dataset_id,'archive_id',g.archive_id,'physical_root_slug',e.physical_root_slug,
        'source_dataset_id',e.source_dataset_id,'stream_id',e.stream_id,'reservation_id',g.reservation_id,
        'generation_seq',g.generation_seq,'source_manifest_sha256_hex',w.source_manifest_sha256_hex,
        'source_pin_sha256_hex',w.source_pin_sha256_hex,'frozen_plan_digest_hex',sig.frozen_plan_digest_hex,
        'checkpoint_sha256_hex',g.reserved_checkpoint_sha256,'planned_object_count',g.planned_object_count,
        'planned_stored_bytes',g.planned_stored_bytes,'max_ordinal_bytes',g.max_ordinal_bytes) AS scope_json,
      json_object('audit_id',k.audit_id,'key_id_set_digest_hex',k.key_id_set_digest_hex,'issuer_pubkey_hex',k.issuer_pubkey_hex,
        'key_id',COALESCE(m.key_id,(SELECT key_id FROM crypto_attested_archive_keys key
          WHERE key.archive_id=g.archive_id AND key.issuer_pubkey_hex=k.issuer_pubkey_hex
            AND key.key_id IN (SELECT value FROM json_each(k.key_ids_json))
          ORDER BY CASE key.status WHEN 'active' THEN 0 ELSE 1 END,key.key_id LIMIT 1)),
        'cutover_epoch',cut.cutover_epoch) AS key_json,
      json_object('sink_id',a.sink_id,'account_id',a.account_id,'credential_grant_id',a.grant_id,
        'credential_revision',f.grant_revision,'endpoint_generation',a.endpoint_generation,
        'drive_id',a.drive_id,'root_folder_id',a.root_folder_id,'object_prefix',a.object_prefix,
        'verifier_pubkey_hex',json_extract(inv.tags_json,'$.cf_verifier_pubkey_hex')) AS google_json,
      json_object('ordinal',?4,'plaintext_bytes',COALESCE(p.plaintext_bytes,m.plaintext_bytes),
        'ciphertext_bytes',COALESCE(p.ciphertext_bytes,m.ciphertext_bytes),
        'plaintext_sha256_hex',COALESCE(p.plaintext_sha256_hex,m.marker_sha256_hex),
        'plan_binding_digest_hex',COALESCE(p.plan_binding_digest_hex,m.marker_sha256_hex),
        'content',json(CASE WHEN ?4='marker' THEN json_object('kind','marker','schema',m.schema_id,
           'commit_attestation_sha256_hex',mi.commit_attestation_sha256_hex)
         ELSE json_object('kind','pack','wire_version',p.wire_version,'zstd_level',3,'extent_bytes',536870912,
           'frozen_manifest_sha256_hex',p.frozen_manifest_sha256_hex,'frame_manifest_digest_hex',p.frame_manifest_digest_hex) END)) AS plan_json,
      json_object('provider_file_id',COALESCE(remote.provider_file_id,me.provider_file_id),
        'head_revision_id',COALESCE(remote.head_revision_id,me.head_revision_id),
        'object_name',COALESCE(remote.object_name,me.object_name),'cipher_sha256_hex',COALESCE(remote.cipher_sha256_hex,me.cipher_sha256_hex),
        'receipt_sha256_hex',COALESCE(remote.receipt_sha256_hex,me.receipt_sha256_hex)) AS pin_json,
      x.attempt_id,x.attempt_set_revision,s.revision AS schedule_revision,
      g.state,source.pin_sha256_hex,source.retained_until_ms
      FROM v2_shadow_generations g JOIN v2_shadow_enrollments e USING(enrollment_id)
      JOIN v2_shadow_capabilities cap ON cap.enrollment_id=g.enrollment_id
      JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
      JOIN v2_shadow_windows w USING(reservation_id) JOIN v2_shadow_generation_signing_keys sig USING(reservation_id)
      JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq) JOIN v2_shadow_fresh_keyring k USING(enrollment_id)
      JOIN crypto_keyring_cutover_state cut ON cut.singleton=1
      JOIN v2_archive_sink_inventory inv ON inv.sink_id=a.sink_id
      LEFT JOIN v2_shadow_object_plan p ON p.reservation_id=g.reservation_id AND p.ordinal=?4
      LEFT JOIN v2_shadow_marker_plans m ON m.reservation_id=g.reservation_id AND ?4='marker'
      LEFT JOIN v2_shadow_marker_intents mi ON mi.reservation_id=m.reservation_id
      LEFT JOIN v2_shadow_current_sink_winners remote ON remote.reservation_id=g.reservation_id AND remote.ordinal=?4
      LEFT JOIN v2_shadow_marker_evidence me ON me.reservation_id=g.reservation_id AND ?4='marker'
      JOIN v2_shadow_attempts x ON x.attempt_id=COALESCE(remote.attempt_id,me.copy_attempt_id)
      LEFT JOIN v2_shadow_scrub_schedule s ON s.reservation_id=g.reservation_id AND s.ordinal=?4
      LEFT JOIN v2_shadow_ordinal_source_pins source ON source.pin_sha256_hex=?5 AND source.reservation_id=g.reservation_id AND source.ordinal=?4
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3 AND x.state='verified'
        AND ((cap.wave=1 AND g.kind='ordinary' AND x.attempt_set_revision=1)
          OR (cap.wave=2 AND g.kind IN ('ordinary','successor_repair') AND x.attempt_set_revision>=1))
        AND ((?5 IS NULL AND g.state='committed' AND s.copy_attempt_id=x.attempt_id
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_supersession_links l
              JOIN v2_shadow_generations successor ON successor.reservation_id=l.successor_reservation_id
              WHERE l.affected_reservation_id=g.reservation_id AND successor.state='committed'))
          OR (?5 IS NOT NULL AND g.state='reserved' AND source.retained_until_ms>?6))
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.kind='health' AND (h.enrollment_id IS NULL OR h.enrollment_id=g.enrollment_id))";

    #[derive(Deserialize)]
    struct ReadScope {
        scope_json: String,
        key_json: String,
        google_json: String,
        plan_json: String,
        pin_json: String,
        attempt_id: String,
        attempt_set_revision: u64,
        schedule_revision: Option<u64>,
        state: String,
        pin_sha256_hex: Option<String>,
        retained_until_ms: Option<u64>,
    }

    #[derive(Clone, Copy)]
    enum ReadRequest<'a> {
        Scrub { mode: SinkScrubMode, revision: u64 },
        Precommit { source_pin: &'a str },
    }

    impl<'a> ReadRequest<'a> {
        fn source_pin(self) -> Option<&'a str> {
            match self {
                Self::Scrub { .. } => None,
                Self::Precommit { source_pin } => Some(source_pin),
            }
        }
    }

    impl ReadScope {
        fn grant(self, request: ReadRequest<'_>, id: String, expires: u64) -> Result<Grant> {
            let pin: RemotePin = serde_json::from_str(&self.pin_json)?;
            let (work, grant_revision) = match request {
                ReadRequest::Scrub { mode, revision } => {
                    require(
                        self.state == "committed" && self.schedule_revision == Some(revision),
                        "Shadow scrub schedule revision changed",
                    )?;
                    (
                        Work::Scrub {
                            pin,
                            schedule_revision: revision,
                            mode,
                        },
                        revision
                            .checked_add(1)
                            .ok_or_else(|| phase1::invalid("Shadow scrub revision overflow"))?,
                    )
                }
                ReadRequest::Precommit { source_pin } => {
                    require(
                        self.state == "reserved"
                            && self.pin_sha256_hex.as_deref() == Some(source_pin),
                        "Exact ordinal source pin required",
                    )?;
                    (
                        Work::Precommit {
                            pin,
                            source_pin_sha256_hex: source_pin.to_owned(),
                            source_retained_until_ms: self
                                .retained_until_ms
                                .ok_or_else(|| phase1::invalid("Source pin lifetime missing"))?,
                        },
                        1,
                    )
                }
            };
            let scope: Scope = serde_json::from_str(&self.scope_json)?;
            let key: KeyScope = serde_json::from_str(&self.key_json)?;
            let google: GoogleScope = serde_json::from_str(&self.google_json)?;
            let plan: Plan = serde_json::from_str(&self.plan_json)?;
            Ok(Grant {
                scope,
                key,
                google,
                plan,
                attempt: Attempt {
                    attempt_id: self.attempt_id,
                    attempt_set_revision: self.attempt_set_revision,
                    grant_id: id,
                    grant_revision,
                    deadline_ms: expires,
                    late_write_ends_at_ms: expires,
                },
                work,
            })
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "exact scoped finite read capability"
    )]
    async fn issue_read(
        db: &D1Database,
        env: &Env,
        reservation: &ReservationRef,
        ordinal: &str,
        request: ReadRequest<'_>,
        id: String,
        now: u64,
        ttl: u64,
    ) -> Result<Option<SignedAttemptGrant>> {
        require(
            reservation.valid() && common::safe_id(&id) && (1..=MAX_TTL_MS).contains(&ttl),
            "Invalid shadow read identity or lifetime",
        )?;
        let expires = now
            .checked_add(ttl)
            .ok_or_else(|| phase1::invalid("Shadow read lifetime overflow"))?;
        let row = db
            .prepare(READ_SCOPE_SQL)
            .bind(&[
                value_string(&reservation.enrollment_id),
                value_string(&reservation.reservation_id),
                value_u64(reservation.generation_seq)?,
                value_string(ordinal),
                crate::dataset_policy_support::value_opt_string(request.source_pin()),
                value_u64(expires)?,
            ])?
            .first::<ReadScope>(None)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let grant = row.grant(request, id, expires)?;
        Ok(Some(grants::issue(db, env, grant, now, expires).await?))
    }

    pub(crate) async fn issue_due(
        db: &D1Database,
        env: &Env,
        due: &DueScrub,
        id: String,
        now: u64,
    ) -> Result<Option<SignedAttemptGrant>> {
        issue_read(
            db,
            env,
            &due.reservation(),
            &due.ordinal,
            ReadRequest::Scrub {
                mode: due.mode,
                revision: due.schedule_revision,
            },
            id,
            now,
            MAX_TTL_MS,
        )
        .await
    }

    /// Retirement may request a fresh lookup independently of the weekly
    /// deadline, but cannot change the immutable schedule or remote pin.
    pub(crate) async fn issue_lookup(
        db: &D1Database,
        env: &Env,
        reservation: &ReservationRef,
        ordinal: &str,
        now: u64,
    ) -> Result<Option<SignedAttemptGrant>> {
        let Some(revision)=db.prepare("SELECT revision FROM v2_shadow_scrub_schedule s
          WHERE reservation_id=?1 AND ordinal=?2
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_executions x WHERE x.reservation_id=s.reservation_id AND x.ordinal=s.ordinal
              AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_results r WHERE r.scrub_id=x.scrub_id))")
            .bind(&[value_string(&reservation.reservation_id),value_string(ordinal)])?.first::<u64>(Some("revision")).await? else { return Ok(None); };
        issue_read(
            db,
            env,
            reservation,
            ordinal,
            ReadRequest::Scrub {
                mode: SinkScrubMode::Lookup,
                revision,
            },
            phase1::random_operation_id("shadow-lookup")?.replace(':', "-"),
            now,
            60_000,
        )
        .await
    }

    pub(crate) async fn issue_precommit(
        db: &D1Database,
        env: &Env,
        reservation: &ReservationRef,
        ordinal: &str,
        source_pin: &str,
        id: String,
        now: u64,
    ) -> Result<Option<SignedAttemptGrant>> {
        // Never route reserved-ordinal verification through a committed
        // schedule or count it as generation proof.
        require(
            phase1::digest(source_pin) && ordinal != "marker",
            "Exact precommit source pin required",
        )?;
        if db.prepare("SELECT 1 AS allowed FROM v2_shadow_precommit_executions x
          WHERE x.reservation_id=?1 AND x.ordinal=?2 AND x.verification_id!=?3
           AND NOT EXISTS(SELECT 1 FROM audit_events a WHERE a.resource_kind='v2_shadow' AND a.action='shadow_precommit_result' AND a.resource_id=x.verification_id)")
          .bind(&[value_string(&reservation.reservation_id),value_string(ordinal),value_string(&id)])?
          .first::<phase1::Presence>(None).await?.is_some() {
            return Ok(None);
        }
        issue_read(
            db,
            env,
            reservation,
            ordinal,
            ReadRequest::Precommit { source_pin },
            id,
            now,
            MAX_TTL_MS,
        )
        .await
    }

    #[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
    pub(crate) struct ResultRecord {
        pub(crate) scrub_id: String,
        pub(crate) outcome: String,
        pub(crate) receipt_sha256_hex: String,
        pub(crate) recorded_at_ms: u64,
    }

    fn outcome(outcome: SinkScrubOutcome) -> &'static str {
        match outcome {
            SinkScrubOutcome::Ok => "verified",
            SinkScrubOutcome::Missing => "missing",
            SinkScrubOutcome::Mismatch => "mismatch",
            SinkScrubOutcome::Inconclusive => "inconclusive",
        }
    }

    async fn result_record(db: &D1Database, id: &str) -> Result<Option<ResultRecord>> {
        db.prepare("SELECT * FROM v2_shadow_scrub_results WHERE scrub_id=?1")
            .bind(&[value_string(id)])?
            .first(None)
            .await
    }

    #[derive(Deserialize)]
    struct ExecutionScope {
        enrollment_id: String,
        reservation_id: String,
    }

    // Reconcile only a known permanent execution. It does not advance the
    // schedule or imply confirmed remote loss.
    pub(crate) async fn record_inconclusive(
        db: &D1Database,
        id: &str,
        now: u64,
    ) -> Result<Option<ResultRecord>> {
        if let Some(prior) = result_record(db, id).await? {
            return Ok(Some(prior));
        }
        let Some(scope) = db
            .prepare(
                "SELECT g.enrollment_id,x.reservation_id FROM v2_shadow_scrub_executions x
            JOIN v2_shadow_generations g USING(reservation_id) WHERE x.scrub_id=?1",
            )
            .bind(&[value_string(id)])?
            .first::<ExecutionScope>(None)
            .await?
        else {
            return Ok(None);
        };
        let digest = canonical_digest(&("carrack-v2-shadow-scrub-inconclusive/v1", id))?;
        let charge = CampaignBudget::load(db, &scope.enrollment_id, Some(&scope.reservation_id))
            .await?
            .mandatory_statement(
                db,
                Some(&scope.reservation_id),
                &format!("shadow-scrub-result:{id}"),
                &Charge::coordination()?,
                now,
            )?;
        let write = db
            .prepare(
                "INSERT INTO v2_shadow_scrub_results
            SELECT x.scrub_id,'inconclusive',?2,?3 FROM v2_shadow_scrub_executions x
            WHERE x.scrub_id=?1 AND x.issued_at_ms<=?3
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_results r WHERE r.scrub_id=x.scrub_id)",
            )
            .bind(&[value_string(id), value_string(&digest), value_u64(now)?])?;
        let _ = batch_changes(db, vec![charge, write]).await;
        result_record(db, id).await
    }

    pub(crate) async fn reconcile_expired(db: &D1Database, now: u64) -> Result<()> {
        let rows = db
            .prepare(
                "SELECT scrub_id FROM v2_shadow_scrub_executions x WHERE x.expires_at_ms<=?1
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_results r WHERE r.scrub_id=x.scrub_id)
            ORDER BY expires_at_ms,scrub_id LIMIT 24",
            )
            .bind(&[value_u64(now)?])?
            .all()
            .await?
            .results::<Value>()?;
        for row in rows {
            let id = row["scrub_id"]
                .as_str()
                .ok_or_else(|| phase1::invalid("Invalid expired shadow execution"))?;
            require(
                record_inconclusive(db, id, now).await?.is_some(),
                "Expired shadow scrub remains unresolved",
            )?;
        }
        reconcile_expired_precommit(db, now).await
    }

    #[derive(Deserialize)]
    struct ExpiredPrecommit {
        verification_id: String,
        enrollment_id: String,
        reservation_id: String,
        grant_sha256_hex: String,
    }

    async fn reconcile_expired_precommit(db: &D1Database, now: u64) -> Result<()> {
        let rows=db.prepare("SELECT x.verification_id,g.enrollment_id,x.reservation_id,x.grant_sha256_hex
            FROM v2_shadow_precommit_executions x JOIN v2_shadow_generations g USING(reservation_id)
            WHERE x.expires_at_ms<=?1
              AND NOT EXISTS(SELECT 1 FROM v2_shadow_precommit_verifications v WHERE v.verification_id=x.verification_id)
              AND NOT EXISTS(SELECT 1 FROM audit_events a WHERE a.resource_kind='v2_shadow' AND a.action='shadow_precommit_result' AND a.resource_id=x.verification_id)
            ORDER BY x.expires_at_ms,x.verification_id LIMIT 24")
            .bind(&[value_u64(now)?])?.all().await?.results::<ExpiredPrecommit>()?;
        for x in rows {
            let digest = canonical_digest(&(
                "carrack-v2-shadow-precommit-inconclusive/v1",
                &x.verification_id,
                &x.grant_sha256_hex,
            ))?;
            let op = Operation::new("precommit-result", &x.grant_sha256_hex, &digest)?;
            let charge = CampaignBudget::load(db, &x.enrollment_id, Some(&x.reservation_id))
                .await?
                .mandatory_statement(
                    db,
                    Some(&x.reservation_id),
                    &format!("shadow-precommit-result:{}", x.verification_id),
                    &Charge::coordination()?,
                    now,
                )?;
            let hold=db.prepare("INSERT INTO v2_shadow_holds
              VALUES(?1,?2,'integrity',?3,?4,'shadow-scrub','Expired precommit verification; retain ordinal copies')")
              .bind(&[value_string(&format!("precommit:{}",x.verification_id)),value_string(&x.enrollment_id),value_string(&digest),value_u64(now)?])?;
            // The shared permanent operation identity contends with a
            // signed result acceptance; a raced successful result wins
            // atomically and cannot be replaced by this observation.
            let result=op.complete(db,vec![charge,hold],"shadow_precommit_result",&x.verification_id,
                "Reconcile expired exact precommit verification",now,
                json!({"verification_id":x.verification_id,"outcome":"inconclusive","receipt_sha256_hex":digest})).await;
            if result.is_err() {
                let recorded=db.prepare("SELECT 1 AS allowed FROM audit_events WHERE resource_kind='v2_shadow' AND action='shadow_precommit_result' AND resource_id=?1")
                    .bind(&[value_string(&x.verification_id)])?.first::<phase1::Presence>(None).await?.is_some();
                require(recorded, "Expired precommit execution remains unresolved")?;
            }
        }
        Ok(())
    }

    // Repeat the critical live revision/health/verifier guard inside result
    // acceptance, not just before the asynchronous D1 call. Schema guards
    // repeat the exact schedule revision and credential interlock.
    const RESULT_SQL:&str="INSERT INTO v2_shadow_scrub_results
      VALUES(CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_scrub_executions x
        JOIN v2_shadow_scrub_schedule s USING(reservation_id,ordinal)
        JOIN v2_shadow_generations g USING(reservation_id)
        JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
        JOIN v2_shadow_fresh_keyring k USING(enrollment_id)
        JOIN v2_archive_sink_inventory inv ON inv.sink_id=s.sink_id
        WHERE x.scrub_id=?1 AND x.grant_sha256_hex=?5 AND x.copy_attempt_id=s.copy_attempt_id
          AND x.schedule_revision=s.revision AND x.provider_file_id=s.provider_file_id AND x.head_revision_id=s.head_revision_id
          AND x.grant_revision=f.grant_revision AND x.issued_at_ms<=?4
          AND x.expires_at_ms>?4 AND x.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
          AND json_extract(inv.tags_json,'$.cf_verifier_pubkey_hex')=?6 AND k.audit_id=?7)
        THEN ?1 ELSE NULL END,?2,?3,?4)";

    pub(crate) async fn accept(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        receipt: &SignedShadowVerificationReceipt,
        now: u64,
    ) -> Result<Option<ResultRecord>> {
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Ok(None);
        };
        let Work::Scrub { mode, .. } = grant.work else {
            return Ok(None);
        };
        let id = &grant.attempt.grant_id;
        let digest = canonical_digest(receipt)?;
        let binding = signed_attempt_grant_digest_hex(signed).map_err(phase1::invalid)?;
        let tracked = db
            .prepare("SELECT grant_sha256_hex FROM v2_shadow_scrub_executions WHERE scrub_id=?1")
            .bind(&[value_string(id)])?
            .first::<String>(Some("grant_sha256_hex"))
            .await?;
        if tracked.as_deref() != Some(&binding) || receipt.verify(signed).is_err() {
            return Ok(None);
        }
        if let Some(prior) = result_record(db, id).await? {
            return Ok((prior.receipt_sha256_hex == digest).then_some(prior));
        }
        if grants::validate_read_receipt(db, env, signed, receipt, now)
            .await
            .is_err()
        {
            record_inconclusive(db, id, now).await?;
            return Ok(None);
        }
        let charge = CampaignBudget::load(
            db,
            &grant.scope.enrollment_id,
            Some(&grant.scope.reservation_id),
        )
        .await?
        .mandatory_statement(
            db,
            Some(&grant.scope.reservation_id),
            &format!("shadow-scrub-result:{id}"),
            &Charge::coordination()?,
            now,
        )?;
        let write = db.prepare(RESULT_SQL).bind(&[
            value_string(id),
            value_string(outcome(receipt.outcome)),
            value_string(&digest),
            value_u64(receipt.verified_at_ms)?,
            value_string(&binding),
            value_string(&receipt.issuer_pubkey_hex),
            value_string(&grant.key.audit_id),
        ])?;
        let mut writes = vec![charge, write];
        if grant.is_marker()
            && mode == SinkScrubMode::Full
            && receipt.outcome == SinkScrubOutcome::Ok
        {
            writes.push(
                crate::cf_v2_commit_marker::marker_reverification_statement(
                    db, env, signed, receipt, now,
                )
                .await?,
            );
        }
        if receipt.outcome == SinkScrubOutcome::Ok {
            writes.push(db.prepare("INSERT INTO v2_shadow_hold_releases
              SELECT h.hold_id,?2,?3,'shadow-scrub','Exact subsequent read reconciles inconclusive verification'
              FROM v2_shadow_open_holds h JOIN v2_shadow_scrub_executions old ON h.hold_id='scrub:'||old.scrub_id
              JOIN v2_shadow_scrub_results bad ON bad.scrub_id=old.scrub_id
              JOIN v2_shadow_scrub_executions cur ON cur.scrub_id=?1
              JOIN v2_shadow_scrub_results good ON good.scrub_id=cur.scrub_id
              WHERE h.kind='integrity' AND bad.outcome='inconclusive' AND good.outcome='verified'
                AND good.receipt_sha256_hex=?2 AND bad.recorded_at_ms<=good.recorded_at_ms
                AND old.reservation_id=cur.reservation_id AND old.ordinal=cur.ordinal
                AND old.copy_attempt_id=cur.copy_attempt_id AND old.provider_file_id=cur.provider_file_id
                AND old.head_revision_id=cur.head_revision_id AND (old.mode='lookup' OR cur.mode='full')")
                .bind(&[value_string(id),value_string(&digest),value_u64(now)?])?);
        }
        if batch_changes(db, writes).await.is_err() && result_record(db, id).await?.is_none() {
            record_inconclusive(db, id, now).await?;
        }
        Ok(result_record(db, id)
            .await?
            .filter(|r| r.receipt_sha256_hex == digest))
    }

    /// Precommit success is its own immutable ordinal result. Non-success
    /// and expiry remain audit-only reconciliation (never a generation
    /// scrub or a fresh precommit proof).
    pub(crate) async fn accept_precommit(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        receipt: &SignedShadowVerificationReceipt,
        now: u64,
    ) -> Result<Value> {
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Err(phase1::invalid("Shadow grant required"));
        };
        let Work::Precommit {
            source_retained_until_ms,
            ..
        } = grant.work
        else {
            return Err(phase1::invalid("Precommit grant required"));
        };
        let id = &grant.attempt.grant_id;
        let binding = signed_attempt_grant_digest_hex(signed).map_err(phase1::invalid)?;
        require(receipt.verify(signed).is_ok(), "Invalid precommit receipt")?;
        require(db.prepare("SELECT grant_sha256_hex FROM v2_shadow_precommit_executions WHERE verification_id=?1")
            .bind(&[value_string(id)])?.first::<String>(Some("grant_sha256_hex")).await?.as_deref()==Some(&binding),
            "Untracked precommit grant")?;
        let digest = canonical_digest(receipt)?;
        let op = Operation::new("precommit-result", &binding, &digest)?;
        if let Some(prior) = op.replay(db).await? {
            return Ok(prior);
        }
        let valid = grants::validate_read_receipt(db, env, signed, receipt, now)
            .await
            .is_ok();
        let mut writes = vec![
            CampaignBudget::load(
                db,
                &grant.scope.enrollment_id,
                Some(&grant.scope.reservation_id),
            )
            .await?
            .mandatory_statement(
                db,
                Some(&grant.scope.reservation_id),
                &format!("shadow-precommit-result:{id}"),
                &Charge::coordination()?,
                now,
            )?,
        ];
        let status = if valid {
            outcome(receipt.outcome)
        } else {
            "inconclusive"
        };
        if status == "verified" {
            writes.push(db.prepare("INSERT INTO v2_shadow_precommit_verifications
              SELECT verification_id,reservation_id,ordinal,revision,sink_attempt_id,provider_file_id,head_revision_id,grant_revision,
                source_pin_sha256_hex,?3,?4,?5 FROM v2_shadow_precommit_executions WHERE verification_id=?1 AND grant_sha256_hex=?2")
                .bind(&[value_string(id),value_string(&binding),value_u64(source_retained_until_ms)?,value_string(&digest),value_u64(receipt.verified_at_ms)?])?);
        } else {
            writes.push(db.prepare("INSERT INTO v2_shadow_holds VALUES(?1,?2,'integrity',?3,?4,'shadow-scrub','Unverified exact precommit ordinal; hold discretionary work')")
                .bind(&[value_string(&format!("precommit:{id}")),value_string(&grant.scope.enrollment_id),value_string(&digest),value_u64(now)?])?);
        }
        op.complete_checked(
            db,
            &mut writes,
            "shadow_precommit_result",
            id,
            "Reconcile exact ordinal verification",
            now,
            json!({"verification_id":id,"outcome":status,"receipt_sha256_hex":digest}),
            Some(1),
        )
        .await
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn due_work_rotates_generations_and_enrollments_even_at_pressure() {
            let db = rusqlite::Connection::open_in_memory().unwrap();
            db.execute_batch("
              CREATE TABLE v2_shadow_scrub_schedule(reservation_id,ordinal,revision,next_lookup_at_ms,next_full_at_ms,copy_attempt_id,last_full_at_ms);
              CREATE TABLE v2_shadow_generations(reservation_id,enrollment_id,generation_seq,activation_seq,state,kind,terminal_at_ms);
              CREATE TABLE v2_shadow_capabilities(enrollment_id,wave);
              CREATE TABLE v2_shadow_attempts(attempt_id,attempt_set_revision);
              CREATE TABLE v2_shadow_supersession_links(affected_reservation_id,successor_reservation_id);
              CREATE TABLE v2_shadow_fresh_sink(enrollment_id,activation_seq);
              CREATE TABLE v2_shadow_fresh_keyring(enrollment_id);
              CREATE TABLE v2_shadow_occupancy(reservation_id,released_at_ms);
              CREATE TABLE v2_shadow_drill_targets(batch_id,reservation_id);
              CREATE TABLE v2_shadow_drill_batch_seals(batch_id);
              CREATE TABLE v2_shadow_drill_batch_completions(batch_id);
              CREATE TABLE v2_shadow_drill_qualification(reservation_id);
              CREATE TABLE v2_shadow_heads(reservation_id);
              CREATE TABLE v2_shadow_marker_verifications(reservation_id,verified_at_ms);
              CREATE TABLE v2_shadow_loss_incidents(incident_id,affected_reservation_id,kind);
              CREATE TABLE v2_shadow_incident_resolutions(incident_id);
              CREATE TABLE v2_shadow_scrub_executions(scrub_id,reservation_id,ordinal,issued_at_ms);
              CREATE TABLE v2_shadow_scrub_results(scrub_id,outcome,recorded_at_ms);
              INSERT INTO v2_shadow_generations VALUES('a1','a',1,1,'committed','ordinary',1),('a2','a',2,1,'committed','ordinary',2),('b1','b',1,1,'committed','ordinary',3);
              INSERT INTO v2_shadow_capabilities VALUES('a',1),('b',1);
              INSERT INTO v2_shadow_attempts VALUES('a1-D0',1),('a1-R0',1),('a2-marker',1),('b1-D0',1);
              INSERT INTO v2_shadow_fresh_sink VALUES('a',1),('b',1);
              INSERT INTO v2_shadow_fresh_keyring VALUES('a'),('b');
              INSERT INTO v2_shadow_scrub_schedule VALUES('a1','D0',0,1,1,'a1-D0',NULL),('a1','R0',0,1,1,'a1-R0',NULL),
                 ('a2','marker',0,1,1,'a2-marker',NULL),('b1','D0',0,1,1,'b1-D0',NULL);
              ").unwrap();
            let query = || {
                db.prepare(DUE_SQL)
                    .unwrap()
                    .query_map([1_000_000, 1, 700_000, 2], |r| r.get::<_, String>(1))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            assert_eq!(query(), ["a1", "b1"]);
            db.execute_batch(
                "INSERT INTO v2_shadow_scrub_executions VALUES('x','a1','D0',999000);
                INSERT INTO v2_shadow_scrub_results VALUES('x','missing',999000);",
            )
            .unwrap();
            assert_eq!(query(), ["a2", "b1"]);
            db.execute_batch(
                "INSERT INTO v2_shadow_loss_incidents VALUES('loss','a2','committed_loss');",
            )
            .unwrap();
            assert_eq!(query(), ["b1", "a1"]);
        }

        #[test]
        fn signed_outcomes_do_not_treat_missing_or_unknown_as_verified() {
            assert_eq!(outcome(SinkScrubOutcome::Ok), "verified");
            assert_eq!(outcome(SinkScrubOutcome::Missing), "missing");
            assert_eq!(outcome(SinkScrubOutcome::Mismatch), "mismatch");
            assert_eq!(outcome(SinkScrubOutcome::Inconclusive), "inconclusive");
            assert_eq!(7 * super::super::DAY_MS, 604_800_000);
            assert_eq!(30 * super::super::DAY_MS, 2_592_000_000);
        }
    }
}
