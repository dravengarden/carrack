//! Explicit audited re-evaluation of a blocked task; normal admission gates remain.
use super::{Candidate, RetryMode, request_deletion, value_u64};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::{Env, Request, Response, Result};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    audit_reason: String,
    #[serde(default)]
    reconcile_all_absent: bool,
}

#[derive(Deserialize)]
struct Audit {
    detail_json: String,
}

pub async fn handle(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    task_id: &str,
) -> Result<Response> {
    let body = request.text().await?;
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if body.len() > 4096
        || !(16..=128).contains(&key.len())
        || task_id.len() != 45
        || !task_id.starts_with("task_")
        || !task_id[5..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return crate::http::error_response(
            "invalid_request",
            "Expected exact task ID, bounded body and idempotency key",
            400,
        );
    }
    let input: Input = match serde_json::from_str(&body) {
        Ok(input) => input,
        Err(_) => {
            return crate::http::error_response(
                "invalid_request",
                "Expected a typed raw-retention retry request",
                400,
            );
        }
    };
    if input.schema != "carrack-task-raw-retention-retry/v1"
        || !(10..=512).contains(&input.audit_reason.len())
    {
        return crate::http::error_response(
            "invalid_request",
            "Expected retry schema and audit reason",
            400,
        );
    }
    let detail = serde_json::json!({"task_id":task_id,"request":input}).to_string();
    let audit_id = format!(
        "audit_{}",
        hex::encode(Sha256::digest(format!(
            "raw-retention-retry:v1\0{task_id}\0{key}"
        )))
    );
    let previous = database
        .prepare("SELECT detail_json FROM audit_events WHERE audit_event_id = ?1")
        .bind(&[audit_id.as_str().into()])?
        .first::<Audit>(None)
        .await?;
    if previous.is_some_and(|row| row.detail_json != detail) {
        return crate::http::error_response(
            "idempotency_conflict",
            "Retry key was bound to another request",
            409,
        );
    }
    let now = worker::Date::now().as_millis();
    let candidate = database
        .prepare(CANDIDATE_SQL)
        .bind(&[task_id.into(), value_u64(now)?])?
        .first::<Candidate>(None)
        .await?;
    let Some(candidate) = candidate else {
        return Response::from_json(
            &serde_json::json!({"task_id":task_id,"state":"not_eligible_or_already_admitted"}),
        );
    };
    database.prepare("INSERT INTO audit_events (audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
        VALUES (?1,'operator','retry_task_raw_retention','task',?2,?3,?4) ON CONFLICT(audit_event_id) DO NOTHING")
        .bind(&[audit_id.into(),task_id.into(),detail.into(),value_u64(now)?])?.run().await?;
    let mode = if input.reconcile_all_absent {
        RetryMode::ReconcileAllAbsent
    } else {
        RetryMode::Recheck
    };
    let admitted = request_deletion(env, database, &candidate, now, mode, None).await?;
    Ok(Response::from_json(&serde_json::json!({"task_id":task_id,"state":if admitted {"delete_requested"} else {"blocked"}}))?
        .with_headers(crate::http::no_store_headers()?))
}

const CANDIDATE_SQL: &str = "SELECT m.task_id,m.attempt,m.receipt_schema,m.upload_set_bucket,
    m.upload_set_object_key,m.upload_set_bytes,m.upload_set_sha256_hex,m.segment_count,
    m.materialized_bytes,m.accepted_at_ms,p.policy_id,p.policy_generation,p.phase,
    p.required_backup_replicas,p.safety_delay_ms,p.maximum_members_per_upload_set,
    d.decision AS existing_decision,d.explanation_json AS existing_explanation_json
 FROM task_materialization_receipts m JOIN tasks t ON t.task_id=m.task_id
 JOIN task_raw_retirement_decisions d ON d.task_id=m.task_id AND d.attempt=m.attempt
 JOIN task_raw_retention_policies p ON p.policy_id=d.policy_id AND p.policy_generation=d.policy_generation
 WHERE m.task_id=?1 AND d.decision='blocked'
   AND (d.blocker_code IS NULL OR d.blocker_code NOT IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined'))
   AND NOT EXISTS (
       SELECT 1 FROM task_raw_retirement_v2_quarantines q
        WHERE q.task_id=d.task_id AND q.attempt=d.attempt
   )
   AND t.state IN ('verified','committed')
   AND p.status='active' AND p.phase='phase1_hawk_only' AND p.required_backup_replicas=0
   AND m.upload_set_object_key NOT GLOB 'v2/ingest/*'
   AND m.upload_set_object_key NOT GLOB 'v2/packs/*'
   AND m.upload_set_object_key NOT GLOB 'v2/blobs/*'
   AND m.upload_set_object_key NOT GLOB '*/v2/ingest/*'
   AND m.upload_set_object_key NOT GLOB '*/v2/packs/*'
   AND m.upload_set_object_key NOT GLOB '*/v2/blobs/*'
   AND instr(CAST(m.upload_set_object_key AS BLOB), X'00') = 0
   AND NOT (
       substr(m.upload_set_object_key, 1, 12) = 'v2/datasets/'
       AND instr(substr(m.upload_set_object_key, 13), '/') BETWEEN 2 AND 64
       AND substr(substr(m.upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
       AND substr(substr(m.upload_set_object_key, 13), 1, instr(substr(m.upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
       AND substr(substr(m.upload_set_object_key, 13), 1, instr(substr(m.upload_set_object_key, 13), '/') - 1) != 'v2'
       AND (
           substr(substr(m.upload_set_object_key, 13), instr(substr(m.upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
           OR substr(substr(m.upload_set_object_key, 13), instr(substr(m.upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
           OR substr(substr(m.upload_set_object_key, 13), instr(substr(m.upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
       )
   )
   AND NOT (
       instr(m.upload_set_object_key, '/v2/datasets/') > 1
       AND instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
       AND substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
       AND substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
       AND substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
       AND (
           substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
           OR substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
           OR substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
       )
   )
   AND NOT EXISTS (
       SELECT 1 FROM dataset_retention_owners o
        WHERE o.dataset_id=t.dataset AND o.retention_owner!='v1_hawk_only'
   )
   AND m.accepted_at_ms+p.safety_delay_ms<=?2
   AND (t.lease_expires_at_ms IS NULL OR t.lease_expires_at_ms<=?2)
   AND NOT EXISTS (SELECT 1 FROM task_materialization_claims c WHERE c.task_id=m.task_id
      AND c.state='claimed' AND c.expires_at_ms>?2)
   AND NOT EXISTS (SELECT 1 FROM retention_holds h WHERE h.released_at_ms IS NULL
      AND (h.expires_at_ms IS NULL OR h.expires_at_ms>?2)
      AND ((h.scope_kind='global' AND h.scope_id='*') OR (h.scope_kind='task' AND h.scope_id=m.task_id)
        OR (h.scope_kind='dataset' AND h.scope_id=t.dataset) OR h.scope_kind IN ('artifact','artifact_copy')))
 ORDER BY m.attempt DESC LIMIT 1";

pub(super) fn digest_matches(
    metadata: &std::collections::HashMap<String, String>,
    expected: &str,
    etag: &str,
) -> bool {
    (metadata
        .get("source-sha256")
        .is_some_and(|sha| sha == expected)
        && metadata
            .get("source-md5")
            .is_some_and(|md5| md5 == etag.trim_matches('"')))
        || metadata
            .get("carrack-compressed-sha256")
            .is_some_and(|sha| sha == expected)
}

#[cfg(test)]
mod tests {
    use super::super::reconciles_all_absent;
    use super::*;
    #[test]
    fn manual_present_members_require_digest_evidence_not_only_size() {
        let mut metadata = std::collections::HashMap::new();
        assert!(!digest_matches(&metadata, "sha", "etag"));
        metadata.insert("source-sha256".into(), "sha".into());
        metadata.insert("source-md5".into(), "etag".into());
        assert!(digest_matches(&metadata, "sha", "etag"));
        assert!(!digest_matches(&metadata, "other", "etag"));
        assert!(!digest_matches(&metadata, "sha", "replacement"));
    }

    #[test]
    fn manual_absence_exception_never_accepts_mixed_or_changed_members() {
        assert!(reconciles_all_absent(
            RetryMode::ReconcileAllAbsent,
            &[Some("member_body_missing"); 2]
        ));
        assert!(!reconciles_all_absent(
            RetryMode::Recheck,
            &[Some("member_body_missing"); 2]
        ));
        assert!(!reconciles_all_absent(
            RetryMode::ReconcileAllAbsent,
            &[Some("member_body_missing"), None]
        ));
        assert!(!reconciles_all_absent(
            RetryMode::ReconcileAllAbsent,
            &[Some("member_evidence_mismatch")]
        ));
        assert!(!reconciles_all_absent(RetryMode::ReconcileAllAbsent, &[]));
    }
}
