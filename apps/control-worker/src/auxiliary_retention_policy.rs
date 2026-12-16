//! Auxiliary files may retire only after their exact task's raw retirement.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::{Result, wasm_bindgen::JsValue};

pub const MINIMUM_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const TASK_SAFETY_DELAY_MS: u64 = 60 * 60 * 1000;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub key: String,
    pub etag: String,
    pub bytes: u64,
    pub uploaded_at_ms: u64,
}

#[derive(Deserialize)]
pub struct Owner {
    pub task_id: String,
    pub dataset: String,
    pub state: String,
    pub retirement_decision: Option<String>,
    pub lease_expires_at_ms: Option<u64>,
    pub updated_at_ms: u64,
    pub claim_count: u64,
    pub hold_count: u64,
}

pub fn event_owner(key: &str) -> Option<(&str, u32)> {
    let parts: Vec<_> = key.split('/').collect();
    if parts.len() != 5
        || parts[0] != "_control"
        || parts[1] != "raw-mirror"
        || parts[4] != "events.jsonl"
    {
        return None;
    }
    let digest = parts[2].strip_prefix("task_")?;
    if digest.len() != 40
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let attempt: u32 = parts[3].strip_prefix("attempt-")?.parse().ok()?;
    (attempt > 0 && parts[3] == format!("attempt-{attempt}")).then_some((parts[2], attempt))
}

#[allow(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "R2 keys and frozen metadata contracts are case-sensitive"
)]
pub fn metadata_kind(key: &str) -> Option<&'static str> {
    if event_owner(key).is_some() {
        return Some("worker_events");
    }
    let parts: Vec<_> = key.split('/').collect();
    if parts.len() > 4 && parts[0] == "raw" && parts[2] == "catalogs" && key.ends_with(".jsonl") {
        return Some("planning_artifacts");
    }
    None
}

pub fn blocker(object: &Object, owner: Option<&Owner>, now_ms: u64) -> Option<&'static str> {
    if metadata_kind(&object.key).is_none() {
        return Some("not_supported_auxiliary_metadata");
    }
    if object.key.len() > 1024
        || object.etag.is_empty()
        || object.etag.len() > 128
        || object.bytes > 16 * 1024 * 1024
    {
        return Some("invalid_object_bounds");
    }
    if object
        .uploaded_at_ms
        .checked_add(MINIMUM_AGE_MS)
        .is_none_or(|time| time > now_ms)
    {
        return Some("metadata_safety_delay");
    }
    let Some(owner) = owner else {
        return Some("exact_task_owner_unresolved");
    };
    if !matches!(owner.state.as_str(), "verified" | "committed")
        || owner.retirement_decision.as_deref() != Some("deletion_verified")
    {
        return Some("task_raw_retirement_not_verified");
    }
    if owner
        .updated_at_ms
        .checked_add(TASK_SAFETY_DELAY_MS)
        .is_none_or(|time| time > now_ms)
    {
        return Some("task_safety_delay");
    }
    if owner.claim_count > 0 || owner.lease_expires_at_ms.is_some_and(|time| time > now_ms) {
        return Some("active_task_lease");
    }
    if owner.hold_count > 0 {
        return Some("retention_hold");
    }
    None
}

pub async fn owner(
    database: &D1Database,
    bucket: &str,
    object: &Object,
    now_ms: u64,
) -> Result<Option<Owner>> {
    let (task_id, attempt) = event_owner(&object.key).map_or(("", 0), |pair| pair);
    database
        .prepare(OWNER_SQL)
        .bind(&[
            JsValue::from_str(bucket),
            JsValue::from_str(&object.key),
            JsValue::from_str(task_id),
            JsValue::from_f64(f64::from(attempt)),
            JsValue::from_str(&now_ms.to_string()),
        ])?
        .first::<Owner>(None)
        .await
}

pub const OWNER_SQL: &str = "WITH exact_owner AS (
    SELECT t.task_id, m.attempt
      FROM tasks t JOIN task_materialization_receipts m ON m.task_id = t.task_id
     WHERE t.task_kind = 'catalog.raw_transfer' AND t.task_id = ?3 AND m.attempt = ?4 AND m.upload_set_bucket = ?1
    UNION ALL
    SELECT bt.task_id, m.attempt
      FROM storage_pools pool
      JOIN catalog_raw_transfer_batches b ON b.storage_pool_id = pool.storage_pool_id
      JOIN catalog_raw_transfer_batch_tasks bt ON bt.plan_id = b.plan_id AND bt.batch_sequence = b.batch_sequence
      JOIN task_materialization_receipts m ON m.task_id = bt.task_id
     WHERE ?3 = '' AND pool.bucket_name = ?1 AND b.object_key = ?2
       AND m.upload_set_bucket = ?1
)
SELECT t.task_id, t.dataset, t.state, t.lease_expires_at_ms, t.updated_at_ms,
       d.decision AS retirement_decision,
       (SELECT COUNT(*) FROM task_materialization_claims c WHERE c.task_id = t.task_id
          AND c.state = 'claimed' AND c.expires_at_ms > CAST(?5 AS INTEGER)) AS claim_count,
       (SELECT COUNT(*) FROM retention_holds h WHERE h.released_at_ms IS NULL
          AND (h.expires_at_ms IS NULL OR h.expires_at_ms > CAST(?5 AS INTEGER))
          AND ((h.scope_kind = 'global' AND h.scope_id = '*')
            OR (h.scope_kind = 'task' AND h.scope_id = t.task_id)
            OR (h.scope_kind = 'dataset' AND h.scope_id = t.dataset)
            OR h.scope_kind IN ('artifact', 'artifact_copy'))) AS hold_count
  FROM exact_owner o JOIN tasks t ON t.task_id = o.task_id
  LEFT JOIN task_raw_retirement_decisions d ON d.task_id = o.task_id AND d.attempt = o.attempt
 ORDER BY o.attempt DESC LIMIT 1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_and_evidence_files_cannot_enter_auxiliary_retirement() {
        for key in [
            "raw/a/source/events.jsonl",
            "_control/raw-mirror/task_bad/attempt-1/events.jsonl",
            "raw/a/source/file.lz4",
            "_control/raw-mirror/task_bad/attempt-1/ledger.jsonl",
        ] {
            assert_eq!(metadata_kind(key), None);
        }
        assert_eq!(
            metadata_kind("raw/a/catalogs/a/plans/p/batch.jsonl"),
            Some("planning_artifacts")
        );
    }

    #[test]
    fn successful_task_alone_is_never_deletion_authority() {
        let object = Object {
            key: "raw/a/catalogs/a/plans/p/batch.jsonl".into(),
            etag: "abc".into(),
            bytes: 10,
            uploaded_at_ms: 1,
        };
        let mut owner = Owner {
            task_id: "task".into(),
            dataset: "data".into(),
            state: "verified".into(),
            retirement_decision: None,
            lease_expires_at_ms: None,
            updated_at_ms: 1,
            claim_count: 0,
            hold_count: 0,
        };
        let now = MINIMUM_AGE_MS + 1;
        assert_eq!(
            blocker(&object, Some(&owner), now),
            Some("task_raw_retirement_not_verified")
        );
        owner.retirement_decision = Some("deletion_verified".into());
        assert_eq!(blocker(&object, Some(&owner), now), None);
        owner.hold_count = 1;
        assert_eq!(blocker(&object, Some(&owner), now), Some("retention_hold"));
        owner.hold_count = 0;
        owner.claim_count = 1;
        assert_eq!(
            blocker(&object, Some(&owner), now),
            Some("active_task_lease")
        );
        assert_eq!(
            blocker(&object, Some(&owner), now - 1),
            Some("metadata_safety_delay")
        );
    }
}
