//! Physical execution of an already linearized copy retirement. This is not
//! the dead-attempt GC planner. No retention ownership, policy or hold can be
//! changed here, and no object can be discovered by listing a bucket.
//!
//! A separately supplied, expiring, exact-decision permit is required in
//! addition to D1. In particular the GC environment fence cannot enable this
//! executor. Until a rollback-safe automated approval path is available,
//! permits are issued only against independently reconciled live authority.

use std::future::Future;
use std::time::Duration;

use carrack_backup_pack::{v2_dataset_ciphertext_attempt_key, v2_dataset_staging_attempt_key};
use futures_util::future::{Either, select};
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::{Date, Delay, Env, Request, Response, Result};

use crate::dataset_policy_support::{sha256_hex, value_string, value_u64};
use crate::v2_linearized_delete::V2CopyTable;

use crate::cf_v2_phase1_common::Buckets;
const PERMIT_VAR: &str = "CARRACK_V2_COMMITTED_R2_DELETE_PERMIT";
// All pre-commit read grants expire before this interval ends, including
// issuance/clock skew. Writes must also have reached their separate late window.
const READ_GRANT_DRAIN_MS: u64 = 660_000;
const MAX_PERMIT_MS: u64 = 900_000;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn canonical_bucket<'a>(buckets: &'a Buckets, attempt_kind: &str) -> Option<&'a str> {
    match attempt_kind {
        "client_staging_upload" => Some(&buckets.staging),
        "crypto_seal_encrypt" => Some(&buckets.ciphertext),
        _ => None,
    }
}

/// Canonical dedicated-bucket attempt keys only. Shared syntax validation
/// is not authority to enter the legacy committed-delete executor.
pub(crate) fn exact_attempt_key(
    buckets: &Buckets,
    bucket: &str,
    physical_root_slug: &str,
    attempt_id: &str,
    physical_key: &str,
) -> bool {
    let segments = physical_key.split('/').collect::<Vec<_>>();
    let key = match segments.as_slice() {
        ["v2", "datasets", slug, "packs", "attempts", attempt, object]
            if bucket == buckets.ciphertext
                && *slug == physical_root_slug
                && *attempt == attempt_id =>
        {
            let Some(upload_id) = object.strip_suffix(".carrenc1") else {
                return false;
            };
            v2_dataset_ciphertext_attempt_key(None, slug, attempt, upload_id)
        }
        [
            "v2",
            "datasets",
            slug,
            "ingest",
            executor,
            generation,
            "attempts",
            attempt,
            object,
        ] if bucket == buckets.staging && *slug == physical_root_slug && *attempt == attempt_id => {
            let Ok(generation) = generation.parse::<u64>() else {
                return false;
            };
            v2_dataset_staging_attempt_key(None, slug, executor, generation, attempt, object)
        }
        _ => return false,
    };
    key.is_ok_and(|canonical| canonical == physical_key)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeletePermit {
    copy_table: V2CopyTable,
    dataset_id: String,
    physical_key: String,
    incarnation_id: String,
    decision_sha256_hex: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl DeletePermit {
    fn valid_at(&self, now_ms: u64) -> bool {
        self.issued_at_ms <= now_ms
            && now_ms < self.expires_at_ms
            && self.expires_at_ms.saturating_sub(self.issued_at_ms) <= MAX_PERMIT_MS
            && self.decision_sha256_hex.len() == 64
            && self
                .decision_sha256_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
    }
}

// The field order is the canonical JSON permit digest contract. All fields
// come from the exact D1 decision and identity, not from a current R2 HEAD.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct CommittedR2Copy {
    dataset_id: String,
    generation_seq: u64,
    physical_root_slug: String,
    attempt_id: String,
    attempt_kind: String,
    bucket: String,
    physical_key: String,
    incarnation_id: String,
    r2_etag: String,
    encoded_bytes: u64,
    sha256_hex: String,
    commit_request_id: String,
    delete_committed_at_ms: u64,
    hold_epoch: u64,
    policy_epoch: u64,
    deciding_activation_seq: u64,
    deciding_policy_digest: String,
    late_write_window_ends_at_ms: u64,
}

impl CommittedR2Copy {
    fn canonical_key(&self, buckets: &Buckets) -> bool {
        if canonical_bucket(buckets, &self.attempt_kind) != Some(self.bucket.as_str()) {
            return false;
        }
        exact_attempt_key(
            buckets,
            &self.bucket,
            &self.physical_root_slug,
            &self.attempt_id,
            &self.physical_key,
        )
    }

    fn permits(&self, buckets: &Buckets, permit: &DeletePermit, now_ms: u64) -> Result<bool> {
        Ok(permit.valid_at(now_ms)
            && self.dataset_id == permit.dataset_id
            && self.physical_key == permit.physical_key
            && self.incarnation_id == permit.incarnation_id
            && self.canonical_key(buckets)
            && now_ms >= self.late_write_window_ends_at_ms
            && now_ms
                >= self
                    .delete_committed_at_ms
                    .saturating_add(READ_GRANT_DRAIN_MS)
            && sha256_hex(serde_json::to_vec(&(permit.copy_table, self))?)
                == permit.decision_sha256_hex)
    }
}

/// Fence newly issued R2 read capabilities even after an ingest deletion row
/// has been compacted. Historical R2 grant issuance is bounded by
/// `READ_GRANT_DRAIN_MS` from the irrevocable decision.
pub(crate) async fn source_retired(db: &D1Database, bucket: &str, key: &str) -> Result<bool> {
    // Always check the exact persisted identity, including after configuration changes.
    Ok(db
        .prepare(
            "SELECT f.attempt_id
           FROM v2_published_r2_identities i
           JOIN v2_committed_r2_retirement_fences f ON f.attempt_id = i.attempt_id
          WHERE i.bucket = ?1 AND i.physical_key = ?2
          UNION ALL
          SELECT r.attempt_id FROM v2_temp_copy_retirements r
          WHERE r.bucket=?1 AND r.physical_key=?2 AND (r.state IN ('retire_committed','delete_started','absent_confirmed')
              OR EXISTS(SELECT 1 FROM v2_temp_retirement_fence_log l WHERE l.attempt_id=r.attempt_id AND l.event_kind='delete_start'))
          LIMIT 1",
        )
        .bind(&[value_string(bucket), value_string(key)])?
        .first::<String>(Some("attempt_id"))
        .await?
        .is_some())
}

async fn load_decision(db: &D1Database, permit: &DeletePermit) -> Result<Option<CommittedR2Copy>> {
    // Never resolve a deletion bucket from a pool. The pool join is only an
    // additional equality proof, against the immutable verified attempt identity.
    let table = permit.copy_table.as_str();
    db.prepare(format!(
        "SELECT c.dataset_id, c.generation_seq, g.physical_root_slug, a.attempt_id,
                a.attempt_kind, i.bucket, i.physical_key, i.incarnation_id,
                i.r2_etag, i.encoded_bytes, i.sha256_hex, c.commit_request_id,
                c.delete_committed_at_ms, c.hold_epoch, c.policy_epoch,
                c.deciding_activation_seq, c.deciding_policy_digest,
                a.late_write_window_ends_at_ms
           FROM {table} c
           JOIN storage_pools sp ON sp.storage_pool_id = c.storage_pool_id
           JOIN v2_published_r2_identities i
             ON i.bucket = sp.bucket_name AND i.physical_key = c.physical_key
            AND i.incarnation_id = c.incarnation_id
           JOIN v2_committed_r2_retirement_fences f
             ON f.attempt_id = i.attempt_id AND f.copy_table = ?4
            AND f.commit_request_id = c.commit_request_id
           JOIN v2_write_attempts a ON a.attempt_id = i.attempt_id
            AND a.dataset_id = c.dataset_id AND a.generation_seq = c.generation_seq
           JOIN archive_generations_v2 g ON g.dataset_id = c.dataset_id
            AND g.generation_seq = c.generation_seq
           JOIN control_hold_state hs ON hs.singleton = 1
          WHERE c.physical_key = ?1 AND c.incarnation_id = ?2 AND c.dataset_id = ?3
            AND c.state = 'delete_committed' AND c.delete_branch = 'quorum_satisfied'
            AND g.state = 'committed' AND a.state = 'published'
            AND c.encoded_bytes = i.encoded_bytes AND c.cipher_sha256 = i.sha256_hex
            AND c.hold_epoch = hs.hold_epoch AND c.policy_epoch = hs.policy_epoch
            AND EXISTS (SELECT 1 FROM dataset_retention_owners o
                        WHERE o.dataset_id = c.dataset_id AND o.retention_owner = 'v2_quorum_controller')
            AND NOT EXISTS (SELECT 1 FROM v2_attempt_pins p
                            WHERE p.attempt_id = a.attempt_id AND p.released_at_ms IS NULL)
            AND EXISTS (
                SELECT 1 FROM v2_live_qualifying_replicas q
                JOIN v2_archive_sink_inventory s ON s.sink_id = q.sink_id
                WHERE q.dataset_id = c.dataset_id AND q.generation_seq = c.generation_seq
                  AND json_extract(s.tags_json, '$.cf_provider_kind') = 'google_drive'
            )"
    )).bind(&[
        value_string(&permit.physical_key),
        value_string(&permit.incarnation_id),
        value_string(&permit.dataset_id),
        value_string(table),
    ])?.first(None).await
}

/// Read-only proposal for independent operator review. Merely fetching a
/// digest cannot authorize any delete or enable the executor.
pub(crate) async fn propose(env: &Env, request: &Request, db: &D1Database) -> Result<Response> {
    let url = request.url()?;
    let mut table = None;
    let mut dataset_id = None;
    let mut physical_key = None;
    let mut incarnation_id = None;
    for (name, value) in url.query_pairs() {
        let slot = match name.as_ref() {
            "copy_table" => &mut table,
            "dataset_id" => &mut dataset_id,
            "physical_key" => &mut physical_key,
            "incarnation_id" => &mut incarnation_id,
            _ => {
                return crate::http::error_response(
                    "invalid_delete_proposal",
                    "Unknown proposal parameter",
                    400,
                );
            }
        };
        if slot.replace(value.into_owned()).is_some() {
            return crate::http::error_response(
                "invalid_delete_proposal",
                "Duplicate proposal parameter",
                400,
            );
        }
    }
    let Some(copy_table) = table.as_deref().and_then(V2CopyTable::parse) else {
        return crate::http::error_response(
            "invalid_delete_proposal",
            "Exact copy_table required",
            400,
        );
    };
    let (Some(dataset_id), Some(physical_key), Some(incarnation_id)) =
        (dataset_id, physical_key, incarnation_id)
    else {
        return crate::http::error_response(
            "invalid_delete_proposal",
            "Exact dataset, key and incarnation required",
            400,
        );
    };
    if dataset_id.len() > 128 || physical_key.len() > 512 || incarnation_id.len() > 128 {
        return crate::http::error_response(
            "invalid_delete_proposal",
            "Proposal identity exceeds bounds",
            400,
        );
    }
    let input = DeletePermit {
        copy_table,
        dataset_id,
        physical_key,
        incarnation_id,
        decision_sha256_hex: String::new(),
        issued_at_ms: 0,
        expires_at_ms: 0,
    };
    let Some(copy) = load_decision(db, &input).await? else {
        return crate::http::error_response(
            "committed_r2_decision_not_eligible",
            "No matching current committed, Google-qualified V2 R2 decision",
            409,
        );
    };
    if !copy.canonical_key(&Buckets::load(env)?) {
        return crate::http::error_response(
            "committed_r2_decision_not_eligible",
            "Noncanonical temporary R2 object",
            409,
        );
    }
    crate::dataset_policy_support::json_response(
        &json!({
            "copy_table": copy_table,
            "decision": copy,
            "decision_sha256_hex": sha256_hex(serde_json::to_vec(&(copy_table, &copy))?),
            "earliest_delete_at_ms": copy.late_write_window_ends_at_ms.max(copy.delete_committed_at_ms.saturating_add(READ_GRANT_DRAIN_MS)),
            "authorizes_execution": false,
        }),
        200,
    )
}

async fn bounded<T>(f: impl Future<Output = Result<T>>) -> Result<T> {
    let f = std::pin::pin!(f);
    let timer = std::pin::pin!(Delay::from(IO_TIMEOUT));
    match select(f, timer).await {
        Either::Left((result, _)) => result,
        Either::Right(_) => Err(worker::Error::RustError(
            "committed R2 retirement I/O timed out".into(),
        )),
    }
}

async fn record_absence(
    db: &D1Database,
    permit: &DeletePermit,
    copy: &CommittedR2Copy,
) -> Result<()> {
    let observed = Date::now().as_millis();
    let digest = sha256_hex(serde_json::to_vec(&json!({
        "schema": "carrack-v2-r2-absence/v1",
        "decision_sha256_hex": permit.decision_sha256_hex,
        "bucket": copy.bucket,
        "physical_key": copy.physical_key,
        "incarnation_id": copy.incarnation_id,
        "http_status": 404,
        "observed_at_ms": observed
    }))?);
    let verify_id = sha256_hex(format!("committed-r2-delete\0{}", copy.commit_request_id));
    let table = permit.copy_table.as_str();
    let update = db
        .prepare(format!(
            "UPDATE {table} SET state = 'deletion_verified', verify_request_id = ?4,
              deletion_absence_evidence_sha256 = ?5,
              deletion_verified_at_ms = CAST(round(unixepoch('now','subsec')*1000.0) AS INTEGER),
              updated_at_ms = CAST(round(unixepoch('now','subsec')*1000.0) AS INTEGER)
          WHERE physical_key = ?1 AND incarnation_id = ?2 AND commit_request_id = ?3
            AND state = 'delete_committed'"
        ))
        .bind(&[
            value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),
            value_string(&copy.commit_request_id),
            value_string(&verify_id),
            value_string(&digest),
        ])?;
    let audit = db
        .prepare(format!(
            "INSERT INTO audit_events (
            audit_event_id, actor, action, resource_kind, resource_id, detail_json, created_at_ms
         )
         SELECT ?1, 'control-cron', 'v2_copy_deletion_verified', ?2, ?3, ?4, ?5
          WHERE changes() = 1 AND EXISTS (
              SELECT 1 FROM {table} WHERE physical_key = ?6 AND incarnation_id = ?7
               AND state = 'deletion_verified' AND verify_request_id = ?8
          )"
        ))
        .bind(&[
            value_string(&format!("audit_r2retire_{}", &verify_id[..32])),
            value_string(table),
            value_string(&copy.attempt_id),
            value_string(&serde_json::to_string(&json!({
                "decision_sha256_hex": permit.decision_sha256_hex,
                "absence_evidence_sha256": digest, "observed_at_ms": observed,
                "bucket": copy.bucket, "physical_key": copy.physical_key,
                "incarnation_id": copy.incarnation_id, "r2_etag": copy.r2_etag,
            }))?),
            value_u64(observed)?,
            value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),
            value_string(&verify_id),
        ])?;
    crate::d1_compat::batch_changes(db, vec![update, audit]).await?;
    Ok(())
}

/// Execute at most one independently approved committed decision per tick.
/// Disabled unless a fresh, exact permit is present. No R2 or extra D1 work in
/// the default production configuration.
pub(crate) async fn reconcile(env: &Env, db: &D1Database) -> Result<()> {
    let Ok(raw) = env.var(PERMIT_VAR) else {
        return Ok(());
    };
    let permit: DeletePermit = serde_json::from_str(&raw.to_string())?;
    if !env
        .var("CARRACK_V2_CANARY_DATASET_ID")
        .is_ok_and(|v| v.to_string() == permit.dataset_id)
    {
        return Err(worker::Error::RustError(
            "committed deletion permit outside authorized canary scope".into(),
        ));
    }
    let now = Date::now().as_millis();
    if !permit.valid_at(now) {
        return Ok(());
    }
    let Some(copy) = bounded(load_decision(db, &permit)).await? else {
        return Ok(());
    };
    let buckets = Buckets::load(env)?;
    if !copy.permits(&buckets, &permit, now)? {
        return Ok(());
    }
    let binding = if copy.bucket == buckets.staging {
        "V2_STAGING_R2"
    } else if copy.bucket == buckets.ciphertext {
        "V2_CIPHERTEXT_R2"
    } else {
        return Ok(());
    };
    let bucket = env.bucket(binding)?;
    if let Some(head) = bounded(bucket.head(&copy.physical_key)).await? {
        if head.etag().trim_matches('"') != copy.r2_etag || head.size() != copy.encoded_bytes {
            return Err(worker::Error::RustError(
                "committed delete R2 identity changed".into(),
            ));
        }
        // Re-check after the asynchronous HEAD, immediately before the one
        // irreversible operation. All identities and the permit must still match.
        let live = bounded(load_decision(db, &permit)).await?;
        if live.as_ref() != Some(&copy)
            || !copy.permits(&buckets, &permit, Date::now().as_millis())?
        {
            return Ok(());
        }
        bounded(bucket.delete(&copy.physical_key)).await?;
    }
    // A lost delete response is reconciled by the same immutable decision
    // on the next tick, never by substituting a new identity or key.
    if bounded(bucket.head(&copy.physical_key)).await?.is_none() {
        bounded(record_absence(db, &permit, &copy)).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAGING_BUCKET: &str = "carrack-v2-staging-example";
    const CIPHERTEXT_BUCKET: &str = "carrack-v2-ciphertext-example";
    fn buckets() -> Buckets {
        Buckets {
            staging: STAGING_BUCKET.into(),
            ciphertext: CIPHERTEXT_BUCKET.into(),
        }
    }
    fn copy(key: &str, bucket: &str, kind: &str) -> CommittedR2Copy {
        CommittedR2Copy {
            dataset_id: "canary".into(),
            generation_seq: 1,
            physical_root_slug: "canary".into(),
            attempt_id: "a1".into(),
            attempt_kind: kind.into(),
            bucket: bucket.into(),
            physical_key: key.into(),
            incarnation_id: "i1".into(),
            r2_etag: "etag".into(),
            encoded_bytes: 1,
            sha256_hex: "a".repeat(64),
            commit_request_id: "b".repeat(64),
            delete_committed_at_ms: 10,
            hold_epoch: 1,
            policy_epoch: 1,
            deciding_activation_seq: 1,
            deciding_policy_digest: "c".repeat(64),
            late_write_window_ends_at_ms: 100,
        }
    }

    #[test]
    fn only_exact_attempt_paths_in_dedicated_buckets() {
        let key = "v2/datasets/canary/packs/attempts/a1/object.carrenc1";
        assert!(copy(key, CIPHERTEXT_BUCKET, "crypto_seal_encrypt").canonical_key(&buckets()));
        assert!(!copy(key, STAGING_BUCKET, "crypto_seal_encrypt").canonical_key(&buckets()));
        assert!(
            !copy(key, "carrack-example-staging-apac", "crypto_seal_encrypt")
                .canonical_key(&buckets())
        );
        for wrong in [
            "v1/v2/datasets/canary/packs/attempts/a1/object.carrenc1",
            "v2/datasets/other/packs/attempts/a1/object.carrenc1",
            "v2/datasets/canary/packs/attempts/a2/object.carrenc1",
            "v2/datasets/canary/packs/attempts/a1/../object.carrenc1",
        ] {
            assert!(
                !copy(wrong, CIPHERTEXT_BUCKET, "crypto_seal_encrypt").canonical_key(&buckets())
            );
        }
        assert!(
            copy(
                "v2/datasets/canary/ingest/hawk/1/attempts/a1/pack.carrpk",
                STAGING_BUCKET,
                "client_staging_upload"
            )
            .canonical_key(&buckets())
        );
    }

    #[test]
    fn permit_is_exact_and_drain_is_mandatory() {
        let copy = copy(
            "v2/datasets/canary/packs/attempts/a1/object.carrenc1",
            CIPHERTEXT_BUCKET,
            "crypto_seal_encrypt",
        );
        let mut permit = DeletePermit {
            copy_table: V2CopyTable::StagingCopies,
            dataset_id: "canary".into(),
            physical_key: copy.physical_key.clone(),
            incarnation_id: copy.incarnation_id.clone(),
            decision_sha256_hex: sha256_hex(
                serde_json::to_vec(&(V2CopyTable::StagingCopies, &copy)).unwrap(),
            ),
            issued_at_ms: 1,
            expires_at_ms: 800_000,
        };
        assert!(
            !copy
                .permits(&buckets(), &permit, READ_GRANT_DRAIN_MS)
                .unwrap()
        );
        assert!(
            copy.permits(&buckets(), &permit, READ_GRANT_DRAIN_MS + 10)
                .unwrap()
        );
        assert!(
            !copy
                .permits(&buckets(), &permit, permit.expires_at_ms)
                .unwrap()
        );
        permit.dataset_id = "other".into();
        assert!(
            !copy
                .permits(&buckets(), &permit, READ_GRANT_DRAIN_MS + 10)
                .unwrap()
        );
        permit.dataset_id = "canary".into();
        let mut changed = copy;
        changed.r2_etag = "changed".into();
        assert!(
            !changed
                .permits(&buckets(), &permit, READ_GRANT_DRAIN_MS + 10)
                .unwrap()
        );
    }
}
