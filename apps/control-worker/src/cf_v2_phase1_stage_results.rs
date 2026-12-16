//! Closed Phase 1 staging result admission. An executor's completed upload
//! report is not publication authority. D1 finalizes the task only after each
//! exact reported incarnation has an independently verified staging winner.

use serde::Deserialize;
use serde_json::Value;
use worker::{Result, d1::D1Database};

use crate::cf_v2_phase1_common::{CANARY_ID, digest};
use crate::dataset_policy_support::{sha256_hex, value_string};

pub(crate) const SCHEMA: &str = "carrack-v2-stage-result/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageResult {
    receipts: Vec<StageReceipt>,
    v1_regression: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageReceipt {
    ordinal: String,
    attempt_id: String,
    bucket: String,
    key: String,
    etag: String,
    pack_bytes: u64,
    pack_sha256: String,
    frame_manifest_digest_hex: String,
    r2_class_a_ops_attempted: u64,
}

#[derive(Deserialize)]
struct StageSpec {
    dataset_id: String,
    generation_seq: u64,
    ordinals: Vec<String>,
}

#[derive(Deserialize)]
struct SpecRow {
    spec_json: String,
    spec_sha256_hex: String,
}

fn bare_etag(value: &str) -> bool {
    (32..=64).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn valid_report(
    staging: Option<&str>,
    succeeded: bool,
    report: &Value,
    receipt_digest: Option<&str>,
    spec: &StageSpec,
    result: &StageResult,
) -> bool {
    if spec.dataset_id != CANARY_ID
        || spec.generation_seq != 1
        || spec.ordinals.is_empty()
        || spec.ordinals.len() > 24
        || result.receipts.len() > spec.ordinals.len()
        || (succeeded
            && (result.v1_regression
                || result.receipts.len() != spec.ordinals.len()
                || serde_json::to_vec(report)
                    .ok()
                    .is_none_or(|bytes| receipt_digest != Some(sha256_hex(bytes).as_str()))))
        || (!succeeded && receipt_digest.is_some())
    {
        return false;
    }
    result.receipts.iter().zip(&spec.ordinals).all(|(r, o)| {
        &r.ordinal == o
            && Some(r.bucket.as_str()) == staging
            && carrack_cf_data_plane::auth::valid_safe_id(&r.attempt_id, 128)
            && r.key
                .starts_with("v2/datasets/canary-v2-google-001/ingest/hawk/")
            && carrack_backup_pack::is_v2_staged_object_key(&r.key)
            && bare_etag(&r.etag)
            && (1..=1 << 30).contains(&r.pack_bytes)
            && digest(&r.pack_sha256)
            && digest(&r.frame_manifest_digest_hex)
            && (1..=(1 << 53) - 1).contains(&r.r2_class_a_ops_attempted)
    })
}

pub(crate) async fn validate(
    env: &worker::Env,
    db: &D1Database,
    task_id: &str,
    succeeded: bool,
    plan_digest: Option<&str>,
    receipt_digest: Option<&str>,
    report: &Value,
) -> Result<bool> {
    let Some(spec_row) = db
        .prepare("SELECT spec_json,spec_sha256_hex FROM v2_stage_task_specs WHERE task_id=?1")
        .bind(&[value_string(task_id)])?
        .first::<SpecRow>(None)
        .await?
    else {
        return Ok(false);
    };
    if plan_digest != Some(spec_row.spec_sha256_hex.as_str()) {
        return Ok(false);
    }
    let spec: StageSpec = serde_json::from_str(&spec_row.spec_json)?;
    let Ok(result) = serde_json::from_value::<StageResult>(report.clone()) else {
        return Ok(false);
    };
    // A failed stage can report a regression before any upload. Such a hold
    // requires no R2 access, but every receipt must pin a configured bucket.
    let staging = if result.receipts.is_empty() {
        None
    } else {
        Some(crate::cf_v2_phase1_common::Buckets::load(env)?.staging)
    };
    if !valid_report(
        staging.as_deref(),
        succeeded,
        report,
        receipt_digest,
        &spec,
        &result,
    ) {
        return Ok(false);
    }
    // The INSERT trigger in 0125 repeats the exact attempt/plan binding
    // against the live snapshot of the result-acceptance transaction.
    for r in &result.receipts {
        if db.prepare("SELECT 1 AS allowed FROM v2_write_attempts a
          JOIN v2_generation_object_plan p ON p.dataset_id=a.dataset_id AND p.generation_seq=a.generation_seq AND p.ordinal=a.logical_object_id
          WHERE a.attempt_id=?1 AND a.task_id=?2 AND a.dataset_id='canary-v2-google-001' AND a.generation_seq=1
            AND a.attempt_kind='client_staging_upload' AND a.state IN ('live_uploaded','published')
            AND a.logical_object_id=?3 AND a.bucket=?9 AND a.physical_key=?4
            AND p.plaintext_sha256_hex=?5 AND p.plaintext_bytes=?6 AND p.frame_manifest_digest_hex=?7
            AND (a.state='live_uploaded' OR EXISTS(SELECT 1 FROM v2_published_r2_identities i WHERE i.attempt_id=a.attempt_id AND i.r2_etag=?8))")
            .bind(&[value_string(&r.attempt_id),value_string(task_id),value_string(&r.ordinal),value_string(&r.key),
                value_string(&r.pack_sha256),crate::dataset_policy_support::value_u64(r.pack_bytes)?,
                value_string(&r.frame_manifest_digest_hex),value_string(&r.etag),value_string(&r.bucket)])?.first::<u8>(Some("allowed")).await?.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const STAGING_BUCKET: &str = "carrack-v2-staging-example";
    fn sample() -> Value {
        json!({"receipts":[{
            "ordinal":"D0","attempt_id":"stage-d0","bucket":STAGING_BUCKET,
            "key":"v2/datasets/canary-v2-google-001/ingest/hawk/1/attempts/stage-d0/pack.carrpk",
            "etag":"a".repeat(32),"pack_bytes":1024,"pack_sha256":"b".repeat(64),
            "frame_manifest_digest_hex":"c".repeat(64),"r2_class_a_ops_attempted":1
        }],"v1_regression":false})
    }

    #[test]
    fn staging_result_requires_closed_ordered_exact_safe_receipt_and_digest() {
        let spec = StageSpec {
            dataset_id: CANARY_ID.into(),
            generation_seq: 1,
            ordinals: vec!["D0".into()],
        };
        let report = sample();
        let parsed: StageResult = serde_json::from_value(report.clone()).unwrap();
        let sha = sha256_hex(serde_json::to_vec(&report).unwrap());
        assert!(valid_report(
            Some(STAGING_BUCKET),
            true,
            &report,
            Some(&sha),
            &spec,
            &parsed
        ));
        assert!(!valid_report(
            Some(STAGING_BUCKET),
            true,
            &report,
            Some(&"0".repeat(64)),
            &spec,
            &parsed
        ));
        assert!(!valid_report(
            Some(STAGING_BUCKET),
            false,
            &report,
            Some(&sha),
            &spec,
            &parsed
        ));
        for (field, bad) in [
            ("ordinal", json!("R0")),
            ("etag", json!(format!("\"{}\"", "a".repeat(32)))),
            ("bucket", json!("v1")),
        ] {
            let mut changed = sample();
            changed["receipts"][0][field] = bad;
            let decoded = serde_json::from_value(changed.clone()).unwrap();
            assert!(!valid_report(
                Some(STAGING_BUCKET),
                true,
                &changed,
                Some(&sha256_hex(serde_json::to_vec(&changed).unwrap())),
                &spec,
                &decoded
            ));
        }
        assert!(!valid_report(
            None,
            true,
            &report,
            Some(&sha),
            &spec,
            &parsed
        ));
        assert!(!valid_report(None, false, &report, None, &spec, &parsed));
        let failure = json!({"receipts":[],"v1_regression":true});
        let empty = serde_json::from_value(failure.clone()).unwrap();
        assert!(valid_report(None, false, &failure, None, &spec, &empty));
        assert!(!valid_report(None, true, &failure, None, &spec, &empty));
        let mut unknown = sample();
        unknown["catalog_id"] = json!("bad");
        assert!(serde_json::from_value::<StageResult>(unknown).is_err());
    }
}

/// Shadow staging uses a distinct, single-ordinal, reservation-scoped task.
/// The accepted independent R2 winner is required before a successful work
/// result can enter the generic receipt transaction. A late or failed result
/// may be recorded by P2-08 as reconciliation evidence only.
#[allow(
    dead_code,
    reason = "P2-08 consumes the lease-bound shadow result contract"
)]
pub(crate) mod shadow {
    use super::bare_etag;
    use crate::cf_v2_phase1_common::{
        digest, invalid,
        shadow::{self as common, ReservationRef, exact_integer, safe_id, valid_ordinal},
    };
    use crate::dataset_policy_support::{sha256_hex, value_string, value_u64};
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use worker::{
        Env, Result,
        d1::{D1Database, D1PreparedStatement},
    };

    pub(crate) const SCHEMA: &str = "carrack-v2-shadow-stage-result/v1";

    /// P2-08 places this closed projection under `stage_binding` in its
    /// immutable `side_spec_json`. P2-05 pins the same attempt and revision
    /// in the bounded staging grant; no sequence-only legacy attempt.
    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct StageBinding {
        pub(crate) reservation: ReservationRef,
        pub(crate) archive_id: String,
        pub(crate) ordinal: String,
        pub(crate) attempt_set_revision: u64,
        pub(crate) attempt_id: String,
        pub(crate) plan_binding_digest_hex: String,
    }

    impl StageBinding {
        fn valid(&self, repair: bool) -> bool {
            self.reservation.valid()
                && safe_id(&self.archive_id)
                && safe_id(&self.attempt_id)
                && self.attempt_set_revision > 0
                && exact_integer(self.attempt_set_revision)
                && (repair || self.attempt_set_revision == 1)
                && valid_ordinal(&self.ordinal)
                && digest(&self.plan_binding_digest_hex)
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct StageReceipt {
        pub(crate) grant_id: String,
        pub(crate) grant_revision: u64,
        pub(crate) grant_binding_sha256_hex: String,
        pub(crate) bucket: String,
        pub(crate) key: String,
        pub(crate) incarnation_id: String,
        pub(crate) etag: String,
        pub(crate) pack_bytes: u64,
        pub(crate) pack_sha256: String,
        pub(crate) frame_manifest_digest_hex: String,
        pub(crate) r2_class_a_ops_attempted: u64,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct StageResult {
        pub(crate) schema: String,
        pub(crate) task_id: String,
        pub(crate) task_attempt: u64,
        pub(crate) binding: StageBinding,
        pub(crate) receipt: StageReceipt,
        pub(crate) v1_regression: bool,
    }

    impl StageResult {
        fn valid(&self, staging: &str, task_id: &str, task_attempt: u64, repair: bool) -> bool {
            let r = &self.receipt;
            let Ok(slug) =
                carrack_backup_pack::canonical_physical_root_slug(&self.binding.archive_id)
            else {
                return false;
            };
            self.schema == SCHEMA
                && self.task_id == task_id
                && self.task_attempt == task_attempt
                && task_attempt > 0
                && self.binding.valid(repair)
                && safe_id(task_id)
                && !self.v1_regression
                && safe_id(&r.grant_id)
                && r.grant_revision > 0
                && digest(&r.grant_binding_sha256_hex)
                && r.bucket == staging
                && safe_id(&r.incarnation_id)
                && bare_etag(&r.etag)
                && r.key.len() <= 512
                && r.key.starts_with(&format!("v2/datasets/{slug}/ingest/"))
                && r.key
                    .contains(&format!("/attempts/{}/", self.binding.attempt_id))
                && (1..=1 << 30).contains(&r.pack_bytes)
                && digest(&r.pack_sha256)
                && digest(&r.frame_manifest_digest_hex)
                && (1..=(1 << 53) - 1).contains(&r.r2_class_a_ops_attempted)
        }
    }

    // Use this guard again inside the actual result INSERT. Live work,
    // lease, slot, attempt, exact accepted evidence and grant all contend
    // with incident/preemption and terminal CAS. A lookup before the
    // mutation alone would permit a loss race.
    pub(crate) const LIVE_STAGE_SQL:&str="SELECT 1 AS allowed FROM v2_shadow_live_work_specs s
      JOIN v2_shadow_task_lease_bindings l USING(task_id)
      JOIN task_attempts t ON t.task_id=l.task_id AND t.attempt=l.attempt
      JOIN tasks task ON task.task_id=s.task_id
      JOIN v2_shadow_live_attempt_authority a ON a.attempt_id=?9 AND a.reservation_id=s.reservation_id
      JOIN v2_shadow_object_plan p ON p.reservation_id=a.reservation_id AND p.ordinal=a.ordinal
      JOIN v2_shadow_r2_evidence e ON e.attempt_id=a.attempt_id
      JOIN v2_shadow_attempt_winners w ON w.attempt_id=a.attempt_id
      JOIN v2_shadow_occupancy o ON o.attempt_id=a.attempt_id
      JOIN v2_shadow_generations gen ON gen.reservation_id=a.reservation_id
      JOIN v2_shadow_attempt_sets slot ON slot.reservation_id=a.reservation_id AND slot.ordinal=a.ordinal AND slot.revision=a.attempt_set_revision
      JOIN v2_shadow_generation_escrow_bindings esc ON esc.reservation_id=gen.reservation_id
      JOIN v2_shadow_fresh_keyring kr ON kr.enrollment_id=gen.enrollment_id
      JOIN v2_shadow_fresh_sink fs ON fs.enrollment_id=gen.enrollment_id AND fs.activation_seq=gen.activation_seq
      JOIN v2_shadow_attempt_grants g ON g.attempt_id=a.attempt_id
      JOIN v2_shadow_grant_reconciliations gr ON gr.grant_id=g.grant_id
      WHERE (s.task_id=?1 AND l.attempt=?2 AND s.side_spec_sha256_hex=?3
       AND task.attempt_count=?2 AND t.finished_at_ms IS NULL AND task.state IN ('leased','running','output_uploaded')
       AND task.lease_token_hash_hex=t.lease_token_hash_hex AND task.lease_expires_at_ms=t.lease_expires_at_ms
       AND task.selected_executor_id=s.selected_executor_id AND task.selected_executor_generation=s.selected_executor_generation
       AND t.lease_token_hash_hex=l.lease_token_hash_hex AND s.side_spec_sha256_hex=l.side_spec_sha256_hex
       AND t.executor_id=s.selected_executor_id AND t.executor_generation=s.selected_executor_generation
       AND CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)<=t.lease_expires_at_ms)
       AND (esc.key_id_set_digest_hex=kr.key_id_set_digest_hex AND fs.grant_revision>=esc.grant_revision
         AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.kind IN ('health','source','integrity')
             AND (h.enrollment_id=s.enrollment_id OR h.enrollment_id IS NULL)))
       AND ((?22=0 AND s.kind='stage' AND gen.kind='ordinary' AND s.attempt_set_revision=1)
         OR (?22=1 AND s.kind='repair_stage' AND slot.kind!='sink_only'
           AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses loss
             WHERE loss.reservation_id=s.reservation_id AND loss.ordinal=s.ordinal AND loss.incident_id IS NOT slot.incident_id)
           AND (gen.kind!='successor_repair' OR EXISTS(SELECT 1 FROM v2_shadow_repair_authorities auth
             JOIN v2_shadow_repair_source_pins pin ON pin.pin_id=auth.source_pin_id WHERE auth.reservation_id=gen.reservation_id
               AND pin.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
           AND (slot.kind!='reconstruction' OR EXISTS(SELECT 1 FROM v2_shadow_repair_source_pins pin
             WHERE pin.pin_id=slot.source_pin_id AND pin.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))))
       AND (s.enrollment_id=?4 AND s.archive_id=?5 AND s.reservation_id=?6 AND s.generation_seq=?7
       AND s.ordinal=?8 AND s.attempt_set_revision=?21 AND l.reservation_id=s.reservation_id AND l.attempt_set_revision=?21
       AND json_extract(s.side_spec_json,'$.stage_binding.attempt_id')=?9)
       AND (a.archive_id=s.archive_id AND a.generation_seq=s.generation_seq AND a.ordinal=s.ordinal
       AND a.attempt_set_revision=s.attempt_set_revision AND a.kind='staging' AND a.state='verified')
       AND (a.plan_binding_digest_hex=?10 AND s.plan_binding_digest_hex=?10 AND p.plan_binding_digest_hex=?10
       AND p.plaintext_bytes=?11 AND p.plaintext_sha256_hex=?12 AND p.frame_manifest_digest_hex=?13)
       AND (w.kind='staging' AND w.revision=?21 AND w.evidence_sha256_hex=e.receipt_sha256_hex AND o.released_at_ms IS NULL
       AND e.bucket=?14 AND e.physical_key=?15 AND e.incarnation_id=?16 AND e.r2_etag=?17 AND e.encoded_bytes=?11 AND e.sha256_hex=?12)
       AND (g.grant_id=?18 AND g.grant_revision=?19 AND g.binding_sha256_hex=?20 AND g.grant_kind='stage'
       AND g.reservation_id=s.reservation_id AND g.attempt_set_revision=s.attempt_set_revision
       AND g.grant_revision=(SELECT max(grant_revision) FROM v2_shadow_attempt_grants WHERE attempt_id=a.attempt_id)
       AND e.verified_at_ms BETWEEN g.issued_at_ms AND g.expires_at_ms)";

    const ACCEPT_STAGE_SQL: &str = "INSERT INTO v2_shadow_work_results(task_id,attempt,result_digest_hex,disposition,recorded_at_ms)
        SELECT ?1,?2,?23,'accepted',?24";

    #[derive(Deserialize)]
    struct SpecRow {
        side_spec_json: String,
        side_spec_sha256_hex: String,
    }

    pub(crate) struct ValidatedStage {
        result: StageResult,
        side_spec_digest: String,
        result_digest: String,
        repair: bool,
    }

    impl ValidatedStage {
        fn values(&self) -> Result<Vec<worker::wasm_bindgen::JsValue>> {
            let stage = &self.result;
            let b = &stage.binding;
            let r = &stage.receipt;
            Ok(vec![
                value_string(&stage.task_id),
                value_u64(stage.task_attempt)?,
                value_string(&self.side_spec_digest),
                value_string(&b.reservation.enrollment_id),
                value_string(&b.archive_id),
                value_string(&b.reservation.reservation_id),
                value_u64(b.reservation.generation_seq)?,
                value_string(&b.ordinal),
                value_string(&b.attempt_id),
                value_string(&b.plan_binding_digest_hex),
                value_u64(r.pack_bytes)?,
                value_string(&r.pack_sha256),
                value_string(&r.frame_manifest_digest_hex),
                value_string(&r.bucket),
                value_string(&r.key),
                value_string(&r.incarnation_id),
                value_string(&r.etag),
                value_string(&r.grant_id),
                value_u64(r.grant_revision)?,
                value_string(&r.grant_binding_sha256_hex),
                value_u64(b.attempt_set_revision)?,
                value_u64(u64::from(self.repair))?,
            ])
        }

        /// P2-08 inserts this *before* the generic result row, in the same
        /// D1 batch. The generic-result trigger rejects a stale zero-row
        /// insertion. Check the resulting change count as well.
        pub(crate) fn accept_statement(
            &self,
            db: &D1Database,
            now: u64,
        ) -> Result<D1PreparedStatement> {
            let sql = format!("{ACCEPT_STAGE_SQL} WHERE EXISTS({LIVE_STAGE_SQL})");
            let mut values = self.values()?;
            values.extend([value_string(&self.result_digest), value_u64(now)?]);
            db.prepare(sql).bind(&values)
        }

        pub(crate) fn result_digest(&self) -> &str {
            &self.result_digest
        }
    }

    /// Validate only successful stage acknowledgements. Failed and fenced
    /// work is reconciliation-only and must never create a generic accepted
    /// result. Caller authenticates the selected executor/lease as usual.
    pub(crate) async fn validate(
        env: &Env,
        db: &D1Database,
        submission: StageSubmission<'_>,
    ) -> Result<Option<ValidatedStage>> {
        validate_lane(env, db, submission, false).await
    }

    pub(crate) struct StageSubmission<'a> {
        pub(crate) task_id: &'a str,
        pub(crate) task_attempt: u64,
        pub(crate) succeeded: bool,
        pub(crate) plan_digest: Option<&'a str>,
        pub(crate) receipt_digest: Option<&'a str>,
        pub(crate) report: &'a Value,
    }

    /// Only the typed repair lane can acknowledge a successor or replacement
    /// stage. Both validation and insertion check the current D1 lease/slot.
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn validate_repair(
        env: &Env,
        db: &D1Database,
        submission: StageSubmission<'_>,
    ) -> Result<Option<ValidatedStage>> {
        if !common::repair_enabled(env) {
            return Ok(None);
        }
        validate_lane(env, db, submission, true).await
    }

    async fn validate_lane(
        env: &Env,
        db: &D1Database,
        submission: StageSubmission<'_>,
        repair: bool,
    ) -> Result<Option<ValidatedStage>> {
        let StageSubmission {
            task_id,
            task_attempt,
            succeeded,
            plan_digest,
            receipt_digest,
            report,
        } = submission;
        if !succeeded {
            return Ok(None);
        }
        let Ok(stage) = serde_json::from_value::<StageResult>(report.clone()) else {
            return Ok(None);
        };
        if !stage.valid(
            &crate::cf_v2_phase1_common::Buckets::load(env)?.staging,
            task_id,
            task_attempt,
            repair,
        ) {
            return Ok(None);
        }
        let result_digest = sha256_hex(serde_json::to_vec(report)?);
        if receipt_digest != Some(result_digest.as_str()) {
            return Ok(None);
        }
        let kind = if repair { "repair_stage" } else { "stage" };
        let Some(spec)=db.prepare("SELECT side_spec_json,side_spec_sha256_hex FROM v2_shadow_task_specs WHERE task_id=?1 AND kind=?2")
            .bind(&[value_string(task_id),value_string(kind)])?.first::<SpecRow>(None).await? else{return Ok(None);};
        if plan_digest != Some(spec.side_spec_sha256_hex.as_str())
            || sha256_hex(&spec.side_spec_json) != spec.side_spec_sha256_hex
        {
            return Ok(None);
        }
        let spec_doc: Value = serde_json::from_str(&spec.side_spec_json)?;
        let binding = spec_doc
            .get("stage_binding")
            .ok_or_else(|| invalid("Missing typed shadow staging binding"))?;
        let Ok(binding) = serde_json::from_value::<StageBinding>(binding.clone()) else {
            return Ok(None);
        };
        if binding != stage.binding {
            return Ok(None);
        }
        let result = ValidatedStage {
            result: stage,
            side_spec_digest: spec.side_spec_sha256_hex,
            result_digest,
            repair,
        };
        if db
            .prepare(LIVE_STAGE_SQL)
            .bind(&result.values()?)?
            .first::<u64>(Some("allowed"))
            .await?
            .is_none()
        {
            return Ok(None);
        }
        Ok(Some(result))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        const STAGING_BUCKET: &str = "carrack-v2-staging-example";
        fn report() -> StageResult {
            StageResult {
                schema: SCHEMA.into(),
                task_id: "task-stage".into(),
                task_attempt: 1,
                binding: StageBinding {
                    reservation: ReservationRef {
                        enrollment_id: "enrolled".into(),
                        reservation_id: "reserve-1".into(),
                        generation_seq: 2,
                    },
                    archive_id: "archive".into(),
                    ordinal: "D0".into(),
                    attempt_set_revision: 1,
                    attempt_id: "stage-1".into(),
                    plan_binding_digest_hex: "a".repeat(64),
                },
                receipt: StageReceipt {
                    grant_id: "grant-1".into(),
                    grant_revision: 1,
                    grant_binding_sha256_hex: "b".repeat(64),
                    bucket: STAGING_BUCKET.into(),
                    key: "v2/datasets/archive/ingest/attempts/stage-1/pack.carrpk".into(),
                    incarnation_id: "inc-1".into(),
                    etag: "c".repeat(32),
                    pack_bytes: 1024,
                    pack_sha256: "d".repeat(64),
                    frame_manifest_digest_hex: "e".repeat(64),
                    r2_class_a_ops_attempted: 1,
                },
                v1_regression: false,
            }
        }
        #[test]
        fn stage_key_uses_canonical_physical_root_slug_and_ingest_prefix() {
            let mut s = report();
            s.binding.archive_id = "Archive:NonSlug".into();
            let slug =
                carrack_backup_pack::canonical_physical_root_slug(&s.binding.archive_id).unwrap();
            assert_ne!(slug, s.binding.archive_id);
            s.receipt.key = format!("v2/datasets/{slug}/ingest/attempts/stage-1/pack.carrpk");
            assert!(s.valid(STAGING_BUCKET, "task-stage", 1, false));
            s.receipt.key = format!(
                "v2/datasets/{}/ingest/attempts/stage-1/pack.carrpk",
                s.binding.archive_id
            );
            assert!(!s.valid(STAGING_BUCKET, "task-stage", 1, false));
            s.receipt.key = format!("v2/datasets/{slug}/packs/attempts/stage-1/pack.carrpk");
            assert!(!s.valid(STAGING_BUCKET, "task-stage", 1, false));
        }

        #[test]
        fn exact_wave_one_stage_scope_rejects_stale_task_and_revision() {
            let mut s = report();
            assert!(s.valid(STAGING_BUCKET, "task-stage", 1, false));
            assert!(!s.valid(STAGING_BUCKET, "other-task", 1, false));
            assert!(!s.valid(STAGING_BUCKET, "task-stage", 2, false));
            s.binding.attempt_set_revision = 2;
            assert!(!s.valid(STAGING_BUCKET, "task-stage", 1, false));
            assert!(s.valid(STAGING_BUCKET, "task-stage", 1, true));
            s.binding.attempt_set_revision = 0;
            assert!(!s.valid(STAGING_BUCKET, "task-stage", 1, true));
            s.binding.attempt_set_revision = 1;
            s.binding.attempt_id = "new-attempt".into();
            assert!(!s.valid(STAGING_BUCKET, "task-stage", 1, false));
            s.binding.attempt_id = "stage-1".into();
            s.v1_regression = true;
            assert!(!s.valid(STAGING_BUCKET, "task-stage", 1, false));
        }
    }
}
