//! Control's finite shadow backup task orchestration.
//!
//! Admission and mandatory reconciliation are distinct: fencing an admitted
//! reservation must not strand its capacity when new admission is paused.

use crate::cf_v2_phase1_common::shadow::{ReservationRef, canonical_digest};
use crate::cf_v2_phase1_generation::shadow::{
    AbandonReason, FinalizeAbandonment, finalize_abandonment, finalize_successor_abandonment,
};
use crate::dataset_policy_support::{sha256_hex, value_opt_string, value_string, value_u64};
use serde::{Deserialize, Serialize};
use worker::{Env, Result, d1::D1Database};

const ENROLLMENTS_PER_TICK: u64 = 4;
const CURSOR_RETRY_MS: u64 = 60_000;

fn lane_result<T>(lane: &str, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            #[cfg(target_arch = "wasm32")]
            worker::console_error!("Shadow lane {lane} remains pending: {error}");
            #[cfg(not(target_arch = "wasm32"))]
            eprintln!("Shadow lane {lane} remains pending: {error}");
            None
        }
    }
}

fn log_lane<T>(lane: &str, result: Result<T>) {
    let _ = lane_result(lane, result);
}

const SEED_ABANDONMENT_CURSORS_SQL: &str = "
    INSERT INTO v2_shadow_due_cursors(enrollment_id,lane,revision,scan_cycle,next_due_at_ms)
    SELECT g.enrollment_id,'mandatory_reconcile',0,0,?1
      FROM v2_shadow_generations g JOIN v2_shadow_abandonment_intents f USING(reservation_id)
      JOIN v2_shadow_current_policies p USING(enrollment_id,activation_seq)
      JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
      WHERE g.state='reserved' AND g.kind IN ('ordinary','successor_repair')
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_due_cursors d
          WHERE d.enrollment_id=g.enrollment_id AND d.lane='mandatory_reconcile')
      ORDER BY g.enrollment_id LIMIT ?2";

const DUE_ABANDONMENTS_SQL: &str =
    "SELECT d.enrollment_id,d.revision,g.reservation_id,g.generation_seq,g.kind
    FROM v2_shadow_due_cursors d JOIN v2_shadow_generations g USING(enrollment_id)
    JOIN v2_shadow_abandonment_intents f USING(reservation_id)
    JOIN v2_shadow_current_policies p USING(enrollment_id,activation_seq)
    JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
    WHERE d.lane='mandatory_reconcile' AND d.next_due_at_ms<=?1
      AND g.state='reserved' AND g.kind IN ('ordinary','successor_repair')
    ORDER BY d.last_selected_at_ms,d.next_due_at_ms,d.enrollment_id LIMIT ?2";

const ADVANCE_ABANDONMENT_CURSOR_SQL: &str = "
    UPDATE v2_shadow_due_cursors SET revision=revision+1,
      next_due_at_ms=?4,last_selected_at_ms=MAX(COALESCE(last_selected_at_ms,0),?3)
    WHERE enrollment_id=?1 AND lane='mandatory_reconcile' AND revision=?2
      AND next_due_at_ms<=?3";

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReservationKind {
    Ordinary,
    SuccessorRepair,
}

#[derive(Deserialize)]
struct DueAbandonment {
    enrollment_id: String,
    revision: u64,
    reservation_id: String,
    generation_seq: u64,
    kind: ReservationKind,
}

/// Readiness is a metadata observation, not a caller-supplied authorization
/// to abandon. The terminal operation repeats the exact fence and durable
/// reconciliation guards in its atomic D1 mutation.
const RECONCILED_ABANDONMENT_SQL: &str = "
    SELECT g.enrollment_id,g.reservation_id,g.generation_seq,f.reason,f.incident_id,
        f.audit_reason,f.fenced_at_ms,
        (SELECT COUNT(*) FROM v2_shadow_task_specs s WHERE s.reservation_id=g.reservation_id) AS task_count,
        (SELECT COUNT(*) FROM task_attempts a JOIN v2_shadow_task_specs s USING(task_id)
            WHERE s.reservation_id=g.reservation_id) AS lease_count,
        (SELECT COUNT(*) FROM v2_shadow_attempts a WHERE a.reservation_id=g.reservation_id) AS attempt_count,
        (SELECT COUNT(*) FROM v2_shadow_attempt_grants a WHERE a.reservation_id=g.reservation_id) AS grant_count
      FROM v2_shadow_generations g JOIN v2_shadow_abandonment_intents f USING(reservation_id)
      JOIN v2_shadow_current_policies p USING(enrollment_id,activation_seq)
      JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2
        AND g.state='reserved' AND g.kind IN ('ordinary','successor_repair')
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN tasks t USING(task_id)
            WHERE s.reservation_id=g.reservation_id
            AND (t.state NOT IN ('committed','failed','cancelled')
                OR COALESCE(t.lease_expires_at_ms,0)>?3))
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN task_attempts a USING(task_id)
            WHERE s.reservation_id=g.reservation_id AND (a.finished_at_ms IS NULL
                OR MAX(a.lease_expires_at_ms,COALESCE(a.max_granted_lease_expires_at_ms,a.lease_expires_at_ms))>?3))
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN tasks t USING(task_id)
            JOIN v2_shadow_drill_batches b ON b.batch_id=json_extract(s.side_spec_json,'$.assignment.batch.batch_id')
            JOIN v2_shadow_drill_targets target ON target.batch_id=b.batch_id
            JOIN v2_shadow_loss_incidents i ON i.affected_reservation_id=target.reservation_id AND i.affected_proof_id=target.proof_id
            WHERE f.reason='repair_preemption' AND s.kind='drill' AND s.enrollment_id=g.enrollment_id
              AND i.incident_id=f.incident_id AND i.confirmed_at_ms>b.captured_at_ms
              AND (t.state NOT IN ('committed','failed','cancelled') OR EXISTS(SELECT 1 FROM task_attempts a
                  WHERE a.task_id=s.task_id AND (a.finished_at_ms IS NULL
                    OR MAX(a.lease_expires_at_ms,COALESCE(a.max_granted_lease_expires_at_ms,a.lease_expires_at_ms))>?3))))
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=g.reservation_id
            AND (a.state='live' OR NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_reconciliations r
                WHERE r.attempt_id=a.attempt_id)))
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_grants a WHERE a.reservation_id=g.reservation_id
            AND (a.expires_at_ms>?3 OR NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r
                WHERE r.grant_id=a.grant_id)))
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_outbox o
            JOIN v2_shadow_dispatch_attempts d USING(enrollment_id,operation_id)
            LEFT JOIN v2_shadow_dispatch_results x USING(enrollment_id,operation_id,dispatch_seq)
            LEFT JOIN v2_shadow_dispatch_reconciliations y USING(enrollment_id,operation_id,dispatch_seq)
            WHERE o.reservation_id=g.reservation_id AND (x.outcome IS NULL OR (x.outcome='unknown' AND y.outcome IS NULL)))";

#[derive(Deserialize, Serialize)]
struct ReconciledAbandonment {
    enrollment_id: String,
    reservation_id: String,
    generation_seq: u64,
    reason: AbandonReason,
    incident_id: Option<String>,
    audit_reason: String,
    fenced_at_ms: u64,
    task_count: u64,
    lease_count: u64,
    attempt_count: u64,
    grant_count: u64,
}

async fn reconcile_abandonment(db: &D1Database, due: &DueAbandonment, now: u64) -> Result<()> {
    crate::lease_reconciler::drain_fenced_shadow_tasks(db, &due.reservation_id, now).await?;
    crate::lease_reconciler::drain_stale_shadow_tasks(db, &due.enrollment_id, now, true).await?;
    crate::cf_data_plane_gc_reconciler::drain_fenced_shadow_attempts(db, &due.reservation_id, now)
        .await?;
    reconcile_attempt_dispatches(
        db,
        &ReservationRef {
            enrollment_id: due.enrollment_id.clone(),
            reservation_id: due.reservation_id.clone(),
            generation_seq: due.generation_seq,
        },
        now,
    )
    .await?;
    let Some(drained) = db
        .prepare(RECONCILED_ABANDONMENT_SQL)
        .bind(&[
            value_string(&due.enrollment_id),
            value_string(&due.reservation_id),
            value_u64(now)?,
        ])?
        .first::<ReconciledAbandonment>(None)
        .await?
    else {
        return Ok(());
    };

    // Keep the exact reason and incident from the immutable fence. D1's
    // terminal trigger releases only this reservation's member claims and
    // retains the occupancy charges.
    let evidence = canonical_digest(&("carrack-v2-shadow-fenced-drain/v1", &drained))?;
    let op_key = canonical_digest(&(
        "abandon-fenced-reservation",
        &drained.enrollment_id,
        &drained.reservation_id,
    ))?;
    let request = FinalizeAbandonment {
        reservation: ReservationRef {
            enrollment_id: drained.enrollment_id,
            reservation_id: drained.reservation_id,
            generation_seq: drained.generation_seq,
        },
        expected_reason: drained.reason,
        expected_incident_id: drained.incident_id,
        reconciliation_sha256_hex: evidence,
        audit_reason: drained.audit_reason,
    };
    match due.kind {
        ReservationKind::Ordinary => finalize_abandonment(db, &op_key, &request).await?,
        ReservationKind::SuccessorRepair => {
            let result = finalize_successor_abandonment(db, &op_key, &request).await?;
            log_lane(
                "abandoned successor slot release",
                release_drained_successor(db).await,
            );
            result
        }
    };
    Ok(())
}

const SHADOW_RETIREMENT_COPIES_PER_TICK: u64 = 2;

/// Mandatory reconciliation of previously admitted shadow reservations.
///
/// No fresh admission is performed here. It remains safe to call after
/// disabling ordinary admission: an exact existing D1 fence and activation
/// capability are required. Physical retirement has its own independent
/// default-off environment, exact allowlist/epoch and external fence.
#[allow(
    dead_code,
    reason = "P2-11 wires the finite shadow reconciliation tick"
)]
pub(crate) async fn reconcile_abandonments(env: &Env, db: &D1Database) -> Result<()> {
    log_lane("fenced abandonment", reconcile_abandonment_page(db).await);
    // Abandoned winners remain independently discoverable. A retirement
    // fence or R2 observation error must not suppress other integrity work.
    // Keep shadow retirement at two copies per shared Cron wave so cursor
    // rotation stays bounded well within req-b40053 alongside canary cleanup.
    log_lane(
        "retirement",
        crate::cf_v2_phase1_retirement::shadow::tick(env, db, SHADOW_RETIREMENT_COPIES_PER_TICK)
            .await,
    );
    log_lane(
        "retired successor slot release",
        release_drained_successor(db).await,
    );
    Ok(())
}

const DRAINED_SUCCESSOR_SQL: &str = "SELECT g.reservation_id,g.archive_id,g.generation_seq
    FROM v2_shadow_successor_capacity s JOIN v2_shadow_generations g USING(reservation_id)
    CROSS JOIN v2_shadow_shared_capacity c
    WHERE s.singleton=1 AND s.reservation_id IS NOT NULL AND c.successor_bytes=0
      AND (g.state='abandoned' OR (g.state='committed' AND EXISTS(
        SELECT 1 FROM v2_shadow_marker_evidence m WHERE m.reservation_id=g.reservation_id)))
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.reservation_id=g.reservation_id AND o.released_at_ms IS NULL)
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=g.reservation_id AND a.state='live')";

async fn release_drained_successor(db: &D1Database) -> Result<()> {
    #[derive(Deserialize)]
    struct Slot {
        reservation_id: String,
        archive_id: String,
        generation_seq: u64,
    }
    let Some(slot) = db
        .prepare(DRAINED_SUCCESSOR_SQL)
        .first::<Slot>(None)
        .await?
    else {
        return Ok(());
    };
    let capacity = CapacitySnapshot::load(db, &slot.archive_id, slot.generation_seq).await?;
    // The snapshot repeats the exact terminal and absence guards. A new
    // charge or a concurrently released slot can invalidate the first read.
    let Ok(release) = capacity.release_slot_statement(db, &slot.reservation_id) else {
        return Ok(());
    };
    if let Err(error) = crate::d1_compat::run_changes(&release).await {
        let current = CapacitySnapshot::load(db, &slot.archive_id, slot.generation_seq).await?;
        if current.revision == capacity.revision && current.slot_revision == capacity.slot_revision
        {
            return Err(error);
        }
    }
    Ok(())
}

async fn reconcile_abandonment_page(db: &D1Database) -> Result<()> {
    let now = crate::cf_v2_phase1_common::shadow::now(db).await?;
    let seed = db
        .prepare(SEED_ABANDONMENT_CURSORS_SQL)
        .bind(&[value_u64(now)?, value_u64(ENROLLMENTS_PER_TICK)?])?;
    crate::d1_compat::run_changes(&seed).await?;
    let rows = db
        .prepare(DUE_ABANDONMENTS_SQL)
        .bind(&[value_u64(now)?, value_u64(ENROLLMENTS_PER_TICK)?])?
        .all()
        .await?
        .results::<DueAbandonment>()?;
    for due in rows {
        // Rotate before work: a held archive or a crash after cursor CAS
        // must not monopolize the next bounded enrollment page. The work
        // remains due and discoverable when this bounded backoff ends.
        let advanced = async {
            let advance = db.prepare(ADVANCE_ABANDONMENT_CURSOR_SQL).bind(&[
                value_string(&due.enrollment_id),
                value_u64(due.revision)?,
                value_u64(now)?,
                value_u64(now.saturating_add(CURSOR_RETRY_MS))?,
            ])?;
            crate::d1_compat::run_changes(&advance).await
        }
        .await;
        if lane_result("abandonment cursor", advanced) != Some(1) {
            continue;
        }
        if let Err(error) = reconcile_abandonment(db, &due, now).await {
            worker::console_error!("Shadow abandonment remains pending: {}", error);
        }
    }
    Ok(())
}

use crate::{
    cf_v2_generation_reservation::shadow::{
        self as reservations, FrozenWindow, PendingMember, ReserveRequest,
    },
    cf_v2_phase1_common::{
        self as phase1, invalid,
        shadow::{self as common, AttemptSlotRef, HeadRef, SupersessionTarget, require},
    },
    cf_v2_phase1_generation::shadow as generations,
    cf_v2_phase1_identity::shadow::fresh_escrow,
    cf_v2_rollout_budget::shadow::{
        CapacityLane, CapacitySnapshot, GenerationPlan, InitialAllowance,
    },
    task_placement_repository::shadow::{self as placement, Kind},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::{
    FrozenPackManifest, carrenc1_frame_manifest_digest,
    recovery_v2::{
        COMMIT_ATTESTATION_SCHEMA, CommitAttestation, FullObjectPlan, ObjectPlanEntry,
        REPLICA_MANIFEST_SCHEMA, ReplicaManifest, ReplicaManifestEntry, ReplicaVerificationMode,
        counted_replica_set_digest,
        shadow::{
            CommitMarker, CustodyPin, RecoveryHistory, SignedCommitMarker, SignedCustodyReceipt,
            SignedHeadAnchor, drill::DrillRequest,
        },
    },
};
use carrack_cf_data_plane::{
    attempt_grant::{
        SignedAttemptGrant,
        shadow::{
            self as grants, GoogleScope, Grant, KeyScope, Plan as ObjectGrantPlan, R2Target,
            R2Winner, Repair, Scope, Work,
        },
    },
    crypto_seal_receipt::{SignedCryptoSealReceipt, SignedMetadataMarkerSealReceipt},
    sink_receipt::{SignedMetadataMarkerCopyReceipt, SignedSinkVerificationReceipt},
};
use serde_json::{Value, json};
use worker::d1::D1PreparedStatement;

const REASON: &str = "Control-selected finite shadow orchestration";
const WORK_SCHEMA: &str = "carrack-v2-shadow-work/v1";
const WINDOW_MEMBERS: u64 = 32;
const MAX_SOURCE_WINDOW: u64 = 1536 * 1024 * 1024;
const META_RUNTIME: u64 = 120_000;
const PREP_RUNTIME: u64 = 7_200_000;
const WRITE_RUNTIME: u64 = 600_000;
// Custody handoffs are finite and leave ample room inside a 24-hour
// anchor freshness interval even when an independent domain is slow.
const ANCHOR_EXPORT_RUNTIME: u64 = 2 * 60 * 60 * 1_000;
const DRILL_RUNTIME: u64 = 6 * 60 * 60 * 1_000;

fn pack_err(e: impl std::fmt::Display) -> worker::Error {
    invalid(&e.to_string())
}
fn field<T: serde::de::DeserializeOwned>(doc: &Value, key: &str) -> Result<T> {
    let field = doc
        .get(key)
        .ok_or_else(|| invalid("Missing exact shadow work field"))?;
    Ok(serde_json::from_value(field.clone())?)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct WorkSpec {
    pub(crate) task_id: String,
    pub(crate) enrollment_id: String,
    pub(crate) archive_id: String,
    pub(crate) reservation_id: Option<String>,
    pub(crate) proposed_reservation_id: Option<String>,
    pub(crate) generation_seq: u64,
    pub(crate) kind: Kind,
    pub(crate) ordinal: Option<String>,
    pub(crate) attempt_set_revision: Option<u64>,
    pub(crate) plan_binding_digest_hex: String,
    pub(crate) member_root_sha256_hex: String,
    pub(crate) member_count: u64,
    pub(crate) source_bytes: u64,
    pub(crate) destination_bytes_limit: u64,
    pub(crate) network_bytes_limit: u64,
    pub(crate) runtime_limit_ms: u64,
    pub(crate) deadline_ms: u64,
    pub(crate) selected_executor_id: String,
    pub(crate) selected_executor_generation: u64,
    pub(crate) side_spec_json: String,
    pub(crate) side_spec_sha256_hex: String,
}
impl WorkSpec {
    fn document(&self) -> Result<Value> {
        require(
            sha256_hex(self.side_spec_json.as_bytes()) == self.side_spec_sha256_hex,
            "Immutable selected work digest changed",
        )?;
        let doc: Value = serde_json::from_str(&self.side_spec_json)?;
        require(
            doc["schema"] == WORK_SCHEMA
                && self
                    .kind
                    .matches_action(doc["action"].as_str().unwrap_or_default()),
            "Wave 1 selected work required",
        )?;
        Ok(doc)
    }
    fn reservation(&self) -> Result<ReservationRef> {
        Ok(ReservationRef {
            enrollment_id: self.enrollment_id.clone(),
            reservation_id: self
                .reservation_id
                .as_ref()
                .or(self.proposed_reservation_id.as_ref())
                .ok_or_else(|| invalid("Missing exact selected reservation"))?
                .clone(),
            generation_seq: self.generation_seq,
        })
    }
}

pub(crate) async fn work_spec(db: &D1Database, task_id: &str) -> Result<Option<WorkSpec>> {
    db.prepare("SELECT * FROM v2_shadow_task_specs WHERE task_id=?1")
        .bind(&[value_string(task_id)])?
        .first(None)
        .await
}

// Oldest unserved enrollment wins within this executor generation.
// A runner with a body operation in flight may decline other body work;
// the choice among exact selected metadata tasks remains Control's.
fn selected_work_sql(repair_enabled: bool) -> String {
    let gate = crate::task_lease_repository::shadow_work_gate(repair_enabled);
    format!(
        "SELECT s.* FROM v2_shadow_live_work_specs s JOIN tasks t USING(task_id)
        WHERE s.selected_executor_id=?1 AND s.selected_executor_generation=?2
          AND t.state='pending' AND t.attempt_count=0 AND t.not_before_ms<=?3
          AND (s.reservation_id IS NOT NULL OR ?4=1 OR s.kind='repair_prepare')
          AND (?5=1 OR json_extract(s.side_spec_json,'$.action') IN
              ('sign_commit','repair_sign_commit','marker_sign','anchor_sign','anchor_export','drill'))
          AND {gate}
        ORDER BY COALESCE((SELECT MAX(a.leased_at_ms)
            FROM task_attempts a JOIN v2_shadow_task_specs previous USING(task_id)
            WHERE previous.enrollment_id=s.enrollment_id
              AND previous.selected_executor_id=?1 AND previous.selected_executor_generation=?2
              AND a.executor_id=?1 AND a.executor_generation=?2),0),
          CASE s.kind WHEN 'scrub' THEN 0 WHEN 'drill' THEN 1 WHEN 'anchor' THEN 2
            WHEN 'marker' THEN 3 ELSE 4 END,t.created_at_ms,s.task_id LIMIT 8"
    )
}

pub(crate) async fn selected_work(
    db: &D1Database,
    executor: &str,
    generation: u64,
    allow_admission: bool,
    allow_body_work: bool,
    now: u64,
    repair_enabled: bool,
) -> Result<Vec<WorkSpec>> {
    db.prepare(selected_work_sql(repair_enabled))
        .bind(&[
            value_string(executor),
            value_u64(generation)?,
            value_u64(now)?,
            value_u64(u64::from(allow_admission))?,
            value_u64(u64::from(allow_body_work))?,
        ])?
        .all()
        .await?
        .results()
}

#[derive(Deserialize)]
struct BatchMetadata {
    materialization: Value,
    binding: String,
}

async fn assigned_batch(env: &Env, doc: &Value) -> Result<Value> {
    let meta: BatchMetadata = field(doc, "batch")?;
    let bytes = meta.materialization["upload_set_bytes"]
        .as_u64()
        .ok_or_else(|| invalid("Missing batch length"))?;
    let key = meta.materialization["upload_set_object_key"]
        .as_str()
        .ok_or_else(|| invalid("Missing batch metadata identity"))?;
    let hash = meta.materialization["upload_set_sha256_hex"]
        .as_str()
        .ok_or_else(|| invalid("Missing batch digest"))?;
    require(
        bytes > 0 && bytes <= 1024 * 1024 && key.ends_with(".upload-set.json"),
        "Finite immutable upload set required",
    )?;
    let bucket = env.bucket(&meta.binding)?;
    let object = bucket
        .get(key)
        .execute()
        .await?
        .ok_or_else(|| invalid("Exact accepted upload set unavailable"))?;
    require(
        object.size() == bytes,
        "Accepted upload-set metadata length changed",
    )?;
    let body = object
        .body()
        .ok_or_else(|| invalid("Missing upload-set metadata body"))?
        .bytes()
        .await?;
    require(
        body.len() as u64 == bytes && sha256_hex(&body) == hash,
        "Accepted upload-set digest changed",
    )?;
    Ok(
        json!({"materialization":meta.materialization,"upload_set":serde_json::from_slice::<Value>(&body)?}),
    )
}

/// Response to an exact selected lease. Metadata may be fetched using a
/// frozen source pointer; all payload transfers remain off Control.
pub(crate) async fn delivery(
    env: &Env,
    db: &D1Database,
    spec: &WorkSpec,
    lease: &crate::task_lease_repository::AcquiredLease,
) -> Result<Value> {
    let doc = spec.document()?;
    let mut delivery = json!({
        "task_id":spec.task_id,"task_kind":spec.kind.task(),"attempt":lease.attempt,
        "lease_token":lease.lease_token,"lease_expires_at_ms":lease.lease_expires_at_ms,
        "server_now_ms":lease.server_now_ms,"spec_sha256_hex":spec.side_spec_sha256_hex,
        "side_spec":doc,"enrollment_id":spec.enrollment_id,"archive_id":spec.archive_id,
        "selected_executor_id":spec.selected_executor_id,"selected_executor_generation":spec.selected_executor_generation,
        "member_count":spec.member_count,"member_root_sha256_hex":spec.member_root_sha256_hex,
        "source_bytes":spec.source_bytes,"destination_bytes_limit":spec.destination_bytes_limit,
        "network_bytes_limit":spec.network_bytes_limit,"runtime_limit_ms":spec.runtime_limit_ms,"deadline_ms":spec.deadline_ms
    });
    match doc["action"].as_str() {
        Some("prepare") => delivery["batch_evidence"] = assigned_batch(env, &doc).await?,
        Some("stage" | "repair_stage" | "marker_stage") => {
            delivery["grant"] =
                serde_json::to_value(issue_stage_grant(env, db, spec, lease, &doc).await?)?;
        }
        _ => {}
    }
    Ok(delivery)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AnchorPageRequest {
    pub(crate) task_id: String,
    pub(crate) attempt: u64,
    pub(crate) lease_token: String,
    pub(crate) side_spec_sha256_hex: String,
    pub(crate) after_generation_seq: u64,
}

fn anchor_page_sql(repair_enabled: bool) -> String {
    let gate = crate::task_lease_repository::shadow_work_gate(repair_enabled);
    format!("SELECT s.* FROM v2_shadow_live_work_specs s JOIN tasks t USING(task_id)
        JOIN v2_shadow_task_lease_bindings b USING(task_id)
        JOIN task_attempts a ON a.task_id=b.task_id AND a.attempt=b.attempt
        WHERE s.task_id=?1 AND s.selected_executor_id=?2 AND s.selected_executor_generation=?3
          AND b.attempt=?4 AND b.lease_token_hash_hex=?5 AND s.side_spec_sha256_hex=?6
          AND b.side_spec_sha256_hex=s.side_spec_sha256_hex AND t.attempt_count=a.attempt
          AND b.reservation_id=s.reservation_id AND b.attempt_set_revision IS s.attempt_set_revision
          AND a.executor_id=s.selected_executor_id AND a.executor_generation=s.selected_executor_generation
          AND a.lease_token_hash_hex=b.lease_token_hash_hex AND a.finished_at_ms IS NULL
          AND t.lease_token_hash_hex=a.lease_token_hash_hex AND t.state IN ('leased','running')
          AND a.lease_expires_at_ms>MAX(?7,CAST(unixepoch('subsec')*1000 AS INTEGER))
          AND s.kind='anchor' AND json_extract(s.side_spec_json,'$.action')='anchor_export' AND {gate}")
}

#[cfg(test)]
pub(crate) fn shadow_orchestration_depth_queries(
    repair_enabled: bool,
) -> [(&'static str, String); 4] {
    [
        ("selected work", selected_work_sql(repair_enabled)),
        ("anchor page", anchor_page_sql(repair_enabled)),
        (
            "pre-reservation source hold",
            PRE_RESERVATION_SOURCE_HOLD_SQL.into(),
        ),
        ("superseded drill hold", SUPERSEDED_DRILL_HOLD_SQL.into()),
    ]
}

/// Bounded exact metadata page under an already-selected export lease.
/// This is not a general recovery catalog or a runner-owned scheduler.
pub(crate) async fn anchor_page(
    db: &D1Database,
    executor: &str,
    generation: u64,
    r: &AnchorPageRequest,
    now: u64,
    repair_enabled: bool,
) -> Result<Value> {
    let spec = db
        .prepare(anchor_page_sql(repair_enabled))
        .bind(&[
            value_string(&r.task_id),
            value_string(executor),
            value_u64(generation)?,
            value_u64(r.attempt)?,
            value_string(&sha256_hex(&r.lease_token)),
            value_string(&r.side_spec_sha256_hex),
            value_u64(now)?,
        ])?
        .first::<WorkSpec>(None)
        .await?
        .ok_or_else(|| invalid("Exact live selected anchor export lease required"))?;
    let doc = spec.document()?;
    let anchor: SignedHeadAnchor = field(&doc, "anchor")?;
    let page = crate::cf_v2_commit_marker::anchor_export_page(
        db,
        &spec.enrollment_id,
        anchor.anchor.anchor_revision,
        &anchor.digest().map_err(pack_err)?,
        r.after_generation_seq,
    )
    .await?;
    Ok(serde_json::to_value(page)?)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PrepareReport {
    window: FrozenWindow,
    data_bundle_sha256_hex: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GenerationReport {
    schema: String,
    dataset_id: String,
    generation_seq: u64,
    dataset_policy_digest_hex: String,
    signed_checkpoint_b64: String,
    ed25519_verify_public_key_b64: String,
    object_plan: FullObjectPlan,
    frozen_plan_digest_hex: String,
    stored_bytes: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedGenerationReport {
    binding: Value,
    window: FrozenWindow,
    generation: GenerationReport,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SealInput {
    frozen_manifest: FrozenPackManifest,
    object_plan_entry: ObjectPlanEntry,
    frame_sha256s_hex: Vec<String>,
}
impl SealInput {
    fn valid(&self, entry: &ObjectPlanEntry) -> Result<bool> {
        if &self.object_plan_entry != entry || entry.verify_manifest(&self.frozen_manifest).is_err()
        {
            return Ok(false);
        }
        let hashes = self
            .frame_sha256s_hex
            .iter()
            .map(|h| {
                let mut bytes = [0; 32];
                hex::decode_to_slice(h, &mut bytes).map(|()| bytes)
            })
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(pack_err)?;
        Ok(carrenc1_frame_manifest_digest(
            entry.plaintext_sha256_hex(),
            entry.plaintext_bytes(),
            &hashes,
        )
        .is_ok_and(|d| d == entry.frame_manifest_digest_hex()))
    }
}

fn window_matches(doc: &Value, w: &FrozenWindow) -> Result<bool> {
    let selected: Vec<PendingMember> = field(doc, "selected")?;
    Ok(w.members.len() == selected.len()
        && w.source_pin_sha256_hex == w.pin_digest()?
        && w.members.iter().zip(&selected).all(|(member, selected)| {
            member.intake_seq == selected.intake_seq
                && member.expected_claim_revision == selected.expected_claim_revision
                && member.accepted_pair == selected.accepted_pair
        })
        && doc["scope"]["layout_spec_ref"].as_str() == Some(w.layout_spec_ref.as_str()))
}

/// Validate every success against the immutable action, not a generic
/// caller assertion. Stage has its own revision-bound R2 evidence validator.
pub(crate) async fn validate_result(
    env: &Env,
    db: &D1Database,
    spec: &WorkSpec,
    r: &crate::task_result_repository::TaskResultRequest,
    metadata: Option<&Value>,
) -> Result<(
    bool,
    Option<crate::cf_v2_phase1_stage_results::shadow::ValidatedStage>,
)> {
    let doc = spec.document()?;
    if r.outcome == crate::task_result_repository::TaskResultOutcome::Failed {
        return Ok((
            r.report_schema == "carrack-v2-shadow-work-error/v1"
                && r.report.as_object().is_some_and(|m| m.len() == 1)
                && matches!(
                    r.report["code"].as_str(),
                    Some("missing_source" | "assigned_work_failed" | "evidence_limit")
                ),
            None,
        ));
    }
    let check = validate_success(env, db, spec, &doc, r, metadata).await;
    // Reject malformed typed reports without changing their lease. The
    // result repository independently records genuine fenced callbacks.
    match check {
        Ok(result) => Ok(result),
        Err(_) => Ok((false, None)),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "closed typed action/result validation"
)]
async fn validate_success(
    env: &Env,
    db: &D1Database,
    spec: &WorkSpec,
    doc: &Value,
    r: &crate::task_result_repository::TaskResultRequest,
    metadata: Option<&Value>,
) -> Result<(
    bool,
    Option<crate::cf_v2_phase1_stage_results::shadow::ValidatedStage>,
)> {
    let report = &r.report;
    let action = doc["action"].as_str().unwrap_or("");
    let mut digest = canonical_digest(report)?;
    let mut stage = None;
    let valid = match action {
        "prepare" if spec.kind == Kind::Prepare => {
            let result: PrepareReport = serde_json::from_value(report.clone())?;
            phase1::digest(&result.data_bundle_sha256_hex) && window_matches(doc, &result.window)?
        }
        "sign_generation" if spec.kind == Kind::Sign => {
            let result: SignedGenerationReport = serde_json::from_value(report.clone())?;
            let g = &result.generation;
            let escrow: crate::cf_v2_phase1_identity::shadow::EscrowBinding =
                field(&doc["custody_expectation"], "binding")?;
            let input = signed_reserve_request(spec, doc, &result, 1, 1, &escrow)?;
            let dataset: String = field(&doc["scope"]["identity"], "dataset_id")?;
            let verified = generations::verify_freeze(&input, &spec.archive_id, &dataset, &escrow)?;
            g.schema == "carrack-v2-prepared-generation/v1"
                && g.stored_bytes
                    == g.object_plan
                        .iter()
                        .map(ObjectPlanEntry::plaintext_bytes)
                        .sum::<u64>()
                && result.binding == doc["binding"]
                && canonical_digest(&result.window)?
                    == canonical_digest(&field::<FrozenWindow>(doc, "window")?)?
                && window_matches(doc, &result.window)?
                && g.dataset_id == dataset
                && g.generation_seq == spec.generation_seq
                && g.dataset_policy_digest_hex == doc["policy_digest_hex"].as_str().unwrap_or("")
                && verified.full_plan_digest == g.frozen_plan_digest_hex
        }
        "repair_sign_generation" => {
            let output: SignedGenerationReport = serde_json::from_value(report.clone())?;
            let r = spec.reservation()?;
            let predecessor: HeadRef = field(&doc["binding"], "predecessor")?;
            let escrow = field(&doc["custody_expectation"], "binding")?;
            let frozen = &output.window;
            let g = &output.generation;
            let authority = generations::FreezeInput {
                reservation: &r,
                predecessor: &predecessor,
                source_manifest_sha256_hex: &frozen.source_manifest_sha256_hex,
                encoder_revision: &frozen.encoder_revision,
                signed_checkpoint_b64: &g.signed_checkpoint_b64,
                verifying_key_b64: &g.ed25519_verify_public_key_b64,
                object_plan: &g.object_plan,
            };
            let dataset = field::<String>(&doc["scope"]["identity"], "dataset_id")?;
            let verified =
                generations::verify_frozen_plan(&authority, &spec.archive_id, &dataset, &escrow)?;
            output.binding == doc["binding"]
                && canonical_digest(frozen)?
                    == canonical_digest(&field::<FrozenWindow>(doc, "window")?)?
                && g.frozen_plan_digest_hex == verified.full_plan_digest
                && g.generation_seq == r.generation_seq
                && g.dataset_id == dataset
                && g.schema == "carrack-v2-prepared-generation/v1"
        }
        "stage" | "repair_stage" => {
            use crate::cf_v2_phase1_stage_results::shadow as staging_result;
            let submission = staging_result::StageSubmission {
                task_id: &r.task_id,
                task_attempt: r.attempt,
                succeeded: true,
                plan_digest: r.frozen_plan_digest_hex.as_deref(),
                receipt_digest: r.receipt_digest_hex.as_deref(),
                report,
            };
            stage = if spec.kind == Kind::RepairStage {
                staging_result::validate_repair(env, db, submission).await?
            } else {
                staging_result::validate(env, db, submission).await?
            };
            let entry: ObjectPlanEntry = field(doc, "entry")?;
            stage.is_some()
                && if let Some(value) = metadata {
                    serde_json::from_value::<SealInput>(value.clone())?.valid(&entry)?
                } else {
                    true
                }
        }
        "seal_metadata" | "repair_seal_metadata" | "repair_verify_source" => {
            serde_json::from_value::<SealInput>(report.clone())?.valid(&field(doc, "entry")?)?
        }
        "sign_commit" | "repair_sign_commit" => {
            let att: CommitAttestation = field(doc, "attestation")?;
            let signature: String = field(report, "signature_b64")?;
            let key: String = field(doc, "verifying_key_b64")?;
            let link_valid = if let Some(link) = doc.get("historical_link") {
                let signed: carrack_backup_pack::recovery_v2::shadow::SignedHistoricalRepairLink =
                    field(report, "historical_link")?;
                &serde_json::to_value(&signed.link)? == link
                    && carrack_backup_pack::recovery_v2::verify_checkpoint_signature(
                        &common::canonical(&signed.link)?,
                        &signed.signature_b64,
                        &key,
                    )
                    .is_ok()
                    && report.as_object().is_some_and(|m| m.len() == 2)
            } else {
                report.as_object().is_some_and(|m| m.len() == 1)
            };
            link_valid && att.verify(&signature, &key).is_ok()
        }
        "marker_sign" if spec.kind == Kind::Marker => {
            let marker: SignedCommitMarker = serde_json::from_value(report.clone())?;
            let expected: CommitMarker = field(doc, "marker")?;
            digest = canonical_digest(&marker)?;
            marker.marker == expected
                && marker
                    .verify(
                        &expected.authority.scope(),
                        &expected.authority.verifying_key_b64,
                    )
                    .is_ok()
        }
        "marker_stage" if spec.kind == Kind::Marker => {
            let receipt: crate::cf_data_plane_attempts_routes::shadow::MarkerStageReceipt =
                serde_json::from_value(report.clone())?;
            digest = canonical_digest(&receipt)?;
            let attempt: String = field(&doc["marker_binding"], "attempt_id")?;
            db.prepare("SELECT 1 AS allowed FROM v2_shadow_attempts a JOIN v2_shadow_attempt_winners w USING(attempt_id)
                JOIN v2_shadow_r2_evidence e USING(attempt_id)
                WHERE a.attempt_id=?1 AND a.reservation_id=?2 AND a.kind='marker_stage' AND a.state='verified'
                  AND e.bucket=?3 AND e.physical_key=?4 AND e.incarnation_id=?5 AND e.r2_etag=?6
                  AND e.encoded_bytes=?7 AND e.sha256_hex=?8 AND e.receipt_sha256_hex=?9")
                .bind(&[value_string(&attempt),value_string(&spec.reservation()?.reservation_id),value_string(&receipt.bucket),
                    value_string(&receipt.key),value_string(&receipt.incarnation_id),value_string(&receipt.etag),
                    value_u64(receipt.plaintext_bytes)?,value_string(&receipt.marker_sha256_hex),value_string(&digest)])?
                .first::<u64>(Some("allowed")).await?.is_some()
        }
        "anchor_sign" if spec.kind == Kind::Anchor => {
            let anchor: SignedHeadAnchor = serde_json::from_value(report.clone())?;
            let intent: crate::cf_v2_commit_marker::AnchorSignIntent = field(doc, "intent")?;
            digest = anchor.digest().map_err(pack_err)?;
            anchor.anchor == intent.anchor
                && anchor
                    .verify(
                        &field::<RecoveryHistory>(doc, "history")?,
                        &field::<String>(doc, "verifying_key_b64")?,
                    )
                    .is_ok()
        }
        "anchor_export" if spec.kind == Kind::Anchor => {
            let receipt: SignedCustodyReceipt = serde_json::from_value(report.clone())?;
            digest = canonical_digest(&receipt)?;
            receipt
                .verify(
                    &field::<SignedHeadAnchor>(doc, "anchor")?,
                    &field::<CustodyPin>(doc, "custody")?,
                )
                .is_ok()
        }
        "drill" if spec.kind == Kind::Drill => {
            let receipt: DrillRequest = serde_json::from_value(report.clone())?;
            let a = &doc["assignment"];
            let s = &receipt.statement;
            digest = canonical_digest(&receipt)?;
            receipt
                .verify(&field::<CustodyPin>(doc, "custody")?, r.now_ms)
                .is_ok()
                && a["receipt_id"] == s.receipt_id
                && a["mode"] == serde_json::to_value(s.mode)?
                && a["batch"]["enrollment_id"] == s.enrollment_id
                && a["batch"]["batch_id"] == s.batch_id
                && a["batch"]["anchor"]["revision"] == s.anchor_revision
                && a["batch"]["anchor"]["sha256_hex"] == s.anchor_sha256_hex
                && a["batch"]["target_set_sha256_hex"] == s.target_set_sha256_hex
        }
        _ => false,
    };
    let schema = if matches!(action, "stage" | "repair_stage") {
        crate::cf_v2_phase1_stage_results::shadow::SCHEMA
    } else {
        "carrack-v2-shadow-work-result/v1"
    };
    Ok((
        valid
            && r.report_schema == schema
            && r.receipt_digest_hex.as_deref() == Some(digest.as_str())
            && (metadata.is_none() || matches!(action, "stage" | "repair_stage")),
        stage,
    ))
}

#[derive(Clone, Deserialize)]
#[expect(clippy::struct_field_names, reason = "exact D1 projection names")]
struct Enrollment {
    enrollment_id: String,
    dataset_id: String,
    archive_id: String,
    stream_id: String,
    activation_seq: u64,
    policy_revision: u64,
    capability_revision: u64,
    wave: u64,
    repair_enabled: u64,
    integrity_revision: u64,
    admission_enabled: u64,
    state: String,
    open_incidents: u64,
    drill_hold: u64,
    compiled_policy_json: String,
    policy_content_digest_hex: String,
    custody_domain_a: String,
    custody_domain_b: String,
    custody_signer_a: String,
    custody_signer_b: String,
}
impl Enrollment {
    fn document(&self, activation: u64, action: &str, lane_key: &str) -> Value {
        json!({"schema":WORK_SCHEMA,"action":action,"lane_key":lane_key,"activation_seq":activation,
            "policy_revision":self.policy_revision,"capability_revision":self.capability_revision})
    }
    fn allowed(&self) -> bool {
        self.state == "active"
            && self.admission_enabled == 1
            && self.open_incidents == 0
            && self.drill_hold == 0
    }
    fn policy(&self) -> Result<Value> {
        Ok(serde_json::from_str(&self.compiled_policy_json)?)
    }
    fn pins(&self) -> [CustodyPin; 2] {
        [
            CustodyPin {
                domain: self.custody_domain_a.clone(),
                signer: self.custody_signer_a.clone(),
            },
            CustodyPin {
                domain: self.custody_domain_b.clone(),
                signer: self.custody_signer_b.clone(),
            },
        ]
    }
}
async fn enrollment(db: &D1Database, id: &str) -> Result<Option<Enrollment>> {
    enrollment_for_lane(db, id, false).await
}

async fn enrollment_for_lane(
    db: &D1Database,
    id: &str,
    repair: bool,
) -> Result<Option<Enrollment>> {
    db.prepare("SELECT e.enrollment_id,e.dataset_id,e.archive_id,e.stream_id,p.activation_seq,p.revision AS policy_revision,
        c.revision AS capability_revision,c.wave,c.repair_enabled,c.admission_enabled,p.state,i.revision AS integrity_revision,i.open_incidents,i.drill_hold,
        a.compiled_policy_json,a.policy_content_digest_hex,e.custody_domain_a,e.custody_domain_b,e.custody_signer_a,e.custody_signer_b
        FROM v2_shadow_enrollments e JOIN v2_shadow_current_policies p USING(enrollment_id)
        JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
        JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
        JOIN v2_shadow_integrity_holds i USING(enrollment_id)
        WHERE e.enrollment_id=?1 AND p.state IN ('active','paused')
          AND ((?2=0 AND c.wave=1) OR (?2=1 AND c.wave=2))")
        .bind(&[value_string(id),value_u64(u64::from(repair))?])?.first(None).await
}

#[derive(Deserialize)]
struct LaneCursor {
    enrollment_id: String,
    revision: u64,
    scan_cycle: u64,
    keyset_cursor: Option<String>,
}

const SEED_LANE_SQL:&str="INSERT INTO v2_shadow_due_cursors(enrollment_id,lane,revision,scan_cycle,next_due_at_ms)
    SELECT p.enrollment_id,?1,0,0,?2 FROM v2_shadow_current_policies p
    JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
    WHERE ((?1!='repair' AND c.wave=1) OR (?1='repair' AND c.wave=2 AND c.repair_enabled=1)) AND p.state IN ('active','paused')
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_due_cursors d WHERE d.enrollment_id=p.enrollment_id AND d.lane=?1)
    ORDER BY p.enrollment_id LIMIT ?3";
const DUE_LANE_SQL: &str = "SELECT d.enrollment_id,d.revision,d.scan_cycle,d.keyset_cursor
    FROM v2_shadow_due_cursors d JOIN v2_shadow_current_policies p USING(enrollment_id)
    JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
    WHERE d.lane=?1 AND d.next_due_at_ms<=?2 AND ((?1!='repair' AND c.wave=1) OR (?1='repair' AND c.wave=2)) AND p.state IN ('active','paused')
    ORDER BY d.last_selected_at_ms,d.next_due_at_ms,d.enrollment_id LIMIT ?3";
const ADVANCE_LANE_SQL: &str = "UPDATE v2_shadow_due_cursors
    SET revision=revision+1,scan_cycle=?5,keyset_cursor=?6,
      next_due_at_ms=?7,last_selected_at_ms=MAX(COALESCE(last_selected_at_ms,0),?4)
    WHERE enrollment_id=?1 AND lane=?2 AND revision=?3 AND next_due_at_ms<=?4";
async fn due_lane(db: &D1Database, lane: &str, now: u64) -> Result<Vec<LaneCursor>> {
    let args = [
        value_string(lane),
        value_u64(now)?,
        value_u64(ENROLLMENTS_PER_TICK)?,
    ];
    crate::d1_compat::run_changes(&db.prepare(SEED_LANE_SQL).bind(&args)?).await?;
    db.prepare(DUE_LANE_SQL).bind(&args)?.all().await?.results()
}
async fn advance_lane(
    db: &D1Database,
    lane: &str,
    row: &LaneCursor,
    cycle: u64,
    cursor: Option<&str>,
    now: u64,
) -> Result<bool> {
    let stmt = db.prepare(ADVANCE_LANE_SQL).bind(&[
        value_string(&row.enrollment_id),
        value_string(lane),
        value_u64(row.revision)?,
        value_u64(now)?,
        value_u64(cycle)?,
        value_opt_string(cursor),
        value_u64(now.saturating_add(CURSOR_RETRY_MS))?,
    ])?;
    Ok(crate::d1_compat::run_changes(&stmt).await? == 1)
}

const INTAKE_TAIL_HIGH_WATER_SQL: &str = "SELECT hw.high_water
    FROM (
      SELECT CASE
        WHEN b.k IS NULL THEN i.k
        WHEN i.k IS NULL THEN b.k
        WHEN i.k > b.k THEN i.k
        ELSE b.k
      END AS high_water
      FROM (SELECT MAX(receipt_key) AS k FROM v2_shadow_baseline_members WHERE enrollment_id=?1 AND stream_id=?2) b,
           (SELECT MAX(receipt_key) AS k FROM v2_shadow_intake WHERE enrollment_id=?1 AND stream_id=?2) i
    ) hw
    WHERE hw.high_water IS NOT NULL
      AND EXISTS(
        SELECT 1 FROM segment_stream_receipts r
         WHERE r.stream_id=?2 AND r.receipt_key>hw.high_water
      )";

async fn reconcile_intake_page(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    row: &LaneCursor,
) -> Result<(u64, Option<String>)> {
    use crate::cf_v2_dual_run_enrollment::{
        IntakeRequest, SealBaselineRequest, reconcile_intake, seal_baseline_step,
    };
    if !common::admission_enabled(env) || !e.allowed() {
        return Ok((row.scan_cycle, row.keyset_cursor.clone()));
    }
    let sealed = db
        .prepare("SELECT 1 AS ok FROM v2_shadow_baseline_seals WHERE enrollment_id=?1")
        .bind(&[value_string(&e.enrollment_id)])?
        .first::<u64>(Some("ok"))
        .await?
        .is_some();
    if !sealed {
        let after=db.prepare("SELECT first_member_ordinal+member_count-1 AS after FROM v2_shadow_baseline_pages WHERE enrollment_id=?1 ORDER BY page_seq DESC LIMIT 1")
            .bind(&[value_string(&e.enrollment_id)])?.first::<u64>(Some("after")).await?.unwrap_or(0);
        let input = SealBaselineRequest {
            enrollment_id: e.enrollment_id.clone(),
            after_ordinal: after,
            audit_reason: REASON.into(),
        };
        let step = db
            .prepare("SELECT step FROM v2_shadow_next_capture WHERE enrollment_id=?1")
            .bind(&[value_string(&e.enrollment_id)])?
            .first::<u64>(Some("step"))
            .await?;
        let key = canonical_digest(&("baseline", &input.enrollment_id, after, step))?;
        seal_baseline_step(db, &key, &input).await?;
        return Ok((row.scan_cycle, row.keyset_cursor.clone()));
    }
    // Admit newly arrived receipts strictly past the settled baseline/intake
    // high-water mark immediately instead of waiting for the full historical
    // keyset sweep to traverse tens of thousands of settled baseline pairs.
    // The full-cycle sweep below still runs every tick to catch late-accepted
    // out-of-order receipts and audit historical pairing integrity.
    if let Some(high_water) = db
        .prepare(INTAKE_TAIL_HIGH_WATER_SQL)
        .bind(&[value_string(&e.enrollment_id), value_string(&e.stream_id)])?
        .first::<String>(Some("high_water"))
        .await?
        && row.keyset_cursor.as_deref() != Some(high_water.as_str())
    {
        let tail_input = IntakeRequest {
            enrollment_id: e.enrollment_id.clone(),
            activation_seq: e.activation_seq,
            expected_policy_revision: e.policy_revision,
            expected_capability_revision: e.capability_revision,
            after_receipt_key: Some(high_water),
            limit: 256,
            audit_reason: REASON.into(),
        };
        let tail_key = canonical_digest(&("intake-tail", row.revision, &tail_input))?;
        reconcile_intake(env, db, &tail_key, &tail_input).await?;
    }
    let input = IntakeRequest {
        enrollment_id: e.enrollment_id.clone(),
        activation_seq: e.activation_seq,
        expected_policy_revision: e.policy_revision,
        expected_capability_revision: e.capability_revision,
        after_receipt_key: row.keyset_cursor.clone(),
        limit: 256,
        audit_reason: REASON.into(),
    };
    let key = canonical_digest(&("intake", row.scan_cycle, &input))?;
    let result = reconcile_intake(env, db, &key, &input).await?;
    let next = result["next_after_receipt_key"]
        .as_str()
        .map(ToOwned::to_owned);
    Ok((row.scan_cycle + u64::from(next.is_none()), next))
}

#[derive(Deserialize)]
struct LatestTask {
    task_id: String,
    state: String,
    attempt_count: u64,
    lease_horizon_ms: u64,
    unfinished_attempts: u64,
    selected_executor_id: String,
    side_spec_json: String,
    report_json: Option<String>,
}
impl LatestTask {
    fn accepted(&self) -> Result<Option<Value>> {
        self.report_json
            .as_ref()
            .map(|s| serde_json::from_str(s).map_err(Into::into))
            .transpose()
    }
    fn doc(&self) -> Result<Value> {
        Ok(serde_json::from_str(&self.side_spec_json)?)
    }
    fn active(&self) -> bool {
        matches!(
            self.state.as_str(),
            "pending" | "leased" | "running" | "retry_wait"
        )
    }
}
const LATEST_TASK_SQL: &str = "SELECT t.task_id,t.state,t.attempt_count,t.selected_executor_id,s.side_spec_json,
        COALESCE((SELECT MAX(MAX(a.lease_expires_at_ms,COALESCE(a.max_granted_lease_expires_at_ms,a.lease_expires_at_ms)))
          FROM task_attempts a WHERE a.task_id=t.task_id),0) AS lease_horizon_ms,
        (SELECT COUNT(*) FROM task_attempts a WHERE a.task_id=t.task_id AND a.finished_at_ms IS NULL) AS unfinished_attempts,
        (SELECT g.report_json FROM task_attempt_results g JOIN v2_shadow_work_results wr USING(task_id,attempt)
         WHERE g.task_id=t.task_id AND wr.disposition='accepted' AND g.attempt=t.attempt_count) AS report_json
        FROM v2_shadow_task_specs s JOIN tasks t USING(task_id)
        WHERE s.enrollment_id=?1 AND (s.reservation_id=?2 OR s.proposed_reservation_id=?2)
          AND json_extract(s.side_spec_json,'$.lane_key')=?3
        ORDER BY t.created_at_ms DESC,t.task_id DESC LIMIT 1";

async fn latest_task(
    db: &D1Database,
    r: &ReservationRef,
    lane: &str,
) -> Result<Option<LatestTask>> {
    db.prepare(LATEST_TASK_SQL)
        .bind(&[
            value_string(&r.enrollment_id),
            value_string(&r.reservation_id),
            value_string(lane),
        ])?
        .first(None)
        .await
}

// Retry history comes solely from immutable side specs, terminal task
// attempts and independently sealed drill evidence. A decisive success or
// later audited release of the exact lane hold resets its failure budget.
const LANE_FAILURE_LIMIT: u64 = 4;
const RETRY_BASE_MS: u64 = 60_000;
// Two bounded pages share one D1 observation: recent terminal work
// controls backoff; decisive outcomes ignore routine lease/drain
// interruptions when counting actual deterministic failures. A success
// (or audited hold release) resets the genuine failure streak.
const LANE_RETRY_HISTORY_SQL: &str = "WITH classified AS (
    SELECT t.task_id,t.created_at_ms,t.updated_at_ms,
    CASE WHEN t.state='failed' AND t.attempt_count>0 AND EXISTS(
        SELECT 1 FROM task_attempts a
        JOIN task_events ev ON ev.task_id=a.task_id AND ev.attempt=a.attempt
        JOIN v2_shadow_work_results wr ON wr.task_id=a.task_id AND wr.attempt=a.attempt
        WHERE a.task_id=t.task_id AND a.attempt=t.attempt_count AND a.outcome='failed'
          AND a.executor_id=s.selected_executor_id AND a.executor_generation=s.selected_executor_generation
          AND a.finished_at_ms=ev.event_at_ms AND ev.event_kind='shadow_work_failure'
          AND wr.disposition='reconciliation_only' AND wr.result_digest_hex=json_extract(ev.body_json,'$.result_digest_hex')) THEN 1
      WHEN s.kind='drill' AND t.state='committed' AND NOT EXISTS(
        SELECT 1 FROM v2_shadow_drill_receipts dr JOIN v2_shadow_drill_seals seal USING(receipt_id)
        WHERE dr.receipt_id=json_extract(s.side_spec_json,'$.assignment.receipt_id')
          AND dr.batch_id=json_extract(s.side_spec_json,'$.assignment.batch.batch_id')
          AND dr.mode=json_extract(s.side_spec_json,'$.assignment.mode')
          AND dr.custody_domain=json_extract(s.side_spec_json,'$.custody.domain')
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_targets target WHERE target.batch_id=dr.batch_id
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_generation_evidence ev
              WHERE ev.receipt_id=dr.receipt_id AND ev.reservation_id=target.reservation_id
                AND ev.proof_id=target.proof_id AND ev.disposition='qualified'))) THEN 1
      WHEN t.state IN ('failed','cancelled') THEN 2
      ELSE 0 END AS outcome
    FROM v2_shadow_task_specs s JOIN tasks t USING(task_id)
    WHERE s.enrollment_id=?1 AND (s.reservation_id=?2 OR s.proposed_reservation_id=?2)
      AND json_extract(s.side_spec_json,'$.lane_key')=?3
      AND t.updated_at_ms>COALESCE((SELECT MAX(x.released_at_ms)
          FROM v2_shadow_holds h JOIN v2_shadow_hold_releases x USING(hold_id)
          WHERE h.enrollment_id=?1 AND h.kind='integrity' AND h.scope_digest_hex=?4),-1)
), recent AS (
      SELECT * FROM classified ORDER BY created_at_ms DESC,task_id DESC LIMIT ?5
    ), decisive AS (
      SELECT * FROM classified WHERE outcome!=2 ORDER BY created_at_ms DESC,task_id DESC LIMIT ?5
    )
    SELECT 0 AS page,task_id,updated_at_ms,outcome,created_at_ms FROM recent
    UNION ALL SELECT 1 AS page,task_id,updated_at_ms,outcome,created_at_ms FROM decisive
    ORDER BY page,created_at_ms DESC,task_id DESC";

const OPEN_LANE_HOLD_SQL: &str = "INSERT INTO v2_shadow_holds
    (hold_id,enrollment_id,kind,scope_digest_hex,opened_at_ms,actor,audit_reason)
    SELECT ?1,?2,'integrity',?3,?4,'control','Consecutive finite shadow lane failures; audited recovery required'
    WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_holds WHERE hold_id=?1)
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds WHERE enrollment_id=?2 AND kind='integrity' AND scope_digest_hex=?3)";

const LANE_HELD_SQL: &str = "SELECT 1 AS held FROM v2_shadow_open_holds h
    WHERE (h.enrollment_id=?1 OR h.enrollment_id IS NULL)
      AND (?3=1 OR (h.kind='integrity' AND h.scope_digest_hex=?2)) LIMIT 1";

/// Independently verified source re-pin receipt, for the exact member
/// root of a pre-reservation source hold. The authenticated operator
/// verifies the receipt out of band; Control binds its digest and root.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreSourceRecoveryEvidence {
    pub(crate) member_root_sha256_hex: String,
    pub(crate) repin_receipt_sha256_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleaseOrchestrationHold {
    pub(crate) enrollment_id: String,
    pub(crate) hold_id: String,
    pub(crate) scope_digest_hex: String,
    /// For a source hold, the digest of
    /// `("carrack-v2-shadow-pre-source-recovery/v1", enrollment_id,
    /// hold_id, scope_digest_hex, source_recovery)`.
    /// For integrity holds, independently verified recovery evidence.
    pub(crate) evidence_sha256_hex: String,
    pub(crate) actor: String,
    pub(crate) audit_reason: String,
    #[serde(default)]
    pub(crate) source_recovery: Option<PreSourceRecoveryEvidence>,
}

impl ReleaseOrchestrationHold {
    fn validate(&self) -> Result<&'static str> {
        common::valid_reason(&self.audit_reason)?;
        require(
            common::safe_id(&self.enrollment_id)
                && phase1::digest(&self.scope_digest_hex)
                && phase1::digest(&self.evidence_sha256_hex)
                && self.evidence_sha256_hex.bytes().any(|b| b != b'0')
                && !self.actor.trim().is_empty()
                && self.actor.len() <= 128
                && !self.actor.bytes().any(|b| b <= 0x1f || b == 0x7f),
            "Invalid audited orchestration hold release",
        )?;
        if self
            .hold_id
            .strip_prefix("shadow-lane-")
            .is_some_and(phase1::digest)
        {
            require(
                self.source_recovery.is_none(),
                "Source evidence cannot release an integrity lane",
            )?;
            return Ok("integrity");
        }
        require(
            self.hold_id
                .strip_prefix("shadow-pre-source-")
                .is_some_and(phase1::digest),
            "Not an orchestration-owned hold",
        )?;
        let recovered = self
            .source_recovery
            .as_ref()
            .ok_or_else(|| invalid("Verified source re-pin evidence required"))?;
        require(
            recovered.member_root_sha256_hex == self.scope_digest_hex
                && phase1::digest(&recovered.repin_receipt_sha256_hex)
                && recovered
                    .repin_receipt_sha256_hex
                    .bytes()
                    .any(|b| b != b'0')
                && self.evidence_sha256_hex
                    == canonical_digest(&(
                        "carrack-v2-shadow-pre-source-recovery/v1",
                        &self.enrollment_id,
                        &self.hold_id,
                        &self.scope_digest_hex,
                        recovered,
                    ))?,
            "Source recovery evidence must bind the exact held member root",
        )?;
        Ok("source")
    }
}

// The existing holds and releases remain permanent. In particular, an
// already released hold is read for exact replay, never replaced.
const ORCHESTRATION_HOLD_STATE_SQL: &str =
    "SELECT r.evidence_sha256_hex,r.released_at_ms,r.actor,r.audit_reason
    FROM v2_shadow_holds h LEFT JOIN v2_shadow_hold_releases r USING(hold_id)
    WHERE h.hold_id=?1 AND h.enrollment_id=?2 AND h.scope_digest_hex=?3 AND h.kind=?4";

const RELEASE_ORCHESTRATION_HOLD_SQL: &str = "INSERT INTO v2_shadow_hold_releases
    (hold_id,evidence_sha256_hex,released_at_ms,actor,audit_reason)
    SELECT h.hold_id,?1,?2,?3,?4 FROM v2_shadow_open_holds h
    WHERE h.hold_id=?5 AND h.enrollment_id=?6 AND h.scope_digest_hex=?7 AND h.kind=?8
      AND ?2>=h.opened_at_ms
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_hold_releases r WHERE r.hold_id=h.hold_id)";

#[derive(Deserialize)]
struct OrchestrationHoldState {
    evidence_sha256_hex: Option<String>,
    released_at_ms: Option<u64>,
    actor: Option<String>,
    audit_reason: Option<String>,
}

impl OrchestrationHoldState {
    fn replay(&self, input: &ReleaseOrchestrationHold) -> Result<Option<Value>> {
        match (
            &self.evidence_sha256_hex,
            self.released_at_ms,
            &self.actor,
            &self.audit_reason,
        ) {
            (None, None, None, None) => Ok(None),
            (Some(evidence), Some(at), Some(actor), Some(reason)) => {
                require(
                    evidence == &input.evidence_sha256_hex
                        && actor == &input.actor
                        && reason == &input.audit_reason,
                    "Changed orchestration hold release replay",
                )?;
                Ok(Some(
                    json!({"hold_id":input.hold_id,"enrollment_id":input.enrollment_id,
                    "scope_digest_hex":input.scope_digest_hex,"evidence_sha256_hex":evidence,"released_at_ms":at,
                    "actor":actor,"audit_reason":reason}),
                ))
            }
            _ => Err(invalid("Incomplete orchestration hold release record")),
        }
    }
}

async fn orchestration_hold_state(
    db: &D1Database,
    input: &ReleaseOrchestrationHold,
    kind: &str,
) -> Result<OrchestrationHoldState> {
    db.prepare(ORCHESTRATION_HOLD_STATE_SQL)
        .bind(&[
            value_string(&input.hold_id),
            value_string(&input.enrollment_id),
            value_string(&input.scope_digest_hex),
            value_string(kind),
        ])?
        .first(None)
        .await?
        .ok_or_else(|| invalid("Exact orchestration hold unavailable"))
}

/// P2-11's authenticated release route must supply the authenticated
/// actor and independently verified recovery evidence. This entrypoint
/// grants no source, sink, general hold-clear or executor authorization.
/// Only exact orchestration-owned holds can be released, with an atomic
/// audit record and a permanent identical-replay disposition.
#[allow(
    dead_code,
    reason = "P2-11 wires the authenticated orchestration hold release"
)]
pub(crate) async fn release_orchestration_hold(
    db: &D1Database,
    input: &ReleaseOrchestrationHold,
) -> Result<Value> {
    let kind = input.validate()?;
    if let Some(replay) = orchestration_hold_state(db, input, kind)
        .await?
        .replay(input)?
    {
        return Ok(replay);
    }
    let now = common::now(db).await?;
    let release = db.prepare(RELEASE_ORCHESTRATION_HOLD_SQL).bind(&[
        value_string(&input.evidence_sha256_hex),
        value_u64(now)?,
        value_string(&input.actor),
        value_string(&input.audit_reason),
        value_string(&input.hold_id),
        value_string(&input.enrollment_id),
        value_string(&input.scope_digest_hex),
        value_string(kind),
    ])?;
    let op = common::Operation::new("orchestration-hold-release", &input.hold_id, input)?;
    let result=op.complete_checked(db,&mut vec![release],"shadow_orchestration_hold_released",&input.hold_id,&input.audit_reason,now,
        json!({"hold_id":input.hold_id,"enrollment_id":input.enrollment_id,"scope_digest_hex":input.scope_digest_hex,
            "evidence_sha256_hex":input.evidence_sha256_hex,"released_at_ms":now,"actor":input.actor,"audit_reason":input.audit_reason}),Some(1)).await;
    // Resolve a raced release or lost batch acknowledgement from the
    // durable exact release row, including an identical prior operation.
    if let Some(replay) = orchestration_hold_state(db, input, kind)
        .await?
        .replay(input)?
    {
        return Ok(replay);
    }
    result?;
    Err(invalid(
        "Orchestration hold release did not record a disposition",
    ))
}

#[derive(Deserialize)]
struct RetryHistory {
    // 0: most recent tasks, 1: decisive success/failure tasks.
    page: u64,
    task_id: String,
    updated_at_ms: u64,
    // 0: progress, 1: genuine failure, 2: interrupted/backoff-only.
    outcome: u64,
}

#[derive(Debug, Eq, PartialEq)]
enum RetryDecision {
    Ready,
    WaitUntil(u64),
    Hold,
}

fn retry_decision(history: &[RetryHistory], now: u64) -> RetryDecision {
    let failures = history
        .iter()
        .filter(|row| row.page == 1)
        .take_while(|row| row.outcome == 1)
        .count() as u64;
    if failures >= LANE_FAILURE_LIMIT {
        return RetryDecision::Hold;
    }
    let backoff = history
        .iter()
        .filter(|row| row.page == 0)
        .take_while(|row| row.outcome != 0)
        .count() as u64;
    if backoff == 0 {
        return RetryDecision::Ready;
    }
    // Repeated V1 yields, expired unleased work and gate drains never
    // consume the integrity-hold budget; they do retain capped backoff.
    let delay = RETRY_BASE_MS * (1_u64 << (backoff.min(LANE_FAILURE_LIMIT) - 1));
    let due = history
        .iter()
        .find(|row| row.page == 0)
        .map_or(now, |row| row.updated_at_ms)
        .saturating_add(delay);
    if now < due {
        RetryDecision::WaitUntil(due)
    } else {
        RetryDecision::Ready
    }
}

fn lane_scope(r: &ReservationRef, lane: &str) -> Result<String> {
    canonical_digest(&("carrack-v2-shadow-lane/v1", r, lane))
}

async fn retry_ready(
    db: &D1Database,
    r: &ReservationRef,
    lane: &str,
    scope: &str,
    proposed: bool,
    now: u64,
) -> Result<bool> {
    let held = db
        .prepare(LANE_HELD_SQL)
        .bind(&[
            value_string(&r.enrollment_id),
            value_string(scope),
            value_u64(u64::from(proposed))?,
        ])?
        .first::<u64>(Some("held"))
        .await?
        .is_some();
    if held {
        return Ok(false);
    }
    let history = db
        .prepare(LANE_RETRY_HISTORY_SQL)
        .bind(&[
            value_string(&r.enrollment_id),
            value_string(&r.reservation_id),
            value_string(lane),
            value_string(scope),
            value_u64(LANE_FAILURE_LIMIT)?,
        ])?
        .all()
        .await?
        .results::<RetryHistory>()?;
    match retry_decision(&history, now) {
        RetryDecision::Ready => Ok(true),
        // Delay task birth, not just lease acquisition. No immutable
        // task, placement or outbox row is allocated during backoff.
        RetryDecision::WaitUntil(_) => Ok(false),
        RetryDecision::Hold => {
            let last = &history
                .iter()
                .find(|row| row.page == 1 && row.outcome == 1)
                .ok_or_else(|| invalid("Missing genuine retry failure identity"))?
                .task_id;
            let hold_id = format!(
                "shadow-lane-{}",
                canonical_digest(&("shadow-lane-failure/v1", scope, last))?
            );
            let stmt = db.prepare(OPEN_LANE_HOLD_SQL).bind(&[
                value_string(&hold_id),
                value_string(&r.enrollment_id),
                value_string(scope),
                value_u64(now)?,
            ])?;
            if crate::d1_compat::run_changes(&stmt).await? == 1 {
                worker::console_error!(
                    "Finite shadow lane failure ceiling reached; integrity hold {}",
                    hold_id
                );
            }
            Ok(false)
        }
    }
}

#[derive(Clone)]
struct TaskSelection<'a> {
    r: &'a ReservationRef,
    kind: Kind,
    predecessor: Option<&'a HeadRef>,
    ordinal: Option<String>,
    plan_binding: String,
    member_root: String,
    member_count: u64,
    source_bytes: u64,
    destination_limit: u64,
    network_limit: u64,
    ttl: u64,
    preferred: Option<&'a str>,
    domain: Option<&'a str>,
}

async fn task_plan(
    db: &D1Database,
    e: &Enrollment,
    selection: &TaskSelection<'_>,
    mut document: Value,
    now: u64,
) -> Result<Option<placement::Plan>> {
    let lane = document["lane_key"]
        .as_str()
        .ok_or_else(|| invalid("Missing shadow lane identity"))?
        .to_owned();
    let prior = latest_task(db, selection.r, &lane).await?;
    if prior.as_ref().is_some_and(LatestTask::active) {
        return Ok(None);
    }
    let scope = lane_scope(selection.r, &lane)?;
    let is_proposed = selection.predecessor.is_some();
    if !retry_ready(db, selection.r, &lane, &scope, is_proposed, now).await?
        || prior
            .as_ref()
            .is_some_and(|p| p.lease_horizon_ms > now || p.unfinished_attempts != 0)
    {
        return Ok(None);
    }
    document["lane_scope_sha256_hex"] = json!(scope);
    let action = document["action"]
        .as_str()
        .ok_or_else(|| invalid("Missing selected work action"))?;
    let Some(executor) = placement::select_executor(
        db,
        selection.kind,
        selection.preferred,
        selection.domain,
        &e.enrollment_id,
        action,
        now,
    )
    .await?
    else {
        return Ok(None);
    };
    let op = canonical_digest(&(
        "shadow-task-selection-v1",
        selection.r,
        &lane,
        prior.as_ref().map(|t| &t.task_id),
    ))?;
    Ok(Some(placement::Plan {
        operation_id: op,
        enrollment_id: e.enrollment_id.clone(),
        archive_id: e.archive_id.clone(),
        dataset_id: e.dataset_id.clone(),
        reservation_id: (!is_proposed).then(|| selection.r.reservation_id.clone()),
        proposed_reservation_id: is_proposed.then(|| selection.r.reservation_id.clone()),
        predecessor_reservation_id: selection.predecessor.and_then(|h| h.reservation_id.clone()),
        predecessor_checkpoint_sha256: selection.predecessor.map(|h| h.checkpoint_sha256.clone()),
        generation_seq: selection.r.generation_seq,
        kind: selection.kind,
        ordinal: selection.ordinal.clone(),
        attempt_set_revision: selection.ordinal.as_ref().map(|_| {
            document["stage_binding"]["attempt_set_revision"]
                .as_u64()
                .or_else(|| document["repair_slot"]["revision"].as_u64())
                .unwrap_or(1)
        }),
        plan_binding_digest_hex: selection.plan_binding.clone(),
        member_root_sha256_hex: selection.member_root.clone(),
        member_count: selection.member_count,
        source_bytes: selection.source_bytes,
        destination_bytes_limit: selection.destination_limit,
        network_bytes_limit: selection.network_limit,
        runtime_limit_ms: selection.ttl,
        created_at_ms: now,
        deadline_ms: now.saturating_add(selection.ttl),
        executor,
        document,
    }))
}
async fn schedule(
    db: &D1Database,
    e: &Enrollment,
    selection: &TaskSelection<'_>,
    doc: Value,
    now: u64,
) -> Result<()> {
    if let Some(plan) = task_plan(db, e, selection, doc, now).await? {
        placement::persist(db, &plan, Vec::new()).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct MemberSize {
    receipt_key: String,
    uncompressed_bytes: u64,
}
async fn selected_members(db: &D1Database, e: &Enrollment) -> Result<(Vec<PendingMember>, u64)> {
    let mut members =
        reservations::pending_members(db, &e.enrollment_id, 0, WINDOW_MEMBERS).await?;
    let Some(first) = members.first() else {
        return Ok((members, 0));
    };
    let batch = first.accepted_pair.batch_task_id.clone();
    let stream = first.accepted_pair.stream_id.clone();
    members.truncate(
        members
            .iter()
            .position(|m| m.accepted_pair.batch_task_id != batch)
            .unwrap_or(members.len()),
    );
    let keys = members
        .iter()
        .map(|m| &m.accepted_pair.receipt_key)
        .collect::<Vec<_>>();
    let sizes=db.prepare("SELECT receipt_key,uncompressed_bytes FROM segment_stream_receipts
        WHERE stream_id=?1 AND batch_task_id=?2 AND receipt_key IN(SELECT value FROM json_each(?3))")
        .bind(&[value_string(&stream),value_string(&batch),value_string(&serde_json::to_string(&keys)?)])?.all().await?.results::<MemberSize>()?;
    let mut size = 0_u64;
    let mut count = 0;
    for member in &members {
        let row = sizes
            .iter()
            .find(|r| r.receipt_key == member.accepted_pair.receipt_key)
            .ok_or_else(|| invalid("Selected exact segment geometry unavailable"))?;
        let next = size
            .checked_add(row.uncompressed_bytes)
            .ok_or_else(|| invalid("Source window overflow"))?;
        if next > MAX_SOURCE_WINDOW && count > 0 {
            break;
        }
        require(
            next <= 64 * 1024 * 1024 * 1024,
            "Source window exceeds finite bound",
        )?;
        size = next;
        count += 1;
    }
    members.truncate(count);
    Ok((members, size))
}

#[derive(Deserialize)]
struct SourceBatchRow {
    materialization_json: String,
    binding: String,
    executor_id: String,
}
async fn batch_metadata(db: &D1Database, member: &PendingMember) -> Result<SourceBatchRow> {
    let pair = &member.accepted_pair;
    db.prepare("SELECT json_object('attempt',m.attempt,'hawk_executor_generation',m.hawk_executor_generation,
        'hawk_executor_id',m.hawk_executor_id,'materialization_kind','segment_upload_set','materialized_bytes',m.materialized_bytes,
        'receipt_schema',m.receipt_schema,'segment_count',m.segment_count,'task_id',m.task_id,
        'upload_set_bucket',m.upload_set_bucket,'upload_set_bytes',m.upload_set_bytes,'upload_set_object_key',m.upload_set_object_key,
        'upload_set_sha256_hex',m.upload_set_sha256_hex) AS materialization_json,s.r2_binding AS binding,m.hawk_executor_id AS executor_id
        FROM task_materialization_receipts m JOIN segment_stream_receipts r ON r.batch_task_id=m.task_id
        JOIN segment_stream_sources s USING(stream_id)
        JOIN materialization_obligations o ON o.task_id=m.task_id AND o.attempt=m.attempt
        WHERE m.task_id=?1 AND m.attempt=?2 AND m.receipt_sha256_hex=?3 AND r.stream_id=?4 AND r.receipt_key=?5
          AND r.receipt_sha256_hex=?6 AND o.state='accepted' AND o.materialization_kind='segment_upload_set'
          AND m.upload_set_bucket=s.bucket_name AND m.upload_set_bytes<=1048576
          AND m.upload_set_object_key=s.manifest_prefix||CASE WHEN substr(s.manifest_prefix,-1)='/' THEN '' ELSE '/' END||m.upload_set_sha256_hex||'.upload-set.json'")
        .bind(&[value_string(&pair.batch_task_id),value_u64(pair.materialization_attempt)?,value_string(&pair.materialization_receipt_sha256_hex),
            value_string(&pair.stream_id),value_string(&pair.receipt_key),value_string(&pair.receipt_sha256_hex)])?
        .first(None).await?.ok_or_else(||invalid("Missing exact accepted source batch"))
}

async fn custody_expectation(db: &D1Database, e: &Enrollment) -> Result<Value> {
    let escrow = fresh_escrow(db, &e.enrollment_id, e.activation_seq).await?;
    let anchor=db.prepare("SELECT anchor_sha256_hex FROM v2_shadow_fresh_keyring WHERE enrollment_id=?1 AND audit_id=?2")
        .bind(&[value_string(&e.enrollment_id),value_string(&escrow.audit_id)])?.first::<String>(Some("anchor_sha256_hex")).await?
        .ok_or_else(||invalid("Missing fresh source custody anchor"))?;
    Ok(
        json!({"enrollment_id":e.enrollment_id,"archive_id":e.archive_id,"activation_seq":e.activation_seq,
        "domains":[e.custody_domain_a,e.custody_domain_b],"anchor_sha256_hex":anchor,"binding":escrow}),
    )
}

const PREPARE_NEXT_SQL: &str = "SELECT 1 AS ok FROM v2_shadow_baseline_seals b
        WHERE b.enrollment_id=?1
          AND EXISTS(SELECT 1 FROM v2_shadow_budget_open WHERE enrollment_id=?1)
          AND EXISTS(SELECT 1 FROM v2_shadow_fresh_sink WHERE enrollment_id=?1)
          AND EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring WHERE enrollment_id=?1)
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.enrollment_id=?1 OR h.enrollment_id IS NULL)
          AND (?2=0 OR EXISTS(SELECT 1 FROM v2_shadow_fresh_heads f WHERE f.enrollment_id=?1))
          AND (?2!=1 OR EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q JOIN v2_shadow_generations g USING(reservation_id)
            WHERE g.enrollment_id=?1 AND g.generation_seq=1))
          AND (SELECT COUNT(*) FROM v2_shadow_unqualified_windows u WHERE u.enrollment_id=?1)<2
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_unqualified_windows u WHERE u.enrollment_id=?1 AND u.terminal_at_ms+86400000<=?3)";

async fn prepare_next(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    head: &HeadRef,
    now: u64,
) -> Result<()> {
    if !e.allowed() || !common::admission_enabled(env) {
        return Ok(());
    }
    // The D1 reserve CAS repeats all admission/anchor/capacity guards.
    // Do not spend on preparation behind an already-known hold.
    let allowed = db
        .prepare(PREPARE_NEXT_SQL)
        .bind(&[
            value_string(&e.enrollment_id),
            value_u64(head.generation_seq)?,
            value_u64(now)?,
        ])?
        .first::<u64>(Some("ok"))
        .await?
        .is_some();
    if !allowed {
        return Ok(());
    }
    let custody = custody_expectation(db, e).await?;
    let (selected, size) = selected_members(db, e).await?;
    let Some(first) = selected.first() else {
        return Ok(());
    };
    let root = canonical_digest(&selected)?;
    let proposed = canonical_digest(&(
        "shadow-reservation-v1",
        &e.enrollment_id,
        e.activation_seq,
        e.policy_revision,
        e.capability_revision,
        head,
        &root,
        canonical_digest(&custody)?,
    ))?;
    let r = ReservationRef {
        enrollment_id: e.enrollment_id.clone(),
        reservation_id: format!("shadow-res-{proposed}"),
        generation_seq: head.generation_seq + 1,
    };
    let policy = e.policy()?;
    let mut doc = e.document(e.activation_seq, "prepare", "prepare");
    doc["reservation"] = serde_json::to_value(&r)?;
    doc["binding"] = json!({"reservation":r,"predecessor":head,"activation_seq":e.activation_seq});
    doc["scope"] = json!({"enrollment_id":e.enrollment_id,"identity":policy["spec"]["identity"],
        "source":policy["spec"]["source"],"layout_spec_ref":policy["spec"]["layout_spec_ref"]});
    doc["compiled_policy"] = policy;
    doc["policy_digest_hex"] = json!(e.policy_content_digest_hex);
    doc["source_bytes"] = json!(size);
    doc["selected"] = serde_json::to_value(&selected)?;
    let batch = batch_metadata(db, first).await?;
    doc["batch"] = json!({"materialization":serde_json::from_str::<Value>(&batch.materialization_json)?,"binding":batch.binding});
    let selection = TaskSelection {
        r: &r,
        kind: Kind::Prepare,
        predecessor: Some(head),
        ordinal: None,
        plan_binding: root.clone(),
        member_root: root,
        member_count: selected.len() as u64,
        source_bytes: size,
        destination_limit: size.max(4 * 1024 * 1024 * 1024),
        network_limit: size.max(4 * 1024 * 1024 * 1024),
        ttl: PREP_RUNTIME,
        preferred: Some(&batch.executor_id),
        domain: None,
    };
    if let Some(prepared) = latest_task(db, &r, "prepare").await?
        && let Some(report) = prepared.accepted()?
    {
        let prepared_report: PrepareReport = serde_json::from_value(report)?;
        // Restore the exact originally frozen selection, not a mutable local manifest.
        let old = prepared.doc()?;
        require(
            old["selected"] == doc["selected"] && window_matches(&doc, &prepared_report.window)?,
            "Prepared window no longer matches selected claims",
        )?;
        doc["action"] = json!("sign_generation");
        doc["lane_key"] = json!("sign_generation");
        doc["window"] = serde_json::to_value(&prepared_report.window)?;
        doc["data_bundle_sha256_hex"] = json!(prepared_report.data_bundle_sha256_hex);
        doc["prepare_task_id"] = json!(prepared.task_id);
        doc["custody_expectation"] = custody;
        if let Some(signed) = latest_task(db, &r, "sign_generation").await?
            && signed.accepted()?.is_some()
        {
            return apply_task_result(env, db, &signed.task_id, signed.attempt_count).await;
        }
        let select = TaskSelection {
            kind: Kind::Sign,
            preferred: Some(&prepared.selected_executor_id),
            plan_binding: prepared_report.window.source_pin_sha256_hex,
            ..selection
        };
        return schedule(db, e, &select, doc, now).await;
    }
    schedule(db, e, &selection, doc, now).await
}

fn signed_reserve_request(
    spec: &WorkSpec,
    doc: &Value,
    report: &SignedGenerationReport,
    integrity_revision: u64,
    capacity_revision: u64,
    escrow: &crate::cf_v2_phase1_identity::shadow::EscrowBinding,
) -> Result<ReserveRequest> {
    Ok(ReserveRequest {
        reservation: spec.reservation()?,
        predecessor: field(&doc["binding"], "predecessor")?,
        expected_activation_seq: field(doc, "activation_seq")?,
        expected_policy_revision: field(doc, "policy_revision")?,
        expected_policy_digest_hex: field(doc, "policy_digest_hex")?,
        expected_capability_revision: field(doc, "capability_revision")?,
        expected_integrity_revision: integrity_revision,
        expected_capacity_revision: capacity_revision,
        expected_keyring_audit_id: escrow.audit_id.clone(),
        expected_grant_revision: escrow.grant_revision,
        window: report.window.clone(),
        signed_checkpoint_b64: report.generation.signed_checkpoint_b64.clone(),
        ed25519_verify_public_key_b64: report.generation.ed25519_verify_public_key_b64.clone(),
        object_plan: report.generation.object_plan.clone(),
        audit_reason: REASON.into(),
    })
}

async fn reserve_signed(
    env: &Env,
    db: &D1Database,
    spec: &WorkSpec,
    doc: &Value,
    report: SignedGenerationReport,
) -> Result<()> {
    let r = spec.reservation()?;
    // The successful reservation transaction is itself the durable
    // disposition. A late callback may only replay, not create another ID.
    if let Some(prior) = db
        .prepare(
            "SELECT reserved_checkpoint_sha256 FROM v2_shadow_generations WHERE reservation_id=?1",
        )
        .bind(&[value_string(&r.reservation_id)])?
        .first::<String>(Some("reserved_checkpoint_sha256"))
        .await?
    {
        return require(
            prior == checkpoint_sha(&report.generation.signed_checkpoint_b64)?,
            "Changed shadow reservation replay",
        );
    }
    let e = if let Some(e) = enrollment(db, &r.enrollment_id).await? {
        e
    } else {
        require(
            common::repair_enabled(env),
            "Wave 2 shadow work is disabled",
        )?;
        enrollment_for_lane(db, &r.enrollment_id, true)
            .await?
            .ok_or_else(|| invalid("Selected enrollment unavailable"))?
    };
    require(
        e.allowed()
            && common::admission_enabled(env)
            && doc["activation_seq"] == e.activation_seq
            && doc["policy_revision"] == e.policy_revision
            && doc["capability_revision"] == e.capability_revision,
        "Selected preparation activation or capability changed",
    )?;
    let escrow = fresh_escrow(db, &r.enrollment_id, e.activation_seq).await?;
    require(
        doc["custody_expectation"]["binding"] == serde_json::to_value(&escrow)?,
        "Selected escrow binding changed",
    )?;
    let g = &report.generation;
    let plan = GenerationPlan::from_plaintext(
        &g.object_plan
            .iter()
            .map(ObjectPlanEntry::plaintext_bytes)
            .collect::<Vec<_>>(),
    )?;
    let capacity = CapacitySnapshot::load(db, &e.archive_id, r.generation_seq).await?;
    let capacity_revision = match capacity.ordinary(&plan) {
        Ok(rev) => rev,
        Err(error) => {
            crate::cf_v2_phase1_retirement::shadow_batch::freeze_due(
                db,
                &[crate::cf_v2_phase1_retirement::shadow_batch::NextWindow {
                    archive_id: &e.archive_id,
                    generation_seq: r.generation_seq,
                    plan: &plan,
                }],
                common::now(db).await?,
            )
            .await?;
            return Err(error);
        }
    };
    let request = signed_reserve_request(
        spec,
        doc,
        &report,
        e.integrity_revision,
        capacity_revision,
        &escrow,
    )?;
    let key = canonical_digest(&("reserve-result", &spec.task_id, &request))?;
    reservations::reserve(env, db, &key, &request).await?;
    Ok(())
}

#[derive(Deserialize)]
struct AcceptedTaskResult {
    report_json: String,
}
/// Independently apply an already committed finite result to its domain
/// authority. Result acceptance and publication are separate D1 fences;
/// the exact durable result is also replayable by Cron after a lost reply.
#[expect(
    clippy::too_many_lines,
    reason = "exact domain mutations after accepted finite task results"
)]
pub(crate) async fn apply_task_result(
    env: &Env,
    db: &D1Database,
    task_id: &str,
    attempt: u64,
) -> Result<()> {
    let Some(spec) = work_spec(db, task_id).await? else {
        return Err(invalid("Missing selected work"));
    };
    let Some(row)=db.prepare("SELECT g.report_json FROM task_attempt_results g
        JOIN v2_shadow_work_results r USING(task_id,attempt)
        WHERE g.task_id=?1 AND g.attempt=?2 AND r.disposition='accepted' AND r.result_digest_hex=g.receipt_digest_hex")
        .bind(&[value_string(task_id),value_u64(attempt)?])?.first::<AcceptedTaskResult>(None).await? else {return Ok(());};
    let doc = spec.document()?;
    let report: Value = serde_json::from_str(&row.report_json)?;
    let key = canonical_digest(&("apply-shadow-result", task_id, attempt))?;
    let task = crate::cf_v2_commit_marker::SignResultBinding {
        task_id: task_id.into(),
        attempt,
    };
    match doc["action"].as_str() {
        Some("sign_generation") => {
            reserve_signed(env, db, &spec, &doc, serde_json::from_value(report)?).await?;
        }
        Some("repair_sign_generation") => {
            reserve_repair_signed(env, db, &spec, &doc, serde_json::from_value(report)?).await?;
        }
        Some("sign_commit" | "repair_sign_commit") => {
            let r = spec.reservation()?;
            let request = generations::CommitRequest {
                reservation: r,
                expected_activation_seq: field(&doc, "activation_seq")?,
                expected_integrity_revision: field(&doc, "integrity_revision")?,
                expected_keyring_audit_id: field(&doc, "keyring_audit_id")?,
                expected_grant_revision: field(&doc, "grant_revision")?,
                expected_frozen_plan_digest_hex: field(&doc, "frozen_plan_digest_hex")?,
                replica_manifest_b64: STANDARD.encode(common::canonical(
                    &field::<ReplicaManifest>(&doc, "manifest")?,
                )?),
                commit_attestation_b64: STANDARD.encode(common::canonical(&field::<
                    CommitAttestation,
                >(
                    &doc,
                    "attestation",
                )?)?),
                commit_attestation_sig_b64: field(&report, "signature_b64")?,
                winners: committed_winners(db, &spec.reservation()?, &doc).await?,
                audit_reason: REASON.into(),
            };
            if spec.kind == Kind::RepairPrepare {
                let supersession = if let Some(value) = doc.get("target") {
                    Some(generations::SupersessionCommit {
                        target: serde_json::from_value(value.clone())?,
                        expected_head: field(&doc, "expected_head")?,
                        signed_link: field(&report, "historical_link")?,
                    })
                } else {
                    None
                };
                generations::commit_repair(
                    env,
                    db,
                    &key,
                    &generations::CommitRepairRequest {
                        commit: request,
                        expected_capability_revision: field(&doc, "capability_revision")?,
                        supersession,
                    },
                )
                .await?;
            } else {
                generations::commit(db, &key, &request).await?;
            }
        }
        Some("marker_sign") => {
            crate::cf_v2_commit_marker::freeze_marker_plan(
                db,
                &key,
                &spec.reservation()?,
                &serde_json::from_value(report)?,
                &task,
                REASON,
            )
            .await?;
        }
        Some("anchor_sign") => {
            crate::cf_v2_commit_marker::accept_signed_anchor(
                db,
                &key,
                &field(&doc, "intent")?,
                &serde_json::from_value(report)?,
                &task,
                REASON,
            )
            .await?;
        }
        Some("anchor_export") => {
            crate::cf_v2_commit_marker::accept_custody_receipt(
                db,
                &key,
                &serde_json::from_value(report)?,
                REASON,
            )
            .await?;
        }
        Some("drill") => {
            let req: crate::cf_v2_phase1_drill::shadow::DrillRequest =
                serde_json::from_value(report)?;
            crate::cf_v2_phase1_drill::shadow::accept(db, &key, &req).await?;
        }
        _ => {}
    }
    Ok(())
}

#[derive(Deserialize)]
struct GrantProjection {
    generation_kind: String,
    attempt_set_revision: u64,
    repair_json: String,
    scope_json: String,
    key_json: String,
    google_json: String,
    plan_json: String,
}
struct GrantContext {
    generation_kind: String,
    revision: u64,
    repair: Option<Repair>,
    scope: Scope,
    key: KeyScope,
    google: GoogleScope,
    plan: ObjectGrantPlan,
}
async fn grant_context(
    db: &D1Database,
    r: &ReservationRef,
    ordinal: &str,
    key_id: Option<&str>,
) -> Result<GrantContext> {
    let row=db.prepare("SELECT g.kind AS generation_kind,COALESCE(slot.revision,1) AS attempt_set_revision,
      CASE WHEN ?4='marker' THEN 'null'
        WHEN aset.kind='sink_only' THEN json_object('kind','retained_ciphertext','incident_id',aset.incident_id,
          'sealed_attempt_set_revision',(SELECT src.attempt_set_revision FROM v2_shadow_attempts src WHERE src.attempt_id=aset.retained_cipher_attempt_id))
        WHEN aset.kind='reconstruction' THEN json_object('kind','reconstruction','incident_id',aset.incident_id,
          'source_pin_id',aset.source_pin_id,'source_pin_sha256_hex',pin.source_pin_sha256_hex)
        WHEN g.kind='successor_repair' THEN json_object('kind','successor','authority_sha256_hex',auth.authority_sha256_hex)
        ELSE 'null' END AS repair_json,
      json_object('enrollment_id',g.enrollment_id,'activation_seq',g.activation_seq,'policy_content_digest_hex',a.policy_content_digest_hex,
        'allowed_envelope_digest_hex',a.allowed_envelope_digest_hex,'approved_destinations_digest_hex',a.approved_destinations_digest_hex,
        'dataset_id',e.dataset_id,'archive_id',g.archive_id,'physical_root_slug',e.physical_root_slug,'source_dataset_id',e.source_dataset_id,
        'stream_id',e.stream_id,'reservation_id',g.reservation_id,'generation_seq',g.generation_seq,
        'source_manifest_sha256_hex',w.source_manifest_sha256_hex,'source_pin_sha256_hex',w.source_pin_sha256_hex,
        'frozen_plan_digest_hex',sig.frozen_plan_digest_hex,'checkpoint_sha256_hex',g.reserved_checkpoint_sha256,
        'planned_object_count',g.planned_object_count,'planned_stored_bytes',g.planned_stored_bytes,'max_ordinal_bytes',g.max_ordinal_bytes) AS scope_json,
      json_object('audit_id',k.audit_id,'key_id_set_digest_hex',k.key_id_set_digest_hex,'issuer_pubkey_hex',k.issuer_pubkey_hex,
        'key_id',COALESCE(?5,m.key_id,(SELECT key_id FROM crypto_attested_archive_keys x WHERE x.archive_id=g.archive_id
          AND x.issuer_pubkey_hex=k.issuer_pubkey_hex AND x.status='active' AND x.key_id IN(SELECT value FROM json_each(k.key_ids_json))
          ORDER BY x.key_id LIMIT 1)),'cutover_epoch',cut.cutover_epoch) AS key_json,
      json_object('sink_id',a.sink_id,'account_id',a.account_id,'credential_grant_id',a.grant_id,
        'credential_revision',f.grant_revision,'endpoint_generation',a.endpoint_generation,'drive_id',a.drive_id,'root_folder_id',a.root_folder_id,
        'object_prefix',a.object_prefix,'verifier_pubkey_hex',json_extract(inv.tags_json,'$.cf_verifier_pubkey_hex')) AS google_json,
      json_object('ordinal',?4,'plaintext_bytes',COALESCE(p.plaintext_bytes,m.plaintext_bytes),'ciphertext_bytes',COALESCE(p.ciphertext_bytes,m.ciphertext_bytes),
        'plaintext_sha256_hex',COALESCE(p.plaintext_sha256_hex,m.marker_sha256_hex),'plan_binding_digest_hex',COALESCE(p.plan_binding_digest_hex,m.marker_sha256_hex),
        'content',json(CASE WHEN ?4='marker' THEN json_object('kind','marker','schema',m.schema_id,'commit_attestation_sha256_hex',mi.commit_attestation_sha256_hex)
        ELSE json_object('kind','pack','wire_version',p.wire_version,'zstd_level',3,'extent_bytes',536870912,
            'frozen_manifest_sha256_hex',p.frozen_manifest_sha256_hex,'frame_manifest_digest_hex',p.frame_manifest_digest_hex) END)) AS plan_json
      FROM v2_shadow_generations g JOIN v2_shadow_enrollments e USING(enrollment_id)
      JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
      JOIN v2_shadow_windows w USING(reservation_id) JOIN v2_shadow_generation_signing_keys sig USING(reservation_id)
      JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq) JOIN v2_shadow_fresh_keyring k USING(enrollment_id)
      JOIN crypto_keyring_cutover_state cut ON cut.singleton=1 JOIN v2_archive_sink_inventory inv ON inv.sink_id=a.sink_id
      LEFT JOIN v2_shadow_object_plan p ON p.reservation_id=g.reservation_id AND p.ordinal=?4
      LEFT JOIN v2_shadow_marker_plans m ON m.reservation_id=g.reservation_id AND ?4='marker'
      LEFT JOIN v2_shadow_marker_intents mi ON mi.reservation_id=m.reservation_id
      LEFT JOIN v2_shadow_current_attempt_slots slot ON slot.reservation_id=g.reservation_id AND slot.ordinal=?4
      LEFT JOIN v2_shadow_attempt_sets aset ON aset.reservation_id=slot.reservation_id AND aset.ordinal=slot.ordinal AND aset.revision=slot.revision
      LEFT JOIN v2_shadow_repair_authorities auth ON auth.reservation_id=g.reservation_id
      LEFT JOIN v2_shadow_repair_source_pins pin ON pin.pin_id=aset.source_pin_id
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3
        AND ((?4='marker' AND g.state='committed' AND m.reservation_id IS NOT NULL)
          OR (?4!='marker' AND g.state='reserved' AND p.reservation_id IS NOT NULL AND slot.revision IS NOT NULL))")
        .bind(&[value_string(&r.enrollment_id),value_string(&r.reservation_id),value_u64(r.generation_seq)?,
            value_string(ordinal),value_opt_string(key_id)])?.first::<GrantProjection>(None).await?
        .ok_or_else(||invalid("Missing exact live grant scope"))?;
    Ok(GrantContext {
        generation_kind: row.generation_kind,
        revision: row.attempt_set_revision,
        repair: serde_json::from_str(&row.repair_json)?,
        scope: serde_json::from_str(&row.scope_json)?,
        key: serde_json::from_str(&row.key_json)?,
        google: serde_json::from_str(&row.google_json)?,
        plan: serde_json::from_str(&row.plan_json)?,
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AttemptRow {
    attempt_id: String,
    attempt_set_revision: u64,
    bucket: String,
    physical_key: String,
    incarnation_id: String,
    deadline_ms: u64,
    late_write_ends_at_ms: u64,
    state: String,
}
impl AttemptRow {
    fn target(&self) -> R2Target {
        R2Target {
            bucket: self.bucket.clone(),
            key: self.physical_key.clone(),
            incarnation_id: self.incarnation_id.clone(),
        }
    }
    fn grant(&self) -> grants::Attempt {
        grants::Attempt {
            attempt_id: self.attempt_id.clone(),
            attempt_set_revision: self.attempt_set_revision,
            grant_id: format!("grant-{}", self.attempt_id),
            grant_revision: 1,
            deadline_ms: self.deadline_ms,
            late_write_ends_at_ms: self.late_write_ends_at_ms,
        }
    }
}
async fn latest_attempt(
    db: &D1Database,
    r: &ReservationRef,
    ordinal: &str,
    kind: &str,
    revision: u64,
) -> Result<Option<AttemptRow>> {
    db.prepare("SELECT attempt_id,attempt_set_revision,bucket,physical_key,incarnation_id,deadline_ms,late_write_ends_at_ms,state
       FROM v2_shadow_attempts WHERE reservation_id=?1 AND ordinal=?2 AND kind=?3 AND attempt_set_revision=?4
       ORDER BY created_at_ms DESC,attempt_id DESC LIMIT 1").bind(&[
        value_string(&r.reservation_id),value_string(ordinal),value_string(kind),value_u64(revision)?])?.first(None).await
}
async fn next_attempt_id(
    db: &D1Database,
    r: &ReservationRef,
    ordinal: &str,
    kind: &str,
    revision: u64,
) -> Result<String> {
    let prior = latest_attempt(db, r, ordinal, kind, revision).await?;
    require(
        prior.as_ref().is_none_or(|a| a.state == "dead"),
        "Previous shadow attempt remains live or verified",
    )?;
    if let Some(a) = &prior {
        let pending=db.prepare("SELECT 1 AS pending FROM v2_shadow_dispatch_outbox o
            LEFT JOIN v2_shadow_dispatch_results x ON x.enrollment_id=o.enrollment_id AND x.operation_id=o.operation_id AND x.dispatch_seq=1
            LEFT JOIN v2_shadow_dispatch_reconciliations y ON y.enrollment_id=o.enrollment_id AND y.operation_id=o.operation_id AND y.dispatch_seq=1
            WHERE o.reservation_id=?1 AND o.operation_id IN ('dispatch-'||?2,'receipt-'||?2,'issue-grant-'||?2)
              AND (x.outcome IS NULL OR (x.outcome='unknown' AND y.outcome IS NULL))")
            .bind(&[value_string(&r.reservation_id),value_string(&a.attempt_id)])?.first::<u64>(Some("pending")).await?.is_some();
        require(!pending, "Prior attempt dispatch remains unreconciled")?;
    }
    let prior = prior.as_ref().map(|a| &a.attempt_id);
    let digest = if revision == 1 {
        canonical_digest(&("shadow-attempt-v1", r, ordinal, kind, prior))?
    } else {
        canonical_digest(&("shadow-attempt-v2", r, ordinal, kind, revision, prior))?
    };
    Ok(format!("a-{digest}"))
}
async fn attempt_statement(
    db: &D1Database,
    r: &ReservationRef,
    ctx: &GrantContext,
    a: &AttemptRow,
    kind: &str,
    bytes: u64,
    now: u64,
) -> Result<D1PreparedStatement> {
    let revision = if bytes > 0 && ctx.revision == 1 {
        let capacity = CapacitySnapshot::load(db, &ctx.scope.archive_id, r.generation_seq).await?;
        let allowance =
            InitialAllowance::load(db, &r.reservation_id, &ctx.plan.ordinal, &a.bucket).await?;
        let lane = if ctx.generation_kind == "successor_repair" {
            CapacityLane::Successor
        } else {
            CapacityLane::Ordinary
        };
        capacity.initial_attempt(&r.reservation_id, lane, allowance, bytes)?
    } else {
        db.prepare("SELECT revision FROM v2_shadow_capacity_revision WHERE singleton=1")
            .first::<u64>(Some("revision"))
            .await?
            .ok_or_else(|| invalid("Missing live capacity revision"))?
    };
    require(
        ctx.revision == a.attempt_set_revision,
        "Physical attempt revision changed",
    )?;
    db.prepare("INSERT INTO v2_shadow_attempts(attempt_id,archive_id,reservation_id,generation_seq,ordinal,attempt_set_revision,repair_seq,
      kind,plan_binding_digest_hex,bucket,physical_key,incarnation_id,reserved_bytes,expected_capacity_revision,state,created_at_ms,deadline_ms,late_write_ends_at_ms)
      VALUES(?1,?2,?3,?4,?5,?16,0,?6,?7,?8,?9,?10,?11,?12,'live',?13,?14,?15)")
      .bind(&[value_string(&a.attempt_id),value_string(&ctx.scope.archive_id),value_string(&r.reservation_id),value_u64(r.generation_seq)?,
        value_string(&ctx.plan.ordinal),value_string(kind),value_string(&ctx.plan.plan_binding_digest_hex),
        value_string(&a.bucket),value_string(&a.physical_key),value_string(&a.incarnation_id),value_u64(bytes)?,value_u64(revision)?,
        value_u64(now)?,value_u64(a.deadline_ms)?,value_u64(a.late_write_ends_at_ms)?,value_u64(a.attempt_set_revision)?])
}

async fn r2_winner(
    db: &D1Database,
    r: &ReservationRef,
    ordinal: &str,
    kind: &str,
    revision: u64,
) -> Result<Option<R2Winner>> {
    #[derive(Deserialize)]
    struct Row {
        winner_json: String,
    }
    let row=db.prepare("SELECT json_object('attempt_id',a.attempt_id,
        'target',json_object('bucket',e.bucket,'key',e.physical_key,'incarnation_id',e.incarnation_id),
        'etag',e.r2_etag,'bytes',e.encoded_bytes,'sha256_hex',e.sha256_hex,'receipt_sha256_hex',e.receipt_sha256_hex) AS winner_json
        FROM v2_shadow_attempt_winners w JOIN v2_shadow_attempts a USING(attempt_id)
        JOIN v2_shadow_r2_evidence e USING(attempt_id) JOIN v2_shadow_occupancy o USING(attempt_id)
        WHERE w.reservation_id=?1 AND w.ordinal=?2 AND w.kind=?3 AND w.revision=?4
          AND a.state='verified' AND o.released_at_ms IS NULL")
        .bind(&[value_string(&r.reservation_id),value_string(ordinal),value_string(kind),value_u64(revision)?])?.first::<Row>(None).await?;
    row.map(|x| serde_json::from_str(&x.winner_json).map_err(Into::into))
        .transpose()
}

#[derive(Deserialize)]
struct DispatchRow {
    reservation_id: Option<String>,
    ordinal: Option<String>,
    attempt_set_revision: Option<u64>,
    request_sha256_hex: String,
    intent_json: String,
    created_at_ms: u64,
    deadline_ms: u64,
}
async fn outbox(db: &D1Database, enrollment: &str, op: &str) -> Result<Option<DispatchRow>> {
    db.prepare("SELECT reservation_id,ordinal,attempt_set_revision,request_sha256_hex,intent_json,created_at_ms,deadline_ms FROM v2_shadow_dispatch_outbox
        WHERE enrollment_id=?1 AND operation_id=?2").bind(&[value_string(enrollment),value_string(op)])?.first(None).await
}

const INSERT_DISPATCH_OUTBOX_SQL: &str = "INSERT INTO v2_shadow_dispatch_outbox(enrollment_id,operation_id,kind,request_sha256_hex,reservation_id,ordinal,
    attempt_set_revision,intent_json,created_at_ms,deadline_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)";

#[expect(
    clippy::too_many_arguments,
    reason = "exact immutable dispatch scope and bounded attempt"
)]
async fn begin_dispatch<T: Serialize>(
    db: &D1Database,
    r: &ReservationRef,
    op: &str,
    kind: &str,
    slot: Option<(&str, u64)>,
    intent: &T,
    now: u64,
    deadline: u64,
    mut extra: Vec<D1PreparedStatement>,
) -> Result<bool> {
    let digest = canonical_digest(intent)?;
    if let Some(prior) = outbox(db, &r.enrollment_id, op).await? {
        require(
            prior.request_sha256_hex == digest
                && prior.reservation_id.as_deref() == Some(r.reservation_id.as_str())
                && prior.ordinal.as_deref() == slot.map(|(ordinal, _)| ordinal)
                && prior.attempt_set_revision == slot.map(|(_, revision)| revision)
                && prior.created_at_ms < prior.deadline_ms,
            "Changed shadow dispatch replay",
        )?;
        return Ok(false);
    }
    let doc = String::from_utf8(common::canonical(intent)?).map_err(pack_err)?;
    require(
        doc.len() <= 65536 && now < deadline && deadline - now <= 172_800_000,
        "Invalid bounded dispatch intent",
    )?;
    let insert = db.prepare(INSERT_DISPATCH_OUTBOX_SQL).bind(&[
        value_string(&r.enrollment_id),
        value_string(op),
        value_string(kind),
        value_string(&digest),
        value_string(&r.reservation_id),
        value_opt_string(slot.map(|(ordinal, _)| ordinal)),
        slot.map_or(Ok(worker::wasm_bindgen::JsValue::NULL), |(_, revision)| {
            value_u64(revision)
        })?,
        value_string(&doc),
        value_u64(now)?,
        value_u64(deadline)?,
    ])?;
    // Attempt/capacity birth and the dispatch intent are one transaction.
    extra.push(insert);
    extra.push(
        db.prepare("INSERT INTO v2_shadow_dispatch_attempts VALUES(?1,?2,1,?3,?4,?5)")
            .bind(&[
                value_string(&r.enrollment_id),
                value_string(op),
                value_string(&digest),
                value_u64(now)?,
                value_u64(deadline)?,
            ])?,
    );
    let result = crate::d1_compat::batch_changes(db, extra).await;
    if result.is_err()
        && let Some(prior) = outbox(db, &r.enrollment_id, op).await?
    {
        require(
            prior.request_sha256_hex == digest,
            "Changed shadow dispatch replay",
        )?;
        return Ok(false);
    }
    result?;
    Ok(true)
}

async fn dispatch_result(
    db: &D1Database,
    enrollment: &str,
    op: &str,
    outcome: &str,
    digest: &str,
    now: u64,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Row {
        outcome: String,
        response_sha256_hex: String,
    }
    let stmt = db
        .prepare(
            "INSERT INTO v2_shadow_dispatch_results
        SELECT ?1,?2,1,?3,?4,?5 WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_results
           WHERE enrollment_id=?1 AND operation_id=?2 AND dispatch_seq=1)",
        )
        .bind(&[
            value_string(enrollment),
            value_string(op),
            value_string(outcome),
            value_string(digest),
            value_u64(now)?,
        ])?;
    crate::d1_compat::run_changes(&stmt).await?;
    let prior = db
        .prepare(
            "SELECT outcome,response_sha256_hex FROM v2_shadow_dispatch_results
        WHERE enrollment_id=?1 AND operation_id=?2 AND dispatch_seq=1",
        )
        .bind(&[value_string(enrollment), value_string(op)])?
        .first::<Row>(None)
        .await?
        .ok_or_else(|| invalid("Missing dispatch disposition"))?;
    require(
        prior.outcome == outcome && prior.response_sha256_hex == digest,
        "Changed dispatch disposition replay",
    )
}

#[derive(Clone, Serialize, Deserialize)]
struct GrantIntent {
    grant: Grant,
    issued_at_ms: u64,
    expires_at_ms: u64,
}
async fn record_grant(
    env: &Env,
    db: &D1Database,
    r: &ReservationRef,
    intent: &GrantIntent,
) -> Result<SignedAttemptGrant> {
    let op = format!("issue-{}", intent.grant.attempt.grant_id);
    let intent = if let Some(prior) = outbox(db, &r.enrollment_id, &op).await? {
        let recorded: GrantIntent = serde_json::from_str(&prior.intent_json)?;
        require(
            canonical_digest(&recorded)? == prior.request_sha256_hex
                && canonical_digest(&recorded.grant)? == canonical_digest(&intent.grant)?
                && recorded.issued_at_ms == prior.created_at_ms
                && recorded.expires_at_ms == prior.deadline_ms,
            "Changed shadow grant replay",
        )?;
        recorded
    } else {
        intent.clone()
    };
    begin_dispatch(
        db,
        r,
        &op,
        "grant",
        Some((
            &intent.grant.plan.ordinal,
            intent.grant.attempt.attempt_set_revision,
        )),
        &intent,
        intent.issued_at_ms,
        intent.expires_at_ms,
        Vec::new(),
    )
    .await?;
    // Issuance is a deterministic signature and an atomic D1 ledger CAS.
    // Replaying this exact intent cannot recreate a revoked/expired grant.
    let signed = crate::cf_data_plane_ops_routes::shadow::issue(
        db,
        env,
        intent.grant.clone(),
        intent.issued_at_ms,
        intent.expires_at_ms,
    )
    .await?;
    let digest = carrack_cf_data_plane::attempt_grant::signed_attempt_grant_digest_hex(&signed)
        .map_err(pack_err)?;
    dispatch_result(
        db,
        &r.enrollment_id,
        &op,
        "applied",
        &digest,
        common::now(db).await?,
    )
    .await?;
    Ok(signed)
}

async fn issue_stage_grant(
    env: &Env,
    db: &D1Database,
    spec: &WorkSpec,
    lease: &crate::task_lease_repository::AcquiredLease,
    doc: &Value,
) -> Result<SignedAttemptGrant> {
    let r = spec.reservation()?;
    let marker = doc["action"] == "marker_stage";
    let (ordinal, kind, binding) = if marker {
        ("marker", "marker_stage", &doc["marker_binding"])
    } else {
        (
            spec.ordinal
                .as_deref()
                .ok_or_else(|| invalid("Missing stage ordinal"))?,
            "staging",
            &doc["stage_binding"],
        )
    };
    let revision = field::<u64>(binding, "attempt_set_revision")?;
    require(
        if marker {
            revision == 1
        } else {
            spec.attempt_set_revision == Some(revision)
        },
        "Stage attempt revision differs from selected side spec",
    )?;
    let a = latest_attempt(db, &r, ordinal, kind, revision)
        .await?
        .ok_or_else(|| invalid("Missing selected staging attempt"))?;
    require(
        a.state == "live" && binding["attempt_id"] == a.attempt_id,
        "Selected staging attempt changed",
    )?;
    let ctx = grant_context(db, &r, ordinal, None).await?;
    let now = common::now(db).await?;
    let expires = lease
        .lease_expires_at_ms
        .min(a.deadline_ms)
        .min(now + grants::MAX_TTL_MS);
    let selected_lease = grants::Lease {
        task_id: spec.task_id.clone(),
        task_attempt: lease.attempt,
        executor_id: spec.selected_executor_id.clone(),
        executor_generation: spec.selected_executor_generation,
        side_spec_sha256_hex: spec.side_spec_sha256_hex.clone(),
        lease_expires_at_ms: lease.lease_expires_at_ms,
    };
    require(
        ctx.revision == revision,
        "Selected attempt slot was superseded",
    )?;
    let work = if marker {
        Work::MarkerStage {
            target: a.target(),
            lease: selected_lease,
        }
    } else if spec.kind == Kind::RepairStage {
        let repair = ctx
            .repair
            .ok_or_else(|| invalid("Missing repair stage authority"))?;
        require(
            doc["repair"] == serde_json::to_value(&repair)?,
            "Selected repair authority changed",
        )?;
        Work::RepairStage {
            target: a.target(),
            lease: selected_lease,
            repair,
        }
    } else {
        require(
            ctx.repair.is_none(),
            "Ordinary stage cannot enter a repair slot",
        )?;
        Work::Stage {
            target: a.target(),
            lease: selected_lease,
        }
    };
    let grant = Grant {
        scope: ctx.scope,
        attempt: a.grant(),
        plan: ctx.plan,
        key: ctx.key,
        google: ctx.google,
        work,
    };
    record_grant(
        env,
        db,
        &r,
        &GrantIntent {
            grant,
            issued_at_ms: now,
            expires_at_ms: expires,
        },
    )
    .await
}

#[derive(Clone, Serialize, Deserialize)]
struct ExternalIntent {
    capability: GrantIntent,
    // D1 already stores the exact accepted metadata. Reference its
    // immutable task/result binding rather than copying 1 MiB of manifest
    // and frame digests into the small dispatch intent.
    seal_metadata_task_id: Option<String>,
    seal_metadata_sha256_hex: Option<String>,
}
async fn worker_call(
    env: &Env,
    crypto: bool,
    path: &str,
    body: &Value,
    deadline: u64,
) -> Result<Value> {
    use futures_util::future::{Either, select};
    use worker::{Delay, Headers, Method, Request, RequestInit};
    let (service, host, token) = if crypto {
        (
            "V2_CRYPTO",
            "https://crypto.internal",
            "CRYPTO_WORKER_API_TOKEN",
        )
    } else {
        (
            "V2_BYTE_MOVER",
            "https://byte-mover.internal",
            "BYTE_MOVER_API_TOKEN",
        )
    };
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("authorization", &format!("Bearer {}", env.secret(token)?))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(serde_json::to_string(body)?.into()));
    let req = Request::new_with_init(&format!("{host}{path}"), &init)?;
    let service = env.service(service)?;
    let remaining = deadline
        .saturating_sub(worker::Date::now().as_millis())
        .min(grants::MAX_TTL_MS);
    require(remaining > 0, "Dispatch deadline elapsed")?;
    let operation = async {
        let mut response = service.fetch_request(req).await?;
        require(
            response.status_code() == 200,
            "Scoped shadow Worker response inconclusive",
        )?;
        response.json::<Value>().await
    };
    match select(
        Box::pin(operation),
        Box::pin(Delay::from(std::time::Duration::from_millis(remaining))),
    )
    .await
    {
        Either::Left((result, _)) => result,
        Either::Right(_) => Err(invalid("Finite shadow Worker dispatch timed out")),
    }
}

async fn store_external_receipt(
    db: &D1Database,
    r: &ReservationRef,
    a: &str,
    receipt: &Value,
    now: u64,
) -> Result<()> {
    let op = format!("receipt-{a}");
    let digest = canonical_digest(receipt)?;
    begin_dispatch(
        db,
        r,
        &op,
        "reconcile",
        None,
        receipt,
        now,
        now + META_RUNTIME,
        Vec::new(),
    )
    .await?;
    dispatch_result(db, &r.enrollment_id, &op, "applied", &digest, now).await
}
async fn accept_external(
    env: &Env,
    db: &D1Database,
    r: &ReservationRef,
    intent: &ExternalIntent,
    signed: &SignedAttemptGrant,
    receipt: Value,
) -> Result<()> {
    use crate::cf_data_plane_attempts_routes::shadow as accept;
    let grant = &intent.capability.grant;
    let now = common::now(db).await?;
    let digest = match grant.work {
        Work::Seal { .. } | Work::RepairSeal { .. } => {
            let value: SignedCryptoSealReceipt = serde_json::from_value(receipt)?;
            accept::accept_pack_seal(db, env, signed, &value, now).await?;
            canonical_digest(&value)?
        }
        Work::MarkerSeal { .. } => {
            let value: SignedMetadataMarkerSealReceipt = serde_json::from_value(receipt)?;
            accept::accept_marker_seal(db, env, signed, &value, now).await?;
            canonical_digest(&value)?
        }
        Work::SinkCopy { .. } | Work::RepairSinkCopy { .. } => {
            let value: SignedSinkVerificationReceipt = serde_json::from_value(receipt)?;
            accept::accept_pack_copy(db, env, signed, &value, now).await?;
            canonical_digest(&value)?
        }
        Work::MarkerCopy { .. } => {
            let value: SignedMetadataMarkerCopyReceipt = serde_json::from_value(receipt)?;
            accept::accept_marker_copy(db, env, signed, &value, now).await?;
            canonical_digest(&value)?
        }
        _ => return Err(invalid("Invalid finite external work")),
    };
    dispatch_result(
        db,
        &r.enrollment_id,
        &format!("dispatch-{}", grant.attempt.attempt_id),
        "applied",
        &digest,
        now,
    )
    .await?;
    if matches!(grant.work, Work::MarkerCopy { .. }) {
        let key = canonical_digest(&("marker-first-verification", r, &grant.attempt.attempt_id))?;
        crate::cf_v2_commit_marker::record_initial_verification(db, &key, r, REASON).await?;
    }
    Ok(())
}
async fn resume_external(
    env: &Env,
    db: &D1Database,
    r: &ReservationRef,
    a: &AttemptRow,
) -> Result<()> {
    let op = format!("dispatch-{}", a.attempt_id);
    let Some(row) = outbox(db, &r.enrollment_id, &op).await? else {
        return Err(invalid("Missing durable external dispatch intent"));
    };
    let intent: ExternalIntent = serde_json::from_str(&row.intent_json)?;
    require(
        canonical_digest(&intent)? == row.request_sha256_hex
            && intent.capability.grant.attempt == a.grant(),
        "External dispatch intent changed",
    )?;
    // A durable accepted winner is authoritative even if the disposition
    // response was lost. For a live write resume only from a recorded
    // signed receipt; never repeat an uncertain physical side effect.
    if a.state == "verified" {
        if let Some(digest) = db
            .prepare(
                "SELECT evidence_sha256_hex FROM v2_shadow_attempt_winners WHERE attempt_id=?1",
            )
            .bind(&[value_string(&a.attempt_id)])?
            .first::<String>(Some("evidence_sha256_hex"))
            .await?
        {
            dispatch_result(
                db,
                &r.enrollment_id,
                &op,
                "applied",
                &digest,
                common::now(db).await?,
            )
            .await?;
        }
        return Ok(());
    }
    if a.state != "live" {
        return Ok(());
    }
    if let Some(receipt) =
        outbox(db, &r.enrollment_id, &format!("receipt-{}", a.attempt_id)).await?
    {
        let value: Value = serde_json::from_str(&receipt.intent_json)?;
        require(
            canonical_digest(&value)? == receipt.request_sha256_hex,
            "Stored signed receipt changed",
        )?;
        let signed = record_grant(env, db, r, &intent.capability).await?;
        accept_external(env, db, r, &intent, &signed, value).await?;
    }
    Ok(())
}
async fn accepted_seal_receipt(
    db: &D1Database,
    r: &ReservationRef,
    attempt_id: &str,
) -> Result<SignedCryptoSealReceipt> {
    let row = outbox(db, &r.enrollment_id, &format!("receipt-{attempt_id}"))
        .await?
        .ok_or_else(|| invalid("Missing durable accepted seal receipt"))?;
    Ok(serde_json::from_str(&row.intent_json)?)
}

#[expect(
    clippy::too_many_lines,
    reason = "exact physical attempt, grant, immutable worker request and receipt sequence"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "exact scoped physical operation and immutable source evidence"
)]
async fn dispatch_external(
    env: &Env,
    db: &D1Database,
    r: &ReservationRef,
    (ordinal, revision): (&str, u64),
    kind: &str,
    source: R2Winner,
    metadata: Option<(&str, SealInput)>,
    now: u64,
) -> Result<()> {
    let marker = ordinal == "marker";
    let seal = matches!(kind, "seal" | "marker_seal");
    let key_id = if !seal && !marker {
        Some(
            accepted_seal_receipt(db, r, &source.attempt_id)
                .await?
                .key_id,
        )
    } else {
        None
    };
    let ctx = grant_context(db, r, ordinal, key_id.as_deref()).await?;
    require(ctx.revision == revision, "Dispatch attempt set changed")?;
    if let Some(prior) = latest_attempt(db, r, ordinal, kind, ctx.revision).await?
        && prior.state != "dead"
    {
        return resume_external(env, db, r, &prior).await;
    }
    let id = next_attempt_id(db, r, ordinal, kind, ctx.revision).await?;
    let incarnation = format!("inc-{}", sha256_hex(&id));
    let deadline = now + WRITE_RUNTIME;
    let (bucket, key, bytes) = if seal {
        (
            phase1::Buckets::load(env)?.ciphertext,
            carrack_backup_pack::v2_dataset_ciphertext_attempt_key(
                None,
                &ctx.scope.physical_root_slug,
                &id,
                &incarnation,
            )
            .map_err(pack_err)?,
            ctx.plan.ciphertext_bytes,
        )
    } else {
        let name = if marker {
            format!(
                "{}gen-{}-{}-att-{}.committed.enc",
                ctx.google.object_prefix, r.generation_seq, ctx.scope.checkpoint_sha256_hex, id
            )
        } else {
            format!(
                "{}gen-{}-{}-att-{}.enc",
                ctx.google.object_prefix, r.generation_seq, ordinal, id
            )
        };
        (ctx.google.sink_id.clone(), name, 0)
    };
    let a = AttemptRow {
        attempt_id: id,
        attempt_set_revision: ctx.revision,
        bucket,
        physical_key: key,
        incarnation_id: incarnation,
        deadline_ms: deadline,
        late_write_ends_at_ms: deadline + 300_000,
        state: "live".into(),
    };
    let work = match (marker, seal, ctx.repair.clone()) {
        (false, true, Some(repair)) => Work::RepairSeal {
            source,
            target: a.target(),
            repair,
        },
        (false, false, Some(repair)) => Work::RepairSinkCopy {
            source,
            remote_object_name: a.physical_key.clone(),
            repair,
        },
        (false, true, None) => Work::Seal {
            source,
            target: a.target(),
        },
        (true, true, None) => Work::MarkerSeal {
            source,
            target: a.target(),
        },
        (false, false, None) => Work::SinkCopy {
            source,
            remote_object_name: a.physical_key.clone(),
        },
        (true, false, None) => Work::MarkerCopy {
            source,
            remote_object_name: a.physical_key.clone(),
        },
        (true, _, Some(_)) => return Err(invalid("Marker has no pack repair authority")),
    };
    let grant = Grant {
        scope: ctx.scope.clone(),
        attempt: a.grant(),
        plan: ctx.plan.clone(),
        key: ctx.key.clone(),
        google: ctx.google.clone(),
        work,
    };
    let intent = ExternalIntent {
        capability: GrantIntent {
            grant,
            issued_at_ms: now,
            expires_at_ms: deadline,
        },
        seal_metadata_task_id: metadata.as_ref().map(|m| m.0.to_owned()),
        seal_metadata_sha256_hex: metadata
            .as_ref()
            .map(|m| canonical_digest(&m.1))
            .transpose()?,
    };
    let attempt = attempt_statement(db, r, &ctx, &a, kind, bytes, now).await?;
    let op = format!("dispatch-{}", a.attempt_id);
    if !begin_dispatch(
        db,
        r,
        &op,
        if seal { "seal" } else { "sink_copy" },
        Some((ordinal, a.attempt_set_revision)),
        &intent,
        now,
        deadline,
        vec![attempt],
    )
    .await?
    {
        return resume_external(env, db, r, &a).await;
    }
    let signed = record_grant(env, db, r, &intent.capability).await?;
    let (path, body, field_name) = match (marker, seal) {
        (false, true) => {
            let (_, m) = metadata
                .ok_or_else(|| invalid("Exact accepted ordinal sealing metadata required"))?;
            (
                "/api/v1/crypto/seal-encrypt",
                json!({"grant":signed,"object_kind":"pack","frozen_manifest":m.frozen_manifest,
                "object_plan_entry":m.object_plan_entry,"frame_sha256s_hex":m.frame_sha256s_hex,"part_size_bytes":grants::CIPHER_PART_BYTES}),
                "seal_receipt",
            )
        }
        (true, true) => (
            "/api/v1/crypto/seal-marker",
            json!({"grant":signed}),
            "marker_seal_receipt",
        ),
        (false, false) => (
            "/api/v1/byte-mover/copy-and-verify",
            json!({"grant":signed}),
            "receipt",
        ),
        (true, false) => (
            "/api/v1/byte-mover/copy-marker",
            json!({"grant":signed}),
            "marker_copy_receipt",
        ),
    };
    let reply = worker_call(env, seal, path, &body, deadline).await?;
    let receipt = reply
        .get(field_name)
        .cloned()
        .ok_or_else(|| invalid("Missing finite signed Worker receipt"))?;
    // Exact signed metadata is durable BEFORE independent acceptance. A
    // lost D1 or Worker acknowledgement cannot create a second attempt.
    store_external_receipt(db, r, &a.attempt_id, &receipt, common::now(db).await?).await?;
    accept_external(env, db, r, &intent, &signed, receipt).await
}

/// Reconcile an uncertain response without implying physical absence.
/// The result and its reconciliation may commit separately; a crash
/// between them is itself replayable from the same authoritative digest.
async fn reconcile_dispatch(
    db: &D1Database,
    enrollment: &str,
    op: &str,
    prior: Option<&str>,
    outcome: &str,
    digest: &str,
    now: u64,
) -> Result<()> {
    if prior.is_none() && outcome == "applied" {
        return dispatch_result(db, enrollment, op, outcome, digest, now).await;
    }
    if prior.is_none() {
        dispatch_result(db, enrollment, op, "unknown", digest, now).await?;
    }
    require(
        prior.is_none_or(|p| p == "unknown"),
        "Changed reconciliation disposition",
    )?;
    let stmt = db
        .prepare(
            "INSERT INTO v2_shadow_dispatch_reconciliations
        SELECT ?1,?2,1,?3,?4,?5 WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_reconciliations
          WHERE enrollment_id=?1 AND operation_id=?2 AND dispatch_seq=1)",
        )
        .bind(&[
            value_string(enrollment),
            value_string(op),
            value_string(outcome),
            value_string(digest),
            value_u64(now)?,
        ])?;
    crate::d1_compat::run_changes(&stmt).await?;
    let exact=db.prepare("SELECT 1 AS exact FROM v2_shadow_dispatch_reconciliations
        WHERE enrollment_id=?1 AND operation_id=?2 AND dispatch_seq=1 AND outcome=?3 AND evidence_sha256_hex=?4")
        .bind(&[value_string(enrollment),value_string(op),value_string(outcome),value_string(digest)])?
        .first::<u64>(Some("exact")).await?.is_some();
    require(exact, "Changed dispatch reconciliation replay")
}

const RECONCILE_ATTEMPT_DISPATCHES_SQL: &str = "SELECT a.attempt_id,a.state,rec.evidence_sha256_hex,o.operation_id,
        o.kind,o.request_sha256_hex,g.binding_sha256_hex,x.outcome AS prior
    FROM v2_shadow_attempts a JOIN v2_shadow_attempt_reconciliations rec USING(attempt_id)
    JOIN v2_shadow_dispatch_outbox o ON o.reservation_id=a.reservation_id
      AND (o.operation_id='dispatch-'||a.attempt_id OR o.operation_id='receipt-'||a.attempt_id
           OR o.operation_id='issue-grant-'||a.attempt_id)
    LEFT JOIN v2_shadow_attempt_grants g ON g.attempt_id=a.attempt_id AND g.grant_revision=1
    LEFT JOIN v2_shadow_dispatch_results x ON x.enrollment_id=o.enrollment_id AND x.operation_id=o.operation_id AND x.dispatch_seq=1
    WHERE a.reservation_id=?1 AND (x.outcome IS NULL OR (x.outcome='unknown'
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_reconciliations y WHERE y.enrollment_id=o.enrollment_id
          AND y.operation_id=o.operation_id AND y.dispatch_seq=1)))
    ORDER BY a.attempt_id,o.operation_id LIMIT 8";

async fn reconcile_attempt_dispatches(db: &D1Database, r: &ReservationRef, now: u64) -> Result<()> {
    #[derive(Deserialize)]
    struct Row {
        attempt_id: String,
        state: String,
        evidence_sha256_hex: String,
        operation_id: String,
        kind: String,
        request_sha256_hex: String,
        binding_sha256_hex: Option<String>,
        prior: Option<String>,
    }
    let rows = db
        .prepare(RECONCILE_ATTEMPT_DISPATCHES_SQL)
        .bind(&[value_string(&r.reservation_id)])?
        .all()
        .await?
        .results::<Row>()?;
    for row in rows {
        let applied = match row.kind.as_str() {
            "grant" => row.binding_sha256_hex.as_deref(),
            "reconcile" => Some(row.request_sha256_hex.as_str()),
            _ if row.state == "verified" => Some(row.evidence_sha256_hex.as_str()),
            _ => None,
        };
        if let Some(digest) = applied {
            reconcile_dispatch(
                db,
                &r.enrollment_id,
                &row.operation_id,
                row.prior.as_deref(),
                "applied",
                digest,
                now,
            )
            .await?;
        } else if row.state == "dead" {
            let digest = canonical_digest(&(
                "dead-uncertain",
                &row.operation_id,
                &row.attempt_id,
                &row.evidence_sha256_hex,
            ))?;
            // Rejection is a terminal D1 acceptance fence, not proof of
            // nonapplication of the physical write. Occupancy stays charged.
            reconcile_dispatch(
                db,
                &r.enrollment_id,
                &row.operation_id,
                row.prior.as_deref(),
                "rejected",
                &digest,
                now,
            )
            .await?;
        }
    }
    Ok(())
}

struct PreparedLocal {
    report: SignedGenerationReport,
    doc: Value,
    task_id: String,
    executor_id: String,
}
async fn prepared_local(db: &D1Database, r: &ReservationRef) -> Result<PreparedLocal> {
    let task = latest_task(db, r, "sign_generation")
        .await?
        .ok_or_else(|| invalid("Missing Control-selected signed generation work"))?;
    let report: SignedGenerationReport = serde_json::from_value(
        task.accepted()?
            .ok_or_else(|| invalid("No accepted signed generation work"))?,
    )?;
    let mut doc = task.doc()?;
    if doc["action"] == "repair_sign_generation" {
        doc["data_task_id"] = json!(task.task_id);
    }
    Ok(PreparedLocal {
        report,
        doc,
        task_id: task.task_id,
        executor_id: task.selected_executor_id,
    })
}
fn local_document(
    e: &Enrollment,
    r: &ReservationRef,
    local: &PreparedLocal,
    action: &str,
    lane: &str,
    entry: &ObjectPlanEntry,
) -> Result<Value> {
    let mut doc = e.document(field(&local.doc, "activation_seq")?, action, lane);
    doc["reservation"] = serde_json::to_value(r)?;
    for key in [
        "scope",
        "compiled_policy",
        "policy_digest_hex",
        "source_bytes",
        "prepare_task_id",
        "data_task_id",
    ] {
        doc[key] = local.doc[key].clone();
    }
    doc["sign_task_id"] = json!(local.task_id);
    doc["entry"] = serde_json::to_value(entry)?;
    doc["authority"] = json!({"reservation":r,"archive_id":e.archive_id,"activation_seq":doc["activation_seq"],
        "policy_digest_hex":local.report.generation.dataset_policy_digest_hex,
        "source_pin_sha256_hex":local.report.window.source_pin_sha256_hex,
        "reserved_checkpoint_sha256":checkpoint_sha(&local.report.generation.signed_checkpoint_b64)?,
        "frozen_plan_digest_hex":local.report.generation.frozen_plan_digest_hex,
        "ed25519_verify_public_key_b64":local.report.generation.ed25519_verify_public_key_b64});
    Ok(doc)
}
fn checkpoint_sha(b64: &str) -> Result<String> {
    let bytes = carrack_backup_pack::recovery_v2::decode_canonical_base64(b64).map_err(pack_err)?;
    let signed: carrack_backup_pack::recovery_v2::SignedPreparedCheckpoint =
        carrack_backup_pack::recovery_v2::parse_canonical_json(&bytes).map_err(pack_err)?;
    signed.reserved_checkpoint_sha256().map_err(pack_err)
}
fn stage_geometry(env: &Env, size: u64) -> Result<Value> {
    const MIB: u64 = 1024 * 1024;
    let cap = env
        .var("CARRACK_V2_SHADOW_STAGE_CAP_BPS")
        .ok()
        .and_then(|v| v.to_string().parse::<u64>().ok())
        .unwrap_or(4 * MIB);
    require(
        ((36 * MIB).div_ceil(100)..=150 * MIB).contains(&cap) && size > 0,
        "Invalid pinned shadow stage rate",
    )?;
    let budget = cap * 90;
    if size <= budget {
        return Ok(json!({"part_size_bytes":null,"part_count":1,"max_class_a_ops":9}));
    }
    let part = [256, 192, 128, 96, 64, 48, 32]
        .into_iter()
        .map(|v| v * MIB)
        .find(|v| *v <= budget)
        .ok_or_else(|| invalid("No reviewed staging part geometry"))?;
    let count = size.div_ceil(part);
    require(count <= 64, "Shadow stage part count exceeded")?;
    Ok(
        json!({"part_size_bytes":part,"part_count":count,"max_class_a_ops":count+2+8*if budget>=2*part{2}else{1}}),
    )
}

fn revision_lane(base: &str, ordinal: &str, revision: u64) -> String {
    if revision == 1 {
        format!("{base}:{ordinal}")
    } else {
        format!("{base}:{ordinal}:{revision}")
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "exact selected stage, immutable side spec and atomic physical attempt birth"
)]
async fn schedule_stage(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    r: &ReservationRef,
    ctx: &GrantContext,
    entry: Option<&ObjectPlanEntry>,
    local: Option<&PreparedLocal>,
    marker: Option<&SignedCommitMarker>,
    now: u64,
) -> Result<()> {
    let is_marker = marker.is_some();
    let kind = if is_marker { "marker_stage" } else { "staging" };
    let ordinal = &ctx.plan.ordinal;
    if latest_attempt(db, r, ordinal, kind, ctx.revision)
        .await?
        .as_ref()
        .is_some_and(|a| a.state != "dead")
    {
        return Ok(());
    }
    let lane = revision_lane("stage", ordinal, ctx.revision);
    let id = next_attempt_id(db, r, ordinal, kind, ctx.revision).await?;
    let (mut doc, root, count, source, preferred) =
        if let (Some(local), Some(entry)) = (local, entry) {
            (
                local_document(
                    e,
                    r,
                    local,
                    if ctx.repair.is_some() {
                        "repair_stage"
                    } else {
                        "stage"
                    },
                    &lane,
                    entry,
                )?,
                local.report.window.source_pin_sha256_hex.clone(),
                local.report.window.members.len() as u64,
                field(&local.doc, "source_bytes")?,
                local.executor_id.as_str(),
            )
        } else {
            let mut doc = e.document(ctx.scope.activation_seq, "marker_stage", &lane);
            doc["marker"] = serde_json::to_value(marker)?;
            doc["reservation"] = serde_json::to_value(r)?;
            (
                doc,
                ctx.plan.plan_binding_digest_hex.clone(),
                1,
                ctx.plan.plaintext_bytes,
                "hawk",
            )
        };
    let bind = json!({"reservation":r,"archive_id":e.archive_id,"ordinal":ordinal,"attempt_set_revision":ctx.revision,
        "attempt_id":id,"plan_binding_digest_hex":ctx.plan.plan_binding_digest_hex});
    doc[if is_marker {
        "marker_binding"
    } else {
        "stage_binding"
    }] = bind;
    if let Some(repair) = &ctx.repair {
        doc["repair"] = serde_json::to_value(repair)?;
    }
    if !is_marker {
        doc["geometry"] = stage_geometry(env, ctx.plan.plaintext_bytes)?;
    }
    let select = TaskSelection {
        r,
        kind: if is_marker {
            Kind::Marker
        } else if ctx.repair.is_some() {
            Kind::RepairStage
        } else {
            Kind::Stage
        },
        predecessor: None,
        ordinal: (!is_marker).then(|| ordinal.clone()),
        plan_binding: ctx.plan.plan_binding_digest_hex.clone(),
        member_root: root,
        member_count: count,
        source_bytes: source,
        destination_limit: source.max(ctx.plan.plaintext_bytes),
        network_limit: source.max(ctx.plan.plaintext_bytes),
        ttl: 1_800_000,
        preferred: Some(preferred),
        domain: None,
    };
    let Some(plan) = task_plan(db, e, &select, doc, now).await? else {
        return Ok(());
    };
    let object_name = if is_marker {
        format!("{}.marker.json", ctx.plan.plaintext_sha256_hex)
    } else {
        format!("{}.carrpk", ctx.plan.plaintext_sha256_hex)
    };
    let key = carrack_backup_pack::v2_dataset_staging_attempt_key(
        None,
        &ctx.scope.physical_root_slug,
        &plan.executor.executor_id,
        plan.executor.generation,
        &id,
        &object_name,
    )
    .map_err(pack_err)?;
    let attempt = AttemptRow {
        attempt_id: id.clone(),
        attempt_set_revision: ctx.revision,
        bucket: phase1::Buckets::load(env)?.staging,
        physical_key: key,
        incarnation_id: format!("inc-{}", sha256_hex(&id)),
        deadline_ms: plan.deadline_ms,
        late_write_ends_at_ms: plan.deadline_ms + 300_000,
        state: "live".into(),
    };
    let statement =
        attempt_statement(db, r, ctx, &attempt, kind, ctx.plan.plaintext_bytes, now).await?;
    placement::persist(db, &plan, vec![statement]).await?;
    Ok(())
}

async fn sealing_metadata(
    db: &D1Database,
    e: &Enrollment,
    r: &ReservationRef,
    local: &PreparedLocal,
    entry: &ObjectPlanEntry,
    now: u64,
) -> Result<Option<(String, SealInput)>> {
    let lane = format!("stage:{}", entry.ordinal());
    if let Some(stage) = latest_task(db, r, &lane).await?
        && let Some(report) = stage.accepted()?
        && let Some(metadata) = report.get("seal_input")
    {
        let input: SealInput = serde_json::from_value(metadata.clone())?;
        if input.valid(entry)? {
            return Ok(Some((stage.task_id, input)));
        }
    }
    // An accepted stage winner can outlive its acknowledgement. Recover
    // only the local immutable seal metadata, never restage the winner.
    let lane = format!("seal-metadata:{}", entry.ordinal());
    if let Some(task) = latest_task(db, r, &lane).await?
        && let Some(report) = task.accepted()?
    {
        let input: SealInput = serde_json::from_value(report)?;
        require(input.valid(entry)?, "Accepted local seal metadata changed")?;
        return Ok(Some((task.task_id, input)));
    }
    let doc = local_document(e, r, local, "seal_metadata", &lane, entry)?;
    let source = field::<u64>(&local.doc, "source_bytes")?;
    let select = TaskSelection {
        r,
        kind: Kind::Prepare,
        predecessor: None,
        ordinal: Some(entry.ordinal().into()),
        plan_binding: entry.plan_binding_digest_hex().map_err(pack_err)?,
        member_root: local.report.window.source_pin_sha256_hex.clone(),
        member_count: local.report.window.members.len() as u64,
        source_bytes: source,
        destination_limit: source,
        network_limit: source,
        ttl: META_RUNTIME,
        preferred: Some(&local.executor_id),
        domain: None,
    };
    schedule(db, e, &select, doc, now).await?;
    Ok(None)
}

async fn repair_sealing_metadata(
    db: &D1Database,
    e: &Enrollment,
    slot: &AttemptSlotRef,
    local: &PreparedLocal,
    entry: &ObjectPlanEntry,
    now: u64,
) -> Result<Option<(String, SealInput)>> {
    let r = &slot.reservation;
    let stage_lane = revision_lane("stage", &slot.ordinal, slot.revision);
    let stage = latest_task(db, r, &stage_lane)
        .await?
        .ok_or_else(|| invalid("Missing selected repair stage"))?;
    if let Some(report) = stage.accepted()?
        && let Some(value) = report.get("seal_input")
    {
        let metadata: SealInput = serde_json::from_value(value.clone())?;
        require(
            metadata.valid(entry)?,
            "Accepted repair seal metadata changed",
        )?;
        return Ok(Some((stage.task_id, metadata)));
    }
    let lane = format!("repair-seal-metadata:{}:{}", slot.ordinal, slot.revision);
    if let Some(task) = latest_task(db, r, &lane).await?
        && let Some(report) = task.accepted()?
    {
        return Ok(Some((task.task_id, serde_json::from_value(report)?)));
    }
    let mut doc = local_document(e, r, local, "repair_seal_metadata", &lane, entry)?;
    doc["repair_slot"] = serde_json::to_value(slot)?;
    doc["reconstruct"] = json!(stage.doc()?["repair"]["kind"] == "reconstruction");
    let source = field(&doc, "source_bytes")?;
    let select = TaskSelection {
        r,
        kind: Kind::RepairPrepare,
        predecessor: None,
        ordinal: Some(slot.ordinal.clone()),
        plan_binding: entry.plan_binding_digest_hex().map_err(pack_err)?,
        member_root: local.report.window.source_pin_sha256_hex.clone(),
        member_count: local.report.window.members.len() as u64,
        source_bytes: source,
        destination_limit: source.max(4 << 30),
        network_limit: source.max(4 << 30),
        ttl: PREP_RUNTIME,
        preferred: Some(&stage.selected_executor_id),
        domain: None,
    };
    schedule(db, e, &select, doc, now).await?;
    Ok(None)
}

#[derive(Deserialize)]
struct SinkWinnerRow {
    revision: u64,
    attempt_id: String,
    source_cipher_attempt_id: String,
    receipt_sha256_hex: String,
    provider_file_id: String,
    head_revision_id: String,
    object_name: String,
    encoded_bytes: u64,
    cipher_sha256_hex: String,
    verification_mode: String,
    verified_at_ms: u64,
}
async fn sink_winner(
    db: &D1Database,
    r: &ReservationRef,
    ordinal: &str,
) -> Result<Option<SinkWinnerRow>> {
    db.prepare("SELECT revision,attempt_id,source_cipher_attempt_id,receipt_sha256_hex,provider_file_id,head_revision_id,object_name,encoded_bytes,cipher_sha256_hex,
        verification_mode,verified_at_ms FROM v2_shadow_current_sink_winners WHERE reservation_id=?1 AND ordinal=?2")
        .bind(&[value_string(&r.reservation_id),value_string(ordinal)])?.first(None).await
}
async fn committed_winners(
    db: &D1Database,
    r: &ReservationRef,
    doc: &Value,
) -> Result<Vec<generations::CommitWinner>> {
    let manifest: ReplicaManifest = field(doc, "manifest")?;
    let mut winners = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let winner = sink_winner(db, r, &entry.ordinal)
            .await?
            .ok_or_else(|| invalid("Selected copy winner no longer available"))?;
        let seal = accepted_seal_receipt(db, r, &winner.source_cipher_attempt_id).await?;
        winners.push(generations::CommitWinner {
            ordinal: entry.ordinal.clone(),
            attempt_set_revision: winner.revision,
            sink_attempt_id: winner.attempt_id,
            sink_receipt_sha256_hex: winner.receipt_sha256_hex,
            crypto_seal_receipt: seal,
        });
    }
    require(
        doc["winner_set_sha256_hex"] == canonical_digest(&winners)?,
        "Selected winner set changed",
    )?;
    Ok(winners)
}
#[expect(
    clippy::too_many_lines,
    reason = "exact current D/R evidence set and finite signed commit intent"
)]
async fn schedule_commit(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    r: &ReservationRef,
    local: &PreparedLocal,
    now: u64,
) -> Result<()> {
    if let Some(prior) = latest_task(db, r, "commit-sign").await? {
        if prior.active() {
            return Ok(());
        }
        if prior.accepted()?.is_some()
            && prior.doc()?["attestation"]["committed_at_ms"]
                .as_u64()
                .is_some_and(|at| now.saturating_sub(at) <= 60_000)
        {
            return apply_task_result(env, db, &prior.task_id, prior.attempt_count).await;
        }
    }
    let mut entries = Vec::new();
    let mut winners = Vec::new();
    for entry in &local.report.generation.object_plan {
        let w = sink_winner(db, r, entry.ordinal())
            .await?
            .ok_or_else(|| invalid("Incomplete current D/R copy evidence"))?;
        let seal = accepted_seal_receipt(db, r, &w.source_cipher_attempt_id).await?;
        entries.push(ReplicaManifestEntry {
            ordinal: entry.ordinal().into(),
            role: entry.role(),
            plaintext_sha256_hex: entry.plaintext_sha256_hex().into(),
            plaintext_bytes: entry.plaintext_bytes(),
            wire_version: entry.wire_version(),
            member_range_digest_hex: entry
                .member_range()
                .map(carrack_backup_pack::recovery_v2::MemberRange::sha256)
                .transpose()
                .map_err(pack_err)?,
            key_id: seal.key_id.clone(),
            provider_file_id: w.provider_file_id,
            head_revision_id: w.head_revision_id,
            remote_object_name: w.object_name,
            encoded_bytes: w.encoded_bytes,
            cipher_sha256_hex: w.cipher_sha256_hex,
            frame_manifest_digest_hex: entry.frame_manifest_digest_hex().into(),
            verification_mode: match w.verification_mode.as_str() {
                "full_readback" => ReplicaVerificationMode::FullReadback,
                "checksum_plus_envelope" => ReplicaVerificationMode::LookupEnvelope,
                _ => return Err(invalid("Unknown sink verification mode")),
            },
            verified_at_ms: w.verified_at_ms,
        });
        winners.push(generations::CommitWinner {
            ordinal: entry.ordinal().into(),
            attempt_set_revision: w.revision,
            sink_attempt_id: w.attempt_id,
            sink_receipt_sha256_hex: w.receipt_sha256_hex,
            crypto_seal_receipt: seal,
        });
    }
    let manifest = ReplicaManifest {
        schema: REPLICA_MANIFEST_SCHEMA.into(),
        entries,
    };
    manifest
        .verify_full_plan(&local.report.generation.object_plan)
        .map_err(pack_err)?;
    let root = manifest.replica_root_sha256().map_err(pack_err)?;
    let ctx = grant_context(
        db,
        r,
        local.report.generation.object_plan[0].ordinal(),
        Some(&winners[0].crypto_seal_receipt.key_id),
    )
    .await?;
    let counted = counted_replica_set_digest(&[(
        ctx.google.sink_id.clone(),
        ctx.google.account_id.clone(),
        ctx.google.endpoint_generation.clone(),
        root.clone(),
    )])
    .map_err(pack_err)?;
    let predecessor: HeadRef = field(&local.doc["binding"], "predecessor")?;
    let att = CommitAttestation {
        schema: COMMIT_ATTESTATION_SCHEMA.into(),
        archive_id: e.archive_id.clone(),
        generation_seq: r.generation_seq,
        predecessor_checkpoint_sha256: predecessor.checkpoint_sha256.clone(),
        reserved_checkpoint_sha256: ctx.scope.checkpoint_sha256_hex,
        replica_root_sha256: root,
        counted_replica_set_digest: counted,
        committed_at_ms: now,
    };
    let is_successor = ctx.generation_kind == "successor_repair";
    let repair = is_successor || winners.iter().any(|w| w.attempt_set_revision > 1);
    let mut doc = e.document(
        ctx.scope.activation_seq,
        if repair {
            "repair_sign_commit"
        } else {
            "sign_commit"
        },
        "commit-sign",
    );
    if repair {
        doc["winner_slots"] = json!(winners.iter().map(|w| json!({
            "ordinal":w.ordinal,"revision":w.attempt_set_revision,"attempt_id":w.sink_attempt_id
        })).collect::<Vec<_>>());
    }
    if is_successor {
        let target = successor_target(db, r).await?;
        doc["target"] = serde_json::to_value(target)?;
        doc["expected_head"] = serde_json::to_value(&predecessor)?;
        doc["historical_link"] =
            serde_json::to_value(generations::supersession_link_intent(env, db, r).await?)?;
    }
    doc["reservation"] = serde_json::to_value(r)?;
    doc["integrity_revision"] = json!(e.integrity_revision);
    doc["keyring_audit_id"] = json!(ctx.key.audit_id);
    doc["grant_revision"] = json!(ctx.google.credential_revision);
    doc["frozen_plan_digest_hex"] = json!(ctx.scope.frozen_plan_digest_hex);
    doc["manifest"] = serde_json::to_value(manifest)?;
    doc["winner_set_sha256_hex"] = json!(canonical_digest(&winners)?);
    // A fresh Control timestamp is frozen in the signing intent and the
    // result callback applies it immediately, before the 60s commit fence.
    let binding = canonical_digest(&att)?;
    doc["attestation"] = serde_json::to_value(att)?;
    doc["verifying_key_b64"] = json!(local.report.generation.ed25519_verify_public_key_b64);
    let select = TaskSelection {
        r,
        kind: if repair {
            Kind::RepairPrepare
        } else {
            Kind::Sign
        },
        predecessor: None,
        ordinal: None,
        plan_binding: binding,
        member_root: local.report.window.source_pin_sha256_hex.clone(),
        member_count: local.report.window.members.len() as u64,
        source_bytes: 0,
        destination_limit: 0,
        network_limit: 0,
        ttl: 55_000,
        preferred: Some(&local.executor_id),
        domain: None,
    };
    schedule(db, e, &select, doc, now).await
}

/// Close an unavailable source even before a reservation exists. This
/// statement runs in the same atomic batch as the genuine failed lease
/// and its compact result event. It can also replay from durable evidence
/// after an interrupted deployment. No late/fenced callback can qualify.
pub(crate) const PRE_RESERVATION_SOURCE_HOLD_SQL: &str = "INSERT INTO v2_shadow_holds
    (hold_id,enrollment_id,kind,scope_digest_hex,opened_at_ms,actor,audit_reason)
    SELECT 'shadow-pre-source-'||wr.result_digest_hex,s.enrollment_id,'source',
      s.member_root_sha256_hex,ev.event_at_ms,'control','Exact selected pre-reservation source unavailable; verified recovery required'
    FROM v2_shadow_task_specs s JOIN tasks t USING(task_id)
    JOIN task_events ev USING(task_id)
    JOIN task_attempts a ON a.task_id=ev.task_id AND a.attempt=ev.attempt
    JOIN v2_shadow_work_results wr ON wr.task_id=ev.task_id AND wr.attempt=ev.attempt
    JOIN v2_shadow_task_lease_bindings b ON b.task_id=a.task_id AND b.attempt=a.attempt
    WHERE s.reservation_id IS NULL AND s.proposed_reservation_id IS NOT NULL
      AND s.kind IN ('prepare','sign','repair_prepare') AND json_extract(s.side_spec_json,'$.action') IN ('prepare','sign_generation','repair_sign_generation')
      AND t.state='failed' AND t.attempt_count=a.attempt
      AND a.executor_id=s.selected_executor_id AND a.executor_generation=s.selected_executor_generation
      AND b.reservation_id IS NULL AND b.proposed_reservation_id=s.proposed_reservation_id
      AND b.side_spec_sha256_hex=s.side_spec_sha256_hex AND b.lease_token_hash_hex=a.lease_token_hash_hex
      AND a.outcome='failed' AND a.finished_at_ms=ev.event_at_ms
      AND ev.event_kind='shadow_work_failure' AND json_extract(ev.body_json,'$.code')='missing_source'
      AND wr.disposition='reconciliation_only' AND wr.result_digest_hex=json_extract(ev.body_json,'$.result_digest_hex')
      AND (?1 IS NULL OR s.task_id=?1) AND (?2 IS NULL OR a.attempt=?2) AND (?3 IS NULL OR s.enrollment_id=?3)
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_holds h WHERE h.hold_id='shadow-pre-source-'||wr.result_digest_hex)
    ORDER BY ev.event_at_ms,s.task_id LIMIT ?4";

async fn reconcile_pre_reservation_sources(db: &D1Database, enrollment_id: &str) -> Result<()> {
    use worker::wasm_bindgen::JsValue;
    let stmt = db.prepare(PRE_RESERVATION_SOURCE_HOLD_SQL).bind(&[
        JsValue::NULL,
        JsValue::NULL,
        value_string(enrollment_id),
        value_u64(4)?,
    ])?;
    crate::d1_compat::run_changes(&stmt).await?;
    Ok(())
}

async fn fence_missing_source(db: &D1Database, r: &ReservationRef) -> Result<()> {
    let row = db.prepare("SELECT g.reserved_checkpoint_sha256 FROM v2_shadow_generations g
        WHERE g.reservation_id=?1 AND g.state='reserved' AND g.kind IN ('ordinary','successor_repair')
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents f WHERE f.reservation_id=g.reservation_id)
          AND (EXISTS(SELECT 1 FROM v2_shadow_windows w WHERE w.reservation_id=g.reservation_id
                AND w.retained_until_ms<=CAST(unixepoch('subsec')*1000 AS INTEGER)
                AND (g.kind='successor_repair' OR EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots s
                  JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
                  JOIN v2_shadow_open_precommit_losses loss USING(reservation_id,ordinal,incident_id)
                  WHERE s.reservation_id=w.reservation_id AND a.kind='reconstruction')))
            OR EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN task_events e USING(task_id)
            JOIN task_attempts a USING(task_id,attempt) JOIN v2_shadow_work_results wr USING(task_id,attempt)
            WHERE s.reservation_id=g.reservation_id AND s.kind IN ('prepare','stage','repair_prepare','repair_stage')
              AND e.event_kind='shadow_work_failure' AND json_extract(e.body_json,'$.code')='missing_source'
              AND wr.disposition='reconciliation_only' AND wr.result_digest_hex=json_extract(e.body_json,'$.result_digest_hex')
              AND a.outcome='failed' AND a.finished_at_ms=e.event_at_ms))")
        .bind(&[value_string(&r.reservation_id)])?.first::<String>(Some("reserved_checkpoint_sha256")).await?;
    if let Some(checkpoint) = row {
        fence_source_pin(db, r, checkpoint).await?;
    }
    Ok(())
}

async fn fence_source_pin(db: &D1Database, r: &ReservationRef, checkpoint: String) -> Result<()> {
    let req = generations::AbandonRequest {
        reservation: r.clone(),
        expected_checkpoint_sha256_hex: checkpoint,
        reason: AbandonReason::MissingSource,
        audit_reason: "Exact assigned source pin unavailable; retain source hold".into(),
    };
    let op = canonical_digest(&("shadow-missing-source", &req))?;
    if successor_target_optional(db, r).await?.is_some() {
        generations::fence_successor_abandonment(db, &op, &req).await?;
    } else {
        generations::fence_abandonment(db, &op, &req).await?;
    }
    Ok(())
}

async fn advance_reserved(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    r: &ReservationRef,
    now: u64,
) -> Result<()> {
    fence_missing_source(db, r).await?;
    // Never perform a new write while an ordinary reservation is fenced.
    if db
        .prepare("SELECT 1 AS ok FROM v2_shadow_live_reservations WHERE reservation_id=?1")
        .bind(&[value_string(&r.reservation_id)])?
        .first::<u64>(Some("ok"))
        .await?
        .is_none()
    {
        return Ok(());
    }
    let local = prepared_local(db, r).await?;
    for entry in &local.report.generation.object_plan {
        let ordinal = entry.ordinal();
        if sink_winner(db, r, ordinal).await?.is_some() {
            continue;
        }
        if let Some(sealed) = r2_winner(db, r, ordinal, "seal", 1).await? {
            return dispatch_external(env, db, r, (ordinal, 1), "sink_copy", sealed, None, now)
                .await;
        }
        if let Some(stage) = r2_winner(db, r, ordinal, "staging", 1).await? {
            if let Some((task, input)) = sealing_metadata(db, e, r, &local, entry, now).await? {
                return dispatch_external(
                    env,
                    db,
                    r,
                    (ordinal, 1),
                    "seal",
                    stage,
                    Some((&task, input)),
                    now,
                )
                .await;
            }
            return Ok(());
        }
        let live = generations::live_ordinal(db, r, ordinal, 1)
            .await?
            .ok_or_else(|| invalid("Exact live stage slot unavailable"))?;
        require(
            live.entry == *entry,
            "Signed local result disagrees with current frozen ordinal",
        )?;
        let ctx = grant_context(db, r, ordinal, None).await?;
        return schedule_stage(env, db, e, r, &ctx, Some(entry), Some(&local), None, now).await;
    }
    schedule_commit(env, db, e, r, &local, now).await
}

async fn advance_marker(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    r: &ReservationRef,
    now: u64,
) -> Result<()> {
    let planned = db
        .prepare("SELECT marker_sha256_hex FROM v2_shadow_marker_plans WHERE reservation_id=?1")
        .bind(&[value_string(&r.reservation_id)])?
        .first::<String>(Some("marker_sha256_hex"))
        .await?
        .is_some();
    if !planned {
        if let Some(prior) = latest_task(db, r, "marker-sign").await?
            && prior.accepted()?.is_some()
        {
            return apply_task_result(env, db, &prior.task_id, prior.attempt_count).await;
        }
        let key=db.prepare("SELECT x.key_id FROM v2_shadow_fresh_keyring k JOIN v2_shadow_enrollments e USING(enrollment_id)
            JOIN crypto_attested_archive_keys x ON x.archive_id=e.archive_id AND x.issuer_pubkey_hex=k.issuer_pubkey_hex
            WHERE e.enrollment_id=?1 AND x.status='active' AND x.key_id IN(SELECT value FROM json_each(k.key_ids_json))
            ORDER BY x.key_id LIMIT 1").bind(&[value_string(&e.enrollment_id)])?
            .first::<String>(Some("key_id")).await?.ok_or_else(||invalid("Missing active escrowed marker key"))?;
        let marker = crate::cf_v2_commit_marker::marker_sign_intent(db, r, &key).await?;
        let mut doc = e.document(
            marker.authority.activation_seq,
            "marker_sign",
            "marker-sign",
        );
        doc["reservation"] = serde_json::to_value(r)?;
        doc["marker"] = serde_json::to_value(&marker)?;
        let binding = canonical_digest(&marker)?;
        let select = TaskSelection {
            r,
            kind: Kind::Marker,
            predecessor: None,
            ordinal: None,
            plan_binding: binding.clone(),
            member_root: binding,
            member_count: 1,
            source_bytes: 0,
            destination_limit: 2 * 1024 * 1024,
            network_limit: 2 * 1024 * 1024,
            ttl: META_RUNTIME,
            preferred: Some("hawk"),
            domain: None,
        };
        return schedule(db, e, &select, doc, now).await;
    }
    crate::cf_data_plane_gc_reconciler::drain_expired_shadow_attempts(db, &r.reservation_id, now)
        .await?;
    reconcile_attempt_dispatches(db, r, now).await?;
    if let Some(seal) = r2_winner(db, r, "marker", "marker_seal", 1).await? {
        return dispatch_external(env, db, r, ("marker", 1), "marker_copy", seal, None, now).await;
    }
    if let Some(stage) = r2_winner(db, r, "marker", "marker_stage", 1).await? {
        return dispatch_external(env, db, r, ("marker", 1), "marker_seal", stage, None, now).await;
    }
    let (marker, plan) = crate::cf_v2_commit_marker::frozen_marker(db, r).await?;
    let ctx = grant_context(db, r, "marker", Some(&marker.marker.marker_key_id)).await?;
    require(plan == ctx.plan, "Frozen marker plan changed")?;
    schedule_stage(env, db, e, r, &ctx, None, None, Some(&marker), now).await
}

async fn anchor_history(
    db: &D1Database,
    r: &ReservationRef,
) -> Result<(RecoveryHistory, String, u64)> {
    let a = if let Some(ordinary) = generations::committed_authority(db, r).await? {
        ordinary
    } else {
        generations::committed_successor_authority(db, r)
            .await?
            .ok_or_else(|| invalid("Missing committed anchor authority"))?
            .generation
    };
    let authority: carrack_backup_pack::recovery_v2::shadow::CommittedAuthority =
        carrack_backup_pack::recovery_v2::parse_canonical_json(&common::canonical(&a)?)
            .map_err(pack_err)?;
    let history = crate::cf_v2_commit_marker::recovery_history(db, &authority).await?;
    Ok((
        history,
        authority.verifying_key_b64,
        authority.activation_seq,
    ))
}

async fn anchor_sign_retry_ready(db: &D1Database, r: &ReservationRef, now: u64) -> Result<bool> {
    if r.generation_seq == 0 {
        return Ok(true);
    }
    let revision=db.prepare("SELECT COALESCE(MAX(anchor_revision),0)+1 AS revision FROM v2_shadow_head_anchors WHERE enrollment_id=?1")
        .bind(&[value_string(&r.enrollment_id)])?.first::<u64>(Some("revision")).await?
        .ok_or_else(||invalid("Missing next anchor revision"))?;
    let lane = format!("anchor-sign:{revision}");
    // A previous selected signing task proves this exact next revision
    // was already requested. Do not let the owner refresh temporary
    // unsigned intents indefinitely while its retry lane is held.
    let Some(prior) = latest_task(db, r, &lane).await? else {
        return Ok(true);
    };
    if prior.active() {
        return Ok(false);
    }
    if prior.accepted()?.is_some() {
        return Ok(true);
    }
    let scope = lane_scope(r, &lane)?;
    Ok(retry_ready(db, r, &lane, &scope, false, now).await?
        && prior.lease_horizon_ms <= now
        && prior.unfinished_attempts == 0)
}

#[allow(
    clippy::too_many_lines,
    reason = "closed marker and dual-custody anchor progression"
)]
async fn advance_head(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    head: &HeadRef,
    now: u64,
) -> Result<bool> {
    use crate::cf_v2_commit_marker::AnchorWork;
    let r = ReservationRef {
        enrollment_id: e.enrollment_id.clone(),
        reservation_id: head.reservation_id.clone().unwrap_or_default(),
        generation_seq: head.generation_seq,
    };
    if !anchor_sign_retry_ready(db, &r, now).await? {
        return Ok(false);
    }
    let work = crate::cf_v2_commit_marker::next_anchor_work(db, &e.enrollment_id).await?;
    match work {
        AnchorWork::NoCommittedHead | AnchorWork::Fresh(_) => Ok(true),
        AnchorWork::MarkerPending(r) => {
            advance_marker(env, db, e, &r, now).await?;
            Ok(false)
        }
        AnchorWork::VerifyMarker(r) => {
            // Initial verification may replay after a lost acknowledgement.
            // If its freshness interval passed, the full scrub lane refreshes
            // exactly the pinned remote revision instead.
            let copy = db
                .prepare(
                    "SELECT copy_attempt_id FROM v2_shadow_marker_evidence WHERE reservation_id=?1",
                )
                .bind(&[value_string(&r.reservation_id)])?
                .first::<String>(Some("copy_attempt_id"))
                .await?;
            if let Some(copy) = copy {
                let key = canonical_digest(&("marker-first-verification", &r, &copy))?;
                let _ =
                    crate::cf_v2_commit_marker::record_initial_verification(db, &key, &r, REASON)
                        .await;
            }
            Ok(false)
        }
        AnchorWork::Sign(intent) => {
            let lane = format!("anchor-sign:{}", intent.anchor.anchor_revision);
            if let Some(prior) = latest_task(db, &r, &lane).await?
                && prior.doc()?["intent"]["operation_id"] == intent.operation_id
                && prior.accepted()?.is_some()
            {
                apply_task_result(env, db, &prior.task_id, prior.attempt_count).await?;
                return Ok(false);
            }
            let (history, pubkey, activation) = anchor_history(db, &r).await?;
            let mut doc = e.document(activation, "anchor_sign", &lane);
            doc["reservation"] = serde_json::to_value(&r)?;
            doc["intent"] = serde_json::to_value(&intent)?;
            doc["history"] = serde_json::to_value(history)?;
            doc["verifying_key_b64"] = json!(pubkey);
            let select = TaskSelection {
                r: &r,
                kind: Kind::Anchor,
                predecessor: None,
                ordinal: None,
                plan_binding: intent.intent_sha256_hex.clone(),
                member_root: intent.anchor.retained_metadata_sha256_hex.clone(),
                member_count: 1,
                source_bytes: 0,
                destination_limit: 2 * 1024 * 1024,
                network_limit: 2 * 1024 * 1024,
                ttl: intent.deadline_ms.saturating_sub(now).min(META_RUNTIME),
                preferred: Some("hawk"),
                domain: None,
            };
            if select.ttl > 0 {
                schedule(db, e, &select, doc, now).await?;
            }
            Ok(false)
        }
        AnchorWork::Export { anchor, missing } => {
            for pin in missing {
                let lane = format!(
                    "anchor-export:{}:{}",
                    anchor.anchor.anchor_revision, pin.domain
                );
                if let Some(prior) = latest_task(db, &r, &lane).await? {
                    if prior.active() {
                        continue;
                    }
                    if prior.accepted()?.is_some()
                        && apply_task_result(env, db, &prior.task_id, prior.attempt_count)
                            .await
                            .is_ok()
                    {
                        continue;
                    }
                }
                let mut doc = e.document(anchor.anchor.activation_seq, "anchor_export", &lane);
                doc["reservation"] = serde_json::to_value(&r)?;
                doc["anchor"] = serde_json::to_value(&anchor)?;
                doc["custody"] = serde_json::to_value(&pin)?;
                let binding = anchor.digest().map_err(pack_err)?;
                let select = TaskSelection {
                    r: &r,
                    kind: Kind::Anchor,
                    predecessor: None,
                    ordinal: None,
                    plan_binding: binding,
                    member_root: anchor.anchor.retained_metadata_sha256_hex.clone(),
                    member_count: 1,
                    source_bytes: 0,
                    destination_limit: 512 * 1024 * 1024,
                    network_limit: 512 * 1024 * 1024,
                    ttl: ANCHOR_EXPORT_RUNTIME,
                    preferred: None,
                    domain: Some(&pin.domain),
                };
                schedule(db, e, &select, doc, now).await?;
            }
            Ok(false)
        }
    }
}

async fn scoped_batches(
    db: &D1Database,
    enrollment: &str,
) -> Result<Vec<crate::cf_v2_phase1_retirement::shadow_batch::Batch>> {
    use crate::cf_v2_phase1_retirement::shadow_batch::Batch;
    #[derive(Deserialize)]
    struct Row {
        batch_id: String,
        enrollment_id: String,
        anchor_revision: u64,
        anchor_sha256_hex: String,
        head_reservation_id: String,
        head_generation_seq: u64,
        target_set_sha256_hex: String,
        captured_at_ms: u64,
        reason: crate::cf_v2_phase1_retirement::shadow_batch::Reason,
        target_count: u64,
    }
    let rows=db.prepare("SELECT b.batch_id,b.enrollment_id,b.anchor_revision,a.anchor_sha256_hex,a.reservation_id AS head_reservation_id,
        a.generation_seq AS head_generation_seq,b.target_set_sha256_hex,b.captured_at_ms,b.reason,b.target_count
        FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals z USING(batch_id)
        JOIN v2_shadow_anchored_heads a USING(enrollment_id,anchor_revision)
        WHERE b.enrollment_id=?1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=b.batch_id)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_targets t JOIN v2_shadow_loss_incidents i
          ON i.affected_reservation_id=t.reservation_id AND i.affected_proof_id=t.proof_id
          WHERE t.batch_id=b.batch_id AND i.kind='committed_loss' AND i.confirmed_at_ms>b.captured_at_ms)
        ORDER BY b.captured_at_ms,b.batch_id LIMIT 2")
        .bind(&[value_string(enrollment)])?.all().await?.results::<Row>()?;
    let mut batches = Vec::new();
    for row in rows {
        let targets=db.prepare("SELECT reservation_id,proof_id FROM v2_shadow_drill_targets WHERE batch_id=?1 ORDER BY reservation_id LIMIT 3")
            .bind(&[value_string(&row.batch_id)])?.all().await?.results::<crate::cf_v2_phase1_drill::shadow::DrillTarget>()?;
        require(
            targets.len() as u64 == row.target_count
                && crate::cf_v2_phase1_drill::shadow::target_set_digest(&targets)?
                    == row.target_set_sha256_hex,
            "Changed sealed drill target set",
        )?;
        batches.push(Batch {
            batch_id: row.batch_id,
            enrollment_id: row.enrollment_id,
            anchor_revision: row.anchor_revision,
            anchor_sha256_hex: row.anchor_sha256_hex,
            head_reservation_id: row.head_reservation_id,
            head_generation_seq: row.head_generation_seq,
            target_set_sha256_hex: row.target_set_sha256_hex,
            captured_at_ms: row.captured_at_ms,
            reason: row.reason,
            targets,
        });
    }
    Ok(batches)
}
async fn drill_mode_done(
    db: &D1Database,
    batch_id: &str,
    mode: &str,
    domain: &str,
    now: u64,
) -> Result<bool> {
    Ok(db.prepare("SELECT 1 AS ok WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_drill_targets t
        WHERE t.batch_id=?1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i
          WHERE i.affected_reservation_id=t.reservation_id AND i.affected_proof_id=t.proof_id AND i.kind='committed_loss')
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_mode_evidence v
            WHERE v.batch_id=t.batch_id AND v.reservation_id=t.reservation_id AND v.proof_id=t.proof_id
            AND v.mode=?2 AND v.custody_domain=?3 AND v.disposition='qualified' AND v.expires_at_ms>?4))")
        .bind(&[value_string(batch_id),value_string(mode),value_string(domain),value_u64(now)?])?
        .first::<u64>(Some("ok")).await?.is_some())
}

#[expect(
    clippy::too_many_lines,
    reason = "sealed exact target and incident snapshot with independent custody modes"
)]
async fn advance_drills(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    now: u64,
    allow_executor: bool,
) -> Result<()> {
    use crate::cf_v2_phase1_retirement::shadow_batch;
    let old=db.prepare("SELECT b.batch_id FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals s USING(batch_id)
        WHERE b.enrollment_id=?1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=b.batch_id)
        ORDER BY b.captured_at_ms LIMIT 4").bind(&[value_string(&e.enrollment_id)])?.all().await?.results::<Value>()?;
    for row in old {
        log_lane(
            "drill batch completion",
            shadow_batch::complete(db, &field::<String>(&row, "batch_id")?, now).await,
        );
    }
    let Some(batch) = scoped_batches(db, &e.enrollment_id)
        .await?
        .into_iter()
        .next()
    else {
        return Ok(());
    };
    let r = ReservationRef {
        enrollment_id: e.enrollment_id.clone(),
        reservation_id: batch.head_reservation_id.clone(),
        generation_seq: batch.head_generation_seq,
    };
    let activation = db
        .prepare("SELECT activation_seq FROM v2_shadow_generations WHERE reservation_id=?1")
        .bind(&[value_string(&r.reservation_id)])?
        .first::<u64>(Some("activation_seq"))
        .await?
        .ok_or_else(|| invalid("Missing drill anchor activation"))?;
    let sealed_at = db
        .prepare("SELECT sealed_at_ms FROM v2_shadow_drill_batch_seals WHERE batch_id=?1")
        .bind(&[value_string(&batch.batch_id)])?
        .first::<u64>(Some("sealed_at_ms"))
        .await?
        .ok_or_else(|| invalid("Missing sealed drill snapshot"))?;
    let exclusions=db.prepare("SELECT i.affected_reservation_id AS reservation_id,i.affected_proof_id AS proof_id,i.incident_id,
        i.confirmed_at_ms,res.resolved_at_ms,i.evidence_sha256_hex
        FROM v2_shadow_loss_incidents i JOIN v2_shadow_generations g ON g.reservation_id=i.affected_reservation_id
        LEFT JOIN v2_shadow_incident_resolutions res USING(incident_id)
        WHERE i.enrollment_id=?1 AND i.kind='committed_loss' AND g.generation_seq<=?2
          AND i.confirmed_at_ms<=?3 AND (res.resolved_at_ms IS NULL OR res.resolved_at_ms>?3)
        ORDER BY i.affected_reservation_id LIMIT 4097")
        .bind(&[value_string(&e.enrollment_id),value_u64(r.generation_seq)?,value_u64(batch.captured_at_ms)?])?.all().await?.results::<Value>()?;
    let snapshot = json!({"enrollment_id":e.enrollment_id,"batch_id":batch.batch_id,
        "anchor":{"revision":batch.anchor_revision,"sha256_hex":batch.anchor_sha256_hex},
        "captured_at_ms":batch.captured_at_ms,"sealed_at_ms":sealed_at,"targets":batch.targets,
        "target_set_sha256_hex":batch.target_set_sha256_hex,"exclusions":exclusions,
        "api_custody_domain":e.custody_domain_a,"local_custody_domain":e.custody_domain_b});
    for (mode, pin) in ["api_clean_restore", "local_dir_restore"]
        .into_iter()
        .zip(e.pins())
    {
        // A mode qualifies only exact healthy targets, not merely an
        // aggregate signed report or a failed restore.
        if drill_mode_done(db, &batch.batch_id, mode, &pin.domain, now).await? {
            continue;
        }
        let lane = format!("drill:{}:{mode}", batch.batch_id);
        let prior = latest_task(db, &r, &lane).await?;
        if let Some(prior) = &prior {
            if prior.active() {
                continue;
            }
            if prior.accepted()?.is_some() {
                log_lane(
                    "accepted drill evidence",
                    apply_task_result(env, db, &prior.task_id, prior.attempt_count).await,
                );
                // A lost domain acknowledgement can become qualified on
                // replay. Recheck before counting a failed lane or retrying.
                if drill_mode_done(db, &batch.batch_id, mode, &pin.domain, now).await? {
                    continue;
                }
            }
        }
        if !allow_executor {
            continue;
        }
        let receipt_id = format!(
            "drill-{}",
            canonical_digest(&(&batch.batch_id, mode, prior.as_ref().map(|t| &t.task_id)))?
        );
        let assignment = json!({"schema":"carrack-v2-shadow-drill-assignment/v1","batch":snapshot,"mode":mode,"receipt_id":receipt_id});
        let mut doc = e.document(activation, "drill", &lane);
        doc["reservation"] = serde_json::to_value(&r)?;
        doc["assignment"] = assignment;
        doc["custody"] = serde_json::to_value(&pin)?;
        let binding = canonical_digest(&doc["assignment"])?;
        let select = TaskSelection {
            r: &r,
            kind: Kind::Drill,
            predecessor: None,
            ordinal: None,
            plan_binding: binding,
            member_root: batch.target_set_sha256_hex.clone(),
            member_count: batch.targets.len() as u64,
            source_bytes: 0,
            destination_limit: 64 * 1024 * 1024 * 1024,
            network_limit: 64 * 1024 * 1024 * 1024,
            ttl: DRILL_RUNTIME,
            preferred: None,
            domain: Some(&pin.domain),
        };
        schedule(db, e, &select, doc, now).await?;
    }
    Ok(())
}

const PENDING_SCRUB_DISPATCHES_SQL: &str = "SELECT o.enrollment_id,o.operation_id,o.deadline_ms,
    o.request_sha256_hex,x.outcome AS prior,r.outcome,r.receipt_sha256_hex,
    e.expires_at_ms
    FROM v2_shadow_dispatch_outbox o
    LEFT JOIN v2_shadow_dispatch_results x ON x.enrollment_id=o.enrollment_id AND x.operation_id=o.operation_id AND x.dispatch_seq=1
    LEFT JOIN v2_shadow_scrub_executions e ON e.scrub_id=o.operation_id
    LEFT JOIN v2_shadow_scrub_results r USING(scrub_id)
    WHERE o.kind='scrub' AND (x.outcome IS NULL OR (x.outcome='unknown' AND NOT EXISTS(
        SELECT 1 FROM v2_shadow_dispatch_reconciliations y WHERE y.enrollment_id=o.enrollment_id
         AND y.operation_id=o.operation_id AND y.dispatch_seq=1)))
      AND (r.scrub_id IS NOT NULL OR o.deadline_ms<=?1)
    ORDER BY o.deadline_ms,o.enrollment_id,o.operation_id LIMIT 16";

async fn reconcile_scrub_dispatches(db: &D1Database, now: u64) -> Result<()> {
    #[derive(Deserialize)]
    struct Row {
        enrollment_id: String,
        operation_id: String,
        deadline_ms: u64,
        request_sha256_hex: String,
        prior: Option<String>,
        outcome: Option<String>,
        receipt_sha256_hex: Option<String>,
        expires_at_ms: Option<u64>,
    }
    // Issuance digest bookkeeping can itself lose an acknowledgement.
    // Resolve only from the exact independently durable execution ledger.
    let issued=db.prepare("SELECT o.enrollment_id,o.operation_id,e.grant_sha256_hex
      FROM v2_shadow_dispatch_outbox o JOIN v2_shadow_scrub_executions e ON o.operation_id='scrub-grant-'||e.scrub_id
      WHERE o.kind='reconcile' AND json_extract(o.intent_json,'$.grant_sha256_hex')=e.grant_sha256_hex
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_results x WHERE x.enrollment_id=o.enrollment_id AND x.operation_id=o.operation_id)
      ORDER BY o.deadline_ms,o.operation_id LIMIT 16").all().await?.results::<Value>()?;
    for ledger in issued {
        dispatch_result(
            db,
            &field::<String>(&ledger, "enrollment_id")?,
            &field::<String>(&ledger, "operation_id")?,
            "applied",
            &field::<String>(&ledger, "grant_sha256_hex")?,
            now,
        )
        .await?;
    }
    for row in db
        .prepare(PENDING_SCRUB_DISPATCHES_SQL)
        .bind(&[value_u64(now)?])?
        .all()
        .await?
        .results::<Row>()?
    {
        let (outcome, digest) = if let Some(receipt) = &row.receipt_sha256_hex {
            // An expired read is inconclusive, never proof of absence.
            (
                if row.outcome.as_deref() == Some("inconclusive") {
                    "rejected"
                } else {
                    "applied"
                },
                receipt.clone(),
            )
        } else if row.expires_at_ms.is_none() && row.deadline_ms <= now {
            (
                "reconciled_not_applied",
                canonical_digest(&(
                    "scrub-not-issued",
                    &row.operation_id,
                    &row.request_sha256_hex,
                ))?,
            )
        } else {
            continue;
        };
        reconcile_dispatch(
            db,
            &row.enrollment_id,
            &row.operation_id,
            row.prior.as_deref(),
            outcome,
            &digest,
            now,
        )
        .await?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct ScrubPrior {
    operation_id: String,
    resolved: u64,
    created_at_ms: u64,
}
async fn last_scrub_dispatch(
    db: &D1Database,
    reservation: &str,
    ordinal: &str,
) -> Result<Option<ScrubPrior>> {
    db.prepare("SELECT o.operation_id,o.created_at_ms,
           (x.outcome IS NOT NULL AND (x.outcome!='unknown' OR y.outcome IS NOT NULL)) AS resolved
        FROM v2_shadow_dispatch_outbox o
        LEFT JOIN v2_shadow_dispatch_results x ON x.enrollment_id=o.enrollment_id AND x.operation_id=o.operation_id AND x.dispatch_seq=1
        LEFT JOIN v2_shadow_dispatch_reconciliations y ON y.enrollment_id=o.enrollment_id AND y.operation_id=o.operation_id AND y.dispatch_seq=1
        WHERE o.reservation_id=?1 AND o.ordinal=?2 AND o.kind='scrub'
        ORDER BY o.created_at_ms DESC,o.operation_id DESC LIMIT 1")
        .bind(&[value_string(reservation),value_string(ordinal)])?.first::<ScrubPrior>(None).await
}

const SCRUB_ATTEMPT_SET_REVISION_SQL: &str = "SELECT w.revision FROM v2_shadow_current_sink_winners w
    JOIN v2_shadow_scrub_schedule s USING(reservation_id,ordinal)
    WHERE w.reservation_id=?1 AND w.ordinal=?2 AND s.revision=?3 AND s.copy_attempt_id=w.attempt_id";

#[expect(
    clippy::too_many_lines,
    reason = "one finite scrub intent, grant and independent receipt sequence"
)]
async fn dispatch_scrub(
    env: &Env,
    db: &D1Database,
    due: &crate::cf_v2_phase1_scrub::shadow::DueScrub,
    now: u64,
) -> Result<bool> {
    use crate::cf_v2_phase1_scrub::shadow as scrub;
    let r = ReservationRef {
        enrollment_id: due.enrollment_id.clone(),
        reservation_id: due.reservation_id.clone(),
        generation_seq: due.generation_seq,
    };
    let last = last_scrub_dispatch(db, &r.reservation_id, &due.ordinal).await?;
    if last
        .as_ref()
        .is_some_and(|p| p.resolved != 1 || now < p.created_at_ms.saturating_add(CURSOR_RETRY_MS))
    {
        return Ok(false);
    }
    let revision = if due.ordinal == "marker" {
        1
    } else {
        let Some(revision) = db
            .prepare(SCRUB_ATTEMPT_SET_REVISION_SQL)
            .bind(&[
                value_string(&r.reservation_id),
                value_string(&due.ordinal),
                value_u64(due.schedule_revision)?,
            ])?
            .first::<u64>(Some("revision"))
            .await?
        else {
            return Ok(false);
        };
        revision
    };
    let id = format!(
        "scrub-{}",
        canonical_digest(&(
            &r,
            &due.ordinal,
            due.schedule_revision,
            due.mode,
            last.as_ref().map(|p| &p.operation_id)
        ))?
    );
    let intent = json!({"reservation":r,"ordinal":due.ordinal,"schedule_revision":due.schedule_revision,"mode":due.mode,"scrub_id":id});
    let deadline = now + grants::MAX_TTL_MS;
    if !begin_dispatch(
        db,
        &r,
        &id,
        "scrub",
        Some((&due.ordinal, revision)),
        &intent,
        now,
        deadline,
        Vec::new(),
    )
    .await?
    {
        return Ok(false);
    }
    let Some(grant) = scrub::issue_due(db, env, due, id.clone(), now).await? else {
        dispatch_result(
            db,
            &r.enrollment_id,
            &id,
            "rejected",
            &canonical_digest(&"not_live")?,
            now,
        )
        .await?;
        return Ok(true);
    };
    // Bind the exact issued capability digest before dispatch, without
    // retaining a signed bearer. The issuance ledger pins its scope.
    let grant_digest =
        carrack_cf_data_plane::attempt_grant::signed_attempt_grant_digest_hex(&grant)
            .map_err(pack_err)?;
    let grant_op = format!("scrub-grant-{id}");
    let issued = json!({"scrub_id":id,"grant_sha256_hex":grant_digest});
    begin_dispatch(
        db,
        &r,
        &grant_op,
        "reconcile",
        None,
        &issued,
        now,
        deadline,
        Vec::new(),
    )
    .await?;
    dispatch_result(
        db,
        &r.enrollment_id,
        &grant_op,
        "applied",
        &grant_digest,
        common::now(db).await?,
    )
    .await?;
    let reply = worker_call(
        env,
        false,
        "/api/v1/byte-mover/scrub-verify",
        &json!({"grant":grant}),
        deadline,
    )
    .await?;
    let receipt: carrack_cf_data_plane::sink_scrub_receipt::SignedShadowVerificationReceipt =
        field(&reply, "receipt")?;
    let result = scrub::accept(db, env, &grant, &receipt, common::now(db).await?).await?;
    if let Some(record) = result {
        dispatch_result(
            db,
            &r.enrollment_id,
            &id,
            "applied",
            &record.receipt_sha256_hex,
            common::now(db).await?,
        )
        .await?;
    }
    Ok(true)
}

async fn current_ordinary(db: &D1Database, e: &Enrollment) -> Result<Option<ReservationRef>> {
    db.prepare(
        "SELECT enrollment_id,reservation_id,generation_seq FROM v2_shadow_generations
        WHERE enrollment_id=?1 AND state='reserved' AND kind='ordinary'",
    )
    .bind(&[value_string(&e.enrollment_id)])?
    .first(None)
    .await
}

async fn current_reservation(db: &D1Database, e: &Enrollment) -> Result<Option<ReservationRef>> {
    db.prepare(
        "SELECT enrollment_id,reservation_id,generation_seq FROM v2_shadow_generations
        WHERE enrollment_id=?1 AND state='reserved'",
    )
    .bind(&[value_string(&e.enrollment_id)])?
    .first(None)
    .await
}

async fn reconcile_reservation(db: &D1Database, r: &ReservationRef, now: u64) {
    log_lane(
        "expired shadow attempts",
        crate::cf_data_plane_gc_reconciler::drain_expired_shadow_attempts(
            db,
            &r.reservation_id,
            now,
        )
        .await,
    );
    log_lane(
        "attempt dispatch reconciliation",
        reconcile_attempt_dispatches(db, r, now).await,
    );
}

async fn reconcile_enrollment(db: &D1Database, e: &Enrollment, now: u64) {
    log_lane(
        "pre-reservation source failures",
        reconcile_pre_reservation_sources(db, &e.enrollment_id).await,
    );
    log_lane(
        "stale shadow tasks",
        crate::lease_reconciler::drain_stale_shadow_tasks(db, &e.enrollment_id, now, false).await,
    );
    if let Some(Some(r)) = lane_result(
        "reserved generation lookup",
        current_reservation(db, e).await,
    ) {
        log_lane(
            "missing selected source",
            fence_missing_source(db, &r).await,
        );
        reconcile_reservation(db, &r, now).await;
    }
    if let Some(head) = lane_result(
        "committed head lookup",
        reservations::head(db, &e.enrollment_id).await,
    ) && let Some(id) = head.reservation_id
    {
        let r = ReservationRef {
            enrollment_id: e.enrollment_id.clone(),
            reservation_id: id,
            generation_seq: head.generation_seq,
        };
        reconcile_reservation(db, &r, now).await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TickPolicy {
    executor_work: bool,
    new_ordinary: bool,
}
impl TickPolicy {
    fn new(admission: bool, v1_clear: Option<bool>) -> Self {
        let executor_work = v1_clear == Some(true);
        Self {
            executor_work,
            new_ordinary: admission && executor_work,
        }
    }
}

async fn advance_enrollment(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    policy: TickPolicy,
) -> Result<()> {
    if !policy.executor_work {
        // Mandatory lease/attempt reconciliation has already run.
        // Unknown V1 health never authorizes new executor or ordinary writes.
        return Ok(());
    }
    let now = common::now(db).await?;
    let head = reservations::head(db, &e.enrollment_id).await?;
    if !advance_head(env, db, e, &head, now).await? {
        return Ok(());
    }
    if let Some(r) = current_ordinary(db, e).await? {
        advance_reserved(env, db, e, &r, now).await
    } else if policy.new_ordinary && e.wave == 1 {
        prepare_next(env, db, e, &head, now).await
    } else {
        Ok(())
    }
}

async fn rotate_enrollments(db: &D1Database, lane: &str, now: u64) -> Result<Vec<Enrollment>> {
    let mut selected = Vec::new();
    for row in due_lane(db, lane, now).await? {
        if lane_result(
            "enrollment cursor",
            advance_lane(
                db,
                lane,
                &row,
                row.scan_cycle,
                row.keyset_cursor.as_deref(),
                now,
            )
            .await,
        ) == Some(true)
            && let Some(Some(e)) = lane_result(
                "enrollment lookup",
                enrollment_for_lane(db, &row.enrollment_id, lane == "repair").await,
            )
        {
            selected.push(e);
        }
    }
    Ok(selected)
}

const NEXT_SUCCESSOR_SQL: &str = "SELECT i.incident_id,i.affected_reservation_id AS superseded_reservation_id,
    g.generation_seq AS superseded_generation_seq,i.affected_proof_id,
    COALESCE(auth.original_window_reservation_id,g.reservation_id) AS original_window_reservation_id
  FROM v2_shadow_loss_incidents i JOIN v2_shadow_generations g ON g.reservation_id=i.affected_reservation_id
  LEFT JOIN v2_shadow_repair_authorities auth ON auth.reservation_id=g.reservation_id
  WHERE i.enrollment_id=?1 AND i.kind='committed_loss' AND g.state='committed'
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions x WHERE x.incident_id=i.incident_id)
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_supersession_links l WHERE l.incident_id=i.incident_id)
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations live WHERE live.archive_id=g.archive_id AND live.state='reserved')
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE (h.enrollment_id=i.enrollment_id OR h.enrollment_id IS NULL)
      AND h.kind IN ('source','health','integrity'))
    AND EXISTS(SELECT 1 FROM v2_shadow_successor_capacity c WHERE c.singleton=1 AND c.reservation_id IS NULL)
  ORDER BY i.confirmed_at_ms,i.incident_id LIMIT 1";

const PRIOR_ABANDONED_SUCCESSORS_SQL: &str =
    "SELECT COUNT(*) AS attempts FROM v2_shadow_generations
    WHERE archive_id=?1 AND generation_seq=?2 AND kind='successor_repair'
      AND repair_incident_id=?3 AND state='abandoned'";

async fn successor_target_optional(
    db: &D1Database,
    r: &ReservationRef,
) -> Result<Option<SupersessionTarget>> {
    db.prepare("SELECT a.incident_id,a.affected_reservation_id AS superseded_reservation_id,
      affected.generation_seq AS superseded_generation_seq,a.affected_proof_id,a.original_window_reservation_id
      FROM v2_shadow_repair_authorities a JOIN v2_shadow_generations affected ON affected.reservation_id=a.affected_reservation_id
      JOIN v2_shadow_generations successor ON successor.reservation_id=a.reservation_id
      WHERE successor.reservation_id=?1 AND successor.enrollment_id=?2 AND successor.generation_seq=?3")
      .bind(&[value_string(&r.reservation_id),value_string(&r.enrollment_id),value_u64(r.generation_seq)?])?.first(None).await
}
async fn successor_target(db: &D1Database, r: &ReservationRef) -> Result<SupersessionTarget> {
    successor_target_optional(db, r)
        .await?
        .ok_or_else(|| invalid("Missing exact successor target"))
}

async fn generation_ref(db: &D1Database, id: &str) -> Result<ReservationRef> {
    db.prepare("SELECT enrollment_id,reservation_id,generation_seq FROM v2_shadow_generations WHERE reservation_id=?1")
        .bind(&[value_string(id)])?.first(None).await?
        .ok_or_else(|| invalid("Missing frozen source generation"))
}

async fn proposed_successor(
    db: &D1Database,
    e: &Enrollment,
    head: &HeadRef,
    target: &SupersessionTarget,
    custody: &Value,
) -> Result<ReservationRef> {
    let generation_seq = head.generation_seq + 1;
    let abandoned = db
        .prepare(PRIOR_ABANDONED_SUCCESSORS_SQL)
        .bind(&[
            value_string(&e.archive_id),
            value_u64(generation_seq)?,
            value_string(&target.incident_id),
        ])?
        .first::<u64>(Some("attempts"))
        .await?
        .ok_or_else(|| invalid("Missing abandoned successor count"))?;
    successor_reservation(e, head, target, custody, abandoned)
}

fn successor_reservation(
    e: &Enrollment,
    head: &HeadRef,
    target: &SupersessionTarget,
    custody: &Value,
    abandoned: u64,
) -> Result<ReservationRef> {
    Ok(ReservationRef {
        enrollment_id: e.enrollment_id.clone(),
        reservation_id: format!(
            "shadow-repair-{}",
            canonical_digest(&(
                target,
                head,
                e.policy_revision,
                e.capability_revision,
                canonical_digest(custody)?,
                abandoned,
            ))?
        ),
        generation_seq: head.generation_seq + 1,
    })
}

async fn prepare_successor(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    head: &HeadRef,
    now: u64,
) -> Result<bool> {
    let pending = db.prepare("SELECT 1 AS pending FROM v2_shadow_loss_incidents i
       WHERE i.enrollment_id=?1 AND i.kind='committed_loss'
         AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions x WHERE x.incident_id=i.incident_id)")
        .bind(&[value_string(&e.enrollment_id)])?.first::<u64>(Some("pending")).await?.is_some();
    let Some(target) = db
        .prepare(NEXT_SUCCESSOR_SQL)
        .bind(&[value_string(&e.enrollment_id)])?
        .first::<SupersessionTarget>(None)
        .await?
    else {
        return Ok(pending);
    };
    if e.state != "active" || head.generation_seq == 0 {
        return Ok(true);
    }
    let original = generation_ref(db, &target.original_window_reservation_id).await?;
    let local = prepared_local(db, &original).await?;
    let (window, members) =
        reservations::successor_source_page(env, db, &e.enrollment_id, &target, 0).await?;
    let frozen = &local.report.window;
    require(
        window.member_count == frozen.members.len() as u64
            && members.len() == frozen.members.len()
            && members.iter().zip(&frozen.members).all(|(a, b)| {
                a.intake_seq == b.intake_seq
                    && a.source_pin_sha256_hex == b.source_pin_sha256_hex
                    && a.accepted_pair == b.accepted_pair
            })
            && window.source_manifest_sha256_hex == frozen.source_manifest_sha256_hex
            && window.encoder_revision == frozen.encoder_revision
            && window.layout_spec_ref == frozen.layout_spec_ref,
        "Retained source differs from the original committed window",
    )?;
    if frozen.retained_until_ms <= now {
        record_expired_source_hold(db, &original, &frozen.source_pin_sha256_hex, now).await?;
        return Ok(true);
    }
    let custody = custody_expectation(db, e).await?;
    let r = proposed_successor(db, e, head, &target, &custody).await?;
    if let Some(prior) = latest_task(db, &r, "sign_generation").await?
        && prior.accepted()?.is_some()
    {
        apply_task_result(env, db, &prior.task_id, prior.attempt_count).await?;
        return Ok(true);
    }
    let mut doc = e.document(
        e.activation_seq,
        "repair_sign_generation",
        "sign_generation",
    );
    for key in [
        "scope",
        "compiled_policy",
        "policy_digest_hex",
        "source_bytes",
        "prepare_task_id",
        "data_bundle_sha256_hex",
    ] {
        doc[key] = local.doc[key].clone();
    }
    doc["reservation"] = serde_json::to_value(&r)?;
    doc["binding"] = json!({"reservation":r,"predecessor":head,"activation_seq":e.activation_seq});
    doc["target"] = serde_json::to_value(&target)?;
    doc["window"] = serde_json::to_value(frozen)?;
    doc["custody_expectation"] = custody;
    let source = field(&doc, "source_bytes")?;
    let select = TaskSelection {
        r: &r,
        kind: Kind::RepairPrepare,
        predecessor: Some(head),
        ordinal: None,
        plan_binding: frozen.source_pin_sha256_hex.clone(),
        member_root: frozen.source_pin_sha256_hex.clone(),
        member_count: window.member_count,
        source_bytes: source,
        destination_limit: source.max(4 << 30),
        network_limit: source.max(4 << 30),
        ttl: PREP_RUNTIME,
        preferred: Some(&local.executor_id),
        domain: None,
    };
    schedule(db, e, &select, doc, now).await?;
    Ok(true)
}

async fn record_expired_source_hold(
    db: &D1Database,
    original: &ReservationRef,
    pin: &str,
    now: u64,
) -> Result<()> {
    let id = format!("shadow-pre-source-{}", canonical_digest(&(original, pin))?);
    let stmt = db.prepare("INSERT INTO v2_shadow_holds(hold_id,enrollment_id,kind,scope_digest_hex,opened_at_ms,actor,audit_reason)
        SELECT ?1,?2,'source',?3,?4,'control','Frozen repair source retention expired'
        WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_holds WHERE hold_id=?1)")
        .bind(&[value_string(&id),value_string(&original.enrollment_id),value_string(pin),value_u64(now)?])?;
    crate::d1_compat::run_changes(&stmt).await?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "exact incident, winning source, and independently accepted result"
)]
async fn record_repair_pin(
    db: &D1Database,
    incident: &str,
    affected: &str,
    ordinal: Option<&str>,
    plan_binding: Option<&str>,
    window: &FrozenWindow,
    verification: &str,
    now: u64,
) -> Result<String> {
    let id = format!(
        "repair-pin-{}",
        canonical_digest(&(
            incident,
            affected,
            ordinal,
            &window.source_pin_sha256_hex,
            verification
        ))?
    );
    let stmt = db.prepare("INSERT INTO v2_shadow_repair_source_pins
        (pin_id,incident_id,affected_reservation_id,ordinal,source_manifest_sha256_hex,source_pin_sha256_hex,
         plan_binding_digest_hex,logical_membership_root_sha256,namespace_root_sha256,verification_sha256_hex,verified_at_ms,retained_until_ms)
        SELECT ?1,?2,g.reservation_id,?4,?5,?6,?7,g.logical_membership_root_sha256,g.namespace_root_sha256,?8,?9,?10
        FROM v2_shadow_generations g WHERE g.reservation_id=?3
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_repair_source_pins WHERE pin_id=?1)")
        .bind(&[value_string(&id),value_string(incident),value_string(affected),value_opt_string(ordinal),
            value_string(&window.source_manifest_sha256_hex),value_string(&window.source_pin_sha256_hex),
            value_opt_string(plan_binding),value_string(verification),value_u64(now)?,value_u64(window.retained_until_ms)?])?;
    crate::d1_compat::run_changes(&stmt).await?;
    Ok(id)
}

async fn reserve_repair_signed(
    env: &Env,
    db: &D1Database,
    spec: &WorkSpec,
    doc: &Value,
    report: SignedGenerationReport,
) -> Result<()> {
    require(common::repair_enabled(env), "Shadow repair is disabled")?;
    let r = spec.reservation()?;
    let reserved = db
        .prepare(
            "SELECT 1 AS present FROM v2_shadow_generations
        WHERE reservation_id=?1 AND enrollment_id=?2 AND generation_seq=?3",
        )
        .bind(&[
            value_string(&r.reservation_id),
            value_string(&r.enrollment_id),
            value_u64(r.generation_seq)?,
        ])?
        .first::<u64>(Some("present"))
        .await?
        .is_some();
    if reserved {
        return Ok(());
    }
    let e = enrollment_for_lane(db, &r.enrollment_id, true)
        .await?
        .ok_or_else(|| invalid("Missing live repair capability"))?;
    require(
        e.repair_enabled == 1
            && doc["capability_revision"] == e.capability_revision
            && doc["policy_revision"] == e.policy_revision,
        "Successor signing capability changed",
    )?;
    let target: SupersessionTarget = field(doc, "target")?;
    let escrow = fresh_escrow(db, &r.enrollment_id, e.activation_seq).await?;
    require(
        doc["custody_expectation"]["binding"] == serde_json::to_value(&escrow)?,
        "Successor escrow changed",
    )?;
    let g = report.generation;
    let now = common::now(db).await?;
    let source_pin_id = record_repair_pin(
        db,
        &target.incident_id,
        &target.superseded_reservation_id,
        None,
        None,
        &report.window,
        &canonical_digest(&(&spec.task_id, &g.frozen_plan_digest_hex))?,
        now,
    )
    .await?;
    let request = reservations::ReserveSuccessorRequest {
        predecessor: field(&doc["binding"], "predecessor")?,
        expected_activation_seq: e.activation_seq,
        expected_policy_revision: e.policy_revision,
        expected_policy_digest_hex: e.policy_content_digest_hex,
        expected_capability_revision: e.capability_revision,
        expected_integrity_revision: e.integrity_revision,
        expected_capacity_revision: CapacitySnapshot::load(db, &e.archive_id, r.generation_seq)
            .await?
            .revision,
        expected_keyring_audit_id: escrow.audit_id,
        expected_grant_revision: escrow.grant_revision,
        reservation: r,
        target,
        source_pin_id,
        signed_checkpoint_b64: g.signed_checkpoint_b64,
        ed25519_verify_public_key_b64: g.ed25519_verify_public_key_b64,
        object_plan: g.object_plan,
        audit_reason: REASON.into(),
    };
    reservations::reserve_successor(env, db, &spec.task_id, &request).await?;
    Ok(())
}

#[derive(Deserialize)]
struct PrecommitLoss {
    incident_id: String,
    ordinal: String,
    revision: u64,
    plan_binding_digest_hex: String,
    current_incident_id: Option<String>,
    attempt_set_kind: String,
}

async fn precommit_loss(db: &D1Database, r: &ReservationRef) -> Result<Option<PrecommitLoss>> {
    db.prepare("SELECT loss.incident_id,loss.ordinal,slot.revision,a.plan_binding_digest_hex,a.incident_id AS current_incident_id,a.kind AS attempt_set_kind
        FROM v2_shadow_open_precommit_losses loss JOIN v2_shadow_current_attempt_slots slot USING(reservation_id,ordinal)
        JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
        JOIN v2_shadow_loss_incidents i ON i.incident_id=loss.incident_id
        WHERE loss.reservation_id=?1 ORDER BY (a.incident_id IS NOT loss.incident_id),i.confirmed_at_ms,i.incident_id LIMIT 1")
        .bind(&[value_string(&r.reservation_id)])?.first(None).await
}

async fn retained_cipher(
    env: &Env,
    db: &D1Database,
    r: &ReservationRef,
    loss: &PrecommitLoss,
) -> Result<Option<reservations::RetainedCiphertext>> {
    let candidate: Option<reservations::RetainedCiphertext> = db.prepare("SELECT e.attempt_id,e.bucket,e.physical_key,e.incarnation_id,e.r2_etag,e.encoded_bytes,e.sha256_hex
        FROM v2_shadow_attempt_winners w JOIN v2_shadow_r2_evidence e USING(attempt_id)
        JOIN v2_shadow_occupancy o USING(attempt_id)
        WHERE w.reservation_id=?1 AND w.ordinal=?2 AND w.revision<=?3 AND w.kind='seal' AND o.released_at_ms IS NULL
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_decisions d WHERE d.attempt_id=e.attempt_id)
        ORDER BY w.revision DESC LIMIT 1")
        .bind(&[value_string(&r.reservation_id),value_string(&loss.ordinal),value_u64(loss.revision)?])?.first(None).await?;
    let Some(candidate) = candidate else {
        return Ok(None);
    };
    require(
        candidate.bucket == phase1::Buckets::load(env)?.ciphertext,
        "Retained ciphertext outside configured bucket",
    )?;
    let head = env
        .bucket("V2_CIPHERTEXT_R2")?
        .head(&candidate.physical_key)
        .await?;
    Ok(head
        .filter(|o| {
            o.etag().trim_matches('"') == candidate.r2_etag && o.size() == candidate.encoded_bytes
        })
        .map(|_| candidate))
}

async fn reconstruction_source(
    db: &D1Database,
    e: &Enrollment,
    r: &ReservationRef,
    local: &PreparedLocal,
    loss: &PrecommitLoss,
    entry: &ObjectPlanEntry,
    now: u64,
) -> Result<Option<reservations::ReplacementSource>> {
    let lane = format!(
        "repair-source:{}:{}:{}",
        loss.ordinal, loss.revision, loss.incident_id
    );
    if let Some(task) = latest_task(db, r, &lane).await?
        && let Some(report) = task.accepted()?
    {
        let metadata: SealInput = serde_json::from_value(report)?;
        require(
            metadata.valid(entry)?,
            "Accepted reconstruction evidence changed",
        )?;
        let pin = record_repair_pin(
            db,
            &loss.incident_id,
            &r.reservation_id,
            Some(&loss.ordinal),
            Some(&loss.plan_binding_digest_hex),
            &local.report.window,
            &canonical_digest(&(&task.task_id, &metadata))?,
            now,
        )
        .await?;
        return Ok(Some(reservations::ReplacementSource::Reconstruction {
            source_pin_id: pin,
        }));
    }
    let mut doc = local_document(e, r, local, "repair_verify_source", &lane, entry)?;
    doc["repair_slot"] = serde_json::to_value(AttemptSlotRef {
        reservation: r.clone(),
        ordinal: loss.ordinal.clone(),
        revision: loss.revision,
    })?;
    doc["incident_id"] = json!(loss.incident_id);
    let source = field(&doc, "source_bytes")?;
    let select = TaskSelection {
        r,
        kind: Kind::RepairPrepare,
        predecessor: None,
        ordinal: Some(loss.ordinal.clone()),
        plan_binding: loss.plan_binding_digest_hex.clone(),
        member_root: local.report.window.source_pin_sha256_hex.clone(),
        member_count: local.report.window.members.len() as u64,
        source_bytes: source,
        destination_limit: source.max(4 << 30),
        network_limit: source.max(4 << 30),
        ttl: PREP_RUNTIME,
        preferred: Some(&local.executor_id),
        domain: None,
    };
    schedule(db, e, &select, doc, now).await?;
    Ok(None)
}

const RECONSTRUCTION_ABSENT_SQL: &str = "SELECT 1 AS ready WHERE NOT EXISTS(
  SELECT 1 FROM v2_shadow_occupancy WHERE reservation_id=?1 AND ordinal=?2
   AND attempt_set_revision<?3 AND released_at_ms IS NULL)";
async fn allocate_reconstruction(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    slot: &AttemptSlotRef,
    checkpoint: &str,
) -> Result<bool> {
    let r = &slot.reservation;
    let already = db.prepare("SELECT 1 AS yes FROM v2_shadow_replacement_capacity WHERE reservation_id=?1 AND ordinal=?2 AND revision=?3")
        .bind(&[value_string(&r.reservation_id),value_string(&slot.ordinal),value_u64(slot.revision)?])?
        .first::<u64>(Some("yes")).await?.is_some();
    if already {
        return Ok(true);
    }
    let ready = db
        .prepare(RECONSTRUCTION_ABSENT_SQL)
        .bind(&[
            value_string(&r.reservation_id),
            value_string(&slot.ordinal),
            value_u64(slot.revision)?,
        ])?
        .first::<u64>(Some("ready"))
        .await?
        .is_some();
    if !ready {
        return Ok(false);
    }
    let request = reservations::AllocateReplacement {
        slot: slot.clone(),
        expected_capability_revision: e.capability_revision,
        expected_capacity_revision: CapacitySnapshot::load(db, &e.archive_id, r.generation_seq)
            .await?
            .revision,
        audit_reason: REASON.into(),
    };
    match reservations::try_allocate_replacement(env, db, &canonical_digest(slot)?, &request)
        .await?
    {
        reservations::ReplacementAllocation::Allocated(_) => Ok(true),
        reservations::ReplacementAllocation::CapacityExhausted => {
            let req = generations::AbandonRequest {
                reservation: r.clone(),
                expected_checkpoint_sha256_hex: checkpoint.into(),
                reason: AbandonReason::ReconciledFailure,
                audit_reason: "Replacement reconstruction still exceeds shared protected capacity after superseded-copy absence".into(),
            };
            let op = canonical_digest(&("shadow-reconstruction-capacity-exhausted", slot))?;
            if successor_target_optional(db, r).await?.is_some() {
                generations::fence_successor_abandonment(db, &op, &req).await?;
            } else {
                generations::fence_abandonment(db, &op, &req).await?;
            }
            Ok(false)
        }
    }
}

const RESOLVE_REPLACEMENT_SQL: &str = "INSERT INTO v2_shadow_incident_resolutions(incident_id,replacement_reservation_id,evidence_sha256_hex,resolved_at_ms,actor,audit_reason)
      SELECT ?4,c.reservation_id,c.receipt_sha256_hex,?5,'control',?6 FROM v2_shadow_current_sink_candidates c
      JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
      WHERE c.reservation_id=?1 AND c.ordinal=?2 AND c.revision=?3 AND a.incident_id=?4
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions WHERE incident_id=?4)";

async fn resolve_replacement(
    db: &D1Database,
    r: &ReservationRef,
    slot: &AttemptSlotRef,
    incident: &str,
    now: u64,
) -> Result<bool> {
    let stmt = db.prepare(RESOLVE_REPLACEMENT_SQL).bind(&[
        value_string(&r.reservation_id),
        value_string(&slot.ordinal),
        value_u64(slot.revision)?,
        value_string(incident),
        value_u64(now)?,
        value_string(REASON),
    ])?;
    Ok(crate::d1_compat::run_changes(&stmt).await? > 0)
}

async fn dispatch_repair_ordinal(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    slot: &AttemptSlotRef,
    local: &PreparedLocal,
    entry: &ObjectPlanEntry,
    now: u64,
) -> Result<()> {
    use generations::RepairOrdinalSource;
    let r = &slot.reservation;
    let scope = (slot.ordinal.as_str(), slot.revision);
    let Some(live) = generations::live_repair_ordinal(env, db, slot).await? else {
        return Ok(());
    };
    require(
        live.ordinal.entry == *entry,
        "Repair task disagrees with frozen ordinal",
    )?;
    let ctx = grant_context(db, r, &slot.ordinal, None).await?;
    require(
        ctx.revision == slot.revision && ctx.repair.is_some(),
        "Current repair scope changed",
    )?;
    if let RepairOrdinalSource::SinkOnly {
        retained_ciphertext,
    } = live.source
    {
        let Repair::RetainedCiphertext {
            sealed_attempt_set_revision,
            ..
        } = ctx
            .repair
            .ok_or_else(|| invalid("Missing retained ciphertext grant authority"))?
        else {
            return Err(invalid("Expected sink-only repair authority"));
        };
        let winner = r2_winner(db, r, &slot.ordinal, "seal", sealed_attempt_set_revision)
            .await?
            .filter(|w| w.attempt_id == retained_ciphertext.attempt_id)
            .ok_or_else(|| invalid("Retained ciphertext winner changed"))?;
        return dispatch_external(env, db, r, scope, "sink_copy", winner, None, now).await;
    }
    if let Some(sealed) = r2_winner(db, r, &slot.ordinal, "seal", slot.revision).await? {
        return dispatch_external(env, db, r, scope, "sink_copy", sealed, None, now).await;
    }
    if let Some(stage) = r2_winner(db, r, &slot.ordinal, "staging", slot.revision).await? {
        if let Some((task, input)) = repair_sealing_metadata(db, e, slot, local, entry, now).await?
        {
            dispatch_external(env, db, r, scope, "seal", stage, Some((&task, input)), now).await?;
        }
        return Ok(());
    }
    schedule_stage(env, db, e, r, &ctx, Some(entry), Some(local), None, now).await
}

const DRAINED_REPLACEMENT_ORDINAL_SQL: &str = "SELECT 1 AS ready WHERE NOT EXISTS(
    SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=?1 AND a.ordinal=?2
      AND (a.state='live' OR EXISTS(SELECT 1 FROM v2_shadow_attempt_grants g WHERE g.attempt_id=a.attempt_id
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations x WHERE x.grant_id=g.grant_id))))";

// Released attempts still consume the allocation of their own revision.
// Live attempts can still resume from a durable receipt.
// A fresh slot can reuse the verified source, but must reserve new bytes.
const EXHAUSTED_RECONSTRUCTION_SQL: &str = "SELECT a.source_pin_id
    FROM v2_shadow_current_attempt_slots s JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
    JOIN v2_shadow_replacement_unallocated u USING(reservation_id,ordinal,revision)
    JOIN v2_shadow_object_plan p USING(reservation_id,ordinal)
    WHERE s.reservation_id=?1 AND s.ordinal=?2 AND s.revision=?3 AND s.revision>1
      AND a.kind='reconstruction' AND a.incident_id=?4
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempts x WHERE x.reservation_id=s.reservation_id
        AND x.ordinal=s.ordinal AND x.attempt_set_revision=s.revision AND x.state='live')
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=s.reservation_id
        AND w.ordinal=s.ordinal AND w.revision=s.revision AND w.kind='seal')
      AND u.bytes<CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=s.reservation_id
        AND w.ordinal=s.ordinal AND w.revision=s.revision AND w.kind='staging') THEN p.ciphertext_bytes ELSE p.plaintext_bytes END";

async fn exhausted_reconstruction_pin(
    db: &D1Database,
    slot: &AttemptSlotRef,
    incident: &str,
) -> Result<Option<String>> {
    db.prepare(EXHAUSTED_RECONSTRUCTION_SQL)
        .bind(&[
            value_string(&slot.reservation.reservation_id),
            value_string(&slot.ordinal),
            value_u64(slot.revision)?,
            value_string(incident),
        ])?
        .first(Some("source_pin_id"))
        .await
}

async fn advance_precommit_repair(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    r: &ReservationRef,
    local: &PreparedLocal,
    loss: PrecommitLoss,
    now: u64,
) -> Result<()> {
    let entry = local
        .report
        .generation
        .object_plan
        .iter()
        .find(|p| p.ordinal() == loss.ordinal)
        .ok_or_else(|| invalid("Lost ordinal absent from frozen plan"))?;
    let slot = AttemptSlotRef {
        reservation: r.clone(),
        ordinal: loss.ordinal.clone(),
        revision: loss.revision,
    };
    let current = loss.current_incident_id.as_deref() == Some(&loss.incident_id);
    if current && resolve_replacement(db, r, &slot, &loss.incident_id, now).await? {
        return Ok(());
    }
    let reconstructing = current && loss.attempt_set_kind == "reconstruction";
    let retry_pin = if reconstructing {
        exhausted_reconstruction_pin(db, &slot, &loss.incident_id).await?
    } else {
        None
    };
    if !current || retry_pin.is_some() {
        let ready = db
            .prepare(DRAINED_REPLACEMENT_ORDINAL_SQL)
            .bind(&[value_string(&r.reservation_id), value_string(&loss.ordinal)])?
            .first::<u64>(Some("ready"))
            .await?
            .is_some();
        if !ready {
            return Ok(());
        }
        let source = if let Some(ciphertext) = retained_cipher(env, db, r, &loss).await? {
            reservations::ReplacementSource::SinkOnly { ciphertext }
        } else {
            if local.report.window.retained_until_ms <= now {
                let checkpoint = checkpoint_sha(&local.report.generation.signed_checkpoint_b64)?;
                return fence_source_pin(db, r, checkpoint).await;
            }
            if let Some(source_pin_id) = retry_pin {
                reservations::ReplacementSource::Reconstruction { source_pin_id }
            } else {
                let Some(source) =
                    reconstruction_source(db, e, r, local, &loss, entry, now).await?
                else {
                    return Ok(());
                };
                source
            }
        };
        let request = reservations::ReplaceAttemptSet {
            current: slot,
            expected_capability_revision: e.capability_revision,
            incident_id: loss.incident_id,
            plan_binding_digest_hex: loss.plan_binding_digest_hex,
            source,
            audit_reason: REASON.into(),
        };
        reservations::replace_attempt_set(env, db, &canonical_digest(&request)?, &request).await?;
        return Ok(());
    }
    if reconstructing {
        let checkpoint = checkpoint_sha(&local.report.generation.signed_checkpoint_b64)?;
        if local.report.window.retained_until_ms <= now {
            return fence_source_pin(db, r, checkpoint).await;
        }
        if !allocate_reconstruction(env, db, e, &slot, &checkpoint).await? {
            return Ok(());
        }
    }
    Box::pin(dispatch_repair_ordinal(
        env, db, e, &slot, local, entry, now,
    ))
    .await
}

// Convert authoritative negative receipts to a typed loss fence before
// releasing the exact receipt hold. A crash between the two writes leaves
// both protections in place and the next cursor visit finishes the release.
const CONFIRMED_RECEIPTS_SQL: &str = "WITH negative AS (
    SELECT h.hold_id,g.enrollment_id,g.reservation_id,g.generation_seq,g.state,x.ordinal,
      p.proof_id,bad.receipt_sha256_hex AS evidence_sha256_hex,h.opened_at_ms
    FROM v2_shadow_open_holds h JOIN v2_shadow_scrub_results bad ON h.hold_id='scrub:'||bad.scrub_id
    JOIN v2_shadow_scrub_executions x USING(scrub_id)
    JOIN v2_shadow_generations g USING(reservation_id) JOIN v2_shadow_proofs p USING(reservation_id)
    JOIN v2_shadow_current_sink_candidates c ON c.reservation_id=x.reservation_id AND c.ordinal=x.ordinal
      AND c.attempt_id=x.copy_attempt_id AND c.provider_file_id=x.provider_file_id AND c.head_revision_id=x.head_revision_id
    WHERE h.enrollment_id=?1 AND g.enrollment_id=h.enrollment_id AND h.kind='integrity' AND h.scope_digest_hex=bad.receipt_sha256_hex
      AND bad.outcome IN ('missing','mismatch') AND g.state='committed'
    UNION ALL
    SELECT h.hold_id,g.enrollment_id,g.reservation_id,g.generation_seq,g.state,x.ordinal,p.proof_id,h.scope_digest_hex,h.opened_at_ms
    FROM v2_shadow_open_holds h JOIN v2_shadow_precommit_executions x ON h.hold_id='precommit:'||x.verification_id
    JOIN audit_events a ON a.resource_kind='v2_shadow' AND a.action='shadow_precommit_result' AND a.resource_id=x.verification_id
    JOIN v2_shadow_generations g USING(reservation_id) LEFT JOIN v2_shadow_proofs p USING(reservation_id)
    JOIN v2_shadow_current_sink_candidates c ON c.reservation_id=x.reservation_id AND c.ordinal=x.ordinal AND c.revision=x.revision
      AND c.attempt_id=x.sink_attempt_id AND c.provider_file_id=x.provider_file_id AND c.head_revision_id=x.head_revision_id
    WHERE h.enrollment_id=?1 AND g.enrollment_id=h.enrollment_id AND h.kind='integrity' AND g.state IN ('reserved','committed')
      AND json_extract(a.detail_json,'$.disposition.outcome') IN ('missing','mismatch')
      AND json_extract(a.detail_json,'$.disposition.receipt_sha256_hex')=h.scope_digest_hex
)
SELECT n.*,i.revision AS integrity_revision,
  (EXISTS(SELECT 1 FROM v2_shadow_loss_incidents prior WHERE prior.affected_reservation_id=n.reservation_id
      AND (prior.evidence_sha256_hex=n.evidence_sha256_hex OR (
          prior.kind=CASE n.state WHEN 'committed' THEN 'committed_loss' ELSE 'precommit_loss' END
          AND (n.state='committed' OR prior.ordinal=n.ordinal)
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions x WHERE x.incident_id=prior.incident_id))))
    OR (n.state='committed' AND EXISTS(SELECT 1 FROM v2_shadow_supersession_links l
      JOIN v2_shadow_generations successor ON successor.reservation_id=l.successor_reservation_id
      WHERE l.affected_reservation_id=n.reservation_id AND successor.state='committed'))) AS already_fenced
FROM negative n JOIN v2_shadow_integrity_holds i USING(enrollment_id)
WHERE (?2 IS NULL OR n.hold_id=?2)
ORDER BY n.opened_at_ms,n.hold_id LIMIT 8";

const RELEASE_CONFIRMED_RECEIPT_SQL: &str = "INSERT INTO v2_shadow_hold_releases
    (hold_id,evidence_sha256_hex,released_at_ms,actor,audit_reason)
    SELECT h.hold_id,?3,MAX(?4,h.opened_at_ms),'control','Reconciled exact negative verification with durable loss history'
    FROM v2_shadow_open_holds h WHERE h.enrollment_id=?1 AND h.hold_id=?2
      AND h.kind='integrity' AND h.scope_digest_hex=?3";

#[derive(Deserialize)]
struct ConfirmedReceipt {
    hold_id: String,
    #[serde(flatten)]
    affected: ReservationRef,
    state: String,
    ordinal: String,
    proof_id: Option<String>,
    evidence_sha256_hex: String,
    integrity_revision: u64,
    already_fenced: u64,
}

async fn reconcile_confirmed_receipts(db: &D1Database, enrollment: &str, now: u64) -> Result<()> {
    #[derive(Deserialize)]
    struct DueReceipt {
        hold_id: String,
    }
    let rows = db
        .prepare(CONFIRMED_RECEIPTS_SQL)
        .bind(&[value_string(enrollment), value_opt_string(None)])?
        .all()
        .await?
        .results::<DueReceipt>()?;
    for due in rows {
        log_lane(
            "confirmed shadow receipt",
            reconcile_confirmed_receipt(db, enrollment, &due.hold_id, now).await,
        );
    }
    Ok(())
}

async fn reconcile_confirmed_receipt(
    db: &D1Database,
    enrollment: &str,
    hold_id: &str,
    now: u64,
) -> Result<()> {
    // Earlier rows can open an incident and change the integrity CAS
    // revision or cover another receipt for the same affected generation.
    let Some(receipt) = db
        .prepare(CONFIRMED_RECEIPTS_SQL)
        .bind(&[value_string(enrollment), value_string(hold_id)])?
        .first::<ConfirmedReceipt>(None)
        .await?
    else {
        return Ok(());
    };
    if receipt.already_fenced == 0 {
        let loss = generations::ConfirmedLossRequest {
            affected: receipt.affected,
            expected_integrity_revision: receipt.integrity_revision,
            kind: if receipt.state == "committed" {
                generations::LossKind::CommittedLoss
            } else {
                generations::LossKind::PrecommitLoss
            },
            affected_proof_id: receipt.proof_id,
            ordinal: Some(receipt.ordinal),
            evidence_sha256_hex: receipt.evidence_sha256_hex.clone(),
            audit_reason: "Independent sink verification confirmed exact payload loss".into(),
        };
        generations::open_confirmed_loss(db, &receipt.evidence_sha256_hex, &loss).await?;
    }
    let release = db.prepare(RELEASE_CONFIRMED_RECEIPT_SQL).bind(&[
        value_string(enrollment),
        value_string(&receipt.hold_id),
        value_string(&receipt.evidence_sha256_hex),
        value_u64(now)?,
    ])?;
    crate::d1_compat::run_changes(&release).await?;
    Ok(())
}

// Confirmed loss already permanently invalidates assignments from the old
// drill snapshot. Retire its exact retry hold so it cannot also bar repairs.
// Both the pending loss and sealed batch continue to fence ordinary work.
const SUPERSEDED_DRILL_HOLD_SQL: &str = "INSERT INTO v2_shadow_hold_releases
    (hold_id,evidence_sha256_hex,released_at_ms,actor,audit_reason)
  SELECT h.hold_id,i.evidence_sha256_hex,?2,'control','Confirmed loss fenced exact failed drill snapshot'
  FROM v2_shadow_open_holds h
  JOIN v2_shadow_task_specs s ON s.enrollment_id=h.enrollment_id AND s.kind='drill'
    AND json_extract(s.side_spec_json,'$.lane_scope_sha256_hex')=h.scope_digest_hex
  JOIN v2_shadow_drill_batches b ON b.enrollment_id=h.enrollment_id
    AND b.batch_id=json_extract(s.side_spec_json,'$.assignment.batch.batch_id')
  JOIN v2_shadow_drill_batch_seals z USING(batch_id)
  JOIN v2_shadow_drill_targets t USING(batch_id)
  JOIN v2_shadow_loss_incidents i ON i.enrollment_id=b.enrollment_id
    AND i.affected_reservation_id=t.reservation_id AND i.affected_proof_id=t.proof_id
  JOIN v2_shadow_integrity_holds fence ON fence.enrollment_id=h.enrollment_id
  WHERE h.enrollment_id=?1 AND h.kind='integrity' AND h.hold_id GLOB 'shadow-lane-*'
    AND h.opened_at_ms<=?2 AND i.kind='committed_loss' AND i.confirmed_at_ms>b.captured_at_ms
    AND fence.open_incidents>0 AND fence.drill_hold=1
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions x WHERE x.incident_id=i.incident_id)
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions x WHERE x.batch_id=b.batch_id)
  ORDER BY h.opened_at_ms,h.hold_id,i.incident_id LIMIT 1";

async fn advance_wave_two(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    policy: TickPolicy,
) -> Result<bool> {
    let now = common::now(db).await?;
    reconcile_pre_reservation_sources(db, &e.enrollment_id).await?;
    log_lane(
        "confirmed shadow loss",
        reconcile_confirmed_receipts(db, &e.enrollment_id, now).await,
    );
    let drill_hold = db
        .prepare(SUPERSEDED_DRILL_HOLD_SQL)
        .bind(&[value_string(&e.enrollment_id), value_u64(now)?])?;
    crate::d1_compat::run_changes(&drill_hold).await?;
    crate::lease_reconciler::drain_stale_shadow_tasks(db, &e.enrollment_id, now, true).await?;
    let reserved = current_reservation(db, e).await?;
    if let Some(r) = reserved {
        reconcile_reservation(db, &r, now).await;
        fence_missing_source(db, &r).await?;
        if !policy.executor_work {
            return Ok(false);
        }
        if db
            .prepare(
                "SELECT 1 AS fenced FROM v2_shadow_abandonment_intents WHERE reservation_id=?1",
            )
            .bind(&[value_string(&r.reservation_id)])?
            .first::<u64>(Some("fenced"))
            .await?
            .is_some()
        {
            return Ok(false);
        }
        if let Some(loss) = precommit_loss(db, &r).await? {
            let local = prepared_local(db, &r).await?;
            Box::pin(advance_precommit_repair(env, db, e, &r, &local, loss, now)).await?;
            return Ok(false);
        }
        if successor_target_optional(db, &r).await?.is_some() {
            let local = prepared_local(db, &r).await?;
            for entry in &local.report.generation.object_plan {
                if sink_winner(db, &r, entry.ordinal()).await?.is_none() {
                    let slot = AttemptSlotRef {
                        reservation: r.clone(),
                        ordinal: entry.ordinal().into(),
                        revision: 1,
                    };
                    Box::pin(dispatch_repair_ordinal(
                        env, db, e, &slot, &local, entry, now,
                    ))
                    .await?;
                    return Ok(false);
                }
            }
            Box::pin(schedule_commit(env, db, e, &r, &local, now)).await?;
            return Ok(false);
        }
        return Ok(true);
    }
    log_lane(
        "successor slot release before admission",
        release_drained_successor(db).await,
    );
    let pending = if policy.executor_work {
        let head = reservations::head(db, &e.enrollment_id).await?;
        Box::pin(prepare_successor(env, db, e, &head, now)).await?
    } else {
        true
    };
    let advancement = Box::pin(advance_committed_successor(
        env,
        db,
        e,
        policy.executor_work,
    ))
    .await;
    log_lane(
        "committed successor slot release",
        release_drained_successor(db).await,
    );
    advancement?;
    Ok(!pending)
}

async fn advance_committed_successor(
    env: &Env,
    db: &D1Database,
    e: &Enrollment,
    executor_work: bool,
) -> Result<()> {
    let r = db
        .prepare(
            "SELECT g.enrollment_id,g.reservation_id,g.generation_seq
        FROM v2_shadow_heads h JOIN v2_shadow_generations g USING(reservation_id)
        WHERE g.enrollment_id=?1 AND g.state='committed' AND g.kind='successor_repair'",
        )
        .bind(&[value_string(&e.enrollment_id)])?
        .first::<ReservationRef>(None)
        .await?;
    if let Some(r) = r {
        let now = common::now(db).await?;
        reconcile_reservation(db, &r, now).await;
        crate::lease_reconciler::drain_stale_shadow_tasks(db, &e.enrollment_id, now, true).await?;
        if executor_work {
            let head = reservations::head(db, &e.enrollment_id).await?;
            if head.reservation_id.as_deref() == Some(&r.reservation_id) {
                advance_head(env, db, e, &head, now).await?;
            }
        }
        advance_drills(env, db, e, now, executor_work).await?;
        let resolution=db.prepare("INSERT INTO v2_shadow_incident_resolutions(incident_id,replacement_reservation_id,evidence_sha256_hex,resolved_at_ms,actor,audit_reason)
            SELECT x.incident_id,x.successor_reservation_id,x.signed_link_sha256_hex,?2,'control',?3 FROM v2_shadow_supersession_links x
            WHERE x.successor_reservation_id=?1
              AND EXISTS(SELECT 1 FROM v2_shadow_anchored_heads a WHERE a.reservation_id=x.successor_reservation_id)
              AND EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=x.successor_reservation_id)
              AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions i WHERE i.incident_id=x.incident_id)")
            .bind(&[value_string(&r.reservation_id),value_u64(now)?,value_string(REASON)])?;
        crate::d1_compat::run_changes(&resolution).await?;
    }
    Ok(())
}

async fn scrub_page(
    db: &D1Database,
    now: u64,
    repair_enabled: bool,
) -> Vec<(u64, crate::cf_v2_phase1_scrub::shadow::DueScrub)> {
    let mut candidates = Vec::new();
    let due = lane_result(
        "scrub due page",
        crate::cf_v2_phase1_scrub::shadow::due(db, now).await,
    )
    .unwrap_or_default();
    for due in due {
        let scope = async {
            let ordinary = enrollment(db, &due.enrollment_id).await?;
            if ordinary.is_some() || !repair_enabled {
                Ok(ordinary)
            } else {
                Ok(enrollment_for_lane(db, &due.enrollment_id, true)
                    .await?
                    .filter(|e| e.repair_enabled == 1))
            }
        };
        if !matches!(lane_result("scrub enrollment", scope.await), Some(Some(_))) {
            continue;
        }
        let Some(prior) = lane_result(
            "scrub prior dispatch",
            last_scrub_dispatch(db, &due.reservation_id, &due.ordinal).await,
        ) else {
            continue;
        };
        if prior.as_ref().is_some_and(|p| {
            p.resolved != 1 || now < p.created_at_ms.saturating_add(CURSOR_RETRY_MS)
        }) {
            continue;
        }
        candidates.push((prior.map_or(0, |p| p.created_at_ms), due));
    }
    candidates.sort_by_key(|(last, _)| *last);
    candidates
}

async fn intake_page(env: &Env, db: &D1Database, now: u64) {
    let rows =
        lane_result("intake due page", due_lane(db, "intake", now).await).unwrap_or_default();
    for row in rows {
        let Some(Some(e)) = lane_result(
            "intake enrollment",
            enrollment(db, &row.enrollment_id).await,
        ) else {
            continue;
        };
        let (cycle, cursor) = lane_result(
            "intake page",
            reconcile_intake_page(env, db, &e, &row).await,
        )
        .unwrap_or_else(|| (row.scan_cycle, row.keyset_cursor.clone()));
        if let Some(at) = lane_result("intake cursor clock", common::now(db).await) {
            log_lane(
                "intake cursor",
                advance_lane(db, "intake", &row, cycle, cursor.as_deref(), at).await,
            );
        }
    }
}

async fn repair_page(db: &D1Database, now: u64, enabled: bool) -> Result<Vec<Enrollment>> {
    let mut ready = Vec::new();
    for e in rotate_enrollments(db, "repair", now).await? {
        if enabled && e.repair_enabled == 1 {
            ready.push(e);
        } else {
            // A durable repair cursor survives disarming and continues to
            // reconcile already issued leases and attempts.
            reconcile_enrollment(db, &e, now).await;
        }
    }
    Ok(ready)
}

/// Bounded Cron orchestration after V1 reconciliation. The repair switch
/// adds a separate due page ahead of ordinary admission.
#[allow(
    dead_code,
    reason = "P2-11 wires the separately default-off Worker tick"
)]
pub(crate) async fn tick(env: &Env, db: &D1Database, _now_ms: u64) -> Result<()> {
    log_lane(
        "mandatory abandonment and retirement",
        reconcile_abandonments(env, db).await,
    );
    let Some(now) = lane_result("Control clock", common::now(db).await) else {
        return Ok(());
    };
    // A cursor read or one enrollment's drain cannot block other due
    // pages. Admission-off is not a stop switch for admitted work.
    let enrollments = lane_result(
        "ordinary due page",
        rotate_enrollments(db, "ordinary", now).await,
    )
    .unwrap_or_default();
    for e in &enrollments {
        reconcile_enrollment(db, e, now).await;
    }
    log_lane(
        "expired scrub executions",
        crate::cf_v2_phase1_scrub::shadow::reconcile_expired(db, now).await,
    );
    log_lane(
        "scrub dispatch reconciliation",
        reconcile_scrub_dispatches(db, now).await,
    );
    let policy = TickPolicy::new(
        common::admission_enabled(env),
        lane_result(
            "V1 health",
            crate::cf_v2_phase1_identity::v1_health(db, now).await,
        )
        .map(|health| health.clear()),
    );
    // Independent mandatory integrity lanes remain live even with new
    // admission disabled or unavailable V1 telemetry. Only new executor
    // work/ordinary writes require a positive V1 health observation.
    let scrub_candidates = scrub_page(db, now, common::repair_enabled(env)).await;
    log_lane(
        "drill batch freeze",
        crate::cf_v2_phase1_retirement::shadow_batch::freeze_due(db, &[], now).await,
    );
    let drills = lane_result("drill due page", rotate_enrollments(db, "drill", now).await)
        .unwrap_or_default();
    for e in drills {
        log_lane(
            "drill stale task drain",
            crate::lease_reconciler::drain_stale_shadow_tasks(db, &e.enrollment_id, now, false)
                .await,
        );
        log_lane(
            "drill progression",
            advance_drills(env, db, &e, now, policy.executor_work).await,
        );
    }
    // Mandatory read grants and independent enrollment advancement have
    // bounded pages. D1's loss and publication CAS fences remain the
    // only authority; a shared-lane error cannot cancel either page.
    let scrub = async {
        futures_util::future::join_all(scrub_candidates.into_iter().take(2).map(
            |(_, due)| async move {
                let result =
                    async { dispatch_scrub(env, db, &due, common::now(db).await?).await }.await;
                log_lane("scrub verification", result);
            },
        ))
        .await;
    };
    let repair_enabled = common::repair_enabled(env);
    let repair = lane_result(
        "repair due page",
        repair_page(db, now, repair_enabled).await,
    )
    .unwrap_or_default();
    let ordinary = async {
        let mut enrollments = enrollments;
        for e in repair {
            let ready = lane_result(
                "shadow repair",
                Box::pin(advance_wave_two(env, db, &e, policy)).await,
            );
            if ready == Some(true) {
                enrollments.push(e);
            }
        }
        futures_util::future::join_all(enrollments.iter().map(|e| async move {
            log_lane(
                "existing or new ordinary work",
                advance_enrollment(env, db, e, policy).await,
            );
        }))
        .await;
    };
    if repair_enabled {
        scrub.await;
        Box::pin(ordinary).await;
    } else {
        futures_util::future::join(scrub, Box::pin(ordinary)).await;
    }
    if policy.new_ordinary
        && let Some(at) = lane_result("intake clock", common::now(db).await)
    {
        intake_page(env, db, at).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params};

    fn cursors() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_current_policies(enrollment_id TEXT,activation_seq INTEGER,state TEXT);
          CREATE TABLE v2_shadow_capabilities(enrollment_id TEXT,activation_seq INTEGER,wave INTEGER,repair_enabled INTEGER DEFAULT 0);
          CREATE TABLE v2_shadow_due_cursors(enrollment_id TEXT,lane TEXT,revision INTEGER,scan_cycle INTEGER,keyset_cursor TEXT,
             next_due_at_ms INTEGER,last_selected_at_ms INTEGER,PRIMARY KEY(enrollment_id,lane));").unwrap();
        for id in ["a-held", "b", "c", "d", "e", "f", "wave2"] {
            db.execute(
                "INSERT INTO v2_shadow_current_policies VALUES(?1,1,'active')",
                [id],
            )
            .unwrap();
            db.execute(
                "INSERT INTO v2_shadow_capabilities(enrollment_id,activation_seq,wave) VALUES(?1,1,?2)",
                params![id, if id == "wave2" { 2 } else { 1 }],
            )
            .unwrap();
        }
        db
    }

    #[test]
    fn fair_bounded_rotation_and_cursor_cas() {
        let db = cursors();
        let page = |now: i64| {
            db.execute(SEED_LANE_SQL, params!["ordinary", now, 4])
                .unwrap();
            db.prepare(DUE_LANE_SQL)
                .unwrap()
                .query_map(params!["ordinary", now, 4], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(page(100), ["a-held", "b", "c", "d"]);
        for id in ["a-held", "b", "c", "d"] {
            let advance = || {
                db.execute(
                    ADVANCE_LANE_SQL,
                    params![id, "ordinary", 0, 100, 0, None::<String>, 200],
                )
                .unwrap()
            };
            assert_eq!(advance(), 1);
            assert_eq!(advance(), 0, "stale cursor CAS");
        }
        assert_eq!(page(110), ["e", "f"]);
        assert_eq!(page(210), ["e", "f", "a-held", "b"]);
    }

    // A disposable minimal SQL projection isolates the exact production
    // readiness and outbox predicates. The repository's migrated fixture
    // independently proves the real terminal CAS and claim release.
    fn abandonment() -> Connection {
        let db = cursors();
        db.execute_batch("CREATE TABLE v2_shadow_generations(enrollment_id TEXT,reservation_id TEXT,generation_seq INTEGER,activation_seq INTEGER,state TEXT,kind TEXT);
          CREATE TABLE v2_shadow_abandonment_intents(reservation_id TEXT,reason TEXT,incident_id TEXT,audit_reason TEXT,fenced_at_ms INTEGER);
          CREATE TABLE v2_shadow_task_specs(reservation_id TEXT,task_id TEXT,kind TEXT,enrollment_id TEXT,side_spec_json TEXT);
          CREATE TABLE v2_shadow_drill_batches(batch_id TEXT,captured_at_ms INTEGER);
          CREATE TABLE v2_shadow_drill_targets(batch_id TEXT,reservation_id TEXT,proof_id TEXT);
          CREATE TABLE v2_shadow_loss_incidents(incident_id TEXT,affected_reservation_id TEXT,affected_proof_id TEXT,confirmed_at_ms INTEGER);
          CREATE TABLE tasks(task_id TEXT,state TEXT,lease_expires_at_ms INTEGER);
          CREATE TABLE task_attempts(task_id TEXT,finished_at_ms INTEGER,lease_expires_at_ms INTEGER,max_granted_lease_expires_at_ms INTEGER);
          CREATE TABLE v2_shadow_attempts(attempt_id TEXT,reservation_id TEXT,state TEXT);
          CREATE TABLE v2_shadow_attempt_reconciliations(attempt_id TEXT,evidence_sha256_hex TEXT);
          CREATE TABLE v2_shadow_attempt_grants(grant_id TEXT,reservation_id TEXT,expires_at_ms INTEGER,attempt_id TEXT,grant_revision INTEGER,binding_sha256_hex TEXT);
          CREATE TABLE v2_shadow_grant_reconciliations(grant_id TEXT);
          CREATE TABLE v2_shadow_dispatch_outbox(enrollment_id TEXT,operation_id TEXT,reservation_id TEXT,kind TEXT,request_sha256_hex TEXT);
          CREATE TABLE v2_shadow_dispatch_attempts(enrollment_id TEXT,operation_id TEXT,dispatch_seq INTEGER);
          CREATE TABLE v2_shadow_dispatch_results(enrollment_id TEXT,operation_id TEXT,dispatch_seq INTEGER,outcome TEXT);
          CREATE TABLE v2_shadow_dispatch_reconciliations(enrollment_id TEXT,operation_id TEXT,dispatch_seq INTEGER,outcome TEXT);
          INSERT INTO v2_shadow_generations VALUES('a-held','r',2,1,'reserved','ordinary');
          INSERT INTO v2_shadow_abandonment_intents VALUES('r','repair_preemption','loss','exact confirmed loss',10);
          INSERT INTO v2_shadow_task_specs VALUES('r','t','stage','a-held','{}'),('head','drill','drill','a-held',json_object('assignment',json_object('batch',json_object('batch_id','frozen'))));
          INSERT INTO v2_shadow_drill_batches VALUES('frozen',5);
          INSERT INTO v2_shadow_drill_targets VALUES('frozen','lost','proof');
          INSERT INTO v2_shadow_loss_incidents VALUES('loss','lost','proof',10);
          INSERT INTO tasks VALUES('drill','running',70);
          INSERT INTO task_attempts VALUES('drill',NULL,70,80);
          INSERT INTO tasks VALUES('t','running',20);
          INSERT INTO task_attempts VALUES('t',NULL,20,50);
          INSERT INTO v2_shadow_attempts VALUES('a','r','live');
          INSERT INTO v2_shadow_attempt_grants VALUES('grant-a','r',60,'a',1,'grant-digest');
          INSERT INTO v2_shadow_dispatch_outbox VALUES('a-held','dispatch-a','r','seal','intent-digest');
          INSERT INTO v2_shadow_dispatch_attempts VALUES('a-held','dispatch-a',1);").unwrap();
        db
    }

    #[test]
    fn preemption_waits_for_all_horizons_reconciliations_and_exact_incident() {
        let db = abandonment();
        let ready = |now: i64| {
            db.prepare(RECONCILED_ABANDONMENT_SQL)
                .unwrap()
                .query_row(params!["a-held", "r", now], |r| {
                    Ok((
                        r.get::<_, String>("reason")?,
                        r.get::<_, String>("incident_id")?,
                        r.get::<_, String>("audit_reason")?,
                    ))
                })
                .ok()
        };
        assert!(ready(100).is_none());
        db.execute_batch(
            "UPDATE tasks SET state='cancelled',lease_expires_at_ms=NULL WHERE task_id='t';
            UPDATE task_attempts SET finished_at_ms=30 WHERE task_id='t';
            UPDATE v2_shadow_attempts SET state='dead';
            INSERT INTO v2_shadow_attempt_reconciliations VALUES('a','uncertain');",
        )
        .unwrap();
        assert!(ready(100).is_none(), "grant missing reconciliation");
        db.execute_batch(
            "INSERT INTO v2_shadow_grant_reconciliations VALUES('grant-a');
            INSERT INTO v2_shadow_dispatch_results VALUES('a-held','dispatch-a',1,'unknown');",
        )
        .unwrap();
        assert!(ready(100).is_none(), "unknown dispatch not reconciled");
        db.execute_batch("INSERT INTO v2_shadow_dispatch_reconciliations VALUES('a-held','dispatch-a',1,'rejected');").unwrap();
        assert!(ready(49).is_none(), "previous max-granted lease");
        assert!(ready(59).is_none(), "grant not yet expired");
        assert!(ready(60).is_none(), "fenced frozen drill still running");
        db.execute_batch(
            "UPDATE tasks SET state='cancelled',lease_expires_at_ms=NULL WHERE task_id='drill';
            UPDATE task_attempts SET finished_at_ms=70 WHERE task_id='drill';",
        )
        .unwrap();
        assert!(ready(79).is_none(), "frozen drill max-granted horizon");
        assert_eq!(
            ready(80),
            Some((
                "repair_preemption".into(),
                "loss".into(),
                "exact confirmed loss".into()
            ))
        );
    }

    #[test]
    fn reconstruction_waits_only_for_exact_superseded_occupancy_absence() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_occupancy(reservation_id,ordinal,attempt_set_revision,released_at_ms);
           INSERT INTO v2_shadow_occupancy VALUES
             ('r','D0',1,NULL),('r','D0',2,NULL),('r','R0',1,NULL),('other','D0',1,NULL);").unwrap();
        let ready = || {
            db.query_row(RECONSTRUCTION_ABSENT_SQL, params!["r", "D0", 3], |r| {
                r.get::<_, i64>(0)
            })
            .is_ok()
        };
        assert!(!ready());
        db.execute("UPDATE v2_shadow_occupancy SET released_at_ms=60 WHERE reservation_id='r' AND ordinal='D0' AND attempt_set_revision=1",[]).unwrap();
        assert!(!ready());
        db.execute("UPDATE v2_shadow_occupancy SET released_at_ms=61 WHERE reservation_id='r' AND ordinal='D0' AND attempt_set_revision=2",[]).unwrap();
        assert!(ready());
    }

    #[test]
    fn successor_selection_waits_for_preemption_and_skips_a_held_archive() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_loss_incidents(incident_id,enrollment_id,affected_reservation_id,affected_proof_id,kind,confirmed_at_ms);
          CREATE TABLE v2_shadow_generations(reservation_id,generation_seq,state,archive_id,kind,repair_incident_id);
          CREATE TABLE v2_shadow_repair_authorities(reservation_id,original_window_reservation_id);
          CREATE TABLE v2_shadow_incident_resolutions(incident_id);
          CREATE TABLE v2_shadow_supersession_links(incident_id);
          CREATE TABLE v2_shadow_open_holds(enrollment_id,kind);
          CREATE TABLE v2_shadow_successor_capacity(singleton,reservation_id);
          INSERT INTO v2_shadow_successor_capacity VALUES(1,NULL);
          INSERT INTO v2_shadow_generations VALUES('a-old',4,'committed','a','ordinary',NULL),('a-live',6,'reserved','a','ordinary',NULL),('b-old',1,'committed','b','ordinary',NULL);
          INSERT INTO v2_shadow_loss_incidents VALUES('loss-a','a','a-old','proof-a','committed_loss',1),('loss-b','b','b-old','proof-b','committed_loss',2);").unwrap();
        let target = |e| {
            db.query_row(NEXT_SUCCESSOR_SQL, [e], |r| {
                r.get::<_, String>("incident_id")
            })
            .ok()
        };
        assert_eq!(target("a"), None);
        assert_eq!(target("b").as_deref(), Some("loss-b"));
        db.execute(
            "UPDATE v2_shadow_generations SET state='abandoned' WHERE reservation_id='a-live'",
            [],
        )
        .unwrap();
        assert_eq!(target("a").as_deref(), Some("loss-a"));
        let abandoned = || {
            db.query_row(
                PRIOR_ABANDONED_SUCCESSORS_SQL,
                params!["a", 6, "loss-a"],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(abandoned(), 0);
        db.execute("INSERT INTO v2_shadow_generations VALUES('a-repair',6,'abandoned','a','successor_repair','loss-a')", []).unwrap();
        assert_eq!(abandoned(), 1);
        assert_eq!(target("a").as_deref(), Some("loss-a"));
        db.execute("INSERT INTO v2_shadow_open_holds VALUES('a','source')", [])
            .unwrap();
        assert_eq!(target("a"), None);
        assert_eq!(target("b").as_deref(), Some("loss-b"));
    }

    #[test]
    fn confirmed_loss_retires_only_the_failed_retry_hold_for_the_fenced_drill() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_open_holds(hold_id,enrollment_id,kind,scope_digest_hex,opened_at_ms);
          CREATE TABLE v2_shadow_hold_releases(hold_id,evidence_sha256_hex,released_at_ms,actor,audit_reason);
          CREATE TABLE v2_shadow_task_specs(enrollment_id,kind,side_spec_json);
          CREATE TABLE v2_shadow_drill_batches(batch_id,enrollment_id,captured_at_ms);
          CREATE TABLE v2_shadow_drill_batch_seals(batch_id);
          CREATE TABLE v2_shadow_drill_targets(batch_id,reservation_id,proof_id);
          CREATE TABLE v2_shadow_drill_batch_completions(batch_id);
          CREATE TABLE v2_shadow_loss_incidents(incident_id,enrollment_id,kind,affected_reservation_id,affected_proof_id,confirmed_at_ms,evidence_sha256_hex);
          CREATE TABLE v2_shadow_incident_resolutions(incident_id);
          CREATE TABLE v2_shadow_integrity_holds(enrollment_id,open_incidents,drill_hold);
          INSERT INTO v2_shadow_open_holds VALUES('shadow-lane-failed','e','integrity','exact',10),('shadow-lane-unrelated','e','integrity','other',10);
          INSERT INTO v2_shadow_task_specs VALUES('e','drill',json_object('lane_scope_sha256_hex','exact','assignment',json_object('batch',json_object('batch_id','batch'))));
          INSERT INTO v2_shadow_drill_batches VALUES('batch','e',5);
          INSERT INTO v2_shadow_drill_batch_seals VALUES('batch');
          INSERT INTO v2_shadow_drill_targets VALUES('batch','lost','proof');
          INSERT INTO v2_shadow_integrity_holds VALUES('e',1,1);").unwrap();
        let advance = || {
            db.execute(SUPERSEDED_DRILL_HOLD_SQL, params!["e", 20])
                .unwrap()
        };
        assert_eq!(advance(), 0);
        db.execute("INSERT INTO v2_shadow_loss_incidents VALUES('loss','e','committed_loss','lost','proof',8,'verified-loss')", []).unwrap();
        assert_eq!(advance(), 1);
        let released: (String, String) = db
            .query_row(
                "SELECT hold_id,evidence_sha256_hex FROM v2_shadow_hold_releases",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            released,
            ("shadow-lane-failed".into(), "verified-loss".into())
        );
        let ordinary_open: i64 = db.query_row("SELECT (open_incidents=0 AND drill_hold=0) FROM v2_shadow_integrity_holds WHERE enrollment_id='e'", [], |r| r.get(0)).unwrap();
        assert_eq!(ordinary_open, 0);
    }

    #[test]
    fn repair_cursor_requires_initial_capability_and_remains_due_for_drain() {
        let db = cursors();
        db.execute(
            "UPDATE v2_shadow_capabilities SET wave=2 WHERE enrollment_id='b'",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_shadow_capabilities SET repair_enabled=1 WHERE enrollment_id='wave2'",
            [],
        )
        .unwrap();
        assert_eq!(
            db.execute(SEED_LANE_SQL, params!["repair", 100, 4])
                .unwrap(),
            1
        );
        let mut due = db.prepare(DUE_LANE_SQL).unwrap();
        let mut query = |lane| due.query_row(params![lane, 100, 4], |r| r.get::<_, String>(0));
        assert_eq!(query("repair").unwrap(), "wave2");
        db.execute("UPDATE v2_shadow_capabilities SET repair_enabled=0", [])
            .unwrap();
        assert_eq!(query("repair").unwrap(), "wave2");
        assert_eq!(
            db.execute(SEED_LANE_SQL, params!["repair", 100, 4])
                .unwrap(),
            0
        );
    }

    #[test]
    fn mandatory_abandonment_drains_wave_two_in_fair_bounded_pages() {
        let db = abandonment();
        db.execute_batch(
            "UPDATE v2_shadow_capabilities SET wave=2 WHERE enrollment_id IN ('b','c');
             INSERT INTO v2_shadow_generations VALUES
               ('b','preempted',2,1,'reserved','ordinary'),
               ('c','unfenced',2,1,'reserved','successor_repair'),
               ('wave2','successor',3,1,'reserved','successor_repair');
             INSERT INTO v2_shadow_abandonment_intents VALUES
               ('preempted','repair_preemption','loss-b','exact confirmed loss',10),
               ('successor','missing_source',NULL,'exact source unavailable',10);",
        )
        .unwrap();
        let page = |now| {
            db.execute(SEED_ABANDONMENT_CURSORS_SQL, params![now, 2])
                .unwrap();
            db.prepare(DUE_ABANDONMENTS_SQL)
                .unwrap()
                .query_map(params![now, 2], |row| row.get::<_, String>("enrollment_id"))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(page(100), ["a-held", "b"]);
        for enrollment in ["a-held", "b"] {
            assert_eq!(
                db.execute(
                    ADVANCE_ABANDONMENT_CURSOR_SQL,
                    params![enrollment, 0, 100, 160],
                )
                .unwrap(),
                1
            );
        }
        assert_eq!(page(110), ["wave2"]);
        for (enrollment, reservation, expected) in [
            ("b", "preempted", "repair_preemption"),
            ("wave2", "successor", "missing_source"),
        ] {
            let reason: String = db
                .query_row(
                    RECONCILED_ABANDONMENT_SQL,
                    params![enrollment, reservation, 110],
                    |row| row.get("reason"),
                )
                .unwrap();
            assert_eq!(reason, expected);
        }
    }

    #[test]
    fn lost_response_and_crash_between_unknown_and_reconciliation_are_replayable() {
        let db = abandonment();
        db.execute_batch("UPDATE v2_shadow_attempts SET state='dead';
          INSERT INTO v2_shadow_attempt_reconciliations VALUES('a','uncertain');
          INSERT INTO v2_shadow_dispatch_outbox VALUES('a-held','issue-grant-a','r','grant','grant-intent');
          INSERT INTO v2_shadow_dispatch_attempts VALUES('a-held','issue-grant-a',1);").unwrap();
        let pending = || {
            db.prepare(RECONCILE_ATTEMPT_DISPATCHES_SQL)
                .unwrap()
                .query_map(["r"], |r| r.get::<_, String>("operation_id"))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(pending(), ["dispatch-a", "issue-grant-a"]);
        db.execute_batch(
            "INSERT INTO v2_shadow_dispatch_results VALUES('a-held','dispatch-a',1,'unknown');
          INSERT INTO v2_shadow_dispatch_results VALUES('a-held','issue-grant-a',1,'applied');",
        )
        .unwrap();
        assert_eq!(pending(), ["dispatch-a"]);
        db.execute_batch("INSERT INTO v2_shadow_dispatch_reconciliations VALUES('a-held','dispatch-a',1,'rejected');").unwrap();
        assert!(pending().is_empty());
    }

    #[test]
    fn durable_scrub_intent_without_issued_grant_is_reconciled_at_deadline() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_dispatch_outbox(enrollment_id TEXT,operation_id TEXT,deadline_ms INTEGER,request_sha256_hex TEXT,kind TEXT);
          CREATE TABLE v2_shadow_dispatch_results(enrollment_id TEXT,operation_id TEXT,dispatch_seq INTEGER,outcome TEXT);
          CREATE TABLE v2_shadow_dispatch_reconciliations(enrollment_id TEXT,operation_id TEXT,dispatch_seq INTEGER,outcome TEXT);
          CREATE TABLE v2_shadow_scrub_executions(scrub_id TEXT,expires_at_ms INTEGER);
          CREATE TABLE v2_shadow_scrub_results(scrub_id TEXT,outcome TEXT,receipt_sha256_hex TEXT);
          INSERT INTO v2_shadow_dispatch_outbox VALUES('e','pre-grant',200,'digest','scrub'),('e','lost-ack',300,'digest','scrub');
          INSERT INTO v2_shadow_scrub_executions VALUES('lost-ack',300);
          INSERT INTO v2_shadow_scrub_results VALUES('lost-ack','verified','receipt');").unwrap();
        let due = |now: i64| {
            db.prepare(PENDING_SCRUB_DISPATCHES_SQL)
                .unwrap()
                .query_map([now], |r| r.get::<_, String>("operation_id"))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(due(199), ["lost-ack"]);
        assert_eq!(due(200), ["pre-grant", "lost-ack"]);
    }
}

#[cfg(test)]
mod review_regressions {
    use super::*;
    use rusqlite::{Connection, params};

    #[test]
    fn admission_off_only_stops_new_ordinary_and_intake_at_clear_v1_health() {
        let off = TickPolicy::new(false, Some(true));
        assert!(
            off.executor_work,
            "existing reserve, marker, anchor and drill executor work continues"
        );
        assert!(
            !off.new_ordinary,
            "new prepare, reservation and intake remain disabled"
        );
        assert_eq!(
            TickPolicy::new(true, Some(true)),
            TickPolicy {
                executor_work: true,
                new_ordinary: true
            }
        );
        assert_eq!(
            TickPolicy::new(true, None),
            TickPolicy {
                executor_work: false,
                new_ordinary: false
            }
        );
        assert_eq!(
            TickPolicy::new(true, Some(false)),
            TickPolicy {
                executor_work: false,
                new_ordinary: false
            }
        );
    }

    #[test]
    fn shared_lane_errors_do_not_abort_other_enrollments_or_integrity_pages() {
        // Production tick uses these same isolation boundaries before
        // independently selecting each mandatory page and each enrollment.
        let failed = || invalid("synthetic unavailable retirement fence");
        log_lane("retirement", Err::<(), _>(failed()));
        let ordinary =
            lane_result("ordinary cursor", Err::<Vec<&str>, _>(failed())).unwrap_or_default();
        assert!(ordinary.is_empty());
        let mut progressed = Vec::new();
        for lane in [
            "scrub reconciliation",
            "scrub verification",
            "drill freeze",
            "drill a",
            "drill b",
            "other enrollment",
        ] {
            if lane_result(lane, Ok(lane)).is_some() {
                progressed.push(lane);
            }
        }
        assert_eq!(progressed.len(), 6);
        let v1 = lane_result("V1 health", Err::<bool, _>(failed()));
        assert!(!TickPolicy::new(true, v1).executor_work);
        assert!(lane_result("mandatory evidence reconciliation", Ok(true)).unwrap());
    }

    #[test]
    fn selected_poll_rotates_oldest_unserved_enrollment_and_preserves_admission_and_body_fences() {
        let (db, now) = crate::task_lease_repository::shadow_test_fixture::db();
        db.execute_batch("ALTER TABLE task_attempts ADD COLUMN leased_at_ms INTEGER;
            INSERT INTO v2_shadow_current_policies VALUES('b',1,'active',1);
            INSERT INTO v2_shadow_capabilities VALUES('b',1,1,1,1,0);
            INSERT INTO v2_shadow_budget_open VALUES('b');
            INSERT INTO v2_shadow_fresh_keyring VALUES('b');
            INSERT INTO v2_shadow_fresh_sink VALUES('b',1);
            INSERT INTO v2_shadow_generations VALUES('r-a','ordinary',1,'committed'),('r-b','ordinary',1,'committed');
            INSERT INTO executor_work_kinds VALUES('hawk','v2.shadow.marker',1,1),('hawk','v2.shadow.anchor',1,1);
            UPDATE v2_shadow_live_work_specs SET side_spec_json=json_set(side_spec_json,'$.action','prepare') WHERE task_id='t';
            INSERT INTO v2_shadow_live_work_specs VALUES('b-marker','marker','b','r-b',NULL,NULL,
              json_object('activation_seq',1,'action','marker_sign'),'digest-b','hawk',1);
            INSERT INTO v2_shadow_live_work_specs VALUES('a-past','marker','e','r-a',NULL,NULL,
              json_object('activation_seq',1,'action','marker_sign'),'digest-a','hawk',1);").unwrap();
        db.execute("INSERT INTO tasks VALUES('b-marker','v2.shadow.marker','b','hawk',1,'digest-b','p',0,'pending',?1,?2,?1,NULL,NULL)",
            params![now,now+100_000]).unwrap();
        db.execute(
            "INSERT INTO task_attempts VALUES('a-past',1,'hawk',1,'hash',?1,?1,?1,?1)",
            [now - 100],
        )
        .unwrap();
        let page = |admission: i64, body: i64| {
            db.prepare(&selected_work_sql(false))
                .unwrap()
                .query_map(params!["hawk", 1, now, admission, body], |r| {
                    r.get::<_, String>("task_id")
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(page(1, 1), ["b-marker", "t"]);
        assert_eq!(
            page(0, 1),
            ["b-marker"],
            "admission off preserves existing marker work"
        );
        assert_eq!(
            page(1, 0),
            ["b-marker"],
            "a long prepare cannot monopolize signing"
        );
        // The shared custody executor also alternates based on the last
        // actual lease, not on task kind or a client's requested identity.
        db.execute_batch("UPDATE v2_shadow_live_work_specs SET kind='anchor',reservation_id='r-a',proposed_reservation_id=NULL,
              side_spec_json=json_object('activation_seq',1,'action','anchor_export') WHERE task_id='t';
            UPDATE tasks SET task_kind='v2.shadow.anchor' WHERE task_id='t';
            UPDATE v2_shadow_live_work_specs SET kind='anchor',side_spec_json=json_object('activation_seq',1,'action','anchor_export') WHERE task_id='b-marker';
            UPDATE tasks SET task_kind='v2.shadow.anchor' WHERE task_id='b-marker';").unwrap();
        assert_eq!(page(0, 0), ["b-marker", "t"]);
        db.execute(
            "INSERT INTO task_attempts VALUES('b-marker',1,'hawk',1,'hash',?1,?1,?1,?1)",
            [now - 1],
        )
        .unwrap();
        assert_eq!(page(0, 0), ["t", "b-marker"]);
    }

    fn retry_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_task_specs(task_id TEXT,enrollment_id TEXT,reservation_id TEXT,proposed_reservation_id TEXT,kind TEXT,
            side_spec_json TEXT,member_root_sha256_hex TEXT,side_spec_sha256_hex TEXT,selected_executor_id TEXT,selected_executor_generation INTEGER);
          CREATE TABLE tasks(task_id TEXT,state TEXT,created_at_ms INTEGER,updated_at_ms INTEGER,attempt_count INTEGER);
          CREATE TABLE v2_shadow_holds(hold_id TEXT PRIMARY KEY,enrollment_id TEXT,kind TEXT,scope_digest_hex TEXT,opened_at_ms INTEGER,actor TEXT,audit_reason TEXT);
          CREATE TABLE v2_shadow_hold_releases(hold_id TEXT PRIMARY KEY,released_at_ms INTEGER);
          CREATE VIEW v2_shadow_open_holds AS SELECT h.* FROM v2_shadow_holds h WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_hold_releases x WHERE x.hold_id=h.hold_id);
          CREATE TRIGGER v2_shadow_holds_no_replace BEFORE INSERT ON v2_shadow_holds WHEN EXISTS(SELECT 1 FROM v2_shadow_holds WHERE hold_id=NEW.hold_id)
            BEGIN SELECT RAISE(ABORT,'shadow hold rejects replacement'); END;
          CREATE TABLE v2_shadow_drill_receipts(receipt_id TEXT,batch_id TEXT,mode TEXT,custody_domain TEXT);
          CREATE TABLE v2_shadow_drill_seals(receipt_id TEXT);
          CREATE TABLE v2_shadow_drill_targets(batch_id TEXT,reservation_id TEXT,proof_id TEXT);
          CREATE TABLE v2_shadow_drill_generation_evidence(receipt_id TEXT,reservation_id TEXT,proof_id TEXT,disposition TEXT);
          CREATE TABLE task_attempts(task_id TEXT,attempt INTEGER,executor_id TEXT,executor_generation INTEGER,lease_token_hash_hex TEXT,outcome TEXT,finished_at_ms INTEGER);
          CREATE TABLE task_events(task_id TEXT,attempt INTEGER,event_kind TEXT,body_json TEXT,event_at_ms INTEGER);
          CREATE TABLE v2_shadow_work_results(task_id TEXT,attempt INTEGER,disposition TEXT,result_digest_hex TEXT);
          CREATE TABLE v2_shadow_task_lease_bindings(task_id TEXT,attempt INTEGER,reservation_id TEXT,proposed_reservation_id TEXT,side_spec_sha256_hex TEXT,lease_token_hash_hex TEXT);").unwrap();
        db
    }

    fn retry_history(db: &Connection, scope: &str) -> Vec<RetryHistory> {
        db.prepare(LANE_RETRY_HISTORY_SQL)
            .unwrap()
            .query_map(
                params![
                    "a",
                    "r",
                    "drill:batch:api",
                    scope,
                    LANE_FAILURE_LIMIT.cast_signed()
                ],
                |r| {
                    Ok(RetryHistory {
                        page: r.get::<_, i64>(0)?.cast_unsigned(),
                        task_id: r.get(1)?,
                        updated_at_ms: r.get::<_, i64>(2)?.cast_unsigned(),
                        outcome: r.get::<_, i64>(3)?.cast_unsigned(),
                    })
                },
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    fn genuine_failure(db: &Connection, task: &str, at: i64) {
        db.execute(
            "INSERT INTO task_attempts VALUES(?1,1,'hawk',1,'token','failed',?2)",
            params![task, at],
        )
        .unwrap();
        db.execute("INSERT INTO task_events VALUES(?1,1,'shadow_work_failure',json_object('code','assigned_work_failed','result_digest_hex',?1),?2)",params![task,at]).unwrap();
        db.execute(
            "INSERT INTO v2_shadow_work_results VALUES(?1,1,'reconciliation_only',?1)",
            [task],
        )
        .unwrap();
    }

    #[test]
    fn durable_consecutive_failures_back_off_then_hold_exact_lane_until_audited_release() {
        let db = retry_db();
        let scope = "scope-a";
        let doc = json!({"lane_key":"drill:batch:api","assignment":{"receipt_id":"receipt","batch":{"batch_id":"batch"},"mode":"api"},
            "custody":{"domain":"offline"}});
        for n in 1_u64..=LANE_FAILURE_LIMIT {
            let id = format!("failure-{n}");
            let state = if n == LANE_FAILURE_LIMIT {
                "committed"
            } else {
                "failed"
            };
            db.execute(
                "INSERT INTO tasks VALUES(?1,?2,?3,?3,1)",
                params![id, state, (n * 1000).cast_signed()],
            )
            .unwrap();
            db.execute("INSERT INTO v2_shadow_task_specs VALUES(?1,'a','r',NULL,'drill',?2,'members','side','hawk',1)",params![id,doc.to_string()]).unwrap();
            if state == "failed" {
                genuine_failure(&db, &id, (n * 1000).cast_signed());
            }
            let history = retry_history(&db, scope);
            assert_eq!(history.iter().filter(|row| row.page == 0).count() as u64, n);
            if n < LANE_FAILURE_LIMIT {
                let due = n * 1000 + RETRY_BASE_MS * (1_u64 << (n - 1));
                assert_eq!(
                    retry_decision(&history, due - 1),
                    RetryDecision::WaitUntil(due)
                );
                assert_eq!(retry_decision(&history, due), RetryDecision::Ready);
            } else {
                assert_eq!(
                    retry_decision(&history, 1_000_000),
                    RetryDecision::Hold,
                    "accepted nonqualifying drill is still failure"
                );
            }
        }
        let open = || {
            db.execute(OPEN_LANE_HOLD_SQL, params!["hold-a", "a", scope, 10_000])
                .unwrap()
        };
        assert_eq!(open(), 1);
        assert_eq!(open(), 0, "append-only hold replay is harmless");
        let held = |enrollment: &str, scope: &str, proposed: i64| {
            db.query_row(LANE_HELD_SQL, params![enrollment, scope, proposed], |r| {
                r.get::<_, i64>(0)
            })
            .is_ok()
        };
        assert!(held("a", scope, 0));
        assert!(held("a", "new-ordinary", 1));
        assert!(!held("a", "unrelated-integrity", 0));
        assert!(!held("b", scope, 1));
        db.execute(
            "INSERT INTO v2_shadow_hold_releases VALUES('hold-a',11000)",
            [],
        )
        .unwrap();
        assert!(!held("a", scope, 0));
        assert!(
            retry_history(&db, scope).is_empty(),
            "audited release starts a new finite failure budget"
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM v2_shadow_holds", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn routine_lease_expiries_gate_drains_and_never_leased_tasks_only_back_off() {
        let db = retry_db();
        let doc = json!({"lane_key":"drill:batch:api"});
        let insert = |id: &str, state: &str, attempt: i64, at: i64| {
            db.execute(
                "INSERT INTO tasks VALUES(?1,?2,?3,?3,?4)",
                params![id, state, at, attempt],
            )
            .unwrap();
            db.execute("INSERT INTO v2_shadow_task_specs VALUES(?1,'a','r',NULL,'prepare',?2,'members','side','hawk',1)",params![id,doc.to_string()]).unwrap();
        };
        for n in 1_i64..=12 {
            let id = format!("interruption-{n}");
            match n % 3 {
                0 => insert(&id, "failed", 0, n),
                1 => {
                    insert(&id, "failed", 1, n);
                    db.execute("INSERT INTO task_attempts VALUES(?1,1,'hawk',1,'token','lease_expired',?2)",params![id,n]).unwrap();
                }
                _ => insert(&id, "cancelled", 1, n),
            }
            let history = retry_history(&db, "scope");
            assert!(history.iter().all(|r| r.page == 0 && r.outcome == 2));
            let delay = RETRY_BASE_MS * (1_u64 << (n.min(LANE_FAILURE_LIMIT.cast_signed()) - 1));
            let due = n.cast_unsigned() + delay;
            assert_eq!(
                retry_decision(&history, due - 1),
                RetryDecision::WaitUntil(due)
            );
            assert_eq!(retry_decision(&history, due), RetryDecision::Ready);
        }
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM v2_shadow_holds", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        for n in 1_i64..=4 {
            let id = format!("genuine-{n}");
            insert(&id, "failed", 1, 20 + n * 2);
            genuine_failure(&db, &id, 20 + n * 2);
            // Unrelated V1/gate interruptions are neutral, not progress.
            insert(&format!("yield-{n}"), "cancelled", 1, 21 + n * 2);
            let decision = retry_decision(&retry_history(&db, "scope"), 1_000_000);
            assert_eq!(
                decision,
                if n == 4 {
                    RetryDecision::Hold
                } else {
                    RetryDecision::Ready
                }
            );
        }
        assert_eq!(
            db.execute(
                OPEN_LANE_HOLD_SQL,
                params!["shadow-lane-test", "a", "scope", 1_000_000]
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn exact_sealed_qualified_drill_resets_failure_streak_but_partial_or_unsealed_evidence_does_not()
     {
        let db = retry_db();
        let doc = json!({"lane_key":"drill:batch:api","assignment":{"receipt_id":"receipt","batch":{"batch_id":"batch"},"mode":"api"},
            "custody":{"domain":"offline"}});
        db.execute(
            "INSERT INTO tasks VALUES('old','failed',1,1,1),('new','committed',2,2,1)",
            [],
        )
        .unwrap();
        genuine_failure(&db, "old", 1);
        for task in ["old", "new"] {
            db.execute("INSERT INTO v2_shadow_task_specs VALUES(?1,'a','r',NULL,'drill',?2,'members','side','hawk',1)",params![task,doc.to_string()]).unwrap();
        }
        db.execute_batch("INSERT INTO v2_shadow_drill_receipts VALUES('receipt','batch','api','offline');
          INSERT INTO v2_shadow_drill_targets VALUES('batch','window1','p1'),('batch','window2','p2');
          INSERT INTO v2_shadow_drill_generation_evidence VALUES('receipt','window1','p1','qualified');").unwrap();
        assert_eq!(retry_history(&db, "scope")[0].outcome, 1);
        db.execute("INSERT INTO v2_shadow_drill_seals VALUES('receipt')", [])
            .unwrap();
        assert_eq!(
            retry_history(&db, "scope")[0].outcome,
            1,
            "partial receipt is not qualification"
        );
        db.execute("INSERT INTO v2_shadow_drill_generation_evidence VALUES('receipt','window2','p2','qualified')",[]).unwrap();
        assert_eq!(retry_history(&db, "scope")[0].outcome, 0);
        assert_eq!(
            retry_decision(&retry_history(&db, "scope"), 3),
            RetryDecision::Ready
        );
    }

    #[test]
    fn exact_pre_reservation_missing_source_event_opens_immediate_idempotent_source_hold() {
        let db = retry_db();
        db.execute_batch("INSERT INTO tasks VALUES('prepare','failed',1,10,1),('late','cancelled',1,10,1),('wrong','failed',1,10,1),('stage','failed',1,10,1);
          INSERT INTO v2_shadow_task_specs VALUES
            ('prepare','a',NULL,'proposed','prepare',json_object('action','prepare'),'members','side','hawk',1),
            ('late','b',NULL,'late-proposed','prepare',json_object('action','prepare'),'members','side','hawk',1),
            ('wrong','b',NULL,'wrong-proposed','prepare',json_object('action','prepare'),'members','side','hawk',1),
            ('stage','b','actual',NULL,'stage',json_object('action','stage'),'members','side','hawk',1);
          INSERT INTO task_attempts VALUES('prepare',1,'hawk',1,'token','failed',10),('late',1,'hawk',1,'token','failed',10),
            ('wrong',1,'hawk',1,'token','failed',10),('stage',1,'hawk',1,'token','failed',10);
          INSERT INTO v2_shadow_task_lease_bindings VALUES('prepare',1,NULL,'proposed','side','token'),
            ('late',1,NULL,'late-proposed','side','token'),('wrong',1,NULL,'wrong-proposed','side','token'),('stage',1,'actual',NULL,'side','token');
          INSERT INTO task_events VALUES
            ('prepare',1,'shadow_work_failure',json_object('code','missing_source','result_digest_hex','exact'),10),
            ('wrong',1,'shadow_work_failure',json_object('code','missing_source','result_digest_hex','changed'),10),
            ('stage',1,'shadow_work_failure',json_object('code','missing_source','result_digest_hex','stage'),10);
          INSERT INTO v2_shadow_work_results VALUES('prepare',1,'reconciliation_only','exact'),('late',1,'reconciliation_only','late'),
            ('wrong',1,'reconciliation_only','original'),('stage',1,'reconciliation_only','stage');").unwrap();
        let immediate = || {
            db.execute(
                PRE_RESERVATION_SOURCE_HOLD_SQL,
                params![Some("prepare"), Some(1), None::<String>, 1],
            )
            .unwrap()
        };
        assert_eq!(immediate(), 1);
        assert_eq!(immediate(), 0);
        let held = db
            .query_row(
                "SELECT enrollment_id,kind,scope_digest_hex FROM v2_shadow_holds",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(held, ("a".into(), "source".into(), "members".into()));
        assert!(
            db.query_row(LANE_HELD_SQL, params!["a", "any-proposed", 1], |r| r
                .get::<_, i64>(0))
                .is_ok()
        );
        assert_eq!(
            db.execute(
                PRE_RESERVATION_SOURCE_HOLD_SQL,
                params![None::<String>, None::<i64>, Some("b"), 4]
            )
            .unwrap(),
            0,
            "late, changed and post-reservation callbacks cannot open pre-reservation holds"
        );
    }
}

#[cfg(test)]
mod audited_release_tests {
    use super::*;
    use rusqlite::{Connection, params};

    fn migrated_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        let mut migrations =
            std::fs::read_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("sql"))
                .collect::<Vec<_>>();
        migrations.sort();
        for migration in migrations {
            db.execute_batch(&std::fs::read_to_string(migration).unwrap())
                .unwrap();
        }
        // The real enrollment/hold/release triggers and foreign keys
        // remain enabled. No production state or key rows are accessed.
        db.execute_batch("PRAGMA foreign_keys=ON;
          INSERT INTO sources VALUES('fixture-hl','Fixture Hyperliquid','hyperliquid','active',1,1);
          INSERT INTO datasets(dataset_id,source_id,name,source_region,sync_policy_json,policy_generation,status,created_at_ms,updated_at_ms)
            VALUES('fixture-raw','fixture-hl','Fixture Raw','hawk','{}',1,'active',1,1),
                  ('fixture-shadow','fixture-hl','Fixture Shadow','hawk','{}',1,'active',1,1);
          INSERT INTO executors(executor_id,name,kind,provider,source_region,failure_domain,generation,status,capabilities_digest_hex,last_observed_at_ms,created_at_ms,updated_at_ms)
            VALUES('fixture-hawk','Fixture Hawk','hawk','hawk','hawk','host',1,'ready',printf('%064d',1),1,1,1);
          INSERT INTO segment_stream_sources(stream_id,dataset_id,source_region,controller_executor_id,controller_executor_generation,
            bucket_name,r2_binding,credential_profile,receipt_prefix,manifest_prefix,maximum_batch_members,state,created_at_ms,updated_at_ms)
            VALUES('fixture-stream','fixture-raw','hawk','fixture-hawk',1,'fixture-bucket','SEGMENT_STREAM_R2_FIXTURE','catalog','fixture/receipts/','fixture/manifests/',256,'active',1,1);
          INSERT INTO dataset_identity_reservations(reservation_kind,scope_id,identity_value,dataset_id,archive_id,physical_root_slug,v2_alias_eligible,origin,reserved_at_ms)
            VALUES('dataset_archive','*','fixture-shadow','fixture-shadow','fixture-shadow','fixture-shadow',1,'v2_dataset_registry',1);
          INSERT INTO v2_shadow_enrollments(enrollment_id,dataset_id,archive_id,physical_root_slug,source_dataset_id,stream_id,source_archive_id,source_root_slug,
            replayability,max_baseline_pairs,custody_domain_a,custody_domain_b,custody_signer_a,custody_signer_b,created_at_ms,actor,audit_reason)
            VALUES('a','fixture-shadow','fixture-shadow','fixture-shadow','fixture-raw','fixture-stream','fixture-raw','fixture-raw',
              'unreplayable_realtime',16,'offline-a','offline-b','signer-a','signer-b',1,'fixture','Synthetic exact hold release fixture');").unwrap();
        db
    }

    fn state(
        db: &Connection,
        input: &ReleaseOrchestrationHold,
        kind: &str,
    ) -> Result<OrchestrationHoldState> {
        db.query_row(
            ORCHESTRATION_HOLD_STATE_SQL,
            params![
                input.hold_id,
                input.enrollment_id,
                input.scope_digest_hex,
                kind
            ],
            |r| {
                Ok(OrchestrationHoldState {
                    evidence_sha256_hex: r.get(0)?,
                    released_at_ms: r.get::<_, Option<i64>>(1)?.map(i64::cast_unsigned),
                    actor: r.get(2)?,
                    audit_reason: r.get(3)?,
                })
            },
        )
        .map_err(|_| invalid("Exact orchestration hold unavailable"))
    }

    // Exercise the same validation, scoped SQL, checked audit transaction
    // and durable replay classifier as the D1 entrypoint on native SQLite.
    fn release(db: &mut Connection, input: &ReleaseOrchestrationHold, now: u64) -> Result<Value> {
        let kind = input.validate()?;
        if let Some(prior) = state(db, input, kind)?.replay(input)? {
            return Ok(prior);
        }
        let op = common::Operation::new("orchestration-hold-release", &input.hold_id, input)?;
        let tx = db.transaction().map_err(pack_err)?;
        let changes = tx
            .execute(
                RELEASE_ORCHESTRATION_HOLD_SQL,
                params![
                    input.evidence_sha256_hex,
                    now.cast_signed(),
                    input.actor,
                    input.audit_reason,
                    input.hold_id,
                    input.enrollment_id,
                    input.scope_digest_hex,
                    kind
                ],
            )
            .map_err(pack_err)?;
        require(changes == 1, "Exact open hold release CAS required")?;
        let result = state(&tx, input, kind)?
            .replay(input)?
            .ok_or_else(|| invalid("Missing durable release"))?;
        let detail = json!({"request_sha256_hex":op.request_digest(),"audit_reason":input.audit_reason,"disposition":result});
        tx.execute("INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
          VALUES(?1,CASE WHEN changes()=1 THEN 'control-api-token' ELSE NULL END,'shadow_orchestration_hold_released','v2_shadow',?2,?3,?4)",
          params![format!("audit_shadow_{}",op.id()),input.hold_id,detail.to_string(),now.cast_signed()]).map_err(pack_err)?;
        tx.commit().map_err(pack_err)?;
        Ok(result)
    }

    fn input(prefix: &str, scope: &str) -> ReleaseOrchestrationHold {
        ReleaseOrchestrationHold {
            enrollment_id: "a".into(),
            hold_id: format!("{prefix}{}", "a".repeat(64)),
            scope_digest_hex: scope.into(),
            evidence_sha256_hex: "b".repeat(64),
            actor: "fixture-authenticated-operator".into(),
            audit_reason: "Verified exact recovery for held lane".into(),
            source_recovery: None,
        }
    }

    fn bind_source_evidence(input: &mut ReleaseOrchestrationHold, root: &str, repin: &str) {
        let source = PreSourceRecoveryEvidence {
            member_root_sha256_hex: root.into(),
            repin_receipt_sha256_hex: repin.into(),
        };
        input.evidence_sha256_hex = canonical_digest(&(
            "carrack-v2-shadow-pre-source-recovery/v1",
            &input.enrollment_id,
            &input.hold_id,
            &input.scope_digest_hex,
            &source,
        ))
        .unwrap();
        input.source_recovery = Some(source);
    }

    fn seed_retry_projection(db: &Connection, scope: &str) {
        // Isolate synthetic prior task observations from production
        // task-birth authority in this release-only fixture. The actual
        // migrated hold/release/audit tables and all their triggers are
        // still used by the retry history query and release operation.
        db.execute_batch("CREATE TEMP TABLE tasks(task_id TEXT,state TEXT,created_at_ms INTEGER,updated_at_ms INTEGER,attempt_count INTEGER);
          CREATE TEMP TABLE v2_shadow_task_specs(task_id TEXT,enrollment_id TEXT,reservation_id TEXT,proposed_reservation_id TEXT,kind TEXT,
             side_spec_json TEXT,selected_executor_id TEXT,selected_executor_generation INTEGER);
          CREATE TEMP TABLE task_attempts(task_id TEXT,attempt INTEGER,executor_id TEXT,executor_generation INTEGER,outcome TEXT,finished_at_ms INTEGER);
          CREATE TEMP TABLE task_events(task_id TEXT,attempt INTEGER,event_kind TEXT,body_json TEXT,event_at_ms INTEGER);
          CREATE TEMP TABLE v2_shadow_work_results(task_id TEXT,attempt INTEGER,disposition TEXT,result_digest_hex TEXT);").unwrap();
        for n in 1_i64..=4 {
            let id = format!("failure-{n}");
            db.execute(
                "INSERT INTO tasks VALUES(?1,'failed',?2,?2,1)",
                params![id, n],
            )
            .unwrap();
            db.execute("INSERT INTO v2_shadow_task_specs VALUES(?1,'a','r',NULL,'prepare',json_object('lane_key','prepare'),'hawk',1)",[&id]).unwrap();
            db.execute(
                "INSERT INTO task_attempts VALUES(?1,1,'hawk',1,'failed',?2)",
                params![id, n],
            )
            .unwrap();
            db.execute("INSERT INTO task_events VALUES(?1,1,'shadow_work_failure',json_object('result_digest_hex',?1),?2)",params![id,n]).unwrap();
            db.execute(
                "INSERT INTO v2_shadow_work_results VALUES(?1,1,'reconciliation_only',?1)",
                [&id],
            )
            .unwrap();
        }
        assert_eq!(history_decision(db, scope), RetryDecision::Hold);
    }

    fn history_decision(db: &Connection, scope: &str) -> RetryDecision {
        let history = db
            .prepare(LANE_RETRY_HISTORY_SQL)
            .unwrap()
            .query_map(
                params!["a", "r", "prepare", scope, LANE_FAILURE_LIMIT.cast_signed()],
                |r| {
                    Ok(RetryHistory {
                        page: r.get::<_, i64>(0)?.cast_unsigned(),
                        task_id: r.get(1)?,
                        updated_at_ms: r.get::<_, i64>(2)?.cast_unsigned(),
                        outcome: r.get::<_, i64>(3)?.cast_unsigned(),
                    })
                },
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        retry_decision(&history, 1_000_000)
    }

    #[test]
    fn migrated_audited_orchestration_hold_release_is_exact_idempotent_and_resets_retry_budget() {
        let mut db = migrated_db();
        let scope = lane_scope(
            &ReservationRef {
                enrollment_id: "a".into(),
                reservation_id: "r".into(),
                generation_seq: 1,
            },
            "prepare",
        )
        .unwrap();
        let lane = input("shadow-lane-", &scope);
        db.execute(
            OPEN_LANE_HOLD_SQL,
            params![lane.hold_id, lane.enrollment_id, scope, 5],
        )
        .unwrap();
        let root = "c".repeat(64);
        let mut source = input("shadow-pre-source-", &root);
        db.execute("INSERT INTO v2_shadow_holds(hold_id,enrollment_id,kind,scope_digest_hex,opened_at_ms,actor,audit_reason)
            VALUES(?1,'a','source',?2,5,'control','Exact selected source unavailable')",params![source.hold_id,root]).unwrap();
        seed_retry_projection(&db, &scope);
        let mut changed = lane.clone();
        changed.enrollment_id = "another".into();
        assert!(release(&mut db, &changed, 10).is_err());
        changed = lane.clone();
        changed.scope_digest_hex = "d".repeat(64);
        assert!(release(&mut db, &changed, 10).is_err());
        let first = release(&mut db, &lane, 10).unwrap();
        assert_eq!(release(&mut db, &lane, 20).unwrap(), first);
        assert_eq!(
            history_decision(&db, &scope),
            RetryDecision::Ready,
            "actual audited release resets the finite lane budget"
        );
        for changed in [
            ReleaseOrchestrationHold {
                evidence_sha256_hex: "d".repeat(64),
                ..lane.clone()
            },
            ReleaseOrchestrationHold {
                actor: "other-operator".into(),
                ..lane.clone()
            },
            ReleaseOrchestrationHold {
                audit_reason: "Changed audited reason".into(),
                ..lane.clone()
            },
        ] {
            assert!(release(&mut db, &changed, 20).is_err());
        }
        assert!(
            release(&mut db, &source, 20).is_err(),
            "source proof must be explicit"
        );
        bind_source_evidence(&mut source, &"d".repeat(64), &"e".repeat(64));
        assert!(
            release(&mut db, &source, 20).is_err(),
            "wrong member root is rejected"
        );
        bind_source_evidence(&mut source, &root, &"e".repeat(64));
        let first = release(&mut db, &source, 20).unwrap();
        assert_eq!(release(&mut db, &source, 30).unwrap(), first);
        bind_source_evidence(&mut source, &root, &"f".repeat(64));
        assert!(
            release(&mut db, &source, 30).is_err(),
            "changed verified re-pin is a changed replay"
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM v2_shadow_open_holds", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM v2_shadow_hold_releases", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(db.query_row("SELECT COUNT(*) FROM audit_events WHERE action='shadow_orchestration_hold_released'",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM v2_shadow_holds", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}

#[cfg(test)]
mod repair_recovery_tests {
    use super::*;
    use rusqlite::{Connection, OptionalExtension, params};

    const GENERATION_SCHEMA: &str =
        include_str!("../migrations/0126_v2_shadow_enrollment_and_generations.sql");
    const CAPACITY_SCHEMA: &str =
        include_str!("../migrations/0127_v2_shadow_capacity_and_budget.sql");
    const REPAIR_SCHEMA: &str = include_str!("../migrations/0129_v2_shadow_repair_authority.sql");
    const RESERVATION_CODE: &str = include_str!("cf_v2_generation_reservation.rs");
    const BUDGET_CODE: &str = include_str!("cf_v2_rollout_budget.rs");

    // The fixtures keep the full SQL for the production guards under test.
    // Small projections supply the unrelated columns and evidence owners.
    fn install(db: &Connection, migration: &str, declarations: &[&str]) {
        for declaration in declarations {
            let start = migration.find(&format!("CREATE {declaration} ")).unwrap();
            let sql = &migration[start..];
            let end = if declaration.starts_with("TRIGGER ") {
                sql.split("\nCREATE ")
                    .next()
                    .unwrap()
                    .rfind("END;")
                    .unwrap()
                    + 4
            } else {
                sql.find(';').unwrap() + 1
            };
            db.execute_batch(&sql[..end]).unwrap();
        }
    }

    fn sql_after<'a>(module: &'a str, marker: &str) -> &'a str {
        module
            .split_once(marker)
            .unwrap()
            .1
            .split('"')
            .nth(1)
            .unwrap()
    }

    fn capacity_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=OFF;
          CREATE TABLE v2_shadow_generations(reservation_id TEXT PRIMARY KEY,enrollment_id,archive_id,generation_seq INTEGER,
            activation_seq INTEGER DEFAULT 1,state,kind,repair_incident_id,planned_r2_footprint_bytes INTEGER,
            planned_stored_bytes INTEGER,max_ordinal_bytes INTEGER,reserved_at_ms INTEGER,expected_capacity_revision INTEGER,
            predecessor_reservation_id,terminal_at_ms INTEGER DEFAULT 1,terminal_reason);
          CREATE TABLE v2_shadow_marker_evidence(reservation_id TEXT PRIMARY KEY);
          CREATE TABLE v2_occupancy(reserved_bytes INTEGER,released_at_ms INTEGER);
          CREATE TABLE v2_shadow_unknown_legacy_occupancy(attempt_id);
          CREATE TABLE v2_shadow_repair_authorities(reservation_id,original_window_reservation_id);
          CREATE TABLE v2_shadow_supersession_links(incident_id,affected_reservation_id,successor_reservation_id,affected_proof_id);
          CREATE TABLE v2_shadow_open_holds(enrollment_id,kind);
          CREATE TABLE v2_shadow_object_plan(reservation_id,ordinal,plaintext_bytes INTEGER,ciphertext_bytes INTEGER,plan_binding_digest_hex);
          CREATE TABLE v2_shadow_absence_receipts(attempt_id,absence_evidence_sha256_hex,confirmed_at_ms INTEGER);
          CREATE TABLE v2_shadow_heads(archive_id,reservation_id,generation_seq INTEGER);").unwrap();
        install(
            &db,
            GENERATION_SCHEMA,
            &[
                "TABLE v2_shadow_loss_incidents",
                "TABLE v2_shadow_incident_resolutions",
                "VIEW v2_shadow_open_precommit_losses",
            ],
        );
        install(
            &db,
            CAPACITY_SCHEMA,
            &[
                "TABLE v2_shadow_capacity_revision",
                "TABLE v2_shadow_successor_claims",
                "TABLE v2_shadow_successor_capacity",
                "TABLE v2_shadow_replacement_capacity",
                "TABLE v2_shadow_replacement_releases",
                "TABLE v2_shadow_attempts",
                "TABLE v2_shadow_occupancy",
                "VIEW v2_shadow_initial_allocated",
                "VIEW v2_shadow_initial_unallocated",
                "VIEW v2_shadow_ordinary_unallocated",
                "VIEW v2_shadow_successor_unallocated",
                "VIEW v2_shadow_replacement_unallocated",
                "VIEW v2_shadow_shared_capacity",
                "VIEW v2_shadow_lineage_capacity",
                "VIEW v2_shadow_lineage_charges",
                "TRIGGER v2_shadow_reservation_capacity",
                "TRIGGER v2_shadow_reservation_capacity_advance",
                "TRIGGER v2_shadow_terminal_capacity_advance",
                "TRIGGER v2_shadow_successor_claim_guard",
                "TRIGGER v2_shadow_successor_slot_cas",
                "TRIGGER v2_shadow_successor_slot_advance",
                "TRIGGER v2_shadow_attempt_charge",
                "TRIGGER v2_shadow_occupancy_exact",
                "TRIGGER v2_shadow_occupancy_capacity",
                "TRIGGER v2_shadow_occupancy_release_only",
                "TRIGGER v2_shadow_occupancy_release_advance",
            ],
        );
        db.execute_batch(
            "INSERT INTO v2_shadow_capacity_revision VALUES(1,0);
          INSERT INTO v2_shadow_successor_capacity VALUES(1,0,NULL);",
        )
        .unwrap();
        db
    }

    fn scalar<T: rusqlite::types::FromSql>(db: &Connection, sql: &str) -> T {
        db.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    fn capacity_revision(db: &Connection) -> i64 {
        scalar(db, "SELECT revision FROM v2_shadow_capacity_revision")
    }

    fn birth_generation(
        db: &Connection,
        id: &str,
        incident: Option<&str>,
    ) -> rusqlite::Result<usize> {
        db.execute("INSERT INTO v2_shadow_generations
          (reservation_id,enrollment_id,archive_id,generation_seq,state,kind,repair_incident_id,planned_r2_footprint_bytes,
           planned_stored_bytes,max_ordinal_bytes,reserved_at_ms,expected_capacity_revision,predecessor_reservation_id)
          VALUES(?1,'e','archive',COALESCE((SELECT generation_seq+1 FROM v2_shadow_heads),1),'reserved',
            CASE WHEN ?2 IS NULL THEN 'ordinary' ELSE 'successor_repair' END,?2,4194696,100,180,1,?3,
            (SELECT reservation_id FROM v2_shadow_heads))", params![id,incident,capacity_revision(db)])
    }

    fn add_loss(db: &Connection, id: &str, affected: &str, kind: &str, at: i64) {
        db.execute("INSERT INTO v2_shadow_loss_incidents
            VALUES(?1,'e',?2,CASE WHEN ?3='committed_loss' THEN 'proof-'||?2 END,'D0',?3,0,?4,?5,'fixture',?6)",
            params![id,affected,kind,sha256_hex(id),at,REASON]).unwrap();
    }

    fn claimed_successor_db() -> Connection {
        let db = capacity_db();
        birth_generation(&db, "head", None).unwrap();
        db.execute_batch(
            "UPDATE v2_shadow_generations SET state='committed' WHERE reservation_id='head';
          INSERT INTO v2_shadow_marker_evidence VALUES('head');
          INSERT INTO v2_shadow_heads VALUES('archive','head',1);",
        )
        .unwrap();
        add_loss(&db, "loss", "head", "committed_loss", 10);
        birth_generation(&db, "first", Some("loss")).unwrap();
        assert_eq!(claimed_slot(&db).as_deref(), Some("first"));
        db
    }

    fn claimed_slot(db: &Connection) -> Option<String> {
        scalar(
            db,
            "SELECT reservation_id FROM v2_shadow_successor_capacity WHERE singleton=1",
        )
    }

    fn successor_due(db: &Connection) -> Option<String> {
        db.query_row(NEXT_SUCCESSOR_SQL, ["e"], |row| row.get("incident_id"))
            .optional()
            .unwrap()
    }

    fn release_slot(db: &Connection) -> bool {
        let scope = db
            .query_row(DRAINED_SUCCESSOR_SQL, [], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .optional()
            .unwrap();
        let Some((reservation, archive, seq)) = scope else {
            return false;
        };
        let (revision, slot_revision) = db
            .query_row(
                sql_after(BUDGET_CODE, "const CAPACITY_SNAPSHOT_SQL:"),
                params![archive, seq],
                |row| {
                    assert_eq!(row.get::<_, String>("slot_reservation_id")?, reservation);
                    assert_eq!(row.get::<_, i64>("slot_drained")?, 1);
                    assert_eq!(row.get::<_, i64>("successor_bytes")?, 0);
                    Ok((
                        row.get::<_, i64>("revision")?,
                        row.get::<_, i64>("slot_revision")?,
                    ))
                },
            )
            .unwrap();
        let implementation = BUDGET_CODE
            .split_once("pub(crate) fn release_slot_statement(")
            .unwrap()
            .1;
        assert_eq!(
            db.execute(
                sql_after(implementation, "db.prepare("),
                params![reservation, slot_revision, revision]
            )
            .unwrap(),
            1
        );
        true
    }

    #[test]
    fn drained_abandoned_successor_releases_slot_for_new_id_at_the_same_sequence() {
        let db = claimed_successor_db();
        db.execute(
            "UPDATE v2_shadow_generations SET state='abandoned' WHERE reservation_id='first'",
            [],
        )
        .unwrap();
        assert!(successor_due(&db).is_none());
        assert!(birth_generation(&db, "retry", Some("loss")).is_err());

        assert!(release_slot(&db));
        assert!(!release_slot(&db));
        assert_eq!(successor_due(&db).as_deref(), Some("loss"));
        birth_generation(&db, "retry", Some("loss")).unwrap();
        assert_eq!(claimed_slot(&db).as_deref(), Some("retry"));
        let lineage = db.query_row("SELECT generation_seq,predecessor_reservation_id FROM v2_shadow_generations WHERE reservation_id='retry'",
            [], |row| Ok((row.get::<_, i64>(0)?,row.get::<_, String>(1)?))).unwrap();
        assert_eq!(lineage, (2, "head".into()));
    }

    // Migration 0127 requires these exact names for staging and seal rows.
    fn birth_attempt(
        db: &Connection,
        reservation: &str,
        id: &str,
        rev: i64,
        kind: &str,
    ) -> rusqlite::Result<usize> {
        db.execute("INSERT INTO v2_shadow_attempts
          SELECT ?2,g.archive_id,g.reservation_id,g.generation_seq,'D0',?3,0,?4,printf('%064d',1),
            CASE ?4 WHEN 'staging' THEN 'carrack-v2-staging-apac-tokyo'
              WHEN 'seal' THEN 'carrack-v2-ciphertext-apac-tokyo' ELSE 'test-sink' END,
            ?2,?2,CASE ?4 WHEN 'staging' THEN 100 WHEN 'seal' THEN 180 ELSE 0 END,?5,'live',10,50,60,NULL
          FROM v2_shadow_generations g WHERE g.reservation_id=?1",
          params![reservation,id,rev,kind,capacity_revision(db)])
    }

    fn confirm_absence(db: &Connection, id: &str) {
        let digest = sha256_hex(id);
        db.execute(
            "INSERT INTO v2_shadow_absence_receipts VALUES(?1,?2,65)",
            params![id, digest],
        )
        .unwrap();
        db.execute("UPDATE v2_shadow_occupancy SET released_at_ms=65,absence_evidence_sha256_hex=?2 WHERE attempt_id=?1",
            params![id,digest]).unwrap();
    }

    #[test]
    fn committed_successor_requires_marker_absence_and_no_live_attempt_before_slot_reuse() {
        let db = claimed_successor_db();
        birth_attempt(&db, "first", "charged-stage", 1, "staging").unwrap();
        birth_attempt(&db, "first", "live-copy", 1, "sink_copy").unwrap();
        db.execute_batch("UPDATE v2_shadow_generations SET state='committed' WHERE reservation_id='first';
          UPDATE v2_shadow_heads SET reservation_id='first',generation_seq=2;
          UPDATE v2_shadow_attempts SET state='dead',terminal_at_ms=50 WHERE attempt_id='charged-stage';
          INSERT INTO v2_shadow_supersession_links VALUES('loss','head','first','proof-head');
          INSERT INTO v2_shadow_incident_resolutions VALUES('loss','first',printf('%064d',1),20,'fixture','Qualified first repair');").unwrap();
        add_loss(&db, "second-loss", "first", "committed_loss", 30);
        assert!(!release_slot(&db));
        assert_eq!(claimed_slot(&db).as_deref(), Some("first"));
        db.execute_batch("SAVEPOINT missing_marker;
          UPDATE v2_shadow_attempts SET state='dead',terminal_at_ms=50 WHERE attempt_id='live-copy';").unwrap();
        confirm_absence(&db, "charged-stage");
        assert!(
            !release_slot(&db),
            "marker evidence is independently required"
        );
        db.execute_batch("ROLLBACK TO missing_marker; RELEASE missing_marker")
            .unwrap();
        db.execute("INSERT INTO v2_shadow_marker_evidence VALUES('first')", [])
            .unwrap();
        assert!(
            !release_slot(&db),
            "unreleased occupancy and live copy remain"
        );
        confirm_absence(&db, "charged-stage");
        assert!(!release_slot(&db), "an uncharged live copy remains");
        db.execute("UPDATE v2_shadow_attempts SET state='dead',terminal_at_ms=50 WHERE attempt_id='live-copy'", []).unwrap();

        assert!(successor_due(&db).is_none());
        assert!(release_slot(&db));
        assert_eq!(successor_due(&db).as_deref(), Some("second-loss"));
        birth_generation(&db, "second", Some("second-loss")).unwrap();
        assert_eq!(claimed_slot(&db).as_deref(), Some("second"));
    }

    fn sql_now(db: &Connection) -> i64 {
        scalar(
            db,
            "SELECT CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)",
        )
    }

    fn reconstruction_db(now: i64, db: &Connection) {
        db.execute_batch("CREATE TABLE v2_shadow_current_policies(enrollment_id,activation_seq,state);
          CREATE TABLE v2_shadow_capabilities(enrollment_id,activation_seq,wave,repair_enabled,revision);
          CREATE TABLE v2_shadow_live_reservations(reservation_id);
          CREATE TABLE v2_shadow_abandonment_intents(reservation_id);
          CREATE TABLE v2_shadow_abandonment_reconciliations(reservation_id);
          CREATE TABLE v2_shadow_attempt_grants(attempt_id,grant_id);
          CREATE TABLE v2_shadow_grant_reconciliations(grant_id);
          CREATE TABLE v2_shadow_r2_evidence(attempt_id,bucket,physical_key,incarnation_id,r2_etag,encoded_bytes,sha256_hex);
          CREATE TABLE v2_shadow_copy_references(reference_id,attempt_id,holder_reservation_id,kind,created_at_ms,released_at_ms);
          CREATE TABLE v2_shadow_retirement_fence_log(decision_id);
          CREATE TABLE v2_shadow_retirement_decisions(decision_id,attempt_id);
          CREATE TABLE v2_shadow_sink_evidence(attempt_id,reservation_id,ordinal,revision,receipt_sha256_hex);
          CREATE TABLE v2_shadow_anchored_heads(reservation_id);
          CREATE TABLE v2_shadow_drill_qualification(reservation_id);
          INSERT INTO v2_shadow_current_policies VALUES('e',1,'active');
          INSERT INTO v2_shadow_capabilities VALUES('e',1,2,1,7);
          INSERT INTO v2_shadow_object_plan VALUES('pack','D0',100,180,printf('%064d',1));").unwrap();
        install(
            db,
            REPAIR_SCHEMA,
            &[
                "TABLE v2_shadow_repair_source_pins",
                "TABLE v2_shadow_attempt_sets",
                "TABLE v2_shadow_current_attempt_slots",
                "TABLE v2_shadow_attempt_winners",
                "TRIGGER v2_shadow_attempt_set_repair_guard",
                "TRIGGER v2_shadow_slot_birth",
                "TRIGGER v2_shadow_slot_cas",
                "TRIGGER v2_shadow_attempt_set_advance",
                "TRIGGER v2_shadow_replacement_capacity_guard",
                "TRIGGER v2_shadow_replacement_capacity_charge",
                "VIEW v2_shadow_live_attempt_slots",
                "VIEW v2_shadow_current_sink_candidates",
                "VIEW v2_shadow_current_sink_winners",
                "TRIGGER v2_shadow_incident_resolution_guard",
            ],
        );
        birth_generation(db, "pack", None).unwrap();
        add_loss(db, "pack-loss", "pack", "precommit_loss", now);
        db.execute_batch(
            "INSERT INTO v2_shadow_attempt_sets
          VALUES('archive','pack',1,'D0',1,printf('%064d',1),'initial',NULL,NULL,NULL,1);",
        )
        .unwrap();
        db.execute("INSERT INTO v2_shadow_repair_source_pins
          VALUES('pin','pack-loss','pack','D0',printf('%064d',2),printf('%064d',3),printf('%064d',1),
                 printf('%064d',4),printf('%064d',5),printf('%064d',6),?1,?1+600000)", [now]).unwrap();
    }

    fn replace_reconstruction(db: &Connection, prior: i64, pin: &str, now: i64) {
        let source = serde_json::to_string(&reservations::ReplacementSource::Reconstruction {
            source_pin_id: pin.into(),
        })
        .unwrap();
        db.execute(
            sql_after(RESERVATION_CODE, "const REPLACE_ATTEMPT_SET_SQL:"),
            params![
                "e",
                "pack",
                1,
                "D0",
                prior,
                7,
                "pack-loss",
                now,
                format!("{:064}", 1),
                source
            ],
        )
        .unwrap();
        db.execute(
            sql_after(RESERVATION_CODE, "const RELEASE_OLD_CIPHERTEXT_REFS_SQL:"),
            params!["pack", "D0", prior + 1, now],
        )
        .unwrap();
        db.execute(
            sql_after(RESERVATION_CODE, "const RELEASE_OLD_ALLOCATIONS_SQL:"),
            params!["pack", "D0", prior + 1, sha256_hex(pin), now],
        )
        .unwrap();
    }

    fn allocate_reconstructed_revision(db: &Connection, rev: i64, now: i64) -> usize {
        let geometry = sql_after(RESERVATION_CODE, "const REPLACEMENT_GEOMETRY_SQL:");
        let allocate = sql_after(RESERVATION_CODE, "const ALLOCATE_REPLACEMENT_SQL:");
        db.execute(
            &format!("WITH eligible AS ({geometry}) {allocate}"),
            params!["e", "pack", 1, "D0", rev, 7, capacity_revision(db), now],
        )
        .unwrap()
    }

    fn record_winner(db: &Connection, attempt: &str) {
        db.execute(
            "UPDATE v2_shadow_attempts SET state='verified',terminal_at_ms=40 WHERE attempt_id=?1",
            [attempt],
        )
        .unwrap();
        db.execute("INSERT INTO v2_shadow_attempt_winners SELECT archive_id,reservation_id,generation_seq,ordinal,
          attempt_set_revision,kind,attempt_id,?2 FROM v2_shadow_attempts WHERE attempt_id=?1",
          params![attempt,sha256_hex(attempt)]).unwrap();
    }

    fn exhausted_pin(db: &Connection, rev: i64) -> Option<String> {
        db.query_row(
            EXHAUSTED_RECONSTRUCTION_SQL,
            params!["pack", "D0", rev, "pack-loss"],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
    }

    #[test]
    fn dead_reconstruction_seal_rolls_the_same_incident_forward_after_drain() {
        let db = capacity_db();
        let now = sql_now(&db);
        reconstruction_db(now, &db);
        replace_reconstruction(&db, 1, "pin", now);
        assert_eq!(allocate_reconstructed_revision(&db, 2, now), 1);
        birth_attempt(&db, "pack", "stage-2", 2, "staging").unwrap();
        record_winner(&db, "stage-2");
        let drained = || {
            db.query_row(DRAINED_REPLACEMENT_ORDINAL_SQL, ["pack", "D0"], |row| {
                row.get::<_, i64>(0)
            })
            .optional()
            .unwrap()
            .is_some()
        };
        assert_eq!(exhausted_pin(&db, 2), None, "the exact last seal fits");
        birth_attempt(&db, "pack", "seal-2", 2, "seal").unwrap();
        db.execute(
            "INSERT INTO v2_shadow_attempt_grants VALUES('seal-2','grant-2')",
            [],
        )
        .unwrap();
        assert_eq!(
            exhausted_pin(&db, 2),
            None,
            "the live seal can still resume"
        );
        assert!(!drained(), "the leased physical attempt is still live");
        db.execute("UPDATE v2_shadow_attempts SET state='dead',terminal_at_ms=50 WHERE attempt_id='seal-2'", []).unwrap();
        assert_eq!(exhausted_pin(&db, 2).as_deref(), Some("pin"));
        assert!(!drained(), "even a dead attempt must reconcile its grant");
        db.execute(
            "INSERT INTO v2_shadow_grant_reconciliations VALUES('grant-2')",
            [],
        )
        .unwrap();
        assert!(drained());
        assert!(birth_attempt(&db, "pack", "retry-seal-2", 2, "seal").is_err());

        replace_reconstruction(&db, 2, &exhausted_pin(&db, 2).unwrap(), now);
        let (revision, incident) = db
            .query_row(
                "SELECT revision,incident_id FROM v2_shadow_current_attempt_slots
          JOIN v2_shadow_attempt_sets USING(reservation_id,ordinal,revision)",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!((revision, incident.as_str()), (3, "pack-loss"));
        assert_eq!(
            scalar::<i64>(
                &db,
                "SELECT revision FROM v2_shadow_replacement_releases WHERE reservation_id='pack'"
            ),
            2
        );
        let absent = || {
            db.query_row(RECONSTRUCTION_ABSENT_SQL, params!["pack", "D0", 3], |row| {
                row.get::<_, i64>(0)
            })
            .optional()
            .unwrap()
            .is_some()
        };
        assert!(!absent());
        assert_eq!(allocate_reconstructed_revision(&db, 3, now), 0);
        assert!(birth_attempt(&db, "pack", "stage-3", 3, "staging").is_err());
        confirm_absence(&db, "seal-2");
        assert!(
            !absent(),
            "the former verified staging copy is still charged"
        );
        confirm_absence(&db, "stage-2");
        assert!(absent());
        assert_eq!(allocate_reconstructed_revision(&db, 3, now), 1);
        for (id, kind) in [
            ("stage-3", "staging"),
            ("seal-3", "seal"),
            ("copy-3", "sink_copy"),
        ] {
            birth_attempt(&db, "pack", id, 3, kind).unwrap();
            record_winner(&db, id);
        }
        db.execute(
            "INSERT INTO v2_shadow_sink_evidence VALUES('copy-3','pack','D0',3,?1)",
            [sha256_hex("copy-3")],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                RESOLVE_REPLACEMENT_SQL,
                params!["pack", "D0", 3, "pack-loss", now, REASON]
            )
            .unwrap(),
            1
        );
        assert_eq!(
            scalar::<i64>(&db, "SELECT revision FROM v2_shadow_current_sink_winners"),
            3
        );
    }

    fn negative_receipts_db() -> (Connection, i64) {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=OFF;
          CREATE TABLE v2_shadow_generations(reservation_id TEXT PRIMARY KEY,enrollment_id,generation_seq,state,kind,terminal_at_ms,reserved_at_ms);
          CREATE TABLE v2_shadow_proofs(reservation_id,proof_id);
          CREATE TABLE v2_shadow_supersession_links(affected_reservation_id,successor_reservation_id);
          CREATE TABLE v2_shadow_integrity_holds(enrollment_id,revision,open_incidents,drill_hold,updated_at_ms,audit_reason);
          CREATE TABLE v2_shadow_abandonment_intents(reservation_id,reason,incident_id,fenced_at_ms,actor,audit_reason);
          CREATE TABLE v2_shadow_object_plan(reservation_id,ordinal);
          CREATE TABLE v2_shadow_marker_evidence(reservation_id);
          CREATE TABLE v2_shadow_drill_mode_evidence(reservation_id,proof_id,batch_id,mode,custody_domain,disposition,verified_at_ms);
          CREATE TABLE v2_shadow_scrub_executions(scrub_id,reservation_id,ordinal,copy_attempt_id,provider_file_id,head_revision_id);
          CREATE TABLE v2_shadow_scrub_results(scrub_id,outcome,receipt_sha256_hex);
          CREATE TABLE v2_shadow_precommit_executions(verification_id,reservation_id,ordinal,revision,sink_attempt_id,provider_file_id,head_revision_id);
          CREATE TABLE audit_events(resource_kind,action,resource_id,detail_json);
          CREATE TABLE v2_shadow_current_sink_candidates(reservation_id,ordinal,revision,attempt_id,provider_file_id,head_revision_id);
          INSERT INTO v2_shadow_integrity_holds VALUES('e',0,0,0,0,'Fixture integrity state');").unwrap();
        install(
            &db,
            GENERATION_SCHEMA,
            &[
                "TABLE v2_shadow_loss_incidents",
                "TABLE v2_shadow_incident_resolutions",
                "TRIGGER v2_shadow_incident_guard",
                "TRIGGER v2_shadow_incident_open",
                "TRIGGER v2_shadow_incident_close",
            ],
        );
        install(
            &db,
            CAPACITY_SCHEMA,
            &[
                "TABLE v2_shadow_holds",
                "TABLE v2_shadow_hold_releases",
                "VIEW v2_shadow_open_holds",
                "TRIGGER v2_shadow_hold_release_guard",
            ],
        );
        install(
            &db,
            REPAIR_SCHEMA,
            &["TRIGGER v2_shadow_incident_not_superseded"],
        );
        let now = sql_now(&db);
        for (seq, id, kind) in [
            (1, "old", "ordinary"),
            (2, "new", "successor_repair"),
            (3, "invalid", "ordinary"),
            (4, "later", "ordinary"),
            (5, "latest", "ordinary"),
        ] {
            db.execute(
                "INSERT INTO v2_shadow_generations VALUES(?1,'e',?2,'committed',?3,1,1)",
                params![id, seq, kind],
            )
            .unwrap();
            db.execute("INSERT INTO v2_shadow_proofs VALUES(?1,'proof-'||?1)", [id])
                .unwrap();
            if id != "invalid" {
                db.execute("INSERT INTO v2_shadow_object_plan VALUES(?1,'D0')", [id])
                    .unwrap();
            }
        }
        add_loss(&db, "resolved", "old", "committed_loss", now - 2_000);
        db.execute(
            "INSERT INTO v2_shadow_supersession_links VALUES('old','new')",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO v2_shadow_incident_resolutions VALUES('resolved','new',?1,?2,'fixture',?3)",
            params![sha256_hex("link"),now-1_000,REASON]).unwrap();
        for (id, at) in [("old", 10), ("invalid", 20), ("later", 30), ("latest", 40)] {
            negative_scrub(&db, id, id, "D0", now - 1_000 + at);
        }
        (db, now)
    }

    fn negative_scrub(db: &Connection, scrub: &str, reservation: &str, ordinal: &str, at: i64) {
        let digest = sha256_hex(scrub);
        db.execute(
            "INSERT INTO v2_shadow_scrub_executions VALUES(?1,?2,?3,?1,'file','revision')",
            params![scrub, reservation, ordinal],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_current_sink_candidates VALUES(?1,?2,1,?3,'file','revision')",
            params![reservation, ordinal, scrub],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_scrub_results VALUES(?1,'missing',?2)",
            params![scrub, digest],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_holds VALUES('scrub:'||?1,'e','integrity',?2,?3,'fixture',?4)",
            params![scrub, digest, at, REASON],
        )
        .unwrap();
    }

    #[test]
    fn late_negative_on_superseded_proof_releases_exact_hold_and_later_losses_progress() {
        let (db, now) = negative_receipts_db();
        let holds = db
            .prepare(CONFIRMED_RECEIPTS_SQL)
            .unwrap()
            .query_map(params!["e", None::<String>], |row| {
                row.get::<_, String>("hold_id")
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            holds,
            ["scrub:old", "scrub:invalid", "scrub:later", "scrub:latest"]
        );
        let mut unconverted = Vec::new();
        for hold in holds {
            let (affected, seq, proof, ordinal, evidence, revision, already_fenced) = db
                .query_row(CONFIRMED_RECEIPTS_SQL, params!["e", hold], |row| {
                    Ok((
                        row.get::<_, String>("reservation_id")?,
                        row.get::<_, i64>("generation_seq")?,
                        row.get::<_, String>("proof_id")?,
                        row.get::<_, String>("ordinal")?,
                        row.get::<_, String>("evidence_sha256_hex")?,
                        row.get::<_, i64>("integrity_revision")?,
                        row.get::<_, i64>("already_fenced")?,
                    ))
                })
                .unwrap();
            assert_eq!(already_fenced, i64::from(affected == "old"));
            if already_fenced == 0
                && db
                    .execute(
                        generations::OPEN_LOSS_SQL,
                        params![
                            format!("loss-{affected}"),
                            "e",
                            affected,
                            proof,
                            ordinal,
                            "committed_loss",
                            evidence,
                            now,
                            "fixture",
                            REASON,
                            seq,
                            revision
                        ],
                    )
                    .unwrap()
                    != 1
            {
                unconverted.push(hold);
                continue;
            }
            assert_eq!(
                db.execute(
                    RELEASE_CONFIRMED_RECEIPT_SQL,
                    params!["e", hold, evidence, now]
                )
                .unwrap(),
                1
            );
        }
        assert_eq!(unconverted, ["scrub:invalid"]);
        let old_evidence: String = scalar(
            &db,
            "SELECT evidence_sha256_hex FROM v2_shadow_hold_releases WHERE hold_id='scrub:old'",
        );
        assert_eq!(old_evidence, sha256_hex("old"));
        let incidents = db.prepare("SELECT affected_reservation_id FROM v2_shadow_loss_incidents ORDER BY affected_reservation_id")
            .unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(incidents, ["later", "latest", "old"]);
        assert_eq!(
            scalar::<i64>(&db, "SELECT COUNT(*) FROM v2_shadow_open_holds"),
            1
        );
    }

    fn repair_enrollment() -> Enrollment {
        Enrollment {
            enrollment_id: "e".into(),
            dataset_id: "dataset".into(),
            archive_id: "archive".into(),
            stream_id: "stream".into(),
            activation_seq: 1,
            policy_revision: 7,
            capability_revision: 9,
            wave: 2,
            repair_enabled: 1,
            integrity_revision: 2,
            admission_enabled: 0,
            state: "active".into(),
            open_incidents: 1,
            drill_hold: 0,
            compiled_policy_json: "{}".into(),
            policy_content_digest_hex: sha256_hex("policy"),
            custody_domain_a: "custody-a".into(),
            custody_domain_b: "custody-b".into(),
            custody_signer_a: "signer-a".into(),
            custody_signer_b: "signer-b".into(),
        }
    }

    #[test]
    fn successor_signing_lookup_does_not_reuse_accepted_task_after_policy_or_custody_rotation() {
        let db = Connection::open_in_memory().unwrap();
        let mut enrollment = repair_enrollment();
        let head = HeadRef {
            reservation_id: Some("head".into()),
            generation_seq: 2,
            checkpoint_sha256: sha256_hex("head"),
        };
        let target = SupersessionTarget {
            incident_id: "loss".into(),
            superseded_reservation_id: "head".into(),
            superseded_generation_seq: 2,
            affected_proof_id: "head-proof".into(),
            original_window_reservation_id: "head".into(),
        };
        let custody = |audit: &str, revision: u64| json!({"binding":{"audit_id":audit,"grant_revision":revision}});
        let current_custody = custody("audit-a", 1);
        let original =
            successor_reservation(&enrollment, &head, &target, &current_custody, 0).unwrap();
        db.execute_batch("CREATE TABLE tasks(task_id,state,attempt_count,selected_executor_id,created_at_ms);
          CREATE TABLE task_attempts(task_id,lease_expires_at_ms,max_granted_lease_expires_at_ms,finished_at_ms);
          CREATE TABLE task_attempt_results(task_id,attempt,report_json);
          CREATE TABLE v2_shadow_work_results(task_id,attempt,disposition);
          CREATE TABLE v2_shadow_task_specs(task_id,enrollment_id,reservation_id,proposed_reservation_id,side_spec_json);
          INSERT INTO tasks VALUES('accepted','committed',1,'hawk',10);
          INSERT INTO task_attempt_results VALUES('accepted',1,'{}');
          INSERT INTO v2_shadow_work_results VALUES('accepted',1,'accepted');").unwrap();
        db.execute("INSERT INTO v2_shadow_task_specs VALUES('accepted','e',NULL,?1,json_object('lane_key','sign_generation'))",
            [&original.reservation_id]).unwrap();
        let previous_result = |r: &ReservationRef| {
            db.query_row(
                LATEST_TASK_SQL,
                params![r.enrollment_id, r.reservation_id, "sign_generation"],
                |row| row.get::<_, Option<String>>("report_json"),
            )
            .optional()
            .unwrap()
            .flatten()
        };
        assert!(previous_result(&original).is_some());
        for changed in [custody("audit-b", 1), custody("audit-a", 2)] {
            let successor =
                successor_reservation(&enrollment, &head, &target, &changed, 0).unwrap();
            assert_eq!(successor.generation_seq, original.generation_seq);
            assert_ne!(successor.reservation_id, original.reservation_id);
            assert!(previous_result(&successor).is_none());
        }
        enrollment.policy_revision += 1;
        let successor =
            successor_reservation(&enrollment, &head, &target, &current_custody, 0).unwrap();
        assert_eq!(successor.generation_seq, original.generation_seq);
        assert_ne!(successor.reservation_id, original.reservation_id);
        assert!(previous_result(&successor).is_none());
        assert!(previous_result(&original).is_some());
    }

    #[test]
    fn repaired_scrub_outbox_binds_the_revision_of_the_exact_scheduled_winner() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=OFF;
          CREATE TABLE v2_shadow_current_sink_winners(reservation_id,ordinal,revision,attempt_id);
          CREATE TABLE v2_shadow_scrub_schedule(reservation_id,ordinal,revision,copy_attempt_id);
          INSERT INTO v2_shadow_current_sink_winners VALUES('repair','D0',3,'copy-rev3'),('elsewhere','D0',6,'unrelated');
          INSERT INTO v2_shadow_scrub_schedule VALUES('repair','D0',9,'copy-rev3');").unwrap();
        install(
            &db,
            include_str!("../migrations/0130_v2_shadow_orchestration_and_tuning.sql"),
            &["TABLE v2_shadow_dispatch_outbox"],
        );
        let select = |schedule| {
            db.query_row(
                SCRUB_ATTEMPT_SET_REVISION_SQL,
                params!["repair", "D0", schedule],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .unwrap()
        };
        assert_eq!(select(8), None, "the stale schedule does not dispatch");
        let revision = select(9).unwrap();
        db.execute(
            INSERT_DISPATCH_OUTBOX_SQL,
            params![
                "e",
                "scrub-repaired",
                "scrub",
                sha256_hex("intent"),
                "repair",
                "D0",
                revision,
                "{}",
                10,
                20
            ],
        )
        .unwrap();
        let persisted = db.query_row("SELECT ordinal,attempt_set_revision FROM v2_shadow_dispatch_outbox WHERE operation_id='scrub-repaired'",
            [], |row| Ok((row.get::<_, String>(0)?,row.get::<_, i64>(1)?))).unwrap();
        assert_eq!(persisted, ("D0".into(), 3));
        db.execute(
            "UPDATE v2_shadow_scrub_schedule SET copy_attempt_id='copy-rev2'",
            [],
        )
        .unwrap();
        assert_eq!(
            select(9),
            None,
            "the current winner must match the pinned copy"
        );
    }

    #[test]
    fn intake_tail_high_water_uses_covering_indexes_and_detects_post_baseline_tail() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE segment_stream_receipts(
                stream_id TEXT NOT NULL,
                receipt_key TEXT NOT NULL,
                PRIMARY KEY(stream_id, receipt_key)
             );
             CREATE TABLE v2_shadow_baseline_members(
                enrollment_id TEXT NOT NULL,
                member_ordinal INTEGER NOT NULL,
                stream_id TEXT NOT NULL,
                receipt_key TEXT NOT NULL,
                PRIMARY KEY(enrollment_id, member_ordinal),
                UNIQUE(enrollment_id, stream_id, receipt_key)
             );
             CREATE TABLE v2_shadow_intake(
                intake_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                enrollment_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                receipt_key TEXT NOT NULL,
                UNIQUE(enrollment_id, stream_id, receipt_key)
             );",
        )
        .unwrap();
        for i in 1..=600 {
            let key = format!("receipt-{i:06}");
            db.execute(
                "INSERT INTO segment_stream_receipts VALUES('s0', ?1)",
                [&key],
            )
            .unwrap();
            db.execute(
                "INSERT INTO v2_shadow_baseline_members VALUES('e0', ?1, 's0', ?2)",
                params![i, &key],
            )
            .unwrap();
        }
        let plan: Vec<String> = db
            .prepare(&format!("EXPLAIN QUERY PLAN {INTAKE_TAIL_HIGH_WATER_SQL}"))
            .unwrap()
            .query_map(params!["e0", "s0"], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter()
                .all(|line| !line.contains("SCAN v2_shadow_")
                    && !line.contains("SCAN segment_stream_"))
                && plan
                    .iter()
                    .any(|line| line
                        .contains("SEARCH v2_shadow_baseline_members USING COVERING INDEX"))
                && plan
                    .iter()
                    .any(|line| line.contains("SEARCH v2_shadow_intake USING COVERING INDEX"))
                && plan
                    .iter()
                    .any(|line| line.contains("SEARCH r EXISTS USING COVERING INDEX")),
            "expected covering index seeks on all three tables, got plan: {plan:?}"
        );
        let probe = || {
            db.query_row(INTAKE_TAIL_HIGH_WATER_SQL, params!["e0", "s0"], |row| {
                row.get::<_, String>(0)
            })
            .optional()
            .unwrap()
        };
        // No receipts past settled baseline -> no extra tail work.
        assert_eq!(probe(), None);
        // New post-baseline receipt arrives -> tail starts immediately at baseline ceiling.
        db.execute(
            "INSERT INTO segment_stream_receipts VALUES('s0', 'receipt-000601')",
            [],
        )
        .unwrap();
        assert_eq!(probe().as_deref(), Some("receipt-000600"));
        // Once admitted into intake and caught up -> back to None.
        db.execute(
            "INSERT INTO v2_shadow_intake(enrollment_id, stream_id, receipt_key) VALUES('e0', 's0', 'receipt-000601')",
            [],
        )
        .unwrap();
        assert_eq!(probe(), None);
        // Another receipt arrives -> tail starts from latest intake key.
        db.execute(
            "INSERT INTO segment_stream_receipts VALUES('s0', 'receipt-000602')",
            [],
        )
        .unwrap();
        assert_eq!(probe().as_deref(), Some("receipt-000601"));
    }
}
