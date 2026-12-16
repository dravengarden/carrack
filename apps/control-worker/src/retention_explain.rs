//! Explain-only raw-staging retirement evaluation.

use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct CopyPolicyRow {
    artifact_copy_id: String,
    artifact_id: String,
    dataset_id: String,
    verification_state: String,
    object_generation: Option<String>,
    r2_etag: Option<String>,
    stored_bytes: u64,
    staging_verified_at_ms: Option<u64>,
    backup_policy_id: String,
    policy_generation: u64,
    required_replicas: u64,
    required_failure_domains: u64,
    require_remote_readback: u64,
    object_observation_max_age_ms: u64,
    safety_delay_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct ObjectObservationRow {
    object_generation: Option<String>,
    r2_etag: Option<String>,
    body_bytes: Option<u64>,
    exists_in_r2: u64,
    observed_at_ms: u64,
}

#[derive(Deserialize)]
struct HawkReceiptRow {
    accepted_at_ms: u64,
}

#[derive(Deserialize)]
struct BackupSummaryRow {
    verified_replicas: u64,
    verified_failure_domains: u64,
    readback_replicas: u64,
    latest_verified_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Clone)]
struct EvaluationInput {
    staging_verification: GateState,
    object_generation: GateState,
    hawk_materialization: GateState,
    verified_backup_replicas: u64,
    verified_backup_failure_domains: u64,
    required_backup_replicas: u64,
    required_backup_failure_domains: u64,
    remote_readback: GateState,
    active_copy_leases: u64,
    active_holds: u64,
    prerequisites_accepted_at_ms: Option<u64>,
    safety_delay_ms: u64,
    now_ms: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum GateState {
    Satisfied,
    Missing,
}

impl GateState {
    const fn satisfied(self) -> bool {
        matches!(self, Self::Satisfied)
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct Predicate {
    name: &'static str,
    satisfied: bool,
    detail: String,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct Evaluation {
    decision: &'static str,
    predicates: Vec<Predicate>,
    delete_not_before_ms: Option<u64>,
}

struct Evidence {
    observation: Option<ObjectObservationRow>,
    hawk_receipt: Option<HawkReceiptRow>,
    backups: BackupSummaryRow,
    lease_count: u64,
    hold_count: u64,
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

fn predicate(name: &'static str, satisfied: bool, detail: String) -> Predicate {
    Predicate {
        name,
        satisfied,
        detail,
    }
}

fn evaluate(input: &EvaluationInput) -> Evaluation {
    let delete_not_before_ms = input
        .prerequisites_accepted_at_ms
        .and_then(|accepted| accepted.checked_add(input.safety_delay_ms));
    let predicates = vec![
        predicate(
            "staging_verified",
            input.staging_verification.satisfied(),
            if input.staging_verification.satisfied() {
                "R2 body verification accepted"
            } else {
                "R2 body is not verified"
            }
            .to_owned(),
        ),
        predicate(
            "object_generation_matches",
            input.object_generation.satisfied(),
            if input.object_generation.satisfied() {
                "Current R2 generation matches the catalog"
            } else {
                "R2 generation is missing or changed"
            }
            .to_owned(),
        ),
        predicate(
            "hawk_materialization_accepted",
            input.hawk_materialization.satisfied(),
            if input.hawk_materialization.satisfied() {
                "Hawk full-body rehash receipt accepted"
            } else {
                "No accepted Hawk materialization receipt"
            }
            .to_owned(),
        ),
        predicate(
            "backup_replica_count",
            input.verified_backup_replicas >= input.required_backup_replicas,
            format!(
                "{}/{} verified replicas",
                input.verified_backup_replicas, input.required_backup_replicas
            ),
        ),
        predicate(
            "backup_failure_domains",
            input.verified_backup_failure_domains >= input.required_backup_failure_domains,
            format!(
                "{}/{} failure domains",
                input.verified_backup_failure_domains, input.required_backup_failure_domains
            ),
        ),
        predicate(
            "backup_remote_readback",
            input.remote_readback.satisfied(),
            if input.remote_readback.satisfied() {
                "Required remote readback evidence accepted"
            } else {
                "Required remote readback evidence missing"
            }
            .to_owned(),
        ),
        predicate(
            "no_active_copy_lease",
            input.active_copy_leases == 0,
            format!("{} active copy leases", input.active_copy_leases),
        ),
        predicate(
            "no_active_hold",
            input.active_holds == 0,
            format!("{} active retention holds", input.active_holds),
        ),
        predicate(
            "safety_delay_elapsed",
            delete_not_before_ms.is_some_and(|deadline| input.now_ms >= deadline),
            delete_not_before_ms.map_or_else(
                || "Prerequisite acceptance time is unavailable".to_owned(),
                |deadline| format!("delete not before {deadline}"),
            ),
        ),
    ];
    Evaluation {
        decision: if predicates.iter().all(|item| item.satisfied) {
            "eligible"
        } else {
            "blocked"
        },
        predicates,
        delete_not_before_ms,
    }
}

async fn copy_policy(database: &D1Database, copy_id: &str) -> Result<Option<CopyPolicyRow>> {
    database
        .prepare(
            "SELECT c.artifact_copy_id, c.artifact_id, ad.dataset_id,
                    c.verification_state, c.object_generation, c.r2_etag,
                    c.stored_bytes, c.staging_verified_at_ms,
                    p.backup_policy_id, p.policy_generation, p.required_replicas,
                    p.required_failure_domains, p.require_remote_readback,
                    p.object_observation_max_age_ms, p.safety_delay_ms
               FROM artifact_copies c
               JOIN artifact_datasets ad ON ad.artifact_id = c.artifact_id
               JOIN backup_policies p
                 ON p.dataset_id = ad.dataset_id
                AND p.policy_purpose = 'retention'
                AND p.status = 'active'
              WHERE c.artifact_copy_id = ?1
              ORDER BY p.policy_generation DESC
              LIMIT 1",
        )
        .bind(&[JsValue::from_str(copy_id)])?
        .first::<CopyPolicyRow>(None)
        .await
}

async fn copy_exists(database: &D1Database, copy_id: &str) -> Result<bool> {
    Ok(database
        .prepare("SELECT artifact_copy_id FROM artifact_copies WHERE artifact_copy_id = ?1")
        .bind(&[JsValue::from_str(copy_id)])?
        .first::<serde_json::Value>(None)
        .await?
        .is_some())
}

async fn load_evidence(
    database: &D1Database,
    copy: &CopyPolicyRow,
    now_ms: u64,
) -> Result<Evidence> {
    let observation = database
        .prepare(
            "SELECT object_generation, r2_etag, body_bytes, exists_in_r2,
                    observed_at_ms
               FROM r2_object_observations
              WHERE artifact_copy_id = ?1
              ORDER BY observed_at_ms DESC, r2_object_observation_id DESC
              LIMIT 1",
        )
        .bind(&[JsValue::from_str(&copy.artifact_copy_id)])?
        .first::<ObjectObservationRow>(None)
        .await?;
    let hawk_receipt = database
        .prepare(
            "SELECT accepted_at_ms FROM hawk_materialization_receipts
              WHERE artifact_copy_id = ?1 AND state = 'accepted'
                AND accepted_at_ms IS NOT NULL
              ORDER BY accepted_at_ms DESC LIMIT 1",
        )
        .bind(&[JsValue::from_str(&copy.artifact_copy_id)])?
        .first::<HawkReceiptRow>(None)
        .await?;
    let backups = database
        .prepare(
            "SELECT COUNT(DISTINCT replica.backup_replica_plan_id) AS verified_replicas,
                    COUNT(DISTINCT replica.failure_domain) AS verified_failure_domains,
                    COUNT(DISTINCT CASE WHEN replica.full_readback_verified = 1
                                       THEN replica.backup_replica_plan_id END)
                        AS readback_replicas,
                    MAX(replica.verified_at_ms) AS latest_verified_at_ms
               FROM backup_set_members m
               JOIN backup_sets s
                 ON s.backup_set_id = m.backup_set_id AND s.state = 'verified'
               JOIN backup_verified_replica_authority replica
                 ON replica.backup_set_id = s.backup_set_id
              WHERE m.artifact_id = ?1",
        )
        .bind(&[JsValue::from_str(&copy.artifact_id)])?
        .first::<BackupSummaryRow>(None)
        .await?
        .unwrap_or(BackupSummaryRow {
            verified_replicas: 0,
            verified_failure_domains: 0,
            readback_replicas: 0,
            latest_verified_at_ms: None,
        });
    let lease_count = database
        .prepare(
            "SELECT COUNT(*) AS count FROM artifact_copy_leases
              WHERE artifact_copy_id = ?1 AND released_at_ms IS NULL
                AND lease_expires_at_ms > ?2",
        )
        .bind(&[
            JsValue::from_str(&copy.artifact_copy_id),
            value_u64(now_ms)?,
        ])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |row| row.count);
    let hold_count = database
        .prepare(
            "SELECT COUNT(*) AS count FROM retention_holds
              WHERE released_at_ms IS NULL
                AND (expires_at_ms IS NULL OR expires_at_ms > ?1)
                AND ((scope_kind = 'global' AND scope_id = '*')
                  OR (scope_kind = 'dataset' AND scope_id = ?2)
                  OR (scope_kind = 'artifact' AND scope_id = ?3)
                  OR (scope_kind = 'artifact_copy' AND scope_id = ?4)
                  OR (scope_kind = 'task' AND scope_id IN (
                        SELECT task_id FROM artifact_copy_leases
                         WHERE artifact_copy_id = ?4
                        UNION
                        SELECT task_id FROM hawk_materialization_receipts
                         WHERE artifact_copy_id = ?4
                     )))",
        )
        .bind(&[
            value_u64(now_ms)?,
            JsValue::from_str(&copy.dataset_id),
            JsValue::from_str(&copy.artifact_id),
            JsValue::from_str(&copy.artifact_copy_id),
        ])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |row| row.count);
    Ok(Evidence {
        observation,
        hawk_receipt,
        backups,
        lease_count,
        hold_count,
    })
}

fn evaluation_input(copy: &CopyPolicyRow, evidence: &Evidence, now_ms: u64) -> EvaluationInput {
    let observation_fresh = evidence.observation.as_ref().is_some_and(|observation| {
        observation.observed_at_ms <= now_ms
            && now_ms - observation.observed_at_ms <= copy.object_observation_max_age_ms
    });
    let generation_matches = observation_fresh
        && copy.object_generation.is_some()
        && copy.r2_etag.is_some()
        && evidence.observation.as_ref().is_some_and(|observation| {
            observation.exists_in_r2 == 1
                && observation.object_generation == copy.object_generation
                && observation.r2_etag == copy.r2_etag
                && observation.body_bytes == Some(copy.stored_bytes)
        });
    let prerequisite_times = [
        copy.staging_verified_at_ms,
        evidence
            .hawk_receipt
            .as_ref()
            .map(|receipt| receipt.accepted_at_ms),
        evidence.backups.latest_verified_at_ms,
    ];
    let prerequisites_accepted_at_ms = prerequisite_times
        .iter()
        .all(Option::is_some)
        .then(|| prerequisite_times.into_iter().flatten().max())
        .flatten();
    EvaluationInput {
        staging_verification: if copy.verification_state == "verified"
            && copy.staging_verified_at_ms.is_some()
        {
            GateState::Satisfied
        } else {
            GateState::Missing
        },
        object_generation: if generation_matches {
            GateState::Satisfied
        } else {
            GateState::Missing
        },
        hawk_materialization: if evidence.hawk_receipt.is_some() {
            GateState::Satisfied
        } else {
            GateState::Missing
        },
        verified_backup_replicas: evidence.backups.verified_replicas,
        verified_backup_failure_domains: evidence.backups.verified_failure_domains,
        required_backup_replicas: copy.required_replicas,
        required_backup_failure_domains: copy.required_failure_domains,
        remote_readback: if copy.require_remote_readback == 0
            || evidence.backups.readback_replicas >= copy.required_replicas
        {
            GateState::Satisfied
        } else {
            GateState::Missing
        },
        active_copy_leases: evidence.lease_count,
        active_holds: evidence.hold_count,
        prerequisites_accepted_at_ms,
        safety_delay_ms: copy.safety_delay_ms,
        now_ms,
    }
}

/// Explain whether one staged artifact copy satisfies every retirement gate.
///
/// This endpoint never persists a decision or invokes an object deletion.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization failures.
pub async fn explain(database: &D1Database, copy_id: &str, now_ms: u64) -> Result<Response> {
    let copy = copy_policy(database, copy_id).await?;
    let Some(copy) = copy else {
        if !copy_exists(database, copy_id).await? {
            return error_response("artifact_copy_not_found", "No such artifact copy", 404);
        }
        return Ok(Response::from_json(&json!({
            "artifact_copy_id": copy_id,
            "decision": "blocked",
            "predicates": [{
                "name": "active_backup_policy",
                "satisfied": false,
                "detail": "Artifact has no dataset binding or active backup policy"
            }],
            "delete_not_before_ms": null
        }))?
        .with_headers(no_store_headers()?));
    };
    let evidence = load_evidence(database, &copy, now_ms).await?;
    let evaluation = evaluate(&evaluation_input(&copy, &evidence, now_ms));
    Ok(Response::from_json(&json!({
        "artifact_copy_id": copy_id,
        "artifact_id": copy.artifact_id,
        "dataset_id": copy.dataset_id,
        "backup_policy": {
            "backup_policy_id": copy.backup_policy_id,
            "policy_generation": copy.policy_generation
        },
        "object_observation": evidence.observation,
        "decision": evaluation.decision,
        "predicates": evaluation.predicates,
        "delete_not_before_ms": evaluation.delete_not_before_ms
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eligible() -> EvaluationInput {
        EvaluationInput {
            staging_verification: GateState::Satisfied,
            object_generation: GateState::Satisfied,
            hawk_materialization: GateState::Satisfied,
            verified_backup_replicas: 2,
            verified_backup_failure_domains: 2,
            required_backup_replicas: 2,
            required_backup_failure_domains: 2,
            remote_readback: GateState::Satisfied,
            active_copy_leases: 0,
            active_holds: 0,
            prerequisites_accepted_at_ms: Some(1_000),
            safety_delay_ms: 500,
            now_ms: 1_500,
        }
    }

    #[test]
    fn every_independent_gate_is_required() {
        assert_eq!(evaluate(&eligible()).decision, "eligible");
        let mut blocked = eligible();
        blocked.active_holds = 1;
        assert_eq!(evaluate(&blocked).decision, "blocked");
    }

    #[test]
    fn missing_prerequisite_time_and_holds_are_both_explained() {
        let mut blocked = eligible();
        blocked.active_holds = 2;
        blocked.prerequisites_accepted_at_ms = None;
        let failed = evaluate(&blocked)
            .predicates
            .into_iter()
            .filter(|item| !item.satisfied)
            .map(|item| item.name)
            .collect::<Vec<_>>();
        assert_eq!(failed, vec!["no_active_hold", "safety_delay_elapsed"]);
    }
}
