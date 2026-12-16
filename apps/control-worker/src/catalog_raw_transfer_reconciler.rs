//! Bounded creation of raw-transfer plans from committed catalog versions.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAX_PER_TICK: usize = 4;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct Candidate {
    catalog_id: String,
    generation: u64,
    sequence: u64,
    policy_generation: u64,
    source_artifact_id: String,
    source_artifact_kind: String,
    source_artifact_sha256_hex: String,
}

#[derive(Default, Debug, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub created_plans: u64,
    pub backlog_remaining: bool,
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

fn plan_id(candidate: &Candidate) -> String {
    let digest = Sha256::digest(format!(
        "catalog-raw-transfer-plan:v1\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
        candidate.catalog_id,
        candidate.generation,
        candidate.sequence,
        candidate.policy_generation,
        candidate.source_artifact_id,
        candidate.source_artifact_kind,
        candidate.source_artifact_sha256_hex
    ));
    format!("raw_plan_{}", &hex::encode(digest)[..40])
}

fn audit_id(plan_id: &str) -> String {
    let digest = Sha256::digest(format!("catalog-raw-transfer-plan-audit:v1\0{plan_id}"));
    format!("audit_{}", &hex::encode(digest)[..40])
}

async fn candidates(database: &D1Database) -> Result<Vec<Candidate>> {
    database
        .prepare(
            "SELECT v.catalog_id, v.generation, v.sequence, p.policy_generation,
                    a.catalog_artifact_id AS source_artifact_id,
                    a.artifact_kind AS source_artifact_kind,
                    a.artifact_sha256_hex AS source_artifact_sha256_hex
               FROM catalog_versions v
               JOIN catalog_raw_transfer_policies p
                 ON p.catalog_id = v.catalog_id AND p.state = 'active'
               JOIN catalog_artifacts a
                 ON a.catalog_artifact_id = CASE
                        WHEN v.sequence = 1 THEN v.snapshot_artifact_id
                        ELSE v.delta_artifact_id
                    END
              WHERE v.state = 'committed' AND a.state = 'verified'
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_raw_transfer_plans existing
                     WHERE existing.catalog_id = v.catalog_id
                       AND existing.generation = v.generation
                       AND existing.sequence = v.sequence
                       AND existing.policy_generation = p.policy_generation
                )
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_raw_transfer_plans completed
                     WHERE completed.catalog_id = v.catalog_id
                       AND completed.generation = v.generation
                       AND completed.sequence = v.sequence
                       AND completed.state = 'completed'
                )
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_versions earlier
                     WHERE earlier.catalog_id = v.catalog_id
                       AND earlier.generation = v.generation
                       AND earlier.sequence < v.sequence
                       AND earlier.state = 'committed'
                       AND NOT EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_plans predecessor
                             WHERE predecessor.catalog_id = earlier.catalog_id
                               AND predecessor.generation = earlier.generation
                               AND predecessor.sequence = earlier.sequence
                               AND predecessor.state = 'completed'
                       )
                )
              ORDER BY v.committed_at_ms DESC, v.catalog_id, v.generation, v.sequence
              LIMIT 5",
        )
        .all()
        .await?
        .results::<Candidate>()
}

async fn insert_plan(database: &D1Database, candidate: &Candidate, now_ms: u64) -> Result<bool> {
    let plan_id = plan_id(candidate);
    let detail_json = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-catalog-raw-transfer-plan-created/v1",
        "catalog_id": candidate.catalog_id,
        "generation": candidate.generation,
        "sequence": candidate.sequence,
        "policy_generation": candidate.policy_generation,
        "source_artifact_id": candidate.source_artifact_id,
        "source_artifact_kind": candidate.source_artifact_kind,
        "source_artifact_sha256_hex": candidate.source_artifact_sha256_hex
    }))?;
    let changes = crate::d1_compat::batch_changes(
        database,
        vec![
            database
                .prepare(
                    "INSERT INTO catalog_raw_transfer_plans (
                         plan_id, catalog_id, generation, sequence, policy_generation,
                         source_artifact_id, source_artifact_kind,
                         source_artifact_sha256_hex, state, created_at_ms
                     ) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9
                        WHERE NOT EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_plans
                             WHERE catalog_id = ?2 AND generation = ?3 AND sequence = ?4
                               AND policy_generation = ?5
                        )
                          AND NOT EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_plans
                             WHERE catalog_id = ?2 AND generation = ?3 AND sequence = ?4
                               AND state = 'completed'
                        )",
                )
                .bind(&[
                    JsValue::from_str(&plan_id),
                    JsValue::from_str(&candidate.catalog_id),
                    value_u64(candidate.generation)?,
                    value_u64(candidate.sequence)?,
                    value_u64(candidate.policy_generation)?,
                    JsValue::from_str(&candidate.source_artifact_id),
                    JsValue::from_str(&candidate.source_artifact_kind),
                    JsValue::from_str(&candidate.source_artifact_sha256_hex),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind, resource_id,
                         detail_json, created_at_ms
                     ) SELECT ?1, 'cloudflare-cron', 'create_catalog_raw_transfer_plan',
                              'catalog_raw_transfer_plan', ?2, ?3, ?4
                        WHERE EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_plans
                             WHERE plan_id = ?2 AND state = 'pending'
                        )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit_id(&plan_id)),
                    JsValue::from_str(&plan_id),
                    JsValue::from_str(&detail_json),
                    value_u64(now_ms)?,
                ])?,
        ],
    )
    .await?;
    let first = changes.first().copied().ok_or_else(|| {
        worker::Error::RustError("D1 omitted the raw-transfer plan result".to_owned())
    })?;
    Ok(first > 0)
}

/// Creates only the next predecessor-complete plan for each enabled catalog.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let rows = candidates(database).await?;
    let mut summary = Summary {
        backlog_remaining: rows.len() > MAX_PER_TICK,
        ..Summary::default()
    };
    for candidate in rows.iter().take(MAX_PER_TICK) {
        if insert_plan(database, candidate, now_ms).await? {
            summary.created_plans += 1;
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate() -> Candidate {
        Candidate {
            catalog_id: "hyperliquid-archive".to_owned(),
            generation: 1,
            sequence: 1,
            policy_generation: 1,
            source_artifact_id: "artifact-1".to_owned(),
            source_artifact_kind: "snapshot".to_owned(),
            source_artifact_sha256_hex: "ab".repeat(32),
        }
    }

    #[test]
    fn identity_binds_catalog_artifact_and_policy() {
        let base = candidate();
        assert_eq!(plan_id(&base), plan_id(&base));
        let mut changed = candidate();
        changed.policy_generation = 2;
        assert_ne!(plan_id(&base), plan_id(&changed));
        changed = candidate();
        changed.source_artifact_sha256_hex = "cd".repeat(32);
        assert_ne!(plan_id(&base), plan_id(&changed));
    }
}
