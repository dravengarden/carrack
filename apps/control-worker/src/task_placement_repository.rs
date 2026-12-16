//! Deterministic placement of pending finite tasks onto active executor-pool members.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_TASKS_PER_TICK: u64 = 16;

#[derive(Deserialize)]
struct PendingCatalogTask {
    task_id: String,
    task_schema: u32,
    deadline_ms: u64,
    source_region: String,
    spec_sha256_hex: String,
    executor_pool_id: String,
    maximum_observation_age_ms: u64,
    placement_ttl_ms: u64,
    recovery_class: String,
    paid_fallback_window_ms: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct Candidate {
    executor_id: String,
    provider: String,
    failure_domain: String,
    generation: u64,
    last_observed_at_ms: Option<u64>,
    minimum_schema: u32,
    maximum_schema: u32,
    provider_preference: i64,
    active_task_count: u64,
    pool_generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementTickResult {
    pub selected_tasks: u64,
    pub unplaced_tasks: u64,
    pub backlog_remaining: bool,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn digest(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

async fn pending(database: &D1Database, now_ms: u64) -> Result<Vec<PendingCatalogTask>> {
    database
        .prepare(
            "SELECT t.task_id, t.task_schema, t.deadline_ms, t.source_region,
                    s.spec_sha256_hex,
                    json_extract(s.spec_json, '$.executor_pool_id') AS executor_pool_id,
                    json_extract(s.spec_json, '$.maximum_observation_age_ms')
                        AS maximum_observation_age_ms,
                    json_extract(s.spec_json, '$.placement_ttl_ms') AS placement_ttl_ms,
                    COALESCE(json_extract(s.spec_json, '$.recovery_class'), 'replayable')
                        AS recovery_class,
                    COALESCE(json_extract(s.spec_json, '$.paid_fallback_window_ms'), 0)
                        AS paid_fallback_window_ms
               FROM tasks t JOIN task_specs s USING (task_id)
              WHERE t.task_kind = 'catalog.scan'
                AND t.state IN ('pending', 'retry_wait')
                AND t.selected_executor_id IS NULL
                AND t.not_before_ms <= ?1 AND t.deadline_ms > ?1
              ORDER BY t.not_before_ms, t.task_id
              LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(MAX_TASKS_PER_TICK)?])?
        .all()
        .await?
        .results::<PendingCatalogTask>()
}

const CANDIDATES_SQL: &str = "SELECT e.executor_id, e.provider, e.failure_domain, e.generation,
                    e.last_observed_at_ms, w.minimum_schema, w.maximum_schema,
                    pp.preference AS provider_preference,
                    p.resource_generation AS pool_generation,
                    (SELECT COUNT(*) FROM tasks active
                      WHERE active.selected_executor_id = e.executor_id
                        AND active.task_kind != 'v2.stage'
                        AND active.task_kind NOT GLOB 'v2.shadow.*'
                        AND active.state IN ('leased', 'running', 'output_uploaded')
                    ) AS active_task_count
               FROM executor_pools p
               JOIN executor_pool_providers pp
                 ON pp.executor_pool_id = p.executor_pool_id
               JOIN executor_pool_memberships m
                 ON m.executor_pool_id = p.executor_pool_id AND m.state = 'active'
               JOIN executors e ON e.executor_id = m.executor_id
                 AND e.generation = m.executor_generation
                 AND e.provider = pp.provider_id
               JOIN executor_work_kinds w ON w.executor_id = e.executor_id
              WHERE p.executor_pool_id = ?1 AND p.state = 'active'
                AND e.status = 'ready'
                AND (e.source_region = ?2 OR e.provider = 'hawk-local')
                AND w.work_kind = 'catalog.scan'
              ORDER BY e.executor_id";

async fn candidates(database: &D1Database, task: &PendingCatalogTask) -> Result<Vec<Candidate>> {
    database
        .prepare(CANDIDATES_SQL)
        .bind(&[
            JsValue::from_str(&task.executor_pool_id),
            JsValue::from_str(&task.source_region),
        ])?
        .all()
        .await?
        .results::<Candidate>()
}

fn select(
    candidates: Vec<Candidate>,
    task_schema: u32,
    maximum_observation_age_ms: u64,
    recovery_class: &str,
    paid_fallback_window_ms: u64,
    deadline_ms: u64,
    now_ms: u64,
) -> Option<Candidate> {
    let mut eligible = candidates
        .into_iter()
        .filter(|candidate| {
            (candidate.minimum_schema..=candidate.maximum_schema).contains(&task_schema)
                && (candidate.provider == "hawk-local"
                    || (recovery_class == "bounded_replay_window"
                        && deadline_ms.saturating_sub(now_ms) <= paid_fallback_window_ms))
                && candidate.last_observed_at_ms.is_some_and(|observed_at_ms| {
                    observed_at_ms <= now_ms
                        && now_ms - observed_at_ms <= maximum_observation_age_ms
                })
        })
        .collect::<Vec<_>>();
    eligible.sort_by(|left, right| {
        left.active_task_count
            .cmp(&right.active_task_count)
            .then(left.provider_preference.cmp(&right.provider_preference))
            .then(left.failure_domain.cmp(&right.failure_domain))
            .then(left.executor_id.cmp(&right.executor_id))
    });
    eligible.into_iter().next()
}

struct PlacementMaterial {
    expires_at_ms: u64,
    input_digest: String,
    placement_plan_id: String,
    explanation: String,
}

fn placement_material(
    task: &PendingCatalogTask,
    candidate: &Candidate,
    now_ms: u64,
) -> Result<Option<PlacementMaterial>> {
    let expires_at_ms = now_ms
        .checked_add(task.placement_ttl_ms)
        .ok_or_else(|| worker::Error::RustError("placement expiry overflow".to_owned()))?
        .min(task.deadline_ms);
    if expires_at_ms <= now_ms {
        return Ok(None);
    }
    let input = json!({
        "planner_revision": "catalog-placement-v1",
        "task_id": task.task_id,
        "task_schema": task.task_schema,
        "task_spec_sha256_hex": task.spec_sha256_hex,
        "executor_pool_id": task.executor_pool_id,
        "executor_pool_generation": candidate.pool_generation,
        "executor_id": candidate.executor_id,
        "executor_provider": candidate.provider,
        "executor_generation": candidate.generation,
        "executor_observed_at_ms": candidate.last_observed_at_ms,
        "active_task_count": candidate.active_task_count,
        "provider_preference": candidate.provider_preference,
        "now_ms": now_ms,
        "expires_at_ms": expires_at_ms
    });
    let input_digest = digest(serde_json::to_vec(&input).map_err(|error| {
        worker::Error::RustError(format!("placement input serialization failed: {error}"))
    })?);
    let placement_plan_id = format!(
        "placement_{}",
        &digest(format!(
            "catalog-placement-v1:{}:{input_digest}",
            task.task_id
        ))[..40]
    );
    Ok(Some(PlacementMaterial {
        expires_at_ms,
        input_digest,
        placement_plan_id,
        explanation: serde_json::to_string(&json!({
        "executor_pool_id": task.executor_pool_id,
        "executor_pool_generation": candidate.pool_generation,
        "task_spec_sha256_hex": task.spec_sha256_hex,
        "allowance_requirement": "none"
        }))
        .map_err(|error| worker::Error::RustError(error.to_string()))?,
    }))
}

async fn persist(
    database: &D1Database,
    task: &PendingCatalogTask,
    candidate: &Candidate,
    now_ms: u64,
) -> Result<bool> {
    let Some(material) = placement_material(task, candidate, now_ms)? else {
        return Ok(false);
    };
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO placement_plans
                        (placement_plan_id, task_id, planner_revision, input_digest_hex,
                         selected_executor_id, selected_executor_generation,
                         allowance_reservation_id, upper_cost_microusd, decision,
                         explanation_json, created_at_ms, expires_at_ms,
                         allowance_requirement)
                     SELECT ?1, ?2, 'catalog-placement-v1', ?3, ?4, ?5,
                            NULL, NULL, 'selected', ?6, ?7, ?8, 'none'
                      WHERE EXISTS (
                        SELECT 1 FROM tasks
                         WHERE task_id = ?2 AND state IN ('pending', 'retry_wait')
                           AND selected_executor_id IS NULL
                      )
                     ON CONFLICT(task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&material.placement_plan_id),
                    JsValue::from_str(&task.task_id),
                    JsValue::from_str(&material.input_digest),
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.generation)?,
                    JsValue::from_str(&material.explanation),
                    value_u64(now_ms)?,
                    value_u64(material.expires_at_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE tasks
                        SET selected_executor_id = ?1,
                            selected_executor_generation = ?2,
                            placement_plan_digest_hex = ?3,
                            updated_at_ms = ?4
                      WHERE task_id = ?5 AND state IN ('pending', 'retry_wait')
                        AND selected_executor_id IS NULL
                        AND EXISTS (
                            SELECT 1 FROM placement_plans p
                             WHERE p.task_id = ?5 AND p.input_digest_hex = ?3
                               AND p.selected_executor_id = ?1
                               AND p.selected_executor_generation = ?2
                               AND p.allowance_requirement = 'none'
                        )",
                )
                .bind(&[
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.generation)?,
                    JsValue::from_str(&material.input_digest),
                    value_u64(now_ms)?,
                    JsValue::from_str(&task.task_id),
                ])?,
        ])
        .await?;
    let selected = database
        .prepare(
            "SELECT COUNT(*) AS count FROM tasks
              WHERE task_id = ?1 AND selected_executor_id = ?2
                AND selected_executor_generation = ?3
                AND placement_plan_digest_hex = ?4",
        )
        .bind(&[
            JsValue::from_str(&task.task_id),
            JsValue::from_str(&candidate.executor_id),
            value_u64(candidate.generation)?,
            JsValue::from_str(&material.input_digest),
        ])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|row| row.count == 1);
    Ok(selected)
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

const ARCHIVE_EXPIRED_UNLEASED_HISTORY_SQL: &str = "INSERT INTO placement_plan_history
    (placement_plan_id, task_id, planner_revision, input_digest_hex,
     selected_executor_id, selected_executor_generation,
     allowance_reservation_id, upper_cost_microusd, decision,
     explanation_json, created_at_ms, expires_at_ms,
     allowance_requirement, archived_at_ms, archive_reason)
 SELECT p.placement_plan_id, p.task_id, p.planner_revision,
        p.input_digest_hex, p.selected_executor_id,
        p.selected_executor_generation, p.allowance_reservation_id,
        p.upper_cost_microusd, p.decision, p.explanation_json,
        p.created_at_ms, p.expires_at_ms, p.allowance_requirement,
        ?1, 'expired_unleased'
   FROM placement_plans p JOIN tasks t USING (task_id)
  WHERE p.expires_at_ms <= ?1 AND t.state = 'pending'
    AND t.task_kind NOT IN ('backup.repair','v2.stage')
    AND t.task_kind NOT GLOB 'v2.shadow.*'
    AND t.attempt_count = 0
 ON CONFLICT(placement_plan_id) DO NOTHING";

async fn archive_expired_unleased(database: &D1Database, now_ms: u64) -> Result<()> {
    database
        .batch(vec![
            database
                .prepare(ARCHIVE_EXPIRED_UNLEASED_HISTORY_SQL)
                .bind(&[value_u64(now_ms)?])?,
            database
                .prepare(
                    "UPDATE catalog_container_dispatches
                        SET state = 'superseded', finished_at_ms = ?1
                      WHERE state = 'planned'
                        AND EXISTS (
                            SELECT 1
                              FROM placement_plans p
                              JOIN tasks t ON t.task_id = p.task_id
                             WHERE p.task_id = catalog_container_dispatches.task_id
                               AND p.input_digest_hex =
                                   catalog_container_dispatches.placement_input_digest_hex
                               AND p.expires_at_ms <= ?1
                               AND t.state = 'pending'
                               AND t.task_kind NOT IN ('backup.repair','v2.stage')
                               AND t.task_kind NOT GLOB 'v2.shadow.*'
                               AND t.attempt_count = 0
                        )",
                )
                .bind(&[value_u64(now_ms)?])?,
            database
                .prepare(
                    "UPDATE tasks
                        SET state = 'failed',
                            selected_executor_id = NULL,
                            selected_executor_generation = NULL,
                            placement_plan_digest_hex = NULL,
                            updated_at_ms = ?1
                      WHERE task_kind = 'catalog.scan'
                        AND state = 'pending' AND attempt_count = 0
                        AND deadline_ms <= ?1
                        AND NOT EXISTS (
                            SELECT 1 FROM catalog_container_dispatches d
                             WHERE d.task_id = tasks.task_id
                               AND d.state IN ('planned', 'starting', 'running')
                        )",
                )
                .bind(&[value_u64(now_ms)?])?,
            database
                .prepare(
                    "UPDATE tasks
                        SET selected_executor_id = NULL,
                            selected_executor_generation = NULL,
                            placement_plan_digest_hex = NULL,
                            updated_at_ms = ?1
                      WHERE state = 'pending' AND attempt_count = 0
                        AND task_kind NOT IN ('backup.repair','v2.stage')
                        AND task_kind NOT GLOB 'v2.shadow.*'
                        AND EXISTS (
                            SELECT 1 FROM placement_plans p
                             WHERE p.task_id = tasks.task_id
                               AND p.expires_at_ms <= ?1
                               AND EXISTS (
                                   SELECT 1 FROM placement_plan_history h
                                    WHERE h.placement_plan_id = p.placement_plan_id
                                      AND h.archive_reason = 'expired_unleased'
                               )
                        )",
                )
                .bind(&[value_u64(now_ms)?])?,
            database
                .prepare(
                    "DELETE FROM placement_plans
                      WHERE task_id IN (
                         SELECT t.task_id
                           FROM tasks t
                           CROSS JOIN placement_plans p
                           JOIN placement_plan_history h
                             ON h.placement_plan_id = p.placement_plan_id
                          WHERE t.state = 'pending' AND t.attempt_count = 0
                            AND t.selected_executor_id IS NULL
                            AND p.task_id = t.task_id
                            AND p.expires_at_ms <= ?1
                            AND h.archive_reason = 'expired_unleased'
                      )",
                )
                .bind(&[value_u64(now_ms)?])?,
        ])
        .await?;
    Ok(())
}

async fn archive_expired_retry_placement(database: &D1Database, now_ms: u64) -> Result<()> {
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO placement_plan_history
                        (placement_plan_id, task_id, planner_revision, input_digest_hex,
                         selected_executor_id, selected_executor_generation,
                         allowance_reservation_id, upper_cost_microusd, decision,
                         explanation_json, created_at_ms, expires_at_ms,
                         allowance_requirement, archived_at_ms, archive_reason)
                     SELECT p.placement_plan_id, p.task_id, p.planner_revision,
                            p.input_digest_hex, p.selected_executor_id,
                            p.selected_executor_generation, p.allowance_reservation_id,
                            p.upper_cost_microusd, p.decision, p.explanation_json,
                            p.created_at_ms, p.expires_at_ms, p.allowance_requirement,
                            ?1, 'expired_unleased'
                       FROM placement_plans p JOIN tasks t USING (task_id)
                      WHERE p.expires_at_ms <= ?1 AND t.state = 'retry_wait'
                        AND t.task_kind NOT IN ('backup.repair','v2.stage')
                        AND t.task_kind NOT GLOB 'v2.shadow.*'
                        AND t.lease_token_hash_hex IS NULL
                        AND t.lease_expires_at_ms IS NULL
                        AND NOT EXISTS (
                            SELECT 1 FROM catalog_container_dispatches d
                             WHERE d.task_id = t.task_id
                               AND d.state IN ('planned', 'starting', 'running')
                        )
                     ON CONFLICT(placement_plan_id) DO NOTHING",
                )
                .bind(&[value_u64(now_ms)?])?,
            database
                .prepare(
                    "UPDATE tasks
                        SET selected_executor_id = NULL,
                            selected_executor_generation = NULL,
                            placement_plan_digest_hex = NULL,
                            updated_at_ms = ?1
                      WHERE state = 'retry_wait' AND task_kind NOT IN ('backup.repair','v2.stage')
                        AND task_kind NOT GLOB 'v2.shadow.*'
                        AND lease_token_hash_hex IS NULL
                        AND lease_expires_at_ms IS NULL
                        AND EXISTS (
                            SELECT 1 FROM placement_plans p
                            JOIN placement_plan_history h
                              ON h.placement_plan_id = p.placement_plan_id
                           WHERE p.task_id = tasks.task_id AND p.expires_at_ms <= ?1
                             AND h.archive_reason = 'expired_unleased'
                        )",
                )
                .bind(&[value_u64(now_ms)?])?,
            database
                .prepare(
                    "DELETE FROM placement_plans
                      WHERE task_id IN (
                         SELECT t.task_id
                           FROM tasks t
                           CROSS JOIN placement_plans p
                           JOIN placement_plan_history h
                             ON h.placement_plan_id = p.placement_plan_id
                          WHERE t.state = 'retry_wait'
                            AND t.lease_token_hash_hex IS NULL
                            AND t.lease_expires_at_ms IS NULL
                            AND t.selected_executor_id IS NULL
                            AND p.task_id = t.task_id
                            AND p.expires_at_ms <= ?1
                            AND h.archive_reason = 'expired_unleased'
                      )",
                )
                .bind(&[value_u64(now_ms)?])?,
        ])
        .await?;
    Ok(())
}

pub async fn execute(database: &D1Database, now_ms: u64) -> Result<PlacementTickResult> {
    archive_expired_unleased(database, now_ms).await?;
    archive_expired_retry_placement(database, now_ms).await?;
    let tasks = pending(database, now_ms).await?;
    let inspected = u64::try_from(tasks.len()).unwrap_or(u64::MAX);
    let mut selected_tasks = 0;
    for task in &tasks {
        if let Some(candidate) = select(
            candidates(database, task).await?,
            task.task_schema,
            task.maximum_observation_age_ms,
            &task.recovery_class,
            task.paid_fallback_window_ms,
            task.deadline_ms,
            now_ms,
        ) && persist(database, task, &candidate, now_ms).await?
        {
            selected_tasks += 1;
        }
    }
    Ok(PlacementTickResult {
        selected_tasks,
        unplaced_tasks: inspected.saturating_sub(selected_tasks),
        backlog_remaining: pending(database, now_ms).await?.len()
            == usize::try_from(MAX_TASKS_PER_TICK).unwrap_or(usize::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str, active: u64, preference: i64) -> Candidate {
        Candidate {
            executor_id: id.to_owned(),
            provider: "cloudflare-containers".to_owned(),
            failure_domain: format!("cloudflare:{id}"),
            generation: 1,
            last_observed_at_ms: Some(999_000),
            minimum_schema: 1,
            maximum_schema: 1,
            provider_preference: preference,
            active_task_count: active,
            pool_generation: 1,
        }
    }

    #[test]
    fn selection_is_deterministic_and_load_first() {
        let selected = select(
            vec![candidate("preferred-busy", 1, 0), candidate("idle", 0, 10)],
            1,
            60_000,
            "bounded_replay_window",
            60_000,
            1_030_000,
            1_000_000,
        )
        .unwrap();
        assert_eq!(selected.executor_id, "idle");
    }

    #[test]
    fn selection_rejects_stale_or_incompatible_candidates() {
        let mut stale = candidate("stale", 0, 0);
        stale.last_observed_at_ms = Some(900_000);
        let mut incompatible = candidate("schema-two", 0, 0);
        incompatible.minimum_schema = 2;
        incompatible.maximum_schema = 2;
        assert!(
            select(
                vec![stale, incompatible],
                1,
                60_000,
                "bounded_replay_window",
                60_000,
                1_030_000,
                1_000_000
            )
            .is_none()
        );
    }

    #[test]
    fn replayable_work_waits_for_hawk_instead_of_paying_for_fallback() {
        let container = candidate("container", 0, 0);
        assert!(
            select(
                vec![container],
                1,
                60_000,
                "replayable",
                0,
                1_001_000,
                1_000_000
            )
            .is_none()
        );
        let mut hawk = candidate("hawk-batch", 0, 10);
        hawk.provider = "hawk-local".to_owned();
        assert_eq!(
            select(vec![hawk], 1, 60_000, "replayable", 0, 1_001_000, 1_000_000)
                .unwrap()
                .executor_id,
            "hawk-batch"
        );
    }

    #[test]
    fn expired_pending_sweeper_never_archives_backup_repair_placements() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE tasks (
                 task_id TEXT PRIMARY KEY,
                 task_kind TEXT NOT NULL,
                 state TEXT NOT NULL,
                 attempt_count INTEGER NOT NULL
             );
             CREATE TABLE placement_plans (
                 placement_plan_id TEXT PRIMARY KEY,
                 task_id TEXT NOT NULL,
                 planner_revision TEXT NOT NULL,
                 input_digest_hex TEXT NOT NULL,
                 selected_executor_id TEXT,
                 selected_executor_generation INTEGER,
                 allowance_reservation_id TEXT,
                 upper_cost_microusd INTEGER NOT NULL,
                 decision TEXT NOT NULL,
                 explanation_json TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 allowance_requirement TEXT NOT NULL
             );
             CREATE TABLE placement_plan_history (
                 placement_plan_id TEXT PRIMARY KEY,
                 task_id TEXT NOT NULL,
                 planner_revision TEXT NOT NULL,
                 input_digest_hex TEXT NOT NULL,
                 selected_executor_id TEXT,
                 selected_executor_generation INTEGER,
                 allowance_reservation_id TEXT,
                 upper_cost_microusd INTEGER NOT NULL,
                 decision TEXT NOT NULL,
                 explanation_json TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 allowance_requirement TEXT NOT NULL,
                 archived_at_ms INTEGER NOT NULL,
                 archive_reason TEXT NOT NULL
             );",
        )
        .unwrap();
        let h64 = "a".repeat(64);
        db.execute(
            "INSERT INTO tasks VALUES
               ('t-rep', 'backup.repair', 'pending', 0),
               ('t-cat', 'catalog.scan', 'pending', 0),
               ('t-shadow', 'v2.shadow.stage', 'pending', 0),
               ('t-shadow-repair', 'v2.shadow.repair-stage', 'pending', 0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans VALUES
               ('p-rep', 't-rep', 'v1', ?1, 'exec-1', 1, NULL, 0, 'selected', '{}', 100, 500, 'none'),
               ('p-cat', 't-cat', 'v1', ?1, 'exec-1', 1, NULL, 0, 'selected', '{}', 100, 500, 'none'),
               ('p-shadow', 't-shadow', 'v1', ?1, 'exec-1', 1, NULL, 0, 'selected', '{}', 100, 500, 'none'),
               ('p-shadow-repair', 't-shadow-repair', 'v1', ?1, 'exec-1', 1, NULL, 0, 'selected', '{}', 100, 500, 'none')",
            params![h64],
        )
        .unwrap();
        assert_eq!(
            db.execute(ARCHIVE_EXPIRED_UNLEASED_HISTORY_SQL, params![1_000_i64])
                .unwrap(),
            1,
            "only legacy non-repair expired pending placements may be archived"
        );
        let archived: Vec<String> = db
            .prepare(
                "SELECT placement_plan_id FROM placement_plan_history ORDER BY placement_plan_id",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(archived, vec!["p-cat".to_owned()]);
    }
}

#[cfg(test)]
mod phase1_load_tests {
    use super::*;

    #[test]
    fn v2_staging_load_does_not_change_v1_placement() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE executor_pools(executor_pool_id,resource_generation,state);
            CREATE TABLE executor_pool_providers(executor_pool_id,provider_id,preference);
            CREATE TABLE executor_pool_memberships(executor_pool_id,executor_id,executor_generation,state);
            CREATE TABLE executors(executor_id,provider,failure_domain,generation,last_observed_at_ms,status,source_region);
            CREATE TABLE executor_work_kinds(executor_id,minimum_schema,maximum_schema,work_kind);
            CREATE TABLE tasks(task_id,selected_executor_id,task_kind,state);
            INSERT INTO executor_pools VALUES('p',1,'active');
            INSERT INTO executor_pool_providers VALUES('p','hawk-local',0),('p','paid',1);
            INSERT INTO executor_pool_memberships VALUES('p','hawk',1,'active'),('p','other',1,'active');
            INSERT INTO executors VALUES('hawk','hawk-local','a',1,100,'ready','hawk'),
                ('other','paid','b',1,100,'ready','hawk');
            INSERT INTO executor_work_kinds VALUES('hawk',1,1,'catalog.scan'),('other',1,1,'catalog.scan');").unwrap();
        let chosen = || {
            let mut stmt = db.prepare(CANDIDATES_SQL).unwrap();
            let candidates = stmt
                .query_map(["p", "hawk"], |r| {
                    Ok(Candidate {
                        executor_id: r.get(0)?,
                        provider: r.get(1)?,
                        failure_domain: r.get(2)?,
                        generation: u64::try_from(r.get::<_, i64>(3)?).unwrap(),
                        last_observed_at_ms: r
                            .get::<_, Option<i64>>(4)?
                            .map(|v| u64::try_from(v).unwrap()),
                        minimum_schema: r.get(5)?,
                        maximum_schema: r.get(6)?,
                        provider_preference: r.get(7)?,
                        pool_generation: u64::try_from(r.get::<_, i64>(8)?).unwrap(),
                        active_task_count: u64::try_from(r.get::<_, i64>(9)?).unwrap(),
                    })
                })
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            select(candidates, 1, 1000, "bounded_replay_window", 1000, 200, 100)
                .unwrap()
                .executor_id
        };
        assert_eq!(chosen(), "hawk");
        db.execute(
            "INSERT INTO tasks VALUES('stage','hawk','v2.stage','leased')",
            [],
        )
        .unwrap();
        for kind in [
            "prepare",
            "sign",
            "stage",
            "marker",
            "anchor",
            "drill",
            "scrub",
            "repair-prepare",
            "repair-stage",
        ] {
            let id = format!("shadow-{kind}");
            db.execute(
                "INSERT INTO tasks VALUES(?1,'hawk',?2,'leased')",
                [&id, &format!("v2.shadow.{kind}")],
            )
            .unwrap();
        }
        for state in ["leased", "running", "output_uploaded", "committed"] {
            db.execute("UPDATE tasks SET state=?1", [state]).unwrap();
            assert_eq!(chosen(), "hawk");
        }
        db.execute(
            "INSERT INTO tasks VALUES('v1','hawk','catalog.scan','running')",
            [],
        )
        .unwrap();
        assert_eq!(chosen(), "other");
    }
}

/// Shadow placements are immutable, exclusively selected by Control and
/// never accounted as V1 placement load or recycled by the V1 planner.
pub(crate) mod shadow {
    use super::{
        D1Database, Deserialize, JsValue, MAX_D1_SAFE_INTEGER, Result, Serialize, digest, json,
        value_u64,
    };
    use crate::cf_v2_phase1_common::{
        invalid,
        shadow::{canonical, canonical_digest, require, safe_id},
    };
    use crate::dataset_policy_support::{value_opt_string, value_string};
    use serde_json::Value;
    use worker::d1::D1PreparedStatement;

    #[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
    #[serde(rename_all = "snake_case")]
    pub(crate) enum Kind {
        Prepare,
        Sign,
        Stage,
        Marker,
        Anchor,
        Drill,
        Scrub,
        RepairPrepare,
        RepairStage,
    }

    impl Kind {
        pub(crate) const fn db(self) -> &'static str {
            match self {
                Self::Prepare => "prepare",
                Self::Sign => "sign",
                Self::Stage => "stage",
                Self::Marker => "marker",
                Self::Anchor => "anchor",
                Self::Drill => "drill",
                Self::Scrub => "scrub",
                Self::RepairPrepare => "repair_prepare",
                Self::RepairStage => "repair_stage",
            }
        }
        pub(crate) fn task(self) -> String {
            format!("v2.shadow.{}", self.db().replace('_', "-"))
        }
        pub(crate) fn matches_action(self, action: &str) -> bool {
            match self {
                Self::Prepare => matches!(action, "prepare" | "seal_metadata"),
                Self::Sign => matches!(action, "sign_generation" | "sign_commit"),
                Self::Stage => action == "stage",
                Self::Marker => matches!(action, "marker_sign" | "marker_stage"),
                Self::Anchor => matches!(action, "anchor_sign" | "anchor_export"),
                Self::Drill => action == "drill",
                Self::Scrub => action == "scrub",
                Self::RepairPrepare => matches!(
                    action,
                    "repair_sign_generation"
                        | "repair_verify_source"
                        | "repair_seal_metadata"
                        | "repair_sign_commit"
                ),
                Self::RepairStage => action == "repair_stage",
            }
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[expect(clippy::struct_field_names, reason = "exact D1 executor projection")]
    pub(crate) struct Executor {
        pub(crate) executor_id: String,
        pub(crate) generation: u64,
        pub(crate) source_region: String,
    }

    // One outstanding selected task for each executor/enrollment, with
    // a finite aggregate cap. Count a task only once, including any
    // previous lease whose max-granted horizon has not drained yet.
    // Only one outstanding body operation may occupy the executor, even
    // before lease acquisition: the runner serializes spool and direct
    // payload work. Metadata/custody work retains the other slots.
    // The same predicate is repeated by the atomic placement INSERT.
    pub(crate) const MAX_ACTIVE_SHADOW_TASKS: u64 = 4;
    const BODY_ACTIONS_SQL: &str = "('prepare','sign_generation','stage','seal_metadata','marker_stage','repair_sign_generation','repair_verify_source','repair_seal_metadata','repair_stage')";

    fn shadow_slot_gate(enrollment: &str, now: &str, action: &str) -> String {
        let occupied = format!("FROM tasks t JOIN v2_shadow_task_specs s USING(task_id)
            WHERE s.selected_executor_id=e.executor_id AND s.selected_executor_generation=e.generation
              AND t.task_kind GLOB 'v2.shadow.*'
              AND ((t.state IN ('pending','leased','running','retry_wait') AND t.deadline_ms>{now})
                OR EXISTS(SELECT 1 FROM task_attempts a WHERE a.task_id=t.task_id
                  AND a.executor_id=e.executor_id AND a.executor_generation=e.generation
                  AND (a.finished_at_ms IS NULL OR MAX(a.lease_expires_at_ms,
                    COALESCE(a.max_granted_lease_expires_at_ms,a.lease_expires_at_ms))>{now})))");
        format!(
            "AND NOT EXISTS(SELECT 1 {occupied} AND s.enrollment_id={enrollment})
            AND (SELECT COUNT(*) {occupied}) < {MAX_ACTIVE_SHADOW_TASKS}
            AND ({action} NOT IN {BODY_ACTIONS_SQL} OR NOT EXISTS(
              SELECT 1 {occupied} AND json_extract(s.side_spec_json,'$.action') IN {BODY_ACTIONS_SQL}))"
        )
    }

    const PERSIST_HOLD_GATE_SQL: &str = "AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h
                WHERE (h.enrollment_id=json_extract(?1,'$.plan.enrollment_id') OR h.enrollment_id IS NULL)
                  AND ((json_extract(?1,'$.plan.reservation_id') IS NULL)
                    OR (h.kind='integrity' AND h.scope_digest_hex=json_extract(?1,'$.plan.document.lane_scope_sha256_hex'))))";

    const SELECT_EXECUTOR_SQL: &str = "SELECT e.executor_id,e.generation,e.source_region
        FROM executors e JOIN executor_work_kinds w USING(executor_id)
        WHERE e.kind='hawk' AND e.status='ready' AND w.work_kind=?1 AND w.minimum_schema<=1 AND w.maximum_schema>=1
          AND (?2 IS NULL OR e.executor_id=?2) AND (?3 IS NULL OR e.failure_domain=?3)
          AND e.last_observed_at_ms BETWEEN ?4-300000 AND ?4";

    fn select_executor_sql() -> String {
        format!(
            "{SELECT_EXECUTOR_SQL} {} ORDER BY e.executor_id LIMIT 1",
            shadow_slot_gate("?5", "?4", "?6")
        )
    }

    pub(crate) async fn select_executor(
        db: &D1Database,
        kind: Kind,
        preferred: Option<&str>,
        domain: Option<&str>,
        enrollment_id: &str,
        action: &str,
        now: u64,
    ) -> Result<Option<Executor>> {
        db.prepare(select_executor_sql())
            .bind(&[
                value_string(&kind.task()),
                value_opt_string(preferred),
                value_opt_string(domain),
                value_u64(now)?,
                value_string(enrollment_id),
                value_string(action),
            ])?
            .first(None)
            .await
    }

    /// Control-selected exact finite plan. The request digest covers the
    /// selected executor, predecessor/attempt revision, deadlines and the
    /// complete typed metadata-only side spec. No signed URLs/lease tokens
    /// or service credentials are durable.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[expect(
        clippy::struct_field_names,
        reason = "immutable side-spec plan binding"
    )]
    pub(crate) struct Plan {
        pub(crate) operation_id: String,
        pub(crate) enrollment_id: String,
        pub(crate) archive_id: String,
        pub(crate) dataset_id: String,
        pub(crate) reservation_id: Option<String>,
        pub(crate) proposed_reservation_id: Option<String>,
        pub(crate) predecessor_reservation_id: Option<String>,
        pub(crate) predecessor_checkpoint_sha256: Option<String>,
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
        pub(crate) created_at_ms: u64,
        pub(crate) deadline_ms: u64,
        pub(crate) executor: Executor,
        pub(crate) document: Value,
    }

    impl Plan {
        pub(crate) fn task_id(&self) -> String {
            format!("task_{}", &digest(&self.operation_id)[..40])
        }
        pub(crate) fn validate(&self) -> Result<()> {
            use crate::cf_v2_phase1_common::digest as valid_digest;
            let action = self.document["action"].as_str().unwrap_or_default();
            require(
                self.kind.matches_action(action)
                    && safe_id(&self.operation_id)
                    && safe_id(&self.enrollment_id)
                    && safe_id(&self.archive_id)
                    && safe_id(&self.dataset_id)
                    && safe_id(&self.executor.executor_id)
                    && self.executor.generation > 0
                    && self.generation_seq > 0
                    && self.generation_seq <= MAX_D1_SAFE_INTEGER
                    && valid_digest(&self.plan_binding_digest_hex)
                    && valid_digest(&self.member_root_sha256_hex)
                    && (1..=4096).contains(&self.member_count)
                    && self.source_bytes <= self.destination_bytes_limit
                    && self.destination_bytes_limit <= 64 * 1024 * 1024 * 1024
                    && self.destination_bytes_limit <= self.network_bytes_limit
                    && self.network_bytes_limit <= 128 * 1024 * 1024 * 1024
                    && (1..=172_800_000).contains(&self.runtime_limit_ms)
                    && self.deadline_ms > self.created_at_ms
                    && self.deadline_ms - self.created_at_ms <= self.runtime_limit_ms
                    && self.deadline_ms <= MAX_D1_SAFE_INTEGER
                    && self.document.get("schema").and_then(Value::as_str)
                        == Some("carrack-v2-shadow-work/v1")
                    && self
                        .document
                        .get("lane_scope_sha256_hex")
                        .and_then(Value::as_str)
                        .is_some_and(valid_digest)
                    && canonical(&self.document)?.len() <= 60 * 1024
                    && self.ordinal.is_some() == self.attempt_set_revision.is_some()
                    && match self.kind {
                        Kind::Stage => self.attempt_set_revision == Some(1),
                        Kind::RepairStage => {
                            self.valid_repair_slot("stage_binding", "attempt_set_revision")
                        }
                        Kind::RepairPrepare
                            if matches!(
                                action,
                                "repair_verify_source" | "repair_seal_metadata"
                            ) =>
                        {
                            self.valid_repair_slot("repair_slot", "revision")
                        }
                        _ => self
                            .attempt_set_revision
                            .is_none_or(|revision| revision == 1),
                    }
                    && (self.reservation_id.is_some() != self.proposed_reservation_id.is_some()),
                "Invalid finite selected-work plan",
            )
        }

        fn valid_repair_slot(&self, binding: &str, revision: &str) -> bool {
            let binding = &self.document[binding];
            self.reservation_id.is_some()
                && binding["reservation"]["reservation_id"].as_str()
                    == self.reservation_id.as_deref()
                && binding["reservation"]["enrollment_id"].as_str()
                    == Some(self.enrollment_id.as_str())
                && binding["reservation"]["generation_seq"].as_u64() == Some(self.generation_seq)
                && self.ordinal.is_some()
                && binding["ordinal"].as_str() == self.ordinal.as_deref()
                && self
                    .attempt_set_revision
                    .is_some_and(|v| (1..=MAX_D1_SAFE_INTEGER).contains(&v))
                && binding[revision].as_u64() == self.attempt_set_revision
        }
    }

    #[derive(Deserialize)]
    struct Recorded {
        request_sha256_hex: String,
        task_id: String,
    }

    /// Persist the exact task, selected placement, immutable side spec and
    /// dispatch disposition in one D1 batch. Optional writes reserve the
    /// exact stage attempt/capacity in the same transaction. A lost response
    /// rereads the existing disposition; no new selected executor or
    /// attempt may be manufactured under the same operation ID.
    #[expect(
        clippy::too_many_lines,
        reason = "atomic selected-work placement, side authority, outbox and receipt"
    )]
    pub(crate) async fn persist(
        db: &D1Database,
        plan: &Plan,
        extra: Vec<D1PreparedStatement>,
    ) -> Result<String> {
        plan.validate()?;
        let task_id = plan.task_id();
        let request_digest = canonical_digest(plan)?;
        let side_json = String::from_utf8(canonical(&plan.document)?)
            .map_err(|_| invalid("Invalid canonical side spec"))?;
        let spec_digest = digest(&side_json);
        let intent_json = String::from_utf8(canonical(plan)?)
            .map_err(|_| invalid("Invalid canonical selection"))?;
        require(
            intent_json.len() <= 65536,
            "Selection intent exceeds bounded outbox",
        )?;
        let replay = || async {
            let row=db.prepare("SELECT request_sha256_hex,task_id FROM v2_shadow_task_specs WHERE operation_id=?1")
                .bind(&[value_string(&plan.operation_id)])?.first::<Recorded>(None).await?;
            if let Some(row) = row {
                require(
                    row.request_sha256_hex == request_digest && row.task_id == task_id,
                    "Changed selected-work operation replay",
                )?;
                return Ok(Some(row.task_id));
            }
            Ok::<_, worker::Error>(None)
        };
        if let Some(prior) = replay().await? {
            return Ok(prior);
        }
        let placement_digest = canonical_digest(&(
            "v2-shadow-placement-v1",
            &task_id,
            &spec_digest,
            &plan.executor,
            plan.deadline_ms,
        ))?;
        let fields = json!({"task_id":task_id,"spec_digest":spec_digest,"placement_digest":placement_digest,
            "request_digest":request_digest,"kind":plan.kind.task(),"plan":plan});
        let data = value_string(&serde_json::to_string(&fields)?);
        let task=db.prepare(format!("INSERT INTO tasks(task_id,task_kind,task_schema,source,dataset,source_region,observation_id,
            member_set_root_hex,member_count,source_bytes,destination_bytes_limit,network_bytes_limit,runtime_limit_ms,
            not_before_ms,deadline_ms,state,selected_executor_id,selected_executor_generation,placement_plan_digest_hex,
            attempt_count,idempotency_key,created_by,audit_reason,created_at_ms,updated_at_ms,frozen_plan_digest_hex)
            SELECT json_extract(?1,'$.task_id'),json_extract(?1,'$.kind'),1,json_extract(?1,'$.plan.enrollment_id'),
              json_extract(?1,'$.plan.dataset_id'),e.source_region,json_extract(?1,'$.plan.operation_id'),
              json_extract(?1,'$.plan.member_root_sha256_hex'),json_extract(?1,'$.plan.member_count'),
              json_extract(?1,'$.plan.source_bytes'),json_extract(?1,'$.plan.destination_bytes_limit'),
              json_extract(?1,'$.plan.network_bytes_limit'),json_extract(?1,'$.plan.runtime_limit_ms'),
              json_extract(?1,'$.plan.created_at_ms'),json_extract(?1,'$.plan.deadline_ms'),'pending',e.executor_id,e.generation,
              json_extract(?1,'$.placement_digest'),0,json_extract(?1,'$.plan.operation_id'),'control','Exact finite shadow selection',
              json_extract(?1,'$.plan.created_at_ms'),json_extract(?1,'$.plan.created_at_ms'),json_extract(?1,'$.spec_digest')
            FROM executors e JOIN executor_work_kinds w USING(executor_id)
            WHERE e.executor_id=json_extract(?1,'$.plan.executor.executor_id') AND e.generation=json_extract(?1,'$.plan.executor.generation')
              AND e.status='ready' AND e.kind='hawk' AND e.source_region=json_extract(?1,'$.plan.executor.source_region')
              AND w.work_kind=json_extract(?1,'$.kind') AND w.minimum_schema<=1 AND w.maximum_schema>=1
              AND e.last_observed_at_ms BETWEEN json_extract(?1,'$.plan.created_at_ms')-300000 AND json_extract(?1,'$.plan.created_at_ms')
              {PERSIST_HOLD_GATE_SQL}
              {}",
                shadow_slot_gate("json_extract(?1,'$.plan.enrollment_id')","json_extract(?1,'$.plan.created_at_ms')","json_extract(?1,'$.plan.document.action')")))
            .bind(std::slice::from_ref(&data))?;
        let placement=db.prepare("INSERT INTO placement_plans(placement_plan_id,task_id,planner_revision,input_digest_hex,
            selected_executor_id,selected_executor_generation,allowance_reservation_id,upper_cost_microusd,
            decision,explanation_json,created_at_ms,expires_at_ms,allowance_requirement)
            VALUES(?2,json_extract(?1,'$.task_id'),'v2-shadow-placement-v1',json_extract(?1,'$.placement_digest'),
              json_extract(?1,'$.plan.executor.executor_id'),json_extract(?1,'$.plan.executor.generation'),NULL,0,'selected',
              json_object('side_spec_sha256_hex',json_extract(?1,'$.spec_digest')),
              json_extract(?1,'$.plan.created_at_ms'),json_extract(?1,'$.plan.deadline_ms'),'none')")
            .bind(&[data.clone(),value_string(&format!("placement-{}",digest(&task_id)))])?;
        let spec=db.prepare("INSERT INTO v2_shadow_task_specs(task_id,operation_id,request_sha256_hex,enrollment_id,archive_id,
            reservation_id,generation_seq,ordinal,attempt_set_revision,kind,member_root_sha256_hex,plan_binding_digest_hex,
            member_count,source_bytes,destination_bytes_limit,network_bytes_limit,runtime_limit_ms,deadline_ms,
            selected_executor_id,selected_executor_generation,side_spec_json,side_spec_sha256_hex,
            proposed_reservation_id,predecessor_reservation_id,predecessor_checkpoint_sha256)
            VALUES(json_extract(?1,'$.task_id'),json_extract(?1,'$.plan.operation_id'),json_extract(?1,'$.request_digest'),
              json_extract(?1,'$.plan.enrollment_id'),json_extract(?1,'$.plan.archive_id'),json_extract(?1,'$.plan.reservation_id'),
              json_extract(?1,'$.plan.generation_seq'),json_extract(?1,'$.plan.ordinal'),json_extract(?1,'$.plan.attempt_set_revision'),
              json_extract(?1,'$.plan.kind'),json_extract(?1,'$.plan.member_root_sha256_hex'),json_extract(?1,'$.plan.plan_binding_digest_hex'),
              json_extract(?1,'$.plan.member_count'),json_extract(?1,'$.plan.source_bytes'),json_extract(?1,'$.plan.destination_bytes_limit'),
              json_extract(?1,'$.plan.network_bytes_limit'),json_extract(?1,'$.plan.runtime_limit_ms'),json_extract(?1,'$.plan.deadline_ms'),
              json_extract(?1,'$.plan.executor.executor_id'),json_extract(?1,'$.plan.executor.generation'),?2,json_extract(?1,'$.spec_digest'),
              json_extract(?1,'$.plan.proposed_reservation_id'),json_extract(?1,'$.plan.predecessor_reservation_id'),json_extract(?1,'$.plan.predecessor_checkpoint_sha256'))")
            .bind(&[data.clone(),value_string(&side_json)])?;
        let outbox=db.prepare("INSERT INTO v2_shadow_dispatch_outbox
            (enrollment_id,operation_id,kind,request_sha256_hex,reservation_id,ordinal,attempt_set_revision,intent_json,created_at_ms,deadline_ms)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")
            .bind(&[value_string(&plan.enrollment_id),value_string(&plan.operation_id),value_string(plan.kind.db()),value_string(&request_digest),
                value_opt_string(plan.reservation_id.as_deref()),value_opt_string(plan.ordinal.as_deref()),
                plan.attempt_set_revision.map_or(Ok(JsValue::NULL),value_u64)?,value_string(&intent_json),value_u64(plan.created_at_ms)?,value_u64(plan.deadline_ms)?])?;
        let dispatch = db
            .prepare("INSERT INTO v2_shadow_dispatch_attempts VALUES(?1,?2,1,?3,?4,?5)")
            .bind(&[
                value_string(&plan.enrollment_id),
                value_string(&plan.operation_id),
                value_string(&request_digest),
                value_u64(plan.created_at_ms)?,
                value_u64(plan.deadline_ms)?,
            ])?;
        let receipt = db
            .prepare("INSERT INTO v2_shadow_dispatch_results VALUES(?1,?2,1,'applied',?3,?4)")
            .bind(&[
                value_string(&plan.enrollment_id),
                value_string(&plan.operation_id),
                value_string(&canonical_digest(&task_id)?),
                value_u64(plan.created_at_ms)?,
            ])?;
        let mut writes = vec![outbox, dispatch, task, placement, spec];
        writes.extend(extra);
        writes.push(receipt);
        let outcome = crate::d1_compat::batch_changes(db, writes).await;
        if let Some(prior) = replay().await? {
            return Ok(prior);
        }
        outcome?;
        Err(invalid("Selected shadow task did not record a disposition"))
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use rusqlite::{Connection, params};

        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "exact body/enrollment/aggregate selection and atomic placement CAS fences"
        )]
        fn shared_hawk_and_custody_slots_are_per_enrollment_and_globally_bounded() {
            let db = Connection::open_in_memory().unwrap();
            db.execute_batch("CREATE TABLE executors(executor_id TEXT,generation INTEGER,source_region TEXT,kind TEXT,status TEXT,failure_domain TEXT,last_observed_at_ms INTEGER);
                CREATE TABLE executor_work_kinds(executor_id TEXT,work_kind TEXT,minimum_schema INTEGER,maximum_schema INTEGER);
                CREATE TABLE tasks(task_id TEXT,task_kind TEXT,state TEXT,deadline_ms INTEGER);
                CREATE TABLE v2_shadow_open_holds(enrollment_id TEXT,kind TEXT,scope_digest_hex TEXT);
                CREATE TABLE v2_shadow_task_specs(task_id TEXT,enrollment_id TEXT,selected_executor_id TEXT,selected_executor_generation INTEGER,side_spec_json TEXT);
                CREATE TABLE task_attempts(task_id TEXT,executor_id TEXT,executor_generation INTEGER,finished_at_ms INTEGER,lease_expires_at_ms INTEGER,max_granted_lease_expires_at_ms INTEGER);
                INSERT INTO executors VALUES('hawk',1,'ap','hawk','ready','host',100),('custody',1,'ap','hawk','ready','isolated',100);
                INSERT INTO executor_work_kinds VALUES('hawk','v2.shadow.prepare',1,1),('hawk','v2.shadow.sign',1,1),
                  ('hawk','v2.shadow.stage',1,1),('hawk','v2.shadow.marker',1,1),
                  ('custody','v2.shadow.anchor',1,1),('custody','v2.shadow.drill',1,1);
                INSERT INTO tasks VALUES('a-prepare','v2.shadow.prepare','running',1000),('a-custody','v2.shadow.anchor','running',1000);
                INSERT INTO v2_shadow_task_specs VALUES('a-prepare','a','hawk',1,json_object('action','prepare')),
                  ('a-custody','a','custody',1,json_object('action','anchor_export'));
                INSERT INTO task_attempts VALUES('a-prepare','hawk',1,NULL,500,600),('a-custody','custody',1,NULL,500,600);").unwrap();
            let selected = |kind: &str,
                            executor: Option<&str>,
                            domain: Option<&str>,
                            enrollment: &str,
                            action: &str,
                            now: i64| {
                db.query_row(
                    &select_executor_sql(),
                    params![kind, executor, domain, now, enrollment, action],
                    |r| r.get::<_, String>(0),
                )
                .ok()
            };
            for (kind, action) in [
                ("v2.shadow.prepare", "prepare"),
                ("v2.shadow.sign", "sign_generation"),
                ("v2.shadow.stage", "stage"),
                ("v2.shadow.prepare", "seal_metadata"),
                ("v2.shadow.marker", "marker_stage"),
            ] {
                assert!(
                    selected(kind, Some("hawk"), None, "b", action, 100).is_none(),
                    "second body allocation must wait before reserving any attempt/capacity"
                );
            }
            assert_eq!(
                selected(
                    "v2.shadow.sign",
                    Some("hawk"),
                    None,
                    "b",
                    "sign_commit",
                    100
                )
                .as_deref(),
                Some("hawk")
            );
            assert_eq!(
                selected(
                    "v2.shadow.marker",
                    Some("hawk"),
                    None,
                    "b",
                    "marker_sign",
                    100
                )
                .as_deref(),
                Some("hawk")
            );
            assert!(
                selected(
                    "v2.shadow.sign",
                    Some("hawk"),
                    None,
                    "a",
                    "sign_commit",
                    100
                )
                .is_none()
            );
            for (kind, action) in [
                ("v2.shadow.anchor", "anchor_export"),
                ("v2.shadow.drill", "drill"),
            ] {
                assert_eq!(
                    selected(kind, None, Some("isolated"), "b", action, 100).as_deref(),
                    Some("custody")
                );
                assert!(selected(kind, None, Some("isolated"), "a", action, 100).is_none());
            }
            // The exact same slot predicate is used at placement CAS,
            // including the previous max-granted lease horizon.
            let cas = format!(
                "SELECT 1 FROM executors e WHERE e.executor_id=?2 {}",
                shadow_slot_gate(
                    "json_extract(?1,'$.plan.enrollment_id')",
                    "json_extract(?1,'$.plan.created_at_ms')",
                    "json_extract(?1,'$.plan.document.action')"
                )
            );
            let cas_allowed = |enrollment: &str, action: &str, now: i64| {
                db.query_row(
                    &cas,
                    params![
                        json!({"plan":{"enrollment_id":enrollment,"created_at_ms":now,"document":{"action":action}}})
                            .to_string(),
                        "hawk"
                    ],
                    |r| r.get::<_, i64>(0),
                )
                .is_ok()
            };
            assert!(cas_allowed("b", "sign_commit", 100));
            assert!(!cas_allowed("b", "stage", 100));
            assert!(!cas_allowed("a", "sign_commit", 100));
            db.execute_batch("UPDATE tasks SET state='failed' WHERE task_id='a-prepare';UPDATE task_attempts SET finished_at_ms=110 WHERE task_id='a-prepare';").unwrap();
            assert!(!cas_allowed("a", "prepare", 599));
            assert!(
                !cas_allowed("b", "marker_stage", 599),
                "outstanding max-granted body horizon remains fenced"
            );
            assert!(cas_allowed("a", "prepare", 600));
            assert!(cas_allowed("b", "marker_stage", 600));
            // Non-body assignments can fill the remaining bounded slots.
            for id in ["b", "c", "d"] {
                db.execute(
                    "INSERT INTO tasks VALUES(?1,'v2.shadow.sign','pending',1000)",
                    [id],
                )
                .unwrap();
                db.execute("INSERT INTO v2_shadow_task_specs VALUES(?1,?1,'hawk',1,json_object('action','sign_commit'))",[id]).unwrap();
            }
            assert!(
                selected(
                    "v2.shadow.sign",
                    Some("hawk"),
                    None,
                    "z",
                    "sign_commit",
                    100
                )
                .is_none()
            );
            assert!(!cas_allowed("z", "sign_commit", 100));
            assert!(cas_allowed("z", "prepare", 600));
            db.execute(
                "INSERT INTO v2_shadow_open_holds VALUES('a','integrity','held-lane')",
                [],
            )
            .unwrap();
            let hold_sql = format!("SELECT 1 WHERE 1 {PERSIST_HOLD_GATE_SQL}");
            let can_create = |enrollment: &str, reservation: Option<&str>, scope: &str| {
                db.query_row(&hold_sql,
                [json!({"plan":{"enrollment_id":enrollment,"reservation_id":reservation,"document":{"lane_scope_sha256_hex":scope}}}).to_string()],
                |r|r.get::<_,i64>(0)).is_ok()
            };
            assert!(
                !can_create("a", Some("r"), "held-lane"),
                "atomic task birth is fenced by the exact retry hold"
            );
            assert!(!can_create("a", None, "new-ordinary"));
            assert!(can_create("a", Some("r"), "unrelated-integrity"));
            assert!(can_create("b", None, "held-lane"));
        }
    }
}
