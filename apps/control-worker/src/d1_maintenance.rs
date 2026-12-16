//! Policy-governed, atomic bounded pruning of expired ephemeral D1 rows.
//!
//! Evaluates `control_retention_policies`, `control_cleanup_holds`, and global
//! `retention_holds` inside the deleting D1 transaction and commits deletion,
//! `cleanup_runs`, and `control_cleanup_cursors` atomically.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::d1_compat::batch_changes;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const RECORD_KIND_NONCES: &str = "executor_request_nonces";
const RECORD_KIND_ALERT_OUTBOX: &str = "alert_delivery_outbox";
const RECORD_KIND_ALERT_OUTBOX_DEAD_LETTER: &str = "alert_delivery_outbox_dead_letter";
const RECORD_KIND_TELEMETRY_RECEIPTS: &str = "telemetry_batch_receipts";
const RECORD_KIND_CLIO_DELIVERY_CLAIMS: &str = "clio_delivery_claims";
const RECORD_KIND_CLIO_EPISODE_BUDGETS: &str = "clio_episode_budgets";
const RECORD_KIND_V2_L1_SAFETY_ROLLUPS: &str = "v2_l1_safety_rollups";
const RECORD_KIND_V2_COPY_ACTIVE_REFS: &str = "v2_copy_active_references";
const RECORD_KIND_V2_ATTEMPT_PINS: &str = "v2_attempt_pins";
const RECORD_KIND_V2_CF_COST_PERF_ROLLUPS: &str = "v2_cf_cost_perf_rollups";
const RECORD_KIND_TIER1_TUNING_AUDIT_EVENTS: &str = "tier1_tuning_audit_events";
const RECORD_KIND_TIER1_TUNING_REQUESTS: &str = "tier1_tuning_requests";
const RECORD_KIND_V2_ATTEMPT_GRANTS: &str = "v2_attempt_grants";
const RECORD_KIND_CONTROL_ALERTS: &str = "control_alerts";
const RECORD_KIND_CLEANUP_RUNS: &str = "cleanup_runs";
const RECORD_KIND_IDEMPOTENCY_RECORDS: &str = "idempotency_records";
const RECORD_KIND_TASK_EVENTS: &str = "task_events";
const RECORD_KIND_ARTIFACT_COPY_LEASES: &str = "artifact_copy_leases";

/// Hard safety floors: never prune sooner than these bounds even if a policy
/// lowers `retain_detail_ms`.
const MIN_NONCE_RETAIN_MS: u64 = 60 * 60 * 1_000;
const MIN_ALERT_OUTBOX_RETAIN_MS: u64 = 24 * 60 * 60 * 1_000;
const MIN_ALERT_OUTBOX_DEAD_LETTER_RETAIN_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MIN_TELEMETRY_RECEIPT_RETAIN_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MIN_DELIVERY_CLAIM_RETAIN_MS: u64 = 60 * 60 * 1_000;
const MIN_EPISODE_BUDGET_RETAIN_MS: u64 = 2 * 60 * 60 * 1_000;
const MIN_L1_ROLLUP_RETAIN_MS: u64 = 24 * 60 * 60 * 1_000;
const MIN_RELEASED_COPY_REF_RETAIN_MS: u64 = 24 * 60 * 60 * 1_000;
const MIN_RELEASED_ATTEMPT_PIN_RETAIN_MS: u64 = 24 * 60 * 60 * 1_000;
const MIN_CF_COST_PERF_ROLLUP_RETAIN_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const MIN_TIER1_TUNING_AUDIT_RETAIN_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const MIN_TIER1_TUNING_REQUEST_RETAIN_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MIN_V2_ATTEMPT_GRANT_RETAIN_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MIN_CONTROL_ALERT_RETAIN_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MIN_CLEANUP_RUN_RETAIN_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const MIN_IDEMPOTENCY_RECORD_RETAIN_MS: u64 = 24 * 60 * 60 * 1_000;
const MIN_TASK_EVENT_RETAIN_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MIN_ARTIFACT_COPY_LEASE_RETAIN_MS: u64 = 24 * 60 * 60 * 1_000;

/// Hard per-tick cap matching the schema's `cleanup_batch_size <= 1000` bound.
const MAX_BATCH_SIZE: u64 = 1_000;

const LOAD_POLICY_SQL: &str =
    "SELECT retain_detail_ms, cleanup_batch_size, enabled, policy_revision
   FROM control_retention_policies
  WHERE record_kind = ?1
    AND disposition = 'delete'
    AND requires_rollup = 0";

const PRUNE_EXPIRED_NONCES_SQL: &str = "DELETE FROM executor_request_nonces
 WHERE rowid IN (
       SELECT n.rowid
         FROM executor_request_nonces n
         JOIN control_retention_policies p
           ON p.record_kind = 'executor_request_nonces'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE n.expires_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'executor_request_nonces'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY n.expires_at_ms
        LIMIT ?4
 )";

const PRUNE_DELIVERED_ALERT_OUTBOX_SQL: &str = "DELETE FROM alert_delivery_outbox
 WHERE rowid IN (
       SELECT o.rowid
         FROM alert_delivery_outbox o
         JOIN control_retention_policies p
           ON p.record_kind = 'alert_delivery_outbox'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE o.state = 'delivered'
          AND o.delivered_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'alert_delivery_outbox'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY o.delivered_at_ms
        LIMIT ?4
 )";

const PRUNE_DEAD_LETTER_ALERT_OUTBOX_SQL: &str = "DELETE FROM alert_delivery_outbox
 WHERE delivery_id IN (
       SELECT o.delivery_id
         FROM alert_delivery_outbox o
         JOIN control_retention_policies p
           ON p.record_kind = 'alert_delivery_outbox_dead_letter'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE o.state = 'dead_letter'
          AND o.next_attempt_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind IN ('alert_delivery_outbox_dead_letter', 'alert_delivery_outbox')
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY o.next_attempt_at_ms, o.delivery_id
        LIMIT ?4
 )";

const PRUNE_AGED_TELEMETRY_RECEIPTS_SQL: &str = "DELETE FROM telemetry_batch_receipts
 WHERE rowid IN (
       SELECT r.rowid
         FROM telemetry_batch_receipts r
         JOIN control_retention_policies p
           ON p.record_kind = 'telemetry_batch_receipts'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE r.reported_at_ms <= ?1
          AND EXISTS (
              SELECT 1 FROM hawk_telemetry_watermarks w
              JOIN telemetry_batch_receipts anchor
                ON anchor.telemetry_batch_id = w.telemetry_batch_id
               WHERE w.telemetry_pool_id = r.telemetry_pool_id
                 AND w.signal_kind = r.signal_kind
                 AND (r.reported_at_ms, r.telemetry_batch_id)
                     < (anchor.reported_at_ms, anchor.telemetry_batch_id)
          )
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'telemetry_batch_receipts'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY r.reported_at_ms
        LIMIT ?4
 )";

const PRUNE_EXPIRED_DELIVERY_CLAIMS_SQL: &str = "DELETE FROM clio_delivery_claims
 WHERE delivery_id IN (
       SELECT c.delivery_id
         FROM clio_delivery_claims c
         JOIN control_retention_policies p
           ON p.record_kind = 'clio_delivery_claims'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE c.lease_expires_at_ms <= ?3
          AND c.claimed_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM alert_delivery_outbox o
               WHERE o.delivery_id = c.delivery_id
                 AND o.state = 'pending'
          )
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'clio_delivery_claims'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY c.lease_expires_at_ms, c.delivery_id
        LIMIT ?4
 )";

const PRUNE_EXPIRED_EPISODE_BUDGETS_SQL: &str = "DELETE FROM clio_episode_budgets
 WHERE episode_key IN (
       SELECT b.episode_key
         FROM clio_episode_budgets b
         JOIN control_retention_policies p
           ON p.record_kind = 'clio_episode_budgets'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE b.expires_at_ms <= ?3
          AND b.updated_at_ms <= ?1
          AND (
              b.episode_paged = 0
              OR (
                  substr(b.episode_key, 1, 8) = 'carrack:'
                  AND NOT EXISTS (
                      SELECT 1
                        FROM control_alerts a
                       WHERE a.alert_id = substr(b.episode_key, 9)
                  )
              )
          )
          AND NOT EXISTS (
              SELECT 1
                FROM clio_delivery_claims c
                JOIN alert_delivery_outbox o
                  ON o.delivery_id = c.delivery_id
               WHERE c.episode_key = b.episode_key
                 AND o.state = 'pending'
          )
          AND (
              substr(b.episode_key, 1, 8) != 'carrack:'
              OR NOT EXISTS (
                  SELECT 1
                    FROM alert_delivery_outbox o
                   WHERE o.alert_id = substr(b.episode_key, 9)
                     AND o.state = 'pending'
              )
          )
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'clio_episode_budgets'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY b.expires_at_ms, b.episode_key
        LIMIT ?4
 )";

const PRUNE_EXPIRED_L1_ROLLUPS_SQL: &str = "DELETE FROM v2_l1_safety_rollups
 WHERE rollup_id IN (
       SELECT r.rollup_id
         FROM v2_l1_safety_rollups r
         JOIN control_retention_policies p
           ON p.record_kind = 'v2_l1_safety_rollups'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE r.expires_at_ms <= ?3
          AND r.received_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'v2_l1_safety_rollups'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY r.expires_at_ms, r.rollup_id
        LIMIT ?4
 )";

const PRUNE_EXPIRED_TIER1_TUNING_AUDIT_SQL: &str = "DELETE FROM tier1_tuning_audit_events
 WHERE event_id IN (
       SELECT e.event_id
         FROM tier1_tuning_audit_events e
         JOIN control_retention_policies p
           ON p.record_kind = 'tier1_tuning_audit_events'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.requires_no_references = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE e.expires_at_ms <= ?3
          AND e.created_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'tier1_tuning_audit_events'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY e.expires_at_ms, e.event_id
        LIMIT ?4
 )";

const PRUNE_EXPIRED_TIER1_TUNING_REQUESTS_SQL: &str = "DELETE FROM tier1_tuning_requests
 WHERE apply_request_id IN (
       SELECT r.apply_request_id
         FROM tier1_tuning_requests r
         JOIN control_retention_policies p
           ON p.record_kind = 'tier1_tuning_requests'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.requires_no_references = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE r.expires_at_ms <= ?3
          AND r.created_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'tier1_tuning_requests'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY r.expires_at_ms, r.apply_request_id
        LIMIT ?4
 )";

const PRUNE_EXPIRED_ATTEMPT_GRANTS_SQL: &str = "DELETE FROM v2_attempt_grants
 WHERE attempt_id IN (
       SELECT g.attempt_id
         FROM v2_attempt_grants g
         JOIN control_retention_policies p
           ON p.record_kind = 'v2_attempt_grants'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.requires_no_references = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE g.expires_at_ms <= ?3
          AND g.issued_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'v2_attempt_grants'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY g.expires_at_ms, g.attempt_id
        LIMIT ?4
 )";

const PRUNE_RELEASED_COPY_REFS_SQL: &str = "DELETE FROM v2_copy_active_references
 WHERE ref_id IN (
       SELECT r.ref_id
         FROM v2_copy_active_references r
         JOIN control_retention_policies p
           ON p.record_kind = 'v2_copy_active_references'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE r.released_at_ms IS NOT NULL
          AND r.released_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'v2_copy_active_references'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY r.released_at_ms, r.ref_id
        LIMIT ?4
 )";

const PRUNE_RELEASED_ATTEMPT_PINS_SQL: &str = "DELETE FROM v2_attempt_pins
 WHERE pin_id IN (
       SELECT p.pin_id
         FROM v2_attempt_pins p
         JOIN control_retention_policies pol
           ON pol.record_kind = 'v2_attempt_pins'
          AND pol.disposition = 'delete'
          AND pol.requires_rollup = 0
          AND pol.enabled = 1
          AND pol.policy_revision = ?2
        WHERE p.released_at_ms IS NOT NULL
          AND p.released_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'v2_attempt_pins'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY p.released_at_ms, p.pin_id
        LIMIT ?4
 )";

const PRUNE_EXPIRED_CF_COST_PERF_ROLLUPS_SQL: &str = "DELETE FROM v2_cf_cost_perf_rollups
 WHERE rollup_id IN (
       SELECT r.rollup_id
         FROM v2_cf_cost_perf_rollups r
         JOIN control_retention_policies p
           ON p.record_kind = 'v2_cf_cost_perf_rollups'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE r.expires_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'v2_cf_cost_perf_rollups'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY r.expires_at_ms, r.rollup_id
        LIMIT ?4
 )";

// Migration 0130 freezes the retention horizon on each immutable shadow
// observation, not in control_retention_policies. These Class B rows can
// expire without affecting any permanent spend or tuning audit evidence.
// Never subtract a second retention period from the recorded expiry.
const SHADOW_OBSERVATION_BATCH_SIZE: u64 = 250;
const PRUNE_EXPIRED_SHADOW_ROLLUPS_SQL: &str = "DELETE FROM v2_shadow_cost_rollups
 WHERE rollup_id IN (
       SELECT r.rollup_id
         FROM v2_shadow_cost_rollups r INDEXED BY v2_shadow_rollups_expiry
        WHERE r.expires_at_ms <= ?1
          AND r.expires_at_ms <= CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind='v2_shadow_cost_rollups'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
                 AND h.scope_kind='global' AND h.scope_id='*'
          )
        ORDER BY r.expires_at_ms,r.rollup_id
        LIMIT ?2
 )";

const PRUNE_EXPIRED_SHADOW_OBSERVATIONS_SQL: &str = "DELETE FROM v2_shadow_meter_observations
 WHERE observation_id IN (
       SELECT o.observation_id
         FROM v2_shadow_meter_observations o INDEXED BY v2_shadow_meter_expiry
        WHERE o.expires_at_ms <= ?1
          AND o.expires_at_ms <= CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
          AND NOT EXISTS (
              SELECT 1 FROM v2_shadow_cost_rollups r WHERE r.observation_id=o.observation_id
          )
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind='v2_shadow_meter_observations'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
                 AND h.scope_kind='global' AND h.scope_id='*'
          )
        ORDER BY o.expires_at_ms,o.observation_id
        LIMIT ?2
 )";

const PRUNE_RESOLVED_CONTROL_ALERTS_SQL: &str = "DELETE FROM control_alerts
 WHERE alert_id IN (
       SELECT a.alert_id
         FROM control_alerts a
         JOIN control_retention_policies p
           ON p.record_kind = 'control_alerts'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE a.state = 'resolved'
          AND a.resolved_at_ms IS NOT NULL
          AND a.resolved_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM alert_delivery_outbox o
               WHERE o.alert_id = a.alert_id
          )
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'control_alerts'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY a.resolved_at_ms, a.alert_id
        LIMIT ?4
 )";

const PRUNE_AGED_CLEANUP_RUNS_SQL: &str = "DELETE FROM cleanup_runs
 WHERE cleanup_run_id IN (
       SELECT r.cleanup_run_id
         FROM cleanup_runs r
         JOIN control_retention_policies p
           ON p.record_kind = 'cleanup_runs'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE r.finished_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'cleanup_runs'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY r.finished_at_ms, r.cleanup_run_id
        LIMIT ?4
 )";

const PRUNE_EXPIRED_IDEMPOTENCY_RECORDS_SQL: &str = "DELETE FROM idempotency_records
 WHERE rowid IN (
       SELECT i.rowid
         FROM idempotency_records i
         JOIN control_retention_policies p
           ON p.record_kind = 'idempotency_records'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE i.expires_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'idempotency_records'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY i.expires_at_ms, i.scope, i.idempotency_key
        LIMIT ?4
 )";

const PRUNE_AGED_TASK_EVENTS_SQL: &str = "DELETE FROM task_events
 WHERE rowid IN (
       SELECT e.rowid
         FROM task_events e
         JOIN control_retention_policies p
           ON p.record_kind = 'task_events'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE e.event_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM tasks t
               WHERE t.task_id = e.task_id
                 AND t.state NOT IN ('verified', 'committed', 'failed', 'cancelled', 'quarantined')
          )
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'task_events'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY e.event_at_ms, e.task_id, e.attempt, e.event_sequence
        LIMIT ?4
 )";

const PRUNE_RELEASED_ARTIFACT_COPY_LEASES_SQL: &str = "DELETE FROM artifact_copy_leases
 WHERE rowid IN (
       SELECT l.rowid
         FROM artifact_copy_leases l
         JOIN control_retention_policies p
           ON p.record_kind = 'artifact_copy_leases'
          AND p.disposition = 'delete'
          AND p.requires_rollup = 0
          AND p.enabled = 1
          AND p.policy_revision = ?2
        WHERE l.released_at_ms IS NOT NULL
          AND l.released_at_ms <= ?1
          AND NOT EXISTS (
              SELECT 1 FROM control_cleanup_holds h
               WHERE h.record_kind = 'artifact_copy_leases'
                 AND h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
          )
          AND NOT EXISTS (
              SELECT 1 FROM retention_holds h
               WHERE h.released_at_ms IS NULL
                 AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
                 AND h.scope_kind = 'global'
                 AND h.scope_id = '*'
          )
        ORDER BY l.released_at_ms, l.artifact_copy_id, l.task_id, l.lease_kind
        LIMIT ?4
 )";

const RECORD_CLEANUP_RUN_SQL: &str = "INSERT INTO cleanup_runs (
    cleanup_run_id, record_kind, policy_revision, cutoff_ms,
    examined_rows, deleted_rows, started_at_ms, finished_at_ms,
    outcome, detail_json
) SELECT ?1, ?2, ?3, ?4,
         changes(), changes(), ?5, ?5, 'succeeded',
         json_object(
             'schema', 'carrack-control-cleanup-run/v1',
             'record_kind', ?2,
             'retain_detail_ms', ?6,
             'batch_size', ?7,
             'deleted_rows', changes()
         )
   WHERE changes() > 0
ON CONFLICT(cleanup_run_id) DO NOTHING";

const UPDATE_CLEANUP_CURSOR_SQL: &str = "UPDATE control_cleanup_cursors
   SET last_cutoff_ms = ?1,
       last_run_at_ms = ?2,
       deleted_rows = deleted_rows + COALESCE(
           (SELECT deleted_rows FROM cleanup_runs WHERE cleanup_run_id = ?3),
           0
       ),
       last_error = NULL
 WHERE record_kind = ?4
   AND EXISTS (SELECT 1 FROM cleanup_runs WHERE cleanup_run_id = ?3)";

#[derive(Deserialize)]
struct RetentionPolicyRow {
    retain_detail_ms: u64,
    cleanup_batch_size: u64,
    enabled: u64,
    policy_revision: u64,
}

/// Bounded policy-governed D1 maintenance result emitted by one Cron tick.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Summary {
    /// Expired executor auth nonces removed in this tick.
    pub deleted_nonces: u64,
    /// Delivered alert outbox rows removed in this tick.
    pub deleted_alert_outbox: u64,
    /// Aged unreferenced telemetry batch receipts removed in this tick.
    pub deleted_telemetry_receipts: u64,
    /// Expired Clio episode budget windows removed in this tick.
    pub deleted_episode_budgets: u64,
    /// Expired V2 L1 unsampled safety rollups removed in this tick.
    pub deleted_l1_rollups: u64,
    /// Expired Clio delivery claim rows removed in this tick.
    pub deleted_delivery_claims: u64,
    /// Released V2 active copy reference rows removed in this tick.
    pub deleted_released_copy_refs: u64,
    /// Resolved unreferenced control alerts removed in this tick.
    pub deleted_control_alerts: u64,
    /// Aged cleanup run audit rows removed in this tick.
    pub deleted_cleanup_runs: u64,
    /// Expired HTTP idempotency records removed in this tick.
    pub deleted_idempotency_records: u64,
    /// Aged terminal task progress events removed in this tick.
    pub deleted_task_events: u64,
    /// Released artifact copy leases removed in this tick.
    pub deleted_artifact_copy_leases: u64,
    /// Aged dead-letter alert outbox rows removed in this tick.
    pub deleted_dead_letter_outbox: u64,
    /// Expired Tier-1 AI tuning audit event rows removed in this tick.
    pub deleted_tier1_tuning_audit_events: u64,
    /// Expired Tier-1 AI tuning idempotency request rows removed in this tick.
    pub deleted_tier1_tuning_requests: u64,
    /// Expired V2 attempt grant ledger rows removed in this tick.
    pub deleted_attempt_grants: u64,
    /// Expired shadow cost rollups removed before their source observations.
    pub deleted_shadow_cost_rollups: u64,
    /// Expired unreferenced shadow meter observations removed in this tick.
    pub deleted_shadow_meter_observations: u64,
    /// Whether every configured cleanup kind was skipped by policy or hold.
    pub skipped_by_policy_or_hold: bool,
    /// Whether any cleanup batch reached its configured `cleanup_batch_size` cap.
    pub backlog_remaining: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TargetOutcome {
    deleted: u64,
    skipped: bool,
    backlog: bool,
}

struct ReconcileOutcomes {
    nonces: TargetOutcome,
    outbox: TargetOutcome,
    dead_letter_outbox: TargetOutcome,
    receipts: TargetOutcome,
    delivery_claims: TargetOutcome,
    episode_budgets: TargetOutcome,
    l1_rollups: TargetOutcome,
    released_copy_refs: TargetOutcome,
    control_alerts: TargetOutcome,
    cleanup_runs: TargetOutcome,
    idempotency_records: TargetOutcome,
    task_events: TargetOutcome,
    artifact_copy_leases: TargetOutcome,
    expired_tier1_tuning_audit: TargetOutcome,
    expired_tier1_tuning_requests: TargetOutcome,
    expired_attempt_grants: TargetOutcome,
    shadow_rollups: TargetOutcome,
    shadow_observations: TargetOutcome,
}

impl Summary {
    const fn from_outcomes(o: &ReconcileOutcomes) -> Self {
        Self {
            deleted_nonces: o.nonces.deleted,
            deleted_alert_outbox: o.outbox.deleted,
            deleted_telemetry_receipts: o.receipts.deleted,
            deleted_episode_budgets: o.episode_budgets.deleted,
            deleted_l1_rollups: o.l1_rollups.deleted,
            deleted_delivery_claims: o.delivery_claims.deleted,
            deleted_released_copy_refs: o.released_copy_refs.deleted,
            deleted_control_alerts: o.control_alerts.deleted,
            deleted_cleanup_runs: o.cleanup_runs.deleted,
            deleted_idempotency_records: o.idempotency_records.deleted,
            deleted_task_events: o.task_events.deleted,
            deleted_artifact_copy_leases: o.artifact_copy_leases.deleted,
            deleted_dead_letter_outbox: o.dead_letter_outbox.deleted,
            deleted_tier1_tuning_audit_events: o.expired_tier1_tuning_audit.deleted,
            deleted_tier1_tuning_requests: o.expired_tier1_tuning_requests.deleted,
            deleted_attempt_grants: o.expired_attempt_grants.deleted,
            deleted_shadow_cost_rollups: o.shadow_rollups.deleted,
            deleted_shadow_meter_observations: o.shadow_observations.deleted,
            skipped_by_policy_or_hold: o.nonces.skipped
                && o.outbox.skipped
                && o.dead_letter_outbox.skipped
                && o.receipts.skipped
                && o.delivery_claims.skipped
                && o.episode_budgets.skipped
                && o.l1_rollups.skipped
                && o.released_copy_refs.skipped
                && o.control_alerts.skipped
                && o.cleanup_runs.skipped
                && o.idempotency_records.skipped
                && o.task_events.skipped
                && o.artifact_copy_leases.skipped
                && o.expired_tier1_tuning_audit.skipped
                && o.expired_tier1_tuning_requests.skipped
                && o.expired_attempt_grants.skipped
                && o.shadow_rollups.skipped
                && o.shadow_observations.skipped,
            backlog_remaining: o.nonces.backlog
                || o.outbox.backlog
                || o.dead_letter_outbox.backlog
                || o.receipts.backlog
                || o.delivery_claims.backlog
                || o.episode_budgets.backlog
                || o.l1_rollups.backlog
                || o.released_copy_refs.backlog
                || o.control_alerts.backlog
                || o.cleanup_runs.backlog
                || o.idempotency_records.backlog
                || o.task_events.backlog
                || o.artifact_copy_leases.backlog
                || o.expired_tier1_tuning_audit.backlog
                || o.expired_tier1_tuning_requests.backlog
                || o.expired_attempt_grants.backlog
                || o.shadow_rollups.backlog
                || o.shadow_observations.backlog,
        }
    }
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "D1 maintenance integer exceeds safe range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn cleanup_run_id(record_kind: &str, policy_revision: u64, now_ms: u64, cutoff_ms: u64) -> String {
    let digest = Sha256::digest(format!(
        "control-cleanup-run:v1\0{record_kind}\0{policy_revision}\0{now_ms}\0{cutoff_ms}"
    ));
    format!("cleanup_{}", &hex::encode(digest)[..40])
}

async fn prune_kind(
    database: &D1Database,
    record_kind: &str,
    delete_sql: &str,
    min_retain_ms: u64,
    now_ms: u64,
) -> Result<TargetOutcome> {
    let policy = database
        .prepare(LOAD_POLICY_SQL)
        .bind(&[JsValue::from_str(record_kind)])?
        .first::<RetentionPolicyRow>(None)
        .await?;
    let Some(policy) = policy else {
        return Ok(TargetOutcome {
            deleted: 0,
            skipped: true,
            backlog: false,
        });
    };
    if policy.enabled != 1 {
        return Ok(TargetOutcome {
            deleted: 0,
            skipped: true,
            backlog: false,
        });
    }

    let retain_ms = policy.retain_detail_ms.max(min_retain_ms);
    let cutoff_ms = now_ms.saturating_sub(retain_ms);
    let batch_size = policy.cleanup_batch_size.clamp(1, MAX_BATCH_SIZE);
    let run_id = cleanup_run_id(record_kind, policy.policy_revision, now_ms, cutoff_ms);
    let changes = batch_changes(
        database,
        vec![
            database.prepare(delete_sql).bind(&[
                value_u64(cutoff_ms)?,
                value_u64(policy.policy_revision)?,
                value_u64(now_ms)?,
                value_u64(batch_size)?,
            ])?,
            database.prepare(RECORD_CLEANUP_RUN_SQL).bind(&[
                JsValue::from_str(&run_id),
                JsValue::from_str(record_kind),
                value_u64(policy.policy_revision)?,
                value_u64(cutoff_ms)?,
                value_u64(now_ms)?,
                value_u64(retain_ms)?,
                value_u64(batch_size)?,
            ])?,
            database.prepare(UPDATE_CLEANUP_CURSOR_SQL).bind(&[
                value_u64(cutoff_ms)?,
                value_u64(now_ms)?,
                JsValue::from_str(&run_id),
                JsValue::from_str(record_kind),
            ])?,
        ],
    )
    .await?;
    let deleted = changes.first().copied().unwrap_or(0);
    Ok(TargetOutcome {
        deleted,
        skipped: false,
        backlog: deleted >= batch_size,
    })
}

/// The two row-expiry governed tables have a foreign-key dependency. The
/// source observation remains if *any* rollup survives this bounded pass.
/// This never deletes the permanent campaign ledger or tuning audit events.
async fn prune_shadow_observations(
    database: &D1Database,
    now_ms: u64,
) -> Result<(TargetOutcome, TargetOutcome)> {
    let changes = batch_changes(
        database,
        [
            PRUNE_EXPIRED_SHADOW_ROLLUPS_SQL,
            PRUNE_EXPIRED_SHADOW_OBSERVATIONS_SQL,
        ]
        .into_iter()
        .map(|sql| {
            database.prepare(sql).bind(&[
                value_u64(now_ms)?,
                value_u64(SHADOW_OBSERVATION_BATCH_SIZE)?,
            ])
        })
        .collect::<Result<Vec<_>>>()?,
    )
    .await?;
    let outcome = |deleted| TargetOutcome {
        deleted,
        skipped: deleted == 0,
        backlog: deleted >= SHADOW_OBSERVATION_BATCH_SIZE,
    };
    Ok((outcome(changes[0]), outcome(changes[1])))
}

/// Prune one policy-authorized batch of expired ephemeral D1 rows atomically.
///
/// Covers policy-enabled ephemeral records, including alert outbox rows,
/// imported telemetry receipts, Clio delivery claims, and episode budgets. Every deleting D1 batch
/// re-checks the active policy revision, cleanup holds, and global retention
/// holds inside the transaction, and commits deletion, `cleanup_runs`, and
/// `control_cleanup_cursors` together.
///
/// # Errors
///
/// Returns a D1 error if policy loading or an atomic cleanup batch fails.
#[expect(
    clippy::too_many_lines,
    reason = "bounded D1 maintenance invokes every Class B table pruner sequentially in one summary"
)]
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let nonces = prune_kind(
        database,
        RECORD_KIND_NONCES,
        PRUNE_EXPIRED_NONCES_SQL,
        MIN_NONCE_RETAIN_MS,
        now_ms,
    )
    .await?;
    let outbox = prune_kind(
        database,
        RECORD_KIND_ALERT_OUTBOX,
        PRUNE_DELIVERED_ALERT_OUTBOX_SQL,
        MIN_ALERT_OUTBOX_RETAIN_MS,
        now_ms,
    )
    .await?;
    let dead_letter_outbox = prune_kind(
        database,
        RECORD_KIND_ALERT_OUTBOX_DEAD_LETTER,
        PRUNE_DEAD_LETTER_ALERT_OUTBOX_SQL,
        MIN_ALERT_OUTBOX_DEAD_LETTER_RETAIN_MS,
        now_ms,
    )
    .await?;
    let receipts = prune_kind(
        database,
        RECORD_KIND_TELEMETRY_RECEIPTS,
        PRUNE_AGED_TELEMETRY_RECEIPTS_SQL,
        MIN_TELEMETRY_RECEIPT_RETAIN_MS,
        now_ms,
    )
    .await?;

    let delivery_claims = prune_kind(
        database,
        RECORD_KIND_CLIO_DELIVERY_CLAIMS,
        PRUNE_EXPIRED_DELIVERY_CLAIMS_SQL,
        MIN_DELIVERY_CLAIM_RETAIN_MS,
        now_ms,
    )
    .await?;
    let episode_budgets = prune_kind(
        database,
        RECORD_KIND_CLIO_EPISODE_BUDGETS,
        PRUNE_EXPIRED_EPISODE_BUDGETS_SQL,
        MIN_EPISODE_BUDGET_RETAIN_MS,
        now_ms,
    )
    .await?;
    let l1_rollups = prune_kind(
        database,
        RECORD_KIND_V2_L1_SAFETY_ROLLUPS,
        PRUNE_EXPIRED_L1_ROLLUPS_SQL,
        MIN_L1_ROLLUP_RETAIN_MS,
        now_ms,
    )
    .await?;
    let released_copy_refs = prune_kind(
        database,
        RECORD_KIND_V2_COPY_ACTIVE_REFS,
        PRUNE_RELEASED_COPY_REFS_SQL,
        MIN_RELEASED_COPY_REF_RETAIN_MS,
        now_ms,
    )
    .await?;
    let _released_attempt_pins = prune_kind(
        database,
        RECORD_KIND_V2_ATTEMPT_PINS,
        PRUNE_RELEASED_ATTEMPT_PINS_SQL,
        MIN_RELEASED_ATTEMPT_PIN_RETAIN_MS,
        now_ms,
    )
    .await?;
    let _expired_cost_perf_rollups = prune_kind(
        database,
        RECORD_KIND_V2_CF_COST_PERF_ROLLUPS,
        PRUNE_EXPIRED_CF_COST_PERF_ROLLUPS_SQL,
        MIN_CF_COST_PERF_ROLLUP_RETAIN_MS,
        now_ms,
    )
    .await?;
    let expired_tier1_tuning_audit = prune_kind(
        database,
        RECORD_KIND_TIER1_TUNING_AUDIT_EVENTS,
        PRUNE_EXPIRED_TIER1_TUNING_AUDIT_SQL,
        MIN_TIER1_TUNING_AUDIT_RETAIN_MS,
        now_ms,
    )
    .await?;
    let expired_tier1_tuning_requests = prune_kind(
        database,
        RECORD_KIND_TIER1_TUNING_REQUESTS,
        PRUNE_EXPIRED_TIER1_TUNING_REQUESTS_SQL,
        MIN_TIER1_TUNING_REQUEST_RETAIN_MS,
        now_ms,
    )
    .await?;
    let expired_attempt_grants = prune_kind(
        database,
        RECORD_KIND_V2_ATTEMPT_GRANTS,
        PRUNE_EXPIRED_ATTEMPT_GRANTS_SQL,
        MIN_V2_ATTEMPT_GRANT_RETAIN_MS,
        now_ms,
    )
    .await?;
    let control_alerts = prune_kind(
        database,
        RECORD_KIND_CONTROL_ALERTS,
        PRUNE_RESOLVED_CONTROL_ALERTS_SQL,
        MIN_CONTROL_ALERT_RETAIN_MS,
        now_ms,
    )
    .await?;
    let cleanup_runs = prune_kind(
        database,
        RECORD_KIND_CLEANUP_RUNS,
        PRUNE_AGED_CLEANUP_RUNS_SQL,
        MIN_CLEANUP_RUN_RETAIN_MS,
        now_ms,
    )
    .await?;
    let idempotency_records = prune_kind(
        database,
        RECORD_KIND_IDEMPOTENCY_RECORDS,
        PRUNE_EXPIRED_IDEMPOTENCY_RECORDS_SQL,
        MIN_IDEMPOTENCY_RECORD_RETAIN_MS,
        now_ms,
    )
    .await?;
    let task_events = prune_kind(
        database,
        RECORD_KIND_TASK_EVENTS,
        PRUNE_AGED_TASK_EVENTS_SQL,
        MIN_TASK_EVENT_RETAIN_MS,
        now_ms,
    )
    .await?;
    let artifact_copy_leases = prune_kind(
        database,
        RECORD_KIND_ARTIFACT_COPY_LEASES,
        PRUNE_RELEASED_ARTIFACT_COPY_LEASES_SQL,
        MIN_ARTIFACT_COPY_LEASE_RETAIN_MS,
        now_ms,
    )
    .await?;

    let (shadow_rollups, shadow_observations) = prune_shadow_observations(database, now_ms).await?;

    Ok(Summary::from_outcomes(&ReconcileOutcomes {
        nonces,
        outbox,
        dead_letter_outbox,
        receipts,
        delivery_claims,
        episode_budgets,
        l1_rollups,
        released_copy_refs,
        control_alerts,
        cleanup_runs,
        idempotency_records,
        task_events,
        artifact_copy_leases,
        expired_tier1_tuning_audit,
        expired_tier1_tuning_requests,
        expired_attempt_grants,
        shadow_rollups,
        shadow_observations,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params};
    use std::fs;
    use std::path::Path;

    fn migrated_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for file in files {
            db.execute_batch(&fs::read_to_string(&file).unwrap())
                .unwrap_or_else(|error| panic!("migration {} failed: {error}", file.display()));
        }
        db
    }

    #[allow(clippy::too_many_arguments)]
    fn run_atomic_batch(
        db: &Connection,
        record_kind: &str,
        delete_sql: &str,
        run_id: &str,
        policy_revision: i64,
        cutoff_ms: i64,
        now_ms: i64,
        retain_ms: i64,
        batch_size: i64,
    ) -> usize {
        let deleted = db
            .execute(
                delete_sql,
                params![cutoff_ms, policy_revision, now_ms, batch_size],
            )
            .unwrap();
        db.execute(
            RECORD_CLEANUP_RUN_SQL,
            params![
                run_id,
                record_kind,
                policy_revision,
                cutoff_ms,
                now_ms,
                retain_ms,
                batch_size
            ],
        )
        .unwrap();
        db.execute(
            UPDATE_CLEANUP_CURSOR_SQL,
            params![cutoff_ms, now_ms, run_id, record_kind],
        )
        .unwrap();
        deleted
    }

    fn explain_steps(db: &Connection, sql: &str) -> Vec<String> {
        db.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(
                params![5_000_000_i64, 1_i64, 100_000_000_i64, 500_i64],
                |row| row.get(3),
            )
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn health_and_command_plans_use_polling_indexes() {
        let db = migrated_db();
        let plan = |sql: &str, bindings: &[i64]| {
            db.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(rusqlite::params_from_iter(bindings), |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap()
                .join("\n")
        };
        let now = 10_000_000;
        let health = plan(crate::cf_v2_phase1_identity::V1_HEALTH_SQL, &[now]);
        for index in [
            "telemetry_reconciliation_runs_at",
            "automation_runs_failed_at",
        ] {
            assert!(health.contains(index), "{health}");
        }
        assert!(
            !health.contains("SCAN telemetry_reconciliation_runs"),
            "{health}"
        );
        assert!(!health.contains("SCAN automation_runs"), "{health}");

        let expiry = plan(
            crate::command_reconciler::EXPIRED_CANDIDATES_SQL,
            &[now, 32],
        );
        assert!(expiry.contains("agent_commands_active_expiry"), "{expiry}");
        assert!(!expiry.contains("SCAN agent_commands"), "{expiry}");

        // Grouping across executors walks only the pending subset in sequence order.
        let hints = plan(crate::agent_socket::PENDING_HINTS_SQL, &[now, 32]);
        assert!(
            hints.contains("SCAN agent_commands USING INDEX agent_commands_pending_sequence"),
            "{hints}"
        );
    }

    #[test]
    fn shadow_class_b_pruners_use_expiry_indexes_without_temp_btree() {
        let db = migrated_db();
        for (sql, expected_index) in [
            (PRUNE_EXPIRED_SHADOW_ROLLUPS_SQL, "v2_shadow_rollups_expiry"),
            (
                PRUNE_EXPIRED_SHADOW_OBSERVATIONS_SQL,
                "v2_shadow_meter_expiry",
            ),
        ] {
            let steps: Vec<String> = db
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([1_000_000_i64, 250], |row| row.get(3))
                .unwrap()
                .collect::<std::result::Result<_, _>>()
                .unwrap();
            assert!(
                steps.iter().any(|step| step.contains(expected_index)),
                "{steps:?}"
            );
            assert!(
                !steps.iter().any(|step| step.contains("TEMP B-TREE")),
                "{steps:?}"
            );
            assert!(
                !steps
                    .iter()
                    .any(|step| step.starts_with("SCAN r") || step.starts_with("SCAN o")),
                "{steps:?}"
            );
        }
    }

    #[test]
    fn shadow_prunes_exact_expiry_bounded_rollups_before_observations() {
        // Use the real expiry triggers and indexes against isolated Class B
        // rows. The complete upgrade fixture also checks the scope/FK guards.
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("
            PRAGMA foreign_keys=ON;
            CREATE TABLE v2_shadow_meter_observations(observation_id TEXT PRIMARY KEY,expires_at_ms INTEGER) WITHOUT ROWID;
            CREATE TABLE v2_shadow_cost_rollups(rollup_id TEXT PRIMARY KEY,observation_id TEXT NOT NULL
                REFERENCES v2_shadow_meter_observations(observation_id),expires_at_ms INTEGER) WITHOUT ROWID;
            CREATE TABLE control_cleanup_holds(record_kind TEXT,released_at_ms INTEGER,expires_at_ms INTEGER);
            CREATE TABLE retention_holds(scope_kind TEXT,scope_id TEXT,released_at_ms INTEGER,expires_at_ms INTEGER);
            CREATE INDEX v2_shadow_meter_expiry ON v2_shadow_meter_observations(expires_at_ms,observation_id);
            CREATE INDEX v2_shadow_rollups_expiry ON v2_shadow_cost_rollups(expires_at_ms,rollup_id);
            CREATE INDEX v2_shadow_rollup_observation ON v2_shadow_cost_rollups(observation_id);
        ").unwrap();
        let migration = include_str!("../migrations/0130_v2_shadow_orchestration_and_tuning.sql");
        for name in [
            "v2_shadow_meter_expired_delete",
            "v2_shadow_rollup_expired_delete",
        ] {
            let prefix = format!("CREATE TRIGGER {name}");
            let body = migration
                .split_once(&prefix)
                .unwrap()
                .1
                .split_once("END;")
                .unwrap()
                .0;
            db.execute_batch(&format!("{prefix}{body}END;")).unwrap();
        }
        db.execute_batch(
            "
            INSERT INTO v2_shadow_meter_observations VALUES('expired',100),('unreferenced',100),
                ('fresh',9007199254740991);
            INSERT INTO v2_shadow_cost_rollups VALUES('r1','expired',100),('r2','expired',100),
                ('fresh-r','fresh',9007199254740991);
            INSERT INTO retention_holds VALUES('global','*',NULL,NULL);
        ",
        )
        .unwrap();
        let prune = |sql, now: i64| db.execute(sql, [now, 1]).unwrap();
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_ROLLUPS_SQL, 100), 0);
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_OBSERVATIONS_SQL, 100), 0);
        db.execute("UPDATE retention_holds SET released_at_ms=100", [])
            .unwrap();
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_ROLLUPS_SQL, 99), 0);
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_ROLLUPS_SQL, 100), 1);
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_OBSERVATIONS_SQL, 100), 1); // unreferenced only
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM v2_shadow_meter_observations WHERE observation_id='expired'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_ROLLUPS_SQL, 100), 1);
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_OBSERVATIONS_SQL, 100), 1);
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_ROLLUPS_SQL, 100), 0);
        assert_eq!(prune(PRUNE_EXPIRED_SHADOW_OBSERVATIONS_SQL, 100), 0);
        assert!(
            db.execute(
                "DELETE FROM v2_shadow_cost_rollups WHERE rollup_id='fresh-r'",
                []
            )
            .is_err()
        );
    }

    #[test]
    fn migrated_schema_uses_dedicated_indexes_with_zero_temp_btree() {
        let db = migrated_db();
        for (sql, expected_index) in [
            (PRUNE_EXPIRED_NONCES_SQL, "executor_request_nonces_expiry"),
            (
                PRUNE_DELIVERED_ALERT_OUTBOX_SQL,
                "alert_delivery_outbox_delivered_age",
            ),
            (
                PRUNE_DEAD_LETTER_ALERT_OUTBOX_SQL,
                "alert_delivery_outbox_dead_letter_prune_idx",
            ),
            (
                PRUNE_AGED_TELEMETRY_RECEIPTS_SQL,
                "telemetry_batch_receipts_reported_age",
            ),
            (
                PRUNE_EXPIRED_DELIVERY_CLAIMS_SQL,
                "clio_delivery_claims_expires_idx",
            ),
            (
                PRUNE_EXPIRED_EPISODE_BUDGETS_SQL,
                "clio_episode_budgets_expires_idx",
            ),
            (
                PRUNE_EXPIRED_L1_ROLLUPS_SQL,
                "v2_l1_safety_rollups_expires_idx",
            ),
            (
                PRUNE_RELEASED_COPY_REFS_SQL,
                "v2_copy_active_references_released_prune_idx",
            ),
            (
                PRUNE_RELEASED_ATTEMPT_PINS_SQL,
                "v2_attempt_pins_released_prune_idx",
            ),
            (
                PRUNE_EXPIRED_CF_COST_PERF_ROLLUPS_SQL,
                "v2_cf_cost_perf_rollups_expires_idx",
            ),
            (
                PRUNE_EXPIRED_TIER1_TUNING_AUDIT_SQL,
                "tier1_tuning_audit_events_expires_idx",
            ),
            (
                PRUNE_EXPIRED_TIER1_TUNING_REQUESTS_SQL,
                "tier1_tuning_requests_expires_idx",
            ),
            (
                PRUNE_EXPIRED_ATTEMPT_GRANTS_SQL,
                "v2_attempt_grants_expires_idx",
            ),
            (
                PRUNE_RESOLVED_CONTROL_ALERTS_SQL,
                "control_alerts_resolved_prune_idx",
            ),
            (
                PRUNE_AGED_CLEANUP_RUNS_SQL,
                "cleanup_runs_finished_prune_idx",
            ),
            (
                PRUNE_EXPIRED_IDEMPOTENCY_RECORDS_SQL,
                "idempotency_records_expires_idx",
            ),
            (PRUNE_AGED_TASK_EVENTS_SQL, "task_events_event_at_idx"),
            (
                PRUNE_RELEASED_ARTIFACT_COPY_LEASES_SQL,
                "artifact_copy_leases_prune_idx",
            ),
        ] {
            let plan = explain_steps(&db, sql);
            assert!(
                plan.iter().any(|step| step.contains(expected_index)),
                "expected {expected_index}, got {plan:?}"
            );
            assert!(
                !plan.iter().any(|step| step.contains("TEMP B-TREE")),
                "unexpected temp b-tree in {plan:?}"
            );
        }
    }

    #[test]
    fn atomic_delete_blocks_when_disabled_or_held_and_audits_when_enabled() {
        let db = migrated_db();
        let run_nonces = |id: &str, rev: i64, now: i64| {
            run_atomic_batch(
                &db,
                RECORD_KIND_NONCES,
                PRUNE_EXPIRED_NONCES_SQL,
                id,
                rev,
                5_000_000,
                now,
                86_400_000,
                3,
            )
        };
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        for index in 0..5_i64 {
            db.execute(
                "INSERT INTO executor_request_nonces VALUES ('exec', 1, printf('%064d', ?1), 1, 1, ?2)",
                params![index, 1_000 + index * 100],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO executor_request_nonces VALUES ('exec', 1, printf('%064d', 100), 1, 1, ?1)",
            params![100_000_000_i64],
        )
        .unwrap();

        assert_eq!(run_nonces("run-disabled", 1, 91_400_000), 0);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM cleanup_runs", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );

        db.execute(
            "UPDATE control_retention_policies SET enabled = 1, policy_revision = 2 WHERE record_kind = 'executor_request_nonces'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO retention_holds VALUES ('rh1','global','*','hold','operator',1,NULL,NULL)",
            [],
        )
        .unwrap();
        assert_eq!(run_nonces("run-held", 2, 91_400_000), 0);

        db.execute("UPDATE retention_holds SET released_at_ms = 2", [])
            .unwrap();
        db.execute(
            "INSERT INTO control_cleanup_holds VALUES ('ch1','executor_request_nonces','global','*','hold',1,NULL,NULL)",
            [],
        )
        .unwrap();
        assert_eq!(run_nonces("run-ch", 2, 91_400_000), 0);

        db.execute("UPDATE control_cleanup_holds SET released_at_ms = 3", [])
            .unwrap();
        assert_eq!(run_nonces("run-1", 2, 91_400_000), 3);
        assert_eq!(run_nonces("run-2", 2, 91_400_001), 2);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM executor_request_nonces", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn prunes_only_aged_delivered_outbox_and_unreferenced_telemetry_receipts() {
        let db = migrated_db();
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();

        // Alert outbox: 2 old delivered, 1 pending, 1 fresh delivered
        db.execute_batch(
            "INSERT INTO alert_delivery_outbox VALUES
               ('d1','a1','opened','{}','delivered',1,100,1000,200,NULL,100),
               ('d2','a2','opened','{}','delivered',1,200,2000,200,NULL,200),
               ('d3','a3','opened','{}','pending',0,300,NULL,NULL,NULL,300),
               ('d4','a4','opened','{}','delivered',1,90000000,90000000,200,NULL,90000000);",
        )
        .unwrap();
        db.execute(
            "UPDATE control_retention_policies SET enabled = 1, policy_revision = 2 WHERE record_kind = 'alert_delivery_outbox'",
            [],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_ALERT_OUTBOX,
                PRUNE_DELIVERED_ALERT_OUTBOX_SQL,
                "run-outbox-1",
                2,
                5000,
                2_000_000_000,
                1_209_600_000,
                500
            ),
            2
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM alert_delivery_outbox", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );

        // Telemetry receipts: 1 old unreferenced, 1 old referenced by watermark, 1 fresh
        let hash = "a".repeat(64);
        db.execute(
            "INSERT INTO telemetry_batch_receipts VALUES
               ('r-old','ex1',1,'p1','logs','otlp-json-gzip','k1',10,?1,100,200,0,1,200,1000),
               ('r-wm','ex1',1,'p1','logs','otlp-json-gzip','k2',10,?1,200,300,2,3,300,2000),
               ('r-z-unimported','ex1',1,'p1','logs','otlp-json-gzip','k4',10,?1,300,400,6,7,400,2000),
               ('r-no-watermark','ex1',1,'p1','metrics','otlp-json-gzip','k5',10,?1,100,200,0,1,200,1000),
               ('r-new','ex1',1,'p1','logs','otlp-json-gzip','k3',10,?1,90000000,90000100,4,5,90000100,90000100)",
            params![hash],
        )
        .unwrap();
        db.execute(
            "INSERT INTO hawk_telemetry_watermarks VALUES ('p1','logs','r-wm','k2',?1,2500,1)",
            params![hash],
        )
        .unwrap();
        db.execute(
            "UPDATE control_retention_policies SET enabled = 1, policy_revision = 2 WHERE record_kind = 'telemetry_batch_receipts'",
            [],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_TELEMETRY_RECEIPTS,
                PRUNE_AGED_TELEMETRY_RECEIPTS_SQL,
                "run-receipts-1",
                2,
                5000,
                3_000_000_000,
                2_592_000_000,
                250
            ),
            1
        );
        let remaining: Vec<String> = db
            .prepare("SELECT telemetry_batch_id FROM telemetry_batch_receipts ORDER BY telemetry_batch_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            remaining,
            vec!["r-new", "r-no-watermark", "r-wm", "r-z-unimported"]
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single end-to-end test covers episode budgets, L1 rollups, delivery claims, and released copy refs"
    )]
    fn prunes_v2_class_b_tables_at_exact_single_retention_cutoff_and_protects_active_episodes() {
        let db = migrated_db();
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();

        // Writer-generated timestamps: T = 10_000_000_000.
        // Episode budgets expire at T + 2h (7_200_000 ms), matching retention policy.
        let t0: i64 = 10_000_000_000;
        let ep_ttl: i64 = 7_200_000;
        db.execute(
            "INSERT INTO clio_episode_budgets VALUES
               ('ep-recovered', ?1, 1, 0, ?1, 'critical', 0, ?2, ?1),
               ('ep-still-paged', ?1, 1, 0, ?1, 'critical', 1, ?2, ?1),
               ('ep-fresh', ?3, 1, 0, ?3, 'critical', 0, ?4, ?3)",
            params![t0, t0 + ep_ttl, t0 + 1_000, t0 + 1_000 + ep_ttl],
        )
        .unwrap();
        db.execute(
            "UPDATE control_retention_policies SET enabled = 1, policy_revision = 2 WHERE record_kind = 'clio_episode_budgets'",
            [],
        )
        .unwrap();
        // 1ms before expiry -> nothing pruned.
        let just_before = t0 + ep_ttl - 1;
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CLIO_EPISODE_BUDGETS,
                PRUNE_EXPIRED_EPISODE_BUDGETS_SQL,
                "run-ep-before",
                2,
                just_before - ep_ttl,
                just_before,
                ep_ttl,
                500
            ),
            0
        );
        // Exactly at T + 2h (single retention period, NOT 4h) -> recovered row pruned,
        // still-paged row (episode_paged=1) and fresh row preserved!
        let at_expiry = t0 + ep_ttl;
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CLIO_EPISODE_BUDGETS,
                PRUNE_EXPIRED_EPISODE_BUDGETS_SQL,
                "run-ep-at",
                2,
                at_expiry - ep_ttl,
                at_expiry,
                ep_ttl,
                500
            ),
            1
        );
        let remaining_eps: Vec<String> = db
            .prepare("SELECT episode_key FROM clio_episode_budgets ORDER BY episode_key")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            remaining_eps,
            vec!["ep-fresh".to_owned(), "ep-still-paged".to_owned()]
        );

        // L1 safety rollups written at T with expires_at_ms = T + 14d (1_209_600_000 ms).
        let l1_ttl: i64 = 1_209_600_000;
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        db.execute(
            "INSERT INTO v2_l1_safety_rollups (
                 rollup_id, executor_id, executor_generation, window_start_ms, window_end_ms,
                 running_release_id, config_rev, r2_class_a, r2_class_b, r2_gb_hours_milli,
                 do_wall_ms, quota_utilization_bps, goodput_kib_s, p99_chunk_ms,
                 retry_amplification_bps, http_429_count, risk_control_trip_count,
                 local_log_dropped_bytes, pressure_level, payload_sha256_hex,
                 received_at_ms, expires_at_ms
             ) VALUES
               ('l1r-old-1', 'ex1', 1, 300000, 600000, 'rel-1', 'cfg-1', 10, 20, 30, 40, 500, 100, 50, 10, 1, 0, 0, 'normal', ?1, ?2, ?3),
               ('l1r-fresh', 'ex1', 1, 600000, 900000, 'rel-1', 'cfg-1', 10, 20, 30, 40, 500, 100, 50, 10, 0, 0, 0, 'normal', ?4, ?5, ?6)",
            params![digest_a, t0, t0 + l1_ttl, digest_b, t0 + 1_000, t0 + 1_000 + l1_ttl],
        )
        .unwrap();
        db.execute(
            "UPDATE control_retention_policies SET enabled = 1, policy_revision = 2 WHERE record_kind = 'v2_l1_safety_rollups'",
            [],
        )
        .unwrap();
        let before_l1 = t0 + l1_ttl - 1;
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_V2_L1_SAFETY_ROLLUPS,
                PRUNE_EXPIRED_L1_ROLLUPS_SQL,
                "run-l1-before",
                2,
                before_l1 - l1_ttl,
                before_l1,
                l1_ttl,
                500
            ),
            0
        );
        // At exact T + 14d (single retention period, NOT 28d!) -> l1r-old is pruned.
        let at_l1 = t0 + l1_ttl;
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_V2_L1_SAFETY_ROLLUPS,
                PRUNE_EXPIRED_L1_ROLLUPS_SQL,
                "run-l1-at",
                2,
                at_l1 - l1_ttl,
                at_l1,
                l1_ttl,
                500
            ),
            1
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM v2_l1_safety_rollups", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );

        // Delivery claims: stale claim for non-pending outbox pruned after 1h;
        // live claim AND parked claim for a pending outbox retry preserved.
        let claim_ttl: i64 = 3_600_000;
        db.execute(
            "INSERT INTO alert_delivery_outbox VALUES
               ('del-pending-retry', 'a-pending', 'opened', '{}', 'pending', 1, ?1, NULL, 503, 'retry', ?1)",
            params![t0],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_delivery_claims (
                 delivery_id, claim_owner, episode_key, paging_decision,
                 budget_reserved, claimed_at_ms, lease_expires_at_ms
             ) VALUES
               ('del-old', 'claim_00000001', 'carrack:a1', 'allow_page', 1, ?1, ?2),
               ('del-pending-retry', NULL, 'carrack:a-pending', 'allow_page', 1, ?1, ?1),
               ('del-live', 'claim_00000002', 'carrack:a2', 'allow_page', 1, ?3, ?4)",
            params![t0, t0 + 60_000, t0 + claim_ttl, t0 + claim_ttl + 60_000],
        )
        .unwrap();
        db.execute(
            "UPDATE control_retention_policies SET enabled = 1, policy_revision = 2 WHERE record_kind = 'clio_delivery_claims'",
            [],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CLIO_DELIVERY_CLAIMS,
                PRUNE_EXPIRED_DELIVERY_CLAIMS_SQL,
                "run-claims-1",
                2,
                t0,
                t0 + claim_ttl,
                claim_ttl,
                500
            ),
            1
        );

        // Released copy active references: old released row pruned; unreleased active row protected.
        let ref_ttl: i64 = 604_800_000;
        let hex64 = "a".repeat(64);
        // Bypass only the staging_copies policy-activation fixture trigger so this
        // isolated maintenance test can seed one active staging_copies row while
        // keeping every v2_copy_active_references trigger and index intact.
        db.execute_batch("DROP TRIGGER staging_copies_insert_binding_guard;")
            .unwrap();
        db.execute(
            "INSERT INTO staging_copies (
                 physical_key, incarnation_id, dataset_id, storage_pool_id,
                 generation_seq, bound_activation_seq, encoded_bytes, cipher_sha256,
                 state, warm_cache_expires_at_ms, created_at_ms, updated_at_ms
             ) VALUES ('k/1', 'inc-1', 'ds1', 'pool-1', 1, 1, 10, ?1, 'active', ?2, ?2, ?2)",
            params![hex64, t0],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_copy_active_references VALUES
               ('ref-rel-old', 'staging_copies', 'k/1', 'inc-1', 'task_lease', 't1', 'ex1', ?2, ?1, ?1),
               ('ref-active', 'staging_copies', 'k/1', 'inc-1', 'task_lease', 't1', 'ex1', ?2, NULL, ?1)",
            params![t0, t0 + 60_000],
        )
        .unwrap();
        db.execute(
            "UPDATE control_retention_policies SET enabled = 1, policy_revision = 2 WHERE record_kind = 'v2_copy_active_references'",
            [],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_V2_COPY_ACTIVE_REFS,
                PRUNE_RELEASED_COPY_REFS_SQL,
                "run-refs-1",
                2,
                t0,
                t0 + ref_ttl,
                ref_ttl,
                500
            ),
            1
        );
        let remaining_refs: Vec<String> = db
            .prepare("SELECT ref_id FROM v2_copy_active_references ORDER BY ref_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(remaining_refs, vec!["ref-active".to_owned()]);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies bounded pruning across all reused Section 8.1 Class B tables"
    )]
    fn prunes_reused_section_8_1_class_b_tables_while_preserving_active_and_permanent_records() {
        let db = migrated_db();
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        let t0: i64 = 10_000_000_000;
        let now: i64 = t0 + 100 * 24 * 60 * 60 * 1_000;

        for kind in [
            RECORD_KIND_CONTROL_ALERTS,
            RECORD_KIND_CLEANUP_RUNS,
            RECORD_KIND_IDEMPOTENCY_RECORDS,
            RECORD_KIND_TASK_EVENTS,
            RECORD_KIND_ARTIFACT_COPY_LEASES,
            RECORD_KIND_CLIO_EPISODE_BUDGETS,
            RECORD_KIND_ALERT_OUTBOX_DEAD_LETTER,
        ] {
            db.execute(
                "UPDATE control_retention_policies SET enabled = 1, policy_revision = 2 WHERE record_kind = ?1",
                params![kind],
            )
            .unwrap();
        }

        // control_alerts: resolved without outbox pruned; open & outbox-referenced protected.
        db.execute(
            "INSERT INTO control_alerts VALUES
               ('al-old-resolved', 'k', 'warning', 'r', '1', NULL, NULL, 'd1', 'resolved', '{}', ?1, ?1, NULL, NULL, NULL, ?1),
               ('al-ref-resolved', 'k', 'warning', 'r', '2', NULL, NULL, 'd2', 'resolved', '{}', ?1, ?1, NULL, NULL, NULL, ?1),
               ('al-open', 'k', 'critical', 'r', '3', NULL, NULL, 'd3', 'open', '{}', ?1, ?1, NULL, NULL, NULL, NULL)",
            params![t0],
        )
        .unwrap();
        db.execute(
            "DELETE FROM alert_delivery_outbox WHERE alert_id = 'al-old-resolved'",
            [],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CONTROL_ALERTS,
                PRUNE_RESOLVED_CONTROL_ALERTS_SQL,
                "run-alerts-1",
                2,
                t0,
                now,
                2_592_000_000,
                500
            ),
            1
        );
        let rem_alerts: Vec<String> = db
            .prepare("SELECT alert_id FROM control_alerts ORDER BY alert_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            rem_alerts,
            vec!["al-open".to_owned(), "al-ref-resolved".to_owned()]
        );

        // cleanup_runs: old run pruned; fresh run preserved.
        db.execute(
            "INSERT INTO cleanup_runs VALUES ('run-ancient', 'control_alerts', 1, ?1, 1, 1, ?1, ?1, 'succeeded', '{}')",
            params![t0],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CLEANUP_RUNS,
                PRUNE_AGED_CLEANUP_RUNS_SQL,
                "run-cleanup-runs-1",
                2,
                t0,
                now,
                7_776_000_000,
                500
            ),
            1
        );

        // idempotency_records: expired pruned; fresh preserved.
        let h = "c".repeat(64);
        db.execute(
            "INSERT INTO idempotency_records VALUES
               ('s', 'k-old', ?1, 200, '{}', ?2, ?2),
               ('s', 'k-fresh', ?1, 200, '{}', ?3, ?3)",
            params![h, t0, now + 60_000],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_IDEMPOTENCY_RECORDS,
                PRUNE_EXPIRED_IDEMPOTENCY_RECORDS_SQL,
                "run-idem-1",
                2,
                t0,
                now,
                2_592_000_000,
                500
            ),
            1
        );

        // task_events: old event on terminal task pruned; active task event & permanent task_attempts preserved.
        db.execute(
            "INSERT INTO tasks (
                 task_id, task_kind, task_schema, source, dataset, source_region,
                 observation_id, member_set_root_hex, member_count, source_bytes,
                 destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                 not_before_ms, deadline_ms, state, idempotency_key, created_by,
                 audit_reason, created_at_ms, updated_at_ms
             ) VALUES
               ('t-term', 's3.r2.relay', 1, 's', 'd', 'ap', 'o', ?1, 1, 10, 10, 20, 1000, 1, 9999999999999, 'verified', 'ik-term', 'test', 'test', ?2, ?2),
               ('t-live', 's3.r2.relay', 1, 's', 'd', 'ap', 'o', ?1, 1, 10, 10, 20, 1000, 1, 9999999999999, 'running', 'ik-live', 'test', 'test', ?2, ?2)",
            params![h, t0],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (task_id, attempt, executor_id, executor_generation, lease_token_hash_hex, leased_at_ms, lease_expires_at_ms, started_at_ms, finished_at_ms, outcome, receipt_digest_hex) VALUES ('t-term', 1, 'ex1', 1, ?1, ?2, ?3, ?2, ?2, 'succeeded', ?1)",
            params![h, t0, t0 + 60_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_events VALUES
               ('t-term', 1, 1, 'progress', '{}', ?1),
               ('t-live', 1, 1, 'progress', '{}', ?1)",
            params![t0],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_TASK_EVENTS,
                PRUNE_AGED_TASK_EVENTS_SQL,
                "run-te-1",
                2,
                t0,
                now,
                2_592_000_000,
                500
            ),
            1
        );
        let perm_attempts: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM task_attempts WHERE task_id = 't-term'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            perm_attempts, 1,
            "permanent task_attempts must never be pruned"
        );

        // artifact_copy_leases: released old lease pruned; active lease preserved.
        db.execute(
            "INSERT INTO artifact_copy_leases VALUES
               ('cp-1', 't-term', 'backup', ?1, ?1),
               ('cp-2', 't-live', 'backup', ?2, NULL)",
            params![t0, now + 60_000],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_ARTIFACT_COPY_LEASES,
                PRUNE_RELEASED_ARTIFACT_COPY_LEASES_SQL,
                "run-acl-1",
                2,
                t0,
                now,
                604_800_000,
                500
            ),
            1
        );

        // R3-M6: Expired clio_episode_budgets with an in-flight/parked pending allow_page
        // delivery MUST be preserved; expired idle budget row IS pruned.
        db.execute(
            "INSERT INTO control_alerts (
                 alert_id, alert_kind, severity, resource_kind, resource_id, dedupe_key,
                 state, detail_json, first_observed_at_ms, last_observed_at_ms, resolved_at_ms
             ) VALUES
               ('al-dl', 'test', 'critical', 'sink', 's1', 'dk-dl', 'resolved', '{}', ?1, ?1, ?1),
               ('al-inflight', 'test', 'critical', 'sink', 's2', 'dk-inflight', 'open', '{}', ?1, ?1, NULL)",
            params![t0],
        )
        .unwrap();
        db.execute(
            "DELETE FROM alert_delivery_outbox WHERE alert_id IN ('al-dl', 'al-inflight')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO alert_delivery_outbox (
                 delivery_id, alert_id, event_kind, payload_json, state,
                 attempt_count, next_attempt_at_ms, created_at_ms
             ) VALUES
               ('del-dl-old', 'al-dl', 'opened', '{}', 'dead_letter', 20, ?1, ?1),
               ('del-inflight', 'al-inflight', 'opened', '{}', 'pending', 3, ?2, ?1)",
            params![t0, now + 60_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_delivery_claims (
                 delivery_id, claim_owner, episode_key, paging_decision,
                 budget_reserved, claimed_at_ms, lease_expires_at_ms
             ) VALUES (
                 'del-inflight', NULL, 'carrack:al-inflight', 'allow_page', 1, ?1, ?1
             )",
            params![t0],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_episode_budgets (
                 episode_key, window_started_at_ms, window_pages_sent,
                 suppressed_count, last_paged_at_ms, last_paged_severity,
                 episode_paged, expires_at_ms, updated_at_ms
             ) VALUES
               ('carrack:al-inflight', ?1, 1, 0, ?1, 'critical', 0, ?2, ?1),
               ('carrack:idle-expired', ?1, 1, 0, ?1, 'critical', 0, ?2, ?1)",
            params![t0, t0 + 1_000],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CLIO_EPISODE_BUDGETS,
                PRUNE_EXPIRED_EPISODE_BUDGETS_SQL,
                "run-ep-1",
                2,
                t0,
                now,
                7_200_000,
                500
            ),
            1,
            "only idle expired budget may be pruned while allow_page delivery is still pending"
        );
        let inflight_kept: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM clio_episode_budgets WHERE episode_key = 'carrack:al-inflight'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(inflight_kept, 1);

        // R3-M8: Resolved alert with aged dead_letter outbox row is blocked until
        // PRUNE_DEAD_LETTER_ALERT_OUTBOX_SQL prunes the dead-letter row, then prunes cleanly.
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CONTROL_ALERTS,
                PRUNE_RESOLVED_CONTROL_ALERTS_SQL,
                "run-al-pre",
                2,
                t0,
                now,
                2_592_000_000,
                500
            ),
            0,
            "resolved alert with retained dead_letter child must not prune yet"
        );
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_ALERT_OUTBOX_DEAD_LETTER,
                PRUNE_DEAD_LETTER_ALERT_OUTBOX_SQL,
                "run-dl-1",
                2,
                t0,
                now,
                7_776_000_000,
                500
            ),
            1,
            "aged dead_letter outbox row must prune via PRUNE_DEAD_LETTER_ALERT_OUTBOX_SQL"
        );
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CONTROL_ALERTS,
                PRUNE_RESOLVED_CONTROL_ALERTS_SQL,
                "run-al-post",
                2,
                t0,
                now,
                2_592_000_000,
                500
            ),
            1,
            "resolved alert must prune once aged dead_letter outbox row is pruned"
        );

        // R4-M8: A paged episode whose recovery dead-lettered and whose resolved alert
        // and outbox rows have now been pruned MUST become eligible for budget pruning
        // (while still protected as long as the control_alerts row exists).
        db.execute(
            "INSERT INTO clio_episode_budgets VALUES
               ('carrack:al-dl', ?1, 1, 0, ?1, 'critical', 1, ?2, ?1)",
            params![t0, t0 + 7_200_000],
        )
        .unwrap();
        assert_eq!(
            run_atomic_batch(
                &db,
                RECORD_KIND_CLIO_EPISODE_BUDGETS,
                PRUNE_EXPIRED_EPISODE_BUDGETS_SQL,
                "run-ep-dead-letter-recovery",
                2,
                t0,
                now,
                7_200_000,
                500
            ),
            1,
            "expired paged episode budget must prune once its alert and pending deliveries are gone"
        );
    }

    #[test]
    fn summary_includes_attempt_grant_pruning_counts_skipped_and_backlog() {
        let skipped = TargetOutcome {
            deleted: 0,
            skipped: true,
            backlog: false,
        };
        let all_skipped = Summary::from_outcomes(&ReconcileOutcomes {
            nonces: skipped,
            outbox: skipped,
            dead_letter_outbox: skipped,
            receipts: skipped,
            delivery_claims: skipped,
            episode_budgets: skipped,
            l1_rollups: skipped,
            released_copy_refs: skipped,
            control_alerts: skipped,
            cleanup_runs: skipped,
            idempotency_records: skipped,
            task_events: skipped,
            artifact_copy_leases: skipped,
            expired_tier1_tuning_audit: skipped,
            expired_tier1_tuning_requests: skipped,
            expired_attempt_grants: skipped,
            shadow_rollups: skipped,
            shadow_observations: skipped,
        });
        assert!(all_skipped.skipped_by_policy_or_hold);
        assert!(!all_skipped.backlog_remaining);
        assert_eq!(all_skipped.deleted_attempt_grants, 0);

        let grants_only = Summary::from_outcomes(&ReconcileOutcomes {
            nonces: skipped,
            outbox: skipped,
            dead_letter_outbox: skipped,
            receipts: skipped,
            delivery_claims: skipped,
            episode_budgets: skipped,
            l1_rollups: skipped,
            released_copy_refs: skipped,
            control_alerts: skipped,
            cleanup_runs: skipped,
            idempotency_records: skipped,
            task_events: skipped,
            artifact_copy_leases: skipped,
            expired_tier1_tuning_audit: skipped,
            expired_tier1_tuning_requests: skipped,
            shadow_rollups: skipped,
            shadow_observations: skipped,
            expired_attempt_grants: TargetOutcome {
                deleted: 250,
                skipped: false,
                backlog: true,
            },
        });
        assert_eq!(grants_only.deleted_attempt_grants, 250);
        assert!(
            !grants_only.skipped_by_policy_or_hold,
            "grant-only pruning must not report all cleanups skipped"
        );
        assert!(
            grants_only.backlog_remaining,
            "grant-only full batch must propagate backlog_remaining"
        );
    }
}
