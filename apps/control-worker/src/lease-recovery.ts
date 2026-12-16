//! Bounded control-plane recovery of expired task leases.
//!
//! A leased or running task whose lease elapsed without renewal or
//! completion has lost its executor. The attempt record is closed as
//! `lease_expired`; the task returns to `pending` so a claim can re-lease
//! it (attempt count already incremented), or fails when the deadline
//! passed or the retry budget is exhausted. The control plane writes these
//! states directly (like the Rust lease reconciler); executor transfers
//! still follow the task state machine.

export const MAX_RETRY_ATTEMPTS = 5;

/// Outcome state for one expired lease: retry while the deadline is ahead
/// and attempts remain, otherwise fail.
export function expiryOutcome(
    deadline_ms: number,
    attempt_count: number,
    now_ms: number,
): "pending" | "failed" {
    if (deadline_ms <= now_ms || attempt_count >= MAX_RETRY_ATTEMPTS) {
        return "failed";
    }
    return "pending";
}

export interface ExpiredLeaseRecovery {
    expired_leases: number;
    failed_attempts: number;
}

/// Recovers every task whose lease elapsed, in one bounded sweep.
export async function recoverExpiredLeases(
    db: D1Database,
    nowMs = Date.now(),
): Promise<ExpiredLeaseRecovery> {
    const candidates = await db
        .prepare(
            `SELECT task_id, deadline_ms, attempt_count FROM tasks
              WHERE state IN ('leased', 'running')
                AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms <= ?1`,
        )
        .bind(nowMs)
        .all<{ task_id: string; deadline_ms: number; attempt_count: number }>();
    let expired = 0;
    let failed = 0;
    for (const candidate of candidates.results) {
        const outcome = expiryOutcome(candidate.deadline_ms, candidate.attempt_count, nowMs);
        await db.batch([
            db
                .prepare(
                    `UPDATE task_attempts
                        SET finished_at_ms = ?2, outcome = 'lease_expired'
                      WHERE task_id = ?1 AND finished_at_ms IS NULL
                        AND lease_expires_at_ms <= ?2
                        AND EXISTS (
                            SELECT 1 FROM tasks WHERE task_id = ?1
                              AND state IN ('leased', 'running')
                              AND lease_expires_at_ms <= ?2
                              AND tasks.attempt_count = task_attempts.attempt
                        )`,
                )
                .bind(candidate.task_id, nowMs),
            db
                .prepare(
                    `UPDATE tasks
                        SET state = ?3, lease_token_hash_hex = NULL,
                            lease_expires_at_ms = NULL, updated_at_ms = ?2
                      WHERE task_id = ?1 AND state IN ('leased', 'running')
                        AND lease_expires_at_ms <= ?2
                        AND EXISTS (
                            SELECT 1 FROM task_attempts
                             WHERE task_id = ?1 AND attempt = tasks.attempt_count
                               AND outcome = 'lease_expired' AND finished_at_ms = ?2
                        )`,
                )
                .bind(candidate.task_id, nowMs, outcome),
        ]);
        if (outcome === "failed") {
            failed += 1;
        } else {
            expired += 1;
        }
    }
    return { expired_leases: expired, failed_attempts: failed };
}
