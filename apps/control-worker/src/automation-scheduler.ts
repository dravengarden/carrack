const MAX_RUNS_PER_TICK = 100;
const QUERY_BATCH_SIZE = 25;

interface DueCursor {
    preset_id: string;
    preset_revision: number;
    schedule_id: string;
    program_kind: string;
    interval_seconds: number;
    next_due_at_ms: number;
    revision: number;
}

export interface SchedulerTickResult {
    readonly created_runs: number;
    readonly failed_cursors: number;
    readonly backlog_remaining: boolean;
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function scheduledRunId(
    presetId: string,
    presetRevision: number,
    scheduleId: string,
    dueAtMs: number,
): Promise<string> {
    return `run_${(
        await sha256Hex(
            ["automation-run:v1", presetId, presetRevision, scheduleId, dueAtMs].join(":"),
        )
    ).slice(0, 40)}`;
}

async function dueCursors(db: D1Database, nowMs: number, limit: number): Promise<DueCursor[]> {
    const rows = await db
        .prepare(
            `SELECT c.preset_id, c.preset_revision, c.schedule_id,
                    c.program_kind, c.interval_seconds, c.next_due_at_ms,
                    c.revision
               FROM schedule_cursors c
               JOIN automation_active_preset a
                 ON a.singleton_id = 'active'
                AND a.preset_id = c.preset_id
                AND a.revision = c.preset_revision
              WHERE c.next_due_at_ms <= ?1
              ORDER BY c.next_due_at_ms, c.schedule_id
              LIMIT ?2`,
        )
        .bind(nowMs, limit)
        .all<DueCursor>();
    return rows.results;
}

async function createScheduledRun(
    db: D1Database,
    cursor: DueCursor,
    nowMs: number,
): Promise<boolean> {
    const runId = await scheduledRunId(
        cursor.preset_id,
        cursor.preset_revision,
        cursor.schedule_id,
        cursor.next_due_at_ms,
    );
    const nextDueAtMs = cursor.next_due_at_ms + cursor.interval_seconds * 1000;
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO automation_runs
                     (run_id, preset_id, preset_revision, schedule_id,
                      program_kind, trigger_kind, cursor_due_at_ms, state,
                      started_at_ms, completed_at_ms, created_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, 'schedule', ?6, 'planned',
                            NULL, NULL, ?7
                      WHERE EXISTS (
                        SELECT 1 FROM schedule_cursors c
                        JOIN automation_active_preset a
                          ON a.singleton_id = 'active'
                         AND a.preset_id = c.preset_id
                         AND a.revision = c.preset_revision
                       WHERE c.preset_id = ?2 AND c.preset_revision = ?3
                         AND c.schedule_id = ?4 AND c.program_kind = ?5
                         AND c.next_due_at_ms = ?6 AND c.revision = ?8
                      )
                     ON CONFLICT(run_id) DO NOTHING`,
                )
                .bind(
                    runId,
                    cursor.preset_id,
                    cursor.preset_revision,
                    cursor.schedule_id,
                    cursor.program_kind,
                    cursor.next_due_at_ms,
                    nowMs,
                    cursor.revision,
                ),
            db
                .prepare(
                    `UPDATE schedule_cursors
                        SET last_due_at_ms = ?1, last_started_at_ms = ?2,
                            next_due_at_ms = ?3, revision = revision + 1,
                            updated_at_ms = ?2
                      WHERE preset_id = ?4 AND preset_revision = ?5
                        AND schedule_id = ?6 AND program_kind = ?7
                        AND next_due_at_ms = ?1 AND revision = ?8
                        AND EXISTS (
                          SELECT 1 FROM automation_runs
                           WHERE run_id = ?9 AND preset_id = ?4
                             AND preset_revision = ?5 AND schedule_id = ?6
                             AND cursor_due_at_ms = ?1
                        )`,
                )
                .bind(
                    cursor.next_due_at_ms,
                    nowMs,
                    nextDueAtMs,
                    cursor.preset_id,
                    cursor.preset_revision,
                    cursor.schedule_id,
                    cursor.program_kind,
                    cursor.revision,
                    runId,
                ),
        ]);
    } catch {
        return false;
    }
    const advanced = await db
        .prepare(
            `SELECT 1 AS accepted FROM schedule_cursors
              WHERE preset_id = ?1 AND preset_revision = ?2
                AND schedule_id = ?3 AND revision = ?4
                AND last_due_at_ms = ?5 AND next_due_at_ms = ?6`,
        )
        .bind(
            cursor.preset_id,
            cursor.preset_revision,
            cursor.schedule_id,
            cursor.revision + 1,
            cursor.next_due_at_ms,
            nextDueAtMs,
        )
        .first<{ accepted: number }>();
    return advanced !== null;
}

export async function scheduleAutomationRuns(
    db: D1Database,
    nowMs = Date.now(),
): Promise<SchedulerTickResult> {
    let createdRuns = 0;
    let failedCursors = 0;
    while (createdRuns + failedCursors < MAX_RUNS_PER_TICK) {
        const remaining = MAX_RUNS_PER_TICK - createdRuns - failedCursors;
        const due = await dueCursors(db, nowMs, Math.min(QUERY_BATCH_SIZE, remaining));
        if (due.length === 0) {
            return {
                created_runs: createdRuns,
                failed_cursors: failedCursors,
                backlog_remaining: false,
            };
        }
        const outcomes = await Promise.all(
            due.map((cursor) => createScheduledRun(db, cursor, nowMs)),
        );
        createdRuns += outcomes.filter(Boolean).length;
        failedCursors += outcomes.filter((accepted) => !accepted).length;
        if (outcomes.every((accepted) => !accepted)) break;
    }
    const remaining = await dueCursors(db, nowMs, 1);
    return {
        created_runs: createdRuns,
        failed_cursors: failedCursors,
        backlog_remaining: remaining.length > 0,
    };
}
