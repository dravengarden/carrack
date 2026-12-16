import { error } from "./http";
import { evaluateRawRetirement } from "./retention";

interface CopyPolicyRow {
    artifact_copy_id: string;
    artifact_id: string;
    dataset_id: string;
    verification_state: string;
    object_generation: string | null;
    r2_etag: string | null;
    stored_bytes: number;
    staging_verified_at_ms: number | null;
    backup_policy_id: string;
    policy_generation: number;
    required_replicas: number;
    required_failure_domains: number;
    require_remote_readback: number;
    object_observation_max_age_ms: number;
    safety_delay_ms: number;
}

interface ObjectObservationRow {
    object_generation: string | null;
    r2_etag: string | null;
    body_bytes: number | null;
    exists_in_r2: number;
    observed_at_ms: number;
}

interface HawkReceiptRow {
    accepted_at_ms: number;
}

interface BackupSummaryRow {
    verified_replicas: number;
    verified_failure_domains: number;
    readback_replicas: number;
    latest_verified_at_ms: number | null;
}

/// One Phase 2 content receipt projected for replica-level aggregation.
export interface BackupEvidenceRow {
    backup_destination_id: string;
    destination_generation: string;
    failure_domain: string;
    state: string;
    has_readback: number;
    accepted_at_ms: number | null;
}

/// Aggregates per-object backup evidence into replica counts. A destination
/// generation counts as one verified replica only when every content
/// receipt of the backup set there is `verified`; a changed account, drive,
/// or root folder supersedes the destination generation, and the projection
/// JOIN already dropped non-active destinations, so identity changes remove
/// the replica from the count entirely. Readback evidence requires every
/// verified receipt of the replica to carry `full_readback` object evidence.
/// A required logical restore drill is enforced separately when the replica
/// publication transitions to `verified`.
export function summarizeBackupEvidence(rows: BackupEvidenceRow[]): BackupSummaryRow {
    const replicas = new Map<
        string,
        { failure_domain: string; verified: boolean; readback: boolean; latest: number | null }
    >();
    for (const row of rows) {
        const key = `${row.backup_destination_id}:${row.destination_generation}`;
        const entry = replicas.get(key) ?? {
            failure_domain: row.failure_domain,
            verified: true,
            readback: true,
            latest: null,
        };
        if (row.state !== "verified") entry.verified = false;
        if (row.has_readback !== 1) entry.readback = false;
        if (
            row.accepted_at_ms !== null &&
            (entry.latest === null || row.accepted_at_ms > entry.latest)
        ) {
            entry.latest = row.accepted_at_ms;
        }
        replicas.set(key, entry);
    }
    const verified = [...replicas.values()].filter((entry) => entry.verified);
    const withReadback = verified.filter((entry) => entry.readback);
    return {
        verified_replicas: verified.length,
        verified_failure_domains: new Set(verified.map((entry) => entry.failure_domain)).size,
        readback_replicas: withReadback.length,
        latest_verified_at_ms: verified.reduce(
            (latest, entry) =>
                entry.latest !== null && (latest === null || entry.latest > latest)
                    ? entry.latest
                    : latest,
            null as number | null,
        ),
    };
}

interface CountRow {
    count: number;
}

export async function explainArtifactCopyRetention(
    db: D1Database,
    artifactCopyId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!/^copy_[0-9a-f]{40}$/.test(artifactCopyId)) {
        return error("invalid_artifact_copy_id", "Artifact copy ID has an invalid format", 400);
    }
    const copy = await db
        .prepare(
            `SELECT c.artifact_copy_id, c.artifact_id, ad.dataset_id,
              c.verification_state, c.object_generation, c.r2_etag,
              c.stored_bytes, c.staging_verified_at_ms,
              p.backup_policy_id, p.policy_generation, p.required_replicas,
              p.required_failure_domains, p.require_remote_readback,
              p.object_observation_max_age_ms, p.safety_delay_ms
         FROM artifact_copies c
         JOIN artifact_datasets ad ON ad.artifact_id = c.artifact_id
         JOIN backup_policies p ON p.dataset_id = ad.dataset_id
          AND p.policy_purpose = 'retention' AND p.status = 'active'
        WHERE c.artifact_copy_id = ?1
        ORDER BY p.policy_generation DESC
        LIMIT 1`,
        )
        .bind(artifactCopyId)
        .first<CopyPolicyRow>();
    if (copy === null) {
        const exists = await db
            .prepare(`SELECT artifact_copy_id FROM artifact_copies WHERE artifact_copy_id = ?1`)
            .bind(artifactCopyId)
            .first();
        if (exists === null) return error("artifact_copy_not_found", "No such artifact copy", 404);
        return Response.json(
            {
                artifact_copy_id: artifactCopyId,
                decision: "blocked",
                predicates: [
                    {
                        name: "active_backup_policy",
                        satisfied: false,
                        detail: "Artifact has no dataset binding or active backup policy",
                    },
                ],
                delete_not_before_ms: null,
            },
            { headers: { "cache-control": "no-store" } },
        );
    }

    const [observation, hawkReceipt, backupEvidence, leaseCount, holdCount] = await Promise.all([
        db
            .prepare(
                `SELECT object_generation, r2_etag, body_bytes, exists_in_r2, observed_at_ms
           FROM r2_object_observations WHERE artifact_copy_id = ?1
          ORDER BY observed_at_ms DESC, r2_object_observation_id DESC LIMIT 1`,
            )
            .bind(artifactCopyId)
            .first<ObjectObservationRow>(),
        db
            .prepare(
                `SELECT accepted_at_ms FROM hawk_materialization_receipts
          WHERE artifact_copy_id = ?1 AND state = 'accepted' AND accepted_at_ms IS NOT NULL
          ORDER BY accepted_at_ms DESC LIMIT 1`,
            )
            .bind(artifactCopyId)
            .first<HawkReceiptRow>(),
        db
            .prepare(
                `SELECT replica.backup_destination_id,
                        replica.destination_generation,
                        replica.failure_domain,
                        'verified' AS state,
                        replica.full_readback_verified AS has_readback,
                        replica.verified_at_ms AS accepted_at_ms
                   FROM backup_set_members m
                   JOIN backup_sets s ON s.backup_set_id = m.backup_set_id AND s.state = 'verified'
                   JOIN backup_verified_replica_authority replica
                     ON replica.backup_set_id = s.backup_set_id
                  WHERE m.artifact_id = ?1
                  ORDER BY replica.backup_replica_plan_id`,
            )
            .bind(copy.artifact_id)
            .all<BackupEvidenceRow>(),
        db
            .prepare(
                `SELECT COUNT(*) AS count FROM artifact_copy_leases
          WHERE artifact_copy_id = ?1 AND released_at_ms IS NULL AND lease_expires_at_ms > ?2`,
            )
            .bind(artifactCopyId, nowMs)
            .first<CountRow>(),
        db
            .prepare(
                `SELECT COUNT(*) AS count FROM retention_holds
          WHERE released_at_ms IS NULL
            AND (expires_at_ms IS NULL OR expires_at_ms > ?1)
            AND ((scope_kind = 'global' AND scope_id = '*')
              OR (scope_kind = 'dataset' AND scope_id = ?2)
              OR (scope_kind = 'artifact' AND scope_id = ?3)
              OR (scope_kind = 'artifact_copy' AND scope_id = ?4)
              OR (scope_kind = 'task' AND scope_id IN (
                    SELECT task_id FROM artifact_copy_leases WHERE artifact_copy_id = ?4
                    UNION
                    SELECT task_id FROM hawk_materialization_receipts WHERE artifact_copy_id = ?4
                 )))`,
            )
            .bind(nowMs, copy.dataset_id, copy.artifact_id, artifactCopyId)
            .first<CountRow>(),
    ]);

    const backups = summarizeBackupEvidence(backupEvidence.results);
    const observationFresh =
        observation !== null &&
        observation.observed_at_ms <= nowMs &&
        nowMs - observation.observed_at_ms <= copy.object_observation_max_age_ms;
    const generationMatches =
        observationFresh &&
        copy.object_generation !== null &&
        copy.r2_etag !== null &&
        observation.exists_in_r2 === 1 &&
        observation.object_generation === copy.object_generation &&
        observation.r2_etag === copy.r2_etag &&
        observation.body_bytes === copy.stored_bytes;
    const prerequisiteTimes = [
        copy.staging_verified_at_ms,
        hawkReceipt?.accepted_at_ms ?? null,
        backups.latest_verified_at_ms,
    ].filter((value): value is number => value !== null);
    const prerequisitesAcceptedAt =
        prerequisiteTimes.length === 3 ? Math.max(...prerequisiteTimes) : null;
    const evaluation = evaluateRawRetirement({
        staging_verified:
            copy.verification_state === "verified" && copy.staging_verified_at_ms !== null,
        object_generation_matches: generationMatches,
        hawk_receipt_accepted: hawkReceipt !== null,
        verified_backup_replicas: backups.verified_replicas,
        verified_backup_failure_domains: backups.verified_failure_domains,
        required_backup_replicas: copy.required_replicas,
        required_backup_failure_domains: copy.required_failure_domains,
        remote_readback_satisfied:
            copy.require_remote_readback === 0 ||
            backups.readback_replicas >= copy.required_replicas,
        active_copy_leases: leaseCount?.count ?? 0,
        active_holds: holdCount?.count ?? 0,
        prerequisites_accepted_at_ms: prerequisitesAcceptedAt,
        safety_delay_ms: copy.safety_delay_ms,
        now_ms: nowMs,
    });
    return Response.json(
        {
            artifact_copy_id: artifactCopyId,
            artifact_id: copy.artifact_id,
            dataset_id: copy.dataset_id,
            backup_policy: {
                backup_policy_id: copy.backup_policy_id,
                policy_generation: copy.policy_generation,
            },
            object_observation: observation,
            ...evaluation,
        },
        { headers: { "cache-control": "no-store" } },
    );
}
