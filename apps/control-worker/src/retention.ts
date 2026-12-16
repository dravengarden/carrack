export interface RetentionInput {
    staging_verified: boolean;
    object_generation_matches: boolean;
    hawk_receipt_accepted: boolean;
    verified_backup_replicas: number;
    verified_backup_failure_domains: number;
    required_backup_replicas: number;
    required_backup_failure_domains: number;
    remote_readback_satisfied: boolean;
    active_copy_leases: number;
    active_holds: number;
    prerequisites_accepted_at_ms: number | null;
    safety_delay_ms: number;
    now_ms: number;
}

export interface RetentionPredicate {
    name: string;
    satisfied: boolean;
    detail: string;
}

export interface RetentionEvaluation {
    decision: "eligible" | "blocked";
    predicates: RetentionPredicate[];
    delete_not_before_ms: number | null;
}

export function evaluateRawRetirement(input: RetentionInput): RetentionEvaluation {
    const deleteNotBefore =
        input.prerequisites_accepted_at_ms === null
            ? null
            : input.prerequisites_accepted_at_ms + input.safety_delay_ms;
    const predicates: RetentionPredicate[] = [
        {
            name: "staging_verified",
            satisfied: input.staging_verified,
            detail: input.staging_verified
                ? "R2 body verification accepted"
                : "R2 body is not verified",
        },
        {
            name: "object_generation_matches",
            satisfied: input.object_generation_matches,
            detail: input.object_generation_matches
                ? "Current R2 generation matches the catalog"
                : "R2 generation is missing or changed",
        },
        {
            name: "hawk_materialization_accepted",
            satisfied: input.hawk_receipt_accepted,
            detail: input.hawk_receipt_accepted
                ? "Hawk full-body rehash receipt accepted"
                : "No accepted Hawk materialization receipt",
        },
        {
            name: "backup_replica_count",
            satisfied: input.verified_backup_replicas >= input.required_backup_replicas,
            detail: `${input.verified_backup_replicas}/${input.required_backup_replicas} verified replicas`,
        },
        {
            name: "backup_failure_domains",
            satisfied:
                input.verified_backup_failure_domains >= input.required_backup_failure_domains,
            detail: `${input.verified_backup_failure_domains}/${input.required_backup_failure_domains} failure domains`,
        },
        {
            name: "backup_remote_readback",
            satisfied: input.remote_readback_satisfied,
            detail: input.remote_readback_satisfied
                ? "Required remote readback evidence accepted"
                : "Required remote readback evidence missing",
        },
        {
            name: "no_active_copy_lease",
            satisfied: input.active_copy_leases === 0,
            detail: `${input.active_copy_leases} active copy leases`,
        },
        {
            name: "no_active_hold",
            satisfied: input.active_holds === 0,
            detail: `${input.active_holds} active retention holds`,
        },
        {
            name: "safety_delay_elapsed",
            satisfied: deleteNotBefore !== null && input.now_ms >= deleteNotBefore,
            detail:
                deleteNotBefore === null
                    ? "Prerequisite acceptance time is unavailable"
                    : `delete not before ${deleteNotBefore}`,
        },
    ];
    return {
        decision: predicates.every((predicate) => predicate.satisfied) ? "eligible" : "blocked",
        predicates,
        delete_not_before_ms: deleteNotBefore,
    };
}
