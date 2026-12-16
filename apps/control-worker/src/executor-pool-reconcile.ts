export interface ReconcileMembership {
    executor_id: string;
    executor_generation: number;
    membership_state: "planned" | "active" | "draining" | "removed";
    executor_generation_current: number;
    executor_status: "enrolling" | "ready" | "draining" | "offline" | "revoked";
    provider_id: string;
    failure_domain: string;
}

export interface ReconcilePool {
    executor_pool_id: string;
    role: string;
    desired_count: number;
    minimum_failure_domains: number;
    eligible_providers: Array<{ provider_id: string; preference: number }>;
}

export type ReconcileAction =
    | {
          action: "provision";
          slot: number;
          role: string;
          eligible_providers: string[];
          avoid_failure_domains: string[];
      }
    | {
          action: "drain";
          executor_id: string;
          executor_generation: number;
          reason: "surplus_capacity";
      }
    | {
          action: "replace";
          executor_id: string;
          executor_generation: number;
          role: string;
          eligible_providers: string[];
          avoid_failure_domains: string[];
          reason: "failure_domain_concentration";
      };

export interface ReconcileResult {
    actions: ReconcileAction[];
    blockers: string[];
}

export function reconcileExecutorPool(
    pool: ReconcilePool,
    memberships: readonly ReconcileMembership[],
): ReconcileResult {
    const blockers: string[] = [];
    const providers = [...pool.eligible_providers]
        .sort((a, b) => a.preference - b.preference || a.provider_id.localeCompare(b.provider_id))
        .map((choice) => choice.provider_id);
    if (providers.length === 0) blockers.push("no_eligible_providers");

    const managed = memberships
        .filter((membership) => membership.membership_state !== "removed")
        .sort(
            (a, b) =>
                a.executor_id.localeCompare(b.executor_id) ||
                a.executor_generation - b.executor_generation,
        );
    for (const membership of managed) {
        if (membership.executor_generation !== membership.executor_generation_current) {
            blockers.push(`generation_mismatch:${membership.executor_id}`);
        }
        if (!providers.includes(membership.provider_id)) {
            blockers.push(`provider_no_longer_eligible:${membership.executor_id}`);
        }
    }
    if (blockers.length > 0) return { actions: [], blockers: blockers.sort() };

    const serviceable = managed.filter(
        (membership) =>
            (membership.membership_state === "planned" ||
                membership.membership_state === "active") &&
            (membership.executor_status === "enrolling" || membership.executor_status === "ready"),
    );
    const actions: ReconcileAction[] = [];
    const failureDomains = [
        ...new Set(serviceable.map((membership) => membership.failure_domain)),
    ].sort();

    if (serviceable.length < pool.desired_count) {
        for (let slot = serviceable.length; slot < pool.desired_count; slot += 1) {
            actions.push({
                action: "provision",
                slot,
                role: pool.role,
                eligible_providers: providers,
                avoid_failure_domains: failureDomains,
            });
        }
        return { actions, blockers };
    }

    if (serviceable.length > pool.desired_count) {
        const domainCounts = new Map<string, number>();
        for (const membership of serviceable) {
            domainCounts.set(
                membership.failure_domain,
                (domainCounts.get(membership.failure_domain) ?? 0) + 1,
            );
        }
        const surplus = [...serviceable]
            .sort(
                (a, b) =>
                    (domainCounts.get(b.failure_domain) ?? 0) -
                        (domainCounts.get(a.failure_domain) ?? 0) ||
                    b.failure_domain.localeCompare(a.failure_domain) ||
                    b.executor_id.localeCompare(a.executor_id),
            )
            .slice(0, serviceable.length - pool.desired_count);
        for (const membership of surplus) {
            actions.push({
                action: "drain",
                executor_id: membership.executor_id,
                executor_generation: membership.executor_generation,
                reason: "surplus_capacity",
            });
        }
        return { actions, blockers };
    }

    if (failureDomains.length < pool.minimum_failure_domains && serviceable.length > 0) {
        const counts = new Map<string, number>();
        for (const membership of serviceable) {
            counts.set(membership.failure_domain, (counts.get(membership.failure_domain) ?? 0) + 1);
        }
        const replacement = [...serviceable]
            .filter((membership) => (counts.get(membership.failure_domain) ?? 0) > 1)
            .sort(
                (a, b) =>
                    (counts.get(b.failure_domain) ?? 0) - (counts.get(a.failure_domain) ?? 0) ||
                    b.executor_id.localeCompare(a.executor_id),
            )[0];
        if (replacement === undefined) {
            blockers.push("failure_domain_requirement_unrepairable");
        } else {
            actions.push({
                action: "replace",
                executor_id: replacement.executor_id,
                executor_generation: replacement.executor_generation,
                role: pool.role,
                eligible_providers: providers,
                avoid_failure_domains: failureDomains,
                reason: "failure_domain_concentration",
            });
        }
    }
    return { actions, blockers };
}
