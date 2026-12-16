//! Pure fail-closed task lease eligibility.

/// Persisted states relevant to lease acquisition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    /// Never leased.
    Pending,
    /// Waiting for a bounded retry.
    RetryWait,
    /// Already leased.
    Leased,
    /// Executor reported running.
    Running,
    /// Administratively blocked.
    Blocked,
    /// Any terminal or otherwise non-leaseable state.
    #[serde(other)]
    Other,
}

/// Complete durable facts required before issuing a lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateEvidence {
    /// The exact durable prerequisite is present.
    Satisfied,
    /// The prerequisite is missing, stale, closed, or mismatched.
    Missing,
}

impl GateEvidence {
    const fn satisfied(self) -> bool {
        matches!(self, Self::Satisfied)
    }
}

/// Complete durable facts required before issuing a lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseGate {
    /// Current task state.
    pub task_state: TaskState,
    /// Authoritative evaluation time.
    pub now_ms: u64,
    /// Earliest permitted lease time.
    pub not_before_ms: u64,
    /// Exclusive task deadline.
    pub deadline_ms: u64,
    /// Exact selected placement evidence.
    pub placement_selected: GateEvidence,
    /// Exclusive placement expiry.
    pub placement_expires_at_ms: Option<u64>,
    /// Selected executor identity evidence.
    pub selected_executor_matches: GateEvidence,
    /// Exact executor generation evidence.
    pub executor_generation_matches: GateEvidence,
    /// Ready executor evidence.
    pub executor_ready: GateEvidence,
    /// Fresh capability observation evidence.
    pub capability_observation_fresh: GateEvidence,
    /// Active allowance reservation evidence.
    pub allowance_reservation_active: GateEvidence,
    /// Open allowance pool evidence.
    pub allowance_pool_open: GateEvidence,
    /// Task-kind-specific execution authority evidence.
    pub typed_authority_ready: GateEvidence,
    /// Satisfied dependency evidence.
    pub dependencies_satisfied: GateEvidence,
}

/// Stable blocker list returned to the signed executor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseEvaluation {
    /// True only when no blocker exists.
    pub allowed: bool,
    /// Stable machine-readable blocker sequence.
    pub blockers: Vec<&'static str>,
}

/// Evaluate every lease prerequisite in stable protocol order.
#[must_use]
pub fn evaluate_lease(gate: LeaseGate) -> LeaseEvaluation {
    let mut blockers = Vec::new();
    if !matches!(gate.task_state, TaskState::Pending | TaskState::RetryWait) {
        blockers.push("task_state_not_leaseable");
    }
    if gate.now_ms < gate.not_before_ms {
        blockers.push("task_not_before");
    }
    if gate.now_ms >= gate.deadline_ms {
        blockers.push("task_deadline_elapsed");
    }
    if !gate.placement_selected.satisfied() {
        blockers.push("placement_not_selected");
    }
    if gate
        .placement_expires_at_ms
        .is_none_or(|expires_at_ms| gate.now_ms >= expires_at_ms)
    {
        blockers.push("placement_expired");
    }
    if !gate.selected_executor_matches.satisfied() {
        blockers.push("selected_executor_mismatch");
    }
    if !gate.executor_generation_matches.satisfied() {
        blockers.push("executor_generation_mismatch");
    }
    if !gate.executor_ready.satisfied() {
        blockers.push("executor_not_ready");
    }
    if !gate.capability_observation_fresh.satisfied() {
        blockers.push("capability_observation_stale");
    }
    if !gate.allowance_reservation_active.satisfied() {
        blockers.push("allowance_reservation_inactive");
    }
    if !gate.allowance_pool_open.satisfied() {
        blockers.push("allowance_pool_not_open");
    }
    if !gate.typed_authority_ready.satisfied() {
        blockers.push("typed_task_authority_missing");
    }
    if !gate.dependencies_satisfied.satisfied() {
        blockers.push("task_dependencies_unsatisfied");
    }
    LeaseEvaluation {
        allowed: blockers.is_empty(),
        blockers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eligible() -> LeaseGate {
        LeaseGate {
            task_state: TaskState::Pending,
            now_ms: 10,
            not_before_ms: 0,
            deadline_ms: 20,
            placement_selected: GateEvidence::Satisfied,
            placement_expires_at_ms: Some(20),
            selected_executor_matches: GateEvidence::Satisfied,
            executor_generation_matches: GateEvidence::Satisfied,
            executor_ready: GateEvidence::Satisfied,
            capability_observation_fresh: GateEvidence::Satisfied,
            allowance_reservation_active: GateEvidence::Satisfied,
            allowance_pool_open: GateEvidence::Satisfied,
            typed_authority_ready: GateEvidence::Satisfied,
            dependencies_satisfied: GateEvidence::Satisfied,
        }
    }

    #[test]
    fn accepts_only_complete_eligibility() {
        assert_eq!(
            evaluate_lease(eligible()),
            LeaseEvaluation {
                allowed: true,
                blockers: vec![]
            }
        );
    }

    #[test]
    fn blocker_order_matches_the_wire_contract() {
        let mut gate = eligible();
        gate.executor_generation_matches = GateEvidence::Missing;
        gate.capability_observation_fresh = GateEvidence::Missing;
        gate.allowance_reservation_active = GateEvidence::Missing;
        assert_eq!(
            evaluate_lease(gate).blockers,
            vec![
                "executor_generation_mismatch",
                "capability_observation_stale",
                "allowance_reservation_inactive"
            ]
        );
    }

    #[test]
    fn deadlines_are_exclusive_and_missing_placement_expires() {
        let mut gate = eligible();
        gate.now_ms = 20;
        gate.placement_expires_at_ms = None;
        assert_eq!(
            evaluate_lease(gate).blockers,
            vec!["task_deadline_elapsed", "placement_expired"]
        );
    }
}
