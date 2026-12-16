//! Typed lane budgets for shadow evaluation of mixed R2 workloads.

/// Pending work visible at one low-frequency scheduling boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneDemand {
    /// Whole-object requests ready to run.
    pub small: usize,
    /// Large-object Range requests ready to run.
    pub ranges: usize,
}

/// One bounded request allocation proposed by the mixed shadow arbiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneAllocation {
    /// Whole-object request permits.
    pub small: usize,
    /// Range request permits shared by all large objects.
    pub ranges: usize,
}

impl LaneAllocation {
    /// Total proposed requests across both lanes.
    #[must_use]
    pub const fn total(self) -> usize {
        self.small.saturating_add(self.ranges)
    }
}

/// Validated fixed bounds used by a mixed-workload shadow controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MixedLanePolicy {
    total: usize,
    small_floor: usize,
    range_floor: usize,
    small_ceiling: usize,
    range_ceiling: usize,
    small_weight: usize,
    range_weight: usize,
}

/// Invalid mixed-lane policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PolicyError {
    /// A required budget, ceiling, or weight was zero.
    #[error("mixed lane budgets, ceilings, and weights must be non-zero")]
    Zero,
    /// Floors or ceilings cannot fit inside the total request budget.
    #[error("mixed lane floors or ceilings exceed the total request budget")]
    ExceedsTotal,
    /// One lane floor exceeded its ceiling.
    #[error("mixed lane floor exceeds its ceiling")]
    FloorExceedsCeiling,
}

impl MixedLanePolicy {
    /// Constructs a validated policy.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] when a budget is zero, floors cannot fit in the
    /// total, a ceiling exceeds the total, or a floor exceeds its ceiling.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        total: usize,
        small_floor: usize,
        range_floor: usize,
        small_ceiling: usize,
        range_ceiling: usize,
        small_weight: usize,
        range_weight: usize,
    ) -> Result<Self, PolicyError> {
        if total == 0
            || small_floor == 0
            || range_floor == 0
            || small_ceiling == 0
            || range_ceiling == 0
            || small_weight == 0
            || range_weight == 0
        {
            return Err(PolicyError::Zero);
        }
        if small_floor > small_ceiling || range_floor > range_ceiling {
            return Err(PolicyError::FloorExceedsCeiling);
        }
        if small_floor.saturating_add(range_floor) > total
            || small_ceiling > total
            || range_ceiling > total
        {
            return Err(PolicyError::ExceedsTotal);
        }
        Ok(Self {
            total,
            small_floor,
            range_floor,
            small_ceiling,
            range_ceiling,
            small_weight,
            range_weight,
        })
    }

    /// Proposes a deterministic weighted allocation without changing data-plane state.
    #[must_use]
    pub fn propose(self, demand: LaneDemand) -> LaneAllocation {
        let mut allocation = LaneAllocation {
            small: demand.small.min(self.small_floor),
            ranges: demand.ranges.min(self.range_floor),
        };
        let mut remaining = self.total.saturating_sub(allocation.total());
        while remaining > 0 {
            let before = allocation;
            for _ in 0..self.small_weight {
                if remaining == 0 {
                    break;
                }
                if allocation.small < demand.small && allocation.small < self.small_ceiling {
                    allocation.small += 1;
                    remaining -= 1;
                }
            }
            for _ in 0..self.range_weight {
                if remaining == 0 {
                    break;
                }
                if allocation.ranges < demand.ranges && allocation.ranges < self.range_ceiling {
                    allocation.ranges += 1;
                    remaining -= 1;
                }
            }
            if allocation == before {
                break;
            }
        }
        allocation
    }
}

#[cfg(test)]
mod tests {
    use super::{LaneAllocation, LaneDemand, MixedLanePolicy, PolicyError};

    fn policy() -> MixedLanePolicy {
        MixedLanePolicy::new(128, 32, 16, 128, 32, 3, 1).expect("valid policy")
    }

    #[test]
    fn pure_small_workload_can_use_the_verified_small_ceiling() {
        assert_eq!(
            policy().propose(LaneDemand {
                small: 1_000,
                ranges: 0,
            }),
            LaneAllocation {
                small: 128,
                ranges: 0,
            }
        );
    }

    #[test]
    fn pure_range_workload_stops_at_the_verified_global_range_ceiling() {
        assert_eq!(
            policy().propose(LaneDemand {
                small: 0,
                ranges: 1_000,
            }),
            LaneAllocation {
                small: 0,
                ranges: 32,
            }
        );
    }

    #[test]
    fn mixed_workload_preserves_floors_and_never_oversubscribes() {
        let allocation = policy().propose(LaneDemand {
            small: 1_000,
            ranges: 1_000,
        });
        assert_eq!(allocation.total(), 128);
        assert!(allocation.small >= 32);
        assert!((16..=32).contains(&allocation.ranges));
    }

    #[test]
    fn idle_lane_capacity_is_borrowed_without_exceeding_demand() {
        let allocation = policy().propose(LaneDemand {
            small: 40,
            ranges: 1_000,
        });
        assert_eq!(allocation.small, 40);
        assert_eq!(allocation.ranges, 32);
    }

    #[test]
    fn invalid_policy_is_rejected_before_scheduling() {
        assert_eq!(
            MixedLanePolicy::new(32, 24, 16, 32, 32, 3, 1),
            Err(PolicyError::ExceedsTotal)
        );
        assert_eq!(
            MixedLanePolicy::new(128, 64, 16, 32, 32, 3, 1),
            Err(PolicyError::FloorExceedsCeiling)
        );
    }
}
