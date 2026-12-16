//! Conservative request reservations and a cooperative deadline for retirement.

pub const REQUEST_LIMIT: u64 = 8_000;
pub const START_WINDOW_MS: u64 = 45_000;
pub const MAX_PASSES: u64 = 100;

pub struct Budget {
    deadline_ms: u64,
    reserved: u64,
    exhausted: bool,
}

impl Budget {
    pub fn new(now_ms: u64) -> Self {
        Self {
            deadline_ms: now_ms.saturating_add(START_WINDOW_MS),
            // Lease, final report, and observation queries are outside passes.
            reserved: 16,
            exhausted: false,
        }
    }

    pub fn reserve(&mut self, requests: u64, now_ms: u64) -> bool {
        if now_ms >= self.deadline_ms || requests > REQUEST_LIMIT.saturating_sub(self.reserved) {
            self.exhausted = true;
            return false;
        }
        self.reserved += requests;
        true
    }

    pub fn reserved(&self) -> u64 {
        self.reserved
    }

    pub fn exhausted(&self) -> bool {
        self.exhausted
    }
}

pub fn admission_requests(members: u64) -> u64 {
    members.saturating_mul(2).saturating_add(8)
}

pub fn deletion_requests(members: u64) -> u64 {
    members.min(256).saturating_mul(4).saturating_add(20)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_limit_reserves_full_operations_without_overshoot() {
        let mut budget = Budget::new(100);
        assert!(budget.reserve(REQUEST_LIMIT - 16, 101));
        assert!(!budget.reserve(1, 102));
        assert_eq!(budget.reserved(), REQUEST_LIMIT);
        assert!(budget.exhausted());
    }

    #[test]
    fn deadline_stops_new_work_even_with_request_capacity() {
        let mut budget = Budget::new(100);
        assert!(budget.reserve(1, 100 + START_WINDOW_MS - 1));
        assert!(!budget.reserve(1, 100 + START_WINDOW_MS));
        assert!(budget.exhausted());
    }

    #[test]
    fn mixed_backlog_can_continue_beyond_the_previous_single_pass() {
        let mut budget = Budget::new(0);
        for _ in 0..2 {
            assert!(budget.reserve(8, 1));
            for members in [1, 1, 1, 1, 256, 256] {
                assert!(budget.reserve(admission_requests(members), 1));
                assert!(budget.reserve(deletion_requests(members), 1));
            }
        }
        assert!(budget.reserved() <= REQUEST_LIMIT);
        assert_eq!(deletion_requests(512), deletion_requests(256));
        assert_eq!(admission_requests(u64::MAX), u64::MAX);
    }
}
