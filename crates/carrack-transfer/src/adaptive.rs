//! Bounded adaptive concurrency controller for verified object downloads.

/// One completed control-window observation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WindowObservation {
    /// Bytes whose range or object digest was accepted in this window.
    pub verified_bytes: u64,
    /// Wall-clock duration covered by the window.
    pub duration_millis: u64,
    /// P95 completed-request latency in milliseconds.
    pub p95_millis: u64,
    /// Total response body bytes, including failed or repeated attempts.
    pub attempted_bytes: u64,
    /// Failed request attempts in the window.
    pub failures: u64,
}

impl WindowObservation {
    fn goodput_bytes_per_second(self) -> f64 {
        if self.duration_millis == 0 {
            return 0.0;
        }
        window_counter_as_f64(self.verified_bytes) * 1_000.0
            / window_counter_as_f64(self.duration_millis)
    }

    fn amplification(self) -> f64 {
        if self.verified_bytes == 0 {
            return f64::INFINITY;
        }
        window_counter_as_f64(self.attempted_bytes) / window_counter_as_f64(self.verified_bytes)
    }
}

/// Control windows are deliberately bounded to seconds and a small number of
/// ranges, so their counters remain far below the exact integer range of an
/// `f64`. Keeping the conversion here makes that invariant explicit.
#[allow(clippy::cast_precision_loss)]
fn window_counter_as_f64(value: u64) -> f64 {
    value as f64
}

/// Why the controller retained or changed its selected arm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecisionReason {
    /// Initial observation established a baseline.
    Baseline,
    /// Enough healthy baseline windows earned one adjacent-arm probe.
    ProbeStarted,
    /// The probe produced a confirmed material improvement.
    ProbeAccepted,
    /// The probe failed to improve verified goodput and was reverted.
    ProbeRejected,
    /// The current arm remains healthy but has not earned a probe.
    HealthyHold,
    /// Latency, failures, or retry amplification required immediate backoff.
    CongestionBackoff,
    /// The arm is already at the configured lower bound.
    MinimumHold,
}

/// Result of one low-frequency controller update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    /// Newly selected maximum concurrency.
    pub concurrency: usize,
    /// Explanation suitable for a structured event.
    pub reason: DecisionReason,
}

/// Configuration for a bounded discrete-arm controller.
#[derive(Clone, Debug, PartialEq)]
pub struct ControllerConfig {
    /// Strictly increasing allowed concurrency values.
    pub arms: Vec<usize>,
    /// EWMA weight assigned to the newest latency sample.
    pub latency_smoothing: f64,
    /// Minimum relative goodput improvement required to advance.
    pub improvement_threshold: f64,
    /// Maximum accepted retry amplification.
    pub maximum_amplification: f64,
    /// Current-to-long-term P95 ratio that indicates queueing.
    pub latency_gradient_limit: f64,
    /// Healthy windows required before advancing one arm.
    pub confirmation_windows: u8,
}

/// Stateful controller whose decisions use completed verified windows only.
#[derive(Clone, Debug)]
pub struct AdaptiveController {
    config: ControllerConfig,
    arm: usize,
    accepted_arm: usize,
    long_latency: Option<f64>,
    accepted_goodput: f64,
    healthy_windows: u8,
    probe_goodput: f64,
    probe_windows: u8,
}

impl AdaptiveController {
    /// Constructs a controller at the named initial arm.
    ///
    /// # Panics
    ///
    /// Panics when the experiment configuration is malformed. Production
    /// callers must construct this from a validated typed profile.
    #[must_use]
    pub fn new(config: ControllerConfig, initial_concurrency: usize) -> Self {
        assert!(!config.arms.is_empty());
        assert!(config.arms.windows(2).all(|pair| pair[0] < pair[1]));
        assert!((0.0..=1.0).contains(&config.latency_smoothing));
        assert!(config.improvement_threshold >= 0.0);
        assert!(config.maximum_amplification >= 1.0);
        assert!(config.latency_gradient_limit >= 1.0);
        assert!(config.confirmation_windows > 0);
        let arm = config
            .arms
            .iter()
            .position(|value| *value == initial_concurrency)
            .expect("initial concurrency must be an allowed arm");
        Self {
            config,
            arm,
            accepted_arm: arm,
            long_latency: None,
            accepted_goodput: 0.0,
            healthy_windows: 0,
            probe_goodput: 0.0,
            probe_windows: 0,
        }
    }

    /// Incorporates one accepted window and returns the next arm.
    pub fn observe(&mut self, observation: WindowObservation) -> Decision {
        let latency = window_counter_as_f64(observation.p95_millis);
        let baseline = self.long_latency.get_or_insert(latency.max(1.0));
        let gradient = latency / (*baseline).max(1.0);
        *baseline = *baseline * (1.0 - self.config.latency_smoothing)
            + latency * self.config.latency_smoothing;
        let goodput = observation.goodput_bytes_per_second();
        let latency_regression = gradient > self.config.latency_gradient_limit
            && self.accepted_goodput > 0.0
            && goodput < self.accepted_goodput * (1.0 + self.config.improvement_threshold);
        let congested = observation.failures > 0
            || observation.amplification() > self.config.maximum_amplification
            || latency_regression;
        if congested {
            self.healthy_windows = 0;
            self.probe_goodput = 0.0;
            self.probe_windows = 0;
            if self.arm == 0 {
                return self.decision(DecisionReason::MinimumHold);
            }
            self.arm = if self.arm > self.accepted_arm {
                self.accepted_arm
            } else {
                self.arm - 1
            };
            self.accepted_arm = self.arm;
            self.accepted_goodput = 0.0;
            return self.decision(DecisionReason::CongestionBackoff);
        }

        if self.accepted_goodput == 0.0 {
            self.accepted_goodput = goodput;
            return self.decision(DecisionReason::Baseline);
        }

        if self.arm > self.accepted_arm {
            self.probe_goodput += goodput;
            self.probe_windows = self.probe_windows.saturating_add(1);
            if self.probe_windows < self.config.confirmation_windows {
                return self.decision(DecisionReason::HealthyHold);
            }
            let probe_average = self.probe_goodput / f64::from(self.probe_windows);
            self.probe_goodput = 0.0;
            self.probe_windows = 0;
            if probe_average >= self.accepted_goodput * (1.0 + self.config.improvement_threshold) {
                self.accepted_arm = self.arm;
                self.accepted_goodput = probe_average;
                return self.decision(DecisionReason::ProbeAccepted);
            }
            self.arm = self.accepted_arm;
            return self.decision(DecisionReason::ProbeRejected);
        }

        self.accepted_goodput = self.accepted_goodput.mul_add(0.8, goodput * 0.2);
        self.healthy_windows = self.healthy_windows.saturating_add(1);
        if self.healthy_windows >= self.config.confirmation_windows
            && self.arm + 1 < self.config.arms.len()
        {
            self.healthy_windows = 0;
            self.arm += 1;
            return self.decision(DecisionReason::ProbeStarted);
        }
        self.decision(DecisionReason::HealthyHold)
    }

    fn decision(&self, reason: DecisionReason) -> Decision {
        Decision {
            concurrency: self.config.arms[self.arm],
            reason,
        }
    }
}

impl DecisionReason {
    /// Stable event-log representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::ProbeStarted => "probe_started",
            Self::ProbeAccepted => "probe_accepted",
            Self::ProbeRejected => "probe_rejected",
            Self::HealthyHold => "healthy_hold",
            Self::CongestionBackoff => "congestion_backoff",
            Self::MinimumHold => "minimum_hold",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AdaptiveController, ControllerConfig, DecisionReason, WindowObservation};

    fn controller() -> AdaptiveController {
        AdaptiveController::new(
            ControllerConfig {
                arms: vec![16, 24, 32, 48, 64],
                latency_smoothing: 0.2,
                improvement_threshold: 0.1,
                maximum_amplification: 1.02,
                latency_gradient_limit: 1.5,
                confirmation_windows: 2,
            },
            24,
        )
    }

    fn healthy(bytes: u64) -> WindowObservation {
        WindowObservation {
            verified_bytes: bytes,
            attempted_bytes: bytes,
            duration_millis: 1_000,
            p95_millis: 100,
            failures: 0,
        }
    }

    #[test]
    fn probes_then_accepts_a_repeated_material_improvement() {
        let mut controller = controller();
        assert_eq!(
            controller.observe(healthy(100)).reason,
            DecisionReason::Baseline
        );
        assert_eq!(controller.observe(healthy(100)).concurrency, 24);
        let decision = controller.observe(healthy(100));
        assert_eq!(decision.reason, DecisionReason::ProbeStarted);
        assert_eq!(decision.concurrency, 32);
        assert_eq!(controller.observe(healthy(120)).concurrency, 32);
        let decision = controller.observe(healthy(120));
        assert_eq!(decision.reason, DecisionReason::ProbeAccepted);
        assert_eq!(decision.concurrency, 32);
    }

    #[test]
    fn rejects_a_probe_that_does_not_improve_goodput() {
        let mut controller = controller();
        let _ = controller.observe(healthy(100));
        let _ = controller.observe(healthy(100));
        let _ = controller.observe(healthy(100));
        let _ = controller.observe(healthy(105));
        let decision = controller.observe(healthy(105));
        assert_eq!(decision.reason, DecisionReason::ProbeRejected);
        assert_eq!(decision.concurrency, 24);
    }

    #[test]
    fn backs_off_immediately_on_retry_amplification() {
        let mut controller = controller();
        let _ = controller.observe(healthy(100));
        let decision = controller.observe(WindowObservation {
            verified_bytes: 100,
            attempted_bytes: 103,
            duration_millis: 1_000,
            p95_millis: 100,
            failures: 0,
        });
        assert_eq!(decision.reason, DecisionReason::CongestionBackoff);
        assert_eq!(decision.concurrency, 16);
    }

    #[test]
    fn latency_gradient_detects_queueing_without_an_http_error() {
        let mut controller = controller();
        let _ = controller.observe(healthy(100));
        let decision = controller.observe(WindowObservation {
            p95_millis: 175,
            ..healthy(100)
        });
        assert_eq!(decision.reason, DecisionReason::CongestionBackoff);
        assert_eq!(decision.concurrency, 16);
    }

    #[test]
    fn latency_growth_does_not_hide_a_material_goodput_improvement() {
        let mut controller = controller();
        let _ = controller.observe(healthy(100));
        let decision = controller.observe(WindowObservation {
            p95_millis: 175,
            ..healthy(120)
        });
        assert_eq!(decision.reason, DecisionReason::HealthyHold);
        assert_eq!(decision.concurrency, 24);
    }
}
