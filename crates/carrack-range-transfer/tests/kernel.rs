//! Public sans-IO kernel invariants.

use std::io::{self, Read};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use carrack_range_transfer::{
    AdmissionDecision, AdmissionError, AdmissionGate, BoundedErrorBody, BudgetError, ByteRange,
    CancelToken, ConfigError, EvictionMode, ProviderKernelBounds, RangeContinuationCursor,
    RangeEngineConfig, RangePlan, RangeRetryState, RateLimitLimiter, RetryDecision, RunBudget,
    parse_single_content_range, read_bounded_error_body, validate_single_content_range,
};

const KIB: u64 = 1024;
const MIB: u64 = KIB * KIB;

#[test]
fn presets_account_for_worker_error_stack_and_idle_memory() {
    let mut config = RangeEngineConfig::constrained();
    config.validate().unwrap();
    assert_eq!(config.eviction, EvictionMode::Disabled);
    assert!(config.memory_budget_bytes <= 32 * MIB);
    assert!(config.memory_envelope_bytes().unwrap() <= 32 * MIB);
    assert!(
        config.worker_overhead_bytes
            >= config.error_body_bytes as u64 + config.worker_stack_bytes as u64
    );
    assert!(config.idle_memory_bytes().unwrap() > 0);
    config.min_ranged_object_bytes = 8 * MIB;
    config.range_bytes = 16 * MIB;
    let bounds = ProviderKernelBounds {
        max_range_bytes: Some(4 * MIB),
        max_attempt_deadline: Some(Duration::from_secs(50)),
    };
    assert_eq!(
        bounds.cap_attempt(config.attempt_deadline),
        Duration::from_secs(50)
    );
    let whole = RangePlan::new(8 * MIB - 1, &config, bounds).unwrap();
    assert!(!whole.is_ranged());
    assert_eq!(whole.count(), 1);
    let ranged = RangePlan::new(8 * MIB + 1, &config, bounds).unwrap();
    assert!(ranged.is_ranged());
    assert_eq!(
        ranged.iter().collect::<Vec<_>>(),
        [
            ByteRange {
                offset: 0,
                len: 4 * MIB
            },
            ByteRange {
                offset: 4 * MIB,
                len: 4 * MIB
            },
            ByteRange {
                offset: 8 * MIB,
                len: 1
            },
        ]
    );
    assert_eq!(
        RangePlan::whole(0).get(0),
        Some(ByteRange { offset: 0, len: 0 })
    );
    assert_eq!(
        RangePlan::ranged(u64::MAX, 1).unwrap().get(u64::MAX - 1),
        Some(ByteRange {
            offset: u64::MAX - 1,
            len: 1
        })
    );
    config.max_active_ranges *= 100;
    assert_eq!(config.validate(), Err(ConfigError::Memory));
    let config = RangeEngineConfig::standard();
    config.validate().unwrap();
    assert!(matches!(config.eviction, EvictionMode::PeerRelative { .. }));
    assert!(config.slowness_step_down);
}

#[test]
fn gate_serializes_cooldown_and_budget_and_never_shortens_retry_after() {
    let gate = AdmissionGate::new();
    let budget = RunBudget::new(3, 123);
    assert_eq!(
        gate.try_admit_and_reserve_open(&budget, None).unwrap(),
        AdmissionDecision::Permit
    );
    gate.record_cooldown(Duration::from_secs(10), None).unwrap();
    let cooldown = gate.check(None).unwrap();
    gate.record_cooldown(Duration::from_secs(1), None).unwrap();
    assert_eq!(
        gate.try_admit_and_reserve_open(&budget, None).unwrap(),
        cooldown
    );
    assert!(matches!(cooldown, AdmissionDecision::WaitUntil(_)));
    assert_eq!(budget.used_opens(), 1);
    assert_eq!(gate.total_cooldown_ms(), 10_000);
    assert!(matches!(
        gate.record_cooldown(Duration::from_secs(301), None),
        Err(AdmissionError::Deferred(_))
    ));
    assert!(matches!(
        gate.try_admit_and_reserve_open(&budget, None),
        Err(AdmissionError::Deferred(_))
    ));
    assert_eq!(budget.used_opens(), 1);
    let gate = AdmissionGate::new();
    assert!(matches!(
        gate.record_cooldown(
            Duration::from_secs(2),
            Some(Instant::now() + Duration::from_secs(1))
        ),
        Err(AdmissionError::Deferred(_))
    ));
    let gate = AdmissionGate::new();
    assert_eq!(
        gate.check(Some(Instant::now())),
        Err(AdmissionError::DeadlineExceeded)
    );
}

#[test]
fn budgets_do_not_wrap_or_over_admit_concurrent_workers() {
    let budget = RunBudget::new(3, 6);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..12)
            .map(|_| {
                scope.spawn(|| {
                    (
                        budget.try_reserve_open().is_ok(),
                        budget.try_reserve_bytes(2).is_ok(),
                    )
                })
            })
            .collect();
        let (opens, bytes) = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .fold((0, 0), |(opens, bytes), (open, byte)| {
                (opens + u64::from(open), bytes + u64::from(byte))
            });
        assert_eq!((opens, bytes), (3, 3));
    });
    assert_eq!(budget.used_opens(), 3);
    assert_eq!(budget.attempted_bytes(), 24);
    let budget = RunBudget::new(1, u64::MAX);
    budget.try_reserve_bytes(u64::MAX).unwrap();
    assert_eq!(
        budget.try_reserve_bytes(1),
        Err(BudgetError::Bytes(u64::MAX))
    );
    assert_eq!(budget.attempted_bytes(), u64::MAX);
    let budget = RunBudget::new(10, 10);
    assert!(budget.try_reserve_bytes(11).is_err());
    assert!(budget.try_reserve_bytes(1).is_err());
    assert!(budget.try_reserve_open().is_err());
    assert_eq!(budget.attempted_bytes(), 12);
}

#[test]
fn limiter_burst_floors_memory_and_stale_epoch_recovery() {
    let config = RangeEngineConfig {
        max_active_ranges: 8,
        min_active_ranges: 2,
        rate_limit_recovery_clean_ranges: 1,
        rate_limit_cooldown: Duration::ZERO,
        slowness_step_down: false,
        ..RangeEngineConfig::constrained()
    };
    let limiter = RateLimitLimiter::new(&config);
    let bytes = config.worker_memory_bytes().unwrap();
    let old = limiter.try_acquire(bytes).unwrap();
    limiter.on_slow_stream();
    assert_eq!(limiter.effective_limit(), 8);
    limiter.on_rate_limit();
    assert_eq!(limiter.effective_limit(), 4);
    limiter.on_clean_completion(old.dispatch_epoch());
    assert_eq!(limiter.effective_limit(), 4);
    drop(old);
    let current = limiter.try_acquire(bytes).unwrap();
    limiter.on_clean_completion(current.dispatch_epoch());
    assert_eq!(limiter.effective_limit(), 5);
    drop(current);
    limiter.on_rate_limit();
    limiter.on_rate_limit();
    assert_eq!(limiter.effective_limit(), 2);
    let two = [
        limiter.try_acquire(bytes).unwrap(),
        limiter.try_acquire(bytes).unwrap(),
    ];
    assert!(limiter.try_acquire(bytes).is_none());
    drop(two);
    let full = limiter
        .try_acquire_memory_only(config.memory_budget_bytes - config.idle_memory_bytes().unwrap())
        .unwrap();
    assert!(limiter.try_acquire(1).is_none());
    drop(full);
    assert!(limiter.try_acquire(bytes).is_some());

    let config = RangeEngineConfig {
        rate_limit_cooldown: Duration::from_secs(1),
        ..config
    };
    let limiter = RateLimitLimiter::new(&config);
    for _ in 0..20 {
        limiter.on_rate_limit();
    }
    assert_eq!(limiter.effective_limit(), 4);
    assert_eq!(limiter.telemetry().backoff_events, 1);
}

#[test]
fn exact_cursor_progress_failed_eof_and_separate_refreshes() {
    let config = RangeEngineConfig::constrained();
    let mut cursor = RangeContinuationCursor::new(ByteRange {
        offset: 7,
        len: 100 * KIB,
    });
    let mut retry = RangeRetryState::default();
    assert_eq!(cursor.start_attempt().unwrap().offset, 7);
    retry.record_open();
    cursor.receive(70 * KIB).unwrap();
    cursor.persist(64 * KIB).unwrap();
    assert_eq!(
        retry.after_failure(&mut cursor, &config, true, false),
        RetryDecision::Continue {
            saved_bytes: 64 * KIB
        }
    );
    assert_eq!(retry.failed_attempts(), 0);
    retry.record_open();
    let remaining = cursor.start_attempt().unwrap();
    assert_eq!(
        remaining,
        ByteRange {
            offset: 7 + 64 * KIB,
            len: 36 * KIB
        }
    );
    cursor.receive(remaining.len).unwrap();
    assert!(cursor.persist(remaining.len + 1).is_err());
    cursor.persist(remaining.len).unwrap();
    assert!(cursor.complete_at_clean_eof());
    assert!(matches!(
        retry.after_failure(&mut cursor, &config, true, false),
        RetryDecision::Retry { .. }
    ));
    assert_eq!(cursor.persisted_cursor(), 64 * KIB);
    assert_eq!(cursor.start_attempt().unwrap(), remaining);

    let config = RangeEngineConfig {
        max_range_attempts: 1,
        max_continuations_per_range: 0,
        max_refresh_retries: 2,
        ..config
    };
    let mut retry = RangeRetryState::default();
    for _ in 0..2 {
        retry.record_open();
        assert_eq!(
            retry.after_failure(&mut cursor, &config, true, true),
            RetryDecision::Refresh
        );
        assert_eq!(retry.failed_attempts(), 0);
        cursor.start_attempt().unwrap();
    }
    retry.record_open();
    assert_eq!(
        retry.after_failure(&mut cursor, &config, true, true),
        RetryDecision::Exhausted
    );
}

#[test]
fn strict_content_range_rejects_all_malformed_occurrences() {
    let expected = ByteRange { offset: 2, len: 3 };
    assert!(
        validate_single_content_range([("Content-Range", &b"bytes 2-4/5"[..])], expected, 5)
            .is_ok()
    );
    for invalid in [
        "bytes 2-4/*",
        "bytes 2-4/4",
        "bytes 4-2/5",
        "bytes 02-4/5",
        "bytes 2-4/5, bytes 2-4/5",
        "bytes 2-4/5 ",
        "bytes 2-4/18446744073709551616",
        "bytes 2-18446744073709551615/18446744073709551615",
    ] {
        assert!(
            parse_single_content_range([("content-range", invalid.as_bytes())]).is_err(),
            "{invalid}"
        );
    }
    for duplicate in [&b"bytes 2-4/5"[..], &b"bytes 0-0/5"[..], &[255][..]] {
        assert!(
            parse_single_content_range([
                ("Content-Range", &b"bytes 2-4/5"[..]),
                ("content-range", duplicate)
            ])
            .is_err()
        );
    }
    assert!(parse_single_content_range([("content-range", &[255][..])]).is_err());
    assert!(parse_single_content_range([]).is_err());
    assert!(
        validate_single_content_range([("content-range", &b"bytes 2-4/6"[..])], expected, 5)
            .is_err()
    );
}

struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

#[test]
fn error_body_requires_clean_eof_and_charges_overflow_probe() {
    let cancel = CancelToken::new();
    let budget = RunBudget::new(10, 30);
    let deadline = Instant::now() + Duration::from_secs(1);
    assert_eq!(
        read_bounded_error_body(&mut &b"abcd"[..], 4, &budget, &cancel, deadline).unwrap(),
        BoundedErrorBody::Complete(b"abcd".to_vec())
    );
    assert_eq!(
        read_bounded_error_body(&mut &b"abcdef"[..], 4, &budget, &cancel, deadline).unwrap(),
        BoundedErrorBody::Oversized
    );
    assert_eq!(budget.attempted_bytes(), 9);
    assert_eq!(
        read_bounded_error_body(&mut Broken, 4, &budget, &cancel, deadline).unwrap(),
        BoundedErrorBody::Interrupted
    );
    let tiny = RunBudget::new(1, 1);
    assert!(read_bounded_error_body(&mut &b"abcd"[..], 4, &tiny, &cancel, deadline).is_err());
    cancel.cancel();
    assert_eq!(
        read_bounded_error_body(&mut &b"abcd"[..], 4, &budget, &cancel, deadline).unwrap(),
        BoundedErrorBody::Cancelled
    );
}

#[test]
fn cancellation_wakes_parked_waiters_and_cannot_lose_a_wake() {
    let token = CancelToken::new();
    let generation = token.generation();
    token.wake_all();
    let start = Instant::now();
    token.wait_for_change(generation, start + Duration::from_secs(10));
    assert!(start.elapsed() < Duration::from_secs(1));
    let barrier = Arc::new(Barrier::new(2));
    thread::scope(|scope| {
        let wait_token = token.clone();
        let wait_barrier = Arc::clone(&barrier);
        let waiter = scope.spawn(move || {
            let generation = wait_token.generation();
            wait_barrier.wait();
            wait_token.wait_for_change(generation, Instant::now() + Duration::from_secs(10));
            assert!(wait_token.is_cancelled());
        });
        barrier.wait();
        let start = Instant::now();
        token.cancel();
        waiter.join().unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));
    });
}

#[test]
fn eviction_keeps_retry_rejects_final_failure_slot_unless_continuation_applies() {
    let config = RangeEngineConfig {
        max_range_attempts: 2,
        min_continuation_progress_bytes: 64 * 1024,
        ..RangeEngineConfig::constrained()
    };
    let mut retry = RangeRetryState::default();
    let mut cursor = RangeContinuationCursor::new(ByteRange {
        offset: 0,
        len: 256 * 1024,
    });
    // Attempt 1 (failed_attempts == 0 < max_range_attempts - 1): retry slot remains.
    retry.record_open();
    cursor.start_attempt().unwrap();
    assert!(retry.eviction_keeps_retry(&cursor, &config, false));
    assert!(retry.eviction_keeps_retry(&cursor, &config, true));

    // Exhaust first failure slot so attempt 2 is the last failure-consuming attempt.
    assert_eq!(
        retry.after_failure(&mut cursor, &config, false, false),
        RetryDecision::Retry { failed_attempts: 1 }
    );
    retry.record_open();
    cursor.start_attempt().unwrap();
    // Without continuation progress (or when non-resumable), eviction would exhaust retries.
    assert!(!retry.eviction_keeps_retry(&cursor, &config, false));
    assert!(!retry.eviction_keeps_retry(&cursor, &config, true));

    // Persisting >= min_continuation_progress_bytes unlocks a continuation for resumable ranges,
    // but never for non-resumable whole objects.
    cursor.receive(64 * 1024).unwrap();
    cursor.persist(64 * 1024).unwrap();
    assert!(!retry.eviction_keeps_retry(&cursor, &config, false));
    assert!(retry.eviction_keeps_retry(&cursor, &config, true));
}
