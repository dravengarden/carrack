//! Wave 2 compatibility vectors captured against b16e1558 before extraction.
//! Timing and counters are synthetic, deterministic inputs to the actual v1
//! telemetry collector. Only the machine-dependent route hint is normalized.

use super::*;
use carrack_backup_contract::ai_tuning::transfer::{
    MaterializedTransferProfile, TransferDirection, builtin_upload_preset, resolve_download_profile,
};
use carrack_range_transfer::HARD_RETRY_AFTER_CEILING;
use serde_json::{Value, json};

const MIB: u64 = 1024 * 1024;

fn engine_effective_parameters(resolved: &ResolvedDownloadTransferProfile) -> Value {
    let CarrackRangeConfig(config) = CarrackRangeConfig::try_from(resolved).unwrap();
    let pools = ClientPoolRing::build(&config, resolved.profile.http_version_policy).unwrap();
    let mut sizes = vec![1, 8 * MIB, 16 * MIB, 64 * MIB, 100 * MIB + 1];
    if config.min_ranged_object_bytes > 1 {
        sizes.extend([
            config.min_ranged_object_bytes - 1,
            config.min_ranged_object_bytes,
            config.min_ranged_object_bytes + 1,
        ]);
    }
    sizes.sort_unstable();
    sizes.dedup();
    let plans: Vec<_> = sizes
        .into_iter()
        .map(|size| {
            let plan = RangePlan::new(size, &config, ProviderKernelBounds::default()).unwrap();
            json!({
                "size_bytes": size,
                "ranged": plan.is_ranged(),
                "ranges": plan.iter().map(|r| [r.offset, r.len]).collect::<Vec<_>>(),
                // As before, the pinned-revision transport uses 206 for even an
                // unsplit object. The whole-object helper remains size-dependent.
                "pinned_revision_attempt_deadline_ms": config.attempt_deadline.as_millis(),
                "whole_object_deadline_ms": config.whole_object_deadline(size).as_millis(),
            })
        })
        .collect();
    let (mode, floor, grace) = match config.eviction {
        EvictionMode::Disabled => ("disabled", 0, None),
        EvictionMode::AbsoluteFloor {
            min_bytes_per_sec,
            grace,
        } => ("absolute_floor", min_bytes_per_sec, Some(grace.as_millis())),
        EvictionMode::PeerRelative { .. } => panic!("v1 must never use peer-relative eviction"),
    };
    assert_eq!(
        config.memory_envelope_bytes().unwrap(),
        config.streaming_memory_bytes().unwrap()
    );
    if matches!(
        resolved.case_class,
        TransferCaseClass::R2DirectDownloadWhole | TransferCaseClass::R2DirectDownloadMixed
    ) {
        assert_eq!(config.memory_envelope_bytes().unwrap(), 64 * MIB);
    }
    json!({
        "max_concurrency": config.max_active_ranges,
        "min_concurrency": config.min_active_ranges,
        "max_ranged_objects": config.max_ranged_objects,
        "max_ranges_per_object": config.max_ranges_per_object,
        "pool_count": pools.len(),
        "pool_max_idle_per_host": config.pool_max_idle_per_host,
        "http_version_policy": resolved.profile.http_version_policy,
        "range_threshold_bytes": config.min_ranged_object_bytes,
        "range_chunk_bytes": config.range_bytes,
        "connect_timeout_ms": config.connect_timeout.as_millis(),
        "idle_read_timeout_ms": config.stall_timeout.as_millis(),
        "range_deadline_ms": config.attempt_deadline.as_millis(),
        "eviction": { "mode": mode, "floor_bytes_per_sec": floor, "grace_ms": grace },
        "slowness_step_down": config.slowness_step_down,
        "continuation_enabled": config.continuation_enabled,
        "max_continuations_per_range": config.max_continuations_per_range,
        "min_continuation_progress_bytes": config.min_continuation_progress_bytes,
        "max_range_attempts": config.max_range_attempts,
        "max_opens_per_range": config.max_opens_per_range(),
        "retry_backoff_ms": (1..=config.max_range_attempts).map(|n| config.retry_backoff(n).as_millis()).collect::<Vec<_>>(),
        "rate_limit_backoff_enabled": config.rate_limit_backoff_enabled,
        "rate_limit_recovery_clean_ranges": config.rate_limit_recovery_clean_ranges,
        "rate_limit_cooldown_ms": config.rate_limit_cooldown.as_millis(),
        "hard_retry_after_ceiling_ms": HARD_RETRY_AFTER_CEILING.as_millis(),
        "write_buffer_bytes": config.io_buf_bytes,
        "worker_memory_bytes": config.worker_memory_bytes().unwrap(),
        "streaming_memory_bytes": config.streaming_memory_bytes().unwrap(),
        "max_memory_bytes": config.memory_budget_bytes,
        "error_body_bytes": config.error_body_bytes,
        "open_budget": RunBudget::sealed_open_budget(32),
        "byte_budget": RunBudget::sealed_byte_budget(100 * MIB),
        "plans": plans,
    })
}

fn telemetry_vectors(resolved: &ResolvedDownloadTransferProfile) -> Vec<String> {
    let budget = RunBudget::new(20, 4 * MIB);
    let admission = AdmissionGate::new();
    let config = CarrackRangeConfig::try_from(resolved).unwrap().0;
    let limiter = RateLimitLimiter::new(&config);
    let collector = TelemetryCollector::new(usize::from(resolved.profile.http_connection_pools), 2);
    for _ in 0..4 {
        budget.try_reserve_open().unwrap();
    }
    budget.try_reserve_bytes(3 * MIB).unwrap();
    collector.record_pool_request(0);
    collector.record_pool_attempt_done(0, 100, true);
    for pool in [0, 1, 1] {
        collector.record_pool_request(pool);
        collector.record_pool_attempt_done(pool, 200, false);
    }
    for retry in [
        RetryKind::TimeoutDeadline,
        RetryKind::TimeoutIdle,
        RetryKind::SlowStreamEvicted,
        RetryKind::Http429,
        RetryKind::Http403RateLimit,
        RetryKind::Http403Interrupted,
        RetryKind::Http5xx,
        RetryKind::TransportError,
    ] {
        collector.record_retry(retry);
    }
    collector.record_continuation(64 * 1024);
    for (range_ms, ttfb, pwrite) in [(400, 25, 5), (600, 50, 10)] {
        collector.record_range_completed(range_ms);
        collector.record_ttfb(ttfb);
        collector.record_pwrite(pwrite);
    }
    collector.record_verify_and_fsync(12);
    admission
        .record_cooldown(Duration::from_millis(125), None)
        .unwrap();
    limiter.on_rate_limit();
    let snapshot = |exact, outcome| {
        let mut report = finalize_telemetry(
            &collector,
            resolved,
            "a".repeat(64),
            2,
            1,
            2 * MIB,
            &budget,
            &admission,
            &limiter,
            Duration::from_secs(2),
            exact,
            outcome,
        );
        report.route_context_hint = "fixture-route".to_owned();
        report
    };
    let mut downgraded = snapshot(true, TransferOutcome::Ok);
    mark_telemetry_failed(&mut downgraded, TransferOutcome::FatalError);
    [
        snapshot(true, TransferOutcome::Ok),
        snapshot(false, TransferOutcome::RetryExhausted),
        downgraded,
    ]
    .iter()
    .map(|report| serde_json::to_string(report).unwrap())
    .collect()
}

fn golden_vectors() -> Value {
    let mut vectors = Vec::new();
    for &case_class in TransferCaseClass::ALL {
        for &name in case_class.builtin_preset_names() {
            if case_class.direction() == TransferDirection::Download {
                let resolved = resolve_download_profile(case_class, None, name, None).unwrap();
                let (canonical_json, digest) =
                    MaterializedTransferProfile::Download(resolved.profile.clone())
                        .canonical_json_and_digest(case_class)
                        .unwrap();
                assert_eq!(digest, resolved.config_digest_hex);
                vectors.push(json!({
                    "case_class": case_class, "name": name, "canonical_json": canonical_json, "digest": digest,
                    "engine": engine_effective_parameters(&resolved),
                    "telemetry_json": telemetry_vectors(&resolved),
                }));
            } else {
                let (canonical_json, digest) =
                    MaterializedTransferProfile::Upload(builtin_upload_preset(name).unwrap())
                        .canonical_json_and_digest(case_class)
                        .unwrap();
                vectors.push(json!({
                    "case_class": case_class, "name": name, "canonical_json": canonical_json, "digest": digest,
                }));
            }
        }
    }
    // Explicit CLI override exercises the optional v1 telemetry field.
    let overridden = resolve_download_profile(
        TransferCaseClass::GdriveDirectDownload,
        None,
        "default",
        Some(4),
    )
    .unwrap();
    json!({"builtin_presets": vectors, "cli_override_telemetry_json": telemetry_vectors(&overridden)})
}

#[test]
fn wave2_golden_vectors() {
    let actual = serde_json::to_string_pretty(&golden_vectors()).unwrap() + "\n";
    assert_eq!(actual, include_str!("golden.json"));
}

#[test]
fn shadow_retry_overlay_is_bounded_and_local_recovery_keeps_precedence() {
    use carrack_backup_contract::ai_tuning::SinkTier1Tunables;

    let target = ShadowTuningTarget {
        scope_kind: ShadowTuningKind::DedicatedSink,
        scope_id: "shadow-drive".into(),
        enrollment_id: "enrollment".into(),
        activation_seq: 4,
        allowed_envelope_digest_hex: "a".repeat(64),
    };
    let active = ShadowTunables::DedicatedSink(SinkTier1Tunables {
        retry_backoff_base_ms: Some(4000),
        retry_backoff_max_ms: Some(45_000),
        ..Default::default()
    });
    let lkg = ShadowTunables::empty(target.scope_kind);
    let mut snapshot = ShadowTuningStatus {
        target: target.clone(),
        config_revision: 8,
        active_digest_hex: active.canonical_json_and_digest().unwrap().1,
        active,
        lkg_revision: 7,
        lkg_digest_hex: lkg.canonical_json_and_digest().unwrap().1,
        lkg,
        frozen: false,
        freeze_epoch: 1,
    };
    let case = TransferCaseClass::GdriveDirectDownload;
    let local = resolve_download_profile(case, None, "default", Some(4)).unwrap();
    assert!(resolve_shadow_download_profile(local.clone(), &target, 8, &snapshot).is_err());
    assert_eq!(runtime_config(&local.profile).max_active_ranges, 4);
    assert_eq!(
        runtime_config(&local.profile).retry_backoff_base,
        Duration::from_secs(1)
    );

    let mut managed = resolve_download_profile(case, None, "default", None).unwrap();
    managed.authority_source = TransferAuthoritySource::ControlManaged;
    managed.profile.retry_backoff_base_ms = TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS;
    managed.profile.retry_backoff_max_ms = TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS;
    let effective =
        resolve_shadow_download_profile(managed.clone(), &target, 8, &snapshot).unwrap();
    let config = CarrackRangeConfig::try_from(&effective).unwrap().0;
    assert_eq!(config.retry_backoff_base, Duration::from_secs(4));
    assert_eq!(config.retry_backoff_max, Duration::from_secs(45));
    let mut expected = managed.profile.clone();
    expected.retry_backoff_base_ms = 4000;
    expected.retry_backoff_max_ms = 45_000;
    assert_eq!(effective.profile, expected);
    assert!(resolve_shadow_download_profile(managed.clone(), &target, 9, &snapshot).is_err());
    snapshot.active = ShadowTunables::DedicatedSink(SinkTier1Tunables {
        retry_backoff_base_ms: Some(1),
        ..Default::default()
    });
    snapshot.active_digest_hex = snapshot.active.canonical_json_and_digest().unwrap().1;
    assert!(resolve_shadow_download_profile(managed, &target, 8, &snapshot).is_err());
}

#[test]
fn v1_conversion_rejects_memory_envelope_overflow() {
    let mut resolved = resolve_download_profile(
        TransferCaseClass::R2DirectDownloadMixed,
        None,
        "default",
        None,
    )
    .unwrap();
    // Exactly at the v1 64 MiB bound before adding a single byte per worker.
    assert_eq!(
        CarrackRangeConfig::try_from(&resolved)
            .unwrap()
            .0
            .memory_envelope_bytes()
            .unwrap(),
        64 * MIB
    );
    resolved.profile.write_buffer_bytes += 1;
    assert!(matches!(
        CarrackRangeConfig::try_from(&resolved),
        Err(ConfigError::Memory)
    ));
}
