use super::*;
use carrack_backup_pack::recovery_v2::RecoveryObjectPlanEntry;

#[test]
fn final_object_etag_is_bare_but_part_xml_requires_s3_quotes() {
    let bare = format!("{}-4", "a".repeat(32));
    let quoted = format!("\"{bare}\"");
    assert_eq!(normalize_staging_etag(&quoted).unwrap(), bare);
    assert_eq!(normalize_staging_etag(&bare).unwrap(), bare);
    assert!(check_etag(&quoted).is_ok());
    assert!(check_etag(&bare).is_err());
    for malformed in [
        format!("\"{bare}"),
        format!("{bare}\""),
        format!(" \"{bare}\""),
        format!("\"\"{bare}\"\""),
    ] {
        assert!(normalize_staging_etag(&malformed).is_err());
    }
}

fn live_gate() -> (
    watch::Sender<LiveLease>,
    watch::Sender<TimedHealth>,
    UploadGate,
) {
    let (lease_tx, lease_rx) = watch::channel(LiveLease {
        expiry_ms: 600_000,
        hard_stop: Instant::now() + Duration::from_mins(1),
        valid: true,
    });
    let (health_tx, health_rx) =
        watch::channel(TimedHealth::new(Disposition::Clear, Instant::now()));
    (
        lease_tx,
        health_tx,
        UploadGate {
            lease: lease_rx,
            health: health_rx,
        },
    )
}

#[tokio::test]
async fn payload_checks_pause_and_expiry_at_each_chunk_boundary() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("body");
    fs::write(&path, vec![0_u8; usize::try_from(CHUNK_BYTES * 2)?])?;
    let file = Arc::new(File::open(path)?);
    let (_lease, health, gate) = live_gate();
    let limiter = Arc::new(RateLimit::new(16 * MIB));
    let chunks = range_chunks(file, 0, CHUNK_BYTES * 2, limiter, gate.clone());
    futures_util::pin_mut!(chunks);
    assert_eq!(chunks.next().await.unwrap()?.len() as u64, CHUNK_BYTES);
    health.send_replace(TimedHealth::new(Disposition::Pause, Instant::now()));
    assert!(chunks.next().await.unwrap().is_err());
    assert!(gate.require_clear().unwrap_err().is::<V1Pause>());
    health.send_replace(TimedHealth {
        disposition: Disposition::Clear,
        fresh_until: Instant::now(),
    });
    assert!(gate.require_clear().unwrap_err().is::<V1Pause>());
    Ok(())
}

#[derive(Clone, Copy)]
enum MockHealthReply {
    DelayedRegression,
    Failed,
    Silent,
}

// A live loopback payload request is cancelled by the same observer and
// guarded_send used for R2, not by the test manually stopping its body.
async fn cancelled_payload(reply: MockHealthReply) -> Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let root = tempfile::tempdir()?;
    let payload_path = root.path().join("payload");
    fs::write(&payload_path, vec![7_u8; usize::try_from(2 * MIB)?])?;
    let payload_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let payload_url = format!("http://{}/object", payload_listener.local_addr()?);
    let (first_body_tx, first_body_rx) = tokio::sync::oneshot::channel();
    let payload_server = tokio::spawn(async move {
        let (mut socket, _) = payload_listener.accept().await.unwrap();
        let mut data = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "payload ended before first body bytes");
            data.extend_from_slice(&buf[..n]);
            if data
                .windows(4)
                .position(|p| p == b"\r\n\r\n")
                .is_some_and(|i| data.len() > i + 4)
            {
                break;
            }
        }
        first_body_tx.send(()).unwrap();
        // Deliberately never respond while the request is in flight.
        while socket.read(&mut buf).await.unwrap_or(0) > 0 {}
    });
    let health_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let health_url: Url = format!("http://{}/", health_listener.local_addr()?).parse()?;
    let health_server = tokio::spawn(async move {
        let (mut socket, _) = health_listener.accept().await.unwrap();
        let mut request = [0_u8; 8192];
        let _ = socket.read(&mut request).await.unwrap();
        match reply {
            MockHealthReply::DelayedRegression => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let body = json!({
                    "server_now_ms":1,"reconcile_telemetry_age_ms":0,
                    "v1_automation_failures_2h":1,"oldest_queued_v1_task_age_ms":0,
                    "v1_deadline_at_risk_count":0
                })
                .to_string();
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            }
            MockHealthReply::Failed => {
                socket.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
            MockHealthReply::Silent => tokio::time::sleep(Duration::from_secs(10)).await,
        }
    });
    let (_lease, health, gate) = live_gate();
    let client = HealthClient::local_http_test(health_url, root.path())?;
    // The local fixture's limiter means the request would remain active
    // beyond five seconds absent a gate abort. No production R2 endpoint.
    let body = range_body(
        Arc::new(File::open(payload_path)?),
        0,
        2 * MIB,
        Arc::new(RateLimit::new(64 * 1024)),
        gate.clone(),
    );
    let request = http_client()
        .build()?
        .put(payload_url)
        .header(header::CONTENT_LENGTH, (2 * MIB).to_string())
        .body(body);
    let active = tokio::spawn(async move { guarded_send(&gate, request).await });
    tokio::time::timeout(Duration::from_secs(2), first_body_rx).await??;
    let started = Instant::now();
    let observer = tokio::spawn(observe_health(
        client,
        health,
        Arc::new(AtomicBool::new(false)),
    ));
    let failure = tokio::time::timeout(Duration::from_secs(5), active)
        .await??
        .unwrap_err();
    assert!(started.elapsed() < HEALTH_FRESHNESS);
    match reply {
        MockHealthReply::DelayedRegression => assert!(failure.is::<V1Regression>()),
        MockHealthReply::Failed | MockHealthReply::Silent => assert!(failure.is::<V1Pause>()),
    }
    observer.abort();
    health_server.abort();
    tokio::time::timeout(Duration::from_secs(2), payload_server).await??;
    Ok(())
}

#[tokio::test]
async fn slow_regression_and_failed_health_requests_cancel_actual_payloads_within_five_seconds()
-> Result<()> {
    cancelled_payload(MockHealthReply::DelayedRegression).await?;
    cancelled_payload(MockHealthReply::Failed).await?;
    cancelled_payload(MockHealthReply::Silent).await?;
    Ok(())
}

#[test]
fn regression_after_upload_cannot_report_success() -> Result<()> {
    let receipt = StageReceipt {
        ordinal: "D0".to_owned(),
        attempt_id: "stage-d0".to_owned(),
        bucket: "carrack-v2-staging-example".to_owned(),
        key: "v2/datasets/canary-v2-google-001/ingest/hawk/1/attempts/stage-d0/pack.carrpk"
            .to_owned(),
        etag: "a".repeat(32),
        pack_bytes: 1024,
        pack_sha256: "b".repeat(64),
        frame_manifest_digest_hex: "c".repeat(64),
        r2_class_a_ops_attempted: 1,
    };
    let (report, success, digest) =
        stage_result_report(std::slice::from_ref(&receipt), true, false)?;
    assert!(success);
    assert_eq!(digest.as_deref(), Some(canonical_sha256(&report)?.as_str()));
    assert_eq!(report["receipts"][0]["etag"], receipt.etag);
    let (failed, success, digest) = stage_result_report(&[receipt], true, true)?;
    assert!(!success);
    assert!(digest.is_none());
    assert_eq!(failed["v1_regression"], true);
    Ok(())
}

fn leased_entries(count: usize) -> Result<(LeaseEnvelope, PreparedGeneration)> {
    let object_plan: Vec<_> = (0..count)
        .map(|index| {
            ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
                ordinal: format!("R{index}"),
                plaintext_bytes: 1024,
                plaintext_sha256_hex: "a".repeat(64),
                wire_version: 4,
                frozen_manifest_sha256_hex: "b".repeat(64),
                frame_manifest_digest_hex: "c".repeat(64),
            })
        })
        .collect();
    let plan_bindings = object_plan
        .iter()
        .map(|entry| {
            Ok(PlanBinding {
                ordinal: entry.ordinal().to_owned(),
                plan_binding_digest_hex: entry.plan_binding_digest_hex()?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let spec = StageSpec {
        dataset_id: "canary-v2-google-001".to_owned(),
        generation_seq: 1,
        ordinals: object_plan
            .iter()
            .map(|entry| entry.ordinal().to_owned())
            .collect(),
        plan_bindings,
    };
    let digest = canonical_sha256(&spec)?;
    let lease = LeaseEnvelope {
        task_id: "task-1".to_owned(),
        attempt: 1,
        lease_token: "synthetic".to_owned(),
        lease_expires_at_ms: 600_000,
        server_now_ms: 1,
        frozen_plan_digest_hex: digest.clone(),
        task: LeasedTask {
            task_kind: "v2.stage".to_owned(),
            dataset: spec.dataset_id.clone(),
            deadline_ms: 900_000,
            spec: SpecEnvelope {
                spec_kind: "v2.stage".to_owned(),
                spec_schema: 1,
                spec,
                spec_sha256_hex: digest,
            },
        },
    };
    let generation = PreparedGeneration {
        schema: "test".to_owned(),
        dataset_id: "canary-v2-google-001".to_owned(),
        generation_seq: 1,
        dataset_policy_digest_hex: String::new(),
        signed_checkpoint_b64: String::new(),
        ed25519_verify_public_key_b64: String::new(),
        object_plan,
        frozen_plan_digest_hex: String::new(),
        stored_bytes: 1024,
    };
    Ok((lease, generation))
}

#[test]
fn refuses_multi_object_lease_before_any_payload_attempt() -> Result<()> {
    let (one, generation) = leased_entries(1)?;
    assert_eq!(validate_lease(&one, &generation, "task-1")?.len(), 1);
    let (two, generation) = leased_entries(2)?;
    assert!(validate_lease(&two, &generation, "task-1").is_err());
    Ok(())
}

#[test]
fn r2_error_details_keep_only_s3_code_and_sanitized_message() {
    let body = b"<?xml version=\"1.0\"?><Error><Code>InvalidRequest</Code><Message>Unsupported header x-amz-checksum-sha256 for https://acct.r2.cloudflarestorage.com/b/k?X-Amz-Signature=abc</Message></Error>";
    let summary = s3_error_summary(body).unwrap();
    assert!(summary.starts_with("InvalidRequest: Unsupported header"));
    assert!(!summary.contains("https://"));
    assert!(!summary.contains("X-Amz-Signature"));
    assert!(!summary.contains("abc"));
    assert!(s3_error_summary(b"<Error><Code>bad code!</Code></Error>").is_none());
    assert!(s3_error_summary(b"not xml").is_none());
    let text = sanitize_diagnostic(
        "Authorization: Bearer secret-token\nGET /p?uploadId=1&X-Amz-Credential=x ok\nplain line",
        4096,
    );
    assert!(!text.contains("secret-token"));
    assert!(!text.contains("uploadId=1"));
    assert!(text.ends_with("plain line"));
    assert!(sanitize_diagnostic(&"é".repeat(100), 9).len() <= 9);
}

#[test]
fn only_local_pauses_are_resumable() {
    assert!(is_pause(&anyhow::Error::new(V1Pause)));
    assert!(is_pause(&anyhow::Error::new(PausedBeforeDispatch)));
    assert!(is_pause(&anyhow::Error::new(V1Pause).context("wave")));
    assert!(!is_pause(&anyhow::Error::new(V1Regression)));
    assert!(!is_pause(&anyhow::anyhow!(
        "R2 operation returned HTTP 400"
    )));
    assert!(presign_pause(anyhow::Error::new(V1Pause)).is::<PausedBeforeDispatch>());
    assert!(!presign_pause(anyhow::anyhow!("rejected")).is::<PausedBeforeDispatch>());
    assert!(
        pause_io(anyhow::Error::new(V1Pause))
            .get_ref()
            .unwrap()
            .is::<V1Pause>()
    );
}

fn finished(number: usize) -> CompletedPart {
    CompletedPart {
        part_number: u16::try_from(number).unwrap(),
        etag: format!("\"{}\"", "a".repeat(32)),
    }
}

#[tokio::test]
async fn multipart_pause_resumes_the_same_session_from_the_first_incomplete_part() -> Result<()> {
    use std::cell::RefCell;
    let waves = RefCell::new(Vec::new());
    let pauses = RefCell::new(Vec::new());
    let waits = RefCell::new(0);
    let paused_once = RefCell::new(false);
    let completed = resume_parts(
        7,
        3,
        async || {
            *waits.borrow_mut() += 1;
            Ok(())
        },
        async |range: std::ops::Range<usize>, done: &mut Vec<CompletedPart>| {
            waves.borrow_mut().push(range.clone());
            for index in range {
                // Part 5 is interrupted by a V1 pause exactly once.
                if index == 4 && !*paused_once.borrow() {
                    *paused_once.borrow_mut() = true;
                    return Err(anyhow::Error::new(V1Pause));
                }
                done.push(finished(index + 1));
            }
            Ok(())
        },
        |done| {
            pauses.borrow_mut().push(done);
            Ok(())
        },
    )
    .await?;
    assert_eq!(
        completed.iter().map(|p| p.part_number).collect::<Vec<_>>(),
        (1..=7).collect::<Vec<_>>()
    );
    assert_eq!(waves.into_inner(), [0..3, 3..6, 4..7]);
    assert_eq!(pauses.into_inner(), [4]);
    assert_eq!(waits.into_inner(), 3);
    Ok(())
}

#[tokio::test]
async fn multipart_non_pause_failure_and_exhausted_pause_budget_end_the_attempt() {
    let failure = resume_parts(
        4,
        2,
        async || Ok(()),
        async |_range: std::ops::Range<usize>, _done: &mut Vec<CompletedPart>| {
            Err(anyhow::anyhow!(
                "R2 operation returned HTTP 400 (InvalidRequest: x)"
            ))
        },
        |_| panic!("not a pause"),
    )
    .await
    .unwrap_err();
    assert!(failure.to_string().contains("InvalidRequest"));
    let mut budget = 0;
    let exhausted = resume_parts(
        4,
        2,
        async || Ok(()),
        async |_range: std::ops::Range<usize>, _done: &mut Vec<CompletedPart>| {
            Err(anyhow::Error::new(V1Pause))
        },
        |_| {
            budget += 1;
            ensure!(budget <= 2, "budget exhausted");
            Ok(())
        },
    )
    .await
    .unwrap_err();
    assert!(exhausted.to_string().contains("budget exhausted"));
    // A health wait that fails (regression/lease loss) is never resumed.
    let regression = resume_parts(
        4,
        2,
        async || Err(anyhow::Error::new(V1Regression)),
        async |_range: std::ops::Range<usize>, _done: &mut Vec<CompletedPart>| Ok(()),
        |_| Ok(()),
    )
    .await
    .unwrap_err();
    assert!(regression.is::<V1Regression>());
}

async fn renewal_server(
    replies: Vec<&'static str>,
    expiry: u64,
) -> Result<(Url, tokio::task::JoinHandle<usize>)> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url: Url = format!("http://{}/", listener.local_addr()?).parse()?;
    let server = tokio::spawn(async move {
        let mut served = 0;
        for reply in replies {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut block = [0; 16 * 1024];
            let _ = socket.read(&mut block).await;
            let body = json!({"task_id":"test-stage","server_now_ms":now_ms().unwrap(),"lease_expires_at_ms":expiry}).to_string();
            let response = if reply == "200" {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                format!("HTTP/1.1 {reply} Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            };
            socket.write_all(response.as_bytes()).await.unwrap();
            served += 1;
        }
        served
    });
    Ok((url, server))
}

fn renewal_loop(
    url: Url,
    root: &Path,
    lease_tx: watch::Sender<LiveLease>,
    cancelled: Arc<AtomicBool>,
) -> Result<RenewalLoop> {
    let key = carrack_agent::ExecutorPrivateKey::load_or_generate(&root.join("executor.pem"))?;
    Ok(RenewalLoop {
        control: SignedControl {
            client: http_client().build()?,
            signer: SignedHttpClient::new(url, key.signer("hawk".to_owned(), 1)?)?,
        },
        path: "/api/v1/executors/hawk/tasks/test-stage".to_owned(),
        task_id: "test-stage".to_owned(),
        token: Zeroizing::new("synthetic-lease".to_owned()),
        deadline: now_ms()? + 1_800_000,
        state: lease_tx,
        cancelled,
        interval: Duration::from_millis(50),
        retry_delay: Duration::from_millis(50),
    })
}

#[tokio::test]
async fn renewal_retries_transient_failures_but_stops_on_definitive_rejection() -> Result<()> {
    let root = tempfile::tempdir()?;
    let expiry = now_ms()? + LEASE_DURATION_MS + 1000;
    // A transient 503 is retried on the still-valid lease.
    let (url, server) = renewal_server(vec!["503", "200"], expiry).await?;
    let (lease_tx, mut lease_rx) = watch::channel(LiveLease {
        expiry_ms: now_ms()? + LEASE_DURATION_MS,
        hard_stop: Instant::now() + Duration::from_secs(30),
        valid: true,
    });
    let cancelled = Arc::new(AtomicBool::new(false));
    let renewal = tokio::spawn(renewal_loop(url, root.path(), lease_tx, cancelled.clone())?.run());
    tokio::time::timeout(Duration::from_secs(5), lease_rx.changed()).await??;
    assert_eq!(lease_rx.borrow().expiry_ms, expiry);
    assert!(lease_rx.borrow().valid);
    assert!(!cancelled.load(Ordering::Acquire));
    assert_eq!(server.await?, 2);
    renewal.abort();
    // A definitive 409 lease rejection ends the lease immediately.
    let (url, server) = renewal_server(vec!["409"], expiry).await?;
    let (lease_tx, mut lease_rx) = watch::channel(LiveLease {
        expiry_ms: now_ms()? + LEASE_DURATION_MS,
        hard_stop: Instant::now() + Duration::from_secs(30),
        valid: true,
    });
    let cancelled = Arc::new(AtomicBool::new(false));
    let renewal = tokio::spawn(renewal_loop(url, root.path(), lease_tx, cancelled.clone())?.run());
    tokio::time::timeout(Duration::from_secs(5), lease_rx.changed()).await??;
    assert!(!lease_rx.borrow().valid);
    tokio::time::timeout(Duration::from_secs(5), renewal).await??;
    assert!(cancelled.load(Ordering::Acquire));
    assert_eq!(server.await?, 1);
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one exact M1 stage grant, lease, result and negative binding fixture"
)]
fn shadow_canonical_slug_and_exact_stage_result_wire_fail_closed() -> Result<()> {
    use crate::v2_generation::shadow::{PlanAuthority, ReservationRef};
    use shadow::{LeaseBinding, StageBinding, StageGrant, StageResult, TaskLease};
    let root = tempfile::tempdir()?;
    let now = now_ms()?;
    let options = StageTransportOptions {
        prepared_plan: root.path().into(),
        data_bundle: root.path().into(),
        state_dir: root.path().into(),
        gate: GateOptions {
            control_url: "https://control.invalid".parse()?,
            executor_id: "hawk".into(),
            executor_generation: 3,
            max_read_bps: 150 * MIB,
            nvme0_root: root.path().into(),
            fast0_root: root.path().into(),
        },
        r2_host: format!("{}.r2.cloudflarestorage.com", "a".repeat(32)),
        r2_address: "1.1.1.1".parse()?,
        interface: "synthetic-nic".into(),
        source_ip: "192.168.1.20".parse()?,
        uplink_p25_bps: 8 * MIB,
        r2_goodput_p25_bps: Some(8 * MIB),
        max_upload_bps: 4 * MIB,
    };
    let entry = ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
        ordinal: "R0".into(),
        plaintext_sha256_hex: "b".repeat(64),
        plaintext_bytes: MIB,
        wire_version: 4,
        frozen_manifest_sha256_hex: "c".repeat(64),
        frame_manifest_digest_hex: "d".repeat(64),
    });
    let reservation = ReservationRef {
        enrollment_id: "enrolled".into(),
        reservation_id: "reserve-1".into(),
        generation_seq: 2,
    };
    let archive = "Archive:NonSlug";
    let authority = PlanAuthority {
        reservation: reservation.clone(),
        archive_id: archive.into(),
        activation_seq: 1,
        policy_digest_hex: "e".repeat(64),
        source_pin_sha256_hex: "f".repeat(64),
        reserved_checkpoint_sha256: "a".repeat(64),
        frozen_plan_digest_hex: "a".repeat(64),
        ed25519_verify_public_key_b64: "synthetic".into(),
    };
    let binding = StageBinding {
        reservation,
        archive_id: archive.into(),
        ordinal: "R0".into(),
        attempt_set_revision: 1,
        attempt_id: "stage-1".into(),
        plan_binding_digest_hex: entry.plan_binding_digest_hex()?,
    };
    binding.validate(&authority, &entry)?;
    let lease = TaskLease::new(
        LeaseBinding {
            task_id: "task-stage".into(),
            task_attempt: 1,
            executor_id: "hawk".into(),
            executor_generation: 3,
            deadline_ms: now + 1_000_000,
            lease_expires_at_ms: now + LEASE_DURATION_MS,
            server_now_ms: now,
        },
        Instant::now(),
    )?;
    let key = shadow::stage_key(archive, "hawk", 3, "stage-1", entry.plaintext_sha256_hex())?;
    let slug = canonical_physical_root_slug(archive)?;
    assert_ne!(slug, archive);
    assert_eq!(
        key,
        format!(
            "v2/datasets/{slug}/ingest/hawk/3/attempts/stage-1/{}.carrpk",
            entry.plaintext_sha256_hex()
        )
    );
    let grant = StageGrant {
        grant_id: "grant-1".into(),
        grant_revision: 1,
        grant_binding_sha256_hex: "a".repeat(64),
        task_id: "task-stage".into(),
        task_attempt: 1,
        executor_id: "hawk".into(),
        executor_generation: 3,
        binding: binding.clone(),
        bucket: crate::v2_operator::STAGING.into(),
        key: key.clone(),
        incarnation_id: "inc-1".into(),
        pack_bytes: entry.plaintext_bytes(),
        pack_sha256: entry.plaintext_sha256_hex().into(),
        frame_manifest_digest_hex: entry.frame_manifest_digest_hex().into(),
        geometry: shadow::geometry(&options, entry.plaintext_bytes())?,
        issued_at_ms: now - 1,
        expires_at_ms: now + 120_000,
    };
    assert!(
        grant
            .validate(&binding, &entry, &lease, &options, now)
            .is_ok()
    );
    for skew in [1, crate::v2_operator::MAX_CLOCK_SKEW_MS] {
        let mut skewed = grant.clone();
        skewed.issued_at_ms = now + skew;
        assert!(
            skewed
                .validate(&binding, &entry, &lease, &options, now)
                .is_ok()
        );
    }
    let mut skewed = grant.clone();
    skewed.issued_at_ms = now + crate::v2_operator::MAX_CLOCK_SKEW_MS + 1;
    assert!(
        skewed
            .validate(&binding, &entry, &lease, &options, now)
            .is_err()
    );
    let mut stale = binding.clone();
    stale.attempt_set_revision = 2;
    assert!(stale.validate(&authority, &entry).is_err());
    let mut changed = grant.clone();
    changed.key = key.replace(&slug, archive);
    assert!(
        changed
            .validate(&binding, &entry, &lease, &options, now)
            .is_err()
    );
    changed = grant.clone();
    changed.key = key.replace("/ingest/", "/packs/");
    assert!(
        changed
            .validate(&binding, &entry, &lease, &options, now)
            .is_err()
    );
    changed = grant.clone();
    changed.task_attempt += 1;
    assert!(
        changed
            .validate(&binding, &entry, &lease, &options, now)
            .is_err()
    );
    assert!(
        grant
            .validate(&binding, &entry, &lease, &options, grant.expires_at_ms)
            .is_err()
    );
    assert!(
        grant
            .receipt(&"b".repeat(32), grant.geometry.max_class_a_ops + 1)
            .is_err()
    );
    let receipt = grant.receipt(&format!("\"{}\"", "b".repeat(32)), 1)?;
    let mut result = StageResult {
        schema: shadow::SCHEMA.into(),
        task_id: "task-stage".into(),
        task_attempt: 1,
        binding: binding.clone(),
        receipt,
        v1_regression: false,
    };
    let (report, digest) = result.report()?;
    assert_eq!(report["schema"], "carrack-v2-shadow-stage-result/v1");
    assert_eq!(
        report["binding"]["reservation"]["reservation_id"],
        "reserve-1"
    );
    assert_eq!(report["receipt"]["key"], key);
    assert_eq!(report["receipt"]["etag"], "b".repeat(32));
    assert_eq!(
        digest,
        hex::encode(Sha256::digest(serde_json::to_vec(&report)?))
    );
    assert_eq!(
        serde_json::from_value::<StageResult>(report.clone())?,
        result
    );
    assert!(report.get("lease_token").is_none() && report.get("url").is_none());
    result.v1_regression = true;
    assert!(result.report().is_err());
    lease.fence();
    assert!(
        lease
            .renew(
                &LeaseBinding {
                    task_id: "task-stage".into(),
                    task_attempt: 1,
                    executor_id: "hawk".into(),
                    executor_generation: 3,
                    deadline_ms: now + 1_000_000,
                    lease_expires_at_ms: now + LEASE_DURATION_MS,
                    server_now_ms: now
                },
                Instant::now()
            )
            .is_err()
    );
    Ok(())
}
