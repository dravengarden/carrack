//! Record exact Hyperliquid WebSocket application payloads without schema parsing.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use hyperliquid_provider::realtime::{
    HYPERLIQUID_SEGMENT_CONTRACT, MAX_REALTIME_SELECTION_MANIFEST_BYTES, MarketCatalog, RawRecord,
    RealtimeSelectionManifest, RecordKind, SegmentHeader, SegmentWriter, recover_segments,
    unix_time_ns,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::MissedTickBehavior;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

const INFO_URL: &str = "https://api.hyperliquid.xyz/info";
const WEBSOCKET_URL: &str = "wss://api.hyperliquid.xyz/ws";

#[derive(Debug, Parser)]
#[command(about = "Record schema-independent Hyperliquid WebSocket segments")]
struct Arguments {
    /// Zero-based recorder shard index.
    #[arg(long)]
    shard_index: u32,
    /// Total recorder shard count.
    #[arg(long, default_value_t = 2)]
    shard_count: u32,
    /// Directory containing current, sealed, and receipt files.
    #[arg(long)]
    output_directory: PathBuf,
    /// Immutable deployed recorder identity.
    #[arg(long)]
    recorder_identity: String,
    /// Canonical provider-owned finite subscription manifest.
    #[arg(long)]
    selection_manifest: Option<PathBuf>,
    /// Expected SHA-256 identity of the canonical selection manifest.
    #[arg(long)]
    selection_digest: Option<String>,
    /// Maximum uncompressed segment bytes.
    #[arg(long, default_value_t = 32 * 1024 * 1024)]
    segment_bytes: u64,
    /// Maximum segment age in seconds.
    #[arg(long, default_value_t = 300)]
    segment_seconds: u64,
    /// Stop cleanly before the output filesystem falls below this headroom.
    #[arg(long, default_value_t = 512 * 1024 * 1024)]
    minimum_free_bytes: u64,
    /// Maximum time allowed for one WebSocket connection attempt.
    #[arg(long, default_value_t = 20)]
    connect_timeout_seconds: u64,
    /// Reconnect when no text or binary application message arrives this long.
    #[arg(long, default_value_t = 120)]
    application_stale_seconds: u64,
    /// Optional finite process runtime. Production recording omits this.
    #[arg(long)]
    maximum_runtime_seconds: Option<u64>,
    /// Force exactly one test reconnect after this many connected seconds.
    #[arg(long)]
    forced_reconnect_after_seconds: Option<u64>,
    /// Optional new private recorder completion evidence file.
    #[arg(long)]
    run_evidence_output: Option<PathBuf>,
    /// Optional atomically refreshed durable-capture health evidence file.
    #[arg(long)]
    health_evidence_output: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct RecorderHealthEvidence<'a> {
    schema: &'static str,
    recorder_identity: &'a str,
    shard_index: u32,
    shard_count: u32,
    observed_at_ns: u64,
    uptime_seconds: u64,
    connection_up: bool,
    connection_attempts_total: u64,
    total_application_records: u64,
    total_application_payload_bytes: u64,
    segment_bytes: u64,
    last_application_message_age_milliseconds: u64,
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<()> {
    let arguments = Arguments::parse();
    if arguments.shard_count == 0 || arguments.shard_index >= arguments.shard_count {
        bail!("shard index must be less than a positive shard count");
    }
    if arguments.maximum_runtime_seconds == Some(0)
        || arguments.forced_reconnect_after_seconds == Some(0)
        || arguments
            .forced_reconnect_after_seconds
            .zip(arguments.maximum_runtime_seconds)
            .is_some_and(|(reconnect, runtime)| reconnect >= runtime)
    {
        bail!("finite runtime and forced reconnect bounds are invalid");
    }
    if !valid_disk_headroom(arguments.minimum_free_bytes, arguments.segment_bytes) {
        bail!("minimum free bytes must cover at least two maximum segments");
    }
    if !(1..=300).contains(&arguments.connect_timeout_seconds)
        || !(60..=3_600).contains(&arguments.application_stale_seconds)
    {
        bail!(
            "connection timeout must be 1-300 seconds and application stale time must be 60-3600 seconds"
        );
    }
    assert_output_directory_is_not_root(&arguments.output_directory)?;
    fs::create_dir_all(&arguments.output_directory)?;
    prepare_health_evidence(arguments.health_evidence_output.as_deref())?;
    let mut terminate = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
    for recovery in recover_segments(&arguments.output_directory, arguments.shard_index)? {
        emit_evidence(&json!({
            "event":"segment_recovery",
            "shard_index":arguments.shard_index,
            "recovery":recovery,
        }))?;
    }
    let initial_free_bytes = fs2::available_space(&arguments.output_directory)?;
    if disk_pressure(initial_free_bytes, arguments.minimum_free_bytes) {
        emit_evidence(&json!({
            "event":"recorder_stopped_disk_pressure",
            "phase":"startup",
            "available_bytes":initial_free_bytes,
            "minimum_free_bytes":arguments.minimum_free_bytes,
            "shard_index":arguments.shard_index,
        }))?;
        return Ok(());
    }
    let catalog = tokio::select! {
        result = fetch_catalog() => result?,
        _ = terminate.recv() => {
            emit_evidence(&json!({
                "event":"terminated_cleanly",
                "reason":"sigterm",
                "phase":"catalog",
                "shard_index":arguments.shard_index,
            }))?;
            write_run_evidence(&arguments, 0, 0, 0, false, "sigterm")?;
            return Ok(());
        }
    };
    let selection = load_selection(&arguments)?;
    let markets = selection.as_ref().map_or_else(
        || catalog.shard(arguments.shard_index, arguments.shard_count),
        |manifest| {
            manifest
                .subscriptions
                .iter()
                .map(|subscription| subscription.market.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect()
        },
    );
    if markets
        .iter()
        .any(|market| catalog.markets.binary_search(market).is_err())
    {
        bail!("selection manifest contains a market outside the observed catalog");
    }
    let subscription_count = selection
        .as_ref()
        .map_or(markets.len() * 2, |manifest| manifest.subscriptions.len());
    if subscription_count > 1_000 {
        bail!("shard requires {subscription_count} subscriptions; the per-IP limit is 1000");
    }
    emit_evidence(&json!({
        "event": "catalog_loaded",
        "catalog_digest": catalog.digest,
        "catalog_markets": catalog.markets.len(),
        "shard_index": arguments.shard_index,
        "shard_markets": markets.len(),
        "subscriptions": subscription_count,
    }))?;

    let process_started = Instant::now();
    let runtime_deadline = checked_deadline(process_started, arguments.maximum_runtime_seconds)?;
    let mut forced_reconnect_completed = false;
    let mut segment = open_segment(&arguments, &catalog, &markets)?;
    let mut reconnect_delay = Duration::from_secs(1);
    let mut total_records = 0_u64;
    let mut total_payload_bytes = 0_u64;
    let mut total_application_records = 0_u64;
    let mut total_application_payload_bytes = 0_u64;
    let mut connection_attempts = 0_u64;
    let mut last_rotate_duration = Duration::ZERO;
    let mut maximum_rotate_duration = Duration::ZERO;

    loop {
        connection_attempts = connection_attempts.saturating_add(1);
        let connection_id = Uuid::new_v4();
        append_control(
            &mut segment,
            process_started,
            connection_id,
            &json!({"event":"connecting","url":WEBSOCKET_URL}),
        )?;
        let connection = tokio::select! {
            result = tokio::time::timeout(
                Duration::from_secs(arguments.connect_timeout_seconds),
                connect_async(WEBSOCKET_URL),
            ) => result,
            _ = terminate.recv() => {
                finish_recorder(
                    &arguments, &catalog, &markets, &mut segment, process_started,
                    connection_id, total_records, total_payload_bytes, connection_attempts,
                    forced_reconnect_completed, "sigterm",
                )?;
                return Ok(());
            }
            () = wait_until(runtime_deadline) => {
                finish_recorder(
                    &arguments, &catalog, &markets, &mut segment, process_started,
                    connection_id, total_records, total_payload_bytes, connection_attempts,
                    forced_reconnect_completed, "maximum_runtime",
                )?;
                return Ok(());
            }
        };
        match connection {
            Ok(Ok((socket, response))) => {
                let connected_at = Instant::now();
                reconnect_delay = Duration::from_secs(1);
                append_control(
                    &mut segment,
                    process_started,
                    connection_id,
                    &json!({
                        "event":"connected",
                        "http_status":response.status().as_u16(),
                    }),
                )?;
                let (mut sink, mut source) = socket.split();
                let subscription_result: Result<()> = tokio::select! {
                    result = tokio::time::timeout(Duration::from_mins(1), async {
                        if let Some(manifest) = &selection {
                            for subscription in &manifest.subscriptions {
                                let feed = subscription.feed.wire_name();
                                let request = json!({
                                    "method":"subscribe",
                                    "subscription":{"type":feed,"coin":subscription.market},
                                });
                                sink.send(Message::Text(serde_json::to_string(&request)?))
                                    .await
                                    .with_context(|| {
                                        format!("subscribe to {feed}:{}", subscription.market)
                                    })?;
                            }
                        } else {
                            for market in &markets {
                                for feed in ["trades", "l2Book"] {
                                    let request = json!({
                                        "method":"subscribe",
                                        "subscription":{"type":feed,"coin":market},
                                    });
                                    sink.send(Message::Text(serde_json::to_string(&request)?))
                                        .await
                                        .with_context(|| format!("subscribe to {feed}:{market}"))?;
                                }
                            }
                        }
                        Ok(())
                    }) => match result {
                        Ok(result) => result,
                        Err(error) => Err(error).context("subscription send timed out"),
                    },
                    _ = terminate.recv() => {
                        finish_recorder(
                            &arguments, &catalog, &markets, &mut segment, process_started,
                            connection_id, total_records, total_payload_bytes, connection_attempts,
                            forced_reconnect_completed, "sigterm",
                        )?;
                        return Ok(());
                    }
                    () = wait_until(runtime_deadline) => {
                        finish_recorder(
                            &arguments, &catalog, &markets, &mut segment, process_started,
                            connection_id, total_records, total_payload_bytes, connection_attempts,
                            forced_reconnect_completed, "maximum_runtime",
                        )?;
                        return Ok(());
                    }
                };
                if let Err(error) = subscription_result {
                    append_control(
                        &mut segment,
                        process_started,
                        connection_id,
                        &json!({
                            "event":"disconnected",
                            "phase":"subscriptions",
                            "reason":error.to_string(),
                        }),
                    )?;
                } else {
                    append_control(
                        &mut segment,
                        process_started,
                        connection_id,
                        &json!({
                            "event":"subscriptions_sent",
                            "markets":markets.len(),
                            "subscriptions":subscription_count,
                        }),
                    )?;

                    let mut ping = tokio::time::interval(Duration::from_secs(50));
                    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
                    ping.tick().await;
                    let mut metrics = tokio::time::interval(Duration::from_secs(10));
                    metrics.set_missed_tick_behavior(MissedTickBehavior::Delay);
                    metrics.tick().await;
                    let mut last_application_message_at = Instant::now();
                    let forced_reconnect_deadline = if forced_reconnect_completed {
                        None
                    } else {
                        checked_deadline(connected_at, arguments.forced_reconnect_after_seconds)?
                    };

                    loop {
                        tokio::select! {
                            incoming = source.next() => {
                                let Some(incoming) = incoming else {
                                    append_control(
                                        &mut segment,
                                        process_started,
                                        connection_id,
                                        &json!({"event":"disconnected","reason":"stream_ended"}),
                                    )?;
                                    break;
                                };
                                match incoming {
                                    Ok(message) => {
                                        let (kind, payload) = message_payload(message);
                                        if let Some((kind, payload)) = kind.zip(payload) {
                                            let application =
                                                matches!(kind, RecordKind::Text | RecordKind::Binary);
                                            if application {
                                                last_application_message_at = Instant::now();
                                                total_application_records =
                                                    total_application_records.saturating_add(1);
                                                total_application_payload_bytes =
                                                    total_application_payload_bytes.saturating_add(
                                                        u64::try_from(payload.len())
                                                            .expect("usize fits u64")
                                                    );
                                            }
                                            total_records = total_records.saturating_add(1);
                                            total_payload_bytes = total_payload_bytes.saturating_add(
                                                u64::try_from(payload.len()).expect("usize fits u64")
                                            );
                                            segment.append(&RawRecord {
                                                kind,
                                                wall_time_ns: unix_time_ns()?,
                                                monotonic_ns: monotonic_ns(process_started),
                                                connection_id,
                                                payload,
                                            })?;
                                        }
                                    }
                                    Err(error) => {
                                        append_control(
                                            &mut segment,
                                            process_started,
                                            connection_id,
                                            &json!({"event":"disconnected","reason":error.to_string()}),
                                        )?;
                                        break;
                                    }
                                }
                                if segment.should_seal() {
                                    last_rotate_duration = rotate_segment(
                                        &arguments, &catalog, &markets, &mut segment,
                                    )?;
                                    maximum_rotate_duration =
                                        maximum_rotate_duration.max(last_rotate_duration);
                                }
                            }
                            _ = ping.tick() => {
                                let payload = serde_json::to_string(&json!({"method":"ping"}))?;
                                match tokio::time::timeout(
                                    Duration::from_secs(arguments.connect_timeout_seconds),
                                    sink.send(Message::Text(payload)),
                                ).await {
                                    Ok(Ok(())) => {}
                                    Ok(Err(error)) => {
                                        append_control(
                                            &mut segment,
                                            process_started,
                                            connection_id,
                                            &json!({"event":"disconnected","reason":error.to_string()}),
                                        )?;
                                        break;
                                    }
                                    Err(_) => {
                                        append_control(
                                            &mut segment,
                                            process_started,
                                            connection_id,
                                            &json!({
                                                "event":"disconnected",
                                                "reason":"ping_send_timeout",
                                                "timeout_seconds":arguments.connect_timeout_seconds,
                                            }),
                                        )?;
                                        break;
                                    }
                                }
                            }
                            scheduled = metrics.tick() => {
                                let event_loop_lag = scheduled.elapsed();
                                let available_bytes = fs2::available_space(&arguments.output_directory)?;
                                if disk_pressure(available_bytes, arguments.minimum_free_bytes) {
                                    append_control(
                                        &mut segment,
                                        process_started,
                                        connection_id,
                                        &json!({
                                            "event":"disk_pressure",
                                            "available_bytes":available_bytes,
                                            "minimum_free_bytes":arguments.minimum_free_bytes,
                                        }),
                                    )?;
                                    let duration = rotate_segment(
                                        &arguments, &catalog, &markets, &mut segment,
                                    )?;
                                    segment.discard_empty()?;
                                    emit_evidence(&json!({
                                        "event":"recorder_stopped_disk_pressure",
                                        "phase":"running",
                                        "available_bytes":available_bytes,
                                        "minimum_free_bytes":arguments.minimum_free_bytes,
                                        "rotate_milliseconds":duration.as_millis(),
                                        "shard_index":arguments.shard_index,
                                    }))?;
                                    write_run_evidence(
                                        &arguments, total_records, total_payload_bytes,
                                        connection_attempts, forced_reconnect_completed,
                                        "disk_pressure",
                                    )?;
                                    return Ok(());
                                }
                                let application_age = last_application_message_at.elapsed();
                                if application_age
                                    >= Duration::from_secs(arguments.application_stale_seconds)
                                {
                                    append_control(
                                        &mut segment,
                                        process_started,
                                        connection_id,
                                        &json!({
                                            "event":"disconnected",
                                            "reason":"application_stream_stale",
                                            "last_application_message_age_milliseconds":
                                                application_age.as_millis(),
                                        }),
                                    )?;
                                    emit_evidence(&json!({
                                        "event":"application_stream_stale",
                                        "shard_index":arguments.shard_index,
                                        "last_application_message_age_milliseconds":
                                            application_age.as_millis(),
                                    }))?;
                                    break;
                                }
                                if segment.should_seal() {
                                    last_rotate_duration = rotate_segment(
                                        &arguments, &catalog, &markets, &mut segment,
                                    )?;
                                    maximum_rotate_duration =
                                        maximum_rotate_duration.max(last_rotate_duration);
                                }
                                segment.sync_data()?;
                                if let Some(path) = &arguments.health_evidence_output {
                                    let health = RecorderHealthEvidence {
                                        schema: "carrack-hyperliquid-recorder-health/v1",
                                        recorder_identity: &arguments.recorder_identity,
                                        shard_index: arguments.shard_index,
                                        shard_count: arguments.shard_count,
                                        observed_at_ns: unix_time_ns()?,
                                        uptime_seconds: process_started.elapsed().as_secs(),
                                        connection_up: true,
                                        connection_attempts_total: connection_attempts,
                                        total_application_records,
                                        total_application_payload_bytes,
                                        segment_bytes: segment.bytes(),
                                        last_application_message_age_milliseconds:
                                            duration_millis(application_age),
                                    };
                                    if let Err(error) = persist_health_evidence(path, &health) {
                                        emit_evidence(&json!({
                                            "event":"health_evidence_write_failed",
                                            "shard_index":arguments.shard_index,
                                            "reason":error.to_string(),
                                        }))?;
                                    }
                                }
                                emit_evidence(&json!({
                                    "event":"recorder_metrics",
                                    "shard_index":arguments.shard_index,
                                    "total_records":total_records,
                                    "total_payload_bytes":total_payload_bytes,
                                    "total_application_records":total_application_records,
                                    "total_application_payload_bytes":
                                        total_application_payload_bytes,
                                    "segment_records":segment.records(),
                                    "segment_bytes":segment.bytes(),
                                    "uptime_seconds":process_started.elapsed().as_secs(),
                                    "connection_up":true,
                                    "connection_attempts_total":connection_attempts,
                                    "reconnects_total":connection_attempts.saturating_sub(1),
                                    "last_message_age_milliseconds":application_age.as_millis(),
                                    "last_application_message_age_milliseconds":
                                        application_age.as_millis(),
                                    "event_loop_lag_milliseconds":event_loop_lag.as_millis(),
                                    "last_rotate_milliseconds":last_rotate_duration.as_millis(),
                                    "maximum_rotate_milliseconds":maximum_rotate_duration.as_millis(),
                                    "filesystem_available_bytes":available_bytes,
                                    "minimum_free_bytes":arguments.minimum_free_bytes,
                                }))?;
                            }
                            _ = terminate.recv() => {
                                finish_recorder(
                                    &arguments, &catalog, &markets, &mut segment,
                                    process_started, connection_id, total_records,
                                    total_payload_bytes, connection_attempts,
                                    forced_reconnect_completed, "sigterm",
                                )?;
                                return Ok(());
                            }
                            () = wait_until(runtime_deadline) => {
                                finish_recorder(
                                    &arguments, &catalog, &markets, &mut segment,
                                    process_started, connection_id, total_records,
                                    total_payload_bytes, connection_attempts,
                                    forced_reconnect_completed, "maximum_runtime",
                                )?;
                                return Ok(());
                            }
                            () = wait_until(forced_reconnect_deadline) => {
                                forced_reconnect_completed = true;
                                append_control(
                                    &mut segment,
                                    process_started,
                                    connection_id,
                                    &json!({"event":"forced_reconnect","reason":"test_campaign"}),
                                )?;
                                break;
                            }
                        }
                    }
                }
            }
            Ok(Err(error)) => {
                append_control(
                    &mut segment,
                    process_started,
                    connection_id,
                    &json!({"event":"connect_failed","reason":error.to_string()}),
                )?;
            }
            Err(_) => {
                append_control(
                    &mut segment,
                    process_started,
                    connection_id,
                    &json!({
                        "event":"connect_failed",
                        "reason":"connect_timeout",
                        "timeout_seconds":arguments.connect_timeout_seconds,
                    }),
                )?;
            }
        }
        if segment.should_seal() {
            last_rotate_duration = rotate_segment(&arguments, &catalog, &markets, &mut segment)?;
            maximum_rotate_duration = maximum_rotate_duration.max(last_rotate_duration);
        }
        tokio::select! {
            () = tokio::time::sleep(reconnect_delay) => {}
            _ = terminate.recv() => {
                finish_recorder(
                    &arguments, &catalog, &markets, &mut segment, process_started,
                    connection_id, total_records, total_payload_bytes, connection_attempts,
                    forced_reconnect_completed, "sigterm",
                )?;
                return Ok(());
            }
            () = wait_until(runtime_deadline) => {
                finish_recorder(
                    &arguments, &catalog, &markets, &mut segment, process_started,
                    connection_id, total_records, total_payload_bytes, connection_attempts,
                    forced_reconnect_completed, "maximum_runtime",
                )?;
                return Ok(());
            }
        }
        reconnect_delay = (reconnect_delay * 2).min(Duration::from_mins(1));
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "terminal evidence binds the exact recorder counters to the sealed segment"
)]
fn finish_recorder(
    arguments: &Arguments,
    catalog: &MarketCatalog,
    markets: &[String],
    segment: &mut SegmentWriter,
    process_started: Instant,
    connection_id: Uuid,
    total_records: u64,
    total_payload_bytes: u64,
    connection_attempts: u64,
    forced_reconnect_completed: bool,
    reason: &str,
) -> Result<()> {
    append_control(
        segment,
        process_started,
        connection_id,
        &json!({"event":"terminating","reason":reason}),
    )?;
    let duration = rotate_segment(arguments, catalog, markets, segment)?;
    segment.discard_empty()?;
    emit_evidence(&json!({
        "event":"terminated_cleanly",
        "reason":reason,
        "forced_reconnect_completed":forced_reconnect_completed,
        "rotate_milliseconds":duration.as_millis(),
    }))?;
    write_run_evidence(
        arguments,
        total_records,
        total_payload_bytes,
        connection_attempts,
        forced_reconnect_completed,
        reason,
    )
}

async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await,
        None => std::future::pending().await,
    }
}

fn checked_deadline(started: Instant, seconds: Option<u64>) -> Result<Option<Instant>> {
    seconds
        .map(|seconds| {
            started
                .checked_add(Duration::from_secs(seconds))
                .context("deadline exceeds the platform monotonic clock range")
        })
        .transpose()
}

fn write_run_evidence(
    arguments: &Arguments,
    total_records: u64,
    total_payload_bytes: u64,
    connection_attempts: u64,
    forced_reconnect_completed: bool,
    reason: &str,
) -> Result<()> {
    let Some(path) = &arguments.run_evidence_output else {
        return Ok(());
    };
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create run evidence {}", path.display()))?;
    serde_json::to_writer(
        &mut output,
        &json!({
            "schema":"carrack-hyperliquid-recorder-run-evidence/v1",
            "total_records":total_records,
            "total_payload_bytes":total_payload_bytes,
            "connection_attempts":connection_attempts,
            "forced_reconnect_completed":forced_reconnect_completed,
            "termination_reason":reason,
        }),
    )?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    drop(output);
    let parent = path.parent().context("run evidence path has no parent")?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn load_selection(arguments: &Arguments) -> Result<Option<RealtimeSelectionManifest>> {
    let (Some(path), Some(expected_digest)) = (
        arguments.selection_manifest.as_ref(),
        arguments.selection_digest.as_deref(),
    ) else {
        if arguments.selection_manifest.is_some() || arguments.selection_digest.is_some() {
            bail!("selection manifest and digest must be provided together");
        }
        return Ok(None);
    };
    let bytes = std::fs::read(path)
        .with_context(|| format!("read selection manifest {}", path.display()))?;
    if bytes.len() > MAX_REALTIME_SELECTION_MANIFEST_BYTES {
        bail!("selection manifest exceeds the provider byte limit");
    }
    let manifest: RealtimeSelectionManifest =
        serde_json::from_slice(&bytes).context("decode selection manifest")?;
    if !manifest.valid() || manifest.digest() != expected_digest {
        bail!("selection manifest is noncanonical or has the wrong digest");
    }
    Ok(Some(manifest))
}

async fn fetch_catalog() -> Result<MarketCatalog> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let all_perp: Value = client
        .post(INFO_URL)
        .json(&json!({"type":"allPerpMetas"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let spot: Value = client
        .post(INFO_URL)
        .json(&json!({"type":"spotMeta"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let mut markets = Vec::new();
    for metadata in all_perp
        .as_array()
        .context("allPerpMetas response is not an array")?
    {
        append_universe_names(metadata, &mut markets)?;
    }
    append_universe_names(&spot, &mut markets)?;
    Ok(MarketCatalog::new(markets))
}

fn append_universe_names(metadata: &Value, markets: &mut Vec<String>) -> Result<()> {
    let universe = metadata
        .get("universe")
        .and_then(Value::as_array)
        .context("metadata has no universe array")?;
    for market in universe {
        markets.push(
            market
                .get("name")
                .and_then(Value::as_str)
                .context("market has no name")?
                .to_owned(),
        );
    }
    Ok(())
}

fn open_segment(
    arguments: &Arguments,
    catalog: &MarketCatalog,
    markets: &[String],
) -> Result<SegmentWriter> {
    let opened_at_ns = unix_time_ns()?;
    let header = SegmentHeader {
        schema: HYPERLIQUID_SEGMENT_CONTRACT.segment_schema.to_owned(),
        recorder_identity: arguments.recorder_identity.clone(),
        shard_index: arguments.shard_index,
        shard_count: arguments.shard_count,
        selection_digest: catalog.digest.clone(),
        members: markets.to_vec(),
        opened_at_ns,
    };
    SegmentWriter::open(
        &arguments.output_directory,
        HYPERLIQUID_SEGMENT_CONTRACT,
        header,
        arguments.segment_bytes,
        Duration::from_secs(arguments.segment_seconds),
    )
    .context("open segment")
}

fn rotate_segment(
    arguments: &Arguments,
    catalog: &MarketCatalog,
    markets: &[String],
    segment: &mut SegmentWriter,
) -> Result<Duration> {
    let started = Instant::now();
    let replacement = open_segment(arguments, catalog, markets)?;
    let previous = std::mem::replace(segment, replacement);
    let receipt = previous.seal()?;
    emit_evidence(&receipt)?;
    let duration = started.elapsed();
    emit_evidence(&json!({
        "event":"segment_sealed",
        "shard_index":arguments.shard_index,
        "segment":receipt.segment,
        "bytes":receipt.bytes,
        "records":receipt.records,
        "rotate_milliseconds":duration.as_millis(),
    }))?;
    Ok(duration)
}

fn emit_evidence(value: &impl Serialize) -> Result<()> {
    let encoded = serde_json::to_string(value)?;
    // Journald or a supervising pipe may itself be unavailable under disk
    // pressure. Recorder correctness comes from the segment and sidecar
    // receipt, so diagnostics must never panic or terminate capture.
    let _ = writeln!(io::stdout().lock(), "{encoded}");
    Ok(())
}

fn valid_disk_headroom(minimum_free_bytes: u64, segment_bytes: u64) -> bool {
    segment_bytes > 0
        && segment_bytes
            .checked_mul(2)
            .is_some_and(|required| minimum_free_bytes >= required)
}

fn disk_pressure(available_bytes: u64, minimum_free_bytes: u64) -> bool {
    available_bytes < minimum_free_bytes
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn health_next_path(path: &Path) -> PathBuf {
    let mut next = path.as_os_str().to_os_string();
    next.push(".next");
    PathBuf::from(next)
}

fn prepare_health_evidence(path: Option<&Path>) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("health evidence path has no parent directory")?;
    if path.file_name().is_none() || !parent.is_dir() {
        bail!("health evidence parent must be an existing directory");
    }
    for stale in [path.to_path_buf(), health_next_path(path)] {
        match fs::remove_file(&stale) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("remove stale health evidence {}", stale.display()));
            }
        }
    }
    Ok(())
}

fn persist_health_evidence(path: &Path, evidence: &RecorderHealthEvidence<'_>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("health evidence path has no parent directory")?;
    let next = health_next_path(path);
    let result = (|| -> Result<()> {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&next)
            .with_context(|| format!("create health evidence {}", next.display()))?;
        serde_json::to_writer(&mut output, evidence)?;
        output.write_all(b"\n")?;
        output.sync_all()?;
        drop(output);
        fs::rename(&next, path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&next);
    }
    result
}

fn append_control(
    segment: &mut SegmentWriter,
    process_started: Instant,
    connection_id: Uuid,
    payload: &Value,
) -> Result<()> {
    segment.append(&RawRecord {
        kind: RecordKind::Control,
        wall_time_ns: unix_time_ns()?,
        monotonic_ns: monotonic_ns(process_started),
        connection_id,
        payload: serde_json::to_vec(&payload)?,
    })?;
    Ok(())
}

fn monotonic_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn message_payload(message: Message) -> (Option<RecordKind>, Option<Vec<u8>>) {
    match message {
        Message::Text(payload) => (Some(RecordKind::Text), Some(payload.into_bytes())),
        Message::Binary(payload) => (Some(RecordKind::Binary), Some(payload)),
        Message::Ping(payload) => (Some(RecordKind::Ping), Some(payload)),
        Message::Pong(payload) => (Some(RecordKind::Pong), Some(payload)),
        Message::Close(frame) => (
            Some(RecordKind::Close),
            Some(frame.map_or_else(Vec::new, |value| {
                format!("{} {}", value.code, value.reason).into_bytes()
            })),
        ),
        Message::Frame(_) => (None, None),
    }
}

fn assert_output_directory_is_not_root(path: &Path) -> Result<()> {
    if path.parent().is_none() {
        bail!("output directory must not be a filesystem root");
    }
    Ok(())
}
#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(test)]
mod tests {
    use super::{
        RecorderHealthEvidence, assert_output_directory_is_not_root, disk_pressure,
        health_next_path, persist_health_evidence, prepare_health_evidence, valid_disk_headroom,
    };
    use std::{fs, path::Path};

    #[test]
    fn requires_space_for_two_complete_segments() {
        assert!(valid_disk_headroom(64, 32));
        assert!(!valid_disk_headroom(63, 32));
        assert!(!valid_disk_headroom(u64::MAX, u64::MAX));
        assert!(!valid_disk_headroom(1, 0));
    }

    #[test]
    fn stops_before_headroom_is_consumed() {
        assert!(disk_pressure(511, 512));
        assert!(!disk_pressure(512, 512));
        assert!(!disk_pressure(513, 512));
    }

    #[test]
    fn rejects_a_filesystem_root_as_the_output_directory() {
        assert!(assert_output_directory_is_not_root(Path::new("/")).is_err());
        assert!(assert_output_directory_is_not_root(Path::new("/var/lib/carrack")).is_ok());
    }

    #[test]
    fn health_evidence_is_atomic_and_stale_state_is_removed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("health.json");
        let evidence = RecorderHealthEvidence {
            schema: "carrack-hyperliquid-recorder-health/v1",
            recorder_identity: "recorder-0@1:shard-0",
            shard_index: 0,
            shard_count: 2,
            observed_at_ns: 1,
            uptime_seconds: 10,
            connection_up: true,
            connection_attempts_total: 1,
            total_application_records: 2,
            total_application_payload_bytes: 3,
            segment_bytes: 5,
            last_application_message_age_milliseconds: 6,
        };
        persist_health_evidence(&path, &evidence).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap()["total_application_records"],
            2
        );
        assert!(!health_next_path(&path).exists());

        fs::write(health_next_path(&path), b"partial").unwrap();
        prepare_health_evidence(Some(&path)).unwrap();
        assert!(!path.exists());
        assert!(!health_next_path(&path).exists());
    }
}
