//! Disposable live canary against the real Aliyun Drive Open API.
//!
//! Uses the vault refresh credential through the `OpenList` online issuer,
//! resolves the provider drive identity, creates one disposable canary
//! folder, uploads a deterministic 25 MiB object via sequential multipart,
//! stats it, and performs a full readback with byte-level comparison.
//! Prints a bounded evidence report for capability freezing; never prints
//! token material.
//!
//! Environment: `ALIYUN_STATE`, `ALIYUN_KEY_FILE` (as in the probe example).

use carrack_cloud_drive::{
    AdapterCapabilities, CapabilitySupport, CloudDriveAdapter, ContentObjectKind, PartBody,
    PlannedPart, RemoteObject, UploadPlan, VerificationLevel,
};
use carrack_cloud_drive_aliyun::{
    ADAPTER_KIND, AliyunAccessTokenSource, AliyunAdapter, AliyunAdapterConfig, AliyunOAuthConfig,
    AliyunVaultTokenSource,
};
use carrack_cloud_drive_credentials::{CredentialIdentity, CredentialVault, VaultKey};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

const DEFAULT_PART_BYTES: u64 = 20 * 1024 * 1024;
const DEFAULT_OBJECT_BYTES: u64 = 25 * 1024 * 1024;
const READBACK_CHUNK: u64 = 4 * 1024 * 1024;
const FOLDER_PREFIX: &str = "CarrackCanary-";

/// Object size override for resource measurements; default 25 MiB.
fn object_bytes() -> u64 {
    std::env::var("CARRACK_CANARY_OBJECT_BYTES")
        .or_else(|_| std::env::var("CARACK_CANARY_OBJECT_BYTES"))
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0 && *value <= 1024 * 1024 * 1024)
        .unwrap_or(DEFAULT_OBJECT_BYTES)
}

/// Part-size override for direct-route throughput measurements.
fn part_bytes(object_bytes: u64) -> u64 {
    std::env::var("CARRACK_CANARY_PART_BYTES")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0 && *value <= object_bytes)
        .unwrap_or(DEFAULT_PART_BYTES.min(object_bytes))
}

/// Peak resident set size from the Linux procfs (measured, not estimated).
fn peak_rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmHWM:")
                    .and_then(|rest| rest.trim().strip_suffix(" kB"))
                    .and_then(|kilobytes| kilobytes.trim().parse::<u64>().ok())
                    .map(|kilobytes| kilobytes * 1024)
            })
        })
        .unwrap_or_default()
}

/// Await a step future and label its error with the canary stage name.
macro_rules! step {
    ($label:expr, $future:expr) => {
        $future
            .await
            .map_err(|error| format!("canary stage {}: {error:?}", $label))?
    };
}

fn canary_bytes(offset: u64, length: u64) -> Vec<u8> {
    let alphabet = b"0123456789abcdef";
    (0..length)
        .map(|index| {
            let slot = (offset + index) % alphabet.len() as u64;
            alphabet[usize::try_from(slot).expect("alphabet index fits a usize")]
        })
        .collect()
}

async fn api_call(
    client: &reqwest::Client,
    source: &dyn AliyunAccessTokenSource,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<(u16, serde_json::Value), String> {
    let token = source
        .access_token("aliyun-primary")
        .await
        .map_err(|class| format!("access token: {class:?}"))?;
    let mut request = client
        .post(
            Url::parse("https://openapi.alipan.com")
                .unwrap()
                .join(path)
                .unwrap(),
        )
        .bearer_auth(token.expose());
    if let Some(value) = body {
        request = request.json(value);
    }
    let response = request.send().await.map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    let value: serde_json::Value = response.json().await.map_err(|error| error.to_string())?;
    if !(200..300).contains(&status) {
        return Err(format!("API {path} returned HTTP {status}: {value}"));
    }
    source
        .access_token_accepted("aliyun-primary", &token)
        .await
        .map_err(|class| format!("provider proof: {class:?}"))?;
    Ok((status, value))
}

#[derive(Serialize)]
struct Evidence {
    schema: &'static str,
    ran_at_unix_ms: i64,
    drive_id: String,
    canary_folder_id: String,
    canary_folder_name: String,
    object_bytes: u64,
    part_bytes: u64,
    parts_uploaded: usize,
    remote_object_id: String,
    provider_version: String,
    stat_present: bool,
    full_readback_matched: bool,
    full_readback_chunks: usize,
    readback_skipped: bool,
    upload_duration_ms: u128,
    readback_duration_ms: u128,
    peak_rss_bytes: u64,
    capabilities: AdapterCapabilities,
}

/// Conservative pre-canary capabilities; exact range reads are the subject
/// of this canary and recorded as evidence.
fn canary_capabilities(generation: &str, part_bytes: u64) -> AdapterCapabilities {
    AdapterCapabilities {
        adapter_kind: ADAPTER_KIND.to_owned(),
        generation: generation.to_owned(),
        payload_transport_route: carrack_cloud_drive::PayloadTransportRoute::DirectNoAmbientProxy,
        maximum_object_bytes: 1024 * 1024 * 1024,
        minimum_non_final_part_bytes: 1,
        maximum_part_bytes: part_bytes,
        maximum_parts: 10_000,
        resumable_multipart: CapabilitySupport::Unsupported,
        authoritative_part_listing: CapabilitySupport::Unsupported,
        listed_part_sha256: CapabilitySupport::Unsupported,
        idempotent_part_upload: CapabilitySupport::Unsupported,
        idempotent_complete: CapabilitySupport::Unsupported,
        exact_range_reads: CapabilitySupport::Supported,
        maximum_exact_range_read_bytes: Some(READBACK_CHUNK),
    }
}

/// Upload plan for one deterministic object; the last part absorbs the
/// remainder.
fn canary_plan(now: i64, object_bytes: u64, part_bytes: u64, generation: &str) -> UploadPlan {
    let mut parts = Vec::new();
    let mut offset = 0u64;
    let mut number = 1u32;
    while offset < object_bytes {
        let length = (object_bytes - offset).min(part_bytes);
        parts.push(PlannedPart {
            number,
            offset,
            length,
        });
        offset += length;
        number += 1;
    }
    UploadPlan {
        schema: carrack_cloud_drive::UPLOAD_PLAN_SCHEMA.to_owned(),
        attempt_id: format!("canary-{now}"),
        destination_id: "aliyun-primary".to_owned(),
        destination_generation: generation.to_owned(),
        backup_set_id: "canary-set".to_owned(),
        content_object_id: "canary-object-1".to_owned(),
        object_kind: ContentObjectKind::Standalone,
        remote_key: "canary-object-1".to_owned(),
        source_version: "canary-v1".to_owned(),
        bytes: object_bytes,
        sha256: hex::encode(Sha256::digest(canary_bytes(0, object_bytes))),
        part_bytes,
        parts,
        verification: VerificationLevel::FullReadback,
    }
}

/// Full readback in 4 MiB chunks, comparing bytes to the deterministic
/// source; the chunk grid intentionally crosses the 20 MiB part boundary.
async fn canary_readback(
    adapter: &AliyunAdapter,
    object: &RemoteObject,
    object_bytes: u64,
) -> Result<(bool, usize, u128), String> {
    let started = Instant::now();
    let mut matched = true;
    let mut chunks = 0usize;
    let mut offset = 0u64;
    while offset < object_bytes {
        let length = (object_bytes - offset).min(READBACK_CHUNK);
        let range = step!("read_range", adapter.read_range(object, offset, length));
        let expected = canary_bytes(offset, length);
        if range.body != expected || range.total_object_bytes != object_bytes {
            matched = false;
        }
        chunks += 1;
        offset += length;
    }
    Ok((matched, chunks, started.elapsed().as_millis()))
}

/// Resolve the resource drive and create one disposable canary folder.
async fn canary_bootstrap(
    client: &reqwest::Client,
    source: &dyn AliyunAccessTokenSource,
) -> Result<(String, String, String, i64), String> {
    let (_status, drive_info) =
        api_call(client, source, "/adrive/v1.0/user/getDriveInfo", None).await?;
    let drive_id = drive_info
        .get("resource_drive_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("response omitted resource_drive_id")?
        .to_owned();
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_millis(),
    )
    .expect("epoch millis fit an i64");
    let folder_name = format!("{FOLDER_PREFIX}{now}");
    let (_status, created) = api_call(
        client,
        source,
        "/adrive/v1.0/openFile/create",
        Some(&serde_json::json!({
            "drive_id": drive_id,
            "parent_file_id": "root",
            "name": folder_name,
            "type": "folder",
            "check_name_mode": "refuse"
        })),
    )
    .await?;
    let folder_id = created
        .get("file_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("create-folder response omitted file_id")?
        .to_owned();
    Ok((drive_id, folder_id, folder_name, now))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = PathBuf::from(std::env::var("ALIYUN_STATE")?);
    let key_file = PathBuf::from(std::env::var("ALIYUN_KEY_FILE")?);
    let identity = CredentialIdentity::new(ADAPTER_KIND, "aliyun-primary", "canary-v1")?;
    let vault = Arc::new(CredentialVault::new(
        &state,
        VaultKey::read_systemd_credential(&key_file)?,
        identity,
    )?);
    let source = AliyunVaultTokenSource::new(
        vault,
        AliyunOAuthConfig::production("openlist-canary").with_openlist(),
    )?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_mins(1))
        .build()?;

    // 1-2. resolve the provider drive identity and create a disposable
    // canary folder under the drive root.
    let (drive_id, folder_id, folder_name, now) = canary_bootstrap(&client, &source).await?;

    // 3. conservative pre-canary capabilities; exact range reads are the
    //    subject of this canary and recorded as evidence.
    let object_bytes = object_bytes();
    let part_bytes = part_bytes(object_bytes);
    let generation = if part_bytes == DEFAULT_PART_BYTES {
        "canary-v1".to_owned()
    } else {
        format!("canary-part-{part_bytes}-v1")
    };
    let capabilities = canary_capabilities(&generation, part_bytes);
    let config = AliyunAdapterConfig {
        destination_id: "aliyun-primary".to_owned(),
        drive_id: drive_id.clone(),
        root_folder_id: folder_id.clone(),
        capabilities: capabilities.clone(),
        // Live evidence: uploads are *.aliyundrive.net and downloads are
        // *.aliyundrive.cloud; both must be allowed for data-plane traffic.
        allowed_data_host_suffixes: vec![
            "aliyundrive.net".to_owned(),
            "aliyundrive.cloud".to_owned(),
        ],
        maximum_api_response_bytes: 8 * 1024 * 1024,
        maximum_range_read_bytes: 16 * 1024 * 1024,
        maximum_list_pages: 100,
        download_url_expiry_seconds: 60,
    };
    let source: Arc<dyn AliyunAccessTokenSource> = Arc::new(source);
    let adapter = AliyunAdapter::new(config, Arc::clone(&source))?;

    // 4-5. build the plan and run the sequential multipart upload.
    let plan = canary_plan(now, object_bytes, part_bytes, &generation);
    let upload_started = Instant::now();
    let prepared = step!("prepare", adapter.prepare(&plan));
    let session = match prepared {
        carrack_cloud_drive::PrepareOutcome::Session(session) => session,
        carrack_cloud_drive::PrepareOutcome::Existing(_) => {
            return Err("canary key already exists; refuse-on-conflict blocked adoption".into());
        }
    };
    let mut receipts = Vec::new();
    for part in &plan.parts {
        let body: PartBody = Box::pin(Cursor::new(canary_bytes(part.offset, part.length)));
        let receipt = step!(
            "upload_part",
            adapter.upload_part(&plan, &session, part, body)
        );
        receipts.push(receipt);
    }
    let object = step!("complete", adapter.complete(&plan, &session, &receipts));
    let upload_duration_ms = upload_started.elapsed().as_millis();

    // 6-7. exact-key stat, then full readback (skippable for upload-only
    // throughput measurements when the provider rate-limits readback API
    // calls; full readback is separately verified at 25 MiB).
    let stat_present = matches!(
        step!("stat_exact_key", adapter.stat_exact_key(&plan)),
        carrack_cloud_drive::RemoteStat::Present(_)
    );
    let readback_skipped = std::env::var("CARRACK_CANARY_SKIP_READBACK")
        .or_else(|_| std::env::var("CARACK_CANARY_SKIP_READBACK"))
        .is_ok_and(|v| v == "1");
    let (matched, chunks, readback_duration_ms) = if readback_skipped {
        (true, 0, 0)
    } else {
        canary_readback(&adapter, &object, object_bytes).await?
    };

    let evidence = Evidence {
        schema: "carrack-aliyun-canary-evidence/v1",
        ran_at_unix_ms: now,
        drive_id,
        canary_folder_id: folder_id.clone(),
        canary_folder_name: folder_name,
        object_bytes,
        part_bytes,
        parts_uploaded: receipts.len(),
        remote_object_id: object.native_id.clone(),
        provider_version: object.provider_version.clone(),
        stat_present,
        full_readback_matched: matched,
        full_readback_chunks: chunks,
        readback_skipped,
        upload_duration_ms,
        readback_duration_ms,
        peak_rss_bytes: peak_rss_bytes(),
        capabilities,
    };
    println!("{}", serde_json::to_string_pretty(&evidence)?);
    if !matched {
        return Err("full readback did not match the source bytes".into());
    }
    Ok(())
}
