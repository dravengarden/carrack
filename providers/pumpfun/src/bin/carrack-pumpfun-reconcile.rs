//! Audit one Pump.fun commitment triple and acquire bounded finality evidence.

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use pumpfun_provider::artifact::{
    private_new_file, publish_no_replace, sha256_file, temporary_sibling, validate_input_file,
    validate_new_paths,
};
use pumpfun_provider::generation::{CaptureGenerationPlan, read_capture_generation_plan};
use pumpfun_provider::reconciliation::{
    FINALITY_EVIDENCE_SCHEMA, FinalityEvidence, FinalityObservation, FinalityRequest,
    SourceAuditReport, audit_capture_segment, finalize_source_quality,
    observations_from_rpc_responses,
};
use reqwest::Client;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

const MAX_CONTROL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const RPC_BATCH_SIZE: usize = 256;

#[derive(Debug, Parser)]
#[command(about = "Reconcile one finite Pump.fun commitment capture triple")]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Verify v2 decoded artifacts and emit an exact finality request for delivery gaps.
    Audit {
        /// Existing provider capture-generation plan.
        #[arg(long)]
        generation_plan: PathBuf,
        /// Exact segment identifier selected from the plan.
        #[arg(long)]
        segment_id: String,
        /// Seconds excluded from the beginning of the processed receive window.
        #[arg(long, default_value_t = 300)]
        start_trim_seconds: u64,
        /// Seconds excluded from the end of the processed receive window.
        #[arg(long, default_value_t = 120)]
        end_trim_seconds: u64,
        /// New offline audit JSON path.
        #[arg(long)]
        audit: PathBuf,
        /// New finality-request JSON path.
        #[arg(long)]
        finality_request: PathBuf,
    },
    /// Acquire only requested statuses from one credential-free Solana HTTPS RPC.
    AcquireFinality {
        /// Existing offline source audit.
        #[arg(long)]
        audit: PathBuf,
        /// Existing finality request bound to the audit.
        #[arg(long)]
        finality_request: PathBuf,
        /// Credential-free HTTPS Solana JSON-RPC endpoint.
        #[arg(long, default_value = "https://api.mainnet-beta.solana.com")]
        endpoint: String,
        /// Maximum attempts for each bounded RPC batch.
        #[arg(long, default_value_t = 5)]
        maximum_attempts: u8,
        /// New finality-evidence JSON path.
        #[arg(long)]
        output: PathBuf,
    },
    /// Reverify the evidence chain and emit the bounded source decision.
    Finalize {
        /// Existing offline source audit.
        #[arg(long)]
        audit: PathBuf,
        /// Existing finality request.
        #[arg(long)]
        finality_request: PathBuf,
        /// Existing acquired finality evidence.
        #[arg(long)]
        finality_evidence: PathBuf,
        /// New source-quality receipt path.
        #[arg(long)]
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Arguments::parse().command {
        Command::Audit {
            generation_plan,
            segment_id,
            start_trim_seconds,
            end_trim_seconds,
            audit,
            finality_request,
        } => run_audit(
            &generation_plan,
            &segment_id,
            start_trim_seconds,
            end_trim_seconds,
            &audit,
            &finality_request,
        ),
        Command::AcquireFinality {
            audit,
            finality_request,
            endpoint,
            maximum_attempts,
            output,
        } => {
            install_tls_provider()?;
            run_acquire_finality(
                &audit,
                &finality_request,
                &endpoint,
                maximum_attempts,
                &output,
            )
            .await
        }
        Command::Finalize {
            audit,
            finality_request,
            finality_evidence,
            output,
        } => run_finalize(&audit, &finality_request, &finality_evidence, &output),
    }
}

fn run_audit(
    generation_plan_path: &Path,
    segment_id: &str,
    start_trim_seconds: u64,
    end_trim_seconds: u64,
    audit_path: &Path,
    finality_request_path: &Path,
) -> Result<()> {
    validate_input_file(generation_plan_path)?;
    validate_new_paths(&[audit_path, finality_request_path])?;
    let plan: CaptureGenerationPlan = read_capture_generation_plan(generation_plan_path)?;
    let plan_sha256 = sha256_file(generation_plan_path)?;
    let (audit, request) = audit_capture_segment(
        &plan,
        &plan_sha256,
        segment_id,
        start_trim_seconds,
        end_trim_seconds,
    )?;
    let audit_bytes = pretty_json(&audit)?;
    let derived_audit_sha256 = format!("{:x}", Sha256::digest(&audit_bytes));
    if derived_audit_sha256 != request.source_audit_sha256 {
        bail!("generated finality request does not bind the exact audit bytes");
    }
    write_new_bytes(audit_path, &audit_bytes)?;
    write_new_json(finality_request_path, &request)?;
    println!("{}", serde_json::to_string_pretty(&audit)?);
    Ok(())
}

async fn run_acquire_finality(
    audit_path: &Path,
    request_path: &Path,
    endpoint: &str,
    maximum_attempts: u8,
    output: &Path,
) -> Result<()> {
    validate_input_file(audit_path)?;
    validate_input_file(request_path)?;
    validate_new_paths(&[output])?;
    if !(1..=10).contains(&maximum_attempts) {
        bail!("maximum attempts must be between 1 and 10");
    }
    validate_public_rpc_endpoint(endpoint)?;
    let audit: SourceAuditReport = read_bounded_json(audit_path)?;
    let request: FinalityRequest = read_bounded_json(request_path)?;
    audit.validate()?;
    request.validate()?;
    let audit_sha256 = sha256_file(audit_path)?;
    let request_sha256 = sha256_file(request_path)?;
    if !request.offline_reconcilable
        || request.source_audit_sha256 != audit_sha256
        || request.segment_id != audit.segment_id
    {
        bail!("offline source audit is not eligible for finality acquisition");
    }
    let evidence = acquire_finality(
        &audit_sha256,
        &request_sha256,
        &request,
        endpoint,
        maximum_attempts,
    )
    .await?;
    evidence.validate(&request, &audit_sha256, &request_sha256)?;
    write_new_json(output, &evidence)?;
    println!("{}", output.display());
    Ok(())
}

fn run_finalize(
    audit_path: &Path,
    request_path: &Path,
    evidence_path: &Path,
    output: &Path,
) -> Result<()> {
    for path in [audit_path, request_path, evidence_path] {
        validate_input_file(path)?;
    }
    validate_new_paths(&[output])?;
    let audit: SourceAuditReport = read_bounded_json(audit_path)?;
    let request: FinalityRequest = read_bounded_json(request_path)?;
    let evidence: FinalityEvidence = read_bounded_json(evidence_path)?;
    let receipt = finalize_source_quality(
        &audit,
        &sha256_file(audit_path)?,
        &request,
        &sha256_file(request_path)?,
        &evidence,
        &sha256_file(evidence_path)?,
    )?;
    write_new_json(output, &receipt)?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

async fn acquire_finality(
    audit_sha256: &str,
    request_sha256: &str,
    request: &FinalityRequest,
    endpoint: &str,
    maximum_attempts: u8,
) -> Result<FinalityEvidence> {
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent("carrack-pumpfun-finality/1")
        .build()
        .context("build Solana finality client")?;
    let started_at_ns = unix_time_ns()?;
    let mut response_sha256 = Vec::new();
    let mut raw_response_bodies = Vec::new();
    for (batch_index, entries) in request.entries.chunks(RPC_BATCH_SIZE).enumerate() {
        let request_id = u64::try_from(batch_index + 1).expect("batch index fits u64");
        let signatures = entries
            .iter()
            .map(|entry| entry.signature.as_str())
            .collect::<Vec<_>>();
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "getSignatureStatuses",
            "params": [signatures, {"searchTransactionHistory": true}]
        }))?;
        let response = post_with_retries(&client, endpoint, &body, maximum_attempts).await?;
        let response_text =
            String::from_utf8(response).context("Solana finality response is not UTF-8 JSON")?;
        response_sha256.push(format!("{:x}", Sha256::digest(response_text.as_bytes())));
        raw_response_bodies.push(response_text);
    }
    let observations = observations_from_rpc_responses(request, &raw_response_bodies)?;
    let all_finalized = observations.iter().all(observation_is_finalized);
    let finished_at_ns = unix_time_ns()?.max(started_at_ns.saturating_add(1));
    Ok(FinalityEvidence {
        schema: FINALITY_EVIDENCE_SCHEMA.to_owned(),
        segment_id: request.segment_id.clone(),
        source_audit_sha256: audit_sha256.to_owned(),
        finality_request_sha256: request_sha256.to_owned(),
        endpoint: endpoint.to_owned(),
        started_at_ns,
        finished_at_ns,
        request_count: u64::try_from(response_sha256.len()).expect("batch count fits u64"),
        response_sha256,
        raw_response_bodies,
        observations,
        all_finalized,
    })
}

async fn post_with_retries(
    client: &Client,
    endpoint: &str,
    body: &[u8],
    maximum_attempts: u8,
) -> Result<Vec<u8>> {
    let mut last_failure = String::new();
    for attempt in 1..=maximum_attempts {
        match client
            .post(endpoint)
            .header("content-type", "application/json")
            .body(body.to_vec())
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {
                if response
                    .content_length()
                    .is_some_and(|length| length > MAX_RPC_RESPONSE_BYTES as u64)
                {
                    bail!("Solana finality response exceeds the byte ceiling");
                }
                let bytes = response.bytes().await.context("read Solana response")?;
                if bytes.len() > MAX_RPC_RESPONSE_BYTES {
                    bail!("Solana finality response exceeds the byte ceiling");
                }
                return Ok(bytes.to_vec());
            }
            Ok(response)
                if response.status().as_u16() == 429 || response.status().is_server_error() =>
            {
                last_failure = format!("HTTP {}", response.status());
            }
            Ok(response) => bail!("Solana finality RPC returned HTTP {}", response.status()),
            Err(error) => last_failure = error.to_string(),
        }
        if attempt < maximum_attempts {
            tokio::time::sleep(Duration::from_millis(u64::from(attempt) * 250)).await;
        }
    }
    bail!("Solana finality RPC exhausted bounded retries: {last_failure}")
}

fn observation_is_finalized(observation: &FinalityObservation) -> bool {
    observation.observed_slot == Some(observation.expected_slot)
        && observation.confirmation_status.as_deref() == Some("finalized")
        && observation.transaction_error.is_null()
}

fn validate_public_rpc_endpoint(endpoint: &str) -> Result<()> {
    let parsed = Url::parse(endpoint).context("parse Solana HTTPS endpoint")?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        bail!("Solana endpoint must be a credential-free HTTPS origin");
    }
    Ok(())
}

fn install_tls_provider() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a TLS crypto provider was installed before startup"))
}

fn read_bounded_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let length = fs::metadata(path)
        .with_context(|| format!("inspect {}", path.display()))?
        .len();
    if length == 0 || length > MAX_CONTROL_BYTES {
        bail!("JSON control artifact has an invalid byte length");
    }
    serde_json::from_reader(File::open(path).with_context(|| format!("open {}", path.display()))?)
        .with_context(|| format!("decode {}", path.display()))
}

fn write_new_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_new_bytes(path, &pretty_json(value)?)
}

fn pretty_json(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_new_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = temporary_sibling(path)?;
    let mut file = private_new_file(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    publish_no_replace(&temporary, path)?;
    Ok(())
}

fn unix_time_ns() -> Result<u64> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes Unix epoch")?
        .as_nanos();
    u64::try_from(nanos).context("nanosecond timestamp exceeds u64")
}

#[cfg(test)]
mod tests {
    use super::validate_public_rpc_endpoint;

    #[test]
    fn public_endpoint_rejects_embedded_credential_coordinates() {
        validate_public_rpc_endpoint("https://api.mainnet-beta.solana.com").expect("public origin");
        assert!(validate_public_rpc_endpoint("http://example.com").is_err());
        assert!(validate_public_rpc_endpoint("https://user@example.com").is_err());
        assert!(validate_public_rpc_endpoint("https://example.com/key").is_err());
        assert!(validate_public_rpc_endpoint("https://example.com/?key=secret").is_err());
    }
}
