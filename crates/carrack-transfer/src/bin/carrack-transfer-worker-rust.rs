//! Non-deployed Rust compatibility candidate for one finite transfer job.

use anyhow::{Context as _, Result};
use carrack_transfer::job::{TransferJob, load_transfer_job, load_transfer_job_for_manifest};
use carrack_transfer::resume::{ResumeConfig, ResumeLimits, verify_resume};
use carrack_transfer::s3::Credentials;
use carrack_transfer::worker::run_finite_job;
use chrono::Utc;
use clap::Parser;
use serde_json::json;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Execute one immutable finite source-to-R2 transfer job")]
struct Arguments {
    /// Print the worker's static evidence capabilities and exit.
    #[arg(
        long,
        conflicts_with_all = ["job", "job_manifest", "validate_job_only", "verify_resume_only"]
    )]
    describe_capabilities: bool,
    /// Validate a controller-staged job without credentials or network clients.
    #[arg(long, conflicts_with = "verify_resume_only")]
    validate_job_only: bool,
    /// Validate the fixed remote resume state without network clients.
    #[arg(long, conflicts_with = "validate_job_only")]
    verify_resume_only: bool,
    /// Strict finite job JSON compiled by the control plane.
    #[arg(long)]
    job: Option<PathBuf>,
    /// Controller-local exact manifest used only with `--validate-job-only`.
    #[arg(long = "job-manifest")]
    job_manifest: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "schema": "carrack-transfer-error/v1",
                "error": format!("{error:#}"),
            }))
            .unwrap_or_else(|_| {
                "{\"schema\":\"carrack-transfer-error/v1\",\"error\":\"encode failure\"}".to_owned()
            })
        );
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let arguments = Arguments::parse();
    if arguments.describe_capabilities {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "schema": "carrack-transfer-worker-capabilities/v1",
                "evidence": ["worker-events-v1"],
            }))?
        );
        return Ok(());
    }
    let job_path = arguments
        .job
        .context("--job is required unless --describe-capabilities is used")?;
    if arguments.validate_job_only {
        let manifest = arguments
            .job_manifest
            .context("--validate-job-only requires --job-manifest")?;
        let job = load_transfer_job_for_manifest(&job_path, &manifest, Utc::now())
            .context("validate finite job before credentials")?;
        println!("{}", serde_json::to_string(&job.validation())?);
        return Ok(());
    }
    if arguments.job_manifest.is_some() {
        anyhow::bail!("--job-manifest is valid only with --validate-job-only");
    }
    let job = load_transfer_job(&job_path, Utc::now())
        .context("validate finite job before credentials")?;
    if arguments.verify_resume_only {
        println!(
            "{}",
            serde_json::to_string(&verify_resume(&resume_config(&job))?)?
        );
        return Ok(());
    }
    let source_credentials =
        Credentials::from_source_env().context("load protected source credentials")?;
    let destination_credentials =
        Credentials::from_env().context("load protected destination credentials")?;
    let summary = run_finite_job(&job, &source_credentials, &destination_credentials).await?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn resume_config(job: &TransferJob) -> ResumeConfig {
    ResumeConfig {
        run_id: job.job_id.clone(),
        manifest_path: job.manifest_path.clone().into(),
        expected_manifest_sha256: Some(job.manifest_sha256.clone()),
        ledger_path: job.ledger_path.clone().into(),
        destination_bucket: job.destination_bucket.clone(),
        destination_prefix: job.destination_prefix.clone(),
        newest: 0,
        shard_index: 0,
        shard_count: 1,
        limits: ResumeLimits {
            maximum_source_bytes: job.maximum_source_bytes,
            maximum_destination_bytes: job.maximum_destination_bytes,
            maximum_objects: job.maximum_objects,
            maximum_object_bytes: job.maximum_object_bytes,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::resume_config;
    use carrack_transfer::job::TransferJob;
    use chrono::{TimeZone as _, Utc};

    #[test]
    fn job_resume_mode_preserves_every_finite_boundary() {
        let job = TransferJob {
            schema: "carrack-lightsail-transfer-job/v1".to_owned(),
            job_id: "compat-job".to_owned(),
            campaign_id: "compat-campaign".to_owned(),
            created_at: Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
            not_before: Utc.timestamp_opt(1_700_000_001, 0).unwrap(),
            deadline: Utc.timestamp_opt(1_800_000_000, 0).unwrap(),
            manifest_path: "/etc/carrack/jobs/compat-job/manifest.jsonl".to_owned(),
            manifest_sha256: "a".repeat(64),
            ledger_path: "/var/lib/carrack/jobs/compat-job/ledger.jsonl".to_owned(),
            work_directory: "/var/lib/carrack/jobs/compat-job/work".to_owned(),
            source_region: "ap-northeast-1".to_owned(),
            requester_pays: true,
            destination_endpoint: "https://example.invalid".to_owned(),
            destination_bucket: "raw".to_owned(),
            destination_prefix: "sources".to_owned(),
            checkpoint_key: "_control/compat-job/ledger.jsonl".to_owned(),
            checkpoint_every: 25,
            expected_objects: 3,
            expected_bytes: 24,
            maximum_source_bytes: 30,
            maximum_destination_bytes: 31,
            maximum_objects: 4,
            maximum_object_bytes: 12,
        };

        let config = resume_config(&job);
        assert_eq!(config.run_id, job.job_id);
        assert_eq!(config.manifest_path.to_string_lossy(), job.manifest_path);
        assert_eq!(
            config.expected_manifest_sha256.as_deref(),
            Some(job.manifest_sha256.as_str())
        );
        assert_eq!(config.ledger_path.to_string_lossy(), job.ledger_path);
        assert_eq!(config.destination_bucket, job.destination_bucket);
        assert_eq!(config.destination_prefix, job.destination_prefix);
        assert_eq!(config.newest, 0);
        assert_eq!(config.shard_index, 0);
        assert_eq!(config.shard_count, 1);
        assert_eq!(config.limits.maximum_source_bytes, job.maximum_source_bytes);
        assert_eq!(
            config.limits.maximum_destination_bytes,
            job.maximum_destination_bytes
        );
        assert_eq!(config.limits.maximum_objects, job.maximum_objects);
        assert_eq!(config.limits.maximum_object_bytes, job.maximum_object_bytes);
    }
}

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
