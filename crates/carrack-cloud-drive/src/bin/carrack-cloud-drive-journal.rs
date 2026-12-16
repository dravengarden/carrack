//! Local inspection and initialization tool for the Hawk upload journal.

use anyhow::{Context as _, Result, anyhow};
use carrack_cloud_drive::{UploadJournal, UploadPlan, UploadSnapshot};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Parser)]
#[command(name = "carrack-cloud-drive-journal")]
#[command(about = "Inspect or initialize a local Carrack cloud-drive upload journal")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Atomically create one immutable plan from a local JSON document.
    Create {
        /// Durable `SQLite` journal path.
        #[arg(long)]
        journal: PathBuf,
        /// Upload-plan JSON path.
        #[arg(long)]
        plan: PathBuf,
        /// Explicit deterministic timestamp for fixtures.
        #[arg(long)]
        now_unix_ms: Option<i64>,
    },
    /// Validate and summarize one durable upload attempt.
    Inspect {
        /// Durable `SQLite` journal path.
        #[arg(long)]
        journal: PathBuf,
        /// Exact upload attempt identity.
        #[arg(long)]
        attempt_id: String,
    },
}

#[derive(Debug, Serialize)]
struct SnapshotSummary<'a> {
    schema: &'static str,
    attempt_id: &'a str,
    plan_sha256: String,
    state: carrack_cloud_drive::UploadState,
    state_revision: u64,
    state_sha256: String,
    active_part_number: Option<u32>,
    completed_part_count: usize,
    completed_part_numbers: Vec<u32>,
}

fn main() -> Result<()> {
    let snapshot = match Cli::parse().command {
        Command::Create {
            journal,
            plan,
            now_unix_ms,
        } => {
            let plan_body =
                fs::read(&plan).with_context(|| format!("read upload plan {}", plan.display()))?;
            let plan = serde_json::from_slice::<UploadPlan>(&plan_body)
                .with_context(|| format!("decode upload plan {}", plan.display()))?;
            let mut journal = UploadJournal::open(&journal)
                .with_context(|| format!("open upload journal {}", journal.display()))?;
            journal
                .create(&plan, now_unix_ms.unwrap_or(now_unix_ms_now()?))
                .context("create immutable upload attempt")?
        }
        Command::Inspect {
            journal,
            attempt_id,
        } => {
            let journal = UploadJournal::open(&journal)
                .with_context(|| format!("open upload journal {}", journal.display()))?;
            journal
                .load(&attempt_id)
                .context("validate upload attempt")?
                .ok_or_else(|| anyhow!("upload attempt {attempt_id:?} does not exist"))?
        }
    };
    print_summary(&snapshot)
}

fn now_unix_ms_now() -> Result<i64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system time predates Unix epoch")?;
    i64::try_from(duration.as_millis()).context("current timestamp exceeds i64")
}

fn print_summary(snapshot: &UploadSnapshot) -> Result<()> {
    let summary = SnapshotSummary {
        schema: "carrack-cloud-drive-journal-summary/v1",
        attempt_id: &snapshot.plan.attempt_id,
        plan_sha256: snapshot.plan.digest()?,
        state: snapshot.state.state,
        state_revision: snapshot.state.revision,
        state_sha256: snapshot.state.digest()?,
        active_part_number: snapshot.state.active_part_number,
        completed_part_count: snapshot.receipts.len(),
        completed_part_numbers: snapshot
            .receipts
            .iter()
            .map(|receipt| receipt.number)
            .collect(),
    };
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
