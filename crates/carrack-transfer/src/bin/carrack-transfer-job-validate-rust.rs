//! Credential-free validator for finite Lightsail transfer jobs.

use anyhow::Context as _;
use carrack_transfer::job::load_transfer_job_for_manifest;
use chrono::Utc;
use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Validate a finite transfer job before credentials or network clients")]
struct Arguments {
    #[arg(long)]
    job: PathBuf,
    #[arg(long = "job-manifest")]
    manifest: PathBuf,
}

fn main() {
    if let Err(error) = run() {
        let value = serde_json::json!({
            "schema": "carrack-transfer-error/v1",
            "error": format!("{error:#}"),
        });
        eprintln!("{value}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    let job = load_transfer_job_for_manifest(&arguments.job, &arguments.manifest, Utc::now())
        .context("validate finite transfer job")?;
    serde_json::to_writer(std::io::stdout(), &job.validation())?;
    println!();
    Ok(())
}
