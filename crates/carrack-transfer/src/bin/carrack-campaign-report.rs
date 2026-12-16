//! Build one fail-closed recurring synchronization report.

use carrack_transfer::report::{
    CostEvidence, FleetVerification, MaterializerVerification, R2SetVerification,
    build_campaign_report,
};
use clap::Parser;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(about = "Build a fail-closed raw synchronization campaign report")]
struct Arguments {
    #[arg(long)]
    campaign_id: String,
    #[arg(long)]
    generated_at: String,
    #[arg(long)]
    source_observation: PathBuf,
    #[arg(long)]
    fleet_verification: PathBuf,
    #[arg(long)]
    r2_set_verification: PathBuf,
    #[arg(long)]
    materializer_verification: PathBuf,
    #[arg(long)]
    cost_evidence: PathBuf,
    #[arg(long)]
    output: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    let report = build_campaign_report(
        arguments.campaign_id,
        arguments.generated_at,
        read_json(&arguments.source_observation)?,
        read_json::<FleetVerification>(&arguments.fleet_verification)?,
        read_json::<R2SetVerification>(&arguments.r2_set_verification)?,
        read_json::<MaterializerVerification>(&arguments.materializer_verification)?,
        read_json::<CostEvidence>(&arguments.cost_evidence)?,
    );
    write_json(&arguments.output, &report)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.state == carrack_transfer::report::CampaignState::Rejected {
        anyhow::bail!("campaign report rejected one or more completion gates");
    }
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    Ok(serde_json::from_reader(File::open(path)?)?)
}

fn write_json(path: &Path, value: &impl serde::Serialize) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("output path has no parent: {}", path.display()))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("report"),
        std::process::id()
    ));
    let result = (|| -> anyhow::Result<()> {
        let mut file = File::create(&temporary)?;
        serde_json::to_writer_pretty(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
