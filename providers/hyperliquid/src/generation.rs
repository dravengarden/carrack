//! Deterministic expansion of compact Hyperliquid generation plans.

use carrack_core::generation::{ArtifactBuildSpec, BUILD_SPEC_SCHEMA, GenerationBuildSpec};
use chrono::{Days, NaiveDate};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Schema identity for compact Hyperliquid generation plans.
pub const PLAN_SCHEMA: &str = "hyperliquid-generation-plan/v1";

/// Compact provider-owned request expanded into explicit immutable membership.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HyperliquidGenerationPlan {
    /// Plan schema identity.
    pub schema: String,
    /// Stable generation identity.
    pub generation_id: String,
    /// Git revision used by the planner and builder.
    pub code_revision: String,
    /// Whether uncommitted code affects this exploratory generation.
    pub code_dirty: bool,
    /// Latest information admitted into the generation.
    pub knowledge_cutoff: String,
    /// Absolute root containing stable upstream source namespaces.
    pub source_root: PathBuf,
    /// Inclusive UTC calendar date.
    pub date_start: String,
    /// Exclusive UTC calendar date.
    pub date_end: String,
    /// Provider datasets to enumerate.
    pub datasets: Vec<HyperliquidDataset>,
}

/// Closed set of raw-bootstrap datasets with known partition semantics.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum HyperliquidDataset {
    /// Official daily asset-context archive.
    AssetContexts,
    /// Hydromancer Hyperliquid-dex participant fills for perpetuals.
    PerpFillsAll,
    /// Hydromancer Hyperliquid-dex one-second perpetual candles.
    #[serde(rename = "perp_candles_1s")]
    PerpCandles1s,
    /// Hydromancer Hyperliquid-dex one-minute perpetual order-book partitions.
    #[serde(rename = "perp_orderbook_1m")]
    PerpOrderbook1m,
    /// Hydromancer global spot fills with provider-owned symbol metadata.
    SpotFillsAll,
    /// Hydromancer Hyperliquid-dex one-minute spot order-book partitions.
    #[serde(rename = "spot_orderbook_1m")]
    SpotOrderbook1m,
    /// Hydromancer global raw participant fills across every asset class and DEX.
    GlobalFillsRaw,
    /// Hydromancer global sparse one-second candles across every asset class and DEX.
    #[serde(rename = "global_candles_1s")]
    GlobalCandles1s,
    /// Hydromancer one-minute perpetual order books across every observed DEX.
    #[serde(rename = "all_dex_perp_orderbook_1m")]
    AllDexPerpOrderbook1m,
}

/// Failure to expand a compact provider generation plan.
#[derive(Debug, Error)]
pub enum PlanError {
    /// Plan metadata or requested window is invalid.
    #[error("invalid Hyperliquid generation plan: {0}")]
    Invalid(String),
    /// Required daily membership is absent or unreadable.
    #[error("inspect planned dataset path {path}: {source}")]
    Io {
        /// Path involved in the failure.
        path: PathBuf,
        /// Underlying filesystem error.
        source: std::io::Error,
    },
}

/// Expands provider-owned date and partition rules into explicit build membership.
///
/// # Errors
///
/// Returns an error for unsupported schemas, invalid or excessive windows,
/// duplicate datasets, missing daily files, empty order-book days, symlinks,
/// and unexpected order-book file types.
pub fn expand_generation_plan(
    plan: &HyperliquidGenerationPlan,
) -> Result<GenerationBuildSpec, PlanError> {
    if plan.schema != PLAN_SCHEMA {
        return Err(PlanError::Invalid(format!(
            "unsupported schema {:?}; expected {PLAN_SCHEMA:?}",
            plan.schema
        )));
    }
    let start = parse_date("date_start", &plan.date_start)?;
    let end = parse_date("date_end", &plan.date_end)?;
    let days = end.signed_duration_since(start).num_days();
    if !(1..=400).contains(&days) {
        return Err(PlanError::Invalid(
            "date window must contain between 1 and 400 days".to_owned(),
        ));
    }
    if !plan.source_root.is_absolute() {
        return Err(PlanError::Invalid(
            "source_root must be absolute".to_owned(),
        ));
    }
    let mut datasets = plan.datasets.clone();
    datasets.sort_unstable();
    if datasets.is_empty() || datasets.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(PlanError::Invalid(
            "datasets must be non-empty and unique".to_owned(),
        ));
    }

    let mut artifacts = Vec::new();
    let mut date = start;
    while date < end {
        let next = date
            .checked_add_days(Days::new(1))
            .ok_or_else(|| PlanError::Invalid("date window overflow".to_owned()))?;
        for dataset in &datasets {
            expand_day(&plan.source_root, *dataset, date, next, &mut artifacts)?;
        }
        date = next;
    }

    Ok(GenerationBuildSpec {
        schema: BUILD_SPEC_SCHEMA.to_owned(),
        generation_id: plan.generation_id.clone(),
        provider: "hyperliquid".to_owned(),
        code_revision: plan.code_revision.clone(),
        code_dirty: plan.code_dirty,
        knowledge_cutoff: plan.knowledge_cutoff.clone(),
        source_root: plan.source_root.clone(),
        artifacts,
    })
}

fn expand_day(
    root: &Path,
    dataset: HyperliquidDataset,
    date: NaiveDate,
    next: NaiveDate,
    artifacts: &mut Vec<ArtifactBuildSpec>,
) -> Result<(), PlanError> {
    let event_start = format!("{date}T00:00:00Z");
    let event_end = format!("{next}T00:00:00Z");
    match dataset {
        HyperliquidDataset::AssetContexts => push_required_file(
            root,
            PathBuf::from(format!(
                "hyperliquid-archive/asset_ctxs/{}.csv.lz4",
                date.format("%Y%m%d")
            )),
            "hyperliquid_asset_contexts",
            "csv.lz4",
            "hyperliquid-official-asset-ctxs/v1",
            &event_start,
            &event_end,
            artifacts,
        ),
        HyperliquidDataset::PerpFillsAll => {
            let schema = if date < NaiveDate::from_ymd_opt(2026, 3, 21).expect("valid constant") {
                "hydromancer-hyperliquid-perp-fills/v1"
            } else {
                "hydromancer-hyperliquid-perp-fills/v2"
            };
            push_required_file(
                root,
                PathBuf::from(format!(
                    "hydromancer-reservoir/by_dex/hyperliquid/fills/perp/all/date={date}/fills.parquet"
                )),
                "hyperliquid_perp_fills_all",
                "parquet",
                schema,
                &event_start,
                &event_end,
                artifacts,
            )
        }
        HyperliquidDataset::PerpCandles1s => push_required_file(
            root,
            PathBuf::from(format!(
                "hydromancer-reservoir/by_dex/hyperliquid/candles/1s/date={date}/candles.parquet"
            )),
            "hyperliquid_perp_candles_1s",
            "parquet",
            "hydromancer-hyperliquid-perp-candles-1s/v1",
            &event_start,
            &event_end,
            artifacts,
        ),
        HyperliquidDataset::PerpOrderbook1m => {
            let relative_directory = PathBuf::from(format!(
                "hydromancer-reservoir/by_dex/hyperliquid/orderbook/1m/perps/date={date}"
            ));
            push_orderbook_directory(
                root,
                &relative_directory,
                "hyperliquid_perp_orderbook_1m",
                "hydromancer-hyperliquid-perp-orderbook-1m/v1",
                &event_start,
                &event_end,
                artifacts,
            )
        }
        HyperliquidDataset::SpotFillsAll => {
            push_spot_fills(root, date, &event_start, &event_end, artifacts)
        }
        HyperliquidDataset::SpotOrderbook1m => {
            push_spot_orderbooks(root, date, &event_start, &event_end, artifacts)
        }
        HyperliquidDataset::GlobalFillsRaw => push_required_file(
            root,
            PathBuf::from(format!(
                "hydromancer-reservoir/global/fills/raw/date={date}/fills.parquet"
            )),
            "hyperliquid_global_fills_raw",
            "parquet",
            "hydromancer-hyperliquid-global-fills-raw/v1",
            &event_start,
            &event_end,
            artifacts,
        ),
        HyperliquidDataset::GlobalCandles1s => push_required_file(
            root,
            PathBuf::from(format!(
                "hydromancer-reservoir/global/candles/1s/date={date}/candles.parquet"
            )),
            "hyperliquid_global_candles_1s",
            "parquet",
            "hydromancer-hyperliquid-global-candles-1s/v1",
            &event_start,
            &event_end,
            artifacts,
        ),
        HyperliquidDataset::AllDexPerpOrderbook1m => {
            push_all_dex_orderbooks(root, date, &event_start, &event_end, artifacts)
        }
    }
}

fn push_spot_fills(
    root: &Path,
    date: NaiveDate,
    event_start: &str,
    event_end: &str,
    artifacts: &mut Vec<ArtifactBuildSpec>,
) -> Result<(), PlanError> {
    push_required_file(
        root,
        PathBuf::from(format!(
            "hydromancer-reservoir/global/fills/spot/all/date={date}/fills.parquet"
        )),
        "hyperliquid_spot_fills_all",
        "parquet",
        "hydromancer-hyperliquid-spot-fills/v1",
        event_start,
        event_end,
        artifacts,
    )
}

fn push_spot_orderbooks(
    root: &Path,
    date: NaiveDate,
    event_start: &str,
    event_end: &str,
    artifacts: &mut Vec<ArtifactBuildSpec>,
) -> Result<(), PlanError> {
    let relative_directory = PathBuf::from(format!(
        "hydromancer-reservoir/by_dex/hyperliquid/orderbook/1m/spot/date={date}"
    ));
    push_orderbook_directory(
        root,
        &relative_directory,
        "hyperliquid_spot_orderbook_1m",
        "hydromancer-hyperliquid-spot-orderbook-1m/v1",
        event_start,
        event_end,
        artifacts,
    )
}

fn push_all_dex_orderbooks(
    root: &Path,
    date: NaiveDate,
    event_start: &str,
    event_end: &str,
    artifacts: &mut Vec<ArtifactBuildSpec>,
) -> Result<(), PlanError> {
    let original_len = artifacts.len();
    for dex in dex_directory_names(root)? {
        let relative_directory = PathBuf::from("hydromancer-reservoir/by_dex")
            .join(dex)
            .join("orderbook/1m/perps")
            .join(format!("date={date}"));
        match fs::symlink_metadata(root.join(&relative_directory)) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                push_orderbook_directory(
                    root,
                    &relative_directory,
                    "hyperliquid_all_dex_perp_orderbook_1m",
                    "hydromancer-hyperliquid-perp-orderbook-1m/v1",
                    event_start,
                    event_end,
                    artifacts,
                )?;
            }
            Ok(_) => {
                return Err(PlanError::Invalid(format!(
                    "order-book path {} must be a regular directory",
                    root.join(&relative_directory).display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(PlanError::Invalid(format!(
                    "all-DEX order-book day {date} is missing {}",
                    root.join(&relative_directory).display()
                )));
            }
            Err(source) => {
                return Err(PlanError::Io {
                    path: root.join(&relative_directory),
                    source,
                });
            }
        }
    }
    if artifacts.len() == original_len {
        return Err(PlanError::Invalid(format!(
            "all-DEX order-book day {date} has no artifacts"
        )));
    }
    Ok(())
}

fn dex_directory_names(root: &Path) -> Result<Vec<std::ffi::OsString>, PlanError> {
    let by_dex = root.join("hydromancer-reservoir/by_dex");
    let entries = fs::read_dir(&by_dex).map_err(|source| PlanError::Io {
        path: by_dex.clone(),
        source,
    })?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| PlanError::Io {
            path: by_dex.clone(),
            source,
        })?;
        let metadata = fs::symlink_metadata(entry.path()).map_err(|source| PlanError::Io {
            path: entry.path(),
            source,
        })?;
        if metadata.file_type().is_symlink() {
            return Err(PlanError::Invalid(format!(
                "DEX directory {} must not be a symlink",
                entry.path().display()
            )));
        }
        if metadata.is_dir() {
            names.push(entry.file_name());
        }
    }
    names.sort_unstable();
    Ok(names)
}

fn push_orderbook_directory(
    root: &Path,
    relative_directory: &Path,
    dataset: &str,
    schema_id: &str,
    event_start: &str,
    event_end: &str,
    artifacts: &mut Vec<ArtifactBuildSpec>,
) -> Result<(), PlanError> {
    let directory = root.join(relative_directory);
    let entries = fs::read_dir(&directory).map_err(|source| PlanError::Io {
        path: directory.clone(),
        source,
    })?;
    let mut members = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| PlanError::Io {
            path: directory.clone(),
            source,
        })?;
        let metadata = fs::symlink_metadata(entry.path()).map_err(|source| PlanError::Io {
            path: entry.path(),
            source,
        })?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || entry.path().extension().and_then(|value| value.to_str()) != Some("parquet")
        {
            return Err(PlanError::Invalid(format!(
                "order-book member {} must be a regular .parquet file",
                entry.path().display()
            )));
        }
        members.push(relative_directory.join(entry.file_name()));
    }
    members.sort_unstable();
    if members.is_empty() {
        return Err(PlanError::Invalid(format!(
            "order-book directory {} has no artifacts",
            directory.display()
        )));
    }
    for relative_path in members {
        artifacts.push(ArtifactBuildSpec {
            dataset: dataset.to_owned(),
            relative_path,
            format: "parquet".to_owned(),
            schema_id: schema_id.to_owned(),
            event_start: event_start.to_owned(),
            event_end: event_end.to_owned(),
        });
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "artifact contract fields remain explicit"
)]
fn push_required_file(
    root: &Path,
    relative_path: PathBuf,
    dataset: &str,
    format: &str,
    schema_id: &str,
    event_start: &str,
    event_end: &str,
    artifacts: &mut Vec<ArtifactBuildSpec>,
) -> Result<(), PlanError> {
    let path = root.join(&relative_path);
    let metadata = fs::symlink_metadata(&path).map_err(|source| PlanError::Io {
        path: path.clone(),
        source,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PlanError::Invalid(format!(
            "required member {} must be a regular file",
            path.display()
        )));
    }
    artifacts.push(ArtifactBuildSpec {
        dataset: dataset.to_owned(),
        relative_path,
        format: format.to_owned(),
        schema_id: schema_id.to_owned(),
        event_start: event_start.to_owned(),
        event_end: event_end.to_owned(),
    });
    Ok(())
}

fn parse_date(field: &str, value: &str) -> Result<NaiveDate, PlanError> {
    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map_err(|error| PlanError::Invalid(format!("{field} must be YYYY-MM-DD: {error}")))
}

#[cfg(test)]
mod tests {
    use super::{
        HyperliquidDataset, HyperliquidGenerationPlan, PLAN_SCHEMA, expand_generation_plan,
    };
    use std::fs;

    #[test]
    fn expands_daily_membership_and_schema_transition_deterministically() {
        let directory = tempfile::tempdir().expect("temporary directory");
        for date in ["2026-03-20", "2026-03-21"] {
            let path = directory.path().join(format!(
                "hydromancer-reservoir/by_dex/hyperliquid/fills/perp/all/date={date}"
            ));
            fs::create_dir_all(&path).expect("partition directory");
            fs::write(path.join("fills.parquet"), date).expect("fixture");
        }
        let plan = HyperliquidGenerationPlan {
            schema: PLAN_SCHEMA.to_owned(),
            generation_id: "schema-transition".to_owned(),
            code_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            code_dirty: false,
            knowledge_cutoff: "2026-03-22T00:00:00Z".to_owned(),
            source_root: directory.path().to_owned(),
            date_start: "2026-03-20".to_owned(),
            date_end: "2026-03-22".to_owned(),
            datasets: vec![HyperliquidDataset::PerpFillsAll],
        };
        let expanded = expand_generation_plan(&plan).expect("expanded plan");
        assert_eq!(expanded.artifacts.len(), 2);
        assert!(expanded.artifacts[0].schema_id.ends_with("/v1"));
        assert!(expanded.artifacts[1].schema_id.ends_with("/v2"));
    }

    #[test]
    fn missing_daily_membership_fails_closed() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let plan = HyperliquidGenerationPlan {
            schema: PLAN_SCHEMA.to_owned(),
            generation_id: "missing-day".to_owned(),
            code_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            code_dirty: false,
            knowledge_cutoff: "2026-01-02T00:00:00Z".to_owned(),
            source_root: directory.path().to_owned(),
            date_start: "2026-01-01".to_owned(),
            date_end: "2026-01-02".to_owned(),
            datasets: vec![HyperliquidDataset::AssetContexts],
        };
        let error = expand_generation_plan(&plan).expect_err("missing day must fail");
        assert!(error.to_string().contains("20260101.csv.lz4"));
    }

    #[test]
    fn expands_global_market_data_and_all_dex_orderbooks() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let date = "2026-01-01";
        for relative in [
            format!("hydromancer-reservoir/global/fills/raw/date={date}/fills.parquet"),
            format!("hydromancer-reservoir/global/candles/1s/date={date}/candles.parquet"),
            format!("hydromancer-reservoir/global/fills/spot/all/date={date}/fills.parquet"),
            format!(
                "hydromancer-reservoir/by_dex/hyperliquid/orderbook/1m/spot/date={date}/@1.parquet"
            ),
            format!(
                "hydromancer-reservoir/by_dex/hyperliquid/orderbook/1m/perps/date={date}/BTC.parquet"
            ),
            format!(
                "hydromancer-reservoir/by_dex/xyz/orderbook/1m/perps/date={date}/xyz:XYZ100.parquet"
            ),
        ] {
            let path = directory.path().join(relative);
            fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
            fs::write(path, "fixture").expect("fixture");
        }
        let plan = HyperliquidGenerationPlan {
            schema: PLAN_SCHEMA.to_owned(),
            generation_id: "global-multi-dex".to_owned(),
            code_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            code_dirty: false,
            knowledge_cutoff: "2026-01-02T00:00:00Z".to_owned(),
            source_root: directory.path().to_owned(),
            date_start: date.to_owned(),
            date_end: "2026-01-02".to_owned(),
            datasets: vec![
                HyperliquidDataset::GlobalFillsRaw,
                HyperliquidDataset::GlobalCandles1s,
                HyperliquidDataset::AllDexPerpOrderbook1m,
                HyperliquidDataset::SpotFillsAll,
                HyperliquidDataset::SpotOrderbook1m,
            ],
        };
        let expanded = expand_generation_plan(&plan).expect("expanded plan");
        assert_eq!(expanded.artifacts.len(), 6);
        assert_eq!(
            expanded
                .artifacts
                .iter()
                .filter(|artifact| artifact.dataset == "hyperliquid_all_dex_perp_orderbook_1m")
                .count(),
            2
        );
        assert!(
            expanded
                .artifacts
                .iter()
                .any(|artifact| artifact.relative_path.to_string_lossy().contains("xyz"))
        );
        assert!(expanded.artifacts.iter().any(|artifact| {
            artifact.dataset == "hyperliquid_spot_fills_all"
                && artifact.schema_id == "hydromancer-hyperliquid-spot-fills/v1"
        }));
        assert!(expanded.artifacts.iter().any(|artifact| {
            artifact.dataset == "hyperliquid_spot_orderbook_1m"
                && artifact.schema_id == "hydromancer-hyperliquid-spot-orderbook-1m/v1"
        }));
    }

    #[test]
    fn all_dex_orderbooks_fail_when_an_observed_dex_misses_one_requested_day() {
        let directory = tempfile::tempdir().expect("temporary directory");
        for relative in [
            "hydromancer-reservoir/by_dex/hyperliquid/orderbook/1m/perps/date=2026-01-01/BTC.parquet",
            "hydromancer-reservoir/by_dex/hyperliquid/orderbook/1m/perps/date=2026-01-02/BTC.parquet",
            "hydromancer-reservoir/by_dex/xyz/orderbook/1m/perps/date=2026-01-01/xyz:XYZ100.parquet",
        ] {
            let path = directory.path().join(relative);
            fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
            fs::write(path, "fixture").expect("fixture");
        }
        let plan = HyperliquidGenerationPlan {
            schema: PLAN_SCHEMA.to_owned(),
            generation_id: "missing-dex-day".to_owned(),
            code_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            code_dirty: false,
            knowledge_cutoff: "2026-01-03T00:00:00Z".to_owned(),
            source_root: directory.path().to_owned(),
            date_start: "2026-01-01".to_owned(),
            date_end: "2026-01-03".to_owned(),
            datasets: vec![HyperliquidDataset::AllDexPerpOrderbook1m],
        };

        let error = expand_generation_plan(&plan).expect_err("missing DEX day must fail");
        assert!(error.to_string().contains("xyz"));
        assert!(error.to_string().contains("2026-01-02"));
    }
}
