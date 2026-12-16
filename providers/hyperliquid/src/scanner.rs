//! DuckDB-backed content scanning for immutable Hyperliquid Parquet artifacts.

use crate::quality::{
    ArtifactQualityObservation, HyperliquidQualityEvidence, QUALITY_EVIDENCE_SCHEMA,
};
use crate::universe::{
    DailyMarketAvailability, LifecycleStatus, MarketAvailabilityEvidence, MinuteGridStatus,
    build_market_availability,
};
use carrack_core::generation::{GenerationArtifact, GenerationManifest};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use thiserror::Error;

/// Content scanner failure before provider quality evaluation.
#[derive(Debug, Error)]
pub enum ScannerError {
    /// Scanner coordinates or an unsupported dataset are invalid.
    #[error("invalid Hyperliquid scanner request: {0}")]
    Invalid(String),
    /// Artifact bytes could not be read.
    #[error("read Hyperliquid artifact {path}: {source}")]
    Io {
        /// Artifact path.
        path: PathBuf,
        /// Underlying filesystem error.
        source: std::io::Error,
    },
    /// `DuckDB` execution failed.
    #[error("DuckDB scan failed for {path}: {detail}")]
    DuckDb {
        /// Artifact path.
        path: String,
        /// Bounded diagnostic.
        detail: String,
    },
    /// `DuckDB` emitted an invalid result.
    #[error("decode DuckDB scan result: {0}")]
    Decode(#[from] serde_json::Error),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanRow {
    row_count: u64,
    invalid_row_count: u64,
    duplicate_primary_key_count: u64,
    observed_event_start: String,
    observed_event_end: String,
}

#[derive(Debug)]
struct AssetContextScan {
    quality: ScanRow,
    markets: BTreeMap<String, AssetContextMarketScan>,
}

#[derive(Debug, Default)]
struct AssetContextMarketScan {
    timestamps: BTreeSet<String>,
    minute_buckets: BTreeSet<i64>,
}

#[derive(Debug)]
struct ScannedArtifact {
    quality: ArtifactQualityObservation,
    markets: Vec<DailyMarketAvailability>,
}

/// All provider evidence derived in one immutable generation scan.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct GenerationScanEvidence {
    /// Artifact-level content quality.
    pub quality: HyperliquidQualityEvidence,
    /// Market-level availability when official asset contexts are members.
    pub market_availability: Option<MarketAvailabilityEvidence>,
}

const ASSET_CONTEXT_HEADER: &str = "time,coin,funding,open_interest,prev_day_px,day_ntl_vlm,premium,oracle_px,mark_px,mid_px,impact_bid_px,impact_ask_px";

/// Scans every manifest member and emits strict provider quality evidence.
///
/// # Errors
///
/// Returns an error for non-absolute coordinates, unsupported artifact schemas,
/// byte drift, `DuckDB` failure, or a non-single-row scanner result.
pub fn scan_generation(
    duckdb: &Path,
    lz4: &Path,
    materialization_root: &Path,
    manifest: &GenerationManifest,
) -> Result<HyperliquidQualityEvidence, ScannerError> {
    Ok(scan_generation_evidence(duckdb, lz4, materialization_root, manifest)?.quality)
}

/// Scans a generation once and emits quality plus point-in-time availability.
///
/// # Errors
///
/// Returns an error for invalid coordinates, byte drift, decoder failures, or
/// market availability that cannot satisfy its strict provider contract.
pub fn scan_generation_evidence(
    duckdb: &Path,
    lz4: &Path,
    materialization_root: &Path,
    manifest: &GenerationManifest,
) -> Result<GenerationScanEvidence, ScannerError> {
    if !duckdb.is_absolute() || !lz4.is_absolute() || !materialization_root.is_absolute() {
        return Err(ScannerError::Invalid(
            "DuckDB, lz4, and materialization root paths must be absolute".to_owned(),
        ));
    }
    let mut observations = Vec::with_capacity(manifest.artifacts.len());
    let mut markets = Vec::new();
    for artifact in &manifest.artifacts {
        let scanned = scan_artifact(duckdb, lz4, materialization_root, artifact)?;
        observations.push(scanned.quality);
        markets.extend(scanned.markets);
    }
    let market_availability = if markets.is_empty() {
        None
    } else {
        Some(
            build_market_availability(
                manifest.generation_id.clone(),
                manifest.knowledge_cutoff.clone(),
                markets,
            )
            .map_err(|error| ScannerError::Invalid(error.to_string()))?,
        )
    };
    Ok(GenerationScanEvidence {
        quality: HyperliquidQualityEvidence {
            schema: QUALITY_EVIDENCE_SCHEMA.to_owned(),
            generation_id: manifest.generation_id.clone(),
            observations,
        },
        market_availability,
    })
}

fn scan_artifact(
    duckdb: &Path,
    lz4: &Path,
    materialization_root: &Path,
    artifact: &GenerationArtifact,
) -> Result<ScannedArtifact, ScannerError> {
    let path = materialization_root.join(&artifact.relative_path);
    let observed_digest = sha256_file(&path)?;
    if observed_digest != artifact.sha256 {
        return Err(ScannerError::Invalid(format!(
            "artifact {} changed after manifest publication",
            artifact.relative_path
        )));
    }
    if artifact.schema_id == "hyperliquid-official-asset-ctxs/v1" {
        return scan_asset_contexts(lz4, artifact, &path, observed_digest);
    }
    if artifact.format != "parquet" {
        return Err(ScannerError::Invalid(format!(
            "schema {} requires a dedicated non-Parquet decoder",
            artifact.schema_id
        )));
    }
    let relation = format!("read_parquet('{}')", sql_literal(&path.to_string_lossy()));
    let query = scan_query(&artifact.schema_id, &relation)?;
    let output = Command::new(duckdb)
        .args(["-json", "-c", &query])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|source| ScannerError::Io {
            path: duckdb.to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(ScannerError::DuckDb {
            path: artifact.relative_path.clone(),
            detail: bounded_diagnostic(&output.stderr),
        });
    }
    if output.stdout.len() > 16 * 1024 {
        return Err(ScannerError::Invalid(
            "DuckDB scanner output exceeds 16384 bytes".to_owned(),
        ));
    }
    let rows: Vec<ScanRow> = serde_json::from_slice(&output.stdout)?;
    let [row]: [ScanRow; 1] = rows.try_into().map_err(|_| {
        ScannerError::Invalid("DuckDB scanner must emit exactly one row".to_owned())
    })?;
    Ok(ScannedArtifact {
        quality: ArtifactQualityObservation {
            relative_path: artifact.relative_path.clone(),
            sha256: observed_digest,
            schema_id: artifact.schema_id.clone(),
            row_count: row.row_count,
            invalid_row_count: row.invalid_row_count,
            duplicate_primary_key_count: row.duplicate_primary_key_count,
            observed_event_start: row.observed_event_start,
            observed_event_end: row.observed_event_end,
        },
        markets: Vec::new(),
    })
}

fn scan_asset_contexts(
    lz4: &Path,
    artifact: &GenerationArtifact,
    path: &Path,
    observed_digest: String,
) -> Result<ScannedArtifact, ScannerError> {
    if artifact.format != "csv.lz4" {
        return Err(ScannerError::Invalid(
            "official asset contexts must use csv.lz4".to_owned(),
        ));
    }
    let mut child = Command::new(lz4)
        .args(["-dc", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| ScannerError::Io {
            path: lz4.to_owned(),
            source,
        })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        ScannerError::Invalid("lz4 did not expose its decompressed stream".to_owned())
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        ScannerError::Invalid("lz4 did not expose its diagnostic stream".to_owned())
    })?;
    let stderr_reader = std::thread::spawn(move || {
        let mut diagnostic = Vec::new();
        stderr
            .take(4097)
            .read_to_end(&mut diagnostic)
            .map(|_| diagnostic)
    });
    let scan = read_asset_context_rows(stdout, path)?;
    let status = child.wait().map_err(|source| ScannerError::Io {
        path: lz4.to_owned(),
        source,
    })?;
    let diagnostic = stderr_reader
        .join()
        .map_err(|_| ScannerError::Invalid("lz4 diagnostic reader panicked".to_owned()))?
        .map_err(|source| ScannerError::Io {
            path: lz4.to_owned(),
            source,
        })?;
    if !status.success() {
        return Err(ScannerError::DuckDb {
            path: artifact.relative_path.clone(),
            detail: format!(
                "lz4 decompression failed: {}",
                bounded_diagnostic(&diagnostic)
            ),
        });
    }
    let markets = market_availability_from_scan(artifact, &observed_digest, scan.markets)?;
    Ok(ScannedArtifact {
        quality: ArtifactQualityObservation {
            relative_path: artifact.relative_path.clone(),
            sha256: observed_digest,
            schema_id: artifact.schema_id.clone(),
            row_count: scan.quality.row_count,
            invalid_row_count: scan.quality.invalid_row_count,
            duplicate_primary_key_count: scan.quality.duplicate_primary_key_count,
            observed_event_start: scan.quality.observed_event_start,
            observed_event_end: scan.quality.observed_event_end,
        },
        markets,
    })
}

fn market_availability_from_scan(
    artifact: &GenerationArtifact,
    observed_digest: &str,
    markets: BTreeMap<String, AssetContextMarketScan>,
) -> Result<Vec<DailyMarketAvailability>, ScannerError> {
    let date = DateTime::parse_from_rfc3339(&artifact.event_start)
        .map_err(|error| {
            ScannerError::Invalid(format!("asset context event_start is invalid: {error}"))
        })?
        .date_naive()
        .to_string();
    markets
        .into_iter()
        .map(|(market_id, market)| {
            let first_observed_at = market
                .timestamps
                .first()
                .expect("market timestamps are non-empty")
                .clone();
            let last_observed_at = market
                .timestamps
                .last()
                .expect("market timestamps are non-empty")
                .clone();
            let observed_minute_count =
                u16::try_from(market.minute_buckets.len()).map_err(|_| {
                    ScannerError::Invalid("asset context market exceeds 65535 minutes".to_owned())
                })?;
            Ok(DailyMarketAvailability {
                date: date.clone(),
                market_id,
                first_observed_at,
                last_observed_at,
                observed_minute_count,
                minute_grid_status: if observed_minute_count == 1_440 {
                    MinuteGridStatus::Complete
                } else {
                    MinuteGridStatus::Partial
                },
                lifecycle_status: LifecycleStatus::Unknown,
                source_artifact_sha256: observed_digest.to_owned(),
            })
        })
        .collect()
}

fn read_asset_context_rows(
    stdout: impl Read,
    path: &Path,
) -> Result<AssetContextScan, ScannerError> {
    let mut lines = BufReader::new(stdout).lines();
    let header = lines
        .next()
        .transpose()
        .map_err(|source| ScannerError::Io {
            path: path.to_owned(),
            source,
        })?
        .ok_or_else(|| ScannerError::Invalid("asset contexts CSV is empty".to_owned()))?;
    if header != ASSET_CONTEXT_HEADER {
        return Err(ScannerError::Invalid(
            "asset contexts CSV header differs from the pinned schema".to_owned(),
        ));
    }

    let mut row_count = 0_u64;
    let mut invalid_row_count = 0_u64;
    let mut duplicate_primary_key_count = 0_u64;
    let mut markets = BTreeMap::<String, AssetContextMarketScan>::new();
    let mut observed_start: Option<String> = None;
    let mut observed_end: Option<String> = None;
    for line in lines {
        let line = line.map_err(|source| ScannerError::Io {
            path: path.to_owned(),
            source,
        })?;
        row_count = row_count
            .checked_add(1)
            .ok_or_else(|| ScannerError::Invalid("asset context row count overflow".to_owned()))?;
        let fields = line.split(',').collect::<Vec<_>>();
        if !valid_asset_context_row(&fields) {
            invalid_row_count += 1;
            continue;
        }
        let timestamp = fields[0];
        let parsed = DateTime::parse_from_rfc3339(timestamp)
            .expect("valid_asset_context_row parsed this timestamp");
        let market = markets.entry(fields[1].to_owned()).or_default();
        if !market.timestamps.insert(timestamp.to_owned()) {
            duplicate_primary_key_count += 1;
        }
        market.minute_buckets.insert(parsed.timestamp() / 60);
        if observed_start
            .as_deref()
            .is_none_or(|start| timestamp < start)
        {
            observed_start = Some(timestamp.to_owned());
        }
        if observed_end.as_deref().is_none_or(|end| timestamp > end) {
            observed_end = Some(timestamp.to_owned());
        }
    }
    Ok(AssetContextScan {
        quality: ScanRow {
            row_count,
            invalid_row_count,
            duplicate_primary_key_count,
            observed_event_start: observed_start.ok_or_else(|| {
                ScannerError::Invalid("asset contexts have no valid rows".to_owned())
            })?,
            observed_event_end: observed_end.ok_or_else(|| {
                ScannerError::Invalid("asset contexts have no valid rows".to_owned())
            })?,
        },
        markets,
    })
}

fn valid_asset_context_row(fields: &[&str]) -> bool {
    fields.len() == 12
        && !fields[1].is_empty()
        && DateTime::parse_from_rfc3339(fields[0])
            .is_ok_and(|time| fields[0].ends_with('Z') && time.timestamp_subsec_nanos() == 0)
        && fields[2..]
            .iter()
            .all(|value| value.parse::<f64>().is_ok_and(f64::is_finite))
}

fn scan_query(schema_id: &str, relation: &str) -> Result<String, ScannerError> {
    let (invalid, primary_key, observed_start, observed_end) = match schema_id {
        "hydromancer-hyperliquid-perp-fills/v1" | "hydromancer-hyperliquid-perp-fills/v2" => (
            "coin IS NULL OR dex IS NULL OR price IS NULL OR price <= 0 OR size IS NULL OR size <= 0 OR side NOT IN ('buy', 'sell') OR timestamp IS NULL OR tx_hash IS NULL OR trade_id IS NULL OR address IS NULL",
            "tx_hash, trade_id, address",
            "strftime(min(timestamp) AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%SZ')",
            "strftime(max(timestamp) AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%SZ')",
        ),
        "hydromancer-hyperliquid-perp-candles-1s/v1" => (
            "coin IS NULL OR dex IS NULL OR timestamp IS NULL OR open IS NULL OR open <= 0 OR high IS NULL OR high <= 0 OR low IS NULL OR low <= 0 OR close IS NULL OR close <= 0 OR high < greatest(open, close) OR low > least(open, close) OR volume IS NULL OR volume < 0 OR trade_count IS NULL",
            "coin, dex, timestamp",
            "strftime(min(timestamp) AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%SZ')",
            "strftime(max(timestamp) AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%SZ')",
        ),
        "hydromancer-hyperliquid-perp-orderbook-1m/v1" => (
            "block_time_ms IS NULL OR block_number IS NULL OR bids IS NULL OR asks IS NULL OR len(bids) = 0 OR len(asks) = 0",
            "block_time_ms, block_number",
            "strftime(min(epoch_ms(block_time_ms)), '%Y-%m-%dT%H:%M:%SZ')",
            "strftime(max(epoch_ms(block_time_ms)), '%Y-%m-%dT%H:%M:%SZ')",
        ),
        _ => {
            return Err(ScannerError::Invalid(format!(
                "unsupported Hyperliquid artifact schema {schema_id}"
            )));
        }
    };
    Ok(format!(
        "SELECT count(*)::BIGINT AS row_count, count(*) FILTER (WHERE {invalid})::BIGINT AS invalid_row_count, (count(*) - count(DISTINCT ({primary_key})))::BIGINT AS duplicate_primary_key_count, {observed_start} AS observed_event_start, {observed_end} AS observed_event_end FROM {relation};"
    ))
}

fn sha256_file(path: &Path) -> Result<String, ScannerError> {
    let path_metadata = std::fs::symlink_metadata(path).map_err(|source| ScannerError::Io {
        path: path.to_owned(),
        source,
    })?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        return Err(ScannerError::Invalid(format!(
            "artifact {} must be a regular non-symlink file",
            path.display()
        )));
    }
    let file = File::open(path).map_err(|source| ScannerError::Io {
        path: path.to_owned(),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| ScannerError::Io {
        path: path.to_owned(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(ScannerError::Invalid(format!(
            "artifact {} is not a regular file",
            path.display()
        )));
    }
    let mut reader = BufReader::new(file);
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024].into_boxed_slice();
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|source| ScannerError::Io {
                path: path.to_owned(),
                source,
            })?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    let after = reader
        .get_ref()
        .metadata()
        .map_err(|source| ScannerError::Io {
            path: path.to_owned(),
            source,
        })?;
    if metadata.dev() != after.dev()
        || metadata.ino() != after.ino()
        || metadata.len() != after.len()
        || metadata.mtime() != after.mtime()
        || metadata.mtime_nsec() != after.mtime_nsec()
        || metadata.ctime() != after.ctime()
        || metadata.ctime_nsec() != after.ctime_nsec()
    {
        return Err(ScannerError::Invalid(format!(
            "artifact {} changed while being hashed",
            path.display()
        )));
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn sql_literal(value: &str) -> String {
    value.replace('\'', "''")
}

fn bounded_diagnostic(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{
        ASSET_CONTEXT_HEADER, read_asset_context_rows, scan_query, valid_asset_context_row,
    };

    #[test]
    fn queries_pin_provider_semantics_and_reject_unknown_schemas() {
        let fills = scan_query(
            "hydromancer-hyperliquid-perp-fills/v2",
            "read_parquet('/data/fills.parquet')",
        )
        .expect("fills query");
        assert!(fills.contains("count(DISTINCT (tx_hash, trade_id, address))"));
        assert!(fills.contains("side NOT IN ('buy', 'sell')"));

        let books = scan_query(
            "hydromancer-hyperliquid-perp-orderbook-1m/v1",
            "read_parquet('/data/book.parquet')",
        )
        .expect("book query");
        assert!(books.contains("len(bids) = 0"));
        assert!(books.contains("min(epoch_ms(block_time_ms))"));
        assert!(!books.contains("epoch_ms(block_time_ms)) AT TIME ZONE"));
        assert!(scan_query("unknown/v1", "anything").is_err());
    }

    #[test]
    fn asset_context_rows_pin_time_coin_and_numeric_fields() {
        let valid = [
            "2026-06-11T00:00:00Z",
            "ETH",
            "0.0001",
            "1",
            "2",
            "3",
            "-0.1",
            "4",
            "5",
            "6",
            "7",
            "8",
        ];
        assert!(valid_asset_context_row(&valid));
        let mut shifted_sample = valid;
        shifted_sample[0] = "2026-06-11T09:01:31Z";
        assert!(valid_asset_context_row(&shifted_sample));
        let mut invalid_number = valid;
        invalid_number[2] = "NaN";
        assert!(!valid_asset_context_row(&invalid_number));
        let mut invalid_time = valid;
        invalid_time[0] = "2026-06-11T00:00:00+08:00";
        assert!(!valid_asset_context_row(&invalid_time));
    }

    #[test]
    fn asset_context_stream_counts_invalid_and_duplicate_rows() {
        let row = "2026-06-11T00:00:00Z,ETH,0.0001,1,2,3,-0.1,4,5,6,7,8";
        let csv = format!("{ASSET_CONTEXT_HEADER}\n{row}\n{row}\nbad,row\n");
        let scan = read_asset_context_rows(csv.as_bytes(), std::path::Path::new("sample.csv"))
            .expect("scan");
        assert_eq!(scan.quality.row_count, 3);
        assert_eq!(scan.quality.invalid_row_count, 1);
        assert_eq!(scan.quality.duplicate_primary_key_count, 1);
        assert_eq!(scan.quality.observed_event_start, "2026-06-11T00:00:00Z");
        assert_eq!(scan.quality.observed_event_end, "2026-06-11T00:00:00Z");
        assert_eq!(scan.markets["ETH"].timestamps.len(), 1);
        assert_eq!(scan.markets["ETH"].minute_buckets.len(), 1);
    }
}
