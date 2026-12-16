//! Acquire immutable paginated Hyperliquid funding-history responses.

use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use clap::Parser;
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const INFO_URL: &str = "https://api.hyperliquid.xyz/info";
const PAGE_LIMIT: usize = 500;

#[derive(Debug, Parser)]
#[command(about = "Acquire immutable Hyperliquid funding-history pages")]
struct Arguments {
    /// Exact contract name; repeat for every selected contract.
    #[arg(long, required = true)]
    coin: Vec<String>,
    /// Inclusive start time in Unix milliseconds.
    #[arg(long)]
    start_ms: u64,
    /// Inclusive end time in Unix milliseconds.
    #[arg(long)]
    end_ms: u64,
    /// Create-new output directory.
    #[arg(long)]
    output: PathBuf,
    /// Delay between provider requests.
    #[arg(long, default_value_t = 1_300)]
    request_delay_ms: u64,
}

#[derive(Debug, Serialize)]
struct PageReceipt {
    schema: &'static str,
    coin: String,
    page: usize,
    request_start_ms: u64,
    request_end_ms: u64,
    requested_at_ns: u64,
    received_at_ns: u64,
    response_file: String,
    response_bytes: usize,
    response_sha256_hex: String,
    rows: usize,
    first_event_ms: Option<u64>,
    last_event_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
struct PageManifestEntry {
    coin: String,
    page: usize,
    receipt_file: String,
    response_file: String,
    response_sha256_hex: String,
    rows: usize,
    first_event_ms: Option<u64>,
    last_event_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
struct AcquisitionManifest {
    schema: &'static str,
    provider: &'static str,
    endpoint: &'static str,
    start_ms: u64,
    end_ms: u64,
    coins: Vec<String>,
    pages: Vec<PageManifestEntry>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = Arguments::parse();
    validate_arguments(&arguments)?;
    create_output_directory(&arguments.output)?;

    let client = build_client()?;
    let mut pages = Vec::new();

    for (coin_index, coin) in arguments.coin.iter().enumerate() {
        let coin_directory = arguments.output.join(file_component(coin));
        fs::create_dir(&coin_directory)
            .with_context(|| format!("create {}", coin_directory.display()))?;
        fs::set_permissions(&coin_directory, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("set permissions on {}", coin_directory.display()))?;

        let mut cursor = arguments.start_ms;
        let mut page = 0usize;
        while cursor <= arguments.end_ms {
            if coin_index > 0 || page > 0 {
                tokio::time::sleep(Duration::from_millis(arguments.request_delay_ms)).await;
            }
            let request = json!({
                "type": "fundingHistory",
                "coin": coin,
                "startTime": cursor,
                "endTime": arguments.end_ms,
            });
            let requested_at_ns = unix_time_ns()?;
            let response = client
                .post(INFO_URL)
                .json(&request)
                .send()
                .await
                .with_context(|| format!("request funding history for {coin} page {page}"))?;
            let status = response.status();
            let response_bytes = response
                .bytes()
                .await
                .with_context(|| format!("read funding history for {coin} page {page}"))?;
            let received_at_ns = unix_time_ns()?;
            if status != StatusCode::OK {
                bail!("funding history for {coin} page {page} returned HTTP {status}");
            }
            let rows: Value = serde_json::from_slice(&response_bytes)
                .with_context(|| format!("decode funding history for {coin} page {page}"))?;
            let rows = rows.as_array().with_context(|| {
                format!("funding history for {coin} page {page} is not an array")
            })?;
            let (first_event_ms, last_event_ms) =
                validate_page(coin, cursor, arguments.end_ms, rows)?;

            let response_name = format!("page-{page:04}.response.json");
            let receipt_name = format!("page-{page:04}.receipt.json");
            let digest = hex::encode(Sha256::digest(&response_bytes));
            write_create_new(&coin_directory.join(&response_name), &response_bytes)?;
            let receipt = PageReceipt {
                schema: "carrack-hyperliquid-funding-history-page-receipt/v1",
                coin: coin.clone(),
                page,
                request_start_ms: cursor,
                request_end_ms: arguments.end_ms,
                requested_at_ns,
                received_at_ns,
                response_file: response_name.clone(),
                response_bytes: response_bytes.len(),
                response_sha256_hex: digest.clone(),
                rows: rows.len(),
                first_event_ms,
                last_event_ms,
            };
            write_json_create_new(&coin_directory.join(&receipt_name), &receipt)?;
            pages.push(PageManifestEntry {
                coin: coin.clone(),
                page,
                receipt_file: format!("{}/{}", file_component(coin), receipt_name),
                response_file: format!("{}/{}", file_component(coin), response_name),
                response_sha256_hex: digest,
                rows: rows.len(),
                first_event_ms,
                last_event_ms,
            });

            if rows.len() < PAGE_LIMIT {
                break;
            }
            let last = last_event_ms.context("full funding page has no last event")?;
            cursor = last
                .checked_add(1)
                .context("funding-history cursor overflow")?;
            page = page.checked_add(1).context("funding page overflow")?;
        }
    }

    let manifest = AcquisitionManifest {
        schema: "carrack-hyperliquid-funding-history-acquisition/v1",
        provider: "hyperliquid",
        endpoint: INFO_URL,
        start_ms: arguments.start_ms,
        end_ms: arguments.end_ms,
        coins: arguments.coin,
        pages,
    };
    write_json_create_new(&arguments.output.join("manifest.json"), &manifest)?;
    serde_json::to_writer_pretty(std::io::stdout(), &manifest)?;
    println!();
    Ok(())
}

fn build_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_mins(1))
        .build()
        .context("build HTTP client")
}

fn validate_arguments(arguments: &Arguments) -> Result<()> {
    if arguments.start_ms > arguments.end_ms {
        bail!("start-ms must not exceed end-ms");
    }
    if arguments.request_delay_ms < 250 {
        bail!("request-delay-ms must be at least 250");
    }
    let mut canonical = arguments.coin.clone();
    canonical.sort_unstable();
    canonical.dedup();
    if canonical != arguments.coin {
        bail!("coin arguments must be strictly sorted and unique");
    }
    if arguments.coin.iter().any(|coin| !safe_coin(coin)) {
        bail!("coin arguments contain an unsafe contract name");
    }
    Ok(())
}

fn safe_coin(coin: &str) -> bool {
    (1..=64).contains(&coin.len())
        && coin
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_' | b'.'))
}

fn file_component(coin: &str) -> String {
    coin.replace(':', "__")
}

fn create_output_directory(path: &Path) -> Result<()> {
    fs::create_dir(path).with_context(|| format!("create output directory {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("set permissions on {}", path.display()))?;
    Ok(())
}

fn validate_page(
    requested_coin: &str,
    start_ms: u64,
    end_ms: u64,
    rows: &[Value],
) -> Result<(Option<u64>, Option<u64>)> {
    let mut previous = None;
    for row in rows {
        let coin = row
            .get("coin")
            .and_then(Value::as_str)
            .context("funding row has no coin")?;
        if coin != requested_coin {
            bail!("funding row coin {coin:?} differs from request {requested_coin:?}");
        }
        let time = row
            .get("time")
            .and_then(Value::as_u64)
            .context("funding row has no unsigned time")?;
        if !(start_ms..=end_ms).contains(&time) {
            bail!("funding row time {time} is outside the requested interval");
        }
        if previous.is_some_and(|value| value >= time) {
            bail!("funding rows are not strictly time ordered");
        }
        previous = Some(time);
    }
    Ok((
        rows.first()
            .and_then(|row| row.get("time"))
            .and_then(Value::as_u64),
        previous,
    ))
}

fn unix_time_ns() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system time precedes Unix epoch")?;
    u64::try_from(elapsed.as_nanos()).context("Unix nanoseconds exceed u64")
}

fn write_json_create_new(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    write_create_new(path, &bytes)
}

fn write_create_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{safe_coin, validate_page};
    use serde_json::json;

    #[test]
    fn contract_names_have_a_closed_safe_alphabet() {
        assert!(safe_coin("BTC"));
        assert!(safe_coin("hyna:IP"));
        assert!(!safe_coin(""));
        assert!(!safe_coin("../BTC"));
        assert!(!safe_coin("BTC/USDC"));
    }

    #[test]
    fn funding_pages_require_exact_coin_range_and_order() {
        let rows = vec![
            json!({"coin":"hyna:IP","time":1000}),
            json!({"coin":"hyna:IP","time":2000}),
        ];
        assert_eq!(
            validate_page("hyna:IP", 500, 2500, &rows).expect("valid page"),
            (Some(1000), Some(2000))
        );
        assert!(validate_page("hyna:IP", 1500, 2500, &rows).is_err());
        assert!(validate_page("hyna:OTHER", 500, 2500, &rows).is_err());
        assert!(
            validate_page(
                "hyna:IP",
                500,
                2500,
                &[
                    json!({"coin":"hyna:IP","time":2000}),
                    json!({"coin":"hyna:IP","time":1000})
                ],
            )
            .is_err()
        );
    }
}
