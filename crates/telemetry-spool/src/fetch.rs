//! Idempotent R2-to-OTLP import for a simple Hawk timer.

use std::{
    fs,
    io::{Read as _, Write as _},
    path::PathBuf,
    time::Duration,
};

use carrack_transfer_contract::DriverOperation::{Delete, List, Read, Stat};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use opentelemetry_proto::tonic::collector::{
    logs::v1::{ExportLogsServiceRequest, ExportLogsServiceResponse},
    metrics::v1::{ExportMetricsServiceRequest, ExportMetricsServiceResponse},
};
use opentelemetry_proto::tonic::metrics::v1::{AggregationTemporality, Gauge, metric};
use prost::Message as _;
use reqwest::{Client, Method, StatusCode, Url, header::CONTENT_LENGTH};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::relay::{Credentials, object_url, signed_request};
use crate::transport::{
    direct_r2_maximum_object_bytes, supports_direct_r2, valid_direct_object_endpoint,
};

const MAX_OTLP_ACK_BYTES: usize = 16 * 1024;

/// One S3-compatible source and two local OTLP destinations.
#[derive(Clone)]
pub struct FetchConfig {
    /// S3-compatible endpoint.
    pub endpoint: Url,
    /// Dedicated telemetry bucket.
    pub bucket: String,
    /// Object prefix to list.
    pub prefix: String,
    /// Durable local source-batch directory.
    pub directory: PathBuf,
    /// Full OTLP/HTTP metrics URL, such as Clio's `/v1/metrics`.
    pub metrics_endpoint: Url,
    /// Full OTLP/HTTP logs URL, such as Clio's `/v1/logs`.
    pub logs_endpoint: Url,
    /// Represent cumulative counter snapshots as gauges for Clio's metrics store.
    pub clio_metrics: bool,
    /// Maximum accepted compressed object bytes.
    pub maximum_object_bytes: usize,
    /// Carrack control-plane base URL.
    pub control_endpoint: Url,
    /// Hawk operator bearer used only for receipt queries and watermarks.
    pub control_token: String,
    /// Registered regional telemetry pool.
    pub telemetry_pool_id: String,
    /// Monotonic Hawk importer generation.
    pub importer_generation: u64,
}

/// One timer-run result.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FetchReport {
    /// Objects imported during this run.
    pub imported: u64,
    /// Already imported objects whose remote deletion was retried.
    pub resumed: u64,
    /// Exact downloaded bytes.
    pub bytes: u64,
}

/// Idempotent single-concurrency telemetry fetcher.
pub struct ObjectFetcher {
    config: FetchConfig,
    credentials: Credentials,
    object_client: Client,
    service_client: Client,
}

impl ObjectFetcher {
    /// Creates a fetcher with bounded HTTP timeouts.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe configuration or HTTP client setup.
    pub fn new(config: FetchConfig, credentials: Credentials) -> Result<Self, Error> {
        if config.bucket.is_empty()
            || config.prefix.trim_matches('/').is_empty()
            || !valid_direct_object_endpoint(&config.endpoint)
            || !supports_direct_r2(&[Delete, List, Read, Stat])
            || config.maximum_object_bytes == 0
            || u64::try_from(config.maximum_object_bytes).map_or(true, |maximum| {
                direct_r2_maximum_object_bytes()
                    .is_none_or(|driver_maximum| maximum > driver_maximum)
            })
            || config.control_endpoint.scheme() != "https"
            || config.control_token.len() < 32
            || config.telemetry_pool_id.is_empty()
            || config.importer_generation == 0
        {
            return Err(Error::InvalidConfig);
        }
        fs::create_dir_all(&config.directory)?;
        Ok(Self {
            config,
            credentials,
            object_client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(30))
                .build()?,
            service_client: Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(30))
                .build()?,
        })
    }

    /// Lists and consumes every currently visible object.
    ///
    /// # Errors
    ///
    /// Returns on the first unverified object without deleting it remotely.
    pub async fn run(&self) -> Result<FetchReport, Error> {
        let mut report = FetchReport::default();
        let mut continuation = None;
        loop {
            let page = self.list(continuation.as_deref()).await?;
            for object in page.contents {
                let expected = encoded_hash(safe_name(&object.key)?)?;
                let outcome = self
                    .consume(&object.key, object.size, expected, true)
                    .await?;
                report.bytes = report.bytes.saturating_add(object.size);
                match outcome {
                    Outcome::Imported => report.imported = report.imported.saturating_add(1),
                    Outcome::Resumed => report.resumed = report.resumed.saturating_add(1),
                }
            }
            if !page.is_truncated {
                break;
            }
            continuation = page.next_continuation_token;
            if continuation.is_none() {
                return Err(Error::InvalidListing);
            }
        }
        Ok(report)
    }

    /// Imports control-plane-indexed receipts, acknowledges Hawk durability,
    /// and only then deletes the exact R2 object.
    ///
    /// # Errors
    ///
    /// Returns before remote deletion when receipt lookup, integrity
    /// verification, OTLP import, durable recovery state, or watermark
    /// acknowledgement fails for a signal. The other signal is still attempted.
    pub async fn run_receipts(&self) -> Result<FetchReport, Error> {
        let mut report = FetchReport::default();
        self.cleanup_imported_cache()?;
        let mut first_error = None;
        for signal in ["metrics", "logs"] {
            if let Err(error) = self.import_signal(signal, &mut report).await {
                eprintln!("{}", import_failure(signal, &error));
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(report), Err)
    }

    async fn import_signal(&self, signal: &str, report: &mut FetchReport) -> Result<(), Error> {
        self.resume_pending_deletes(signal).await?;
        let mut cursor = self.watermark_cursor(signal).await?;
        loop {
            let page = self.receipt_page(signal, cursor.as_deref()).await?;
            for receipt in &page.receipts {
                let outcome = self
                    .consume(
                        &receipt.object_key,
                        receipt.stored_bytes,
                        &receipt.stored_sha256_hex,
                        false,
                    )
                    .await?;
                let pending = self.pending_delete_path(&receipt.telemetry_batch_id);
                atomic_store(&pending, &serde_json::to_vec(receipt)?)?;
                self.acknowledge(receipt).await?;
                self.delete(&receipt.object_key).await?;
                self.cleanup_imported(receipt)?;
                fs::remove_file(pending)?;
                report.bytes = report.bytes.saturating_add(receipt.stored_bytes);
                match outcome {
                    Outcome::Imported => report.imported = report.imported.saturating_add(1),
                    Outcome::Resumed => report.resumed = report.resumed.saturating_add(1),
                }
            }
            cursor = page.next_cursor;
            if cursor.is_none() || page.receipts.is_empty() {
                break;
            }
        }
        Ok(())
    }

    fn pending_delete_path(&self, batch_id: &str) -> PathBuf {
        self.config
            .directory
            .join(format!("{batch_id}.delete-pending"))
    }

    async fn resume_pending_deletes(&self, signal: &str) -> Result<(), Error> {
        let mut paths = fs::read_dir(&self.config.directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "delete-pending")
            })
            .collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            let receipt: TelemetryReceipt = serde_json::from_slice(&fs::read(&path)?)?;
            if receipt.signal_kind != signal {
                continue;
            }
            self.acknowledge(&receipt).await?;
            self.delete(&receipt.object_key).await?;
            self.cleanup_imported(&receipt)?;
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn cleanup_imported_cache(&self) -> Result<(), Error> {
        let mut markers = fs::read_dir(&self.config.directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".otlp.pb.gz.sealed.imported"))
            })
            .collect::<Vec<_>>();
        markers.sort();
        for marker in markers {
            let marker_name = marker
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(Error::LocalConflict)?;
            let name = marker_name
                .strip_suffix(".imported")
                .ok_or(Error::LocalConflict)?;
            let expected_sha256 = encoded_hash(safe_name(name)?)?;
            self.cleanup_imported_name(name, expected_sha256)?;
        }
        Ok(())
    }

    fn cleanup_imported(&self, receipt: &TelemetryReceipt) -> Result<(), Error> {
        let name = safe_name(&receipt.object_key)?;
        if encoded_hash(name)? != receipt.stored_sha256_hex {
            return Err(Error::LocalConflict);
        }
        self.cleanup_imported_name(name, &receipt.stored_sha256_hex)
    }

    fn cleanup_imported_name(&self, name: &str, expected_sha256: &str) -> Result<(), Error> {
        cleanup_imported_pair(&self.config.directory, name, expected_sha256)
    }

    async fn list(&self, continuation: Option<&str>) -> Result<ListPage, Error> {
        let mut url = object_url(&self.config.endpoint, &self.config.bucket, "")?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("list-type", "2");
            query.append_pair("prefix", self.config.prefix.trim_matches('/'));
            if let Some(token) = continuation {
                query.append_pair("continuation-token", token);
            }
        }
        let response = signed_request(
            &self.object_client,
            &self.credentials,
            Method::GET,
            url,
            &[],
            empty_hash(),
        )?
        .send()
        .await?;
        if response.status() != StatusCode::OK {
            return Err(Error::RemoteStatus(response.status()));
        }
        let bytes = response.bytes().await?;
        if bytes.len() > 1024 * 1024 {
            return Err(Error::InvalidListing);
        }
        Ok(quick_xml::de::from_reader(bytes.as_ref())?)
    }

    async fn consume(
        &self,
        key: &str,
        listed_size: u64,
        expected_sha256: &str,
        delete_after: bool,
    ) -> Result<Outcome, Error> {
        let name = safe_name(key)?;
        let sha256 = encoded_hash(name)?;
        if sha256 != expected_sha256 {
            return Err(Error::RemoteIntegrity);
        }
        let final_path = self.config.directory.join(name);
        let marker = final_path.with_file_name(format!("{name}.imported"));
        let rejection = final_path.with_file_name(format!("{name}.rejected"));
        if rejection.try_exists()? {
            return Err(Error::PreviouslyRejected);
        }
        let outcome = if marker.exists() {
            Outcome::Resumed
        } else {
            let url = object_url(&self.config.endpoint, &self.config.bucket, key)?;
            let head = signed_request(
                &self.object_client,
                &self.credentials,
                Method::HEAD,
                url.clone(),
                &[],
                empty_hash(),
            )?
            .send()
            .await?;
            let head_bytes = head
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok());
            if head.status() != StatusCode::OK
                || head_bytes != Some(listed_size)
                || head
                    .headers()
                    .get("x-amz-meta-sha256")
                    .and_then(|value| value.to_str().ok())
                    != Some(sha256)
            {
                return Err(Error::RemoteIntegrity);
            }
            let get = signed_request(
                &self.object_client,
                &self.credentials,
                Method::GET,
                url,
                &[],
                empty_hash(),
            )?
            .send()
            .await?;
            if get.status() != StatusCode::OK {
                return Err(Error::RemoteStatus(get.status()));
            }
            let compressed = get.bytes().await?;
            if compressed.len() > self.config.maximum_object_bytes
                || u64::try_from(compressed.len()).ok() != Some(listed_size)
                || hex::encode(Sha256::digest(&compressed)) != sha256
            {
                return Err(Error::RemoteIntegrity);
            }
            let signal = validate_envelope(name, &compressed, self.config.maximum_object_bytes)?;
            atomic_store(&final_path, &compressed)?;
            let endpoint = match signal {
                Signal::Metrics => self.config.metrics_endpoint.clone(),
                Signal::Logs => self.config.logs_endpoint.clone(),
            };
            let outgoing = if matches!(signal, Signal::Metrics) && self.config.clio_metrics {
                clio_metrics_body(&compressed, self.config.maximum_object_bytes)?.into()
            } else {
                compressed
            };
            let import = self
                .service_client
                .post(endpoint)
                .timeout(Duration::from_secs(30))
                .header("content-type", "application/x-protobuf")
                .header("content-encoding", "gzip")
                .body(outgoing)
                .send()
                .await?;
            let acknowledgment = check_import_response(signal, import).await;
            if let Err(Error::ImportRejected(count)) = &acknowledgment {
                // A partial success may already have applied some data. Preserve
                // the source and stop automatic replay of this exact batch.
                atomic_store(&rejection, count.to_string().as_bytes())?;
            }
            acknowledgment?;
            atomic_store(&marker, sha256.as_bytes())?;
            Outcome::Imported
        };
        if delete_after {
            self.delete(key).await?;
        }
        Ok(outcome)
    }

    async fn delete(&self, key: &str) -> Result<(), Error> {
        let url = object_url(&self.config.endpoint, &self.config.bucket, key)?;
        let response = signed_request(
            &self.object_client,
            &self.credentials,
            Method::DELETE,
            url,
            &[],
            empty_hash(),
        )?
        .send()
        .await?;
        if !response.status().is_success() {
            return Err(Error::RemoteStatus(response.status()));
        }
        Ok(())
    }

    async fn receipt_page(&self, signal: &str, cursor: Option<&str>) -> Result<ReceiptPage, Error> {
        let mut url = self
            .config
            .control_endpoint
            .join("api/v1/telemetry/receipts")
            .map_err(|_| Error::InvalidConfig)?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("telemetry_pool_id", &self.config.telemetry_pool_id);
            query.append_pair("signal_kind", signal);
            query.append_pair("limit", "50");
            if let Some(value) = cursor {
                query.append_pair("cursor", value);
            }
        }
        let response = self
            .service_client
            .get(url)
            .bearer_auth(&self.config.control_token)
            .send()
            .await?;
        if response.status() != StatusCode::OK {
            return Err(Error::ControlStatus(response.status()));
        }
        Ok(response.json().await?)
    }

    async fn watermark_cursor(&self, signal: &str) -> Result<Option<String>, Error> {
        let url = self
            .config
            .control_endpoint
            .join("api/v1/telemetry/watermarks")
            .map_err(|_| Error::InvalidConfig)?;
        let response = self
            .service_client
            .get(url)
            .bearer_auth(&self.config.control_token)
            .send()
            .await?;
        if response.status() != StatusCode::OK {
            return Err(Error::ControlStatus(response.status()));
        }
        let page: WatermarkPage = response.json().await?;
        Ok(page
            .hawk_telemetry_watermarks
            .into_iter()
            .find(|watermark| {
                watermark.telemetry_pool_id == self.config.telemetry_pool_id
                    && watermark.signal_kind == signal
            })
            .map(|watermark| {
                format!(
                    "{}:{}",
                    watermark.sample_ended_at_ms, watermark.telemetry_batch_id
                )
            }))
    }

    async fn acknowledge(&self, receipt: &TelemetryReceipt) -> Result<(), Error> {
        let url = self
            .config
            .control_endpoint
            .join("api/v1/telemetry:hawk-watermark")
            .map_err(|_| Error::InvalidConfig)?;
        let response = self
            .service_client
            .post(url)
            .bearer_auth(&self.config.control_token)
            .json(&serde_json::json!({
                "telemetry_pool_id": self.config.telemetry_pool_id,
                "signal_kind": receipt.signal_kind,
                "telemetry_batch_id": receipt.telemetry_batch_id,
                "object_key": receipt.object_key,
                "stored_sha256_hex": receipt.stored_sha256_hex,
                "importer_generation": self.config.importer_generation,
                "imported_at_ms": chrono::Utc::now().timestamp_millis(),
            }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(Error::ControlStatus(response.status()));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct ReceiptPage {
    receipts: Vec<TelemetryReceipt>,
    next_cursor: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct TelemetryReceipt {
    telemetry_batch_id: String,
    signal_kind: String,
    object_key: String,
    stored_bytes: u64,
    stored_sha256_hex: String,
}

#[derive(Deserialize)]
struct WatermarkPage {
    hawk_telemetry_watermarks: Vec<TelemetryWatermark>,
}

#[derive(Deserialize)]
struct TelemetryWatermark {
    telemetry_pool_id: String,
    signal_kind: String,
    telemetry_batch_id: String,
    sample_ended_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ListPage {
    #[serde(default)]
    contents: Vec<ListObject>,
    #[serde(default)]
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ListObject {
    key: String,
    size: u64,
}

#[derive(Clone, Copy)]
enum Signal {
    Metrics,
    Logs,
}

async fn check_import_response(
    signal: Signal,
    mut response: reqwest::Response,
) -> Result<(), Error> {
    if !response.status().is_success() {
        return Err(Error::ImportStatus(response.status()));
    }
    // Some existing OTLP sinks return a bare success status.
    let protobuf = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split(';').next().is_some_and(|media_type| {
                media_type
                    .trim()
                    .eq_ignore_ascii_case("application/x-protobuf")
            })
        });
    if !protobuf {
        return Ok(());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > MAX_OTLP_ACK_BYTES.saturating_sub(body.len()) {
            return Err(Error::OversizedImportResponse);
        }
        body.extend_from_slice(&chunk);
    }
    validate_import_ack(signal, &body)
}

fn validate_import_ack(signal: Signal, body: &[u8]) -> Result<(), Error> {
    let rejected = match signal {
        Signal::Metrics => ExportMetricsServiceResponse::decode(body)?
            .partial_success
            .map_or(0, |ack| ack.rejected_data_points),
        Signal::Logs => ExportLogsServiceResponse::decode(body)?
            .partial_success
            .map_or(0, |ack| ack.rejected_log_records),
    };
    if rejected != 0 {
        return Err(Error::ImportRejected(rejected));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Outcome {
    Imported,
    Resumed,
}

fn safe_name(key: &str) -> Result<&str, Error> {
    if key
        .split('/')
        .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
    {
        return Err(Error::InvalidObjectName);
    }
    let name = key.rsplit('/').next().ok_or(Error::InvalidObjectName)?;
    if name.is_empty()
        || name.contains("..")
        || !name.ends_with(".otlp.pb.gz.sealed")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidObjectName);
    }
    Ok(name)
}

fn encoded_hash(name: &str) -> Result<&str, Error> {
    name.strip_suffix(".otlp.pb.gz.sealed")
        .and_then(|stem| stem.rsplit('-').next())
        .filter(|hash| hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or(Error::InvalidObjectName)
}

fn decode_gzip(compressed: &[u8], maximum: usize) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    GzDecoder::new(compressed)
        .take(u64::try_from(maximum).map_err(|_| Error::InvalidEnvelope)? + 1)
        .read_to_end(&mut body)?;
    if body.len() > maximum {
        return Err(Error::InvalidEnvelope);
    }
    Ok(body)
}

fn clio_metrics_body(compressed: &[u8], maximum: usize) -> Result<Vec<u8>, Error> {
    let body = decode_gzip(compressed, maximum)?;
    let mut request = ExportMetricsServiceRequest::decode(body.as_slice())?;
    for resource in &mut request.resource_metrics {
        for scope in &mut resource.scope_metrics {
            for metric in &mut scope.metrics {
                if let Some(metric::Data::Sum(sum)) = &mut metric.data
                    && sum.aggregation_temporality == AggregationTemporality::Cumulative as i32
                {
                    let mut data_points = std::mem::take(&mut sum.data_points);
                    for point in &mut data_points {
                        point.start_time_unix_nano = 0;
                    }
                    metric.data = Some(metric::Data::Gauge(Gauge { data_points }));
                }
            }
        }
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&request.encode_to_vec())?;
    Ok(encoder.finish()?)
}

fn validate_envelope(name: &str, compressed: &[u8], maximum: usize) -> Result<Signal, Error> {
    let body = decode_gzip(compressed, maximum)?;
    if name.contains("-metrics-") {
        ExportMetricsServiceRequest::decode(body.as_slice())?;
        Ok(Signal::Metrics)
    } else if name.contains("-logs-") {
        ExportLogsServiceRequest::decode(body.as_slice())?;
        Ok(Signal::Logs)
    } else {
        Err(Error::InvalidObjectName)
    }
}

fn atomic_store(path: &std::path::Path, body: &[u8]) -> Result<(), Error> {
    if path.exists() {
        if fs::read(path)? == body {
            return Ok(());
        }
        return Err(Error::LocalConflict);
    }
    let partial = path.with_extension("partial");
    if partial.exists() {
        if fs::read(&partial)? == body {
            fs::rename(&partial, path)?;
            fs::File::open(path.parent().ok_or(Error::LocalConflict)?)?.sync_all()?;
            return Ok(());
        }
        fs::remove_file(&partial)?;
    }
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&partial)?;
    std::io::Write::write_all(&mut file, body)?;
    file.sync_all()?;
    fs::rename(partial, path)?;
    fs::File::open(path.parent().ok_or(Error::LocalConflict)?)?.sync_all()?;
    Ok(())
}

fn cleanup_imported_pair(
    directory: &std::path::Path,
    name: &str,
    expected_sha256: &str,
) -> Result<(), Error> {
    let body = directory.join(name);
    let marker = body.with_file_name(format!("{name}.imported"));
    if marker.exists() && fs::read(&marker)? != expected_sha256.as_bytes() {
        return Err(Error::LocalConflict);
    }
    if body.exists() && hex::encode(Sha256::digest(fs::read(&body)?)) != expected_sha256 {
        return Err(Error::LocalConflict);
    }
    if body.exists() {
        fs::remove_file(&body)?;
    }
    if marker.exists() {
        fs::remove_file(&marker)?;
    }
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

fn empty_hash() -> String {
    hex::encode(Sha256::digest([]))
}

/// Fetch or import failure. The remote object is retained for every error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Configuration is unsafe or unbounded.
    #[error("invalid fetch configuration")]
    InvalidConfig,
    /// S3 listing is malformed, oversized, or pagination is incomplete.
    #[error("invalid S3 object listing")]
    InvalidListing,
    /// Object key or content-addressed filename is unsafe.
    #[error("invalid telemetry object name")]
    InvalidObjectName,
    /// HEAD, size, metadata, or body hash differs.
    #[error("remote telemetry integrity verification failed")]
    RemoteIntegrity,
    /// Decompressed protobuf is invalid or exceeds its bound.
    #[error("invalid OTLP envelope")]
    InvalidEnvelope,
    /// Existing local file differs from the immutable remote body.
    #[error("local immutable telemetry object conflict")]
    LocalConflict,
    /// Object storage returned an unsuccessful status.
    #[error("remote object request returned {0}")]
    RemoteStatus(StatusCode),
    /// The OTLP endpoint returned an unsuccessful import status.
    #[error("OTLP import returned {0}")]
    ImportStatus(StatusCode),
    /// The sink did not accept every record in the batch.
    #[error("OTLP acknowledgment reports {0} rejected records or data points")]
    ImportRejected(i64),
    /// An earlier partial success parked this batch for operator investigation.
    #[error("OTLP batch is parked after a partial acknowledgment")]
    PreviouslyRejected,
    /// The OTLP protobuf acknowledgment exceeded the response bound.
    #[error("OTLP acknowledgment exceeded the response limit")]
    OversizedImportResponse,
    /// Carrack control plane rejected a query or watermark.
    #[error("Carrack control plane returned {0}")]
    ControlStatus(StatusCode),
    /// Relay signing or URL construction failed.
    #[error(transparent)]
    Relay(#[from] crate::relay::Error),
    /// Local I/O failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// HTTP transport failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// S3 XML decoding failed.
    #[error(transparent)]
    Xml(#[from] quick_xml::DeError),
    /// OTLP protobuf decoding failed.
    #[error(transparent)]
    Protobuf(#[from] prost::DecodeError),
    /// Local durable receipt JSON is invalid.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

fn import_failure(signal: &str, error: &Error) -> serde_json::Value {
    let code = match error {
        Error::RemoteStatus(_) => "remote_status",
        Error::ImportStatus(_) => "import_status",
        Error::ControlStatus(_) => "control_status",
        Error::ImportRejected(_) => "import_rejected",
        Error::PreviouslyRejected => "previously_rejected",
        Error::OversizedImportResponse => "oversized_ack",
        Error::RemoteIntegrity => "remote_integrity",
        Error::InvalidEnvelope => "invalid_envelope",
        Error::LocalConflict => "local_conflict",
        Error::InvalidConfig => "invalid_config",
        Error::InvalidListing => "invalid_listing",
        Error::InvalidObjectName => "invalid_object_name",
        Error::Relay(_) => "relay",
        Error::Io(_) => "io",
        Error::Http(e) if e.is_timeout() => "timeout",
        Error::Http(_) => "http",
        Error::Xml(_) => "xml",
        Error::Protobuf(_) => "protobuf",
        Error::Json(_) => "json",
    };
    let mut event = serde_json::json!({"event":"telemetry_import","signal":signal,"outcome":"failed","code":code});
    match error {
        Error::RemoteStatus(s) | Error::ImportStatus(s) | Error::ControlStatus(s) => {
            event["status"] = serde_json::json!(s.as_u16());
        }
        Error::ImportRejected(n) => event["rejected"] = serde_json::json!(n),
        _ => (),
    }
    event
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn import_failure_preserves_signal_and_partial_ack_without_raw_errors() {
        let event = import_failure("logs", &Error::ImportRejected(4));
        assert_eq!(event["signal"], "logs");
        assert_eq!(event["rejected"], 4);
        assert_eq!(event["code"], "import_rejected");
        assert_eq!(
            import_failure("metrics", &Error::PreviouslyRejected)["code"],
            "previously_rejected"
        );
        assert!(
            !import_failure("logs", &Error::Io(std::io::Error::other("private")))
                .to_string()
                .contains("private")
        );
    }

    #[test]
    fn clio_preserves_counter_snapshot_values_and_existing_delta_sums() {
        use opentelemetry_proto::tonic::metrics::v1::{
            Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum, number_data_point,
        };

        let request = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                scope_metrics: vec![ScopeMetrics {
                    metrics: [
                        AggregationTemporality::Cumulative,
                        AggregationTemporality::Delta,
                    ]
                    .into_iter()
                    .map(|temporality| Metric {
                        data: Some(metric::Data::Sum(Sum {
                            aggregation_temporality: temporality as i32,
                            is_monotonic: true,
                            data_points: vec![NumberDataPoint {
                                start_time_unix_nano: 1,
                                time_unix_nano: 2,
                                value: Some(number_data_point::Value::AsInt(42)),
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    })
                    .collect(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&request.encode_to_vec()).unwrap();
        let compressed = encoder.finish().unwrap();
        let outgoing = clio_metrics_body(&compressed, 1024).unwrap();
        let decoded =
            ExportMetricsServiceRequest::decode(decode_gzip(&outgoing, 1024).unwrap().as_slice())
                .unwrap();
        let metrics = &decoded.resource_metrics[0].scope_metrics[0].metrics;
        let Some(metric::Data::Gauge(gauge)) = &metrics[0].data else {
            panic!("expected a gauge snapshot");
        };
        assert_eq!(gauge.data_points[0].start_time_unix_nano, 0);
        assert_eq!(gauge.data_points[0].time_unix_nano, 2);
        assert_eq!(
            gauge.data_points[0].value,
            Some(number_data_point::Value::AsInt(42))
        );
        assert_eq!(
            metrics[1],
            request.resource_metrics[0].scope_metrics[0].metrics[1]
        );
    }

    #[test]
    fn accepts_empty_otlp_ack_and_rejects_partial_success() {
        for signal in [Signal::Logs, Signal::Metrics] {
            assert!(validate_import_ack(signal, &[]).is_ok());
            assert!(matches!(
                validate_import_ack(signal, &[0x0a, 0x02, 0x08, 0x01]),
                Err(Error::ImportRejected(1))
            ));
            assert!(matches!(
                validate_import_ack(signal, &[0x0a]),
                Err(Error::Protobuf(_))
            ));
        }
    }

    #[test]
    fn parses_paginated_s3_listing() {
        let page: ListPage = quick_xml::de::from_str(
            "<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>telemetry/a.otlp.pb.gz.sealed</Key><Size>42</Size></Contents><NextContinuationToken>next</NextContinuationToken></ListBucketResult>",
        )
        .unwrap();
        assert!(page.is_truncated);
        assert_eq!(page.contents[0].size, 42);
        assert_eq!(page.next_continuation_token.as_deref(), Some("next"));
    }

    #[test]
    fn rejects_path_traversal_and_missing_hash() {
        assert!(safe_name("prefix/../bad.otlp.pb.gz.sealed").is_err());
        assert!(encoded_hash("host-metrics-1-2-bad.otlp.pb.gz.sealed").is_err());
    }

    #[test]
    fn imported_cache_cleanup_removes_only_verified_pairs() {
        let directory = tempdir().unwrap();
        let body = b"verified compressed telemetry";
        let digest = hex::encode(Sha256::digest(body));
        let name = format!("host-metrics-1-2-{digest}.otlp.pb.gz.sealed");
        let body_path = directory.path().join(&name);
        let marker_path = directory.path().join(format!("{name}.imported"));
        fs::write(&body_path, body).unwrap();
        fs::write(&marker_path, digest.as_bytes()).unwrap();

        cleanup_imported_pair(directory.path(), &name, &digest).unwrap();

        assert!(!body_path.exists());
        assert!(!marker_path.exists());
    }

    #[test]
    fn imported_cache_cleanup_preserves_conflicting_body() {
        let directory = tempdir().unwrap();
        let expected = hex::encode(Sha256::digest(b"expected"));
        let name = format!("host-logs-1-2-{expected}.otlp.pb.gz.sealed");
        let body_path = directory.path().join(&name);
        let marker_path = directory.path().join(format!("{name}.imported"));
        fs::write(&body_path, b"different").unwrap();
        fs::write(&marker_path, expected.as_bytes()).unwrap();

        assert!(cleanup_imported_pair(directory.path(), &name, &expected).is_err());
        assert!(body_path.exists());
        assert!(marker_path.exists());
    }
}
