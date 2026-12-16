//! Execute one complete finite catalog scan from a control-plane-frozen spec.

use anyhow::{Context as _, Result, bail};
use carrack_transfer::catalog_artifact::{
    FetchConfig, ProxyFetchConfig, ProxyPublishConfig, PublishConfig, PublishReceipt,
    fetch_predecessor, fetch_predecessor_via_proxy, publish, publish_via_proxy,
};
use carrack_transfer::catalog_delta::{DeltaLimits, diff_canonical_manifests};
use carrack_transfer::catalog_list::{ListConfig, list_to_inventory};
use carrack_transfer::catalog_run::CatalogRunSpec;
use carrack_transfer::s3::Credentials;
use carrack_transfer::snapshot::{
    CATALOG_DELTA_SCHEMA, CATALOG_SNAPSHOT_SCHEMA, CatalogArtifactReport, CatalogVersionReport,
    ExternalSealLimits, seal_inventory_external,
};
use chrono::DateTime;
use clap::Parser;
use hickory_resolver::{
    TokioResolver,
    config::{CLOUDFLARE, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, Url};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const CLOUDFLARE_CONTAINER_CA: &str = "/etc/cloudflare/certs/cloudflare-containers-ca.crt";

#[derive(Debug, Parser)]
#[command(about = "Run one exact bounded catalog scan and publish its immutable artifacts")]
struct Arguments {
    /// Exact JSON task specification file obtained from the control plane.
    #[arg(
        long,
        conflicts_with_all = ["spec_stdin", "spec_env"],
        required_unless_present_any = ["spec_stdin", "spec_env"]
    )]
    spec: Option<PathBuf>,
    /// Read the exact JSON task specification from standard input.
    #[arg(long, conflicts_with_all = ["spec", "spec_env"])]
    spec_stdin: bool,
    /// Read the exact JSON task specification from this environment variable.
    #[arg(
        long,
        conflicts_with_all = ["spec", "spec_stdin"],
        required_unless_present_any = ["spec", "spec_stdin"]
    )]
    spec_env: Option<String>,
    /// D1-recorded SHA-256 of the exact specification bytes.
    #[arg(long)]
    expected_spec_sha256_hex: String,
    /// R2 S3-compatible endpoint supplied by the regional runtime binding.
    #[arg(long, env = "CARRACK_R2_ENDPOINT")]
    r2_endpoint: Url,
    /// R2 signing Region.
    #[arg(long, default_value = "auto")]
    r2_region: String,
    /// New task-owned local work directory.
    #[arg(long)]
    work_directory: PathBuf,
    /// New JSON result file submitted through the task result API.
    #[arg(long)]
    result_output: PathBuf,
    /// Scoped control-plane callback URL for this dispatch.
    #[arg(long)]
    callback_url: Option<Url>,
    /// Scoped Worker artifact endpoint backed by the selected regional R2 binding.
    #[arg(long, env = "CARRACK_ARTIFACT_PROXY_URL")]
    artifact_proxy_url: Option<Url>,
}

#[tokio::main]
async fn main() {
    let arguments = Arguments::parse();
    if let Err(error) = run(&arguments).await {
        let message = sanitize_failure(&format!("{error:#}"));
        let failure = FailureCallback {
            schema_id: "carrack-catalog-container-failure/v1",
            status: "failed",
            error_code: "catalog_runner_failed",
            message: &message,
        };
        if let Some(callback_url) = &arguments.callback_url {
            match build_http_client() {
                Ok(client) => {
                    if let Err(callback_error) =
                        submit_callback(&client, callback_url, &failure).await
                    {
                        eprintln!("catalog failure callback failed: {callback_error:#}");
                    }
                }
                Err(client_error) => {
                    eprintln!("catalog failure callback client failed: {client_error}");
                }
            }
        }
        if let Ok(failure_json) = serde_json::to_string(&failure) {
            println!("{failure_json}");
        }
        eprintln!("catalog scan failed: {error:#}");
        std::process::exit(1);
    }
}

#[derive(Serialize)]
struct FailureCallback<'a> {
    schema_id: &'static str,
    status: &'static str,
    error_code: &'static str,
    message: &'a str,
}

async fn run(arguments: &Arguments) -> Result<()> {
    let spec_bytes = read_spec(arguments)?;
    let spec = CatalogRunSpec::parse_exact(&spec_bytes, &arguments.expected_spec_sha256_hex)
        .context("validate exact task spec")?;
    let runtime_limit = std::time::Duration::from_millis(spec.runtime_limit_ms);
    tokio::time::timeout(runtime_limit, execute(arguments, spec))
        .await
        .context("catalog scan exceeded its frozen runtime limit")?
}

#[expect(
    clippy::too_many_lines,
    reason = "the finite scan keeps its ordered fail-closed phases visible in one coordinator"
)]
async fn execute(arguments: &Arguments, spec: CatalogRunSpec) -> Result<()> {
    let plan = spec.plan().context("plan immutable artifact identities")?;
    create_work_directory(&arguments.work_directory)?;
    reject_existing_output(&arguments.result_output)?;

    let client = build_http_client()?;
    let source_credentials = if spec.sync_policy.unsigned {
        None
    } else {
        Some(Credentials::from_source_env().context("load source credentials")?)
    };
    let r2_credentials = Credentials::from_env().context("load regional R2 credentials")?;
    let inventory = arguments.work_directory.join("inventory.jsonl");
    let snapshot = arguments.work_directory.join("snapshot.jsonl");
    let snapshot_zstd = arguments.work_directory.join("snapshot.jsonl.zst");
    let list = list_to_inventory(
        &client,
        source_credentials.as_ref(),
        &ListConfig {
            endpoint: Url::parse(&spec.sync_policy.endpoint)?,
            region: spec.sync_policy.signing_region.clone(),
            bucket: spec.source_bucket.clone(),
            prefix: spec.sync_policy.prefix.clone(),
            expected_bucket_owner: spec.sync_policy.expected_bucket_owner.clone(),
            requester_pays: spec.sync_policy.requester_pays,
            expected_scope_digest_hex: spec.source_scope_digest_hex.clone(),
            maximum_pages: spec.maximum_listed_pages,
            maximum_objects: spec.maximum_listed_objects,
            maximum_network_bytes: spec.maximum_network_bytes,
            maximum_inventory_bytes: spec.maximum_temporary_bytes,
        },
        &inventory,
    )
    .await
    .context("complete source LIST")?;
    let observation = seal_inventory_external(
        &inventory,
        &arguments.work_directory.join("sort"),
        &snapshot,
        &spec.dataset_id,
        &spec.source_bucket,
        &spec.sync_policy.prefix,
        &list.observed_at,
        list.list_requests,
        true,
        ExternalSealLimits {
            maximum_objects: spec.maximum_listed_objects,
            maximum_memory_bytes: spec.maximum_memory_bytes,
            maximum_temporary_bytes: spec.maximum_temporary_bytes,
        },
    )
    .context("seal canonical snapshot")?;

    let mut remaining_network = spec
        .maximum_network_bytes
        .checked_sub(list.network_bytes)
        .context("LIST exhausted task network ceiling")?;
    let delta_summary = if let Some(predecessor) = &spec.predecessor_snapshot {
        let predecessor_zstd = arguments.work_directory.join("predecessor.jsonl.zst");
        let predecessor_manifest = arguments.work_directory.join("predecessor.jsonl");
        let receipt = if let Some(endpoint) = &arguments.artifact_proxy_url {
            let bearer = std::env::var("CARRACK_ARTIFACT_PROXY_TOKEN")
                .context("load scoped artifact proxy token")?;
            fetch_predecessor_via_proxy(
                &client,
                &bearer,
                &ProxyFetchConfig {
                    endpoint: endpoint.clone(),
                    bucket: predecessor.bucket.clone(),
                    object_key: predecessor.object_key.clone(),
                    schema_id: predecessor.schema_id.clone(),
                    compressed_bytes: predecessor.compressed_bytes,
                    compressed_sha256_hex: predecessor.artifact_sha256_hex.clone(),
                    maximum_decoded_bytes: spec.maximum_temporary_bytes,
                    maximum_network_bytes: remaining_network,
                },
                &predecessor_zstd,
                &predecessor_manifest,
            )
            .await
        } else {
            fetch_predecessor(
                &client,
                &r2_credentials,
                &FetchConfig {
                    endpoint: arguments.r2_endpoint.clone(),
                    region: arguments.r2_region.clone(),
                    bucket: predecessor.bucket.clone(),
                    object_key: predecessor.object_key.clone(),
                    compressed_bytes: predecessor.compressed_bytes,
                    compressed_sha256_hex: predecessor.artifact_sha256_hex.clone(),
                    maximum_decoded_bytes: spec.maximum_temporary_bytes,
                    maximum_network_bytes: remaining_network,
                },
                &predecessor_zstd,
                &predecessor_manifest,
            )
            .await
        }
        .context("restore verified predecessor")?;
        remaining_network = remaining_network
            .checked_sub(receipt.network_bytes)
            .context("predecessor exhausted task network ceiling")?;
        let delta_path = arguments.work_directory.join("delta.jsonl");
        let summary = diff_canonical_manifests(
            &predecessor_manifest,
            &snapshot,
            &delta_path,
            DeltaLimits {
                maximum_input_records: spec.maximum_listed_objects,
                maximum_output_bytes: spec.maximum_temporary_bytes,
            },
        )
        .context("generate exact adjacent delta")?;
        if Some(&summary.predecessor_state_root_hex) != spec.predecessor_state_root_hex.as_ref()
            || summary.result_state_root_hex != observation.metadata_sha256
        {
            bail!("adjacent catalog roots disagree with frozen predecessor or sealed snapshot");
        }
        Some((delta_path, summary))
    } else {
        None
    };

    let snapshot_receipt = publish_artifact(
        &client,
        &r2_credentials,
        arguments,
        &spec,
        &plan.snapshot_object_key,
        CATALOG_SNAPSHOT_SCHEMA,
        &snapshot,
        &snapshot_zstd,
        remaining_network,
    )
    .await
    .context("publish snapshot")?;
    remaining_network = remaining_network
        .checked_sub(snapshot_receipt.network_bytes)
        .context("snapshot exhausted task network ceiling")?;
    let delta_receipt =
        if let (Some(key), Some((path, _))) = (&plan.delta_object_key, &delta_summary) {
            Some(
                publish_artifact(
                    &client,
                    &r2_credentials,
                    arguments,
                    &spec,
                    key,
                    CATALOG_DELTA_SCHEMA,
                    path,
                    &arguments.work_directory.join("delta.jsonl.zst"),
                    remaining_network,
                )
                .await
                .context("publish adjacent delta")?,
            )
        } else {
            None
        };

    let (added_count, updated_count, deleted_count) =
        delta_summary
            .as_ref()
            .map_or((observation.objects, 0, 0), |(_, summary)| {
                (
                    summary.added_count,
                    summary.updated_count,
                    summary.deleted_count,
                )
            });
    let report = CatalogVersionReport {
        discovery_run_id: spec.discovery_run_id.clone(),
        generation: spec.catalog_generation,
        sequence: plan.sequence,
        predecessor_sequence: spec.predecessor_sequence,
        predecessor_state_root_hex: spec.predecessor_state_root_hex.clone(),
        state_root_hex: observation.metadata_sha256,
        object_count: observation.objects,
        total_source_bytes: observation.bytes,
        added_count,
        updated_count,
        deleted_count,
        observed_at_ms: u64::try_from(
            DateTime::parse_from_rfc3339(&observation.observed_at)?.timestamp_millis(),
        )
        .context("observation timestamp precedes Unix epoch")?,
        snapshot: artifact_report(&spec, snapshot_receipt),
        delta: delta_receipt.map(|receipt| artifact_report(&spec, receipt)),
    };
    report.validate().context("validate final version report")?;
    write_new_json(&arguments.result_output, &report)?;
    if let Some(callback_url) = &arguments.callback_url {
        submit_callback(&client, callback_url, &report)
            .await
            .context("submit catalog result callback")?;
    }
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "all frozen publication inputs stay explicit"
)]
async fn publish_artifact(
    client: &Client,
    credentials: &Credentials,
    arguments: &Arguments,
    spec: &CatalogRunSpec,
    object_key: &str,
    schema_id: &str,
    source: &Path,
    compressed: &Path,
    maximum_network_bytes: u64,
) -> Result<PublishReceipt> {
    if let Some(endpoint) = &arguments.artifact_proxy_url {
        let bearer = std::env::var("CARRACK_ARTIFACT_PROXY_TOKEN")
            .context("load scoped artifact proxy token")?;
        return Ok(publish_via_proxy(
            client,
            &bearer,
            &ProxyPublishConfig {
                endpoint: endpoint.clone(),
                bucket: spec.storage_bucket.clone(),
                object_key: object_key.to_owned(),
                schema_id: schema_id.to_owned(),
                compression_level: 3,
                maximum_artifact_bytes: spec.maximum_artifact_bytes,
                maximum_network_bytes,
            },
            source,
            compressed,
        )
        .await?);
    }
    Ok(publish(
        client,
        credentials,
        &PublishConfig {
            endpoint: arguments.r2_endpoint.clone(),
            region: arguments.r2_region.clone(),
            bucket: spec.storage_bucket.clone(),
            object_key: object_key.to_owned(),
            schema_id: schema_id.to_owned(),
            compression_level: 3,
            maximum_artifact_bytes: spec.maximum_artifact_bytes,
            maximum_network_bytes,
        },
        source,
        compressed,
    )
    .await?)
}

fn artifact_report(spec: &CatalogRunSpec, receipt: PublishReceipt) -> CatalogArtifactReport {
    let artifact_id = format!(
        "artifact_{}",
        &hex::encode(Sha256::digest(format!(
            "{}\0{}\0{}",
            spec.discovery_run_id, receipt.schema_id, receipt.compressed_sha256_hex
        )))[..40]
    );
    CatalogArtifactReport {
        artifact_id,
        storage_pool_id: spec.storage_pool_id.clone(),
        object_key: receipt.object_key,
        // An S3 ETag is not an R2 object generation. Immutable key and full
        // compressed SHA-256 are the authoritative identity here.
        object_generation: None,
        schema_id: receipt.schema_id,
        compressed_bytes: receipt.compressed_bytes,
        artifact_sha256_hex: receipt.compressed_sha256_hex,
    }
}

fn create_work_directory(path: &Path) -> Result<()> {
    std::fs::create_dir(path)
        .with_context(|| format!("create new work directory {}", path.display()))
}

fn read_spec(arguments: &Arguments) -> Result<Vec<u8>> {
    if arguments.spec_stdin {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(256 * 1_024 + 1)
            .read_to_end(&mut bytes)
            .context("read exact task spec from stdin")?;
        if bytes.len() > 256 * 1_024 {
            bail!("task spec exceeds the stdin ceiling");
        }
        Ok(bytes)
    } else if let Some(path) = &arguments.spec {
        std::fs::read(path).context("read exact task spec")
    } else {
        let name = arguments
            .spec_env
            .as_deref()
            .context("task spec environment variable is absent")?;
        let value = std::env::var(name).context("read exact task spec environment variable")?;
        if value.len() > 256 * 1_024 {
            bail!("task spec exceeds the environment ceiling");
        }
        Ok(value.into_bytes())
    }
}

fn build_http_client() -> Result<Client> {
    let resolver = TokioResolver::builder_with_config(
        ResolverConfig::udp_and_tcp(&CLOUDFLARE),
        TokioRuntimeProvider::default(),
    )
    .build()
    .context("build Cloudflare DNS resolver")?;
    let mut builder = Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .dns_resolver(Arc::new(CloudflareDnsResolver {
            inner: Arc::new(resolver),
        }))
        // Cloudflare Containers can reset long-lived HTTP/2 request bodies on
        // the path to R2. Catalog artifacts are streamed and retried from disk,
        // so prefer the simpler HTTP/1.1 transport for deterministic uploads.
        .http1_only()
        // The lite Container can legitimately need more than one minute to
        // stream a catalog artifact to R2. The task runtime and byte ceilings
        // remain the outer safety bounds; this timeout only prevents one HTTP
        // exchange from hanging indefinitely.
        .timeout(std::time::Duration::from_mins(10));
    let cloudflare_ca = Path::new(CLOUDFLARE_CONTAINER_CA);
    if cloudflare_ca.exists() {
        let pem = std::fs::read(cloudflare_ca).context("read Cloudflare Container CA")?;
        let certificates =
            reqwest::Certificate::from_pem_bundle(&pem).context("parse Cloudflare Container CA")?;
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }
    builder.build().context("build bounded HTTP client")
}

struct CloudflareDnsResolver {
    inner: Arc<TokioResolver>,
}

impl Resolve for CloudflareDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = Arc::clone(&self.inner);
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let lookup = resolver.lookup_ip(name).await.map_err(|error| {
                Box::new(error) as Box<dyn std::error::Error + Send + Sync + 'static>
            })?;
            let addresses: Addrs = Box::new(
                lookup
                    .iter()
                    .map(|address| SocketAddr::new(address, 0))
                    .collect::<Vec<_>>()
                    .into_iter(),
            );
            Ok(addresses)
        })
    }
}

async fn submit_callback(
    client: &Client,
    callback_url: &Url,
    report: &impl Serialize,
) -> Result<()> {
    let token = std::env::var("CARRACK_DISPATCH_CALLBACK_TOKEN")
        .context("load scoped dispatch callback token")?;
    let deadline_ms = std::env::var("CARRACK_DISPATCH_EXPIRES_AT_MS")
        .context("load dispatch callback deadline")?
        .parse::<u64>()
        .context("parse dispatch callback deadline")?;
    let body = serde_json::to_vec(report)?;
    let mut delay_seconds = 1_u64;
    loop {
        let response = client
            .post(callback_url.clone())
            .bearer_auth(&token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.clone())
            .send()
            .await;
        match response {
            Ok(response) if response.status().is_success() => return Ok(()),
            Ok(response) if !response.status().is_server_error() => {
                bail!("control callback was rejected with {}", response.status());
            }
            Ok(response) => {
                eprintln!(
                    "catalog callback retryable status={} delay_seconds={delay_seconds}",
                    response.status()
                );
            }
            Err(error) => {
                eprintln!(
                    "catalog callback transport retry delay_seconds={delay_seconds}: {error}"
                );
            }
        }
        let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(u64::MAX);
        let delay_ms = delay_seconds.saturating_mul(1_000);
        if now_ms.saturating_add(delay_ms) >= deadline_ms {
            bail!("control callback remained unavailable until dispatch expiry");
        }
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        delay_seconds = delay_seconds.saturating_mul(2).min(60);
    }
}

fn sanitize_failure(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_control() {
                ' '
            } else {
                character
            }
        })
        .take(1_024)
        .collect()
}

fn reject_existing_output(path: &Path) -> Result<()> {
    if path.exists() {
        bail!("result output already exists: {}", path.display());
    }
    Ok(())
}

fn write_new_json(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let parent = path.parent().context("result output has no parent")?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".catalog-result-tmp-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)?;
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
