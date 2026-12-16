use crate::ADAPTER_KIND;
use crate::credential::AliyunAccessTokenSource;
use crate::http::{AliyunHttp, Effect, HttpConfig, ProviderFailure};
use crate::model::{
    CompleteFileRequest, CreateFileRequest, CreateFileResponse, CreateFolderRequest,
    DownloadUrlRequest, DownloadUrlResponse, FileRecord, GetUploadUrlRequest, GetUploadUrlResponse,
    ListRequest, ListResponse, PartRequest,
};
use crate::transport::direct_http_client_builder;
use async_trait::async_trait;
use carrack_aliyun_drive_protocol::{
    API_ORIGIN, AliyunCreateOutcome, AliyunSequentialPartTracker, COMPLETE_PATH, CREATE_PATH,
    CreatePartUrls, DOWNLOAD_URL_PATH, ExactNameCandidate, LIST_PATH, MAX_PARTS, UPLOAD_URL_PATH,
    classify_create_response, validate_aliyun_api_origin, validate_file_record,
    validate_upload_url_binding,
};
use carrack_cloud_drive::{
    AdapterCapabilities, AdapterError, CloudDriveAdapter, CloudDriveError, FailureClass,
    ObservedPart, PartBody, PlannedPart, PrepareOutcome, RangeRead, RemoteObject, RemoteStat,
    SessionObservation, SessionState, UploadPlan, UploadSession, UploadedPartReceipt,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

const MAXIMUM_LIST_PAGES: u16 = 10_000;
const MAXIMUM_UPLOAD_PARTS: u32 = MAX_PARTS;
const MAXIMUM_CACHED_DOWNLOAD_URLS: usize = 4_096;
const DOWNLOAD_URL_EXPIRY_MARGIN_MS: i64 = 30_000;

#[cfg(test)]
mod tests;

/// Frozen non-secret Aliyun destination configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AliyunAdapterConfig {
    /// Registered Carrack destination identity.
    pub destination_id: String,
    /// Exact provider drive identity resolved during destination registration.
    pub drive_id: String,
    /// Exact pre-provisioned provider root folder identity.
    pub root_folder_id: String,
    /// Frozen live-canary capability generation.
    pub capabilities: AdapterCapabilities,
    /// Allowed suffixes for short-lived upload and download URL hosts.
    pub allowed_data_host_suffixes: Vec<String>,
    /// Maximum accepted JSON API response body.
    pub maximum_api_response_bytes: u64,
    /// Maximum one-shot verification range returned in memory.
    pub maximum_range_read_bytes: u64,
    /// Maximum pages scanned while resolving one exact path component.
    pub maximum_list_pages: u16,
    /// Requested expiry for one short-lived download URL.
    pub download_url_expiry_seconds: u32,
}

/// Statically compiled Aliyun Drive Open API adapter.
pub struct AliyunAdapter {
    http: AliyunHttp,
    config: AliyunAdapterConfig,
    /// Serializes and caches immutable parent-folder resolution. Aliyun folder
    /// creation is not proven linearizable under concurrent `refuse` calls;
    /// racing the shared prefix can therefore create ambiguous duplicate paths.
    parent_folders: AsyncMutex<HashMap<String, FileRecord>>,
    /// Short-lived download URLs are reused until their expiry instead of
    /// requesting a fresh one per range read; the provider rate-limits the
    /// download-URL API under rapid readback (measured 2026-08-09).
    download_urls: Mutex<HashMap<String, CachedDownloadUrl>>,
    /// Serializes only cache misses so concurrent ranges for one or many files
    /// cannot stampede the rate-limited download-URL API.
    download_url_refresh: AsyncMutex<()>,
}

/// Metadata-only identity returned after the provider accepts an exact drive
/// and root-folder LIST request.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AliyunDestinationRootObservation {
    /// Exact configured provider drive identity.
    pub drive_id: String,
    /// Exact configured provider root-folder identity.
    pub root_folder_id: String,
    /// Domain-separated digest of the exact drive/root tuple.
    pub root_identity_digest_hex: String,
}

/// One signed download URL valid until its requested expiry.
struct CachedDownloadUrl {
    url: String,
    obtained_at_unix_ms: i64,
    expiry_seconds: u32,
}

/// A cached URL is reusable until its requested expiry.
fn download_url_valid(cached: &CachedDownloadUrl, now_unix_ms: i64) -> bool {
    cached
        .obtained_at_unix_ms
        .checked_add(i64::from(cached.expiry_seconds) * 1_000)
        .is_some_and(|expires_at| {
            now_unix_ms
                .checked_add(DOWNLOAD_URL_EXPIRY_MARGIN_MS)
                .is_some_and(|safe_now| safe_now < expires_at)
        })
}

impl AliyunAdapter {
    /// Builds a production adapter pinned to the official API origin.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe identifiers, contradictory bounds, an
    /// unfrozen capability generation, or unsafe data-host suffixes.
    pub fn new(
        config: AliyunAdapterConfig,
        tokens: Arc<dyn AliyunAccessTokenSource>,
    ) -> Result<Self, CloudDriveError> {
        let api_base = validate_aliyun_api_origin(API_ORIGIN, false)
            .map_err(|error| CloudDriveError::InvalidAdapter(error.to_string()))?;
        Self::build(config, tokens, api_base, false)
    }

    /// Probes the exact configured destination root with one bounded read-only
    /// LIST call and returns only metadata-safe identity evidence.
    ///
    /// # Errors
    ///
    /// Rejects provider, authorization, malformed-response, or identity
    /// failures. No folder or object is created.
    pub async fn probe_destination_root(
        &self,
    ) -> Result<AliyunDestinationRootObservation, AdapterError> {
        let response: ListResponse = self
            .http
            .api(
                LIST_PATH,
                &ListRequest {
                    drive_id: &self.config.drive_id,
                    parent_file_id: &self.config.root_folder_id,
                    limit: 1,
                    marker: "",
                    order_by: "name",
                    order_direction: "ASC",
                },
                Effect::Read,
            )
            .await
            .map_err(ProviderFailure::into_adapter)?;
        if response.items.len() > 1 {
            return Err(AdapterError::Rejected(FailureClass::RemoteIdentityChanged));
        }
        if !response.next_marker.is_empty() {
            validate_provider_id(&response.next_marker).map_err(ProviderFailure::into_adapter)?;
        }
        for item in &response.items {
            validate_provider_id(&item.file_id).map_err(ProviderFailure::into_adapter)?;
            if !matches!(item.kind.as_str(), "file" | "folder") || item.effective_name().is_empty()
            {
                return Err(AdapterError::Rejected(FailureClass::RemoteIdentityChanged));
            }
        }
        Ok(AliyunDestinationRootObservation {
            drive_id: self.config.drive_id.clone(),
            root_folder_id: self.config.root_folder_id.clone(),
            root_identity_digest_hex: destination_root_digest(
                &self.config.drive_id,
                &self.config.root_folder_id,
            ),
        })
    }

    #[cfg(test)]
    fn new_for_test(
        config: AliyunAdapterConfig,
        tokens: Arc<dyn AliyunAccessTokenSource>,
        api_base: &str,
    ) -> Result<Self, CloudDriveError> {
        let api_base = validate_aliyun_api_origin(api_base, true)
            .map_err(|error| CloudDriveError::InvalidAdapter(error.to_string()))?;
        Self::build(config, tokens, api_base, true)
    }

    fn build(
        config: AliyunAdapterConfig,
        tokens: Arc<dyn AliyunAccessTokenSource>,
        api_base: Url,
        allow_loopback: bool,
    ) -> Result<Self, CloudDriveError> {
        validate_config(&config)?;
        let client = direct_http_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| {
                CloudDriveError::InvalidAdapter(format!("build Aliyun HTTP client: {error}"))
            })?;
        let maximum_api_response_bytes = usize::try_from(config.maximum_api_response_bytes)
            .map_err(|error| {
                CloudDriveError::InvalidAdapter(format!(
                    "Aliyun API response limit conversion: {error}"
                ))
            })?;
        let http = AliyunHttp::new(HttpConfig {
            client,
            api_base,
            destination_id: config.destination_id.clone(),
            tokens,
            maximum_api_response_bytes,
            maximum_range_read_bytes: config.maximum_range_read_bytes,
            allowed_data_host_suffixes: config.allowed_data_host_suffixes.clone(),
            allow_loopback,
        });
        Ok(Self {
            http,
            config,
            parent_folders: AsyncMutex::new(HashMap::new()),
            download_urls: Mutex::new(HashMap::new()),
            download_url_refresh: AsyncMutex::new(()),
        })
    }

    async fn ensure_parent(&self, key: &str) -> Result<(FileRecord, String), ProviderFailure> {
        let mut components = key.split('/').collect::<Vec<_>>();
        let name = components
            .pop()
            .ok_or_else(|| {
                ProviderFailure::invalid(carrack_cloud_drive::FailureClass::RemoteIdentityChanged)
            })?
            .to_owned();
        let mut cached = self.parent_folders.lock().await;
        let mut parent = root_record(&self.config.root_folder_id);
        let mut prefix = String::new();
        for component in components {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            if let Some(record) = cached.get(&prefix) {
                parent = record.clone();
                continue;
            }
            parent = match self.find_child(&parent.file_id, component).await? {
                Some(record) if record.kind == "folder" => record,
                Some(_) => {
                    return Err(ProviderFailure::invalid(
                        carrack_cloud_drive::FailureClass::RemoteCollision,
                    ));
                }
                None => self.create_folder(&parent.file_id, component).await?,
            };
            cached.insert(prefix.clone(), parent.clone());
        }
        Ok((parent, name))
    }

    async fn create_folder(
        &self,
        parent_file_id: &str,
        name: &str,
    ) -> Result<FileRecord, ProviderFailure> {
        let request = CreateFolderRequest::new(&self.config.drive_id, parent_file_id, name)
            .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteCollision))?;
        let created = self
            .http
            .api::<FileRecord>(CREATE_PATH, &request, Effect::Mutation)
            .await;
        let record = match created {
            Ok(record) => record,
            Err(error) if error.is_conflict() => {
                self.find_child(parent_file_id, name).await?.ok_or(error)?
            }
            Err(error) => return Err(error),
        };
        if record.file_id.is_empty() || record.kind != "folder" {
            return Err(ProviderFailure::invalid(
                carrack_cloud_drive::FailureClass::RemoteCollision,
            ));
        }
        Ok(record)
    }

    async fn resolve(&self, key: &str) -> Result<Option<FileRecord>, ProviderFailure> {
        let mut current = root_record(&self.config.root_folder_id);
        for component in key.split('/') {
            let Some(record) = self.find_child(&current.file_id, component).await? else {
                return Ok(None);
            };
            current = record;
        }
        Ok(Some(current))
    }

    async fn find_child(
        &self,
        parent_file_id: &str,
        name: &str,
    ) -> Result<Option<FileRecord>, ProviderFailure> {
        let mut marker = String::new();
        let mut found = ExactNameCandidate::default();
        for _ in 0..self.config.maximum_list_pages {
            let response: ListResponse = self
                .http
                .api(
                    LIST_PATH,
                    &ListRequest {
                        drive_id: &self.config.drive_id,
                        parent_file_id,
                        limit: 200,
                        marker: &marker,
                        order_by: "name",
                        order_direction: "ASC",
                    },
                    Effect::Read,
                )
                .await?;
            found
                .push_page(name, response.items)
                .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteCollision))?;
            if response.next_marker.is_empty() {
                return Ok(found.finish());
            }
            validate_provider_id(&response.next_marker)?;
            marker = response.next_marker;
        }
        Err(ProviderFailure::invalid(
            carrack_cloud_drive::FailureClass::ResourceBudgetExceeded,
        ))
    }

    async fn upload_urls(
        &self,
        session: &UploadSession,
        parts: Vec<PartRequest>,
    ) -> Result<GetUploadUrlResponse, ProviderFailure> {
        let response: GetUploadUrlResponse = self
            .http
            .api(
                UPLOAD_URL_PATH,
                &GetUploadUrlRequest {
                    drive_id: &self.config.drive_id,
                    file_id: &session.native_object_id,
                    upload_id: &session.native_upload_id,
                    part_info_list: parts,
                },
                Effect::Read,
            )
            .await?;
        validate_upload_url_binding(
            &response,
            &session.native_object_id,
            &session.native_upload_id,
        )
        .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?;
        Ok(response)
    }

    async fn download_url(&self, file_id: &str) -> Result<String, ProviderFailure> {
        validate_provider_id(file_id)?;
        let initial_now_ms = now_unix_ms()?;
        if let Some(url) = self.cached_download_url(file_id, initial_now_ms)? {
            return Ok(url);
        }
        let _refresh = self.download_url_refresh.lock().await;
        let refresh_now_ms = now_unix_ms()?;
        if let Some(url) = self.cached_download_url(file_id, refresh_now_ms)? {
            return Ok(url);
        }
        let response: DownloadUrlResponse = self
            .http
            .api(
                DOWNLOAD_URL_PATH,
                &DownloadUrlRequest {
                    drive_id: &self.config.drive_id,
                    file_id,
                    expire_sec: self.config.download_url_expiry_seconds,
                },
                Effect::Read,
            )
            .await?;
        self.http.validate_download_url(&response.url)?;
        let obtained_at_unix_ms = now_unix_ms()?;
        let mut cache = self
            .download_urls
            .lock()
            .map_err(|_| ProviderFailure::invalid(FailureClass::LocalIoFailed))?;
        cache.retain(|_, cached| download_url_valid(cached, obtained_at_unix_ms));
        if cache.len() >= MAXIMUM_CACHED_DOWNLOAD_URLS {
            let oldest = cache
                .iter()
                .min_by_key(|(_, cached)| cached.obtained_at_unix_ms)
                .map(|(file_id, _)| file_id.clone());
            if let Some(oldest) = oldest {
                cache.remove(&oldest);
            }
        }
        cache.insert(
            file_id.to_owned(),
            CachedDownloadUrl {
                url: response.url.clone(),
                obtained_at_unix_ms,
                expiry_seconds: self.config.download_url_expiry_seconds,
            },
        );
        Ok(response.url)
    }

    fn cached_download_url(
        &self,
        file_id: &str,
        now_unix_ms: i64,
    ) -> Result<Option<String>, ProviderFailure> {
        let mut cache = self
            .download_urls
            .lock()
            .map_err(|_| ProviderFailure::invalid(FailureClass::LocalIoFailed))?;
        cache.retain(|_, cached| download_url_valid(cached, now_unix_ms));
        Ok(cache.get(file_id).map(|cached| cached.url.clone()))
    }

    fn invalidate_download_url(
        &self,
        file_id: &str,
        failed_url: &str,
    ) -> Result<(), ProviderFailure> {
        let mut cache = self
            .download_urls
            .lock()
            .map_err(|_| ProviderFailure::invalid(FailureClass::LocalIoFailed))?;
        if cache
            .get(file_id)
            .is_some_and(|cached| cached.url == failed_url)
        {
            cache.remove(file_id);
        }
        Ok(())
    }
}

fn destination_root_digest(drive_id: &str, root_folder_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"carrack-aliyun-destination-root/v1\0");
    for value in [drive_id, root_folder_id] {
        hasher.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Current wall-clock millis for short-lived URL bookkeeping.
fn now_unix_ms() -> Result<i64, ProviderFailure> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ProviderFailure::invalid(FailureClass::LocalIoFailed))?
            .as_millis(),
    )
    .map_err(|_| ProviderFailure::invalid(FailureClass::LocalIoFailed))
}

#[async_trait]
impl CloudDriveAdapter for AliyunAdapter {
    fn capabilities(&self) -> &AdapterCapabilities {
        &self.config.capabilities
    }

    async fn prepare(&self, plan: &UploadPlan) -> Result<PrepareOutcome, AdapterError> {
        self.validate_plan(plan)?;
        let (parent, name) = self
            .ensure_parent(&plan.remote_key)
            .await
            .map_err(ProviderFailure::into_adapter)?;
        let total_parts = u32::try_from(plan.parts.len())
            .map_err(|_| AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
        let request = CreateFileRequest::new(
            &self.config.drive_id,
            &parent.file_id,
            &name,
            plan.bytes,
            total_parts,
        )
        .map_err(|_| AdapterError::Rejected(FailureClass::RemoteIdentityChanged))?;
        match self
            .http
            .api::<CreateFileResponse>(CREATE_PATH, &request, Effect::Mutation)
            .await
        {
            Ok(created) => match classify_create_response(
                &created,
                total_parts,
                CreatePartUrls::Ignored,
                false,
            )
            .map_err(|_| AdapterError::Rejected(FailureClass::RemoteIdentityChanged))?
            {
                AliyunCreateOutcome::ExistingFinalized { file_id } => {
                    // Native Carrack may adopt a finalized candidate only after
                    // a complete, unambiguous exact-name re-resolution.
                    let existing = self
                        .resolve(&plan.remote_key)
                        .await
                        .map_err(ProviderFailure::into_adapter)?
                        .ok_or(AdapterError::Rejected(FailureClass::RemoteIdentityChanged))?;
                    if existing.file_id != file_id {
                        return Err(AdapterError::Rejected(FailureClass::RemoteIdentityChanged));
                    }
                    remote_object(&self.config.drive_id, &existing, plan.bytes)
                        .map(PrepareOutcome::Existing)
                        .map_err(ProviderFailure::into_adapter)
                }
                AliyunCreateOutcome::NewSession {
                    file_id, upload_id, ..
                } => Ok(PrepareOutcome::Session(UploadSession {
                    native_object_id: file_id,
                    native_upload_id: upload_id,
                    expires_at_unix_ms: None,
                })),
                AliyunCreateOutcome::RapidUpload => {
                    Err(AdapterError::Rejected(FailureClass::RemoteIdentityChanged))
                }
            },
            Err(error) if error.is_conflict() => {
                let existing = self
                    .resolve(&plan.remote_key)
                    .await
                    .map_err(ProviderFailure::into_adapter)?
                    .ok_or_else(|| error.into_adapter())?;
                remote_object(&self.config.drive_id, &existing, plan.bytes)
                    .map(PrepareOutcome::Existing)
                    .map_err(ProviderFailure::into_adapter)
            }
            Err(error) => Err(error.into_adapter()),
        }
    }

    async fn inspect_session(
        &self,
        plan: &UploadPlan,
        session: &UploadSession,
    ) -> Result<SessionObservation, AdapterError> {
        self.validate_plan(plan)?;
        validate_session(session).map_err(ProviderFailure::into_adapter)?;
        if !self.config.capabilities.resumable_multipart.is_supported()
            || !self
                .config
                .capabilities
                .authoritative_part_listing
                .is_supported()
        {
            return Err(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::MultipartSessionLost,
            ));
        }
        let response = self
            .upload_urls(
                session,
                plan.parts
                    .iter()
                    .map(|part| PartRequest {
                        part_number: part.number,
                    })
                    .collect(),
            )
            .await;
        let response = match response {
            Ok(response) => response,
            Err(error) if error.is_not_found() => {
                return Ok(SessionObservation {
                    state: SessionState::Expired,
                    parts: Vec::new(),
                });
            }
            Err(error) => return Err(error.into_adapter()),
        };
        let mut observed = Vec::new();
        for part in response.part_info_list {
            if part.etag.is_empty() {
                continue;
            }
            let planned =
                planned_part(plan, part.part_number).map_err(ProviderFailure::into_adapter)?;
            validate_provider_id(&part.etag).map_err(ProviderFailure::into_adapter)?;
            observed.push(ObservedPart {
                number: part.part_number,
                bytes: planned.length,
                sha256: None,
                provider_part_identity: Some(part.etag),
            });
        }
        observed.sort_unstable_by_key(|part| part.number);
        Ok(SessionObservation {
            state: SessionState::Active,
            parts: observed,
        })
    }

    async fn upload_part(
        &self,
        plan: &UploadPlan,
        session: &UploadSession,
        part: &PlannedPart,
        body: PartBody,
    ) -> Result<UploadedPartReceipt, AdapterError> {
        self.validate_plan(plan)?;
        validate_session(session).map_err(ProviderFailure::into_adapter)?;
        let expected = planned_part(plan, part.number).map_err(ProviderFailure::into_adapter)?;
        if expected != part {
            return Err(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::LocalSourceChanged,
            ));
        }
        let response = self
            .upload_urls(
                session,
                vec![PartRequest {
                    part_number: part.number,
                }],
            )
            .await
            .map_err(ProviderFailure::into_adapter)?;
        let url = self
            .http
            .upload_part_url(&response, part.number)
            .map_err(ProviderFailure::into_adapter)?;
        let (sha256, provider_part_identity) = self
            .http
            .put_part(url.as_str(), part.length, body)
            .await
            .map_err(ProviderFailure::into_adapter)?;
        Ok(UploadedPartReceipt {
            number: part.number,
            bytes: part.length,
            sha256,
            provider_part_identity,
        })
    }

    async fn complete(
        &self,
        plan: &UploadPlan,
        session: &UploadSession,
        parts: &[UploadedPartReceipt],
    ) -> Result<RemoteObject, AdapterError> {
        self.validate_plan(plan)?;
        validate_session(session).map_err(ProviderFailure::into_adapter)?;
        validate_receipts(plan, parts).map_err(ProviderFailure::into_adapter)?;
        let completed: FileRecord = self
            .http
            .api(
                COMPLETE_PATH,
                &CompleteFileRequest {
                    drive: &self.config.drive_id,
                    file: &session.native_object_id,
                    upload: &session.native_upload_id,
                },
                Effect::Mutation,
            )
            .await
            .map_err(ProviderFailure::into_adapter)?;
        if !completed.file_id.is_empty() && completed.file_id != session.native_object_id {
            return Err(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::RemoteIdentityChanged,
            ));
        }
        let stored = self
            .resolve(&plan.remote_key)
            .await
            .map_err(ProviderFailure::into_adapter)?
            .ok_or(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::RemoteIdentityChanged,
            ))?;
        if stored.file_id != session.native_object_id {
            return Err(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::RemoteIdentityChanged,
            ));
        }
        remote_object(&self.config.drive_id, &stored, plan.bytes)
            .map_err(ProviderFailure::into_adapter)
    }

    async fn stat_exact_key(&self, plan: &UploadPlan) -> Result<RemoteStat, AdapterError> {
        self.validate_plan(plan)?;
        let Some(record) = self
            .resolve(&plan.remote_key)
            .await
            .map_err(ProviderFailure::into_adapter)?
        else {
            return Ok(RemoteStat::Absent);
        };
        if record.kind != "file" || u64::try_from(record.size).ok() != Some(plan.bytes) {
            return Ok(RemoteStat::Mismatch);
        }
        remote_object(&self.config.drive_id, &record, plan.bytes)
            .map(RemoteStat::Present)
            .map_err(ProviderFailure::into_adapter)
    }

    async fn read_range(
        &self,
        object: &RemoteObject,
        offset: u64,
        length: u64,
    ) -> Result<RangeRead, AdapterError> {
        validate_remote_object(&self.config.drive_id, object)
            .map_err(ProviderFailure::into_adapter)?;
        let maximum_verified_range = self
            .config
            .capabilities
            .exact_range_reads
            .is_supported()
            .then_some(self.config.capabilities.maximum_exact_range_read_bytes)
            .flatten()
            .ok_or(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::ResourceBudgetExceeded,
            ))?;
        if length == 0 || length > maximum_verified_range {
            return Err(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::ResourceBudgetExceeded,
            ));
        }
        let url = self
            .download_url(&object.native_id)
            .await
            .map_err(ProviderFailure::into_adapter)?;
        let body = match self
            .http
            .get_range(&url, offset, length, object.bytes)
            .await
        {
            Ok(body) => body,
            Err(error)
                if matches!(
                    error.class(),
                    FailureClass::CredentialExpired
                        | FailureClass::CredentialReauthorizationRequired
                ) || error.oss_throttle_delay().is_some() =>
            {
                if let Some(delay) = error.oss_throttle_delay() {
                    tokio::time::sleep(delay).await;
                }
                self.invalidate_download_url(&object.native_id, &url)
                    .map_err(ProviderFailure::into_adapter)?;
                let refreshed = self
                    .download_url(&object.native_id)
                    .await
                    .map_err(ProviderFailure::into_adapter)?;
                self.http
                    .get_range(&refreshed, offset, length, object.bytes)
                    .await
                    .map_err(ProviderFailure::into_adapter)?
            }
            Err(error) => return Err(error.into_adapter()),
        };
        Ok(RangeRead {
            offset,
            total_object_bytes: object.bytes,
            body,
        })
    }

    async fn read_range_single_attempt(
        &self,
        object: &RemoteObject,
        offset: u64,
        length: u64,
    ) -> Result<RangeRead, AdapterError> {
        validate_remote_object(&self.config.drive_id, object)
            .map_err(ProviderFailure::into_adapter)?;
        let maximum_verified_range = self
            .config
            .capabilities
            .exact_range_reads
            .is_supported()
            .then_some(self.config.capabilities.maximum_exact_range_read_bytes)
            .flatten()
            .ok_or(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::ResourceBudgetExceeded,
            ))?;
        if length == 0 || length > maximum_verified_range {
            return Err(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::ResourceBudgetExceeded,
            ));
        }
        let url = self
            .download_url(&object.native_id)
            .await
            .map_err(ProviderFailure::into_adapter)?;
        let body = self
            .http
            .get_range_single_attempt(&url, offset, length, object.bytes)
            .await
            .map_err(ProviderFailure::into_adapter)?;
        Ok(RangeRead {
            offset,
            total_object_bytes: object.bytes,
            body,
        })
    }
}

impl AliyunAdapter {
    fn validate_plan(&self, plan: &UploadPlan) -> Result<(), AdapterError> {
        if plan.destination_id != self.config.destination_id
            || plan.destination_generation != self.config.capabilities.generation
        {
            return Err(AdapterError::Rejected(
                carrack_cloud_drive::FailureClass::RemoteIdentityChanged,
            ));
        }
        self.config.capabilities.validate_for(plan).map_err(|_| {
            AdapterError::Rejected(carrack_cloud_drive::FailureClass::ResourceBudgetExceeded)
        })
    }
}

fn validate_config(config: &AliyunAdapterConfig) -> Result<(), CloudDriveError> {
    validate_stable_id("destination", &config.destination_id)?;
    validate_stable_id("capability generation", &config.capabilities.generation)?;
    config.capabilities.validate()?;
    validate_provider_id(&config.drive_id)
        .map_err(|_| CloudDriveError::InvalidAdapter("invalid Aliyun drive identity".to_owned()))?;
    validate_provider_id(&config.root_folder_id).map_err(|_| {
        CloudDriveError::InvalidAdapter("invalid Aliyun root folder identity".to_owned())
    })?;
    if config.capabilities.adapter_kind != ADAPTER_KIND
        || config.capabilities.maximum_parts > MAXIMUM_UPLOAD_PARTS
        || config.maximum_api_response_bytes == 0
        || config.maximum_api_response_bytes > 8 * 1024 * 1024
        || config.maximum_range_read_bytes == 0
        || config.maximum_range_read_bytes > 64 * 1024 * 1024
        || config
            .capabilities
            .maximum_exact_range_read_bytes
            .is_some_and(|bytes| bytes > config.maximum_range_read_bytes)
        || config.maximum_list_pages == 0
        || config.maximum_list_pages > MAXIMUM_LIST_PAGES
        || !(60..=14_400).contains(&config.download_url_expiry_seconds)
        || config.allowed_data_host_suffixes.is_empty()
    {
        return Err(CloudDriveError::InvalidAdapter(
            "invalid Aliyun adapter bounds or capability identity".to_owned(),
        ));
    }
    for suffix in &config.allowed_data_host_suffixes {
        if suffix.is_empty()
            || suffix.len() > 253
            || !suffix.contains('.')
            || suffix.starts_with('.')
            || suffix.ends_with('.')
            || !suffix.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
            })
        {
            return Err(CloudDriveError::InvalidAdapter(
                "invalid Aliyun data-host suffix".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_stable_id(name: &str, value: &str) -> Result<(), CloudDriveError> {
    if value.is_empty()
        || value.len() > 192
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
    {
        return Err(CloudDriveError::InvalidAdapter(format!(
            "invalid Aliyun {name} identity"
        )));
    }
    Ok(())
}

fn validate_provider_id(value: &str) -> Result<(), ProviderFailure> {
    carrack_aliyun_drive_protocol::validate_provider_id(value)
        .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))
}

fn root_record(root_folder_id: &str) -> FileRecord {
    FileRecord {
        file_id: root_folder_id.to_owned(),
        name: "root".to_owned(),
        file_name: String::new(),
        size: 0,
        content_hash: String::new(),
        kind: "folder".to_owned(),
    }
}

fn planned_part(plan: &UploadPlan, number: u32) -> Result<&PlannedPart, ProviderFailure> {
    plan.parts
        .iter()
        .find(|part| part.number == number)
        .ok_or_else(|| {
            ProviderFailure::invalid(carrack_cloud_drive::FailureClass::RemoteIdentityChanged)
        })
}

fn validate_receipts(
    plan: &UploadPlan,
    receipts: &[UploadedPartReceipt],
) -> Result<(), ProviderFailure> {
    if receipts.len() != plan.parts.len() {
        return Err(ProviderFailure::invalid(
            carrack_cloud_drive::FailureClass::MultipartSessionLost,
        ));
    }
    let mut tracker = AliyunSequentialPartTracker::with_exact_parts(
        plan.parts.iter().map(|part| part.length).collect(),
    )
    .map_err(|_| ProviderFailure::invalid(FailureClass::MultipartSessionLost))?;
    for (part, receipt) in plan.parts.iter().zip(receipts) {
        if part.number != receipt.number
            || tracker
                .mark_part_uploaded_bytes(u16::try_from(receipt.number).unwrap_or(0), receipt.bytes)
                .is_err()
            || !is_sha256(&receipt.sha256)
            || receipt
                .provider_part_identity
                .as_deref()
                .is_some_and(|identity| validate_provider_id(identity).is_err())
        {
            return Err(ProviderFailure::invalid(
                carrack_cloud_drive::FailureClass::MultipartSessionLost,
            ));
        }
    }
    Ok(())
}

fn validate_session(session: &UploadSession) -> Result<(), ProviderFailure> {
    validate_provider_id(&session.native_object_id)?;
    validate_provider_id(&session.native_upload_id)?;
    if session.expires_at_unix_ms.is_some_and(|value| value <= 0) {
        return Err(ProviderFailure::invalid(
            carrack_cloud_drive::FailureClass::MultipartSessionLost,
        ));
    }
    Ok(())
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[derive(Serialize)]
struct RemoteIdentity<'a> {
    drive_id: &'a str,
    file_id: &'a str,
    provider_version: &'a str,
    bytes: u64,
}

fn remote_object(
    drive_id: &str,
    record: &FileRecord,
    expected_bytes: u64,
) -> Result<RemoteObject, ProviderFailure> {
    validate_provider_id(&record.file_id)?;
    if record.kind != "file" || u64::try_from(record.size).ok() != Some(expected_bytes) {
        return Err(ProviderFailure::invalid(
            carrack_cloud_drive::FailureClass::RemoteCollision,
        ));
    }
    validate_file_record(record, expected_bytes)
        .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?;
    let provider_version = if record.content_hash.is_empty() {
        &record.file_id
    } else {
        &record.content_hash
    };
    let evidence = RemoteIdentity {
        drive_id,
        file_id: &record.file_id,
        provider_version,
        bytes: expected_bytes,
    };
    let encoded = serde_json::to_vec(&evidence).map_err(|_| {
        ProviderFailure::invalid(carrack_cloud_drive::FailureClass::RemoteIdentityChanged)
    })?;
    let object = RemoteObject {
        native_id: record.file_id.clone(),
        provider_version: provider_version.clone(),
        bytes: expected_bytes,
        remote_identity_digest: hex::encode(Sha256::digest(encoded)),
    };
    object.validate().map_err(|_| {
        ProviderFailure::invalid(carrack_cloud_drive::FailureClass::RemoteIdentityChanged)
    })?;
    Ok(object)
}

fn validate_remote_object(drive_id: &str, object: &RemoteObject) -> Result<(), ProviderFailure> {
    object.validate().map_err(|_| {
        ProviderFailure::invalid(carrack_cloud_drive::FailureClass::RemoteIdentityChanged)
    })?;
    let evidence = RemoteIdentity {
        drive_id,
        file_id: &object.native_id,
        provider_version: &object.provider_version,
        bytes: object.bytes,
    };
    let encoded = serde_json::to_vec(&evidence).map_err(|_| {
        ProviderFailure::invalid(carrack_cloud_drive::FailureClass::RemoteIdentityChanged)
    })?;
    if hex::encode(Sha256::digest(encoded)) != object.remote_identity_digest {
        return Err(ProviderFailure::invalid(
            carrack_cloud_drive::FailureClass::RemoteIdentityChanged,
        ));
    }
    Ok(())
}
