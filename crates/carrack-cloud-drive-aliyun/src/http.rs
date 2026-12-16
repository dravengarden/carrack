use crate::credential::AliyunAccessTokenSource;
use crate::model::ProviderErrorResponse;
use carrack_aliyun_drive_protocol::{
    AliyunDownloadUrl, AliyunReadErrorClassifier, AliyunUploadPartUrl, GetUploadUrlResponse,
};
use carrack_cloud_drive::{AdapterError, FailureClass, PartBody};
use futures_util::{StreamExt as _, TryStreamExt as _};
use reqwest::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_LENGTH, CONTENT_RANGE, ETAG, RANGE, RETRY_AFTER,
};
use reqwest::{Response, StatusCode, Url};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::io::ReaderStream;

const MAXIMUM_PROVIDER_ERROR_BYTES: usize = 64 * 1024;
const MAXIMUM_READ_ATTEMPTS: u32 = 6;
const INITIAL_READ_RETRY_MILLIS: u64 = 250;
const MAXIMUM_READ_RETRY_MILLIS: u64 = 4_000;
const MAXIMUM_RETRY_AFTER_SECONDS: u64 = 10;

#[derive(Clone, Copy)]
pub(crate) enum Effect {
    Read,
    Mutation,
}

#[derive(Debug)]
pub(crate) struct ProviderFailure {
    status: Option<StatusCode>,
    code: Option<String>,
    class: FailureClass,
    ambiguous: bool,
    retry_after: Option<Duration>,
}

impl ProviderFailure {
    pub(crate) fn credential(class: FailureClass) -> Self {
        Self {
            status: None,
            code: None,
            class,
            ambiguous: false,
            retry_after: None,
        }
    }

    pub(crate) fn invalid(class: FailureClass) -> Self {
        Self {
            status: None,
            code: None,
            class,
            ambiguous: false,
            retry_after: None,
        }
    }

    pub(crate) fn is_conflict(&self) -> bool {
        self.status == Some(StatusCode::CONFLICT)
            || self.code.as_deref().is_some_and(|code| {
                matches!(
                    code,
                    "AlreadyExist" | "AlreadyExist.File" | "FileAlreadyExists"
                )
            })
    }

    pub(crate) fn is_not_found(&self) -> bool {
        self.status == Some(StatusCode::NOT_FOUND)
            || self
                .code
                .as_deref()
                .is_some_and(|code| matches!(code, "NotFound" | "NotFound.File" | "FileNotFound"))
    }

    pub(crate) fn into_adapter(self) -> AdapterError {
        if self.ambiguous {
            AdapterError::Ambiguous(self.class)
        } else {
            AdapterError::Rejected(self.class)
        }
    }

    // A cross-window OSS throttle requires a fresh URL after waiting, never
    // a retry with the expired native 60-second lease.
    pub(crate) fn oss_throttle_delay(&self) -> Option<Duration> {
        self.retry_after.filter(|delay| {
            self.class == FailureClass::ProviderRateLimited && *delay > Duration::from_mins(1)
        })
    }

    pub(crate) const fn class(&self) -> FailureClass {
        self.class
    }
}

pub(crate) struct AliyunHttp {
    client: reqwest::Client,
    /// Aliyun rate-limits bursts across its JSON control API. Hold this gate
    /// across bounded read retries so one provider cooldown cannot trigger a
    /// thundering herd. Signed data-host PUT and Range requests bypass it.
    api_gate: AsyncMutex<()>,
    api_base: Url,
    destination_id: String,
    tokens: Arc<dyn AliyunAccessTokenSource>,
    maximum_api_response_bytes: usize,
    maximum_range_read_bytes: u64,
    allowed_data_host_suffixes: Vec<String>,
    allow_loopback: bool,
}

pub(crate) struct HttpConfig {
    pub(crate) client: reqwest::Client,
    pub(crate) api_base: Url,
    pub(crate) destination_id: String,
    pub(crate) tokens: Arc<dyn AliyunAccessTokenSource>,
    pub(crate) maximum_api_response_bytes: usize,
    pub(crate) maximum_range_read_bytes: u64,
    pub(crate) allowed_data_host_suffixes: Vec<String>,
    pub(crate) allow_loopback: bool,
}

impl AliyunHttp {
    pub(crate) fn new(config: HttpConfig) -> Self {
        Self {
            client: config.client,
            api_gate: AsyncMutex::new(()),
            api_base: config.api_base,
            destination_id: config.destination_id,
            tokens: config.tokens,
            maximum_api_response_bytes: config.maximum_api_response_bytes,
            maximum_range_read_bytes: config.maximum_range_read_bytes,
            allowed_data_host_suffixes: config.allowed_data_host_suffixes,
            allow_loopback: config.allow_loopback,
        }
    }

    pub(crate) async fn api<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
        effect: Effect,
    ) -> Result<T, ProviderFailure> {
        let _api_guard = self.api_gate.lock().await;
        let mut failed_attempts = 0;
        loop {
            match self.api_once(path, body, effect).await {
                Ok(response) => return Ok(response),
                Err(failure) => {
                    failed_attempts += 1;
                    let Some(delay) = read_retry_delay(effect, &failure, failed_attempts) else {
                        return Err(failure);
                    };
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    async fn api_once<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
        effect: Effect,
    ) -> Result<T, ProviderFailure> {
        let token = self
            .tokens
            .access_token(&self.destination_id)
            .await
            .map_err(ProviderFailure::credential)?;
        let url = self
            .api_base
            .join(path)
            .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?;
        let response = self
            .client
            .post(url)
            .bearer_auth(token.expose())
            .json(body)
            .send()
            .await
            .map_err(|error| transport_failure(&error, effect))?;
        let status = response.status();
        let retry_after = response_retry_after(&response);
        let limit = if status.is_success() {
            self.maximum_api_response_bytes
        } else {
            MAXIMUM_PROVIDER_ERROR_BYTES
        };
        let bytes = read_bounded(response, limit, effect).await?;
        if !status.is_success() {
            let code = serde_json::from_slice::<ProviderErrorResponse>(&bytes)
                .ok()
                .and_then(|response| safe_error_code(response.code));
            let failure = status_failure(status, code, effect, retry_after);
            self.tokens
                .access_token_rejected(&self.destination_id, &token, failure.class())
                .await;
            return Err(failure);
        }
        self.tokens
            .access_token_accepted(&self.destination_id, &token)
            .await
            .map_err(ProviderFailure::credential)?;
        serde_json::from_slice(&bytes).map_err(|_| ProviderFailure {
            status: Some(status),
            code: None,
            class: FailureClass::RemoteIdentityChanged,
            ambiguous: matches!(effect, Effect::Mutation),
            retry_after: None,
        })
    }

    pub(crate) async fn put_part(
        &self,
        url: &str,
        expected_bytes: u64,
        body: PartBody,
    ) -> Result<(String, Option<String>), ProviderFailure> {
        let url = self.upload_url(url)?;
        let bytes_read = Arc::new(AtomicU64::new(0));
        let digest = Arc::new(Mutex::new(Sha256::new()));
        let stream_bytes = Arc::clone(&bytes_read);
        let stream_digest = Arc::clone(&digest);
        let stream = ReaderStream::new(body).map_ok(move |chunk| {
            stream_bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            stream_digest
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .update(&chunk);
            chunk
        });
        let response = self
            .client
            .put(url)
            .header(CONTENT_LENGTH, expected_bytes)
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await
            .map_err(|error| transport_failure(&error, Effect::Mutation))?;
        let status = response.status();
        let provider_identity = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        read_bounded(response, MAXIMUM_PROVIDER_ERROR_BYTES, Effect::Mutation).await?;
        if !matches!(status, StatusCode::OK | StatusCode::CREATED) {
            return Err(status_failure(status, None, Effect::Mutation, None));
        }
        if bytes_read.load(Ordering::Relaxed) != expected_bytes {
            return Err(ProviderFailure {
                status: None,
                code: None,
                class: FailureClass::LocalSourceChanged,
                ambiguous: true,
                retry_after: None,
            });
        }
        if provider_identity.as_ref().is_some_and(|value| {
            value.len() > 512 || value.bytes().any(|byte| byte.is_ascii_control())
        }) {
            return Err(ProviderFailure {
                status: None,
                code: None,
                class: FailureClass::RemoteIdentityChanged,
                ambiguous: true,
                retry_after: None,
            });
        }
        let sha256 = hex::encode(
            digest
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .finalize(),
        );
        Ok((sha256, provider_identity))
    }

    pub(crate) async fn get_range_single_attempt(
        &self,
        url: &str,
        offset: u64,
        length: u64,
        total_bytes: u64,
    ) -> Result<Vec<u8>, ProviderFailure> {
        if length == 0 || length > self.maximum_range_read_bytes {
            return Err(ProviderFailure::invalid(
                FailureClass::ResourceBudgetExceeded,
            ));
        }
        let end = offset
            .checked_add(length - 1)
            .filter(|end| *end < total_bytes)
            .ok_or_else(|| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?;
        let url = self.validate_download_url(url)?;
        self.get_range_once(url, offset, end, length, total_bytes)
            .await
    }

    pub(crate) async fn get_range(
        &self,
        url: &str,
        offset: u64,
        length: u64,
        total_bytes: u64,
    ) -> Result<Vec<u8>, ProviderFailure> {
        if length == 0 || length > self.maximum_range_read_bytes {
            return Err(ProviderFailure::invalid(
                FailureClass::ResourceBudgetExceeded,
            ));
        }
        let end = offset
            .checked_add(length - 1)
            .filter(|end| *end < total_bytes)
            .ok_or_else(|| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?;
        let url = self.validate_download_url(url)?;
        let mut failed_attempts = 0;
        loop {
            match self
                .get_range_once(url.clone(), offset, end, length, total_bytes)
                .await
            {
                Ok(bytes) => return Ok(bytes),
                Err(failure) => {
                    failed_attempts += 1;
                    if failure.oss_throttle_delay().is_some() {
                        return Err(failure);
                    }
                    let Some(delay) = read_retry_delay(Effect::Read, &failure, failed_attempts)
                    else {
                        return Err(failure);
                    };
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    async fn get_range_once(
        &self,
        url: Url,
        offset: u64,
        end: u64,
        length: u64,
        total_bytes: u64,
    ) -> Result<Vec<u8>, ProviderFailure> {
        let response = self
            .client
            .get(url)
            .header(RANGE, format!("bytes={offset}-{end}"))
            .header(ACCEPT_ENCODING, "identity")
            .header(CONNECTION, AliyunReadErrorClassifier::CONNECTION_HEADER)
            .send()
            .await
            .map_err(|error| transport_failure(&error, Effect::Read))?;
        let status = response.status();
        if status != StatusCode::PARTIAL_CONTENT {
            let retry_after = response_retry_after(&response);
            // Bounded error body only; never echo provider values. Mutations
            // do not pass through the idempotent-read classifier.
            let body = read_bounded(response, MAXIMUM_PROVIDER_ERROR_BYTES, Effect::Read)
                .await
                .unwrap_or_default();
            let mut failure = status_failure(status, None, Effect::Read, retry_after);
            match AliyunReadErrorClassifier::classify(status.as_u16(), &body) {
                AliyunReadErrorClassifier::RateLimited { retry_delay, .. } => {
                    failure.class = FailureClass::ProviderRateLimited;
                    failure.retry_after = Some(retry_delay);
                }
                AliyunReadErrorClassifier::AuthRejected => {
                    failure.class = FailureClass::CredentialReauthorizationRequired;
                }
                AliyunReadErrorClassifier::Other => {}
            }
            return Err(failure);
        }
        if response
            .content_length()
            .is_some_and(|value| value != length)
            || response
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|value| value.to_str().ok())
                != Some(format!("bytes {offset}-{end}/{total_bytes}").as_str())
        {
            return Err(ProviderFailure::invalid(FailureClass::RemoteBytesCorrupt));
        }
        let limit = usize::try_from(length)
            .map_err(|_| ProviderFailure::invalid(FailureClass::ResourceBudgetExceeded))?;
        let bytes = read_bounded(response, limit, Effect::Read).await?;
        if bytes.len() as u64 != length {
            return Err(ProviderFailure::invalid(FailureClass::RemoteBytesCorrupt));
        }
        Ok(bytes)
    }

    fn upload_url(&self, value: &str) -> Result<Url, ProviderFailure> {
        let url = AliyunUploadPartUrl::parse(value, self.allow_loopback)
            .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?
            .into_url();
        self.validate_configured_data_host(url)
    }

    pub(crate) fn upload_part_url(
        &self,
        response: &GetUploadUrlResponse,
        number: u32,
    ) -> Result<AliyunUploadPartUrl, ProviderFailure> {
        let url =
            carrack_aliyun_drive_protocol::upload_part_url(response, number, self.allow_loopback)
                .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?;
        self.validate_configured_data_host(url.clone().into_url())?;
        Ok(url)
    }

    pub(crate) fn validate_download_url(&self, value: &str) -> Result<Url, ProviderFailure> {
        let url = AliyunDownloadUrl::parse(value, self.allow_loopback)
            .map_err(|_| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?
            .into_url();
        self.validate_configured_data_host(url)
    }

    // Configuration may further narrow, but never broaden, the split
    // production host allowlists enforced by the leaf above.
    fn validate_configured_data_host(&self, url: Url) -> Result<Url, ProviderFailure> {
        let host = url
            .host_str()
            .ok_or_else(|| ProviderFailure::invalid(FailureClass::RemoteIdentityChanged))?;
        if self.allow_loopback && url.scheme() == "http" {
            return Ok(url);
        }
        if self
            .allowed_data_host_suffixes
            .iter()
            .any(|suffix| host == suffix || host.ends_with(&format!(".{suffix}")))
        {
            Ok(url)
        } else {
            Err(ProviderFailure::invalid(
                FailureClass::RemoteIdentityChanged,
            ))
        }
    }
}

async fn read_bounded(
    response: Response,
    limit: usize,
    effect: Effect,
) -> Result<Vec<u8>, ProviderFailure> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(ProviderFailure {
            status: None,
            code: None,
            class: FailureClass::ResourceBudgetExceeded,
            ambiguous: matches!(effect, Effect::Mutation),
            retry_after: None,
        });
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| transport_failure(&error, effect))?;
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(ProviderFailure {
                status: None,
                code: None,
                class: FailureClass::ResourceBudgetExceeded,
                ambiguous: matches!(effect, Effect::Mutation),
                retry_after: None,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn transport_failure(error: &reqwest::Error, effect: Effect) -> ProviderFailure {
    ProviderFailure {
        status: error.status(),
        code: None,
        class: transport_failure_class(effect, error.is_body()),
        ambiguous: matches!(effect, Effect::Mutation),
        retry_after: None,
    }
}

fn transport_failure_class(effect: Effect, body_failure: bool) -> FailureClass {
    if matches!(effect, Effect::Mutation) && body_failure {
        FailureClass::LocalIoFailed
    } else {
        FailureClass::ProviderUnavailable
    }
}

fn status_failure(
    status: StatusCode,
    code: Option<String>,
    effect: Effect,
    retry_after: Option<Duration>,
) -> ProviderFailure {
    let class = match status {
        StatusCode::UNAUTHORIZED => FailureClass::CredentialExpired,
        StatusCode::FORBIDDEN => FailureClass::CredentialReauthorizationRequired,
        StatusCode::TOO_MANY_REQUESTS => FailureClass::ProviderRateLimited,
        StatusCode::REQUEST_TIMEOUT => FailureClass::ProviderUnavailable,
        StatusCode::INSUFFICIENT_STORAGE => FailureClass::QuotaInsufficient,
        StatusCode::NOT_FOUND | StatusCode::GONE => FailureClass::RemoteIdentityChanged,
        StatusCode::CONFLICT => FailureClass::RemoteCollision,
        status if status.is_server_error() => FailureClass::ProviderUnavailable,
        _ => FailureClass::RemoteCollision,
    };
    let transient = matches!(
        status,
        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
    ) || status.is_server_error();
    ProviderFailure {
        status: Some(status),
        code,
        class,
        ambiguous: transient && matches!(effect, Effect::Mutation),
        retry_after,
    }
}

fn response_retry_after(response: &Response) -> Option<Duration> {
    response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(retry_after_delay)
}

fn retry_after_delay(value: &str) -> Option<Duration> {
    value
        .parse::<u64>()
        .ok()
        .map(|seconds| Duration::from_secs(seconds.min(MAXIMUM_RETRY_AFTER_SECONDS)))
}

fn read_retry_delay(
    effect: Effect,
    failure: &ProviderFailure,
    failed_attempts: u32,
) -> Option<Duration> {
    if matches!(effect, Effect::Mutation)
        || failed_attempts >= MAXIMUM_READ_ATTEMPTS
        || !matches!(
            failure.class,
            FailureClass::ProviderRateLimited | FailureClass::ProviderUnavailable
        )
    {
        return None;
    }
    if let Some(delay) = failure.retry_after {
        return Some(delay);
    }
    let multiplier = 1_u64.checked_shl(failed_attempts.saturating_sub(1))?;
    Some(Duration::from_millis(
        INITIAL_READ_RETRY_MILLIS
            .saturating_mul(multiplier)
            .min(MAXIMUM_READ_RETRY_MILLIS),
    ))
}

fn safe_error_code(value: String) -> Option<String> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        None
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::AliyunAccessToken;
    use httpmock::{
        Method::{GET, POST, PUT},
        MockServer,
    };
    use serde_json::{Value, json};
    use std::io::Cursor;

    struct StaticToken;

    #[async_trait::async_trait]
    impl AliyunAccessTokenSource for StaticToken {
        async fn access_token(
            &self,
            destination_id: &str,
        ) -> Result<AliyunAccessToken, FailureClass> {
            assert_eq!(destination_id, "aliyun-primary");
            AliyunAccessToken::new("ephemeral-test-token".to_owned())
        }
    }

    fn test_http(server: &MockServer) -> Arc<AliyunHttp> {
        Arc::new(AliyunHttp::new(HttpConfig {
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("test HTTP client"),
            api_base: Url::parse(&format!("{}/", server.base_url())).expect("test API base"),
            destination_id: "aliyun-primary".to_owned(),
            tokens: Arc::new(StaticToken),
            maximum_api_response_bytes: 1024,
            maximum_range_read_bytes: 1024,
            allowed_data_host_suffixes: vec!["localhost".to_owned()],
            allow_loopback: true,
        }))
    }

    #[tokio::test]
    async fn provider_control_api_is_serialized_without_blocking_data_hosts() {
        let server = MockServer::start_async().await;
        let control = server
            .mock_async(|when, then| {
                when.method(POST).path("/control");
                then.status(200)
                    .delay(Duration::from_millis(250))
                    .json_body(json!({"ok": true}));
            })
            .await;
        let range = server
            .mock_async(|when, then| {
                when.method(GET)
                    .path("/range")
                    .header("range", "bytes=0-0")
                    .header("accept-encoding", "identity");
                then.status(206)
                    .header("content-length", "1")
                    .header("content-range", "bytes 0-0/1")
                    .body("x");
            })
            .await;
        let upload = server
            .mock_async(|when, then| {
                when.method(PUT)
                    .path("/upload")
                    .header("content-length", "1")
                    .body("x");
                then.status(200).header("etag", "part-1");
            })
            .await;
        let http = test_http(&server);

        let first_http = Arc::clone(&http);
        let first = tokio::spawn(async move {
            first_http
                .api::<Value>("/control", &json!({"request": 1}), Effect::Read)
                .await
        });
        for _ in 0..100 {
            if control.calls_async().await == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        control.assert_calls_async(1).await;

        let range_url = server.url("/range");
        let upload_url = server.url("/upload");
        let data_result = tokio::time::timeout(Duration::from_millis(150), async {
            tokio::join!(
                http.get_range(&range_url, 0, 1, 1),
                http.put_part(&upload_url, 1, Box::pin(Cursor::new(b"x".to_vec())),)
            )
        })
        .await
        .expect("data hosts remain independent of the control gate");
        assert_eq!(data_result.0.expect("range request"), b"x");
        assert_eq!(
            data_result.1.expect("upload request").1.as_deref(),
            Some("part-1")
        );
        range.assert_calls_async(1).await;
        upload.assert_calls_async(1).await;

        let second_http = Arc::clone(&http);
        let second = tokio::spawn(async move {
            second_http
                .api::<Value>("/control", &json!({"request": 2}), Effect::Read)
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(control.calls_async().await, 1);

        first
            .await
            .expect("first request task")
            .expect("first request");
        second
            .await
            .expect("second request task")
            .expect("second request");
        control.assert_calls_async(2).await;
    }

    #[tokio::test]
    async fn provider_control_gate_is_held_across_retry_cooldown() {
        let server = MockServer::start_async().await;
        let rate_limited = server
            .mock_async(|when, then| {
                when.method(POST).path("/cooldown");
                then.status(429)
                    .json_body(json!({"code": "TooManyRequests"}));
            })
            .await;
        let http = test_http(&server);

        let first_http = Arc::clone(&http);
        let first = tokio::spawn(async move {
            first_http
                .api::<Value>("/cooldown", &json!({"request": 1}), Effect::Read)
                .await
        });
        for _ in 0..100 {
            if rate_limited.calls_async().await == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        rate_limited.assert_calls_async(1).await;

        let second_http = Arc::clone(&http);
        let second = tokio::spawn(async move {
            second_http
                .api::<Value>("/cooldown", &json!({"request": 2}), Effect::Read)
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(rate_limited.calls_async().await, 1);

        rate_limited.delete_async().await;
        let success = server
            .mock_async(|when, then| {
                when.method(POST).path("/cooldown");
                then.status(200).json_body(json!({"ok": true}));
            })
            .await;
        first
            .await
            .expect("first request task")
            .expect("first request retry");
        second
            .await
            .expect("second request task")
            .expect("second request");
        success.assert_calls_async(2).await;
    }

    #[test]
    fn retries_only_transient_reads_with_a_bounded_backoff() {
        let rate_limited = status_failure(StatusCode::TOO_MANY_REQUESTS, None, Effect::Read, None);
        assert_eq!(
            read_retry_delay(Effect::Read, &rate_limited, 1),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            read_retry_delay(Effect::Read, &rate_limited, 5),
            Some(Duration::from_secs(4))
        );
        assert_eq!(read_retry_delay(Effect::Read, &rate_limited, 6), None);
        assert_eq!(read_retry_delay(Effect::Mutation, &rate_limited, 1), None);

        let collision = status_failure(StatusCode::CONFLICT, None, Effect::Read, None);
        assert_eq!(read_retry_delay(Effect::Read, &collision, 1), None);
    }

    #[test]
    fn interrupted_read_bodies_remain_retryable_provider_failures() {
        assert_eq!(
            transport_failure_class(Effect::Read, true),
            FailureClass::ProviderUnavailable
        );
        assert_eq!(
            transport_failure_class(Effect::Mutation, true),
            FailureClass::LocalIoFailed
        );
    }

    #[test]
    fn retry_after_is_capped_before_it_controls_read_backoff() {
        let delay = retry_after_delay("60");
        assert_eq!(
            delay,
            Some(Duration::from_secs(MAXIMUM_RETRY_AFTER_SECONDS))
        );
        assert_eq!(retry_after_delay("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        let failure = status_failure(StatusCode::TOO_MANY_REQUESTS, None, Effect::Read, delay);
        assert_eq!(
            read_retry_delay(Effect::Read, &failure, 1),
            Some(Duration::from_secs(MAXIMUM_RETRY_AFTER_SECONDS))
        );
    }

    #[tokio::test]
    async fn oss_read_classifier_preserves_generic_auth_and_cross_window_throttle() {
        let server = MockServer::start_async().await;
        let http = test_http(&server);
        for (path, status, body, expected) in [
            (
                "/oss-limit",
                403,
                "<Error><Code>ExceedMaxConcurrency</Code></Error>",
                FailureClass::ProviderRateLimited,
            ),
            (
                "/oss-callback",
                403,
                "<Error><Code>RequestDeniedByCallback</Code></Error>",
                FailureClass::ProviderRateLimited,
            ),
            (
                "/oss-auth",
                403,
                "<Error><Code>AccessDenied</Code></Error>",
                FailureClass::CredentialReauthorizationRequired,
            ),
            ("/oss-429", 429, "", FailureClass::ProviderRateLimited),
        ] {
            let mock = server
                .mock_async(|when, then| {
                    when.method(GET).path(path).header("connection", "close");
                    then.status(status).body(body);
                })
                .await;
            let failure = http
                .get_range_single_attempt(&server.url(path), 0, 1, 1)
                .await
                .unwrap_err();
            assert_eq!(failure.class(), expected);
            assert_eq!(
                failure.oss_throttle_delay().is_some(),
                expected == FailureClass::ProviderRateLimited
            );
            mock.assert_calls_async(1).await;
        }
    }

    #[tokio::test]
    async fn get_range_single_attempt_never_retries_transient_503() {
        let server = MockServer::start_async().await;
        let transient = server
            .mock_async(|when, then| {
                when.method(GET)
                    .path("/single-attempt-range")
                    .header("range", "bytes=0-15")
                    .header("accept-encoding", "identity");
                then.status(503).body("temporary provider outage");
            })
            .await;
        let http = test_http(&server);

        let err = http
            .get_range_single_attempt(&server.url("/single-attempt-range"), 0, 16, 16)
            .await
            .expect_err("503 must fail immediately without internal retries");
        assert_eq!(err.class, FailureClass::ProviderUnavailable);
        transient.assert_calls_async(1).await;
    }
}
