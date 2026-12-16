use crate::credential::{AliyunAccessToken, AliyunAccessTokenSource, TokenProvenance};
use crate::transport::direct_http_client_builder;
use crate::{ADAPTER_KIND, PRODUCTION_TOKEN_ENDPOINT};
use async_trait::async_trait;
use base64::Engine as _;
use carrack_cloud_drive::FailureClass;
use carrack_cloud_drive_credentials::{
    CredentialMetadata, CredentialSnapshot, CredentialVault, CredentialVaultError, SecretMaterial,
};
use futures_util::StreamExt as _;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::str;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::Mutex;
use zeroize::{Zeroize as _, Zeroizing};

/// Metadata-only health observation schema.
pub const ALIYUN_CREDENTIAL_HEALTH_SCHEMA: &str = "carrack-aliyun-credential-health-observation/v1";

/// Official production consumer Open API authorization endpoint. The exact
/// consumer callback and scope contract is not frozen until the disposable
/// live canary accepts it.
pub const PRODUCTION_AUTHORIZE_ENDPOINT: &str = "https://openapi.alipan.com/oauth/authorize";

/// Approved managed refresh issuer backed by the `OpenList` online renewal
/// service. `OpenList` is never linked, launched, or routed payloads through;
/// only this bounded renewal endpoint is called.
pub const OPENLIST_ONLINE_ISSUER: &str = "openlist-online/v1";
const OPENLIST_RENEW_ENDPOINT: &str = "https://api.oplist.org/alicloud/renewapi";
const MINIMUM_GRANT_LIFETIME_SECONDS: u64 = 5 * 60;

const MAXIMUM_CLIENT_ID_BYTES: usize = 256;
const MAXIMUM_TOKEN_BYTES: usize = 64 * 1024;
const MAXIMUM_RESPONSE_BYTES: u64 = 128 * 1024;
const MAXIMUM_EXPIRES_IN_SECONDS: u64 = 31 * 24 * 60 * 60;
const DEFAULT_REFRESH_MARGIN_SECONDS: u32 = 5 * 60;
const CONNECT_TIMEOUT_SECONDS: u64 = 10;
const REQUEST_TIMEOUT_SECONDS: u64 = 30;
const MAXIMUM_AUTHORIZATION_CODE_BYTES: usize = 4096;
const MAXIMUM_SCOPE_BYTES: usize = 512;
const MAXIMUM_REDIRECT_URI_BYTES: usize = 2048;

/// Converts bounded UTF-8 Aliyun refresh material into the opaque generic vault
/// representation without exposing it through formatting or serialization.
///
/// # Errors
///
/// Rejects empty, overlong, non-UTF-8, or header-unsafe values.
pub fn aliyun_refresh_credential(bytes: Vec<u8>) -> Result<SecretMaterial, FailureClass> {
    let mut bytes = Zeroizing::new(bytes);
    bounded_token(&bytes)?;
    let material = std::mem::take(&mut *bytes);
    bytes.zeroize();
    SecretMaterial::new(material).map_err(|_| FailureClass::CredentialReauthorizationRequired)
}

/// Managed refresh issuer used by the vault token source.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AliyunRefreshIssuer {
    /// Official consumer Open API token endpoint on openapi.alipan.com.
    #[default]
    NativeOAuth,
    /// `OpenList` online renewal service with QR-bootstrapped JWT credentials.
    OpenListOnline,
}

/// Frozen non-secret OAuth refresh configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AliyunOAuthConfig {
    /// Registered native application client ID. Native clients have no secret.
    pub client_id: String,
    /// Refresh before access-token expiry by at least this interval.
    pub refresh_margin_seconds: u32,
    /// Maximum accepted token response body.
    pub maximum_response_bytes: u64,
    /// Managed refresh issuer; ignored by `OpenList` renewals.
    #[serde(default)]
    pub refresh_issuer: AliyunRefreshIssuer,
}

impl AliyunOAuthConfig {
    /// Creates conservative production configuration.
    #[must_use]
    pub fn production(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            refresh_margin_seconds: DEFAULT_REFRESH_MARGIN_SECONDS,
            maximum_response_bytes: MAXIMUM_RESPONSE_BYTES,
            refresh_issuer: AliyunRefreshIssuer::default(),
        }
    }

    /// Switches the managed refresh issuer to the `OpenList` online service.
    #[must_use]
    pub fn with_openlist(mut self) -> Self {
        self.refresh_issuer = AliyunRefreshIssuer::OpenListOnline;
        self
    }

    fn validate(&self) -> Result<(), AliyunVaultTokenSourceError> {
        if self.client_id.is_empty()
            || self.client_id.len() > MAXIMUM_CLIENT_ID_BYTES
            || !self
                .client_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(AliyunVaultTokenSourceError::InvalidConfiguration(
                "client id",
            ));
        }
        if self.refresh_margin_seconds == 0
            || self.maximum_response_bytes == 0
            || self.maximum_response_bytes > MAXIMUM_RESPONSE_BYTES
        {
            return Err(AliyunVaultTokenSourceError::InvalidConfiguration(
                "refresh or response bound",
            ));
        }
        Ok(())
    }
}

/// Non-secret interactive native-application authorization configuration.
///
/// The exact consumer scope set and callback contract are canary evidence,
/// not frozen capabilities; this structure only pins the request shapes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AliyunAuthorizeConfig {
    /// Registered native application client ID. Native clients have no secret.
    pub client_id: String,
    /// Exact redirect URI that must match the registered application.
    pub redirect_uri: String,
    /// Requested scopes in provider order.
    pub scope: Vec<String>,
}

impl AliyunAuthorizeConfig {
    fn validate(&self) -> Result<(), AliyunVaultTokenSourceError> {
        if self.client_id.is_empty()
            || self.client_id.len() > MAXIMUM_CLIENT_ID_BYTES
            || !self
                .client_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(AliyunVaultTokenSourceError::InvalidConfiguration(
                "client id",
            ));
        }
        if self.redirect_uri.is_empty()
            || self.redirect_uri.len() > MAXIMUM_REDIRECT_URI_BYTES
            || !self.redirect_uri.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'/' | b':' | b'?' | b'&' | b'=' | b'#' | b'.' | b'-' | b'_' | b'~' | b'%'
                    )
            })
        {
            return Err(AliyunVaultTokenSourceError::InvalidConfiguration(
                "redirect uri",
            ));
        }
        let parsed = Url::parse(&self.redirect_uri)
            .map_err(|_| AliyunVaultTokenSourceError::InvalidConfiguration("redirect uri"))?;
        if !(parsed.scheme() == "https"
            || (parsed.scheme() == "http"
                && parsed.host_str() == Some("127.0.0.1")
                && parsed.path() == "/callback"))
        {
            return Err(AliyunVaultTokenSourceError::InvalidConfiguration(
                "redirect uri",
            ));
        }
        if self.scope.is_empty() {
            return Err(AliyunVaultTokenSourceError::InvalidConfiguration("scope"));
        }
        let mut total = 0usize;
        for item in &self.scope {
            if item.is_empty()
                || item.len() > MAXIMUM_SCOPE_BYTES
                || item
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
            {
                return Err(AliyunVaultTokenSourceError::InvalidConfiguration("scope"));
            }
            total = total.saturating_add(item.len() + 1);
        }
        if total > MAXIMUM_SCOPE_BYTES {
            return Err(AliyunVaultTokenSourceError::InvalidConfiguration("scope"));
        }
        Ok(())
    }

    /// Builds the interactive authorization URL with a caller-supplied CSRF
    /// state.
    ///
    /// # Errors
    ///
    /// Rejects invalid configuration or state.
    pub fn authorization_url(&self, state: &str) -> Result<Url, AliyunVaultTokenSourceError> {
        self.validate()?;
        validate_authorization_state(state)?;
        Url::parse_with_params(
            PRODUCTION_AUTHORIZE_ENDPOINT,
            &[
                ("client_id", self.client_id.as_str()),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("response_type", "code"),
                ("scope", self.scope.join(" ").as_str()),
                ("state", state),
            ],
        )
        .map_err(|_| AliyunVaultTokenSourceError::InvalidConfiguration("authorization url"))
    }

    /// Exchanges one bounded authorization code for a refresh credential.
    ///
    /// The caller has already validated the callback state; this only talks
    /// to the pinned production token endpoint.
    ///
    /// # Errors
    ///
    /// Rejects invalid codes, malformed or error responses, and responses
    /// that omit the initial refresh credential.
    pub async fn exchange_authorization_code(
        &self,
        code: &str,
        client: &reqwest::Client,
    ) -> Result<SecretMaterial, FailureClass> {
        let endpoint = Url::parse(PRODUCTION_TOKEN_ENDPOINT)
            .map_err(|_| FailureClass::CredentialReauthorizationRequired)?;
        self.exchange_authorization_code_at(code, client, &endpoint)
            .await
    }

    async fn exchange_authorization_code_at(
        &self,
        code: &str,
        client: &reqwest::Client,
        token_endpoint: &Url,
    ) -> Result<SecretMaterial, FailureClass> {
        validate_authorization_code(code)?;
        let request = AuthorizationCodeRequest {
            client_id: &self.client_id,
            grant_type: "authorization_code",
            code,
            redirect_uri: &self.redirect_uri,
        };
        let Ok(response) = client
            .post(token_endpoint.clone())
            .json(&request)
            .send()
            .await
        else {
            return Err(FailureClass::ProviderUnavailable);
        };
        let status = response.status();
        let bytes = read_response_bounded(response, MAXIMUM_RESPONSE_BYTES).await?;
        if !status.is_success() {
            let error = serde_json::from_slice::<OAuthErrorResponse>(&bytes).ok();
            return Err(classify_oauth_failure(status, error.as_ref()));
        }
        let token: TokenResponse = serde_json::from_slice(&bytes)
            .map_err(|_| FailureClass::CredentialReauthorizationRequired)?;
        let refresh_token = token
            .refresh_token
            .ok_or(FailureClass::CredentialReauthorizationRequired)?;
        if refresh_token.is_empty() || refresh_token.len() > MAXIMUM_TOKEN_BYTES {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        aliyun_refresh_credential(refresh_token.as_bytes().to_vec())
    }
}

/// Generates a caller-verifiable CSRF state for the authorization callback.
///
/// # Errors
///
/// Fails only when the operating system entropy source is unavailable.
pub fn generate_authorization_state() -> Result<Zeroizing<String>, FailureClass> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *bytes).map_err(|_| FailureClass::LocalIoFailed)?;
    Ok(Zeroizing::new(hex::encode(*bytes)))
}

fn validate_authorization_state(state: &str) -> Result<(), AliyunVaultTokenSourceError> {
    if !(32..=128).contains(&state.len())
        || !state
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(AliyunVaultTokenSourceError::InvalidConfiguration("state"));
    }
    Ok(())
}

fn validate_authorization_code(code: &str) -> Result<(), FailureClass> {
    if code.is_empty()
        || code.len() > MAXIMUM_AUTHORIZATION_CODE_BYTES
        || code.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(FailureClass::CredentialReauthorizationRequired);
    }
    Ok(())
}

/// Closed credential-health state safe to expose through metrics or D1.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AliyunCredentialHealthState {
    /// No refresh or provider probe has completed in this process yet.
    Unknown,
    /// An access token is available but awaits a successful provider call.
    ProbePending,
    /// The provider accepted a current access token.
    Healthy,
    /// Provider authorization must be repeated interactively.
    ReauthorizationRequired,
    /// The provider or network is temporarily unavailable.
    ProviderUnavailable,
    /// Local encrypted state is unavailable or invalid.
    LocalStateFailed,
}

/// Redacted health evidence suitable for control-plane observation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AliyunCredentialHealthObservation {
    /// Observation schema.
    pub schema: String,
    /// Exact registered destination.
    pub destination_id: String,
    /// Current health state.
    pub state: AliyunCredentialHealthState,
    /// Current encrypted-vault revision when readable.
    pub vault_revision: Option<u64>,
    /// SHA-256 of the encrypted envelope, never credential plaintext.
    pub credential_revision_digest: Option<String>,
    /// Whether provider rotation awaits a successful API probe.
    pub candidate_pending: bool,
    /// Whether one prior credential remains in the bounded recovery slot.
    pub previous_retained: bool,
    /// Current in-memory access-token expiry.
    pub access_token_expires_at_unix_ms: Option<i64>,
    /// Last attempted token refresh.
    pub last_refresh_attempt_unix_ms: Option<i64>,
    /// Last successful token refresh.
    pub last_refresh_success_unix_ms: Option<i64>,
    /// Last authenticated provider API acceptance.
    pub last_provider_probe_unix_ms: Option<i64>,
    /// Stable failure class, without provider text or secret material.
    pub failure_class: Option<FailureClass>,
}

/// Redacted provider-account identity extracted only after the provider has
/// accepted the current vault credential.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AliyunProviderIdentityObservation {
    /// Domain-separated digest of the provider JWT subject and audience.
    pub account_identity_digest_hex: String,
    /// Expiry of the active managed refresh JWT.
    pub refresh_expires_at_unix_ms: i64,
    /// Digest of the encrypted credential envelope that carried this identity.
    pub credential_revision_digest_hex: String,
}

impl AliyunCredentialHealthObservation {
    fn initial(destination_id: String) -> Self {
        Self {
            schema: ALIYUN_CREDENTIAL_HEALTH_SCHEMA.to_owned(),
            destination_id,
            state: AliyunCredentialHealthState::Unknown,
            vault_revision: None,
            credential_revision_digest: None,
            candidate_pending: false,
            previous_retained: false,
            access_token_expires_at_unix_ms: None,
            last_refresh_attempt_unix_ms: None,
            last_refresh_success_unix_ms: None,
            last_provider_probe_unix_ms: None,
            failure_class: None,
        }
    }

    fn apply_metadata(&mut self, metadata: &CredentialMetadata) {
        self.vault_revision = Some(metadata.revision);
        self.credential_revision_digest = Some(metadata.revision_digest.clone());
        self.candidate_pending = metadata.candidate_pending;
        self.previous_retained = metadata.previous_retained;
    }
}

/// Vault-backed Aliyun refresh source used by the Hawk backup service.
pub struct AliyunVaultTokenSource {
    vault: Arc<CredentialVault>,
    config: AliyunOAuthConfig,
    token_endpoint: Url,
    openlist_endpoint: Url,
    client: reqwest::Client,
    runtime: Mutex<RuntimeState>,
    clock: Arc<dyn Clock>,
}

impl AliyunVaultTokenSource {
    /// Builds a production source pinned to the official HTTPS token endpoint.
    ///
    /// # Errors
    ///
    /// Rejects invalid client configuration, an incompatible vault provider
    /// identity, or HTTP client construction failure.
    pub fn new(
        vault: Arc<CredentialVault>,
        config: AliyunOAuthConfig,
    ) -> Result<Self, AliyunVaultTokenSourceError> {
        let endpoint = Url::parse(PRODUCTION_TOKEN_ENDPOINT).map_err(|_| {
            AliyunVaultTokenSourceError::InvalidConfiguration("production token endpoint")
        })?;
        let openlist_endpoint = Url::parse(OPENLIST_RENEW_ENDPOINT).map_err(|_| {
            AliyunVaultTokenSourceError::InvalidConfiguration("openlist renew endpoint")
        })?;
        Self::build(
            vault,
            config,
            endpoint,
            openlist_endpoint,
            false,
            Arc::new(SystemClock),
        )
    }

    fn build(
        vault: Arc<CredentialVault>,
        config: AliyunOAuthConfig,
        token_endpoint: Url,
        openlist_endpoint: Url,
        allow_loopback: bool,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AliyunVaultTokenSourceError> {
        config.validate()?;
        if vault.identity().provider_kind != ADAPTER_KIND {
            return Err(AliyunVaultTokenSourceError::InvalidConfiguration(
                "vault provider kind",
            ));
        }
        validate_token_endpoint(&token_endpoint, allow_loopback)?;
        validate_openlist_endpoint(&openlist_endpoint, allow_loopback)?;
        let client = direct_http_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECONDS))
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECONDS))
            .build()
            .map_err(|_| AliyunVaultTokenSourceError::HttpClient)?;
        let observation =
            AliyunCredentialHealthObservation::initial(vault.identity().destination_id.clone());
        Ok(Self {
            vault,
            config,
            token_endpoint,
            openlist_endpoint,
            client,
            runtime: Mutex::new(RuntimeState {
                cached: None,
                observation,
            }),
            clock,
        })
    }

    /// Returns a metadata-only health observation.
    pub async fn health(&self) -> AliyunCredentialHealthObservation {
        self.runtime.lock().await.observation.clone()
    }

    /// Returns redacted account identity and refresh expiry after an
    /// authenticated provider probe has marked the current credential healthy.
    ///
    /// # Errors
    ///
    /// Rejects non-healthy state, unreadable vault state, non-OpenList refresh
    /// material, or expired/malformed provider identity claims.
    pub async fn provider_identity(
        &self,
    ) -> Result<AliyunProviderIdentityObservation, FailureClass> {
        let health = self.health().await;
        if health.state != AliyunCredentialHealthState::Healthy {
            return Err(health
                .failure_class
                .unwrap_or(FailureClass::ProviderUnavailable));
        }
        if self.config.refresh_issuer != AliyunRefreshIssuer::OpenListOnline {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        let snapshot = self
            .vault
            .load()
            .map_err(|error| map_vault_failure(&error))?;
        if snapshot.candidate().is_some() {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        let refresh = bounded_token(snapshot.active().expose())?;
        let claims = jwt_claims(&refresh).ok_or(FailureClass::CredentialReauthorizationRequired)?;
        let refresh_expires_at_unix_ms = i64::try_from(claims.exp)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1_000))
            .ok_or(FailureClass::CredentialReauthorizationRequired)?;
        if refresh_expires_at_unix_ms <= self.clock.now_unix_ms()? {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        Ok(AliyunProviderIdentityObservation {
            account_identity_digest_hex: account_identity_digest(&claims.sub, &claims.aud),
            refresh_expires_at_unix_ms,
            credential_revision_digest_hex: snapshot.metadata().revision_digest,
        })
    }

    async fn refresh(
        &self,
        runtime: &mut RuntimeState,
        now_unix_ms: i64,
    ) -> Result<AliyunAccessToken, FailureClass> {
        runtime.observation.last_refresh_attempt_unix_ms = Some(now_unix_ms);
        let snapshot = match self.vault.load() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let class = map_vault_failure(&error);
                record_failure(&mut runtime.observation, class);
                return Err(class);
            }
        };
        runtime.observation.apply_metadata(&snapshot.metadata());
        let selected = snapshot.candidate().unwrap_or_else(|| snapshot.active());
        let refresh_token = match bounded_token(selected.expose()) {
            Ok(token) => token,
            Err(class) => {
                record_failure(&mut runtime.observation, class);
                return Err(class);
            }
        };
        let mut token = match self.exchange_refresh_token(&refresh_token).await {
            Ok(token) => token,
            Err(class) => {
                record_failure(&mut runtime.observation, class);
                return Err(class);
            }
        };
        let expires_at_unix_ms = match token.expires_at_unix_ms(now_unix_ms) {
            Ok(expires_at_unix_ms) => expires_at_unix_ms,
            Err(class) => {
                record_failure(&mut runtime.observation, class);
                return Err(class);
            }
        };
        let metadata = match self.persist_rotation(
            &snapshot,
            selected.expose(),
            token.refresh_token.take(),
            now_unix_ms,
        ) {
            Ok(metadata) => metadata,
            Err(class) => {
                record_failure(&mut runtime.observation, class);
                return Err(class);
            }
        };
        let candidate_pending = metadata.candidate_pending;
        let revision = metadata.revision;
        runtime.observation.apply_metadata(&metadata);
        runtime.observation.state = AliyunCredentialHealthState::ProbePending;
        runtime.observation.access_token_expires_at_unix_ms = Some(expires_at_unix_ms);
        runtime.observation.last_refresh_success_unix_ms = Some(now_unix_ms);
        runtime.observation.failure_class = None;
        let access_token = std::mem::take(&mut *token.access_token);
        runtime.cached = Some(CachedToken {
            value: Zeroizing::new(access_token.clone()),
            expires_at_unix_ms,
            revision,
            candidate_pending,
        });
        AliyunAccessToken::from_vault(access_token, revision, candidate_pending)
    }

    async fn exchange_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<TokenResponse, FailureClass> {
        match self.config.refresh_issuer {
            AliyunRefreshIssuer::NativeOAuth => {
                self.exchange_refresh_token_native(refresh_token).await
            }
            AliyunRefreshIssuer::OpenListOnline => {
                self.exchange_refresh_token_openlist(refresh_token).await
            }
        }
    }

    async fn exchange_refresh_token_native(
        &self,
        refresh_token: &str,
    ) -> Result<TokenResponse, FailureClass> {
        let request = RefreshRequest {
            client_id: &self.config.client_id,
            grant_type: "refresh_token",
            refresh_token,
        };
        let Ok(response) = self
            .client
            .post(self.token_endpoint.clone())
            .json(&request)
            .send()
            .await
        else {
            return Err(FailureClass::ProviderUnavailable);
        };
        let status = response.status();
        let bytes = read_response_bounded(response, self.config.maximum_response_bytes).await?;
        if !status.is_success() {
            let error = serde_json::from_slice::<OAuthErrorResponse>(&bytes).ok();
            return Err(classify_oauth_failure(status, error.as_ref()));
        }
        serde_json::from_slice(&bytes).map_err(|_| FailureClass::CredentialReauthorizationRequired)
    }

    /// Refreshes through the supported `OpenList` online renewal endpoint.
    /// The stored refresh credential must be a JWT with identity claims;
    /// the renewal response must keep the same
    /// `sub`/`aud` and yield enough remaining lifetime.
    async fn exchange_refresh_token_openlist(
        &self,
        refresh_token: &str,
    ) -> Result<TokenResponse, FailureClass> {
        let old_refresh =
            jwt_claims(refresh_token).ok_or(FailureClass::CredentialReauthorizationRequired)?;
        let mut url = self.openlist_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("refresh_ui", refresh_token);
        url.query_pairs_mut().append_pair("server_use", "true");
        url.query_pairs_mut()
            .append_pair("driver_txt", "alicloud_qr");
        let Ok(response) = self.client.get(url).send().await else {
            return Err(FailureClass::ProviderUnavailable);
        };
        let status = response.status();
        let bytes = read_response_bounded(response, self.config.maximum_response_bytes).await?;
        if !status.is_success() {
            let parsed = serde_json::from_slice::<OpenListResponse>(&bytes).ok();
            let message = parsed.as_ref().map_or("", |value| value.text.as_str());
            if !permanent_provider_rejection(message) && (status == 429 || status.as_u16() >= 500) {
                return Err(FailureClass::ProviderUnavailable);
            }
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        let refreshed: OpenListResponse = serde_json::from_slice(&bytes)
            .map_err(|_| FailureClass::CredentialReauthorizationRequired)?;
        if !refreshed.text.is_empty()
            || !valid_token(&refreshed.access_token)
            || !valid_token(&refreshed.refresh_token)
        {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        let new_access = jwt_claims(&refreshed.access_token)
            .ok_or(FailureClass::CredentialReauthorizationRequired)?;
        let new_refresh = jwt_claims(&refreshed.refresh_token)
            .ok_or(FailureClass::CredentialReauthorizationRequired)?;
        let now_seconds = self
            .clock
            .now_unix_ms()
            .ok()
            .map_or(0, |ms| u64::try_from(ms / 1000).unwrap_or(0));
        if old_refresh.sub != new_access.sub
            || old_refresh.aud != new_access.aud
            || old_refresh.sub != new_refresh.sub
            || old_refresh.aud != new_refresh.aud
            || new_access.exp <= now_seconds.saturating_add(MINIMUM_GRANT_LIFETIME_SECONDS)
        {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        let expires_in = new_access
            .exp
            .saturating_sub(now_seconds)
            .min(MAXIMUM_EXPIRES_IN_SECONDS);
        Ok(TokenResponse {
            access_token: Zeroizing::new(refreshed.access_token),
            token_type: "Bearer".to_owned(),
            expires_in,
            refresh_token: Some(Zeroizing::new(refreshed.refresh_token)),
        })
    }

    fn persist_rotation(
        &self,
        snapshot: &CredentialSnapshot,
        selected: &[u8],
        returned: Option<Zeroizing<String>>,
        now_unix_ms: i64,
    ) -> Result<CredentialMetadata, FailureClass> {
        match returned {
            Some(next) if next.as_bytes() != selected => {
                let next = validate_owned_token(next)?;
                self.vault
                    .stage_candidate(
                        snapshot.revision(),
                        aliyun_refresh_credential(next.as_bytes().to_vec())?,
                        now_unix_ms,
                    )
                    .map_err(|error| map_vault_failure(&error))
            }
            Some(next) => {
                validate_owned_token(next)?;
                Ok(snapshot.metadata())
            }
            None => Ok(snapshot.metadata()),
        }
    }

    fn token_from_cache(
        &self,
        cached: &CachedToken,
        now_unix_ms: i64,
    ) -> Option<AliyunAccessToken> {
        let refresh_margin_ms = i64::from(self.config.refresh_margin_seconds) * 1_000;
        let usable_until = cached.expires_at_unix_ms.checked_sub(refresh_margin_ms)?;
        if now_unix_ms >= usable_until {
            return None;
        }
        AliyunAccessToken::from_vault(
            cached.value.as_str().to_owned(),
            cached.revision,
            cached.candidate_pending,
        )
        .ok()
    }

    fn accept_provider_probe(
        &self,
        runtime: &mut RuntimeState,
        token: &AliyunAccessToken,
        now_unix_ms: i64,
    ) -> Result<(), FailureClass> {
        let TokenProvenance::Vault {
            revision,
            candidate_pending,
        } = token.provenance()
        else {
            return Ok(());
        };
        let mut metadata = self
            .vault
            .load()
            .map_err(|error| map_vault_failure(&error))?
            .metadata();
        if candidate_pending && metadata.revision == revision && metadata.candidate_pending {
            metadata = self
                .vault
                .promote_candidate(revision, now_unix_ms)
                .map_err(|error| map_vault_failure(&error))?;
        }
        if let Some(cached) = runtime.cached.as_mut() {
            cached.revision = metadata.revision;
            cached.candidate_pending = metadata.candidate_pending;
        }
        runtime.observation.apply_metadata(&metadata);
        runtime.observation.state = AliyunCredentialHealthState::Healthy;
        runtime.observation.last_provider_probe_unix_ms = Some(now_unix_ms);
        runtime.observation.failure_class = None;
        Ok(())
    }
}

#[async_trait]
impl AliyunAccessTokenSource for AliyunVaultTokenSource {
    async fn access_token(&self, destination_id: &str) -> Result<AliyunAccessToken, FailureClass> {
        if destination_id != self.vault.identity().destination_id {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        let now_unix_ms = self.clock.now_unix_ms()?;
        let mut runtime = self.runtime.lock().await;
        if let Some(token) = runtime
            .cached
            .as_ref()
            .and_then(|cached| self.token_from_cache(cached, now_unix_ms))
        {
            return Ok(token);
        }
        runtime.cached = None;
        self.refresh(&mut runtime, now_unix_ms).await
    }

    async fn access_token_accepted(
        &self,
        destination_id: &str,
        token: &AliyunAccessToken,
    ) -> Result<(), FailureClass> {
        if destination_id != self.vault.identity().destination_id {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        let now_unix_ms = self.clock.now_unix_ms()?;
        let mut runtime = self.runtime.lock().await;
        match self.accept_provider_probe(&mut runtime, token, now_unix_ms) {
            Ok(()) => Ok(()),
            Err(class) => {
                record_failure(&mut runtime.observation, class);
                Err(class)
            }
        }
    }

    async fn access_token_rejected(
        &self,
        destination_id: &str,
        _token: &AliyunAccessToken,
        class: FailureClass,
    ) {
        if destination_id != self.vault.identity().destination_id {
            return;
        }
        let mut runtime = self.runtime.lock().await;
        if matches!(
            class,
            FailureClass::CredentialExpired | FailureClass::CredentialReauthorizationRequired
        ) {
            runtime.cached = None;
        }
        record_failure(&mut runtime.observation, class);
    }
}

struct RuntimeState {
    cached: Option<CachedToken>,
    observation: AliyunCredentialHealthObservation,
}

struct CachedToken {
    value: Zeroizing<String>,
    expires_at_unix_ms: i64,
    revision: u64,
    candidate_pending: bool,
}

#[derive(Serialize)]
struct RefreshRequest<'a> {
    client_id: &'a str,
    grant_type: &'static str,
    refresh_token: &'a str,
}

#[derive(Serialize)]
struct AuthorizationCodeRequest<'a> {
    client_id: &'a str,
    grant_type: &'static str,
    code: &'a str,
    redirect_uri: &'a str,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Zeroizing<String>,
    token_type: String,
    expires_in: u64,
    #[serde(default)]
    refresh_token: Option<Zeroizing<String>>,
}

impl TokenResponse {
    fn expires_at_unix_ms(&self, now_unix_ms: i64) -> Result<i64, FailureClass> {
        if self.token_type != "Bearer"
            || self.access_token.is_empty()
            || self.access_token.len() > MAXIMUM_TOKEN_BYTES
            || self
                .access_token
                .bytes()
                .any(|byte| byte.is_ascii_control())
            || self.expires_in == 0
            || self.expires_in > MAXIMUM_EXPIRES_IN_SECONDS
        {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        now_unix_ms
            .checked_add(
                i64::try_from(self.expires_in)
                    .ok()
                    .and_then(|seconds| seconds.checked_mul(1_000))
                    .ok_or(FailureClass::CredentialReauthorizationRequired)?,
            )
            .ok_or(FailureClass::CredentialReauthorizationRequired)
    }
}

#[derive(Deserialize)]
struct OAuthErrorResponse {
    #[serde(default)]
    error: String,
}

/// `OpenList` online renewal response. Tokens are JWTs; `text` carries provider
/// error prose on failure.
#[derive(Deserialize)]
struct OpenListResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    text: String,
}

/// Identity and expiry claims decoded from a provider JWT without signature
/// verification; the token is only ever presented to the pinned renewal
/// endpoint, so the signature is not a local trust boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
struct JwtClaims {
    sub: String,
    aud: String,
    exp: u64,
}

fn jwt_claims(token: &str) -> Option<JwtClaims> {
    if !valid_token(token) {
        return None;
    }
    let mut segments = token.split('.');
    let _header = segments.next()?;
    let payload = segments.next()?;
    let _signature = segments.next()?;
    if segments.next().is_some() {
        return None;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let value = serde_json::from_slice::<serde_json::Value>(&payload).ok()?;
    Some(JwtClaims {
        sub: value.get("sub")?.as_str()?.to_owned(),
        aud: value.get("aud")?.as_str()?.to_owned(),
        exp: value.get("exp")?.as_u64()?,
    })
}

fn account_identity_digest(subject: &str, audience: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"carrack-aliyun-account-identity/v1\0");
    for value in [subject, audience] {
        hasher.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    hex::encode(hasher.finalize())
}
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAXIMUM_TOKEN_BYTES
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
}

fn permanent_provider_rejection(message: &str) -> bool {
    let normalized = message.to_ascii_lowercase();
    ["invalid", "expired", "incorrect", "revoked"]
        .iter()
        .any(|needle| normalized.contains(needle))
}

trait Clock: Send + Sync {
    fn now_unix_ms(&self) -> Result<i64, FailureClass>;
}

struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_ms(&self) -> Result<i64, FailureClass> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| FailureClass::LocalIoFailed)?;
        i64::try_from(duration.as_millis()).map_err(|_| FailureClass::LocalIoFailed)
    }
}

/// Safe construction failures that contain no provider secret material.
#[derive(Debug, Error)]
pub enum AliyunVaultTokenSourceError {
    /// Frozen configuration violates a non-secret bound.
    #[error("invalid Aliyun OAuth configuration: {0}")]
    InvalidConfiguration(&'static str),
    /// Redirect-disabled HTTP client construction failed.
    #[error("failed to construct Aliyun OAuth HTTP client")]
    HttpClient,
}

fn validate_token_endpoint(
    endpoint: &Url,
    allow_loopback: bool,
) -> Result<(), AliyunVaultTokenSourceError> {
    let host = endpoint
        .host_str()
        .ok_or(AliyunVaultTokenSourceError::InvalidConfiguration(
            "token endpoint host",
        ))?;
    let loopback = allow_loopback
        && endpoint.scheme() == "http"
        && matches!(host, "127.0.0.1" | "::1" | "localhost");
    let production = endpoint.scheme() == "https"
        && host == "openapi.alipan.com"
        && endpoint.path() == "/oauth/access_token";
    if (!loopback && !production)
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return Err(AliyunVaultTokenSourceError::InvalidConfiguration(
            "token endpoint",
        ));
    }
    Ok(())
}

fn validate_openlist_endpoint(
    endpoint: &Url,
    allow_loopback: bool,
) -> Result<(), AliyunVaultTokenSourceError> {
    let host = endpoint
        .host_str()
        .ok_or(AliyunVaultTokenSourceError::InvalidConfiguration(
            "openlist endpoint host",
        ))?;
    let loopback = allow_loopback
        && endpoint.scheme() == "http"
        && matches!(host, "127.0.0.1" | "::1" | "localhost");
    let production = endpoint.scheme() == "https"
        && host == "api.oplist.org"
        && endpoint.path() == "/alicloud/renewapi";
    if (!loopback && !production)
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return Err(AliyunVaultTokenSourceError::InvalidConfiguration(
            "openlist endpoint",
        ));
    }
    Ok(())
}

fn bounded_token(bytes: &[u8]) -> Result<Zeroizing<String>, FailureClass> {
    if bytes.is_empty()
        || bytes.len() > MAXIMUM_TOKEN_BYTES
        || bytes.iter().any(u8::is_ascii_control)
    {
        return Err(FailureClass::CredentialReauthorizationRequired);
    }
    let value = str::from_utf8(bytes)
        .map_err(|_| FailureClass::CredentialReauthorizationRequired)?
        .to_owned();
    Ok(Zeroizing::new(value))
}

fn validate_owned_token(value: Zeroizing<String>) -> Result<Zeroizing<String>, FailureClass> {
    bounded_token(value.as_bytes())?;
    Ok(value)
}

async fn read_response_bounded(
    response: reqwest::Response,
    maximum_bytes: u64,
) -> Result<Vec<u8>, FailureClass> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum_bytes)
    {
        return Err(FailureClass::ResourceBudgetExceeded);
    }
    let maximum =
        usize::try_from(maximum_bytes).map_err(|_| FailureClass::ResourceBudgetExceeded)?;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| FailureClass::ProviderUnavailable)?;
        if body.len().saturating_add(chunk.len()) > maximum {
            return Err(FailureClass::ResourceBudgetExceeded);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn classify_oauth_failure(
    status: StatusCode,
    response: Option<&OAuthErrorResponse>,
) -> FailureClass {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return FailureClass::ProviderRateLimited;
    }
    if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
        return FailureClass::ProviderUnavailable;
    }
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        || response.is_some_and(|response| {
            matches!(
                response.error.as_str(),
                "invalid_grant" | "invalid_client" | "access_denied"
            )
        })
    {
        return FailureClass::CredentialReauthorizationRequired;
    }
    FailureClass::CredentialReauthorizationRequired
}

fn map_vault_failure(error: &CredentialVaultError) -> FailureClass {
    match error {
        CredentialVaultError::Io { .. } => FailureClass::LocalIoFailed,
        CredentialVaultError::Conflict => FailureClass::ProviderUnavailable,
        CredentialVaultError::InvalidInput(_)
        | CredentialVaultError::InvalidKey
        | CredentialVaultError::NoPendingCandidate
        | CredentialVaultError::IdentityMismatch
        | CredentialVaultError::CorruptEnvelope
        | CredentialVaultError::AuthenticationFailed
        | CredentialVaultError::CorruptState
        | CredentialVaultError::UnsafePermissions
        | CredentialVaultError::Encoding => FailureClass::CredentialReauthorizationRequired,
    }
}

fn record_failure(observation: &mut AliyunCredentialHealthObservation, class: FailureClass) {
    observation.state = match class {
        FailureClass::CredentialExpired | FailureClass::CredentialReauthorizationRequired => {
            AliyunCredentialHealthState::ReauthorizationRequired
        }
        FailureClass::LocalIoFailed => AliyunCredentialHealthState::LocalStateFailed,
        _ => AliyunCredentialHealthState::ProviderUnavailable,
    };
    observation.failure_class = Some(class);
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_cloud_drive_credentials::{CredentialIdentity, VaultKey};
    use httpmock::Method::POST;
    use httpmock::MockServer;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicI64, Ordering};
    use tempfile::TempDir;

    pub(super) const NOW: i64 = 1_785_700_000_000;

    pub(super) struct TestClock(AtomicI64);

    impl TestClock {
        pub(super) fn new(value: i64) -> Self {
            Self(AtomicI64::new(value))
        }
    }

    impl Clock for TestClock {
        fn now_unix_ms(&self) -> Result<i64, FailureClass> {
            Ok(self.0.load(Ordering::Relaxed))
        }
    }

    pub(super) fn fixture() -> (TempDir, PathBuf, Arc<CredentialVault>) {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private directory");
        let path = directory.path().join("aliyun.credential.json");
        let identity =
            CredentialIdentity::new(ADAPTER_KIND, "aliyun-primary", "canary-v1").expect("identity");
        let vault = Arc::new(
            CredentialVault::new(&path, VaultKey::new([41; 32]), identity).expect("vault"),
        );
        vault
            .initialize(
                SecretMaterial::new(b"refresh-alpha".to_vec()).expect("secret"),
                NOW,
            )
            .expect("initialize");
        (directory, path, vault)
    }

    fn source(
        vault: Arc<CredentialVault>,
        server: &MockServer,
        clock: Arc<TestClock>,
    ) -> AliyunVaultTokenSource {
        let endpoint = Url::parse(&server.url("/oauth/access_token")).expect("endpoint");
        let openlist_endpoint = Url::parse(&server.url("/alicloud/renewapi")).expect("endpoint");
        AliyunVaultTokenSource::build(
            vault,
            AliyunOAuthConfig::production("native-client-1"),
            endpoint,
            openlist_endpoint,
            true,
            clock,
        )
        .expect("source")
    }

    fn load_with_same_key(path: &Path) -> Arc<CredentialVault> {
        let identity = carrack_cloud_drive_credentials::CredentialIdentity::new(
            ADAPTER_KIND,
            "aliyun-primary",
            "canary-v1",
        )
        .expect("identity");
        Arc::new(
            CredentialVault::new(path, VaultKey::new([41; 32]), identity).expect("restarted vault"),
        )
    }

    #[tokio::test]
    async fn rotated_refresh_is_staged_until_provider_accepts_access_token() {
        let server = MockServer::start();
        let (_directory, path, vault) = fixture();
        let refresh = server.mock(|when, then| {
            when.method(POST)
                .path("/oauth/access_token")
                .json_body(json!({
                    "client_id": "native-client-1",
                    "grant_type": "refresh_token",
                    "refresh_token": "refresh-alpha"
                }));
            then.status(200).json_body(json!({
                "access_token": "access-beta",
                "token_type": "Bearer",
                "expires_in": 7200,
                "refresh_token": "refresh-beta"
            }));
        });
        let clock = Arc::new(TestClock::new(NOW + 1));
        let source = source(vault, &server, clock);
        let token = source
            .access_token("aliyun-primary")
            .await
            .expect("access token");
        assert_eq!(token.expose(), "access-beta");
        let pending = load_with_same_key(&path).load().expect("pending vault");
        assert_eq!(pending.revision(), 2);
        assert_eq!(
            pending.candidate().expect("candidate").expose(),
            b"refresh-beta"
        );
        assert_eq!(pending.active().expose(), b"refresh-alpha");

        source
            .access_token_accepted("aliyun-primary", &token)
            .await
            .expect("provider proof");
        let promoted = load_with_same_key(&path).load().expect("promoted vault");
        assert_eq!(promoted.revision(), 3);
        assert_eq!(promoted.active().expose(), b"refresh-beta");
        assert_eq!(
            promoted.previous().expect("previous").expose(),
            b"refresh-alpha"
        );
        let disk = fs::read_to_string(path).expect("encrypted state");
        assert!(!disk.contains("refresh-alpha"));
        assert!(!disk.contains("refresh-beta"));
        let health = source.health().await;
        assert_eq!(health.state, AliyunCredentialHealthState::Healthy);
        assert_eq!(health.vault_revision, Some(3));
        assert_eq!(health.last_provider_probe_unix_ms, Some(NOW + 1));
        let health_json = serde_json::to_string(&health).expect("health JSON");
        assert!(!health_json.contains("refresh-alpha"));
        assert!(!health_json.contains("refresh-beta"));
        assert!(!health_json.contains("access-beta"));
        refresh.assert_calls(1);
    }

    #[tokio::test]
    async fn pending_candidate_survives_process_restart() {
        let first_server = MockServer::start();
        let (_directory, path, vault) = fixture();
        let first_refresh = first_server.mock(|when, then| {
            when.method(POST)
                .path("/oauth/access_token")
                .json_body(json!({
                    "client_id": "native-client-1",
                    "grant_type": "refresh_token",
                    "refresh_token": "refresh-alpha"
                }));
            then.status(200).json_body(json!({
                "access_token": "access-beta",
                "token_type": "Bearer",
                "expires_in": 7200,
                "refresh_token": "refresh-beta"
            }));
        });
        let first = source(vault, &first_server, Arc::new(TestClock::new(NOW + 1)));
        let _unproven = first
            .access_token("aliyun-primary")
            .await
            .expect("first access");
        first_refresh.assert_calls(1);
        drop(first);

        let second_server = MockServer::start();
        let second_refresh = second_server.mock(|when, then| {
            when.method(POST)
                .path("/oauth/access_token")
                .json_body(json!({
                    "client_id": "native-client-1",
                    "grant_type": "refresh_token",
                    "refresh_token": "refresh-beta"
                }));
            then.status(200).json_body(json!({
                "access_token": "access-gamma",
                "token_type": "Bearer",
                "expires_in": 7200,
                "refresh_token": "refresh-gamma"
            }));
        });
        let restarted = source(
            load_with_same_key(&path),
            &second_server,
            Arc::new(TestClock(AtomicI64::new(NOW + 2))),
        );
        let token = restarted
            .access_token("aliyun-primary")
            .await
            .expect("restarted access");
        restarted
            .access_token_accepted("aliyun-primary", &token)
            .await
            .expect("provider proof");
        second_refresh.assert_calls(1);
        let final_state = load_with_same_key(&path).load().expect("final vault");
        assert_eq!(final_state.active().expose(), b"refresh-gamma");
        assert_eq!(
            final_state.previous().expect("previous").expose(),
            b"refresh-alpha"
        );
    }

    #[tokio::test]
    async fn provider_failure_does_not_rotate_durable_credential() {
        let server = MockServer::start();
        let (_directory, _path, vault) = fixture();
        let failure = server.mock(|when, then| {
            when.method(POST).path("/oauth/access_token");
            then.status(503)
                .json_body(json!({"error": "temporarily_unavailable"}));
        });
        let source = source(
            Arc::clone(&vault),
            &server,
            Arc::new(TestClock::new(NOW + 1)),
        );
        assert_eq!(
            source.access_token("aliyun-primary").await.err(),
            Some(FailureClass::ProviderUnavailable)
        );
        let snapshot = vault.load().expect("unchanged state");
        assert_eq!(snapshot.revision(), 1);
        assert!(snapshot.candidate().is_none());
        assert_eq!(
            source.health().await.state,
            AliyunCredentialHealthState::ProviderUnavailable
        );
        failure.assert_calls(1);
    }

    #[tokio::test]
    async fn unexpired_access_token_is_reused_without_refresh_storm() {
        let server = MockServer::start();
        let (_directory, _path, vault) = fixture();
        let refresh = server.mock(|when, then| {
            when.method(POST).path("/oauth/access_token");
            then.status(200).json_body(json!({
                "access_token": "access-alpha",
                "token_type": "Bearer",
                "expires_in": 7200
            }));
        });
        let source = source(vault, &server, Arc::new(TestClock::new(NOW + 1)));
        let first = source
            .access_token("aliyun-primary")
            .await
            .expect("first token");
        let second = source
            .access_token("aliyun-primary")
            .await
            .expect("cached token");
        assert_eq!(first.expose(), second.expose());
        refresh.assert_calls(1);
    }

    #[tokio::test]
    async fn credential_rejection_invalidates_only_the_access_token_cache() {
        let server = MockServer::start();
        let (_directory, _path, vault) = fixture();
        let refresh = server.mock(|when, then| {
            when.method(POST).path("/oauth/access_token");
            then.status(200).json_body(json!({
                "access_token": "access-alpha",
                "token_type": "Bearer",
                "expires_in": 7200
            }));
        });
        let source = source(
            Arc::clone(&vault),
            &server,
            Arc::new(TestClock::new(NOW + 1)),
        );
        let token = source
            .access_token("aliyun-primary")
            .await
            .expect("first token");
        source
            .access_token_rejected("aliyun-primary", &token, FailureClass::CredentialExpired)
            .await;
        assert_eq!(
            source.health().await.state,
            AliyunCredentialHealthState::ReauthorizationRequired
        );
        let _replacement = source
            .access_token("aliyun-primary")
            .await
            .expect("replacement token");
        refresh.assert_calls(2);
        assert_eq!(vault.load().expect("vault").revision(), 1);
    }
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    use serde_json::json;

    fn config() -> AliyunAuthorizeConfig {
        AliyunAuthorizeConfig {
            client_id: "native-client-1".to_owned(),
            redirect_uri: "http://127.0.0.1:17341/callback".to_owned(),
            scope: vec![
                "user:base".to_owned(),
                "file:all:read".to_owned(),
                "file:all:write".to_owned(),
            ],
        }
    }

    fn redirect_disabled_client() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client")
    }

    #[test]
    fn authorization_url_pins_client_redirect_scope_and_state() {
        let url = config()
            .authorization_url(&"ab".repeat(16))
            .expect("authorization url");
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("openapi.alipan.com"));
        assert_eq!(url.path(), "/oauth/authorize");
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("client_id".to_owned(), "native-client-1".to_owned()),
                (
                    "redirect_uri".to_owned(),
                    "http://127.0.0.1:17341/callback".to_owned(),
                ),
                ("response_type".to_owned(), "code".to_owned()),
                (
                    "scope".to_owned(),
                    "user:base file:all:read file:all:write".to_owned(),
                ),
                ("state".to_owned(), "ab".repeat(16)),
            ]
        );
    }

    #[test]
    fn authorization_config_rejects_unsafe_redirect_uris_and_states() {
        let mut bad_redirect = config();
        bad_redirect.redirect_uri = "http://evil.example/callback".to_owned();
        assert!(bad_redirect.authorization_url(&"ab".repeat(16)).is_err());

        let mut http_non_loopback = config();
        http_non_loopback.redirect_uri = "http://localhost:17341/callback".to_owned();
        assert!(
            http_non_loopback
                .authorization_url(&"ab".repeat(16))
                .is_err()
        );

        let mut https_loopback = config();
        https_loopback.redirect_uri = "https://alipan.com/oauth_redirect".to_owned();
        assert!(https_loopback.authorization_url(&"ab".repeat(16)).is_ok());

        for bad in ["", "state", &"A".repeat(64), &"ab".repeat(80)] {
            assert!(config().authorization_url(bad).is_err());
        }
    }

    #[test]
    fn authorization_config_rejects_whitespace_scopes_and_empty_lists() {
        let mut whitespace = config();
        whitespace.scope = vec!["file:all:read file:all:write".to_owned()];
        assert!(whitespace.authorization_url(&"ab".repeat(16)).is_err());

        let mut empty = config();
        empty.scope.clear();
        assert!(empty.authorization_url(&"ab".repeat(16)).is_err());
    }

    #[tokio::test]
    async fn code_exchange_returns_the_initial_refresh_credential() {
        let server = httpmock::MockServer::start();
        let token_endpoint =
            Url::parse(&format!("{}/oauth/access_token", server.base_url())).expect("endpoint");
        let client = redirect_disabled_client();
        let mock = server.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path("/oauth/access_token")
                .json_body(json!({
                    "client_id": "native-client-1",
                    "grant_type": "authorization_code",
                    "code": "code-alpha",
                    "redirect_uri": "http://127.0.0.1:17341/callback",
                }));
            then.status(200).json_body(json!({
                "access_token": "access-alpha",
                "token_type": "Bearer",
                "expires_in": 7200,
                "refresh_token": "refresh-alpha"
            }));
        });
        let material = config()
            .exchange_authorization_code_at("code-alpha", &client, &token_endpoint)
            .await
            .expect("exchange");
        assert_eq!(material.expose(), b"refresh-alpha");
        mock.assert();
    }

    #[tokio::test]
    async fn code_exchange_rejects_responses_without_refresh_credential() {
        let server = httpmock::MockServer::start();
        let token_endpoint =
            Url::parse(&format!("{}/oauth/access_token", server.base_url())).expect("endpoint");
        let client = redirect_disabled_client();
        server.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path("/oauth/access_token");
            then.status(200).json_body(json!({
                "access_token": "access-alpha",
                "token_type": "Bearer",
                "expires_in": 7200
            }));
        });
        assert!(
            config()
                .exchange_authorization_code_at("code-alpha", &client, &token_endpoint)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn code_exchange_classifies_provider_error_responses() {
        let server = httpmock::MockServer::start();
        let token_endpoint =
            Url::parse(&format!("{}/oauth/access_token", server.base_url())).expect("endpoint");
        let client = redirect_disabled_client();
        server.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path("/oauth/access_token");
            then.status(400)
                .json_body(json!({"error": "invalid_grant"}));
        });
        assert!(
            config()
                .exchange_authorization_code_at("bad-code", &client, &token_endpoint)
                .await
                .is_err()
        );
    }

    #[test]
    fn generated_state_is_hex_and_unique_enough() {
        let first = generate_authorization_state().expect("state");
        let second = generate_authorization_state().expect("state");
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(*first, *second);
        assert!(validate_authorization_state(&first).is_ok());
    }
}

#[cfg(test)]
mod openlist_tests {
    use super::tests::{NOW, TestClock, fixture};
    use super::*;
    use carrack_cloud_drive_credentials::{CredentialIdentity, SecretMaterial, VaultKey};
    use httpmock::{Method::GET, MockServer};
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    fn jwt(sub: &str, aud: &str, exp: u64) -> String {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::json!({"sub": sub, "aud": aud, "exp": exp})
                .to_string()
                .as_bytes(),
        );
        format!("e30.{payload}.c2ln")
    }

    /// Vault whose active refresh credential is the given JWT.
    fn openlist_fixture(refresh: &str) -> (tempfile::TempDir, Arc<CredentialVault>) {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private directory");
        let path = directory.path().join("aliyun-openlist.json");
        let identity =
            CredentialIdentity::new(ADAPTER_KIND, "aliyun-primary", "canary-v1").expect("identity");
        let vault = Arc::new(
            CredentialVault::new(&path, VaultKey::new([41; 32]), identity).expect("vault"),
        );
        vault
            .initialize(
                SecretMaterial::new(refresh.as_bytes().to_vec()).expect("secret"),
                NOW,
            )
            .expect("initialize");
        (directory, vault)
    }

    fn openlist_source(
        vault: Arc<CredentialVault>,
        server: &MockServer,
        clock: Arc<TestClock>,
    ) -> AliyunVaultTokenSource {
        let endpoint = Url::parse(&server.url("/oauth/access_token")).expect("endpoint");
        let openlist_endpoint = Url::parse(&server.url("/alicloud/renewapi")).expect("endpoint");
        AliyunVaultTokenSource::build(
            vault,
            AliyunOAuthConfig::production("native-client-1").with_openlist(),
            endpoint,
            openlist_endpoint,
            true,
            clock,
        )
        .expect("source")
    }

    #[tokio::test]
    async fn openlist_refresh_rotates_credentials_with_same_identity() {
        let server = MockServer::start();
        let old_refresh = jwt("account-1", "client-1", 1_785_700_000_000 + 30 * 86400);
        let (_directory, vault) = openlist_fixture(&old_refresh);
        let mock = server.mock(|when, then| {
            when.method(GET)
                .path("/alicloud/renewapi")
                .query_param("driver_txt", "alicloud_qr");
            then.status(200).json_body(json!({
                "access_token": jwt("account-1", "client-1", 1_785_700_000_100 + 7200),
                "refresh_token": jwt("account-1", "client-1", 1_785_700_000_000 + 60 * 86400),
                "text": ""
            }));
        });
        let clock = Arc::new(TestClock::new(NOW + 1));
        let source = openlist_source(vault.clone(), &server, clock);
        let token = source.access_token("aliyun-primary").await.expect("token");
        assert_eq!(
            token.expose(),
            jwt("account-1", "client-1", 1_785_700_000_100 + 7200)
        );
        mock.assert();
        source
            .access_token_accepted("aliyun-primary", &token)
            .await
            .expect("provider accepted token");
        let identity = source
            .provider_identity()
            .await
            .expect("redacted provider identity");
        assert_eq!(
            identity.account_identity_digest_hex,
            account_identity_digest("account-1", "client-1")
        );
        assert_eq!(identity.account_identity_digest_hex.len(), 64);
        assert!(!identity.account_identity_digest_hex.contains("account-1"));
        // Provider acceptance promotes the rotated refresh token.
        let pending = vault.load().expect("state");
        assert!(pending.candidate().is_none());
    }

    #[tokio::test]
    async fn openlist_refresh_rejects_identity_change() {
        let server = MockServer::start();
        let old_refresh = jwt("account-1", "client-1", 1_785_700_000_000 + 30 * 86400);
        let (_directory, vault) = openlist_fixture(&old_refresh);
        server.mock(|when, then| {
            when.method(GET).path("/alicloud/renewapi");
            then.status(200).json_body(json!({
                "access_token": jwt("other-account", "client-1", 1_785_700_000_100 + 7200),
                "refresh_token": jwt("other-account", "client-1", 1_785_700_000_000 + 60 * 86400),
                "text": ""
            }));
        });
        let clock = Arc::new(TestClock::new(NOW + 1));
        let source = openlist_source(vault, &server, clock);
        match source.access_token("aliyun-primary").await {
            Err(class) => assert_eq!(class, FailureClass::CredentialReauthorizationRequired),
            Ok(_) => panic!("identity change must fail"),
        }
    }

    #[tokio::test]
    async fn openlist_refresh_classifies_permanent_and_transient_rejections() {
        let server = MockServer::start();
        let old_refresh = jwt("account-1", "client-1", 1_785_700_000_000 + 30 * 86400);
        server.mock(|when, then| {
            when.method(GET).path("/alicloud/renewapi");
            then.status(200).json_body(json!({
                "access_token": "",
                "refresh_token": "",
                "text": "refresh token expired"
            }));
        });
        let (_directory, vault) = openlist_fixture(&old_refresh);
        let clock = Arc::new(TestClock::new(NOW + 1));
        let source = openlist_source(vault, &server, clock.clone());
        match source.access_token("aliyun-primary").await {
            Err(class) => assert_eq!(class, FailureClass::CredentialReauthorizationRequired),
            Ok(_) => panic!("expired text must fail"),
        }

        // Transient 429 stays retryable.
        let server2 = MockServer::start();
        server2.mock(|when, then| {
            when.method(GET).path("/alicloud/renewapi");
            then.status(429).json_body(json!({"text": "rate limited"}));
        });
        let (_directory2, vault2) = openlist_fixture(&old_refresh);
        let source2 = openlist_source(vault2, &server2, clock);
        match source2.access_token("aliyun-primary").await {
            Err(class) => assert_eq!(class, FailureClass::ProviderUnavailable),
            Ok(_) => panic!("429 must be transient"),
        }
    }

    #[tokio::test]
    async fn openlist_refresh_rejects_non_jwt_stored_credential() {
        let server = MockServer::start();
        let (_directory, _path, vault) = fixture(); // refresh-alpha is not a JWT
        let clock = Arc::new(TestClock::new(NOW + 1));
        let source = openlist_source(vault, &server, clock);
        match source.access_token("aliyun-primary").await {
            Err(class) => assert_eq!(class, FailureClass::CredentialReauthorizationRequired),
            Ok(_) => panic!("non-JWT stored credential must fail"),
        }
    }

    #[test]
    fn parses_identity_and_expiry_from_jwt() {
        let claims = jwt_claims(&jwt("account", "client", 1234)).expect("claims");
        assert_eq!(claims.sub, "account");
        assert_eq!(claims.aud, "client");
        assert_eq!(claims.exp, 1234);
        assert!(jwt_claims("not-a-jwt").is_none());
        assert!(jwt_claims("e30.@@.c2ln").is_none());
        assert!(jwt_claims(&jwt("account", "client", 1234)).is_some());
    }
}
