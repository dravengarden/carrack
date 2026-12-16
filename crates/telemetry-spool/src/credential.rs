//! Signed retrieval of short-lived, bucket-scoped telemetry credentials.

use std::path::Path;

use carrack_agent::{ExecutorPrivateKey, SignedHttpClient};
use reqwest::{Method, StatusCode, Url};
use serde::Deserialize;

use crate::Credentials;

const CREDENTIAL_PATH: &str = "/api/v1/executor-telemetry:credentials";

/// Non-secret identity and endpoint configuration.
#[derive(Clone, Debug)]
pub struct CredentialProviderConfig {
    /// Carrack control-plane base URL.
    pub control_endpoint: Url,
    /// Registered executor ID.
    pub executor_id: String,
    /// Active executor generation.
    pub executor_generation: u64,
    /// systemd credential file name containing the executor private key.
    pub key_credential: String,
    /// Expected telemetry pool from static configuration.
    pub telemetry_pool_id: String,
    /// Expected destination bucket from static configuration.
    pub bucket: String,
}

/// One temporary credential lease.
pub struct CredentialLease {
    /// R2 session credentials.
    pub credentials: Credentials,
    /// Whole-second expiry represented in milliseconds.
    pub expires_at_ms: u64,
}

#[derive(Deserialize)]
struct CredentialResponse {
    telemetry_pool_id: String,
    bucket: String,
    credentials: TemporaryCredentials,
}

#[derive(Deserialize)]
struct TemporaryCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expires_at_ms: u64,
}

/// Authenticated provider for renewable telemetry sessions.
pub struct CredentialProvider {
    config: CredentialProviderConfig,
    client: SignedHttpClient,
}

impl CredentialProvider {
    /// Load the executor identity from its systemd credential.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe configuration, a missing credential, or an
    /// invalid executor key.
    pub fn from_systemd_credential(config: CredentialProviderConfig) -> Result<Self, Error> {
        if config.executor_id.is_empty()
            || config.executor_generation == 0
            || config.key_credential.is_empty()
            || config.key_credential.contains('/')
            || config.telemetry_pool_id.is_empty()
            || config.bucket.is_empty()
        {
            return Err(Error::InvalidConfig);
        }
        let directory =
            std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(Error::MissingCredentialDirectory)?;
        let key = Path::new(&directory).join(&config.key_credential);
        let signer = ExecutorPrivateKey::load_systemd_credential(&key)?
            .signer(config.executor_id.clone(), config.executor_generation)?;
        let client = SignedHttpClient::new(config.control_endpoint.clone(), signer)?;
        Ok(Self { config, client })
    }

    /// Request a fresh session and bind its non-secret placement to config.
    ///
    /// # Errors
    ///
    /// Returns an error when signed transport fails, the control plane rejects
    /// the generation, or the response disagrees with static placement.
    pub async fn fetch(&self) -> Result<CredentialLease, Error> {
        let response = self
            .client
            .send(Method::POST, CREDENTIAL_PATH, None, Vec::new())
            .await?;
        if !response.status().is_success() {
            return Err(Error::RemoteStatus(response.status()));
        }
        let response = response.json::<CredentialResponse>().await?;
        if response.telemetry_pool_id != self.config.telemetry_pool_id
            || response.bucket != self.config.bucket
            || response.credentials.access_key_id.is_empty()
            || response.credentials.secret_access_key.len() != 64
            || response.credentials.session_token.is_empty()
            || response.credentials.expires_at_ms == 0
        {
            return Err(Error::InvalidResponse);
        }
        Ok(CredentialLease {
            credentials: Credentials::temporary(
                response.credentials.access_key_id,
                response.credentials.secret_access_key,
                response.credentials.session_token,
            ),
            expires_at_ms: response.credentials.expires_at_ms,
        })
    }
}

/// Credential retrieval failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Static identity or placement is unsafe.
    #[error("invalid telemetry credential provider configuration")]
    InvalidConfig,
    /// systemd did not provide the executor identity directory.
    #[error("missing systemd credentials directory")]
    MissingCredentialDirectory,
    /// The authenticated response disagreed with static placement.
    #[error("telemetry credential response disagrees with configuration")]
    InvalidResponse,
    /// Control plane rejected the credential request.
    #[error("control plane rejected telemetry credentials with {0}")]
    RemoteStatus(StatusCode),
    /// Shared executor identity or signed transport failure.
    #[error(transparent)]
    ExecutorIdentity(#[from] carrack_agent::Error),
    /// Response transport or decoding failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
}
