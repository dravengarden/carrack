use async_trait::async_trait;
use carrack_cloud_drive::FailureClass;
use zeroize::Zeroizing;

const MAXIMUM_ACCESS_TOKEN_BYTES: usize = 16 * 1024;

/// Ephemeral access token returned by the Hawk credential broker.
///
/// The value is zeroized on drop and deliberately implements neither `Debug`
/// nor serialization.
pub struct AliyunAccessToken {
    value: Zeroizing<String>,
    provenance: TokenProvenance,
}

#[derive(Clone, Copy)]
pub(crate) enum TokenProvenance {
    External,
    Vault {
        revision: u64,
        candidate_pending: bool,
    },
}

impl AliyunAccessToken {
    /// Wraps one freshly resolved bearer token.
    ///
    /// # Errors
    ///
    /// Returns `CredentialReauthorizationRequired` for empty, unbounded, or
    /// header-unsafe material.
    pub fn new(value: String) -> Result<Self, FailureClass> {
        if value.is_empty()
            || value.len() > MAXIMUM_ACCESS_TOKEN_BYTES
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(FailureClass::CredentialReauthorizationRequired);
        }
        Ok(Self {
            value: Zeroizing::new(value),
            provenance: TokenProvenance::External,
        })
    }

    /// Borrows the raw bearer material for a single provider API request.
    ///
    /// Callers outside this crate (CLI tools, live probes, canaries) need
    /// the value to build the `Authorization: Bearer` header; it must never
    /// be logged, persisted, or re-issued.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.value.as_str()
    }

    pub(crate) fn from_vault(
        value: String,
        revision: u64,
        candidate_pending: bool,
    ) -> Result<Self, FailureClass> {
        let mut token = Self::new(value)?;
        token.provenance = TokenProvenance::Vault {
            revision,
            candidate_pending,
        };
        Ok(token)
    }

    pub(crate) const fn provenance(&self) -> TokenProvenance {
        self.provenance
    }
}

/// Hawk-local source of short-lived Aliyun access tokens.
///
/// Implementations own refresh-token storage, atomic rotation, monitoring, and
/// reauthorization. The adapter never receives the durable credential.
#[async_trait]
pub trait AliyunAccessTokenSource: Send + Sync {
    /// Resolves one fresh access token for the exact destination.
    async fn access_token(&self, destination_id: &str) -> Result<AliyunAccessToken, FailureClass>;

    /// Confirms that the provider accepted a token for an authenticated API
    /// request. Vault-backed sources use this proof to promote a staged refresh
    /// credential; static test sources need no action.
    async fn access_token_accepted(
        &self,
        _destination_id: &str,
        _token: &AliyunAccessToken,
    ) -> Result<(), FailureClass> {
        Ok(())
    }

    /// Reports a bounded provider rejection. Vault-backed sources invalidate
    /// cached access tokens for credential failures but retain durable refresh
    /// candidates for explicit recovery or reauthorization.
    async fn access_token_rejected(
        &self,
        _destination_id: &str,
        _token: &AliyunAccessToken,
        _class: FailureClass,
    ) {
    }
}
