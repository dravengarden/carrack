//! Aliyun Drive Open API adapter for Carrack cloud-drive backup.
//!
//! The adapter is source-neutral and contains no credential persistence,
//! control-plane decisions, or remote deletion. Access tokens are supplied by
//! a Hawk-local broker for one request and are never serialized or logged.

#![forbid(unsafe_code)]

mod adapter;
mod credential;
mod http;
mod model;
mod oauth;
mod production;
mod transport;

pub use adapter::{AliyunAdapter, AliyunAdapterConfig, AliyunDestinationRootObservation};
pub use credential::{AliyunAccessToken, AliyunAccessTokenSource};
pub use oauth::{
    ALIYUN_CREDENTIAL_HEALTH_SCHEMA, AliyunAuthorizeConfig, AliyunCredentialHealthObservation,
    AliyunCredentialHealthState, AliyunOAuthConfig, AliyunProviderIdentityObservation,
    AliyunRefreshIssuer, AliyunVaultTokenSource, AliyunVaultTokenSourceError,
    OPENLIST_ONLINE_ISSUER, PRODUCTION_AUTHORIZE_ENDPOINT, aliyun_refresh_credential,
    generate_authorization_state,
};
pub use production::{
    ALIYUN_CAPABILITY_GENERATION, AliyunProductionConfig, AliyunProductionDriver,
    AliyunProductionDriverFactory, production_recovery_profile,
};

/// Statically compiled adapter kind.
pub const ADAPTER_KIND: &str = "aliyun-drive-open";
/// Statically compiled production contract revision.
pub const ADAPTER_VERSION: &str = "aliyun-open/v1";
/// Official production API origin.
pub const PRODUCTION_API_ORIGIN: &str = "https://openapi.alipan.com/";
/// Official production consumer Open API token endpoint.
pub const PRODUCTION_TOKEN_ENDPOINT: &str = "https://openapi.alipan.com/oauth/access_token";
