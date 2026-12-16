use crate::{
    ADAPTER_KIND, ADAPTER_VERSION, AliyunAccessTokenSource, AliyunAdapter, AliyunAdapterConfig,
    AliyunCredentialHealthState, AliyunOAuthConfig, AliyunVaultTokenSource,
};
use async_trait::async_trait;
use carrack_cloud_drive::{
    CLOUD_DRIVE_RECOVERY_PROFILE_SCHEMA, CapabilitySupport, CloudDriveAdapter,
    CloudDriveDestinationObservation, CloudDriveDriver, CloudDriveDriverError,
    CloudDriveDriverFactory, CloudDriveRecoveryProfile, RuntimeDestination,
};
use carrack_cloud_drive_credentials::{CredentialIdentity, CredentialVault, VaultKey};
use carrack_transfer_contract::{
    ActivationState, CapabilitySupport as TransferCapabilitySupport, DRIVER_DESCRIPTOR_SCHEMA,
    DriverCapabilities, DriverDescriptor, DriverLimits, PayloadRoute,
};
use serde::Deserialize;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Immutable live-canary capability generation, independent of destination credentials.
pub const ALIYUN_CAPABILITY_GENERATION: &str = "aliyun-live-canary-20260809/v1";
const PART_BYTES: u64 = 20 * 1024 * 1024;
const MAXIMUM_OBJECT_BYTES: u64 = 1024 * 1024 * 1024;
const MAXIMUM_PART_COUNT: u32 = 10_000;
const MAXIMUM_API_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const MAXIMUM_RANGE_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAXIMUM_LIST_PAGES: u16 = 100;
const DOWNLOAD_URL_EXPIRY_SECONDS: u32 = 60;
const MAXIMUM_CONCURRENCY: u32 = 32;

/// Strict provider-owned runtime configuration for one Aliyun destination.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliyunProductionConfig {
    /// Encrypted credential-vault state file.
    pub state: PathBuf,
    /// Systemd credential containing the vault encryption key.
    pub key_file: PathBuf,
    /// Exact Aliyun drive identity.
    pub drive_id: String,
    /// Exact root folder identity.
    pub root_folder_id: String,
}

impl AliyunProductionConfig {
    fn validate(&self) -> Result<(), CloudDriveDriverError> {
        if !self.state.is_absolute()
            || !self.key_file.is_absolute()
            || !valid_provider_resource(&self.drive_id)
            || !valid_provider_resource(&self.root_folder_id)
        {
            return Err(CloudDriveDriverError::new(
                "Aliyun production configuration is invalid",
            ));
        }
        Ok(())
    }
}

/// Statically compiled Aliyun production driver factory.
#[derive(Clone, Copy, Debug, Default)]
pub struct AliyunProductionDriverFactory;

impl CloudDriveDriverFactory for AliyunProductionDriverFactory {
    fn driver_kind(&self) -> &'static str {
        ADAPTER_KIND
    }

    fn driver_version(&self) -> &'static str {
        ADAPTER_VERSION
    }

    fn build(
        &self,
        destination: &RuntimeDestination,
    ) -> Result<Box<dyn CloudDriveDriver>, CloudDriveDriverError> {
        let expected_namespace = format!("Carrack/destinations/{}", destination.destination_id);
        if destination.namespace_prefix != expected_namespace {
            return Err(CloudDriveDriverError::new(
                "Aliyun destination namespace does not match Carrack object keys",
            ));
        }
        let config: AliyunProductionConfig = serde_json::from_value(
            destination.provider_configuration.clone(),
        )
        .map_err(|error| {
            CloudDriveDriverError::new(format!("decode Aliyun production configuration: {error}"))
        })?;
        validate_credential_binding(&destination.credential_reference, &config.key_file)?;
        Ok(Box::new(AliyunProductionDriver::new(config)?))
    }
}

/// Configured Aliyun implementation used behind the generic driver boundary.
pub struct AliyunProductionDriver {
    config: AliyunProductionConfig,
    profile: CloudDriveRecoveryProfile,
}

impl AliyunProductionDriver {
    /// Creates one configured driver without opening credentials or network clients.
    ///
    /// # Errors
    ///
    /// Returns a bounded error for malformed provider configuration or profile drift.
    pub fn new(config: AliyunProductionConfig) -> Result<Self, CloudDriveDriverError> {
        config.validate()?;
        let profile = production_recovery_profile();
        profile
            .validate()
            .map_err(|error| CloudDriveDriverError::new(error.to_string()))?;
        Ok(Self { config, profile })
    }

    fn build_adapter(
        &self,
        destination_id: &str,
        destination_generation: &str,
    ) -> Result<(Arc<AliyunVaultTokenSource>, AliyunAdapter), CloudDriveDriverError> {
        let identity =
            CredentialIdentity::new(ADAPTER_KIND, destination_id, destination_generation)
                .map_err(redacted)?;
        let vault = Arc::new(
            CredentialVault::new(
                &self.config.state,
                VaultKey::read_systemd_credential(&self.config.key_file).map_err(redacted)?,
                identity,
            )
            .map_err(redacted)?,
        );
        let source = Arc::new(
            AliyunVaultTokenSource::new(
                vault,
                AliyunOAuthConfig::production("agent-transfer").with_openlist(),
            )
            .map_err(redacted)?,
        );
        let tokens: Arc<dyn AliyunAccessTokenSource> = source.clone();
        let capabilities = self
            .profile
            .bind_destination(destination_generation)
            .map_err(redacted)?;
        let adapter = AliyunAdapter::new(
            AliyunAdapterConfig {
                destination_id: destination_id.to_owned(),
                drive_id: self.config.drive_id.clone(),
                root_folder_id: self.config.root_folder_id.clone(),
                capabilities,
                allowed_data_host_suffixes: vec![
                    carrack_aliyun_drive_protocol::UPLOAD_HOST_SUFFIX.to_owned(),
                    carrack_aliyun_drive_protocol::DOWNLOAD_HOST_SUFFIX.to_owned(),
                ],
                maximum_api_response_bytes: MAXIMUM_API_RESPONSE_BYTES,
                maximum_range_read_bytes: MAXIMUM_RANGE_READ_BYTES,
                maximum_list_pages: MAXIMUM_LIST_PAGES,
                download_url_expiry_seconds: DOWNLOAD_URL_EXPIRY_SECONDS,
            },
            tokens,
        )
        .map_err(redacted)?;
        Ok((source, adapter))
    }
}

#[async_trait]
impl CloudDriveDriver for AliyunProductionDriver {
    fn recovery_profile(&self) -> &CloudDriveRecoveryProfile {
        &self.profile
    }

    fn open(
        &self,
        destination_id: &str,
        destination_generation: &str,
    ) -> Result<Box<dyn CloudDriveAdapter>, CloudDriveDriverError> {
        self.build_adapter(destination_id, destination_generation)
            .map(|(_source, adapter)| Box::new(adapter) as Box<dyn CloudDriveAdapter>)
    }

    async fn observe_destination(
        &self,
        destination_id: &str,
        destination_generation: &str,
    ) -> Result<CloudDriveDestinationObservation, CloudDriveDriverError> {
        let (source, adapter) = self.build_adapter(destination_id, destination_generation)?;
        let root = adapter.probe_destination_root().await.map_err(redacted)?;
        let health = source.health().await;
        if health.state != AliyunCredentialHealthState::Healthy
            || health.candidate_pending
            || health.failure_class.is_some()
        {
            return Err(CloudDriveDriverError::new(
                "Aliyun credential did not become healthy after provider acceptance",
            ));
        }
        let identity = source
            .provider_identity()
            .await
            .map_err(|class| CloudDriveDriverError::new(format!("provider identity: {class:?}")))?;
        if health.credential_revision_digest.as_deref()
            != Some(identity.credential_revision_digest_hex.as_str())
        {
            return Err(CloudDriveDriverError::new(
                "Aliyun credential identity and provider probe revision disagree",
            ));
        }
        let observation = CloudDriveDestinationObservation {
            account_identity_digest_hex: identity.account_identity_digest_hex,
            storage_space_id: root.drive_id,
            root_container_id: root.root_folder_id,
            root_identity_digest_hex: root.root_identity_digest_hex,
            authorization_state: "healthy".to_owned(),
            access_token_refreshed_at_ms: positive_timestamp(
                health.last_refresh_success_unix_ms,
                "Aliyun access token refresh time",
            )?,
            refresh_expires_at_ms: positive_timestamp(
                Some(identity.refresh_expires_at_unix_ms),
                "Aliyun refresh credential expiry",
            )?,
            last_probe_at_ms: positive_timestamp(
                health.last_provider_probe_unix_ms,
                "Aliyun provider probe time",
            )?,
            last_failure_class: None,
            credential_revision_digest_hex: identity.credential_revision_digest_hex,
        };
        observation.validate()?;
        Ok(observation)
    }
}

/// Returns the exact live-canary-backed provider recovery profile.
#[must_use]
pub fn production_recovery_profile() -> CloudDriveRecoveryProfile {
    CloudDriveRecoveryProfile {
        schema: CLOUD_DRIVE_RECOVERY_PROFILE_SCHEMA.to_owned(),
        driver: DriverDescriptor {
            schema: DRIVER_DESCRIPTOR_SCHEMA.to_owned(),
            driver_kind: ADAPTER_KIND.to_owned(),
            driver_version: ADAPTER_VERSION.to_owned(),
            protocol_family: "aliyun-drive-open-api".to_owned(),
            capability_generation: ALIYUN_CAPABILITY_GENERATION.to_owned(),
            activation: ActivationState::Active,
            payload_route: PayloadRoute::DirectNoAmbientProxy,
            capabilities: DriverCapabilities {
                stat: TransferCapabilitySupport::Supported,
                list: TransferCapabilitySupport::Unsupported,
                read: TransferCapabilitySupport::Supported,
                exact_range_read: TransferCapabilitySupport::Supported,
                write: TransferCapabilitySupport::Supported,
                conditional_create: TransferCapabilitySupport::Supported,
                delete: TransferCapabilitySupport::Unsupported,
                multipart_write: TransferCapabilitySupport::Supported,
                resumable_multipart: TransferCapabilitySupport::Unsupported,
                authoritative_part_listing: TransferCapabilitySupport::Unsupported,
                stable_version_identity: TransferCapabilitySupport::Supported,
                server_sha256: TransferCapabilitySupport::Unsupported,
            },
            limits: DriverLimits {
                maximum_object_bytes: MAXIMUM_OBJECT_BYTES,
                maximum_range_bytes: MAXIMUM_RANGE_READ_BYTES,
                minimum_part_bytes: 1,
                maximum_part_bytes: PART_BYTES,
                maximum_parts: MAXIMUM_PART_COUNT,
                maximum_concurrency: MAXIMUM_CONCURRENCY,
            },
        },
        listed_part_sha256: CapabilitySupport::Unsupported,
        idempotent_part_upload: CapabilitySupport::Unsupported,
        idempotent_complete: CapabilitySupport::Unsupported,
    }
}

fn positive_timestamp(value: Option<i64>, description: &str) -> Result<u64, CloudDriveDriverError> {
    let value =
        value.ok_or_else(|| CloudDriveDriverError::new(format!("missing {description}")))?;
    u64::try_from(value)
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| CloudDriveDriverError::new(format!("invalid {description}")))
}

fn redacted(error: impl std::fmt::Display) -> CloudDriveDriverError {
    CloudDriveDriverError::new(error.to_string())
}

fn valid_provider_resource(value: &str) -> bool {
    (1..=512).contains(&value.len())
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
}

fn validate_credential_binding(
    credential_reference: &str,
    key_file: &Path,
) -> Result<(), CloudDriveDriverError> {
    let credential_name = credential_reference
        .strip_prefix("systemd-credential/")
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .ok_or_else(|| {
            CloudDriveDriverError::new(
                "Aliyun credential reference must name one systemd credential",
            )
        })?;
    let credential_relative = key_file.strip_prefix("/run/credentials").ok();
    if credential_relative
        .as_ref()
        .is_none_or(|relative| relative.components().count() < 2)
        || key_file
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
        || key_file.file_name().and_then(|name| name.to_str()) != Some(credential_name)
    {
        return Err(CloudDriveDriverError::new(
            "Aliyun credential reference does not match its systemd credential file",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_cloud_drive::CLOUD_DRIVE_RUNTIME_DESTINATION_SCHEMA;
    use serde_json::json;

    fn runtime_destination(credential_reference: &str, key_file: &str) -> RuntimeDestination {
        RuntimeDestination {
            schema: CLOUD_DRIVE_RUNTIME_DESTINATION_SCHEMA.to_owned(),
            destination_id: "aliyun-primary".to_owned(),
            destination_generation: "aliyun-primary-20260812".to_owned(),
            driver_kind: ADAPTER_KIND.to_owned(),
            driver_version: ADAPTER_VERSION.to_owned(),
            pool_id: "aliyun-primary".to_owned(),
            namespace_prefix: "Carrack/destinations/aliyun-primary".to_owned(),
            credential_reference: credential_reference.to_owned(),
            failure_domain: "aliyun-account-primary".to_owned(),
            provider_configuration: json!({
                "state": "/var/lib/carrack-cloud-drive/aliyun.credential.json",
                "key_file": key_file,
                "drive_id": "drive-id",
                "root_folder_id": "root-folder-id"
            }),
        }
    }

    #[test]
    fn production_profile_matches_the_cross_language_driver_fixture() {
        let fixture: DriverDescriptor = serde_json::from_slice(include_bytes!(
            "../../../contracts/transfer/driver-aliyun-cloud-drive-v1.json"
        ))
        .expect("decode Aliyun driver fixture");
        let profile = production_recovery_profile();
        assert_eq!(profile.driver, fixture);
        assert_eq!(
            profile.driver.digest().expect("driver digest"),
            "46bfe9ff14e887a89e0c4ba322d60b358dfd6ac2f32e71f7f10dff93ffc43525"
        );
        assert_eq!(
            profile.digest().expect("profile digest"),
            "40230a397b16de5a784b592030d97167039de029117a978e0cb8c54b2512f3cb"
        );
        assert_eq!(
            profile.driver.payload_route,
            PayloadRoute::DirectNoAmbientProxy
        );
    }

    #[test]
    fn production_factory_closes_the_systemd_credential_reference() {
        let factory = AliyunProductionDriverFactory;
        factory
            .build(&runtime_destination(
                "systemd-credential/aliyun-vault-key",
                "/run/credentials/carrack-cloud-drive/aliyun-vault-key",
            ))
            .expect("matching credential binding");

        assert!(
            factory
                .build(&runtime_destination(
                    "systemd-credential/another-key",
                    "/run/credentials/carrack-cloud-drive/aliyun-vault-key",
                ))
                .is_err()
        );
        assert!(
            factory
                .build(&runtime_destination(
                    "systemd-credential/aliyun-vault-key",
                    "/tmp/aliyun-vault-key",
                ))
                .is_err()
        );
    }
}
