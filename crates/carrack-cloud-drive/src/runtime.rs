use crate::{CloudDriveDriver, CloudDriveDriverError, CloudDriveDriverRegistry, CloudDriveError};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Strict non-secret runtime configuration schema.
pub const CLOUD_DRIVE_RUNTIME_CONFIG_SCHEMA: &str = "carrack-cloud-drive-runtime-config/v1";
/// One configured destination schema.
pub const CLOUD_DRIVE_RUNTIME_DESTINATION_SCHEMA: &str =
    "carrack-cloud-drive-runtime-destination/v1";
const MAXIMUM_RUNTIME_CONFIG_BYTES: u64 = 1024 * 1024;
const MAXIMUM_DESTINATIONS: usize = 256;

/// Secret-free routing plus provider-owned configuration for one destination.
///
/// `provider_configuration` may contain local credential *references* and
/// provider resource IDs, but factories must reject plaintext access tokens,
/// refresh credentials, signed URLs, or private keys.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeDestination {
    /// Schema identity.
    pub schema: String,
    /// Stable logical destination identity.
    pub destination_id: String,
    /// Immutable account/root/pool generation.
    pub destination_generation: String,
    /// Exact compiled driver kind.
    pub driver_kind: String,
    /// Exact compiled driver revision.
    pub driver_version: String,
    /// Secret-free pool alias.
    pub pool_id: String,
    /// Mandatory provider-relative namespace prefix.
    pub namespace_prefix: String,
    /// Opaque secret manager or systemd credential reference.
    pub credential_reference: String,
    /// Replica-placement failure domain.
    pub failure_domain: String,
    /// Driver-owned strict configuration object.
    pub provider_configuration: Value,
}

/// Complete local configuration for statically compiled cloud-drive factories.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudDriveRuntimeConfig {
    /// Schema identity.
    pub schema: String,
    /// Explicit destination generations available to this process.
    pub destinations: Vec<RuntimeDestination>,
}

impl CloudDriveRuntimeConfig {
    /// Loads one bounded regular JSON file.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-regular, oversized, malformed, or contradictory file.
    pub fn load(path: &Path) -> Result<Self, CloudDriveError> {
        let metadata = fs::metadata(path).map_err(|error| {
            CloudDriveError::InvalidAdapter(format!("inspect cloud-drive config: {error}"))
        })?;
        if !metadata.file_type().is_file()
            || metadata.len() == 0
            || metadata.len() > MAXIMUM_RUNTIME_CONFIG_BYTES
        {
            return invalid("cloud-drive runtime config must be a bounded regular file");
        }
        let body = fs::read(path).map_err(|error| {
            CloudDriveError::InvalidAdapter(format!("read cloud-drive config: {error}"))
        })?;
        let config: Self = serde_json::from_slice(&body).map_err(|error| {
            CloudDriveError::InvalidAdapter(format!("decode cloud-drive config: {error}"))
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Validates closed identities and non-ambiguous endpoint/pool ownership.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed values, duplicates, or a non-object provider config.
    pub fn validate(&self) -> Result<(), CloudDriveError> {
        if self.schema != CLOUD_DRIVE_RUNTIME_CONFIG_SCHEMA
            || self.destinations.is_empty()
            || self.destinations.len() > MAXIMUM_DESTINATIONS
        {
            return invalid("cloud-drive runtime config identity or size is invalid");
        }
        let mut endpoints = BTreeSet::new();
        let mut pools = BTreeSet::new();
        for destination in &self.destinations {
            if destination.schema != CLOUD_DRIVE_RUNTIME_DESTINATION_SCHEMA
                || [
                    &destination.destination_id,
                    &destination.destination_generation,
                    &destination.driver_kind,
                    &destination.driver_version,
                    &destination.pool_id,
                    &destination.credential_reference,
                    &destination.failure_domain,
                ]
                .into_iter()
                .any(|value| !valid_identity(value))
                || !valid_namespace_prefix(&destination.namespace_prefix)
                || !destination.provider_configuration.is_object()
                || !endpoints.insert((
                    destination.destination_id.as_str(),
                    destination.destination_generation.as_str(),
                ))
                || !pools.insert(destination.pool_id.as_str())
            {
                return invalid("cloud-drive runtime destination is invalid or ambiguous");
            }
        }
        Ok(())
    }
}

/// Statically compiled provider factory for one exact driver revision.
pub trait CloudDriveDriverFactory: Send + Sync {
    /// Stable driver kind owned by this factory.
    fn driver_kind(&self) -> &'static str;
    /// Exact compiled driver revision owned by this factory.
    fn driver_version(&self) -> &'static str;
    /// Builds one configured destination without leaking provider types to core logic.
    ///
    /// # Errors
    ///
    /// Returns a bounded provider-local configuration error.
    fn build(
        &self,
        destination: &RuntimeDestination,
    ) -> Result<Box<dyn CloudDriveDriver>, CloudDriveDriverError>;
}

/// Closed registry of compiled provider factories.
#[derive(Default)]
pub struct CloudDriveDriverFactoryRegistry {
    factories: BTreeMap<(String, String), Box<dyn CloudDriveDriverFactory>>,
}

impl CloudDriveDriverFactoryRegistry {
    /// Creates an empty factory registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one exact driver kind and revision.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or duplicate factory identity.
    pub fn register(
        &mut self,
        factory: Box<dyn CloudDriveDriverFactory>,
    ) -> Result<(), CloudDriveError> {
        let kind = factory.driver_kind();
        let version = factory.driver_version();
        if !valid_identity(kind) || !valid_identity(version) {
            return invalid("cloud-drive factory identity is invalid");
        }
        let key = (kind.to_owned(), version.to_owned());
        if self.factories.contains_key(&key) {
            return Err(CloudDriveError::Conflict(
                "cloud-drive factory is already registered".to_owned(),
            ));
        }
        self.factories.insert(key, factory);
        Ok(())
    }

    /// Builds the complete configured destination registry.
    ///
    /// # Errors
    ///
    /// Returns an error when a configured driver is absent or rejects its provider config.
    pub fn build(
        &self,
        config: &CloudDriveRuntimeConfig,
    ) -> Result<CloudDriveDriverRegistry, CloudDriveError> {
        config.validate()?;
        let mut drivers = CloudDriveDriverRegistry::new();
        for destination in &config.destinations {
            let factory = self
                .factories
                .get(&(
                    destination.driver_kind.clone(),
                    destination.driver_version.clone(),
                ))
                .ok_or_else(|| {
                    CloudDriveError::InvalidAdapter(
                        "configured cloud-drive factory is not compiled".to_owned(),
                    )
                })?;
            let driver = factory.build(destination).map_err(|error| {
                CloudDriveError::InvalidAdapter(format!(
                    "cloud-drive factory rejected destination configuration: {error}"
                ))
            })?;
            drivers.register_destination(destination, driver)?;
        }
        Ok(drivers)
    }
}

fn invalid<T>(message: &str) -> Result<T, CloudDriveError> {
    Err(CloudDriveError::InvalidAdapter(message.to_owned()))
}

fn valid_identity(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && !value.starts_with(['.', '/', '-'])
        && !value.contains("..")
        && !value.contains("//")
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
}

fn valid_namespace_prefix(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value.starts_with('/')
        && !value.ends_with('/')
        && !value.contains("..")
        && !value.contains("//")
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config_value() -> Value {
        json!({
            "schema": CLOUD_DRIVE_RUNTIME_CONFIG_SCHEMA,
            "destinations": [{
                "schema": CLOUD_DRIVE_RUNTIME_DESTINATION_SCHEMA,
                "destination_id": "aliyun-primary",
                "destination_generation": "aliyun-primary-20260812",
                "driver_kind": "aliyun-drive-open",
                "driver_version": "aliyun-open/v1",
                "pool_id": "aliyun-primary",
                "namespace_prefix": "Carrack/destinations/aliyun-primary",
                "credential_reference": "systemd-credential/aliyun-vault-key",
                "failure_domain": "aliyun-account-primary",
                "provider_configuration": {
                    "state": "/var/lib/carrack-cloud-drive/aliyun.json"
                }
            }]
        })
    }

    #[test]
    fn runtime_config_keeps_provider_state_behind_one_generic_boundary() {
        let config: CloudDriveRuntimeConfig =
            serde_json::from_value(config_value()).expect("decode runtime config");
        config.validate().expect("valid runtime config");
        assert_eq!(config.destinations[0].driver_kind, "aliyun-drive-open");
        assert_eq!(
            config.destinations[0].namespace_prefix,
            "Carrack/destinations/aliyun-primary"
        );
    }

    #[test]
    fn runtime_config_rejects_pool_alias_reuse() {
        let mut value = config_value();
        let duplicate = value["destinations"][0].clone();
        value["destinations"]
            .as_array_mut()
            .expect("destination array")
            .push(duplicate);
        let config: CloudDriveRuntimeConfig =
            serde_json::from_value(value).expect("decode duplicate config");
        assert!(config.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn runtime_config_accepts_a_managed_symlink_to_a_regular_file() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temporary config directory");
        let target = directory.path().join("cloud-drive.json");
        fs::write(
            &target,
            serde_json::to_vec(&config_value()).expect("config JSON"),
        )
        .expect("write config");
        let link = directory.path().join("managed-config.json");
        symlink(&target, &link).expect("create managed symlink");
        CloudDriveRuntimeConfig::load(&link).expect("load managed config symlink");
    }
}
