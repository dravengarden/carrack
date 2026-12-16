use crate::runtime::RuntimeDestination;
use crate::{AdapterCapabilities, CloudDriveAdapter, CloudDriveError, CloudDriveRecoveryProfile};
use async_trait::async_trait;
use carrack_transfer_contract::{
    STORAGE_POOL_BINDING_SCHEMA, StoragePoolBinding, TRANSFER_ENDPOINT_BINDING_SCHEMA,
    TransferEndpointBinding,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Redacted, provider-neutral destination and credential evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CloudDriveDestinationObservation {
    /// Digest of the authenticated provider account identity.
    pub account_identity_digest_hex: String,
    /// Stable provider storage-space identity, such as a drive ID.
    pub storage_space_id: String,
    /// Stable root-container identity below that storage space.
    pub root_container_id: String,
    /// Digest over the exact storage space and root container.
    pub root_identity_digest_hex: String,
    /// Closed credential state reported to the control plane.
    pub authorization_state: String,
    /// Last successful access-token refresh.
    pub access_token_refreshed_at_ms: u64,
    /// Managed refresh credential expiry.
    pub refresh_expires_at_ms: u64,
    /// Last authenticated provider acceptance.
    pub last_probe_at_ms: u64,
    /// Stable failure class, absent for a healthy observation.
    pub last_failure_class: Option<String>,
    /// Digest of the encrypted credential revision, never plaintext.
    pub credential_revision_digest_hex: String,
}

impl CloudDriveDestinationObservation {
    /// Validates the bounded metadata-only observation.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, digest, timestamp, or health shape.
    pub fn validate(&self) -> Result<(), CloudDriveDriverError> {
        if !valid_digest(&self.account_identity_digest_hex)
            || !valid_resource(&self.storage_space_id)
            || !valid_resource(&self.root_container_id)
            || !valid_digest(&self.root_identity_digest_hex)
            || self.authorization_state != "healthy"
            || self.access_token_refreshed_at_ms == 0
            || self.refresh_expires_at_ms <= self.last_probe_at_ms
            || self.last_probe_at_ms == 0
            || self.last_failure_class.is_some()
            || !valid_digest(&self.credential_revision_digest_hex)
        {
            return Err(CloudDriveDriverError::new(
                "cloud-drive destination observation is invalid",
            ));
        }
        Ok(())
    }
}

/// One compiled cloud-drive implementation and its private configuration.
///
/// Drivers own provider credentials, API quirks, live observation, and
/// adapter construction. Backup planning, publication, indexing, restore, and
/// VFS logic depend only on this boundary and [`CloudDriveAdapter`].
#[async_trait]
pub trait CloudDriveDriver: Send + Sync {
    /// Exact destination-independent recovery profile implemented by this driver.
    fn recovery_profile(&self) -> &CloudDriveRecoveryProfile;

    /// Returns the complete common byte-driver descriptor.
    fn descriptor(&self) -> &carrack_transfer_contract::DriverDescriptor {
        &self.recovery_profile().driver
    }

    /// Binds the common profile to one legacy destination-scoped upload journal.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid profile or destination generation.
    fn capabilities(
        &self,
        destination_generation: &str,
    ) -> Result<AdapterCapabilities, CloudDriveError> {
        self.recovery_profile()
            .bind_destination(destination_generation)
    }

    /// Opens one destination while retaining all credentials inside the driver.
    ///
    /// # Errors
    ///
    /// Returns a bounded provider-local initialization error when the exact
    /// destination cannot be opened by this compiled driver revision.
    fn open(
        &self,
        destination_id: &str,
        destination_generation: &str,
    ) -> Result<Box<dyn CloudDriveAdapter>, CloudDriveDriverError>;

    /// Probes one destination and returns redacted generic identity and credential evidence.
    ///
    /// # Errors
    ///
    /// Returns a bounded provider-local error without response bodies or secrets.
    async fn observe_destination(
        &self,
        destination_id: &str,
        destination_generation: &str,
    ) -> Result<CloudDriveDestinationObservation, CloudDriveDriverError>;
}

/// Provider-local construction failure without exposing a provider type to core logic.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("cloud-drive driver initialization failed: {message}")]
pub struct CloudDriveDriverError {
    message: String,
}

impl CloudDriveDriverError {
    /// Converts one bounded provider-local error into the stable driver boundary.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        let message = message
            .into()
            .chars()
            .filter(|character| !character.is_control())
            .take(512)
            .collect();
        Self { message }
    }
}

/// One configured driver plus its exact secret-free endpoint authority.
pub struct ConfiguredCloudDriveDriver {
    endpoint: TransferEndpointBinding,
    driver: Box<dyn CloudDriveDriver>,
}

impl ConfiguredCloudDriveDriver {
    /// Returns the exact endpoint binding generated from runtime configuration.
    #[must_use]
    pub const fn endpoint(&self) -> &TransferEndpointBinding {
        &self.endpoint
    }

    /// Returns the compiled provider driver without exposing configuration.
    #[must_use]
    pub fn driver(&self) -> &dyn CloudDriveDriver {
        self.driver.as_ref()
    }

    /// Returns the legacy destination-scoped recovery contract.
    ///
    /// # Errors
    ///
    /// Returns an error when the compiled profile is invalid.
    pub fn capabilities(&self) -> Result<AdapterCapabilities, CloudDriveError> {
        self.driver.capabilities(&self.endpoint.endpoint_generation)
    }

    /// Opens the exact configured endpoint.
    ///
    /// # Errors
    ///
    /// Returns a bounded provider-local initialization error.
    pub fn open(&self) -> Result<Box<dyn CloudDriveAdapter>, CloudDriveDriverError> {
        self.driver.open(
            &self.endpoint.endpoint_id,
            &self.endpoint.endpoint_generation,
        )
    }

    /// Probes the exact configured endpoint.
    ///
    /// # Errors
    ///
    /// Returns bounded provider-local or observation validation failures.
    pub async fn observe(&self) -> Result<CloudDriveDestinationObservation, CloudDriveDriverError> {
        let observation = self
            .driver
            .observe_destination(
                &self.endpoint.endpoint_id,
                &self.endpoint.endpoint_generation,
            )
            .await?;
        observation.validate()?;
        Ok(observation)
    }
}

/// Closed runtime registry of statically compiled, explicitly configured destinations.
#[derive(Default)]
pub struct CloudDriveDriverRegistry {
    destinations: BTreeMap<(String, String), ConfiguredCloudDriveDriver>,
}

impl CloudDriveDriverRegistry {
    /// Creates an empty registry. Production callers must register every
    /// destination explicitly before accepting work.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one configured destination and derives its endpoint authority.
    ///
    /// # Errors
    ///
    /// Returns an error for descriptor/configuration drift or duplicate endpoint/pool identity.
    pub fn register_destination(
        &mut self,
        destination: &RuntimeDestination,
        driver: Box<dyn CloudDriveDriver>,
    ) -> Result<(), CloudDriveError> {
        let profile = driver.recovery_profile();
        profile.validate()?;
        let descriptor = driver.descriptor().clone();
        if descriptor.driver_kind != destination.driver_kind
            || descriptor.driver_version != destination.driver_version
        {
            return Err(CloudDriveError::InvalidAdapter(
                "configured driver identity disagrees with its implementation".to_owned(),
            ));
        }
        let descriptor_digest = descriptor
            .digest()
            .map_err(|error| contract_error(&error))?;
        let pool = StoragePoolBinding {
            schema: STORAGE_POOL_BINDING_SCHEMA.to_owned(),
            pool_id: destination.pool_id.clone(),
            driver_kind: descriptor.driver_kind.clone(),
            driver_version: descriptor.driver_version.clone(),
            capability_generation: descriptor.capability_generation.clone(),
            capability_digest_sha256: descriptor_digest.clone(),
            namespace_prefix: destination.namespace_prefix.clone(),
            credential_reference: destination.credential_reference.clone(),
            failure_domain: destination.failure_domain.clone(),
            payload_route: descriptor.payload_route,
        };
        pool.validate_with_driver(&descriptor)
            .map_err(|error| contract_error(&error))?;
        let endpoint = TransferEndpointBinding {
            schema: TRANSFER_ENDPOINT_BINDING_SCHEMA.to_owned(),
            endpoint_id: destination.destination_id.clone(),
            endpoint_generation: destination.destination_generation.clone(),
            driver: descriptor,
            driver_descriptor_sha256: descriptor_digest,
            pool_binding_sha256: pool.digest().map_err(|error| contract_error(&error))?,
            pool,
            driver_profile_sha256: profile.digest()?,
        };
        endpoint
            .validate()
            .map_err(|error| contract_error(&error))?;
        let key = (
            endpoint.endpoint_id.clone(),
            endpoint.endpoint_generation.clone(),
        );
        if self.destinations.contains_key(&key)
            || self
                .destinations
                .values()
                .any(|registered| registered.endpoint.pool.pool_id == endpoint.pool.pool_id)
        {
            return Err(CloudDriveError::Conflict(
                "cloud-drive endpoint or pool is already registered".to_owned(),
            ));
        }
        self.destinations
            .insert(key, ConfiguredCloudDriveDriver { endpoint, driver });
        Ok(())
    }

    /// Resolves one exact destination generation.
    ///
    /// # Errors
    ///
    /// Returns an error rather than falling back to another root or generation.
    pub fn resolve_destination(
        &self,
        destination_id: &str,
        destination_generation: &str,
    ) -> Result<&ConfiguredCloudDriveDriver, CloudDriveError> {
        self.destinations
            .get(&(destination_id.to_owned(), destination_generation.to_owned()))
            .ok_or_else(|| {
                CloudDriveError::InvalidAdapter(
                    "accepted cloud-drive destination is not configured".to_owned(),
                )
            })
    }

    /// Resolves one exact endpoint and proves its compiled driver identity.
    ///
    /// # Errors
    ///
    /// Returns an error for absent endpoint configuration or driver drift.
    pub fn resolve_for(
        &self,
        adapter_kind: &str,
        adapter_version: &str,
        destination_id: &str,
        destination_generation: &str,
    ) -> Result<&ConfiguredCloudDriveDriver, CloudDriveError> {
        let configured = self.resolve_destination(destination_id, destination_generation)?;
        let descriptor = &configured.endpoint.driver;
        if descriptor.driver_kind != adapter_kind || descriptor.driver_version != adapter_version {
            return Err(CloudDriveError::InvalidAdapter(
                "cloud-drive endpoint driver disagrees with accepted authority".to_owned(),
            ));
        }
        Ok(configured)
    }
}

fn contract_error(error: &carrack_transfer_contract::ContractError) -> CloudDriveError {
    CloudDriveError::InvalidAdapter(format!("cloud-drive transfer binding is invalid: {error}"))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_resource(value: &str) -> bool {
    (1..=512).contains(&value.len())
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CLOUD_DRIVE_RECOVERY_PROFILE_SCHEMA, CapabilitySupport};
    use carrack_transfer_contract::DriverDescriptor;
    use serde_json::json;

    struct FixtureDriver {
        profile: CloudDriveRecoveryProfile,
    }

    #[async_trait]
    impl CloudDriveDriver for FixtureDriver {
        fn recovery_profile(&self) -> &CloudDriveRecoveryProfile {
            &self.profile
        }

        fn open(
            &self,
            _destination_id: &str,
            _destination_generation: &str,
        ) -> Result<Box<dyn CloudDriveAdapter>, CloudDriveDriverError> {
            Err(CloudDriveDriverError::new("fixture driver does not open"))
        }

        async fn observe_destination(
            &self,
            _destination_id: &str,
            _destination_generation: &str,
        ) -> Result<CloudDriveDestinationObservation, CloudDriveDriverError> {
            Err(CloudDriveDriverError::new(
                "fixture driver does not observe",
            ))
        }
    }

    fn profile() -> CloudDriveRecoveryProfile {
        let driver: DriverDescriptor = serde_json::from_slice(include_bytes!(
            "../../../contracts/transfer/driver-aliyun-cloud-drive-v1.json"
        ))
        .expect("decode driver fixture");
        CloudDriveRecoveryProfile {
            schema: CLOUD_DRIVE_RECOVERY_PROFILE_SCHEMA.to_owned(),
            driver,
            listed_part_sha256: CapabilitySupport::Unsupported,
            idempotent_part_upload: CapabilitySupport::Unsupported,
            idempotent_complete: CapabilitySupport::Unsupported,
        }
    }

    fn destination(generation: &str, pool_id: &str) -> RuntimeDestination {
        RuntimeDestination {
            schema: crate::CLOUD_DRIVE_RUNTIME_DESTINATION_SCHEMA.to_owned(),
            destination_id: "aliyun-primary".to_owned(),
            destination_generation: generation.to_owned(),
            driver_kind: "aliyun-drive-open".to_owned(),
            driver_version: "aliyun-open/v1".to_owned(),
            pool_id: pool_id.to_owned(),
            namespace_prefix: "Carrack/destinations/aliyun-primary".to_owned(),
            credential_reference: "systemd-credential/aliyun-vault-key".to_owned(),
            failure_domain: "aliyun-account-primary".to_owned(),
            provider_configuration: json!({}),
        }
    }

    #[test]
    fn registry_keeps_endpoint_and_capability_generations_separate() {
        let generation = "aliyun-root-generation-20260812";
        let mut registry = CloudDriveDriverRegistry::new();
        registry
            .register_destination(
                &destination(generation, "aliyun-primary"),
                Box::new(FixtureDriver { profile: profile() }),
            )
            .expect("register fixture destination");
        let configured = registry
            .resolve_for(
                "aliyun-drive-open",
                "aliyun-open/v1",
                "aliyun-primary",
                generation,
            )
            .expect("resolve exact destination");
        assert_eq!(configured.endpoint().endpoint_generation, generation);
        assert_eq!(
            configured.endpoint().driver.capability_generation,
            "aliyun-live-canary-20260809/v1"
        );
        assert_eq!(
            configured
                .capabilities()
                .expect("legacy capabilities")
                .generation,
            generation
        );
        assert!(
            registry
                .resolve_destination("aliyun-primary", "another-generation")
                .is_err()
        );
    }
}
