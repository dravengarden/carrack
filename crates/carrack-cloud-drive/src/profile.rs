use crate::{AdapterCapabilities, CapabilitySupport, CloudDriveError, PayloadTransportRoute};
use carrack_transfer_contract::{
    CapabilitySupport as TransferCapabilitySupport, DriverDescriptor, DriverOperation, PayloadRoute,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Provider-specific recovery behavior layered on the common byte-driver contract.
pub const CLOUD_DRIVE_RECOVERY_PROFILE_SCHEMA: &str = "carrack-cloud-drive-recovery-profile/v1";

/// Exact recovery semantics for one compiled cloud-drive driver generation.
///
/// The embedded driver descriptor is destination-independent. Binding this
/// profile to a destination generation produces the legacy
/// [`AdapterCapabilities`] value consumed by the established upload journal,
/// so old receipts remain readable while new tasks freeze the common driver
/// descriptor and this profile separately.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CloudDriveRecoveryProfile {
    /// Schema identity.
    pub schema: String,
    /// Complete common byte-driver descriptor.
    pub driver: DriverDescriptor,
    /// Whether authoritative listed parts carry exact SHA-256 values.
    pub listed_part_sha256: CapabilitySupport,
    /// Whether repeating one exact part is provider-defined idempotent.
    pub idempotent_part_upload: CapabilitySupport,
    /// Whether repeating completion for one exact session is idempotent.
    pub idempotent_complete: CapabilitySupport,
}

impl CloudDriveRecoveryProfile {
    /// Validates the common descriptor and cloud-drive recovery dependencies.
    ///
    /// # Errors
    ///
    /// Returns an error when the active descriptor cannot satisfy the common
    /// upload/restore boundary or recovery evidence is contradictory.
    pub fn validate(&self) -> Result<(), CloudDriveError> {
        if self.schema != CLOUD_DRIVE_RECOVERY_PROFILE_SCHEMA {
            return invalid("unsupported cloud-drive recovery profile");
        }
        self.driver.validate_active().map_err(|error| {
            CloudDriveError::InvalidAdapter(format!(
                "cloud-drive transfer descriptor is invalid: {error}"
            ))
        })?;
        let required = [
            DriverOperation::ConditionalCreate,
            DriverOperation::ExactRangeRead,
            DriverOperation::MultipartWrite,
            DriverOperation::Read,
            DriverOperation::StableVersionIdentity,
            DriverOperation::Stat,
            DriverOperation::Write,
        ];
        if !self.driver.supports(&required) {
            return invalid("active cloud-drive profile lacks required operations");
        }
        let resumable = supported(self.driver.capabilities.resumable_multipart);
        let authoritative = supported(self.driver.capabilities.authoritative_part_listing);
        if (!resumable
            && (authoritative
                || self.listed_part_sha256.is_supported()
                || self.idempotent_part_upload.is_supported()))
            || (self.listed_part_sha256.is_supported() && !authoritative)
        {
            return invalid("cloud-drive recovery profile is contradictory");
        }
        Ok(())
    }

    /// Produces the established destination-scoped recovery contract.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid destination generation or profile.
    pub fn bind_destination(
        &self,
        destination_generation: &str,
    ) -> Result<AdapterCapabilities, CloudDriveError> {
        self.validate()?;
        let exact_range = supported(self.driver.capabilities.exact_range_read);
        let capabilities = AdapterCapabilities {
            adapter_kind: self.driver.driver_kind.clone(),
            generation: destination_generation.to_owned(),
            payload_transport_route: match self.driver.payload_route {
                PayloadRoute::DirectNoAmbientProxy => PayloadTransportRoute::DirectNoAmbientProxy,
                PayloadRoute::ReviewedProxyEnvironment => {
                    PayloadTransportRoute::ReviewedProxyEnvironment
                }
                PayloadRoute::LocalOnly => {
                    return invalid("cloud-drive payload route cannot be local-only");
                }
            },
            maximum_object_bytes: self.driver.limits.maximum_object_bytes,
            minimum_non_final_part_bytes: self.driver.limits.minimum_part_bytes,
            maximum_part_bytes: self.driver.limits.maximum_part_bytes,
            maximum_parts: self.driver.limits.maximum_parts,
            resumable_multipart: recovery_support(self.driver.capabilities.resumable_multipart),
            authoritative_part_listing: recovery_support(
                self.driver.capabilities.authoritative_part_listing,
            ),
            listed_part_sha256: self.listed_part_sha256,
            idempotent_part_upload: self.idempotent_part_upload,
            idempotent_complete: self.idempotent_complete,
            exact_range_reads: if exact_range {
                CapabilitySupport::Supported
            } else {
                CapabilitySupport::Unsupported
            },
            maximum_exact_range_read_bytes: exact_range
                .then_some(self.driver.limits.maximum_range_bytes),
        };
        capabilities.validate()?;
        Ok(capabilities)
    }

    /// Returns the canonical profile SHA-256 frozen by endpoint bindings.
    ///
    /// # Errors
    ///
    /// Returns validation or JSON encoding failures.
    pub fn digest(&self) -> Result<String, CloudDriveError> {
        self.validate()?;
        let body = serde_json::to_vec(self)
            .map_err(|error| CloudDriveError::Encoding(error.to_string()))?;
        Ok(hex::encode(Sha256::digest(body)))
    }
}

const fn supported(value: TransferCapabilitySupport) -> bool {
    matches!(value, TransferCapabilitySupport::Supported)
}

const fn recovery_support(value: TransferCapabilitySupport) -> CapabilitySupport {
    if supported(value) {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unsupported
    }
}

fn invalid<T>(message: &str) -> Result<T, CloudDriveError> {
    Err(CloudDriveError::InvalidAdapter(message.to_owned()))
}
