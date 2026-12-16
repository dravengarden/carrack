//! Transfer-driver binding for telemetry object storage.

use carrack_transfer_contract::{DriverDescriptor, DriverOperation, PayloadRoute};

const R2_DRIVER_DESCRIPTOR: &str =
    include_str!("../../../contracts/transfer/driver-telemetry-r2-v1.json");

/// Loads the exact shared R2 driver descriptor used by telemetry relay and Hawk.
///
/// # Errors
///
/// Returns an error when the compiled fixture no longer satisfies the shared
/// descriptor schema.
pub fn r2_driver_descriptor() -> Result<DriverDescriptor, carrack_transfer_contract::ContractError>
{
    let descriptor: DriverDescriptor = serde_json::from_str(R2_DRIVER_DESCRIPTOR)?;
    descriptor.validate_active()?;
    Ok(descriptor)
}

pub(crate) fn supports_direct_r2(operations: &[DriverOperation]) -> bool {
    r2_driver_descriptor().is_ok_and(|descriptor| {
        descriptor.payload_route == PayloadRoute::DirectNoAmbientProxy
            && descriptor.supports(operations)
    })
}

pub(crate) fn direct_r2_maximum_object_bytes() -> Option<u64> {
    r2_driver_descriptor()
        .ok()
        .map(|descriptor| descriptor.limits.maximum_object_bytes)
}

pub(crate) fn valid_direct_object_endpoint(endpoint: &url::Url) -> bool {
    endpoint.scheme() == "https"
        && endpoint
            .host_str()
            .and_then(|host| host.strip_suffix(".r2.cloudflarestorage.com"))
            .is_some_and(|prefix| !prefix.is_empty())
        && endpoint.port().is_none()
        && endpoint.username().is_empty()
        && endpoint.password().is_none()
        && endpoint.path() == "/"
        && endpoint.query().is_none()
        && endpoint.fragment().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_transfer_contract::DriverOperation::{Delete, List, Read, Stat, Write};

    #[test]
    fn telemetry_binds_the_shared_direct_r2_generation() {
        let descriptor = r2_driver_descriptor().expect("shared R2 descriptor");
        assert_eq!(descriptor.payload_route, PayloadRoute::DirectNoAmbientProxy);
        assert!(descriptor.supports(&[Delete, List, Read, Stat, Write]));
    }

    #[test]
    fn direct_object_endpoint_rejects_indirection_and_embedded_secrets() {
        assert!(valid_direct_object_endpoint(
            &url::Url::parse("https://account.r2.cloudflarestorage.com").expect("valid URL")
        ));
        assert!(!valid_direct_object_endpoint(
            &url::Url::parse("http://account.r2.cloudflarestorage.com").expect("valid URL")
        ));
        assert!(!valid_direct_object_endpoint(
            &url::Url::parse("https://user:secret@account.example").expect("valid URL")
        ));
        assert!(!valid_direct_object_endpoint(
            &url::Url::parse("https://account.r2.cloudflarestorage.com/prefix").expect("valid URL")
        ));
    }
}
