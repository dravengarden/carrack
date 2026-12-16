//! Pump.fun acquisition and deterministic transformation ownership boundary.

use carrack_core::ProviderSpec;

pub mod artifact;
pub mod capture;
pub mod events;
pub mod generation;
pub mod historical;
pub mod realtime;
pub mod reconciliation;
pub mod source;

/// Stable Pump.fun provider registration.
pub const SPEC: ProviderSpec = ProviderSpec { id: "pumpfun" };

/// Legacy transform identity for decoded Pump economic events with replay rows.
pub const TRANSFORM_CONTRACT_V1: &str = "pumpfun-solana-events/v1";
/// Versioned identity for decoded Pump economic events with deterministic replay removal.
pub const TRANSFORM_CONTRACT: &str = "pumpfun-solana-events/v2";

#[cfg(test)]
mod tests {
    use super::SPEC;

    #[test]
    fn owns_a_dedicated_provider_namespace() {
        assert_eq!(SPEC.vfs_root(), "/carrack/pumpfun");
    }
}
