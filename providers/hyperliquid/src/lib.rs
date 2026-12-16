//! Hyperliquid acquisition and transformation ownership boundary.

use carrack_core::ProviderSpec;

pub mod backup_layout;
pub mod generation;
pub mod quality;
pub mod realtime;
pub mod realtime_backup_layout;
pub mod scanner;
pub mod universe;

/// Stable Hyperliquid provider registration.
pub const SPEC: ProviderSpec = ProviderSpec { id: "hyperliquid" };

/// Versioned identity for the first Hyperliquid transformation contract.
///
/// The implementation will be added with the first executable dataset pipeline;
/// keeping the identity provider-owned prevents storage code from acquiring
/// exchange semantics.
pub const TRANSFORM_CONTRACT: &str = "hyperliquid-transform/v1";

#[cfg(test)]
mod tests {
    use super::SPEC;

    #[test]
    fn owns_a_dedicated_provider_namespace() {
        assert_eq!(SPEC.vfs_root(), "/carrack/hyperliquid");
    }
}
