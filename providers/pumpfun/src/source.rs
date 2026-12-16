//! Pinned identities for the authoritative Pump.fun on-chain programs and IDLs.

use serde::{Deserialize, Serialize};

/// Pump.fun bonding-curve program on Solana mainnet.
pub const PUMP_PROGRAM_ID: &str = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P";
/// `PumpSwap` constant-product AMM program on Solana mainnet.
pub const PUMP_AMM_PROGRAM_ID: &str = "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA";
/// Reviewed upstream revision of `pump-fun/pump-public-docs`.
pub const OFFICIAL_DOCS_REVISION: &str = "9c82f61cb711b044a17f770ab8ce9f9bdf78f333";
/// SHA-256 of `idl/pump.json` at [`OFFICIAL_DOCS_REVISION`].
pub const PUMP_IDL_SHA256: &str =
    "b90bc471327f671449271d5d1d42354d1fae6f5a06502f5834459a3108138e49";
/// SHA-256 of `idl/pump_amm.json` at [`OFFICIAL_DOCS_REVISION`].
pub const PUMP_AMM_IDL_SHA256: &str =
    "6b5c7ec4e5ef9742fa99dc57b0d75b1031b379bba02a7e1b3c5a4cad68d77e56";

/// Closed set of Pump.fun programs admitted by the provider.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Program {
    /// Bonding-curve creation, trading, completion, and migration program.
    Pump,
    /// Post-graduation `PumpSwap` AMM program.
    PumpAmm,
}

impl Program {
    /// Returns the deployed Solana program address.
    #[must_use]
    pub const fn program_id(self) -> &'static str {
        match self {
            Self::Pump => PUMP_PROGRAM_ID,
            Self::PumpAmm => PUMP_AMM_PROGRAM_ID,
        }
    }

    /// Returns the SHA-256 of the matching pinned official IDL.
    #[must_use]
    pub const fn idl_sha256(self) -> &'static str {
        match self {
            Self::Pump => PUMP_IDL_SHA256,
            Self::PumpAmm => PUMP_AMM_IDL_SHA256,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PUMP_AMM_PROGRAM_ID, PUMP_PROGRAM_ID, Program};

    #[test]
    fn program_bindings_are_explicit() {
        assert_eq!(Program::Pump.program_id(), PUMP_PROGRAM_ID);
        assert_eq!(Program::PumpAmm.program_id(), PUMP_AMM_PROGRAM_ID);
        assert_ne!(Program::Pump.idl_sha256(), Program::PumpAmm.idl_sha256());
    }
}
