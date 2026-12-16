//! Provider-neutral, HTTP-client-free range download primitives.
//!
//! The kernel does not perform HTTP I/O, choose providers, refresh credentials,
//! or install signal handlers. Async callers drive the same state and framing
//! checks as the bounded, scoped-thread executor. A blocking consumer supplies
//! its own direct HTTP transport and implements its end-to-end timeout contract.

#![forbid(unsafe_code)]

mod config;
mod kernel;
mod protocol;
mod telemetry;

#[cfg(unix)]
mod blocking;
#[cfg(unix)]
pub mod conformance;

pub use config::*;
pub use kernel::*;
pub use protocol::*;
pub use telemetry::*;

#[cfg(unix)]
pub use blocking::*;
