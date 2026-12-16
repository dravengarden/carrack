//! Provider-neutral, crash-recoverable cloud-drive upload contracts.
//!
//! The crate deliberately separates immutable upload plans, provider adapters,
//! pure recovery decisions, and Hawk-local durable state. It does not contain
//! source semantics, credentials, signed URLs, or control-plane lifecycle
//! authority.

#![forbid(unsafe_code)]

mod adapter;
mod driver;
mod journal;
mod model;
mod profile;
mod recovery;
mod runtime;

pub use adapter::{
    AdapterCapabilities, AdapterError, CapabilitySupport, CloudDriveAdapter, ObservedPart,
    PartBody, PayloadTransportRoute, PrepareOutcome, RangeRead, RemoteStat, SessionObservation,
    SessionState,
};
pub use driver::{
    CloudDriveDestinationObservation, CloudDriveDriver, CloudDriveDriverError,
    CloudDriveDriverRegistry, ConfiguredCloudDriveDriver,
};
pub use journal::{UploadJournal, UploadSnapshot};
pub use model::{
    ContentObjectKind, FailureClass, PlannedPart, RemoteObject, UploadPlan, UploadSession,
    UploadedPartReceipt, VerificationLevel, plan_parts,
};
pub use profile::{CLOUD_DRIVE_RECOVERY_PROFILE_SCHEMA, CloudDriveRecoveryProfile};
pub use recovery::{
    RecoveryAction, RecoveryContext, UploadState, UploadStateRecord, UploadTransition,
    apply_transition, decide_recovery,
};
pub use runtime::{
    CLOUD_DRIVE_RUNTIME_CONFIG_SCHEMA, CLOUD_DRIVE_RUNTIME_DESTINATION_SCHEMA,
    CloudDriveDriverFactory, CloudDriveDriverFactoryRegistry, CloudDriveRuntimeConfig,
    RuntimeDestination,
};
use thiserror::Error;

/// Immutable upload-plan schema identity.
pub const UPLOAD_PLAN_SCHEMA: &str = "carrack-cloud-drive-upload-plan/v1";
/// Append-only upload-state schema identity.
pub const UPLOAD_STATE_SCHEMA: &str = "carrack-cloud-drive-upload-state/v1";
/// Durable multipart-receipt schema identity.
pub const UPLOAD_PART_RECEIPT_SCHEMA: &str = "carrack-cloud-drive-part-receipt/v1";

/// Closed local contract and journal failures.
#[derive(Debug, Error)]
pub enum CloudDriveError {
    /// An immutable upload plan failed validation.
    #[error("invalid upload plan: {0}")]
    InvalidPlan(String),
    /// A provider capability or bounded response failed validation.
    #[error("invalid cloud-drive adapter evidence: {0}")]
    InvalidAdapter(String),
    /// An append-only journal invariant failed.
    #[error("invalid upload journal: {0}")]
    Journal(String),
    /// A compare-and-swap or immutable identity conflicted.
    #[error("upload journal conflict: {0}")]
    Conflict(String),
    /// Durable bytes or their hash chain were corrupt.
    #[error("corrupt upload journal: {0}")]
    Corrupt(String),
    /// Canonical local encoding failed.
    #[error("cloud-drive encoding failed: {0}")]
    Encoding(String),
    /// `SQLite` rejected a local journal operation.
    #[error("upload journal SQLite failure: {0}")]
    Sqlite(#[from] rusqlite::Error),
}
