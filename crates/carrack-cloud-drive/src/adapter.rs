use crate::{
    CloudDriveError, FailureClass, PlannedPart, RemoteObject, UploadPlan, UploadSession,
    UploadedPartReceipt,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use thiserror::Error;
use tokio::io::AsyncRead;

/// Heap-owned bounded stream for exactly one planned upload part.
pub type PartBody = Pin<Box<dyn AsyncRead + Send + Unpin + 'static>>;

/// Frozen yes/no provider capability with an explicit serialized identity.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySupport {
    /// The live capability generation did not prove this behavior.
    Unsupported,
    /// The live capability generation proved this behavior.
    Supported,
}

impl CapabilitySupport {
    /// Returns whether this behavior was positively proven by the frozen
    /// capability generation.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }
}

/// Frozen payload-network contract implemented by one adapter generation.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PayloadTransportRoute {
    /// Payload requests disable ambient proxies and require native host routing.
    DirectNoAmbientProxy,
    /// A separately reviewed adapter may deliberately consume proxy routing.
    ReviewedProxyEnvironment,
}

/// Frozen provider capability generation consumed by recovery decisions.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdapterCapabilities {
    /// Statically compiled adapter kind.
    pub adapter_kind: String,
    /// Immutable live-canary capability generation.
    pub generation: String,
    /// Network-route contract for upload and download bodies.
    pub payload_transport_route: PayloadTransportRoute,
    /// Hard complete-object byte limit.
    pub maximum_object_bytes: u64,
    /// Minimum non-final multipart length.
    pub minimum_non_final_part_bytes: u64,
    /// Maximum multipart length.
    pub maximum_part_bytes: u64,
    /// Maximum number of multipart ranges.
    pub maximum_parts: u32,
    /// Whether interrupted multipart sessions can be resumed.
    pub resumable_multipart: CapabilitySupport,
    /// Whether the provider can list authoritative completed parts.
    pub authoritative_part_listing: CapabilitySupport,
    /// Whether listed parts include an exact SHA-256 Carrack can validate.
    pub listed_part_sha256: CapabilitySupport,
    /// Whether repeating one exact part is provider-defined idempotent.
    pub idempotent_part_upload: CapabilitySupport,
    /// Whether repeating complete for one exact session is provider-defined idempotent.
    pub idempotent_complete: CapabilitySupport,
    /// Whether exact bounded HTTP Range behavior passed a live canary.
    pub exact_range_reads: CapabilitySupport,
    /// Largest exact Range response size directly proven by that canary.
    ///
    /// Absence is required while exact range reads are unsupported. The
    /// adapter's local memory guard may be larger, but planners must consume
    /// only this evidence-backed bound.
    #[serde(default)]
    pub maximum_exact_range_read_bytes: Option<u64>,
}

impl AdapterCapabilities {
    /// Returns the canonical digest used by destination contract bindings.
    ///
    /// # Errors
    ///
    /// Returns an error when the capability set is contradictory or cannot be
    /// encoded canonically.
    pub fn digest(&self) -> Result<String, CloudDriveError> {
        self.validate()?;
        crate::model::canonical_digest(self)
    }

    /// Validates the capability artifact independently of an upload plan.
    ///
    /// # Errors
    ///
    /// Returns an error for contradictory limits or feature dependencies.
    pub fn validate(&self) -> Result<(), CloudDriveError> {
        crate::model::validate_token("adapter kind", &self.adapter_kind)?;
        crate::model::validate_token("adapter generation", &self.generation)?;
        let exact_range_is_consistent =
            match (self.exact_range_reads, self.maximum_exact_range_read_bytes) {
                (CapabilitySupport::Unsupported, None) => true,
                (CapabilitySupport::Supported, Some(bytes)) => {
                    bytes > 0 && bytes <= self.maximum_object_bytes
                }
                _ => false,
            };
        if self.maximum_object_bytes == 0
            || self.minimum_non_final_part_bytes == 0
            || self.maximum_part_bytes < self.minimum_non_final_part_bytes
            || self.maximum_parts == 0
            || (!self.resumable_multipart.is_supported()
                && (self.authoritative_part_listing.is_supported()
                    || self.listed_part_sha256.is_supported()
                    || self.idempotent_part_upload.is_supported()))
            || (self.listed_part_sha256.is_supported()
                && !self.authoritative_part_listing.is_supported())
            || !exact_range_is_consistent
        {
            return Err(CloudDriveError::InvalidAdapter(
                "adapter capability generation is contradictory".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates this capability generation against one frozen upload plan.
    ///
    /// # Errors
    ///
    /// Returns an error for contradictory capabilities or an upload exceeding
    /// exact provider limits.
    pub fn validate_for(&self, plan: &UploadPlan) -> Result<(), CloudDriveError> {
        plan.validate()?;
        self.validate()?;
        if plan.bytes > self.maximum_object_bytes
            || plan.destination_generation != self.generation
            || plan.part_bytes < self.minimum_non_final_part_bytes
            || plan.part_bytes > self.maximum_part_bytes
            || plan.parts.len()
                > usize::try_from(self.maximum_parts).map_err(|error| {
                    CloudDriveError::InvalidAdapter(format!(
                        "maximum part count conversion: {error}"
                    ))
                })?
        {
            return Err(CloudDriveError::InvalidAdapter(
                "adapter capability generation cannot carry the plan".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Result of refuse-on-conflict preparation for one exact remote key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrepareOutcome {
    /// A new durable multipart session was allocated.
    Session(UploadSession),
    /// The exact existing object was independently resolved and may be adopted.
    Existing(RemoteObject),
}

/// Provider-reported multipart session posture.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// The session can accept or reconcile parts.
    Active,
    /// The provider reports completion; exact object stat is still required.
    Completed,
    /// The session expired or no longer exists.
    Expired,
}

/// Bounded provider observation for one completed multipart range.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObservedPart {
    /// One-based part number.
    pub number: u32,
    /// Exact provider-reported byte length.
    pub bytes: u64,
    /// Exact SHA-256 when the capability generation proves it is available.
    pub sha256: Option<String>,
    /// Optional bounded completion identity required by the provider.
    pub provider_part_identity: Option<String>,
}

/// Authoritative bounded multipart-session observation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionObservation {
    /// Current provider session state.
    pub state: SessionState,
    /// Ordered observed completed parts.
    pub parts: Vec<ObservedPart>,
}

/// Exact-key stat outcome; mismatches remain explicit rather than adopted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteStat {
    /// No object currently resolves at the exact key.
    Absent,
    /// One stable object resolves at the exact key.
    Present(RemoteObject),
    /// The key resolves to an object that cannot match the plan.
    Mismatch,
}

/// Bounded result of one exact range read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeRead {
    /// Requested zero-based offset.
    pub offset: u64,
    /// Complete remote object length proven by the response.
    pub total_object_bytes: u64,
    /// Exact response body.
    pub body: Vec<u8>,
}

/// Source-neutral provider failure with explicit side-effect uncertainty.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum AdapterError {
    /// The adapter proves the operation did not succeed.
    #[error("provider operation rejected: {0:?}")]
    Rejected(FailureClass),
    /// The adapter cannot determine whether the external side effect occurred.
    #[error("provider operation result is ambiguous: {0:?}")]
    Ambiguous(FailureClass),
}

/// Statically compiled provider boundary used by the Hawk backup agent.
///
/// Implementations retain credentials internally. Durable session identities
/// returned here must never contain access tokens, signed URLs, or secrets.
#[async_trait]
pub trait CloudDriveAdapter: Send + Sync {
    /// Returns the immutable capability generation used by the task.
    fn capabilities(&self) -> &AdapterCapabilities;

    /// Refuses replacement, prepares a new session, or proves an exact
    /// pre-existing object safe to adopt.
    async fn prepare(&self, plan: &UploadPlan) -> Result<PrepareOutcome, AdapterError>;

    /// Returns authoritative bounded state for one durable session identity.
    async fn inspect_session(
        &self,
        plan: &UploadPlan,
        session: &UploadSession,
    ) -> Result<SessionObservation, AdapterError>;

    /// Uploads one exact planned range from a bounded reader.
    async fn upload_part(
        &self,
        plan: &UploadPlan,
        session: &UploadSession,
        part: &PlannedPart,
        body: PartBody,
    ) -> Result<UploadedPartReceipt, AdapterError>;

    /// Completes one exact multipart session from ordered durable receipts.
    async fn complete(
        &self,
        plan: &UploadPlan,
        session: &UploadSession,
        parts: &[UploadedPartReceipt],
    ) -> Result<RemoteObject, AdapterError>;

    /// Resolves only the exact deterministic key fixed by the plan.
    async fn stat_exact_key(&self, plan: &UploadPlan) -> Result<RemoteStat, AdapterError>;

    /// Reads one exact bounded range for verification or restore.
    async fn read_range(
        &self,
        object: &RemoteObject,
        offset: u64,
        length: u64,
    ) -> Result<RangeRead, AdapterError>;

    /// Reads one exact byte range using at most one physical provider transfer
    /// attempt (no internal retries) so network-budgeted callers durably charge
    /// each physical attempt before starting it.
    async fn read_range_single_attempt(
        &self,
        object: &RemoteObject,
        offset: u64,
        length: u64,
    ) -> Result<RangeRead, AdapterError> {
        self.read_range(object, offset, length).await
    }
}
