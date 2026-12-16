//! Versioned, provider-neutral composition contracts for Carrack data movement.
//!
//! This crate contains no network clients, credentials, source semantics, or
//! lifecycle authority. Rust control-plane and adapter code shares these wire
//! contracts with the Go data-plane library through checked JSON fixtures.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Driver descriptor schema identity.
pub const DRIVER_DESCRIPTOR_SCHEMA: &str = "carrack-transfer-driver/v1";
/// Connector descriptor schema identity.
pub const CONNECTOR_DESCRIPTOR_SCHEMA: &str = "carrack-transfer-connector/v1";
/// Storage-pool binding schema identity.
pub const STORAGE_POOL_BINDING_SCHEMA: &str = "carrack-storage-pool-binding/v1";
/// One configured endpoint bound to a driver and storage pool.
pub const TRANSFER_ENDPOINT_BINDING_SCHEMA: &str = "carrack-transfer-endpoint-binding/v1";
/// Frozen multi-leg transfer composition schema identity.
pub const TRANSFER_COMPOSITION_SCHEMA: &str = "carrack-transfer-composition/v1";
/// Self-contained connector, endpoint, pool, and composition binding.
pub const TRANSFER_BINDING_SCHEMA: &str = "carrack-transfer-binding/v1";

/// Whether a compiled component may receive production work.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationState {
    /// The exact revision and capability generation passed admission.
    Active,
    /// Code or product access may exist, but live capability evidence does not.
    RequiresCanary,
    /// The component is intentionally unavailable for new work.
    Disabled,
}

/// Evidence posture for one driver operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySupport {
    /// No canary has proved whether the operation is safe.
    Unknown,
    /// The exact driver generation does not implement the operation.
    Unsupported,
    /// The exact driver generation proved the operation.
    Supported,
}

/// Physical payload route owned by a driver generation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadRoute {
    /// Payload bytes remain on the local filesystem and never enter a network client.
    LocalOnly,
    /// Client proxy discovery is disabled and native routing is required.
    DirectNoAmbientProxy,
    /// The driver deliberately consumes a separately reviewed proxy environment.
    ReviewedProxyEnvironment,
}

/// Closed operations used to compose a connector with a byte driver.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverOperation {
    /// Read exact object metadata.
    Stat,
    /// Enumerate a bounded namespace page.
    List,
    /// Read a complete object body.
    Read,
    /// Read an exact finite byte range with total-length validation.
    ExactRangeRead,
    /// Write a complete object.
    Write,
    /// Refuse replacement when publishing an immutable object.
    ConditionalCreate,
    /// Delete one exact object after its accepted lifecycle transition.
    Delete,
    /// Write one object as bounded multipart units.
    MultipartWrite,
    /// Resume a durable multipart session.
    ResumableMultipart,
    /// List authoritative completed multipart units.
    AuthoritativePartListing,
    /// Expose an immutable provider version or generation identity.
    StableVersionIdentity,
    /// Expose exact provider-side SHA-256 for the complete object.
    ServerSha256,
}

impl DriverOperation {
    /// Stable wire identity used for cross-language canonical ordering.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Stat => "stat",
            Self::List => "list",
            Self::Read => "read",
            Self::ExactRangeRead => "exact_range_read",
            Self::Write => "write",
            Self::ConditionalCreate => "conditional_create",
            Self::Delete => "delete",
            Self::MultipartWrite => "multipart_write",
            Self::ResumableMultipart => "resumable_multipart",
            Self::AuthoritativePartListing => "authoritative_part_listing",
            Self::StableVersionIdentity => "stable_version_identity",
            Self::ServerSha256 => "server_sha256",
        }
    }
}

const ALL_OPERATIONS: [DriverOperation; 12] = [
    DriverOperation::Stat,
    DriverOperation::List,
    DriverOperation::Read,
    DriverOperation::ExactRangeRead,
    DriverOperation::Write,
    DriverOperation::ConditionalCreate,
    DriverOperation::Delete,
    DriverOperation::MultipartWrite,
    DriverOperation::ResumableMultipart,
    DriverOperation::AuthoritativePartListing,
    DriverOperation::StableVersionIdentity,
    DriverOperation::ServerSha256,
];

/// Complete operation evidence for one immutable driver generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DriverCapabilities {
    /// Exact object stat evidence.
    pub stat: CapabilitySupport,
    /// Bounded namespace listing.
    pub list: CapabilitySupport,
    /// Complete-object body reads.
    pub read: CapabilitySupport,
    /// Exact finite Range reads.
    pub exact_range_read: CapabilitySupport,
    /// Complete-object writes.
    pub write: CapabilitySupport,
    /// Refuse-on-conflict creation.
    pub conditional_create: CapabilitySupport,
    /// Exact object deletion.
    pub delete: CapabilitySupport,
    /// Multipart writes.
    pub multipart_write: CapabilitySupport,
    /// Durable multipart resume.
    pub resumable_multipart: CapabilitySupport,
    /// Authoritative completed-part listing.
    pub authoritative_part_listing: CapabilitySupport,
    /// Stable provider version identity.
    pub stable_version_identity: CapabilitySupport,
    /// Provider-side complete-object SHA-256.
    pub server_sha256: CapabilitySupport,
}

impl DriverCapabilities {
    /// Returns the evidence posture for one closed operation.
    #[must_use]
    pub const fn support(&self, operation: DriverOperation) -> CapabilitySupport {
        match operation {
            DriverOperation::Stat => self.stat,
            DriverOperation::List => self.list,
            DriverOperation::Read => self.read,
            DriverOperation::ExactRangeRead => self.exact_range_read,
            DriverOperation::Write => self.write,
            DriverOperation::ConditionalCreate => self.conditional_create,
            DriverOperation::Delete => self.delete,
            DriverOperation::MultipartWrite => self.multipart_write,
            DriverOperation::ResumableMultipart => self.resumable_multipart,
            DriverOperation::AuthoritativePartListing => self.authoritative_part_listing,
            DriverOperation::StableVersionIdentity => self.stable_version_identity,
            DriverOperation::ServerSha256 => self.server_sha256,
        }
    }
}

/// Hard data-plane limits enforced by one driver generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DriverLimits {
    /// Maximum complete object length, or zero before a canary proves it.
    pub maximum_object_bytes: u64,
    /// Maximum exact Range length, or zero when Range is not supported.
    pub maximum_range_bytes: u64,
    /// Minimum non-final multipart unit, or zero without multipart support.
    pub minimum_part_bytes: u64,
    /// Maximum multipart unit, or zero without multipart support.
    pub maximum_part_bytes: u64,
    /// Maximum multipart unit count, or zero without multipart support.
    pub maximum_parts: u32,
    /// Hard in-flight operation count for this runtime.
    pub maximum_concurrency: u32,
}

/// Exact compiled byte-driver revision and its frozen capability evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DriverDescriptor {
    /// Schema identity.
    pub schema: String,
    /// Stable compiled driver kind.
    pub driver_kind: String,
    /// Exact compiled implementation revision.
    pub driver_version: String,
    /// Stable wire-protocol family, not a product display name.
    pub protocol_family: String,
    /// Immutable canary or compiled capability generation.
    pub capability_generation: String,
    /// Whether this exact generation may receive work.
    pub activation: ActivationState,
    /// Physical payload route contract.
    pub payload_route: PayloadRoute,
    /// Positively proved or explicitly unsupported operations.
    pub capabilities: DriverCapabilities,
    /// Hard data-plane limits.
    pub limits: DriverLimits,
}

impl DriverDescriptor {
    /// Validates the descriptor without requiring it to be active.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identities, unknown active capabilities,
    /// or contradictory operation and limit combinations.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema != DRIVER_DESCRIPTOR_SCHEMA {
            return invalid("unsupported transfer-driver schema");
        }
        for value in [
            &self.driver_kind,
            &self.driver_version,
            &self.protocol_family,
            &self.capability_generation,
        ] {
            if !valid_identity(value) {
                return invalid("invalid transfer-driver identity");
            }
        }
        if self.activation == ActivationState::Active
            && ALL_OPERATIONS
                .into_iter()
                .any(|operation| self.capabilities.support(operation) == CapabilitySupport::Unknown)
        {
            return invalid("active driver has an unknown capability");
        }
        if self.limits.maximum_concurrency == 0 {
            return invalid("driver maximum concurrency must be positive");
        }
        if self.capabilities.read == CapabilitySupport::Supported
            && self.limits.maximum_object_bytes == 0
        {
            return invalid("read support requires a positive object limit");
        }
        if self.capabilities.exact_range_read == CapabilitySupport::Supported {
            if self.capabilities.read != CapabilitySupport::Supported
                || self.limits.maximum_range_bytes == 0
                || self.limits.maximum_range_bytes > self.limits.maximum_object_bytes
            {
                return invalid("exact Range capability is contradictory");
            }
        } else if self.limits.maximum_range_bytes != 0 {
            return invalid("Range limit requires exact Range support");
        }
        if self.capabilities.write == CapabilitySupport::Supported
            && self.limits.maximum_object_bytes == 0
        {
            return invalid("write support requires a positive object limit");
        }
        if self.capabilities.conditional_create == CapabilitySupport::Supported
            && self.capabilities.write != CapabilitySupport::Supported
        {
            return invalid("conditional create requires write support");
        }
        if self.capabilities.multipart_write == CapabilitySupport::Supported {
            if self.capabilities.write != CapabilitySupport::Supported
                || self.limits.minimum_part_bytes == 0
                || self.limits.maximum_part_bytes < self.limits.minimum_part_bytes
                || self.limits.maximum_parts == 0
            {
                return invalid("multipart capability is contradictory");
            }
        } else if self.limits.minimum_part_bytes != 0
            || self.limits.maximum_part_bytes != 0
            || self.limits.maximum_parts != 0
        {
            return invalid("part limits require multipart support");
        }
        if self.capabilities.resumable_multipart == CapabilitySupport::Supported
            && self.capabilities.multipart_write != CapabilitySupport::Supported
        {
            return invalid("resumable multipart requires multipart write");
        }
        if self.capabilities.authoritative_part_listing == CapabilitySupport::Supported
            && self.capabilities.multipart_write != CapabilitySupport::Supported
        {
            return invalid("part listing requires multipart write");
        }
        Ok(())
    }

    /// Requires a valid descriptor admitted for production execution.
    ///
    /// # Errors
    ///
    /// Returns validation errors or rejects non-active revisions.
    pub fn validate_active(&self) -> Result<(), ContractError> {
        self.validate()?;
        if self.activation != ActivationState::Active {
            return invalid("driver is not active");
        }
        Ok(())
    }

    /// Returns the canonical JSON SHA-256 used by storage-pool bindings.
    ///
    /// # Errors
    ///
    /// Returns validation or JSON encoding failures.
    pub fn digest(&self) -> Result<String, ContractError> {
        self.validate()?;
        let body = serde_json::to_vec(self)?;
        Ok(hex::encode(Sha256::digest(body)))
    }

    /// Returns whether every requested operation is positively supported.
    #[must_use]
    pub fn supports(&self, operations: &[DriverOperation]) -> bool {
        operations
            .iter()
            .all(|operation| self.capabilities.support(*operation) == CapabilitySupport::Supported)
    }
}

/// Source observation model owned by a connector.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AcquisitionMode {
    /// A finite externally selected object set.
    FiniteObjects,
    /// An ordered integer sequence such as checkpoints or blocks.
    OrderedSequence,
    /// A monotonically appended log or object namespace.
    AppendLog,
    /// A live stream rotated into immutable segments.
    RealtimeStream,
}

/// Whether batching preserves or aggregates source objects.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackingMode {
    /// Keep every source object physically independent.
    PreserveObjects,
    /// Aggregate source members into an indexed immutable container.
    Aggregate,
}

/// Semantic boundary a batch is forbidden to cross.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchBoundary {
    /// One source object per scheduling boundary.
    Object,
    /// One adjacent ordered sequence range.
    OrderedSequence,
    /// One recorder segment family.
    Segment,
    /// One UTC hour.
    UtcHour,
    /// One UTC day.
    UtcDay,
}

/// Source-neutral bounded batch policy selected before payload I/O.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BatchPolicy {
    /// Preferred member count.
    pub target_members: u64,
    /// Hard member-count ceiling.
    pub maximum_members: u64,
    /// Preferred aggregate payload bytes.
    pub target_bytes: u64,
    /// Hard aggregate payload byte ceiling.
    pub maximum_bytes: u64,
    /// Hard wall-clock batch duration.
    pub maximum_duration_ms: u64,
    /// Semantic boundary a batch may not cross.
    pub boundary: BatchBoundary,
    /// Whether physical aggregation is permitted.
    pub packing: PackingMode,
}

impl BatchPolicy {
    /// Validates finite positive target and ceiling relationships.
    ///
    /// # Errors
    ///
    /// Returns an error for zero or inverted bounds.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.target_members == 0
            || self.target_members > self.maximum_members
            || self.target_bytes == 0
            || self.target_bytes > self.maximum_bytes
            || self.maximum_duration_ms == 0
        {
            return invalid("batch policy bounds are invalid");
        }
        Ok(())
    }
}

/// Provider-owned source semantics composed with a separate byte driver.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorDescriptor {
    /// Schema identity.
    pub schema: String,
    /// Stable connector kind.
    pub connector_kind: String,
    /// Exact connector implementation revision.
    pub connector_version: String,
    /// Source provider namespace owner.
    pub provider_id: String,
    /// Whether this exact connector may receive work.
    pub activation: ActivationState,
    /// Source observation model.
    pub acquisition_mode: AcquisitionMode,
    /// Sorted operations the selected byte driver must prove.
    pub required_driver_operations: Vec<DriverOperation>,
    /// Default finite batch contract.
    pub batch_policy: BatchPolicy,
}

impl ConnectorDescriptor {
    /// Validates identity, operation ordering, and finite batch policy.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, empty or duplicate operations,
    /// or invalid batch bounds.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema != CONNECTOR_DESCRIPTOR_SCHEMA
            || !valid_identity(&self.connector_kind)
            || !valid_identity(&self.connector_version)
            || !valid_identity(&self.provider_id)
        {
            return invalid("invalid transfer-connector identity");
        }
        if !valid_operation_sequence(&self.required_driver_operations) {
            return invalid("connector operations must be non-empty, unique, and sorted");
        }
        self.batch_policy.validate()
    }

    /// Proves that one active byte driver can execute this active connector.
    ///
    /// # Errors
    ///
    /// Returns descriptor validation errors or a capability mismatch.
    pub fn validate_with_driver(&self, driver: &DriverDescriptor) -> Result<(), ContractError> {
        self.validate()?;
        if self.activation != ActivationState::Active {
            return invalid("connector is not active");
        }
        driver.validate_active()?;
        if !driver.supports(&self.required_driver_operations) {
            return invalid("driver does not satisfy connector operations");
        }
        Ok(())
    }

    /// Returns the canonical JSON SHA-256 used by complete transfer bindings.
    ///
    /// # Errors
    ///
    /// Returns validation or JSON encoding failures.
    pub fn digest(&self) -> Result<String, ContractError> {
        self.validate()?;
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}

/// One secret-free storage pool bound to an exact active driver generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePoolBinding {
    /// Schema identity.
    pub schema: String,
    /// Stable pool alias selected by transfer plans.
    pub pool_id: String,
    /// Exact driver kind.
    pub driver_kind: String,
    /// Exact driver revision.
    pub driver_version: String,
    /// Exact capability generation.
    pub capability_generation: String,
    /// SHA-256 of the complete driver descriptor.
    pub capability_digest_sha256: String,
    /// Mandatory isolated object namespace below the physical root.
    pub namespace_prefix: String,
    /// Opaque secret-manager reference, never a credential value.
    pub credential_reference: String,
    /// Failure-domain identity used by replica placement.
    pub failure_domain: String,
    /// Required physical payload route.
    pub payload_route: PayloadRoute,
}

impl StoragePoolBinding {
    /// Validates the binding against one exact active driver descriptor.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed fields or any descriptor mismatch.
    pub fn validate_with_driver(&self, driver: &DriverDescriptor) -> Result<(), ContractError> {
        if self.schema != STORAGE_POOL_BINDING_SCHEMA
            || [
                &self.pool_id,
                &self.driver_kind,
                &self.driver_version,
                &self.capability_generation,
                &self.credential_reference,
                &self.failure_domain,
            ]
            .into_iter()
            .any(|value| !valid_identity(value))
            || !valid_digest(&self.capability_digest_sha256)
            || !valid_prefix(&self.namespace_prefix)
        {
            return invalid("invalid storage-pool binding");
        }
        driver.validate_active()?;
        if self.driver_kind != driver.driver_kind
            || self.driver_version != driver.driver_version
            || self.capability_generation != driver.capability_generation
            || self.capability_digest_sha256 != driver.digest()?
            || self.payload_route != driver.payload_route
        {
            return invalid("storage pool does not match the active driver generation");
        }
        Ok(())
    }

    /// Returns the canonical JSON SHA-256 frozen by endpoint bindings.
    ///
    /// # Errors
    ///
    /// Returns an encoding failure. Descriptor compatibility is checked by
    /// [`StoragePoolBinding::validate_with_driver`] before admission.
    pub fn digest(&self) -> Result<String, ContractError> {
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}

/// One independently versioned physical endpoint.
///
/// Endpoint generation is deliberately separate from driver capability
/// generation and credential revision. A destination can rotate credentials
/// without changing either immutable identity, while a new root or pool
/// configuration receives a new endpoint generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferEndpointBinding {
    /// Schema identity.
    pub schema: String,
    /// Stable endpoint identity selected by a task or composition.
    pub endpoint_id: String,
    /// Immutable pool, root, or destination generation.
    pub endpoint_generation: String,
    /// Complete active driver descriptor.
    pub driver: DriverDescriptor,
    /// SHA-256 of `driver`.
    pub driver_descriptor_sha256: String,
    /// Complete secret-free storage-pool binding.
    pub pool: StoragePoolBinding,
    /// SHA-256 of `pool`.
    pub pool_binding_sha256: String,
    /// SHA-256 of the implementation-specific recovery or protocol profile.
    pub driver_profile_sha256: String,
}

impl TransferEndpointBinding {
    /// Validates all embedded identities and canonical digests.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed endpoint identity, descriptor drift,
    /// pool drift, or an invalid implementation-profile digest.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema != TRANSFER_ENDPOINT_BINDING_SCHEMA
            || !valid_identity(&self.endpoint_id)
            || !valid_identity(&self.endpoint_generation)
            || !valid_digest(&self.driver_descriptor_sha256)
            || !valid_digest(&self.pool_binding_sha256)
            || !valid_digest(&self.driver_profile_sha256)
        {
            return invalid("invalid transfer endpoint binding");
        }
        self.driver.validate_active()?;
        if self.driver.digest()? != self.driver_descriptor_sha256 {
            return invalid("transfer endpoint driver digest drifted");
        }
        self.pool.validate_with_driver(&self.driver)?;
        if self.pool.digest()? != self.pool_binding_sha256 {
            return invalid("transfer endpoint pool digest drifted");
        }
        Ok(())
    }

    /// Returns the canonical JSON SHA-256 used by destination authority.
    ///
    /// # Errors
    ///
    /// Returns validation or JSON encoding failures.
    pub fn digest(&self) -> Result<String, ContractError> {
        self.validate()?;
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}

/// Stable role of one physical endpoint in a frozen transfer composition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointRole {
    /// The connector-observed input endpoint.
    Source,
    /// Optional durable staging or relay endpoint.
    Intermediate,
    /// Final local or remote materialization endpoint.
    Sink,
}

/// One exact driver and storage-pool binding used by a transfer leg.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferLeg {
    /// Ordered role in the composition.
    pub role: EndpointRole,
    /// Exact secret-free storage-pool alias.
    pub pool_id: String,
    /// Exact compiled driver kind.
    pub driver_kind: String,
    /// Exact compiled driver revision.
    pub driver_version: String,
    /// SHA-256 of the complete driver descriptor.
    pub driver_descriptor_sha256: String,
    /// Canonically sorted operations this leg will invoke.
    pub required_operations: Vec<DriverOperation>,
}

impl TransferLeg {
    fn validate(&self) -> Result<(), ContractError> {
        if !valid_identity(&self.pool_id)
            || !valid_identity(&self.driver_kind)
            || !valid_identity(&self.driver_version)
            || !valid_digest(&self.driver_descriptor_sha256)
            || !valid_operation_sequence(&self.required_operations)
        {
            return invalid("invalid transfer leg");
        }
        Ok(())
    }
}

/// Frozen connector and physical route selected before payload I/O.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferComposition {
    /// Schema identity.
    pub schema: String,
    /// Stable immutable plan identity.
    pub composition_id: String,
    /// Exact connector kind.
    pub connector_kind: String,
    /// Exact connector revision.
    pub connector_version: String,
    /// Ordered source, optional intermediate, and sink legs.
    pub legs: Vec<TransferLeg>,
}

impl TransferComposition {
    /// Validates closed identities, leg ordering, and canonical operations.
    ///
    /// # Errors
    ///
    /// Returns an error when the document is malformed or does not contain
    /// exactly source-to-sink with at most one intermediate leg.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema != TRANSFER_COMPOSITION_SCHEMA
            || !valid_identity(&self.composition_id)
            || !valid_identity(&self.connector_kind)
            || !valid_identity(&self.connector_version)
        {
            return invalid("invalid transfer composition identity");
        }
        let roles_are_valid = matches!(
            self.legs.as_slice(),
            [
                TransferLeg {
                    role: EndpointRole::Source,
                    ..
                },
                TransferLeg {
                    role: EndpointRole::Sink,
                    ..
                }
            ] | [
                TransferLeg {
                    role: EndpointRole::Source,
                    ..
                },
                TransferLeg {
                    role: EndpointRole::Intermediate,
                    ..
                },
                TransferLeg {
                    role: EndpointRole::Sink,
                    ..
                }
            ]
        );
        if !roles_are_valid {
            return invalid("transfer composition leg ordering is invalid");
        }
        let mut pools = BTreeSet::new();
        for leg in &self.legs {
            leg.validate()?;
            if !pools.insert(leg.pool_id.as_str()) {
                return invalid("transfer composition reuses a pool alias");
            }
        }
        Ok(())
    }

    /// Proves every leg against the compiled registry and exact pool bindings.
    ///
    /// # Errors
    ///
    /// Returns an error for an inactive or missing component, descriptor or
    /// route drift, unsupported operations, or missing source requirements.
    pub fn validate_with_registry(
        &self,
        registry: &ContractRegistry,
        pool_bindings: &[StoragePoolBinding],
    ) -> Result<(), ContractError> {
        self.validate()?;
        let connector =
            registry.resolve_connector(&self.connector_kind, &self.connector_version)?;
        if connector.activation != ActivationState::Active {
            return invalid("transfer connector is not active");
        }
        let source = &self.legs[0];
        if !connector
            .required_driver_operations
            .iter()
            .all(|operation| source.required_operations.contains(operation))
        {
            return invalid("source leg omits connector-required operations");
        }
        for leg in &self.legs {
            let driver = registry.resolve_driver(&leg.driver_kind, &leg.driver_version)?;
            driver.validate_active()?;
            if leg.driver_descriptor_sha256 != driver.digest()?
                || !driver.supports(&leg.required_operations)
            {
                return invalid("transfer leg does not match its driver capabilities");
            }
            let mut matching_pools = pool_bindings
                .iter()
                .filter(|binding| binding.pool_id == leg.pool_id);
            let binding = matching_pools
                .next()
                .ok_or(ContractError::Invalid("transfer pool is not bound"))?;
            if matching_pools.next().is_some() {
                return invalid("transfer pool binding is ambiguous");
            }
            binding.validate_with_driver(driver)?;
        }
        Ok(())
    }

    /// Returns the canonical JSON SHA-256 frozen into tasks and projections.
    ///
    /// # Errors
    ///
    /// Returns validation or JSON encoding failures.
    pub fn digest(&self) -> Result<String, ContractError> {
        self.validate()?;
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}

/// Complete immutable connector, endpoint, pool, and route authority.
///
/// The wrapper closes the intentional indirection in a composition: a leg
/// names a pool alias, while this artifact freezes the exact pool document and
/// its endpoint generation. Tasks bind the digest of this entire value.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferBinding {
    /// Schema identity.
    pub schema: String,
    /// Complete connector descriptor.
    pub connector: ConnectorDescriptor,
    /// SHA-256 of `connector`.
    pub connector_descriptor_sha256: String,
    /// Ordered endpoint bindings corresponding exactly to composition legs.
    pub endpoints: Vec<TransferEndpointBinding>,
    /// Frozen transfer composition.
    pub composition: TransferComposition,
    /// SHA-256 of `composition`.
    pub composition_sha256: String,
}

impl TransferBinding {
    /// Validates every embedded descriptor and proves the complete composition.
    ///
    /// # Errors
    ///
    /// Returns an error for descriptor, endpoint, pool, route, operation, or
    /// canonical digest drift.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema != TRANSFER_BINDING_SCHEMA
            || !valid_digest(&self.connector_descriptor_sha256)
            || !valid_digest(&self.composition_sha256)
            || self.endpoints.len() != self.composition.legs.len()
        {
            return invalid("invalid complete transfer binding");
        }
        self.connector.validate()?;
        if self.connector.digest()? != self.connector_descriptor_sha256
            || self.composition.digest()? != self.composition_sha256
            || self.composition.connector_kind != self.connector.connector_kind
            || self.composition.connector_version != self.connector.connector_version
        {
            return invalid("transfer binding descriptor digest drifted");
        }

        let mut endpoint_identities = BTreeSet::new();
        let mut registered_drivers = BTreeMap::new();
        let mut registry = ContractRegistry::new();
        let mut pools = Vec::with_capacity(self.endpoints.len());
        for (endpoint, leg) in self.endpoints.iter().zip(&self.composition.legs) {
            endpoint.validate()?;
            if !endpoint_identities.insert((
                endpoint.endpoint_id.as_str(),
                endpoint.endpoint_generation.as_str(),
            )) {
                return invalid("transfer binding repeats an endpoint generation");
            }
            if endpoint.pool.pool_id != leg.pool_id
                || endpoint.driver.driver_kind != leg.driver_kind
                || endpoint.driver.driver_version != leg.driver_version
                || endpoint.driver_descriptor_sha256 != leg.driver_descriptor_sha256
            {
                return invalid("transfer endpoint does not match its composition leg");
            }
            let identity = (
                endpoint.driver.driver_kind.clone(),
                endpoint.driver.driver_version.clone(),
            );
            if let Some(digest) = registered_drivers.get(&identity) {
                if digest != &endpoint.driver_descriptor_sha256 {
                    return invalid("one driver identity has conflicting descriptors");
                }
            } else {
                registered_drivers.insert(identity, endpoint.driver_descriptor_sha256.clone());
                registry.register_driver(endpoint.driver.clone())?;
            }
            pools.push(endpoint.pool.clone());
        }
        registry.register_connector(self.connector.clone())?;
        self.composition.validate_with_registry(&registry, &pools)
    }

    /// Returns the canonical JSON SHA-256 frozen into task and receipt authority.
    ///
    /// # Errors
    ///
    /// Returns validation or JSON encoding failures.
    pub fn digest(&self) -> Result<String, ContractError> {
        self.validate()?;
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}

/// Closed contract validation failure.
#[derive(Debug, Error)]
pub enum ContractError {
    /// One field or cross-field invariant is invalid.
    #[error("invalid transfer contract: {0}")]
    Invalid(&'static str),
    /// Canonical JSON encoding failed.
    #[error("encode transfer contract: {0}")]
    Encoding(#[from] serde_json::Error),
}

fn invalid<T>(message: &'static str) -> Result<T, ContractError> {
    Err(ContractError::Invalid(message))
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

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_prefix(value: &str) -> bool {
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

fn valid_operation_sequence(operations: &[DriverOperation]) -> bool {
    !operations.is_empty()
        && operations
            .windows(2)
            .all(|window| window[0].wire_name() < window[1].wire_name())
        && operations
            .iter()
            .all(|operation| ALL_OPERATIONS.contains(operation))
}

/// Closed compiled registry for driver and connector descriptors.
#[derive(Default)]
pub struct ContractRegistry {
    drivers: Vec<DriverDescriptor>,
    connectors: Vec<ConnectorDescriptor>,
}

impl ContractRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            drivers: Vec::new(),
            connectors: Vec::new(),
        }
    }

    /// Registers one unique driver kind and revision.
    ///
    /// # Errors
    ///
    /// Returns validation errors or rejects a duplicate identity.
    pub fn register_driver(&mut self, descriptor: DriverDescriptor) -> Result<(), ContractError> {
        descriptor.validate()?;
        if self.drivers.iter().any(|existing| {
            existing.driver_kind == descriptor.driver_kind
                && existing.driver_version == descriptor.driver_version
        }) {
            return invalid("duplicate transfer driver registration");
        }
        self.drivers.push(descriptor);
        Ok(())
    }

    /// Registers one unique connector kind and revision.
    ///
    /// # Errors
    ///
    /// Returns validation errors or rejects a duplicate identity.
    pub fn register_connector(
        &mut self,
        descriptor: ConnectorDescriptor,
    ) -> Result<(), ContractError> {
        descriptor.validate()?;
        if self.connectors.iter().any(|existing| {
            existing.connector_kind == descriptor.connector_kind
                && existing.connector_version == descriptor.connector_version
        }) {
            return invalid("duplicate transfer connector registration");
        }
        self.connectors.push(descriptor);
        Ok(())
    }

    /// Resolves one exact registered connector without activating work.
    ///
    /// # Errors
    ///
    /// Returns an error when the identity is absent.
    pub fn resolve_connector(
        &self,
        connector_kind: &str,
        connector_version: &str,
    ) -> Result<&ConnectorDescriptor, ContractError> {
        self.connectors
            .iter()
            .find(|candidate| {
                candidate.connector_kind == connector_kind
                    && candidate.connector_version == connector_version
            })
            .ok_or(ContractError::Invalid(
                "transfer connector is not registered",
            ))
    }

    /// Resolves one exact registered driver without activating work.
    ///
    /// # Errors
    ///
    /// Returns an error when the identity is absent.
    pub fn resolve_driver(
        &self,
        driver_kind: &str,
        driver_version: &str,
    ) -> Result<&DriverDescriptor, ContractError> {
        self.drivers
            .iter()
            .find(|candidate| {
                candidate.driver_kind == driver_kind && candidate.driver_version == driver_version
            })
            .ok_or(ContractError::Invalid("transfer driver is not registered"))
    }

    /// Resolves an exact active connector and active compatible driver.
    ///
    /// # Errors
    ///
    /// Returns an error when either identity is absent, inactive, or incompatible.
    pub fn resolve(
        &self,
        connector_kind: &str,
        connector_version: &str,
        driver_kind: &str,
        driver_version: &str,
    ) -> Result<(&ConnectorDescriptor, &DriverDescriptor), ContractError> {
        let connector = self.resolve_connector(connector_kind, connector_version)?;
        let driver = self.resolve_driver(driver_kind, driver_version)?;
        connector.validate_with_driver(driver)?;
        Ok((connector, driver))
    }

    /// Returns all registered driver identities without exposing configuration.
    #[must_use]
    pub fn driver_identities(&self) -> BTreeSet<(&str, &str)> {
        self.drivers
            .iter()
            .map(|driver| (driver.driver_kind.as_str(), driver.driver_version.as_str()))
            .collect()
    }
}
