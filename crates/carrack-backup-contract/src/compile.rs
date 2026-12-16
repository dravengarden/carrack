use crate::hash::{body_sha256, canonical_bytes, canonical_digest};
use crate::model::{invalid, object_sort_key, validate_identifier, validate_sha256};
use crate::{
    AcceptedPredecessorReplica, ContentObjectKind, ContentObjectPlan, ContractError,
    DestinationBinding, GENERIC_INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA,
    GENERIC_REPLICA_CONTENT_PLAN_SCHEMA, INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA,
    PreparedDataObject, REPLICA_CONTENT_PLAN_SCHEMA, ReplicaContentPlan,
    ReplicaContentPlanArtifact, VerificationPolicy,
};
use carrack_backup_index::{
    ContentObjectRef, LogicalIndex, LogicalIndexPolicy, LogicalMemberRecord, MemberStorageLocation,
    ReplicaIndex, ReplicaIndexRequest, ReplicaLocationInput, StoredExtent, build_replica_index,
    replica_index_publication_reservation_bytes, validate_logical_index, validate_replica_index,
};
use carrack_backup_pack::{
    ExtentWriteReceipt, PackWriteReceipt, PhysicalPlan, PhysicalPlanArtifact, PhysicalPlanPolicy,
    PhysicalPlanRequest, physical_new_member_root, plan_physical_members,
};
use carrack_transfer_contract::{
    AcquisitionMode, ActivationState, BatchBoundary, BatchPolicy, CONNECTOR_DESCRIPTOR_SCHEMA,
    CapabilitySupport, ConnectorDescriptor, DRIVER_DESCRIPTOR_SCHEMA, DriverCapabilities,
    DriverDescriptor, DriverLimits, DriverOperation, EndpointRole, PackingMode, PayloadRoute,
    STORAGE_POOL_BINDING_SCHEMA, StoragePoolBinding, TRANSFER_BINDING_SCHEMA,
    TRANSFER_COMPOSITION_SCHEMA, TRANSFER_ENDPOINT_BINDING_SCHEMA, TransferBinding,
    TransferComposition, TransferEndpointBinding, TransferLeg,
};
use std::collections::{BTreeMap, BTreeSet};

/// Complete native predecessor evidence required by the production compiler.
pub struct ReplicaPlanPredecessor<'a> {
    /// Bounded control-plane binding serialized into the incremental plan.
    pub binding: AcceptedPredecessorReplica,
    /// Complete directly resolvable predecessor logical index.
    pub logical_index: &'a LogicalIndex,
    /// Complete directly resolvable predecessor replica index.
    pub replica_index: &'a ReplicaIndex,
}

/// Exact native artifacts used to compile one bounded production task plan.
pub struct ReplicaPlanRequest<'a> {
    /// Accepted local backup-set authority.
    pub backup_set: crate::BackupSetBinding,
    /// Immutable destination identity and capability generation.
    pub destination: DestinationBinding,
    /// Fully built and validated destination-independent logical index.
    pub logical_index: &'a LogicalIndex,
    /// Fully built deterministic destination-specific physical plan.
    pub physical_plan: &'a PhysicalPlanArtifact,
    /// Exact policy whose digest is pinned by the physical plan.
    pub physical_policy: &'a PhysicalPlanPolicy,
    /// Accepted complete predecessor evidence for append-only publication.
    pub predecessor: Option<ReplicaPlanPredecessor<'a>>,
    /// Sealed pack and extent objects whose body digests require local I/O.
    pub prepared_data_objects: Vec<PreparedDataObject>,
    /// Frozen remote verification requirement.
    pub verification: VerificationPolicy,
}

struct ReservationObjects {
    standalone: BTreeMap<(String, u64), ContentObjectRef>,
    packs: BTreeMap<String, ContentObjectRef>,
    extents: BTreeMap<String, ContentObjectRef>,
}

/// Compiles one production content manifest from the provider-derived logical
/// index and the destination capability-bound physical plan.
///
/// The provider extension has already decided index partitions, usage batches,
/// pack affinity, ordering, and semantic standalone hints in the logical
/// records. This compiler does not infer any of them from paths or bodies.
///
/// # Errors
///
/// Returns an error for drift between the accepted backup set, logical index,
/// physical policy, physical plan, or exact sealed data objects. Every planned
/// pack and extent must be covered once; extra prepared objects fail closed.
pub fn compile_replica_content_plan(
    request: ReplicaPlanRequest<'_>,
) -> Result<ReplicaContentPlanArtifact, ContractError> {
    let logical_members = validate_logical_binding(&request)?;
    let new_members = validate_predecessor_binding(&request, &logical_members)?;
    validate_physical_binding(&request, &new_members)?;

    let mut objects = logical_index_objects(request.logical_index)?;
    objects.push(physical_plan_object(request.physical_plan)?);
    objects.extend(data_objects(&request, &logical_members)?);
    objects.sort_by(|left, right| object_sort_key(left).cmp(&object_sort_key(right)));

    let content_manifest_root =
        canonical_digest(b"carrack-backup-content-object-manifest/v1", &objects)?;
    let total_stored_bytes = objects.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(object.stored_bytes)
            .ok_or_else(|| ContractError::Invalid("stored byte total overflow".to_owned()))
    })?;
    let content_object_count = u64::try_from(objects.len()).map_err(|error| {
        ContractError::Invalid(format!("content object count conversion failed: {error}"))
    })?;
    let replica_index_reservation_bytes =
        replica_index_reservation(&request, &objects).map_err(|error| {
            ContractError::Invalid(format!("reserve replica-index publication: {error}"))
        })?;
    let predecessor = request
        .predecessor
        .as_ref()
        .map(|predecessor| predecessor.binding.clone());
    let transfer = compile_transfer_binding(&request.backup_set, &request.destination)?;
    let generic = transfer.is_some();
    let plan = ReplicaContentPlan {
        schema: match (predecessor.is_some(), generic) {
            (false, false) => REPLICA_CONTENT_PLAN_SCHEMA.to_owned(),
            (true, false) => INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA.to_owned(),
            (false, true) => GENERIC_REPLICA_CONTENT_PLAN_SCHEMA.to_owned(),
            (true, true) => GENERIC_INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA.to_owned(),
        },
        backup_set: request.backup_set,
        destination: request.destination,
        transfer,
        logical_manifest_root: request.logical_index.root.logical_manifest_root.clone(),
        logical_index_policy_digest: request.logical_index.root.policy_digest.clone(),
        physical_plan_sha256: request.physical_plan.sha256.clone(),
        physical_policy_digest: request.physical_plan.plan.policy_digest.clone(),
        physical_planner_revision: request.physical_policy.planner_revision.clone(),
        packer_revision: request.physical_policy.packer_revision.clone(),
        verification: request.verification,
        predecessor,
        content_manifest_root,
        content_object_count,
        total_stored_bytes,
        replica_index_reservation_bytes,
        content_objects: objects,
    };
    ReplicaContentPlanArtifact::new(plan)
}

fn compile_transfer_binding(
    backup_set: &crate::BackupSetBinding,
    destination: &DestinationBinding,
) -> Result<Option<TransferBinding>, ContractError> {
    let Some(sink) = destination.transfer_endpoint.clone() else {
        return Ok(None);
    };
    let source_driver = local_snapshot_driver();
    let source_driver_digest = source_driver
        .digest()
        .map_err(|error| ContractError::Invalid(error.to_string()))?;
    let source_pool = StoragePoolBinding {
        schema: STORAGE_POOL_BINDING_SCHEMA.to_owned(),
        pool_id: "hawk-backup-source".to_owned(),
        driver_kind: source_driver.driver_kind.clone(),
        driver_version: source_driver.driver_version.clone(),
        capability_generation: source_driver.capability_generation.clone(),
        capability_digest_sha256: source_driver_digest.clone(),
        namespace_prefix: format!("Carrack/source/{}", backup_set.backup_set_id),
        credential_reference: "authority/zfs-snapshot".to_owned(),
        failure_domain: "hawk/zfs".to_owned(),
        payload_route: PayloadRoute::LocalOnly,
    };
    let source = TransferEndpointBinding {
        schema: TRANSFER_ENDPOINT_BINDING_SCHEMA.to_owned(),
        endpoint_id: "hawk-zfs-snapshot".to_owned(),
        endpoint_generation: backup_set.zfs_snapshot_guid.clone(),
        driver: source_driver,
        driver_descriptor_sha256: source_driver_digest.clone(),
        pool_binding_sha256: source_pool
            .digest()
            .map_err(|error| ContractError::Invalid(error.to_string()))?,
        pool: source_pool,
        driver_profile_sha256: source_driver_digest,
    };
    let connector = backup_connector();
    let composition = TransferComposition {
        schema: TRANSFER_COMPOSITION_SCHEMA.to_owned(),
        composition_id: format!("backup-publish/{}", destination.destination_id),
        connector_kind: connector.connector_kind.clone(),
        connector_version: connector.connector_version.clone(),
        legs: vec![
            TransferLeg {
                role: EndpointRole::Source,
                pool_id: source.pool.pool_id.clone(),
                driver_kind: source.driver.driver_kind.clone(),
                driver_version: source.driver.driver_version.clone(),
                driver_descriptor_sha256: source.driver_descriptor_sha256.clone(),
                required_operations: vec![DriverOperation::Read, DriverOperation::Stat],
            },
            TransferLeg {
                role: EndpointRole::Sink,
                pool_id: sink.pool.pool_id.clone(),
                driver_kind: sink.driver.driver_kind.clone(),
                driver_version: sink.driver.driver_version.clone(),
                driver_descriptor_sha256: sink.driver_descriptor_sha256.clone(),
                required_operations: vec![
                    DriverOperation::ConditionalCreate,
                    DriverOperation::ExactRangeRead,
                    DriverOperation::MultipartWrite,
                    DriverOperation::Read,
                    DriverOperation::StableVersionIdentity,
                    DriverOperation::Stat,
                    DriverOperation::Write,
                ],
            },
        ],
    };
    let binding = TransferBinding {
        schema: TRANSFER_BINDING_SCHEMA.to_owned(),
        connector_descriptor_sha256: connector
            .digest()
            .map_err(|error| ContractError::Invalid(error.to_string()))?,
        connector,
        endpoints: vec![source, sink],
        composition_sha256: composition
            .digest()
            .map_err(|error| ContractError::Invalid(error.to_string()))?,
        composition,
    };
    binding
        .validate()
        .map_err(|error| ContractError::Invalid(error.to_string()))?;
    Ok(Some(binding))
}

fn backup_connector() -> ConnectorDescriptor {
    ConnectorDescriptor {
        schema: CONNECTOR_DESCRIPTOR_SCHEMA.to_owned(),
        connector_kind: "carrack-backup-generation".to_owned(),
        connector_version: "carrack-backup-generation/v1".to_owned(),
        provider_id: "carrack".to_owned(),
        activation: ActivationState::Active,
        acquisition_mode: AcquisitionMode::FiniteObjects,
        required_driver_operations: vec![DriverOperation::Read, DriverOperation::Stat],
        batch_policy: BatchPolicy {
            target_members: 4,
            maximum_members: 100_000,
            target_bytes: 1024 * 1024 * 1024,
            maximum_bytes: 9_007_199_254_740_991,
            maximum_duration_ms: 24 * 60 * 60 * 1_000,
            boundary: BatchBoundary::Object,
            packing: PackingMode::PreserveObjects,
        },
    }
}

fn local_snapshot_driver() -> DriverDescriptor {
    DriverDescriptor {
        schema: DRIVER_DESCRIPTOR_SCHEMA.to_owned(),
        driver_kind: "local-posix-snapshot".to_owned(),
        driver_version: "carrack-agent-posix/v1".to_owned(),
        protocol_family: "posix".to_owned(),
        capability_generation: "verified-zfs-snapshot/v1".to_owned(),
        activation: ActivationState::Active,
        payload_route: PayloadRoute::LocalOnly,
        capabilities: DriverCapabilities {
            stat: CapabilitySupport::Supported,
            list: CapabilitySupport::Unsupported,
            read: CapabilitySupport::Supported,
            exact_range_read: CapabilitySupport::Unsupported,
            write: CapabilitySupport::Unsupported,
            conditional_create: CapabilitySupport::Unsupported,
            delete: CapabilitySupport::Unsupported,
            multipart_write: CapabilitySupport::Unsupported,
            resumable_multipart: CapabilitySupport::Unsupported,
            authoritative_part_listing: CapabilitySupport::Unsupported,
            stable_version_identity: CapabilitySupport::Supported,
            server_sha256: CapabilitySupport::Unsupported,
        },
        limits: DriverLimits {
            maximum_object_bytes: 9_007_199_254_740_991,
            maximum_range_bytes: 0,
            minimum_part_bytes: 0,
            maximum_part_bytes: 0,
            maximum_parts: 0,
            maximum_concurrency: 16,
        },
    }
}

fn replica_index_reservation(
    request: &ReplicaPlanRequest<'_>,
    objects: &[ContentObjectPlan],
) -> Result<u64, ContractError> {
    let reserved = reservation_objects(objects)?;
    let locations = reservation_locations(request, &reserved)?;
    let predecessor = request
        .predecessor
        .as_ref()
        .map(|predecessor| (predecessor.replica_index, predecessor.logical_index));
    let replica = build_replica_index(
        request.logical_index,
        &ReplicaIndexRequest {
            replica_id: request.destination.destination_id.clone(),
            destination_kind: format!(
                "{}:{}",
                request.destination.adapter_kind, request.destination.adapter_version
            ),
            destination_generation: request.destination.destination_generation.clone(),
            physical_plan_revision: request.physical_policy.planner_revision.clone(),
            packer_revision: request.physical_policy.packer_revision.clone(),
            new_locations: locations,
            policy: LogicalIndexPolicy::production_v1(),
        },
        predecessor,
    )
    .map_err(|error| ContractError::Invalid(error.to_string()))?;
    replica_index_publication_reservation_bytes(&replica)
        .map_err(|error| ContractError::Invalid(error.to_string()))
}

fn validate_predecessor_binding(
    request: &ReplicaPlanRequest<'_>,
    logical_members: &[LogicalMemberRecord],
) -> Result<Vec<LogicalMemberRecord>, ContractError> {
    let Some(predecessor) = &request.predecessor else {
        if request.logical_index.root.predecessor_root_sha256.is_some() {
            return invalid("logical predecessor is present without accepted replica authority");
        }
        return Ok(logical_members.to_vec());
    };
    predecessor.binding.validate()?;
    validate_logical_index(predecessor.logical_index).map_err(|error| {
        ContractError::Invalid(format!("validate predecessor logical index: {error}"))
    })?;
    validate_replica_index(predecessor.replica_index, predecessor.logical_index).map_err(
        |error| ContractError::Invalid(format!("validate predecessor replica index: {error}")),
    )?;

    let binding = &predecessor.binding;
    let logical = &predecessor.logical_index.root;
    let replica = &predecessor.replica_index.root;
    if binding.backup_set_id != logical.backup_set_id
        || binding.logical_root_sha256 != predecessor.logical_index.root_sha256
        || binding.replica_root_sha256 != predecessor.replica_index.root_sha256
        || binding.destination_generation != replica.destination_generation
        || binding.remote_identity_root != replica.remote_identity_root
        || binding.member_count != logical.member_count
        || binding.member_count != replica.member_count
        || binding.total_logical_bytes != logical.total_logical_bytes
        || binding.total_logical_bytes != replica.total_logical_bytes
        || binding.content_object_count != replica.content_object_count
        || binding.total_stored_bytes != replica.total_stored_bytes
        || replica.logical_root_sha256 != predecessor.logical_index.root_sha256
        || replica.replica_id != request.destination.destination_id
        || replica.destination_kind
            != format!(
                "{}:{}",
                request.destination.adapter_kind, request.destination.adapter_version
            )
        || replica.destination_generation != request.destination.destination_generation
        || replica.physical_plan_revision != request.physical_policy.planner_revision
        || replica.packer_revision != request.physical_policy.packer_revision
        || replica.policy_digest != request.logical_index.root.policy_digest
        || logical.policy_digest != request.logical_index.root.policy_digest
        || logical.layout_registry_root != request.logical_index.root.layout_registry_root
        || request
            .logical_index
            .root
            .predecessor_root_sha256
            .as_deref()
            != Some(predecessor.logical_index.root_sha256.as_str())
    {
        return invalid("accepted predecessor binding or destination lineage drifted");
    }

    let predecessor_members = carrack_backup_index::read_logical_members(predecessor.logical_index)
        .map_err(|error| ContractError::Invalid(format!("read predecessor members: {error}")))?
        .into_iter()
        .map(|member| (member.logical_member_id.clone(), member))
        .collect::<BTreeMap<_, _>>();
    let mut new_members = Vec::new();
    for member in logical_members {
        if let Some(existing) = predecessor_members.get(&member.logical_member_id) {
            if existing != member {
                return invalid("current logical index mutated a predecessor member");
            }
        } else {
            new_members.push(member.clone());
        }
    }
    if predecessor_members.len().checked_add(new_members.len()) != Some(logical_members.len())
        || new_members.is_empty()
    {
        return invalid("incremental logical index is not a strict append-only successor");
    }
    Ok(new_members)
}

fn reservation_objects(objects: &[ContentObjectPlan]) -> Result<ReservationObjects, ContractError> {
    let mut standalone = BTreeMap::new();
    let mut packs = BTreeMap::new();
    let mut extents = BTreeMap::new();
    for object in objects {
        let remote = ContentObjectRef {
            stored_sha256: object.stored_sha256.clone(),
            stored_bytes: object.stored_bytes,
            remote_identity_digest: canonical_digest(
                b"carrack-backup-replica-reservation-remote/v1",
                &(object.kind, object.plan_identity.as_str()),
            )?,
        };
        match object.kind {
            ContentObjectKind::Standalone => {
                if standalone
                    .insert((object.stored_sha256.clone(), object.stored_bytes), remote)
                    .is_some()
                {
                    return invalid("duplicate standalone reservation object");
                }
            }
            ContentObjectKind::Pack => {
                if packs.insert(object.plan_identity.clone(), remote).is_some() {
                    return invalid("duplicate pack reservation object");
                }
            }
            ContentObjectKind::Extent => {
                if extents
                    .insert(object.plan_identity.clone(), remote)
                    .is_some()
                {
                    return invalid("duplicate extent reservation object");
                }
            }
            ContentObjectKind::LogicalManifest
            | ContentObjectKind::LogicalList
            | ContentObjectKind::LogicalRoot
            | ContentObjectKind::PhysicalPlan => {}
        }
    }
    Ok(ReservationObjects {
        standalone,
        packs,
        extents,
    })
}

fn reservation_locations(
    request: &ReplicaPlanRequest<'_>,
    reserved: &ReservationObjects,
) -> Result<Vec<ReplicaLocationInput>, ContractError> {
    let mut locations = Vec::new();
    locations.extend(
        request
            .physical_plan
            .plan
            .empty_members
            .iter()
            .map(|member| ReplicaLocationInput {
                logical_member_id: member.logical_member_id.clone(),
                storage: MemberStorageLocation::Empty,
            }),
    );
    for object in &request.physical_plan.plan.standalone_objects {
        let remote = reserved
            .standalone
            .get(&(object.sha256.clone(), object.bytes))
            .ok_or_else(|| {
                ContractError::Invalid("standalone reservation lacks its content object".to_owned())
            })?;
        locations.push(ReplicaLocationInput {
            logical_member_id: object.logical_member_id.clone(),
            storage: MemberStorageLocation::Standalone {
                object: remote.clone(),
            },
        });
    }
    for pack in &request.physical_plan.plan.packs {
        let remote = reserved.packs.get(&pack.pack_plan_digest).ok_or_else(|| {
            ContractError::Invalid("pack reservation lacks its content object".to_owned())
        })?;
        locations.extend(pack.members.iter().map(|member| ReplicaLocationInput {
            logical_member_id: member.logical_member_id.clone(),
            storage: MemberStorageLocation::PackRange {
                object: remote.clone(),
                offset: member.offset,
                length: member.length,
            },
        }));
    }
    let mut extents_by_member = BTreeMap::<String, Vec<_>>::new();
    for extent in &request.physical_plan.plan.extent_objects {
        extents_by_member
            .entry(extent.logical_member_id.clone())
            .or_default()
            .push(extent);
    }
    for (logical_member_id, mut planned) in extents_by_member {
        planned.sort_by_key(|extent| extent.ordinal);
        let stored = planned
            .into_iter()
            .map(|extent| {
                let remote = reserved
                    .extents
                    .get(&extent.extent_plan_digest)
                    .ok_or_else(|| {
                        ContractError::Invalid(
                            "extent reservation lacks its content object".to_owned(),
                        )
                    })?;
                Ok(StoredExtent {
                    object: remote.clone(),
                    offset: 0,
                    length: extent.length,
                })
            })
            .collect::<Result<Vec<_>, ContractError>>()?;
        locations.push(ReplicaLocationInput {
            logical_member_id,
            storage: MemberStorageLocation::OrderedExtents { extents: stored },
        });
    }
    Ok(locations)
}

fn validate_logical_binding(
    request: &ReplicaPlanRequest<'_>,
) -> Result<Vec<LogicalMemberRecord>, ContractError> {
    request.backup_set.validate()?;
    request.destination.validate()?;
    let index = request.logical_index;
    let root_body = canonical_bytes(&index.root)?;
    if root_body != index.root_body || body_sha256(&root_body) != index.root_sha256 {
        return invalid("logical-index root body or digest drifted");
    }
    let backup = &request.backup_set;
    let root = &index.root;
    if root.backup_set_id != backup.backup_set_id
        || root.source_membership_root != backup.source_membership_root
        || root.layout_registry_root != backup.layout_registry_root
        || index.root_sha256 != backup.logical_index_root_sha256
        || root.member_count != backup.member_count
        || root.total_logical_bytes != backup.total_logical_bytes
    {
        return invalid("logical index is not bound to the accepted backup set");
    }
    validate_logical_artifacts(index)?;
    carrack_backup_index::read_logical_members(index)
        .map_err(|error| ContractError::Invalid(format!("read logical members: {error}")))
}

fn validate_logical_artifacts(index: &LogicalIndex) -> Result<(), ContractError> {
    if index.root.pages.len() != index.pages.len() {
        return invalid("logical-index root page count does not match artifacts");
    }
    let mut reachable_shards = BTreeSet::new();
    for (root_descriptor, page) in index.root.pages.iter().zip(&index.pages) {
        let body = canonical_bytes(&page.page)?;
        if body != page.body
            || root_descriptor != &page.descriptor
            || body_sha256(&body) != page.descriptor.page_sha256
            || u64::try_from(body.len()).ok() != Some(page.descriptor.page_bytes)
        {
            return invalid("logical manifest-list page body or descriptor drifted");
        }
        for shard in &page.page.shards {
            if !reachable_shards.insert(shard.stored_sha256.as_str()) {
                return invalid("logical shard is referenced more than once");
            }
        }
    }
    if reachable_shards.len() != index.shards.len() {
        return invalid("logical index contains unreachable shard artifacts");
    }
    for shard in &index.shards {
        if !reachable_shards.contains(shard.descriptor.stored_sha256.as_str())
            || body_sha256(&shard.stored_body) != shard.descriptor.stored_sha256
            || u64::try_from(shard.stored_body.len()).ok() != Some(shard.descriptor.stored_bytes)
        {
            return invalid("logical shard body, descriptor, or reachability drifted");
        }
    }
    Ok(())
}

fn validate_physical_binding(
    request: &ReplicaPlanRequest<'_>,
    new_members: &[LogicalMemberRecord],
) -> Result<(), ContractError> {
    let plan_body = canonical_bytes(&request.physical_plan.plan)?;
    if plan_body != request.physical_plan.body
        || body_sha256(&plan_body) != request.physical_plan.sha256
    {
        return invalid("physical-plan body or digest drifted");
    }
    let policy_digest = canonical_digest(
        b"carrack-backup-physical-policy/v1",
        request.physical_policy,
    )?;
    let destination_policy_matches = match &request.destination.transfer_endpoint {
        Some(endpoint) => {
            request.physical_policy.destination.generation == endpoint.driver.capability_generation
                && request.physical_policy.destination.capability_digest
                    == endpoint.driver_descriptor_sha256
                && request.physical_policy.destination.maximum_object_bytes
                    == endpoint.driver.limits.maximum_object_bytes
                && request.physical_policy.destination.exact_range_reads
                    == (endpoint.driver.capabilities.exact_range_read
                        == CapabilitySupport::Supported)
                && request.physical_policy.destination.maximum_range_bytes
                    == (endpoint.driver.capabilities.exact_range_read
                        == CapabilitySupport::Supported)
                        .then_some(endpoint.driver.limits.maximum_range_bytes)
        }
        None => {
            request.physical_policy.destination.generation
                == request.destination.destination_generation
                && request.physical_policy.destination.capability_digest
                    == request.destination.capability_digest
        }
    };
    if policy_digest != request.physical_plan.plan.policy_digest
        || !destination_policy_matches
        || request.physical_plan.plan.logical_root_sha256 != request.logical_index.root_sha256
        || request.physical_policy.packer_revision != carrack_backup_pack::RAW_PACK_FORMAT_REVISION
    {
        return invalid("physical plan is not bound to logical root, policy, or destination");
    }

    let predecessor_root = request
        .predecessor
        .as_ref()
        .map(|predecessor| predecessor.binding.replica_root_sha256.clone());
    if request.physical_plan.plan.predecessor_replica_root_sha256 != predecessor_root {
        return invalid("physical plan predecessor disagrees with accepted replica authority");
    }
    let new_member_root = physical_new_member_root(new_members)
        .map_err(|error| ContractError::Invalid(format!("root physical members: {error}")))?;
    let recomputed = plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: request.logical_index.root_sha256.clone(),
        predecessor_replica_root_sha256: predecessor_root,
        expected_new_member_root: new_member_root,
        new_members: new_members.to_vec(),
        policy: request.physical_policy.clone(),
    })
    .map_err(|error| ContractError::Invalid(format!("recompute physical plan: {error}")))?;
    if recomputed.body != request.physical_plan.body
        || recomputed.sha256 != request.physical_plan.sha256
    {
        return invalid(
            "physical plan is not the exact generic-planner output for the logical index",
        );
    }
    Ok(())
}

fn logical_index_objects(index: &LogicalIndex) -> Result<Vec<ContentObjectPlan>, ContractError> {
    let mut objects = Vec::with_capacity(
        index
            .shards
            .len()
            .checked_add(index.pages.len())
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| ContractError::Invalid("logical object count overflow".to_owned()))?,
    );
    for shard in &index.shards {
        objects.push(ContentObjectPlan {
            kind: ContentObjectKind::LogicalManifest,
            plan_identity: shard.descriptor.stored_sha256.clone(),
            stored_sha256: shard.descriptor.stored_sha256.clone(),
            stored_bytes: shard.descriptor.stored_bytes,
        });
    }
    for page in &index.pages {
        objects.push(ContentObjectPlan {
            kind: ContentObjectKind::LogicalList,
            plan_identity: format!("page-{:010}", page.page.sequence),
            stored_sha256: page.descriptor.page_sha256.clone(),
            stored_bytes: page.descriptor.page_bytes,
        });
    }
    objects.push(ContentObjectPlan {
        kind: ContentObjectKind::LogicalRoot,
        plan_identity: "logical-root".to_owned(),
        stored_sha256: index.root_sha256.clone(),
        stored_bytes: u64::try_from(index.root_body.len()).map_err(|error| {
            ContractError::Invalid(format!("logical root byte conversion failed: {error}"))
        })?,
    });
    Ok(objects)
}

fn physical_plan_object(
    artifact: &PhysicalPlanArtifact,
) -> Result<ContentObjectPlan, ContractError> {
    Ok(ContentObjectPlan {
        kind: ContentObjectKind::PhysicalPlan,
        plan_identity: "physical-plan".to_owned(),
        stored_sha256: artifact.sha256.clone(),
        stored_bytes: u64::try_from(artifact.body.len()).map_err(|error| {
            ContractError::Invalid(format!("physical plan byte conversion failed: {error}"))
        })?,
    })
}

struct ExpectedExtent {
    stored_bytes: u64,
    logical_member_id: String,
    source_sha256: String,
    source_offset: u64,
}

struct ExpectedPack {
    stored_bytes: u64,
    footer_bytes: u64,
    footer_offset: u64,
    member_count: u64,
}

fn data_objects(
    request: &ReplicaPlanRequest<'_>,
    logical_members: &[LogicalMemberRecord],
) -> Result<Vec<ContentObjectPlan>, ContractError> {
    let plan = &request.physical_plan.plan;
    let logical_members = logical_members
        .iter()
        .map(|member| (member.logical_member_id.as_str(), member))
        .collect::<BTreeMap<_, _>>();
    let mut objects = standalone_objects(plan)?;
    let expected_extents = expected_extents(plan, &logical_members)?;
    let expected_packs = expected_packs(plan)?;
    let mut observed_extents = BTreeSet::new();
    let mut observed_packs = BTreeSet::new();
    for prepared in &request.prepared_data_objects {
        let object = match prepared {
            PreparedDataObject::Extent(receipt) => {
                prepared_extent_object(receipt, &expected_extents, &mut observed_extents)?
            }
            PreparedDataObject::Pack(receipt) => {
                prepared_pack_object(receipt, &expected_packs, &mut observed_packs)?
            }
        };
        objects.push(object);
    }
    if observed_extents.len() != expected_extents.len()
        || observed_packs.len() != expected_packs.len()
    {
        return invalid("prepared data objects do not exactly cover the physical plan");
    }
    if usize::try_from(plan.content_object_count).ok() != Some(objects.len()) {
        return invalid("physical plan content-object count is not the unique object count");
    }
    Ok(objects)
}

fn standalone_objects(plan: &PhysicalPlan) -> Result<Vec<ContentObjectPlan>, ContractError> {
    let mut standalone = BTreeMap::<(&str, u64), Vec<&str>>::new();
    for item in &plan.standalone_objects {
        validate_identifier("standalone logical member", &item.logical_member_id)?;
        validate_sha256("standalone object digest", &item.sha256)?;
        standalone
            .entry((item.sha256.as_str(), item.bytes))
            .or_default()
            .push(item.logical_member_id.as_str());
    }
    let mut objects = Vec::with_capacity(standalone.len());
    for ((sha256, bytes), mut member_ids) in standalone {
        member_ids.sort_unstable();
        let plan_identity =
            canonical_digest(b"carrack-backup-standalone-object-binding/v1", &member_ids)?;
        objects.push(ContentObjectPlan {
            kind: ContentObjectKind::Standalone,
            plan_identity,
            stored_sha256: sha256.to_owned(),
            stored_bytes: bytes,
        });
    }
    Ok(objects)
}

fn expected_extents(
    plan: &PhysicalPlan,
    logical_members: &BTreeMap<&str, &LogicalMemberRecord>,
) -> Result<BTreeMap<String, ExpectedExtent>, ContractError> {
    let mut expected_extents = BTreeMap::new();
    for extent in &plan.extent_objects {
        let source = logical_members
            .get(extent.logical_member_id.as_str())
            .ok_or_else(|| {
                ContractError::Invalid("extent source is absent from logical index".to_owned())
            })?;
        if extent
            .source_offset
            .checked_add(extent.length)
            .is_none_or(|end| end > source.bytes)
        {
            return invalid("physical extent exceeds its logical source member");
        }
        if expected_extents
            .insert(
                extent.extent_plan_digest.clone(),
                ExpectedExtent {
                    stored_bytes: extent.length,
                    logical_member_id: extent.logical_member_id.clone(),
                    source_sha256: source.sha256.clone(),
                    source_offset: extent.source_offset,
                },
            )
            .is_some()
        {
            return invalid("physical plan contains duplicate extent identity");
        }
    }
    Ok(expected_extents)
}

fn expected_packs(plan: &PhysicalPlan) -> Result<BTreeMap<String, ExpectedPack>, ContractError> {
    let mut expected_packs = BTreeMap::new();
    for pack in &plan.packs {
        let member_count = u64::try_from(pack.members.len()).map_err(|error| {
            ContractError::Invalid(format!("pack member count conversion failed: {error}"))
        })?;
        let footer_offset = carrack_backup_pack::RAW_PACK_HEADER_BYTES
            .checked_add(pack.member_payload_bytes)
            .ok_or_else(|| ContractError::Invalid("pack footer offset overflow".to_owned()))?;
        if expected_packs
            .insert(
                pack.pack_plan_digest.clone(),
                ExpectedPack {
                    stored_bytes: pack.complete_pack_bytes,
                    footer_bytes: pack.footer_bytes,
                    footer_offset,
                    member_count,
                },
            )
            .is_some()
        {
            return invalid("physical plan contains duplicate pack identity");
        }
    }
    Ok(expected_packs)
}

fn prepared_extent_object(
    receipt: &ExtentWriteReceipt,
    expected_extents: &BTreeMap<String, ExpectedExtent>,
    observed_extents: &mut BTreeSet<String>,
) -> Result<ContentObjectPlan, ContractError> {
    validate_identifier(
        "prepared extent logical member",
        receipt.logical_member_id(),
    )?;
    validate_sha256(
        "prepared extent source rehash",
        receipt.verified_source_sha256(),
    )?;
    validate_sha256("prepared extent digest", receipt.stored_sha256())?;
    let expected = expected_extents.get(receipt.extent_plan_digest());
    if expected.is_none_or(|extent| {
        extent.stored_bytes != receipt.stored_bytes()
            || extent.logical_member_id != receipt.logical_member_id()
            || extent.source_sha256 != receipt.verified_source_sha256()
            || extent.source_offset != receipt.source_offset()
    }) || !observed_extents.insert(receipt.extent_plan_digest().to_owned())
    {
        return invalid("prepared extent is missing, extra, duplicated, or wrong-sized");
    }
    Ok(ContentObjectPlan {
        kind: ContentObjectKind::Extent,
        plan_identity: receipt.extent_plan_digest().to_owned(),
        stored_sha256: receipt.stored_sha256().to_owned(),
        stored_bytes: receipt.stored_bytes(),
    })
}

fn prepared_pack_object(
    receipt: &PackWriteReceipt,
    expected_packs: &BTreeMap<String, ExpectedPack>,
    observed_packs: &mut BTreeSet<String>,
) -> Result<ContentObjectPlan, ContractError> {
    validate_sha256("prepared pack digest", receipt.stored_sha256())?;
    validate_sha256("prepared pack footer digest", receipt.footer_sha256())?;
    let expected = expected_packs.get(receipt.pack_plan_digest());
    if expected.is_none_or(|pack| {
        pack.stored_bytes != receipt.stored_bytes()
            || pack.footer_bytes != receipt.footer_bytes()
            || pack.footer_offset != receipt.footer_offset()
            || pack.member_count != receipt.member_count()
    }) || !observed_packs.insert(receipt.pack_plan_digest().to_owned())
    {
        return invalid("prepared pack is missing, extra, duplicated, or wrong-sized");
    }
    Ok(ContentObjectPlan {
        kind: ContentObjectKind::Pack,
        plan_identity: receipt.pack_plan_digest().to_owned(),
        stored_sha256: receipt.stored_sha256().to_owned(),
        stored_bytes: receipt.stored_bytes(),
    })
}
