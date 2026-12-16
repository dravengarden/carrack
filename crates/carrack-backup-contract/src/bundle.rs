use crate::hash::{body_sha256, canonical_bytes};
use crate::model::{invalid, validate_identifier, validate_sha256};
use crate::{
    AcceptedPredecessorReplica, ContentObjectKind, ContractError,
    INCREMENTAL_PRODUCTION_BUNDLE_MANIFEST_SCHEMA, MAXIMUM_REPLICA_CONTENT_AUTHORITY_BYTES,
    PRODUCTION_BUNDLE_COMPLETE_SCHEMA, PRODUCTION_BUNDLE_MANIFEST_SCHEMA,
    REPLICA_CONTENT_AUTHORITY_SCHEMA, ReplicaContentPlanArtifact,
};
use carrack_backup_index::{ContentObjectRef, summarize_replica_content_objects};
use serde::{Deserialize, Serialize};

const MAX_BUNDLE_MANIFEST_BYTES: usize = 32 * 1024 * 1024;

/// Local source of one exact object in a sealed Hawk production bundle.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "source_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BundleObjectSource {
    /// A byte-pinned regular file below the separately supplied immutable
    /// snapshot root. Only standalone objects may use this zero-copy source.
    SnapshotFile {
        /// Portable path from the accepted source manifest.
        relative_path: String,
    },
    /// A sealed regular file stored inside the content-addressed bundle.
    BundleFile {
        /// Deterministic path below the bundle directory.
        relative_path: String,
    },
}

/// Exact sequence and local source for one accepted content-plan object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProductionBundleObject {
    /// Contiguous sequence in the accepted content plan.
    pub object_sequence: u64,
    /// Closed content object role copied from the plan.
    pub object_kind: ContentObjectKind,
    /// Role-specific immutable plan identity copied from the plan.
    pub plan_identity: String,
    /// SHA-256 of exact complete stored bytes.
    pub stored_sha256: String,
    /// Exact complete stored bytes.
    pub stored_bytes: u64,
    /// Local source chosen without directory discovery.
    pub source: BundleObjectSource,
}

/// One exact already-verified remote data object inherited from a predecessor.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemoteContentObjectAuthority {
    /// SHA-256 of exact complete stored bytes.
    pub stored_sha256: String,
    /// Exact complete stored byte length.
    pub stored_bytes: u64,
    /// Stable provider-native object identity.
    pub remote_object_id: String,
    /// Stable provider version or content identity.
    pub provider_version: String,
    /// Adapter-normalized digest over the complete provider identity evidence.
    pub remote_identity_digest: String,
}

impl RemoteContentObjectAuthority {
    /// Returns the portable identity embedded in replica location records.
    #[must_use]
    pub fn content_object_ref(&self) -> ContentObjectRef {
        ContentObjectRef {
            stored_sha256: self.stored_sha256.clone(),
            stored_bytes: self.stored_bytes,
            remote_identity_digest: self.remote_identity_digest.clone(),
        }
    }
}

/// Complete flattened remote-data authority for one verified replica.
///
/// The same serialized contract is consumed when the replica is reused as a
/// publication predecessor and when it is restored directly.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaContentAuthority {
    /// Flattened authority schema identity.
    pub schema: String,
    /// Exact replica content-plan digest.
    pub contract_digest: String,
    /// Exact verified replica terminal-result digest.
    pub publish_result_digest: String,
    /// Exact replica-index root.
    pub replica_root_sha256: String,
    /// Root over all complete unique remote content identities below.
    pub remote_identity_root: String,
    /// Exact unique remote data-object count.
    pub content_object_count: u64,
    /// Exact complete stored byte total.
    pub total_stored_bytes: u64,
    /// Canonically ordered complete remote data authority.
    pub objects: Vec<RemoteContentObjectAuthority>,
}

/// Canonical complete remote-data authority and its local content identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaContentAuthorityArtifact {
    /// Parsed and fully validated replica authority.
    pub authority: ReplicaContentAuthority,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of exact canonical authority bytes.
    pub sha256: String,
}

/// Bounded binding from the main bundle manifest to fixed predecessor index
/// directories and flattened remote-content authority.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProductionBundlePredecessor {
    /// Exact predecessor logical root stored below `predecessor/logical`.
    pub logical_root_sha256: String,
    /// Exact predecessor replica root stored below `predecessor/replica`.
    pub replica_root_sha256: String,
    /// SHA-256 of `predecessor/content-authority.json`.
    pub content_authority_sha256: String,
    /// Exact bytes in `predecessor/content-authority.json`.
    pub content_authority_bytes: u64,
}

/// Complete local-only mapping from an accepted plan to immutable source bytes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProductionBundleManifest {
    /// Bundle manifest schema identity.
    pub schema: String,
    /// Exact canonical production content-plan digest.
    pub contract_digest: String,
    /// Immutable ZFS snapshot identity supplying zero-copy standalone files.
    pub zfs_snapshot_guid: String,
    /// Complete fixed-path predecessor evidence for incremental publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<ProductionBundlePredecessor>,
    /// Complete ordered content-object mapping.
    pub objects: Vec<ProductionBundleObject>,
}

/// Canonical local bundle manifest and its content identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionBundleManifestArtifact {
    /// Parsed and validated bundle manifest.
    pub manifest: ProductionBundleManifest,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of exact canonical manifest bytes.
    pub sha256: String,
}

/// Final marker written only after every local bundle object is durable.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProductionBundleComplete {
    /// Complete-marker schema identity.
    pub schema: String,
    /// Exact canonical production content-plan digest.
    pub contract_digest: String,
    /// Exact canonical local bundle-manifest digest.
    pub bundle_manifest_digest: String,
    /// Exact accepted enumerated source-manifest digest.
    pub source_manifest_digest: String,
    /// Immutable snapshot identity copied from the accepted plan.
    pub zfs_snapshot_guid: String,
    /// Exact accepted content-object count.
    pub content_object_count: u64,
    /// Exact sum of accepted complete stored object bytes.
    pub total_stored_bytes: u64,
}

/// Compile a complete bundle mapping from one source choice per plan object.
///
/// # Errors
///
/// Returns an error when source coverage is incomplete, a path is unsafe, or
/// a snapshot-backed source is used for a generated object.
pub fn compile_production_bundle_manifest(
    plan: &ReplicaContentPlanArtifact,
    sources: Vec<BundleObjectSource>,
) -> Result<ProductionBundleManifestArtifact, ContractError> {
    compile_production_bundle_objects(plan, sources, None)
}

/// Compiles an incremental bundle mapping plus fixed-path predecessor evidence.
///
/// # Errors
///
/// Returns an error unless the flattened authority and both predecessor roots
/// exactly match the accepted predecessor serialized in the plan.
pub fn compile_incremental_production_bundle_manifest(
    plan: &ReplicaContentPlanArtifact,
    sources: Vec<BundleObjectSource>,
    predecessor_authority: &ReplicaContentAuthorityArtifact,
) -> Result<ProductionBundleManifestArtifact, ContractError> {
    let predecessor = plan.plan.predecessor.as_ref().ok_or_else(|| {
        ContractError::Invalid("incremental bundle plan has no predecessor".to_owned())
    })?;
    validate_replica_content_authority(predecessor, &predecessor_authority.authority)?;
    if body_sha256(&predecessor_authority.body) != predecessor_authority.sha256 {
        return invalid("predecessor content authority artifact digest drifted");
    }
    compile_production_bundle_objects(
        plan,
        sources,
        Some(ProductionBundlePredecessor {
            logical_root_sha256: predecessor.logical_root_sha256.clone(),
            replica_root_sha256: predecessor.replica_root_sha256.clone(),
            content_authority_sha256: predecessor_authority.sha256.clone(),
            content_authority_bytes: u64::try_from(predecessor_authority.body.len()).map_err(
                |error| ContractError::Invalid(format!("predecessor authority bytes: {error}")),
            )?,
        }),
    )
}

fn compile_production_bundle_objects(
    plan: &ReplicaContentPlanArtifact,
    sources: Vec<BundleObjectSource>,
    predecessor: Option<ProductionBundlePredecessor>,
) -> Result<ProductionBundleManifestArtifact, ContractError> {
    if sources.len() != plan.plan.content_objects.len() {
        return invalid("production bundle sources do not cover the content plan");
    }
    let objects = plan
        .plan
        .content_objects
        .iter()
        .zip(sources)
        .enumerate()
        .map(|(sequence, (object, source))| {
            Ok(ProductionBundleObject {
                object_sequence: u64::try_from(sequence).map_err(|error| {
                    ContractError::Invalid(format!("bundle sequence conversion failed: {error}"))
                })?,
                object_kind: object.kind,
                plan_identity: object.plan_identity.clone(),
                stored_sha256: object.stored_sha256.clone(),
                stored_bytes: object.stored_bytes,
                source,
            })
        })
        .collect::<Result<Vec<_>, ContractError>>()?;
    ProductionBundleManifestArtifact::new(
        plan,
        ProductionBundleManifest {
            schema: if predecessor.is_some() {
                INCREMENTAL_PRODUCTION_BUNDLE_MANIFEST_SCHEMA.to_owned()
            } else {
                PRODUCTION_BUNDLE_MANIFEST_SCHEMA.to_owned()
            },
            contract_digest: plan.sha256.clone(),
            zfs_snapshot_guid: plan.plan.backup_set.zfs_snapshot_guid.clone(),
            predecessor,
            objects,
        },
    )
}

/// Compiles complete flattened remote-data authority for one verified replica.
///
/// # Errors
///
/// Returns an error when the replica binding or any remote content object is
/// malformed, inconsistent, duplicated, or not in canonical order.
pub fn compile_replica_content_authority(
    replica: &AcceptedPredecessorReplica,
    objects: Vec<RemoteContentObjectAuthority>,
) -> Result<ReplicaContentAuthorityArtifact, ContractError> {
    ReplicaContentAuthorityArtifact::new(
        replica,
        ReplicaContentAuthority {
            schema: REPLICA_CONTENT_AUTHORITY_SCHEMA.to_owned(),
            contract_digest: replica.contract_digest.clone(),
            publish_result_digest: replica.publish_result_digest.clone(),
            replica_root_sha256: replica.replica_root_sha256.clone(),
            remote_identity_root: replica.remote_identity_root.clone(),
            content_object_count: replica.content_object_count,
            total_stored_bytes: replica.total_stored_bytes,
            objects,
        },
    )
}

/// Strictly decodes canonical complete remote-data authority bytes.
///
/// # Errors
///
/// Returns an error for malformed, non-canonical, or replica-mismatched
/// authority bytes.
pub fn decode_replica_content_authority(
    replica: &AcceptedPredecessorReplica,
    body: &[u8],
) -> Result<ReplicaContentAuthorityArtifact, ContractError> {
    let authority: ReplicaContentAuthority =
        serde_json::from_slice(body).map_err(|error| ContractError::Decoding(error.to_string()))?;
    let artifact = ReplicaContentAuthorityArtifact::new(replica, authority)?;
    if artifact.body != body {
        return invalid("replica content authority is not canonical compact JSON");
    }
    Ok(artifact)
}

/// Strictly decode exact canonical bundle-manifest bytes.
///
/// # Errors
///
/// Returns an error for malformed, non-canonical, unsafe, or plan-mismatched
/// bytes.
pub fn decode_production_bundle_manifest(
    plan: &ReplicaContentPlanArtifact,
    body: &[u8],
) -> Result<ProductionBundleManifestArtifact, ContractError> {
    let manifest: ProductionBundleManifest =
        serde_json::from_slice(body).map_err(|error| ContractError::Decoding(error.to_string()))?;
    let artifact = ProductionBundleManifestArtifact::new(plan, manifest)?;
    if artifact.body != body {
        return invalid("production bundle manifest is not canonical compact JSON");
    }
    Ok(artifact)
}

/// Compiles the exact canonical durability marker for a sealed local bundle.
///
/// # Errors
///
/// Returns an error if either artifact is not bound to the same exact plan.
pub fn compile_production_bundle_complete(
    plan: &ReplicaContentPlanArtifact,
    bundle: &ProductionBundleManifestArtifact,
) -> Result<Vec<u8>, ContractError> {
    validate_complete_binding(plan, bundle)?;
    canonical_bytes(&ProductionBundleComplete {
        schema: PRODUCTION_BUNDLE_COMPLETE_SCHEMA.to_owned(),
        contract_digest: plan.sha256.clone(),
        bundle_manifest_digest: bundle.sha256.clone(),
        source_manifest_digest: plan.plan.backup_set.accepted_member_manifest_sha256.clone(),
        zfs_snapshot_guid: plan.plan.backup_set.zfs_snapshot_guid.clone(),
        content_object_count: plan.plan.content_object_count,
        total_stored_bytes: plan.plan.total_stored_bytes,
    })
}

/// Strictly decodes an exact canonical durability marker and its bindings.
///
/// # Errors
///
/// Returns an error for malformed, non-canonical, or plan-mismatched bytes.
pub fn decode_production_bundle_complete(
    plan: &ReplicaContentPlanArtifact,
    bundle: &ProductionBundleManifestArtifact,
    body: &[u8],
) -> Result<ProductionBundleComplete, ContractError> {
    let marker: ProductionBundleComplete =
        serde_json::from_slice(body).map_err(|error| ContractError::Decoding(error.to_string()))?;
    if compile_production_bundle_complete(plan, bundle)? != body {
        return invalid("production bundle completion marker disagrees with exact artifacts");
    }
    Ok(marker)
}

impl ProductionBundleManifestArtifact {
    fn new(
        plan: &ReplicaContentPlanArtifact,
        manifest: ProductionBundleManifest,
    ) -> Result<Self, ContractError> {
        validate_manifest(plan, &manifest)?;
        let body = canonical_bytes(&manifest)?;
        if body.len() > MAX_BUNDLE_MANIFEST_BYTES {
            return invalid("production bundle manifest exceeds its hard byte bound");
        }
        let sha256 = body_sha256(&body);
        Ok(Self {
            manifest,
            body,
            sha256,
        })
    }
}

impl ReplicaContentAuthorityArtifact {
    fn new(
        replica: &AcceptedPredecessorReplica,
        authority: ReplicaContentAuthority,
    ) -> Result<Self, ContractError> {
        validate_replica_content_authority(replica, &authority)?;
        let body = canonical_bytes(&authority)?;
        if body.len() > MAXIMUM_REPLICA_CONTENT_AUTHORITY_BYTES {
            return invalid("replica content authority exceeds its hard byte bound");
        }
        let sha256 = body_sha256(&body);
        Ok(Self {
            authority,
            body,
            sha256,
        })
    }
}

fn validate_manifest(
    plan: &ReplicaContentPlanArtifact,
    manifest: &ProductionBundleManifest,
) -> Result<(), ContractError> {
    plan.plan.validate()?;
    let schema_and_predecessor = matches!(
        (
            manifest.schema.as_str(),
            manifest.predecessor.as_ref(),
            plan.plan.predecessor.as_ref()
        ),
        (PRODUCTION_BUNDLE_MANIFEST_SCHEMA, None, None)
            | (
                INCREMENTAL_PRODUCTION_BUNDLE_MANIFEST_SCHEMA,
                Some(_),
                Some(_)
            )
    );
    if !schema_and_predecessor
        || manifest.contract_digest != plan.sha256
        || manifest.zfs_snapshot_guid != plan.plan.backup_set.zfs_snapshot_guid
        || manifest.objects.len() != plan.plan.content_objects.len()
    {
        return invalid("production bundle manifest is not bound to the exact content plan");
    }
    validate_identifier("bundle zfs snapshot guid", &manifest.zfs_snapshot_guid)?;
    validate_sha256("bundle contract digest", &manifest.contract_digest)?;
    if let Some((bundle, accepted)) = manifest
        .predecessor
        .as_ref()
        .zip(plan.plan.predecessor.as_ref())
    {
        if bundle.logical_root_sha256 != accepted.logical_root_sha256
            || bundle.replica_root_sha256 != accepted.replica_root_sha256
            || bundle.content_authority_bytes == 0
            || bundle.content_authority_bytes > MAXIMUM_REPLICA_CONTENT_AUTHORITY_BYTES as u64
        {
            return invalid("bundle predecessor evidence disagrees with the accepted plan");
        }
        validate_sha256(
            "bundle predecessor logical root",
            &bundle.logical_root_sha256,
        )?;
        validate_sha256(
            "bundle predecessor replica root",
            &bundle.replica_root_sha256,
        )?;
        validate_sha256(
            "bundle predecessor content authority",
            &bundle.content_authority_sha256,
        )?;
    }
    for (sequence, (binding, object)) in manifest
        .objects
        .iter()
        .zip(&plan.plan.content_objects)
        .enumerate()
    {
        if usize::try_from(binding.object_sequence).ok() != Some(sequence)
            || binding.object_kind != object.kind
            || binding.plan_identity != object.plan_identity
            || binding.stored_sha256 != object.stored_sha256
            || binding.stored_bytes != object.stored_bytes
        {
            return invalid("bundle object binding disagrees with its content-plan sequence");
        }
        match &binding.source {
            BundleObjectSource::SnapshotFile { relative_path } => {
                if object.kind != ContentObjectKind::Standalone {
                    return invalid("only standalone objects may stream from the snapshot root");
                }
                validate_relative_path(relative_path)?;
            }
            BundleObjectSource::BundleFile { relative_path } => {
                let expected = format!("objects/{sequence:010}.blob");
                if relative_path != &expected {
                    return invalid("sealed bundle object path is not sequence-derived");
                }
            }
        }
    }
    Ok(())
}

fn validate_replica_content_authority(
    replica: &AcceptedPredecessorReplica,
    authority: &ReplicaContentAuthority,
) -> Result<(), ContractError> {
    replica.validate()?;
    if authority.schema != REPLICA_CONTENT_AUTHORITY_SCHEMA
        || authority.contract_digest != replica.contract_digest
        || authority.publish_result_digest != replica.publish_result_digest
        || authority.replica_root_sha256 != replica.replica_root_sha256
        || authority.remote_identity_root != replica.remote_identity_root
        || authority.content_object_count != replica.content_object_count
        || authority.total_stored_bytes != replica.total_stored_bytes
        || usize::try_from(authority.content_object_count).ok() != Some(authority.objects.len())
    {
        return invalid("flattened replica content authority binding drifted");
    }
    for digest in [
        authority.contract_digest.as_str(),
        authority.publish_result_digest.as_str(),
        authority.replica_root_sha256.as_str(),
        authority.remote_identity_root.as_str(),
    ] {
        validate_sha256("replica content authority digest", digest)?;
    }
    let mut references = Vec::with_capacity(authority.objects.len());
    for object in &authority.objects {
        validate_remote_content_object(object)?;
        references.push(object.content_object_ref());
    }
    if references.windows(2).any(|pair| pair[0] >= pair[1]) {
        return invalid("replica content authority objects are duplicated or unordered");
    }
    let summary = summarize_replica_content_objects(&references)
        .map_err(|error| ContractError::Invalid(error.to_string()))?;
    if summary.remote_identity_root != authority.remote_identity_root
        || summary.content_object_count != authority.content_object_count
        || summary.total_stored_bytes != authority.total_stored_bytes
    {
        return invalid("replica content authority summary drifted");
    }
    Ok(())
}

fn validate_remote_content_object(
    object: &RemoteContentObjectAuthority,
) -> Result<(), ContractError> {
    validate_sha256("inherited content stored digest", &object.stored_sha256)?;
    validate_sha256(
        "inherited content remote identity",
        &object.remote_identity_digest,
    )?;
    if object.stored_bytes == 0 {
        return invalid("inherited content object must not be empty");
    }
    for (name, value) in [
        (
            "inherited remote object id",
            object.remote_object_id.as_str(),
        ),
        (
            "inherited provider version",
            object.provider_version.as_str(),
        ),
    ] {
        if value.is_empty()
            || value.len() > 512
            || value.contains("://")
            || value.chars().any(char::is_control)
        {
            return invalid(format!("{name} is empty, unsafe, or unbounded"));
        }
    }
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<(), ContractError> {
    if path.is_empty()
        || path.len() > 4_096
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path.split('/').any(|segment| {
            segment.is_empty() || segment == "." || segment == ".." || segment.contains('\0')
        })
    {
        return invalid("bundle source path is not a safe portable relative path");
    }
    Ok(())
}

fn validate_complete_binding(
    plan: &ReplicaContentPlanArtifact,
    bundle: &ProductionBundleManifestArtifact,
) -> Result<(), ContractError> {
    validate_manifest(plan, &bundle.manifest)?;
    if body_sha256(&bundle.body) != bundle.sha256 {
        return invalid("production bundle manifest artifact digest drifted");
    }
    Ok(())
}
