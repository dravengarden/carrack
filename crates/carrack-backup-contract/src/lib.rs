//! Authority contracts for cloud-drive canaries and production replicas.
//!
//! The default strict models and decoder are I/O-free and Worker-Wasm portable.
//! The `compiler` feature adds Hawk-native full logical-index validation and
//! physical-plan recomputation. Provider layout evaluation, index writing, pack
//! writing, cloud credentials, remote transport, and D1 persistence remain in
//! their owning crates.

pub mod ai_tuning;
mod bundle;
#[cfg(feature = "compiler")]
mod compile;
pub mod dataset_policy;
mod hash;
mod model;
mod restore;
mod result;

pub use bundle::{
    BundleObjectSource, ProductionBundleComplete, ProductionBundleManifest,
    ProductionBundleManifestArtifact, ProductionBundleObject, ProductionBundlePredecessor,
    RemoteContentObjectAuthority, ReplicaContentAuthority, ReplicaContentAuthorityArtifact,
    compile_incremental_production_bundle_manifest, compile_production_bundle_complete,
    compile_production_bundle_manifest, compile_replica_content_authority,
    decode_production_bundle_complete, decode_production_bundle_manifest,
    decode_replica_content_authority,
};
#[cfg(feature = "compiler")]
pub use compile::{ReplicaPlanPredecessor, ReplicaPlanRequest, compile_replica_content_plan};
pub use model::{
    AcceptedPredecessorReplica, BackupSetBinding, CanaryObjectShape, CanaryTaskSpec,
    ContentObjectKind, ContentObjectPlan, ContractError, DestinationBinding,
    ObjectVerificationLevel, PreparedDataObject, ReplicaContentPlan, ReplicaContentPlanArtifact,
    VerificationPolicy, decode_replica_content_plan, parse_replica_content_plan,
};
pub use restore::{
    ProductionRestoreAuthority, ProductionRestoreAuthorityArtifact,
    ProductionRestoreContentAuthority, compile_incremental_production_restore_authority,
    compile_production_restore_authority, decode_incremental_production_restore_authority,
    decode_production_restore_authority,
};
pub use result::{
    ContentReceiptManifestSummary, ContentReceiptPage, ContentReceiptPageArtifact,
    ContentReceiptPageDescriptor, ObjectVerificationReceipt, PublishedContentObjectReceipt,
    PublishedReplicaIndexObjectReceipt, ReplicaIndexObjectKind, ReplicaIndexPublicationSummary,
    ReplicaIndexReceiptManifestSummary, ReplicaIndexReceiptPage, ReplicaIndexReceiptPageArtifact,
    ReplicaIndexReceiptPageDescriptor, ReplicaIndexRootShell, ReplicaPublishCompilation,
    ReplicaPublishResult, ReplicaPublishResultArtifact, assemble_replica_index_root,
    compile_content_receipt_page, compile_content_receipt_pages,
    compile_incremental_replica_publish_result, compile_replica_index_receipt_pages,
    compile_replica_publish_result, decode_replica_publish_result, parse_replica_publish_result,
    replica_destination_kind, replica_index_remote_key, replica_index_root_shell,
    summarize_content_receipt_pages, summarize_replica_index_publication,
    summarize_replica_index_receipt_pages, validate_content_receipt_page,
    validate_replica_index_page, validate_replica_index_page_receipts,
    validate_replica_index_receipt_page, validate_replica_index_root_receipt,
    validate_replica_index_root_shell,
};

/// Executor task kind for synthetic provider and transport probes.
pub const CANARY_TASK_KIND: &str = "hawk.backup.canary";
/// Executor task kind for an exact accepted production replica plan.
pub const REPLICA_PUBLISH_TASK_KIND: &str = "hawk.backup.publish";
/// Schema identity for a bounded synthetic canary task.
pub const CANARY_TASK_SCHEMA: &str = "carrack-backup-canary-task/v1";
/// Schema identity for an authoritative backup-set binding.
pub const BACKUP_SET_BINDING_SCHEMA: &str = "carrack-backup-set-binding/v1";
/// Schema identity for an immutable destination capability binding.
pub const DESTINATION_BINDING_SCHEMA: &str = "carrack-backup-destination-binding/v1";
/// Destination binding with a complete generic transfer endpoint.
pub const GENERIC_DESTINATION_BINDING_SCHEMA: &str = "carrack-backup-destination-binding/v2";
/// Schema identity for a production replica content plan.
pub const REPLICA_CONTENT_PLAN_SCHEMA: &str = "carrack-backup-replica-content-plan/v1";
/// Schema identity for an incremental production replica content plan.
pub const INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA: &str = "carrack-backup-replica-content-plan/v2";
/// Production plan with a complete generic transfer composition.
pub const GENERIC_REPLICA_CONTENT_PLAN_SCHEMA: &str = "carrack-backup-replica-content-plan/v3";
/// Incremental production plan with a complete generic transfer composition.
pub const GENERIC_INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA: &str =
    "carrack-backup-replica-content-plan/v4";
/// Schema identity for one accepted predecessor publication binding.
pub const ACCEPTED_PREDECESSOR_REPLICA_SCHEMA: &str =
    "carrack-backup-accepted-predecessor-replica/v1";
/// Schema identity for one bounded page of production content receipts.
pub const CONTENT_RECEIPT_PAGE_SCHEMA: &str = "carrack-backup-content-receipt-page/v1";
/// Schema identity for one immutable content-receipt page descriptor.
pub const CONTENT_RECEIPT_PAGE_DESCRIPTOR_SCHEMA: &str =
    "carrack-backup-content-receipt-page-descriptor/v1";
/// Schema identity for one bounded page of replica-index receipts.
pub const REPLICA_INDEX_RECEIPT_PAGE_SCHEMA: &str = "carrack-backup-replica-index-receipt-page/v1";
/// Schema identity for one replica-index receipt-page descriptor.
pub const REPLICA_INDEX_RECEIPT_PAGE_DESCRIPTOR_SCHEMA: &str =
    "carrack-backup-replica-index-receipt-page-descriptor/v1";
/// Schema identity for the constant-size fields of a staged replica root.
pub const REPLICA_INDEX_ROOT_SHELL_SCHEMA: &str = "carrack-backup-replica-index-root-shell/v1";
/// Schema identity for one strict production replica publication result.
pub const REPLICA_PUBLISH_RESULT_SCHEMA: &str = "carrack-backup-replica-publish-result/v1";
/// Schema identity for the local-only mapping from a plan to sealed source bytes.
pub const PRODUCTION_BUNDLE_MANIFEST_SCHEMA: &str = "carrack-backup-production-bundle-manifest/v1";
/// Schema identity for an incremental local production bundle manifest.
pub const INCREMENTAL_PRODUCTION_BUNDLE_MANIFEST_SCHEMA: &str =
    "carrack-backup-production-bundle-manifest/v2";
/// Schema identity for complete flattened verified replica remote-data authority.
pub const REPLICA_CONTENT_AUTHORITY_SCHEMA: &str = "carrack-backup-replica-content-authority/v1";
/// Schema identity for the final durability marker of a local production bundle.
pub const PRODUCTION_BUNDLE_COMPLETE_SCHEMA: &str = "carrack-backup-production-bundle-complete/v1";
/// Schema identity for one locally sealed, D1-derived restore authority.
pub const PRODUCTION_RESTORE_AUTHORITY_SCHEMA: &str =
    "carrack-backup-production-restore-authority/v1";
/// Schema identity for a restore authority with flattened inherited data.
pub const INCREMENTAL_PRODUCTION_RESTORE_AUTHORITY_SCHEMA: &str =
    "carrack-backup-production-restore-authority/v2";
/// Hard canonical byte bound for one production content plan and task spec.
pub const MAXIMUM_REPLICA_CONTENT_PLAN_BYTES: usize = 4 * 1024 * 1024;
/// Hard canonical byte bound for flattened local replica content authority.
pub const MAXIMUM_REPLICA_CONTENT_AUTHORITY_BYTES: usize = 256 * 1024 * 1024;
/// Hard object-count bound for one synthetic canary.
pub const MAXIMUM_CANARY_OBJECTS: u64 = 64;
/// Hard complete-byte bound for one synthetic canary.
pub const MAXIMUM_CANARY_BYTES: u64 = 1024 * 1024 * 1024;
/// Hard per-object byte bound for one synthetic canary.
pub const MAXIMUM_CANARY_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
