//! Deterministic source-neutral physical planning, raw byte pack format,
//! sans-IO `CARRPKV2` verification, and deterministic `CARRENC1` framed encryption.
//!
//! Planning, verification, `CARRENC1` framing, offline keyring verification, and
//! V2 R2 staging key helpers are sans-IO and always compiled (including under
//! `wasm32-unknown-unknown` with `--no-default-features`). The optional native
//! `writer` feature also writes and extracts opt-in version 3 and 4 packs. The
//! original writer remains byte-for-byte stable.

mod calibration;
mod crypto;
mod footer;
mod hash;
mod keyring;
mod model;
mod planner;
mod seal;
mod seal_sha256;
mod staging;
mod verify;
mod wrapped_keyring;

pub mod recovery_v2;

#[cfg(feature = "zstd-verify")]
mod member_codec;

#[cfg(feature = "writer")]
mod format;
#[cfg(feature = "writer")]
mod writer_v3;

pub use calibration::{
    UploadLaneCalibration, UploadLanePlanArtifact, parallel_data_object_count,
    plan_physical_members_for_upload_lanes,
};
pub use crypto::{
    ArchiveMasterKey, CARRENC1_CIPHER_AES_256_GCM, CARRENC1_CODEC_ID,
    CARRENC1_FRAME_CIPHERTEXT_BYTES, CARRENC1_FRAME_PLAINTEXT_BYTES,
    CARRENC1_FRAME_PLAINTEXT_BYTES_U64, CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE,
    CARRENC1_HEADER_BYTES, CARRENC1_HEADER_BYTES_USIZE, CARRENC1_MAGIC, CARRENC1_TAG_BYTES,
    CARRENC1_TAG_BYTES_USIZE, CARRENC1_VERSION, CarrencCipherPartPlan,
    CarrencExternalEncryptSession, CarrencFrameCipherSlice, CarrencFrameDecryptor,
    CarrencFrameEncryptSpec, CarrencFrameSpan, CarrencHeader, CarrencNativeFrameCipher,
    CarrencPlaintextFrameRequest, CarrencStreamEncryptor, MAX_CARRENC1_CIPHER_PARTS,
    VerifiedSourceSeal, carrenc1_encoded_bytes, carrenc1_frame_count,
    carrenc1_frame_manifest_digest, carrenc1_frame_span_for_plaintext_range,
    carrenc1_max_plaintext_for_encoded_ceiling, decrypt_carrenc1_bytes,
    decrypt_carrenc1_plaintext_range, decrypt_carrenc1_plaintext_range_to_sink,
    encrypt_carrenc1_bytes, plan_carrenc1_cipher_parts,
};
pub use keyring::{
    ArchiveKeyStatus, ExportedArchiveKey, KEYRING_EXPORT_SCHEMA, KeyringExportBundle,
    VerifiedKeyringExport, key_id_set_digest_from_parts, validate_ed25519_verify_public_key,
};
#[cfg(feature = "zstd-verify")]
pub use member_codec::ZSTD_MEMBER_WINDOW_LOG;
pub use model::{
    DestinationCapabilities, EmptyMemberPlan, ExtentObjectPlan, ExtentWriteReceipt, ExtractReceipt,
    PackError, PackFooter, PackFooterMember, PackMemberCodec, PackMemberEncoding, PackMemberPlan,
    PackPlan, PackWriteReceipt, PhysicalPlan, PhysicalPlanArtifact, PhysicalPlanPolicy,
    PhysicalPlanRequest, RecoveredPack, StandaloneObjectPlan,
};
pub use planner::{physical_new_member_root, plan_physical_members};
pub use seal::{
    FrozenPackManifest, FrozenPackMember, FusedSealEncryptCoordinator, FusedSealEncryptReceipt,
    MAX_CLOUDFLARE_SEAL_PACK_BYTES, R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX,
    R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX, R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN,
    StreamingPackSealVerifier, VerifiedPackSeal, VerifiedSealFrame,
};
/// SHA-256 that uses workerd's native implementation when the
/// `workerd-hashing` feature is enabled.
pub use seal_sha256::SealSha256 as WorkerSha256;
pub use staging::{
    canonical_physical_root_slug, is_v2_staged_object_key, v2_archive_sink_dataset_root,
    v2_collector_ingest_prefix, v2_compacted_pack_key, v2_dataset_ciphertext_attempt_key,
    v2_dataset_ciphertext_attempts_prefix, v2_dataset_collector_ingest_prefix,
    v2_dataset_collector_staging_attempts_prefix, v2_dataset_compacted_pack_key,
    v2_dataset_ingest_pack_key, v2_dataset_staging_attempt_key, v2_dataset_standalone_blob_key,
    v2_ingest_pack_key, v2_standalone_blob_key, validate_physical_root_slug,
};
pub use verify::{
    COMPRESSIBLE_FORMAT_VERSION, DecodedPackTrailer, HOST_MAX_RECOVERY_FOOTER_BYTES,
    MAX_RECOVERY_MEMBERS, MAX_V3_LOGICAL_PACK_BYTES, MAX_V4_LOGICAL_PACK_BYTES,
    MAX_V4_MANIFEST_BYTES, MEMBER_CODECS_V4_FORMAT_VERSION, StreamingFooterVerifier,
    WORKER_MAX_RECOVERY_FOOTER_BYTES, decode_pack_header, verify_pack_header, verify_pack_trailer,
    verify_recovered_footer,
};
pub use wrapped_keyring::{
    CryptoKeyAttestation, KeyringDriftReport, KeyringWrappingSecret, WrappedArchiveKeyRecord,
    WrappedKeyOrigin, audit_keyring_two_way_drift, canonical_crypto_key_attestation_message,
    rehydrate_wrapped_keyring_from_export,
};

#[cfg(feature = "writer")]
pub use format::{PackMemberExtractor, extract_member, recover_pack, write_extent_set, write_pack};
#[cfg(feature = "writer")]
pub use writer_v3::{PackV3Writer, PackV4Writer, logical_pack_path_digest};

/// Physical-plan schema identity with explicit empty-member coverage.
pub const PHYSICAL_PLAN_SCHEMA: &str = "carrack-backup-physical-plan/v2";
/// Legacy physical-plan schema without empty-member coverage.
pub const LEGACY_PHYSICAL_PLAN_SCHEMA: &str = "carrack-backup-physical-plan/v1";
/// Physical-plan policy schema identity.
pub const PHYSICAL_PLAN_POLICY_SCHEMA: &str = "carrack-backup-physical-plan-policy/v3";
/// Legacy planner revision that may split a usage batch at the soft pack target.
pub const PHYSICAL_PLANNER_REVISION_V3: &str = "carrack-physical-planner/v3";
/// Batch-preserving planner revision; soft targets apply only between usage batches.
pub const PHYSICAL_PLANNER_REVISION_V4: &str = "carrack-physical-planner/v4";
/// Empty-member-aware planner revision.
pub const PHYSICAL_PLANNER_REVISION_V5: &str = "carrack-physical-planner/v5";
/// Aggregate raw-pack format identity.
pub const RAW_PACK_FORMAT_REVISION: &str = "carrack-raw-pack/v2";
/// Explicitly encoded member pack format revision.
pub const COMPRESSIBLE_PACK_FORMAT_REVISION: &str = "carrack-raw-pack/v3";
/// Explicitly versioned member-codec pack format revision (wire v4).
pub const V4_PACK_FORMAT_REVISION: &str = "carrack-raw-pack/v4";
/// Recovery-footer schema identity.
pub const RAW_PACK_FOOTER_SCHEMA: &str = "carrack-raw-pack-footer/v2";
/// Footer schema for explicitly encoded members.
pub const COMPRESSIBLE_PACK_FOOTER_SCHEMA: &str = "carrack-raw-pack-footer/v3";
/// Footer schema for wire v4 member-codec packs.
pub const V4_PACK_FOOTER_SCHEMA: &str = "carrack-raw-pack-footer/v4";
/// Fixed raw-pack header length.
pub const RAW_PACK_HEADER_BYTES: u64 = 32;
/// Fixed raw-pack trailer length.
pub const RAW_PACK_TRAILER_BYTES: u64 = 96;
