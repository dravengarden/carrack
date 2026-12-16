//! Frozen catalog scan specification and deterministic runtime plan.

use crate::snapshot::{CATALOG_DELTA_SCHEMA, CATALOG_SNAPSHOT_SCHEMA};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Exact S3 listing behavior bound into a catalog generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct S3SyncPolicy {
    /// Stable policy schema.
    pub schema: String,
    /// Path-style S3 endpoint.
    pub endpoint: String,
    /// Exact `SigV4` Region.
    pub signing_region: String,
    /// Exact key prefix, or empty for the complete bucket.
    pub prefix: String,
    /// Optional expected AWS account owner.
    pub expected_bucket_owner: Option<String>,
    /// Whether the source requires Requester Pays.
    pub requester_pays: bool,
    /// Whether the source is public and requests are unsigned.
    pub unsigned: bool,
}

/// Complete predecessor snapshot required after sequence one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PredecessorSnapshot {
    /// Immutable catalog artifact identity.
    pub artifact_id: String,
    /// Regional storage pool identity.
    pub storage_pool_id: String,
    /// Exact regional R2 bucket containing the artifact.
    pub bucket: String,
    /// Exact R2 object key.
    pub object_key: String,
    /// R2 object generation when available.
    pub object_generation: Option<String>,
    /// Exact artifact schema.
    pub schema_id: String,
    /// Exact compressed bytes.
    pub compressed_bytes: u64,
    /// SHA-256 of the compressed bytes.
    pub artifact_sha256_hex: String,
}

/// Complete immutable `catalog.scan@1` task specification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRunSpec {
    /// Control-plane discovery execution identity.
    pub discovery_run_id: String,
    /// Configured catalog identity.
    pub catalog_id: String,
    /// Logical dataset identity.
    pub dataset_id: String,
    /// Source locality used for placement.
    pub source_region: String,
    /// Exact source bucket.
    pub source_bucket: String,
    /// Digest of the complete listing scope.
    pub source_scope_digest_hex: String,
    /// Exact source-listing policy.
    pub sync_policy: S3SyncPolicy,
    /// Dataset policy generation.
    pub policy_generation: u64,
    /// Catalog scope generation.
    pub catalog_generation: u64,
    /// Exact committed predecessor sequence.
    pub predecessor_sequence: u64,
    /// Complete predecessor logical root.
    pub predecessor_state_root_hex: Option<String>,
    /// Complete predecessor artifact identity.
    pub predecessor_snapshot: Option<PredecessorSnapshot>,
    /// Selected regional R2 pool.
    pub storage_pool_id: String,
    /// Selected regional R2 bucket.
    pub storage_bucket: String,
    /// Reviewed scanner release digest.
    pub generator_release_digest_hex: String,
    /// Executor pool selected by the preset.
    pub executor_pool_id: String,
    /// Recovery behavior frozen by the control plane.
    pub recovery_class: CatalogRecoveryClass,
    /// Remaining deadline window in which paid fallback may be selected.
    pub paid_fallback_window_ms: u64,
    /// Maximum capability-observation age.
    pub maximum_observation_age_ms: u64,
    /// Placement decision lifetime.
    pub placement_ttl_ms: u64,
    /// Maximum wall-clock runtime for the complete finite scan.
    pub runtime_limit_ms: u64,
    /// Maximum complete LIST pages.
    pub maximum_listed_pages: u64,
    /// Maximum objects in either complete manifest.
    pub maximum_listed_objects: u64,
    /// Maximum scanner working memory.
    pub maximum_memory_bytes: u64,
    /// Maximum scanner temporary storage.
    pub maximum_temporary_bytes: u64,
    /// Maximum compressed bytes per artifact.
    pub maximum_artifact_bytes: u64,
    /// Maximum aggregate task network bytes.
    pub maximum_network_bytes: u64,
}

/// Frozen recovery behavior for a finite catalog scan.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogRecoveryClass {
    /// The listing can be replayed later without data loss.
    Replayable,
    /// The listing has a finite recovery boundary.
    BoundedReplayWindow,
}

/// Deterministic immutable object names for one run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRunPlan {
    /// Candidate adjacent sequence.
    pub sequence: u64,
    /// Immutable snapshot object key.
    pub snapshot_object_key: String,
    /// Immutable adjacent delta key after sequence one.
    pub delta_object_key: Option<String>,
    /// Exact snapshot schema.
    pub snapshot_schema_id: &'static str,
    /// Exact delta schema after sequence one.
    pub delta_schema_id: Option<&'static str>,
}

impl CatalogRunSpec {
    /// Parses an exact task-spec body and binds it to the D1-recorded digest.
    ///
    /// # Errors
    ///
    /// Returns an error for digest drift, unknown fields, unsafe identity,
    /// inconsistent predecessor evidence, or impossible resource ceilings.
    pub fn parse_exact(bytes: &[u8], expected_sha256_hex: &str) -> Result<Self, Error> {
        if !valid_sha256(expected_sha256_hex)
            || hex::encode(Sha256::digest(bytes)) != expected_sha256_hex
        {
            return Err(Error::SpecDigestMismatch);
        }
        let spec = serde_json::from_slice::<Self>(bytes)?;
        spec.validate()?;
        Ok(spec)
    }

    /// Builds immutable regional R2 keys without observing runtime state.
    ///
    /// # Errors
    ///
    /// Returns an error if the next sequence overflows.
    pub fn plan(&self) -> Result<CatalogRunPlan, Error> {
        let sequence = self
            .predecessor_sequence
            .checked_add(1)
            .ok_or(Error::SequenceOverflow)?;
        let prefix = format!(
            "catalogs/{}/generation-{}/runs/{}",
            self.catalog_id, self.catalog_generation, self.discovery_run_id
        );
        Ok(CatalogRunPlan {
            sequence,
            snapshot_object_key: format!("{prefix}/snapshot.jsonl.zst"),
            delta_object_key: (sequence > 1).then(|| format!("{prefix}/delta.jsonl.zst")),
            snapshot_schema_id: CATALOG_SNAPSHOT_SCHEMA,
            delta_schema_id: (sequence > 1).then_some(CATALOG_DELTA_SCHEMA),
        })
    }

    fn validate(&self) -> Result<(), Error> {
        for value in [
            &self.discovery_run_id,
            &self.catalog_id,
            &self.dataset_id,
            &self.storage_pool_id,
            &self.executor_pool_id,
        ] {
            if !valid_identifier(value) {
                return Err(Error::InvalidIdentifier);
            }
        }
        for digest in [
            &self.source_scope_digest_hex,
            &self.generator_release_digest_hex,
        ] {
            if !valid_sha256(digest) {
                return Err(Error::InvalidDigest);
            }
        }
        let endpoint = reqwest::Url::parse(&self.sync_policy.endpoint)
            .map_err(|_| Error::InvalidSourcePolicy)?;
        if self.sync_policy.schema != "carrack-s3-catalog-sync/v1"
            || !valid_region(&self.source_region)
            || !valid_region(&self.sync_policy.signing_region)
            || !valid_bucket(&self.source_bucket)
            || self.sync_policy.prefix.len() > 1_024
            || !matches!(endpoint.path(), "" | "/")
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || (endpoint.scheme() != "https"
                && !(endpoint.scheme() == "http"
                    && endpoint
                        .host_str()
                        .is_some_and(|host| matches!(host, "127.0.0.1" | "::1" | "localhost"))))
            || self
                .sync_policy
                .expected_bucket_owner
                .as_ref()
                .is_some_and(|owner| {
                    owner.len() != 12 || !owner.bytes().all(|byte| byte.is_ascii_digit())
                })
            || (self.sync_policy.requester_pays && self.sync_policy.unsigned)
        {
            return Err(Error::InvalidSourcePolicy);
        }
        if !valid_bucket(&self.storage_bucket) {
            return Err(Error::InvalidIdentifier);
        }
        let first = self.predecessor_sequence == 0;
        if first
            != (self.predecessor_state_root_hex.is_none() && self.predecessor_snapshot.is_none())
        {
            return Err(Error::InvalidPredecessor);
        }
        if let Some(predecessor) = &self.predecessor_snapshot
            && (self
                .predecessor_state_root_hex
                .as_deref()
                .is_none_or(|root| !valid_sha256(root))
                || predecessor.schema_id != CATALOG_SNAPSHOT_SCHEMA
                || !valid_identifier(&predecessor.artifact_id)
                || !valid_identifier(&predecessor.storage_pool_id)
                || !valid_bucket(&predecessor.bucket)
                || !valid_sha256(&predecessor.artifact_sha256_hex)
                || predecessor.compressed_bytes == 0
                || !safe_key(&predecessor.object_key))
        {
            return Err(Error::InvalidPredecessor);
        }
        if self.policy_generation == 0
            || self.catalog_generation == 0
            || !(30_000..=3_600_000).contains(&self.runtime_limit_ms)
            || self.maximum_listed_pages == 0
            || self.maximum_listed_objects == 0
            || self.maximum_memory_bytes == 0
            || self.maximum_temporary_bytes < self.maximum_memory_bytes
            || self.maximum_artifact_bytes == 0
            || self.maximum_temporary_bytes < self.maximum_artifact_bytes
            || self.maximum_network_bytes < self.maximum_artifact_bytes
            || (self.recovery_class == CatalogRecoveryClass::Replayable
                && self.paid_fallback_window_ms != 0)
            || (self.recovery_class == CatalogRecoveryClass::BoundedReplayWindow
                && self.paid_fallback_window_ms == 0)
        {
            return Err(Error::InvalidLimits);
        }
        Ok(())
    }
}

fn valid_identifier(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' => true,
            b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_bucket(value: &str) -> bool {
    (3..=255).contains(&value.len())
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn valid_region(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-'))
}

fn safe_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1_024
        && !value.starts_with('/')
        && value
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// Catalog runtime specification failure.
#[derive(Debug, Error)]
pub enum Error {
    /// Task specification JSON failed strict decoding.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Supplied task bytes disagree with the D1 digest.
    #[error("catalog task spec digest mismatch")]
    SpecDigestMismatch,
    /// One stable identifier is unsafe or out of bounds.
    #[error("invalid catalog task identifier")]
    InvalidIdentifier,
    /// One expected SHA-256 is malformed.
    #[error("invalid catalog task digest")]
    InvalidDigest,
    /// Source listing policy is unsupported or unsafe.
    #[error("invalid catalog source policy")]
    InvalidSourcePolicy,
    /// Predecessor sequence, root, and artifact disagree.
    #[error("invalid catalog predecessor evidence")]
    InvalidPredecessor,
    /// Frozen resource ceilings are zero or inconsistent.
    #[error("invalid catalog resource limits")]
    InvalidLimits,
    /// The next adjacent sequence cannot be represented.
    #[error("catalog sequence overflow")]
    SequenceOverflow,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> CatalogRunSpec {
        CatalogRunSpec {
            discovery_run_id: "run_catalog_0001".to_owned(),
            catalog_id: "catalog_main".to_owned(),
            dataset_id: "dataset_main".to_owned(),
            source_region: "aws:ap-northeast-1".to_owned(),
            source_bucket: "source-bucket".to_owned(),
            source_scope_digest_hex: "ab".repeat(32),
            sync_policy: S3SyncPolicy {
                schema: "carrack-s3-catalog-sync/v1".to_owned(),
                endpoint: "https://s3.ap-northeast-1.amazonaws.com".to_owned(),
                signing_region: "ap-northeast-1".to_owned(),
                prefix: String::new(),
                expected_bucket_owner: None,
                requester_pays: false,
                unsigned: true,
            },
            policy_generation: 1,
            catalog_generation: 1,
            predecessor_sequence: 0,
            predecessor_state_root_hex: None,
            predecessor_snapshot: None,
            storage_pool_id: "pool_tokyo".to_owned(),
            storage_bucket: "catalog-tokyo".to_owned(),
            generator_release_digest_hex: "cd".repeat(32),
            executor_pool_id: "pool_scanners".to_owned(),
            recovery_class: CatalogRecoveryClass::Replayable,
            paid_fallback_window_ms: 0,
            maximum_observation_age_ms: 60_000,
            placement_ttl_ms: 300_000,
            runtime_limit_ms: 3_600_000,
            maximum_listed_pages: 10,
            maximum_listed_objects: 10_000,
            maximum_memory_bytes: 64 * 1_024 * 1_024,
            maximum_temporary_bytes: 256 * 1_024 * 1_024,
            maximum_artifact_bytes: 32 * 1_024 * 1_024,
            maximum_network_bytes: 128 * 1_024 * 1_024,
        }
    }

    #[test]
    fn exact_digest_and_first_sequence_plan_are_stable() {
        let bytes = serde_json::to_vec(&spec()).unwrap();
        let digest = hex::encode(Sha256::digest(&bytes));
        let parsed = CatalogRunSpec::parse_exact(&bytes, &digest).expect("spec");
        let plan = parsed.plan().expect("plan");
        assert_eq!(plan.sequence, 1);
        assert!(plan.delta_object_key.is_none());
        assert!(CatalogRunSpec::parse_exact(&bytes, &"ef".repeat(32)).is_err());
    }

    #[test]
    fn later_sequence_requires_complete_predecessor() {
        let mut spec = spec();
        spec.predecessor_sequence = 1;
        assert!(spec.validate().is_err());
        spec.predecessor_state_root_hex = Some("ef".repeat(32));
        spec.predecessor_snapshot = Some(PredecessorSnapshot {
            artifact_id: "artifact_snapshot".to_owned(),
            storage_pool_id: "pool_old_tokyo".to_owned(),
            bucket: "catalog-old-tokyo".to_owned(),
            object_key: "catalogs/old/snapshot.jsonl.zst".to_owned(),
            object_generation: None,
            schema_id: CATALOG_SNAPSHOT_SCHEMA.to_owned(),
            compressed_bytes: 10,
            artifact_sha256_hex: "01".repeat(32),
        });
        assert_eq!(spec.plan().expect("plan").sequence, 2);
        assert!(spec.validate().is_ok());
    }
}
