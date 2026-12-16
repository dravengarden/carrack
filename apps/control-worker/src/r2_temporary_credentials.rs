//! Locally signed, narrowly scoped Cloudflare R2 temporary credentials.

use base64::{Engine as _, engine::general_purpose};
use carrack_s3_create_only::{S3Bounds, S3Credentials, S3Endpoint, S3Operation, sign_s3_operation};
use hmac::{Hmac, Mac as _};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use worker::Env;

use crate::r2_presigned_staging::{
    AttemptPresignBounds, PresignedS3Request, R2SigV4SignerContext, V2StagingTarget,
    presign_complete_multipart_upload, presign_create_multipart_upload, presign_create_only_put,
    presign_upload_part, resolve_target_object_key,
};

type HmacSha256 = Hmac<Sha256>;

/// Validated parent material retained only inside the trusted Worker.
pub struct CredentialIssuer {
    account_id: String,
    endpoint_host: String,
    parent_access_key_id: String,
    parent_secret_access_key: String,
}

impl CredentialIssuer {
    /// Load the machine-telemetry parent credential for one storage pool.
    ///
    /// Regional telemetry buckets are scoped by separate R2 keys, so a
    /// pool-specific `CARRACK_TELEMETRY_R2_<POOL>_PARENT` pair takes
    /// precedence over the shared `CARRACK_TELEMETRY_R2_PARENT` fallback.
    #[must_use]
    pub fn telemetry_from_env(env: &Env, telemetry_pool_id: &str) -> Option<Self> {
        telemetry_pool_parent_prefix(telemetry_pool_id)
            .and_then(|prefix| Self::from_env(env, &prefix))
            .or_else(|| Self::from_env(env, "CARRACK_TELEMETRY_R2_PARENT"))
    }

    /// Load the catalog staging parent credential.
    #[must_use]
    pub fn catalog_from_env(env: &Env) -> Option<Self> {
        Self::from_env(env, "CARRACK_CATALOG_R2_PARENT")
    }

    /// Load the parent credential selected by one durable materialization.
    #[must_use]
    pub fn materialization_profile_from_env(env: &Env, profile: &str) -> Option<Self> {
        if profile == "catalog" {
            return Self::catalog_from_env(env);
        }
        if profile.is_empty()
            || profile.len() > 32
            || !profile
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return None;
        }
        let suffix = profile.replace('-', "_").to_ascii_uppercase();
        Self::from_env(env, &format!("CARRACK_SEGMENT_STREAM_R2_{suffix}_PARENT"))
    }

    fn from_env(env: &Env, prefix: &str) -> Option<Self> {
        let account_id = env.var("CARRACK_R2_ACCOUNT_ID").ok()?.to_string();
        let endpoint = env.var("CARRACK_R2_ENDPOINT").ok()?.to_string();
        let endpoint_host = url::Url::parse(&endpoint).ok()?.host_str()?.to_owned();
        let parent_access_key_id = env
            .secret(&format!("{prefix}_ACCESS_KEY_ID"))
            .ok()?
            .to_string();
        let parent_secret_access_key = env
            .secret(&format!("{prefix}_SECRET_ACCESS_KEY"))
            .ok()?
            .to_string();
        if !valid_account_id(&account_id)
            || endpoint_host.is_empty()
            || parent_access_key_id.is_empty()
            || parent_secret_access_key.is_empty()
        {
            return None;
        }
        Some(Self {
            account_id,
            endpoint_host,
            parent_access_key_id,
            parent_secret_access_key,
        })
    }

    /// Mint one exact claim-lifetime Hawk credential.
    ///
    /// # Errors
    ///
    /// Returns an error if the bucket, parent material, or lifetime is invalid.
    pub fn mint(
        &self,
        bucket: &str,
        now_ms: u64,
        claim_expires_at_ms: u64,
    ) -> Result<TemporaryCredentials, &'static str> {
        mint_temporary_credentials(
            &self.account_id,
            &self.endpoint_host,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
            bucket,
            now_ms,
            claim_expires_at_ms,
            &["GetObject", "HeadObject"],
        )
    }

    /// Mint one catalog-parent session whose explicit actions remain read-only.
    ///
    /// The catalog parent is an object-read-write R2 key. The explicit
    /// `actions` claim delegates only individual object reads and excludes
    /// bucket listing.
    ///
    /// # Errors
    ///
    /// Returns an error if the bucket, parent material, or lifetime is invalid.
    pub fn mint_catalog_read(
        &self,
        bucket: &str,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<TemporaryCredentials, &'static str> {
        mint_temporary_credentials(
            &self.account_id,
            &self.endpoint_host,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
            bucket,
            now_ms,
            expires_at_ms,
            &["GetObject", "HeadObject"],
        )
    }

    /// Mint one exact catalog-run credential without delete or list access.
    ///
    /// # Errors
    ///
    /// Returns an error if the bucket, parent material, or lifetime is invalid.
    pub fn mint_catalog_write(
        &self,
        bucket: &str,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<TemporaryCredentials, &'static str> {
        if is_dedicated_v2_staging_bucket(bucket) {
            return Err("legacy write grants cannot target dedicated V2 staging buckets");
        }
        mint_temporary_credentials(
            &self.account_id,
            &self.endpoint_host,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
            bucket,
            now_ms,
            expires_at_ms,
            &["GetObject", "HeadObject", "PutObject"],
        )
    }

    /// Mint one short-lived catalog credential bound to one exact object key.
    ///
    /// # Errors
    ///
    /// Returns an error if the bucket, object key, parent material, or lifetime is invalid.
    pub fn mint_catalog_object_write(
        &self,
        bucket: &str,
        object_key: &str,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<TemporaryCredentials, &'static str> {
        if is_dedicated_v2_staging_bucket(bucket) {
            return Err("legacy write grants cannot target dedicated V2 staging buckets");
        }
        mint_temporary_credentials_with_paths(
            &self.account_id,
            &self.endpoint_host,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
            bucket,
            now_ms,
            expires_at_ms,
            &Paths {
                prefix_paths: &[],
                object_paths: &[object_key],
            },
            &["HeadObject", "PutObject"],
        )
    }

    /// Mint one exact raw-mirror destination credential without list or
    /// delete access.
    ///
    /// # Errors
    ///
    /// Returns an error if the bucket, parent material, or lifetime is invalid.
    pub fn mint_raw_write(
        &self,
        bucket: &str,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<TemporaryCredentials, &'static str> {
        if is_dedicated_v2_staging_bucket(bucket) {
            return Err("legacy write grants cannot target dedicated V2 staging buckets");
        }
        mint_temporary_credentials(
            &self.account_id,
            &self.endpoint_host,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
            bucket,
            now_ms,
            expires_at_ms,
            &["GetObject", "HeadObject", "PutObject"],
        )
    }
}

/// Isolated parent credential issuer bound to one dedicated V2 staging pool
/// and bucket (`carrack-v2-staging-*`).
///
/// Separate from [`CredentialIssuer`] at the Rust type level so a V1 catalog
/// or raw-transfer parent can never mint V2 collector ingest grants, and a V2
/// staging parent can never mint bucket-wide legacy `PutObject` grants.
pub struct V2StagingCredentialIssuer {
    staging_pool_id: String,
    account_id: String,
    endpoint_host: String,
    parent_access_key_id: String,
    parent_secret_access_key: String,
    bucket: String,
    pool_prefix: Option<String>,
}

impl V2StagingCredentialIssuer {
    /// Load and bind an isolated V2 staging parent credential for one validated
    /// `staging_pool_id`, resolving the authorized dedicated
    /// `carrack-v2-staging-*` bucket and optional `pool_prefix` strictly from
    /// that pool's environment binding.
    ///
    /// Pool-specific bindings (`CARRACK_V2_STAGING_R2_<POOL>_PARENT_*`,
    /// `CARRACK_V2_STAGING_R2_<POOL>_BUCKET`, optional
    /// `CARRACK_V2_STAGING_R2_<POOL>_PREFIX`) are checked first. The shared
    /// fallback (`CARRACK_V2_STAGING_R2_PARENT_*`,
    /// `CARRACK_V2_STAGING_R2_BUCKET`, optional
    /// `CARRACK_V2_STAGING_R2_PREFIX`) is permitted ONLY when
    /// `CARRACK_V2_STAGING_R2_POOL_ID` explicitly equals `staging_pool_id` and
    /// no pool-specific variables were partially configured. Unknown, invalid,
    /// or unconfigured pools always fail closed (`None`).
    #[must_use]
    pub fn from_env(env: &Env, staging_pool_id: &str) -> Option<Self> {
        Self::from_lookup(
            staging_pool_id,
            |name| env.var(name).ok().map(|v| v.to_string()),
            |name| env.secret(name).ok().map(|v| v.to_string()),
        )
    }

    fn from_lookup(
        staging_pool_id: &str,
        lookup_var: impl Fn(&str) -> Option<String>,
        lookup_secret: impl Fn(&str) -> Option<String>,
    ) -> Option<Self> {
        let pool_suffix = v2_staging_pool_env_suffix(staging_pool_id)?;
        let account_id = lookup_var("CARRACK_R2_ACCOUNT_ID")?;
        let endpoint = lookup_var("CARRACK_R2_ENDPOINT")?;
        let endpoint_host = url::Url::parse(&endpoint).ok()?.host_str()?.to_owned();
        if !valid_account_id(&account_id) || endpoint_host.is_empty() {
            return None;
        }

        let pool_parent_prefix = format!("CARRACK_V2_STAGING_R2_{pool_suffix}_PARENT");
        let pool_bucket_var = format!("CARRACK_V2_STAGING_R2_{pool_suffix}_BUCKET");
        let pool_prefix_var = format!("CARRACK_V2_STAGING_R2_{pool_suffix}_PREFIX");
        let pool_access = lookup_secret(&format!("{pool_parent_prefix}_ACCESS_KEY_ID"));
        let pool_secret = lookup_secret(&format!("{pool_parent_prefix}_SECRET_ACCESS_KEY"));
        let pool_bucket = lookup_var(&pool_bucket_var);
        let pool_prefix = lookup_var(&pool_prefix_var);
        let any_pool_specific = pool_access.is_some()
            || pool_secret.is_some()
            || pool_bucket.is_some()
            || pool_prefix.is_some();

        let (parent_access_key_id, parent_secret_access_key, bucket, resolved_prefix) =
            if any_pool_specific {
                // Never fall back to another credential when pool-specific
                // configuration is partially present.
                (
                    pool_access?,
                    pool_secret?,
                    pool_bucket?,
                    pool_prefix.filter(|value| !value.is_empty()),
                )
            } else {
                let fallback_pool = lookup_var("CARRACK_V2_STAGING_R2_POOL_ID")?;
                if fallback_pool != staging_pool_id {
                    return None;
                }
                (
                    lookup_secret("CARRACK_V2_STAGING_R2_PARENT_ACCESS_KEY_ID")?,
                    lookup_secret("CARRACK_V2_STAGING_R2_PARENT_SECRET_ACCESS_KEY")?,
                    lookup_var("CARRACK_V2_STAGING_R2_BUCKET_NAME")
                        .or_else(|| lookup_var("CARRACK_V2_STAGING_R2_BUCKET"))?,
                    lookup_var("CARRACK_V2_STAGING_R2_PREFIX").filter(|value| !value.is_empty()),
                )
            };

        if parent_access_key_id.is_empty() || parent_secret_access_key.is_empty() {
            return None;
        }

        Self::from_validated(
            staging_pool_id,
            account_id,
            endpoint_host,
            parent_access_key_id,
            parent_secret_access_key,
            &bucket,
            resolved_prefix.as_deref(),
        )
        .ok()
    }

    fn from_validated(
        staging_pool_id: &str,
        account_id: String,
        endpoint_host: String,
        parent_access_key_id: String,
        parent_secret_access_key: String,
        bucket: &str,
        pool_prefix: Option<&str>,
    ) -> Result<Self, &'static str> {
        if v2_staging_pool_env_suffix(staging_pool_id).is_none() {
            return Err("invalid V2 staging pool id");
        }
        if !is_dedicated_v2_staging_bucket(bucket) {
            return Err("V2 collector ingest requires a dedicated carrack-v2-staging-* bucket");
        }
        // Validate pool_prefix up front (including rejecting any reserved `v2` segment).
        if let Some(prefix) = pool_prefix {
            let _ = carrack_backup_pack::v2_collector_ingest_prefix(Some(prefix), "probe", 1)
                .map_err(|_| "invalid V2 staging pool prefix")?;
        }
        Ok(Self {
            staging_pool_id: staging_pool_id.to_owned(),
            account_id,
            endpoint_host,
            parent_access_key_id,
            parent_secret_access_key,
            bucket: bucket.to_owned(),
            pool_prefix: pool_prefix.map(str::to_owned),
        })
    }

    /// Returns the validated staging pool ID bound to this issuer.
    #[must_use]
    pub fn staging_pool_id(&self) -> &str {
        &self.staging_pool_id
    }

    /// Returns the dedicated V2 staging bucket bound to this issuer.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Returns the optional validated pool prefix bound to this issuer.
    #[must_use]
    pub fn pool_prefix(&self) -> Option<&str> {
        self.pool_prefix.as_deref()
    }

    /// Sign a server-only exact-key MPU inventory check for Phase 1
    /// retirement. No list permission, URL or parent credential is returned
    /// to the executor.
    pub(crate) fn list_canary_multipart_uploads(
        &self,
        staging: &str,
        key: &str,
        now: u64,
    ) -> Result<carrack_cf_data_plane::s3_create_only::SignedS3Request, &'static str> {
        if self.bucket != staging
            || self.staging_pool_id != "apac-tokyo"
            || self.pool_prefix.is_some()
            || !key.starts_with("v2/datasets/canary-v2-google-001/ingest/hawk/")
            || !carrack_backup_pack::is_v2_staged_object_key(key)
        {
            return Err("Phase 1 multipart inventory outside exact staging namespace");
        }
        let endpoint = S3Endpoint::r2(&format!("https://{}", self.endpoint_host), false)
            .map_err(|_| "invalid R2 endpoint")?;
        let creds = S3Credentials::new(
            endpoint,
            &self.bucket,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
        )
        .map_err(|_| "invalid R2 inventory credentials")?;
        sign_s3_operation(
            &creds,
            "",
            &S3Operation::ListMultipartUploads {
                prefix: key.to_owned(),
                key_marker: None,
                upload_id_marker: None,
                max_uploads: 1000,
            },
            now,
            S3Bounds::protocol_maximum(),
        )
        .map_err(|_| "R2 multipart inventory signing failed")
    }

    /// Exact shadow stage multipart inventory for a drained Control-owned
    /// incarnation. Never expose this permission or signed URL to a runner.
    #[allow(
        dead_code,
        reason = "P2-07 consumes this exact shadow cleanup interface"
    )]
    pub(crate) fn list_shadow_multipart_uploads(
        &self,
        target: &crate::cf_data_plane_gc::shadow::CleanupTarget,
        now: u64,
    ) -> Result<carrack_cf_data_plane::s3_create_only::SignedS3Request, &'static str> {
        if !target.valid(&self.bucket)
            || self.staging_pool_id != "apac-tokyo"
            || self.pool_prefix.is_some()
        {
            return Err("shadow multipart inventory outside exact cleanup scope");
        }
        let endpoint = S3Endpoint::r2(&format!("https://{}", self.endpoint_host), false)
            .map_err(|_| "invalid R2 endpoint")?;
        let creds = S3Credentials::new(
            endpoint,
            &self.bucket,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
        )
        .map_err(|_| "invalid R2 inventory credentials")?;
        sign_s3_operation(
            &creds,
            "",
            &S3Operation::ListMultipartUploads {
                prefix: target.physical_key.clone(),
                key_marker: None,
                upload_id_marker: None,
                max_uploads: 1000,
            },
            now,
            S3Bounds::protocol_maximum(),
        )
        .map_err(|_| "R2 shadow inventory signing failed")
    }

    /// Mint one collector-isolated V2 R2 ingest credential with `PutObject`-only
    /// access scoped strictly to
    /// `<optional_pool_prefix/>v2/ingest/<executor_id>/<executor_generation>/`.
    ///
    /// # Phase 2 live R2 entry gate
    ///
    /// Before wiring this issuer into live collector task dispatch, a live R2
    /// canary against the staging bucket MUST prove that Cloudflare R2 enforces
    /// `paths.prefixPaths` (in-prefix `PutObject` succeeds while sibling-prefix
    /// or other-generation `PutObject`, plus `GetObject`, `HeadObject`,
    /// `DeleteObject`, and `ListObjects`, all fail closed).
    ///
    /// # Errors
    ///
    /// Returns a static error message if the collector identity, generation,
    /// parent material, or credential lifetime is invalid.
    pub fn mint_collector_ingest_write(
        &self,
        executor_id: &str,
        executor_generation: u64,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<TemporaryCredentials, &'static str> {
        let prefix = carrack_backup_pack::v2_collector_ingest_prefix(
            self.pool_prefix.as_deref(),
            executor_id,
            executor_generation,
        )
        .map_err(|_| "invalid V2 collector ingest prefix")?;
        mint_temporary_credentials_with_paths(
            &self.account_id,
            &self.endpoint_host,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
            &self.bucket,
            now_ms,
            expires_at_ms,
            &Paths {
                prefix_paths: &[prefix.as_str()],
                object_paths: &[],
            },
            &["PutObject"],
        )
    }

    /// Mint one Phase 2a per-dataset, per-collector isolated V2 R2 ingest
    /// credential with `PutObject`-only access scoped strictly to
    /// `<optional_pool_prefix/>v2/datasets/<physical_root_slug>/ingest/<executor_id>/<executor_generation>/`.
    ///
    /// **Note (`R1`)**: Raw temporary credentials cannot enforce
    /// `If-None-Match: *` at R2 storage and require an account-wide R2 Admin
    /// token to mint via the Cloudflare API. Cloudflare backup data-plane
    /// client staging MUST use the create-only presigned URL methods below
    /// (`presign_create_only_put_bounded`, `presign_create_multipart_upload_bounded`,
    /// `presign_upload_part_bounded`, `presign_complete_multipart_upload_bounded`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if `physical_root_slug`, collector
    /// identity, generation, parent material, or credential lifetime is invalid.
    pub fn mint_dataset_collector_ingest_write(
        &self,
        physical_root_slug: &str,
        executor_id: &str,
        executor_generation: u64,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<TemporaryCredentials, &'static str> {
        let prefix = carrack_backup_pack::v2_dataset_collector_ingest_prefix(
            self.pool_prefix.as_deref(),
            physical_root_slug,
            executor_id,
            executor_generation,
        )
        .map_err(|_| "invalid V2 dataset collector ingest prefix")?;
        mint_temporary_credentials_with_paths(
            &self.account_id,
            &self.endpoint_host,
            &self.parent_access_key_id,
            &self.parent_secret_access_key,
            &self.bucket,
            now_ms,
            expires_at_ms,
            &Paths {
                prefix_paths: &[prefix.as_str()],
                object_paths: &[],
            },
            &["PutObject"],
        )
    }

    fn sigv4_context(&self) -> R2SigV4SignerContext<'_> {
        R2SigV4SignerContext {
            endpoint_host: &self.endpoint_host,
            access_key_id: &self.parent_access_key_id,
            secret_access_key: &self.parent_secret_access_key,
            bucket: &self.bucket,
            pool_prefix: self.pool_prefix.as_deref(),
        }
    }

    /// Presign one storage-enforced create-only single-object `PUT` (`R1`)
    /// inside this issuer's dedicated V2 staging bucket.
    ///
    /// Always signs `host`, `content-length`, and `if-none-match: *` (plus
    /// optional `x-amz-checksum-sha256`) into `X-Amz-SignedHeaders` so clients
    /// cannot strip or alter the create-only condition or byte length.
    ///
    /// # Errors
    ///
    /// Returns a static error message if the target, content length, optional
    /// SHA-256 hex digest, or presigned lifetime (`1..=3600` seconds) is invalid.
    fn presign_create_only_put(
        &self,
        target: V2StagingTarget<'_>,
        content_length: u64,
        sha256_hex: Option<&str>,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<PresignedS3Request, &'static str> {
        presign_create_only_put(
            &self.sigv4_context(),
            target,
            content_length,
            sha256_hex,
            now_ms,
            expires_at_ms,
        )
    }

    /// Presign one storage-enforced create-only `CreateMultipartUpload` (`R1`)
    /// (`POST ?uploads=` with `if-none-match: *` signed).
    ///
    /// # Errors
    ///
    /// Returns a static error message if the target or presigned lifetime is invalid.
    fn presign_create_multipart_upload(
        &self,
        target: V2StagingTarget<'_>,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<PresignedS3Request, &'static str> {
        presign_create_multipart_upload(&self.sigv4_context(), target, now_ms, expires_at_ms)
    }

    /// Presign one `UploadPart` (`PUT ?partNumber=<N>&uploadId=<ID>`) bound to
    /// exact `content_length` and optional `x-amz-checksum-sha256`.
    ///
    /// # Errors
    ///
    /// Returns a static error message if the target, `upload_id`, `part_number`
    /// (`1..=10_000`), `content_length`, optional SHA-256 hex digest, or
    /// presigned lifetime is invalid.
    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "presigned UploadPart binds explicit target, upload session, part index, length, checksum, and lifetime"
    )]
    fn presign_upload_part(
        &self,
        target: V2StagingTarget<'_>,
        upload_id: &str,
        part_number: u16,
        content_length: u64,
        sha256_hex: Option<&str>,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<PresignedS3Request, &'static str> {
        presign_upload_part(
            &self.sigv4_context(),
            target,
            upload_id,
            part_number,
            content_length,
            sha256_hex,
            None,
            now_ms,
            expires_at_ms,
        )
    }

    /// Presign one storage-enforced create-only `CompleteMultipartUpload` (`R1`,
    /// `E1`) (`POST ?uploadId=<ID>` with `if-none-match: *` signed).
    ///
    /// # Errors
    ///
    /// Returns a static error message if the target, `upload_id`, or presigned
    /// lifetime is invalid.
    fn presign_complete_multipart_upload(
        &self,
        target: V2StagingTarget<'_>,
        upload_id: &str,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<PresignedS3Request, &'static str> {
        presign_complete_multipart_upload(
            &self.sigv4_context(),
            target,
            upload_id,
            now_ms,
            expires_at_ms,
        )
    }

    /// Presign one create-only single-object `PUT` whose expiry is clamped
    /// strictly inside the D1 attempt's `upload_deadline_ms` and `G4`
    /// `late_write_window_ends_at_ms` (`R1`, `R2`, `M5`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if the attempt deadline window has closed
    /// or any presign input is invalid.
    pub fn presign_create_only_put_bounded(
        &self,
        target: V2StagingTarget<'_>,
        content_length: u64,
        sha256_hex: Option<&str>,
        now_ms: u64,
        requested_expires_at_ms: u64,
        bounds: &AttemptPresignBounds,
    ) -> Result<PresignedS3Request, &'static str> {
        let object_key = resolve_target_object_key(self.pool_prefix.as_deref(), target)?;
        let clamped_exp = bounds.verify_and_clamp_expires_at_ms(
            &self.bucket,
            &object_key,
            now_ms,
            requested_expires_at_ms,
        )?;
        self.presign_create_only_put(target, content_length, sha256_hex, now_ms, clamped_exp)
    }

    /// Presign one create-only `CreateMultipartUpload` bound to a D1
    /// `live_uploading` attempt and clamped inside `AttemptPresignBounds`
    /// (`R1`, `R2`, `M5`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if `target` disagrees with `bounds`, the
    /// attempt deadline window has closed, or any presign input is invalid.
    pub fn presign_create_multipart_upload_bounded(
        &self,
        target: V2StagingTarget<'_>,
        now_ms: u64,
        requested_expires_at_ms: u64,
        bounds: &AttemptPresignBounds,
    ) -> Result<PresignedS3Request, &'static str> {
        let object_key = resolve_target_object_key(self.pool_prefix.as_deref(), target)?;
        let clamped_exp = bounds.verify_and_clamp_expires_at_ms(
            &self.bucket,
            &object_key,
            now_ms,
            requested_expires_at_ms,
        )?;
        self.presign_create_multipart_upload(target, now_ms, clamped_exp)
    }

    /// Presign one `UploadPart` bound to a D1 `live_uploading` attempt and
    /// clamped inside `AttemptPresignBounds` (`R1`, `R2`, `M5`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if `target` disagrees with `bounds`, the
    /// attempt deadline window has closed, or any presign input is invalid.
    #[expect(
        clippy::too_many_arguments,
        reason = "bounded UploadPart binds explicit target, upload session, part index, length, checksum, lifetime, and attempt deadline bounds"
    )]
    pub fn presign_upload_part_bounded(
        &self,
        target: V2StagingTarget<'_>,
        upload_id: &str,
        part_number: u16,
        content_length: u64,
        sha256_hex: Option<&str>,
        content_md5: Option<&str>,
        now_ms: u64,
        requested_expires_at_ms: u64,
        bounds: &AttemptPresignBounds,
    ) -> Result<PresignedS3Request, &'static str> {
        let object_key = resolve_target_object_key(self.pool_prefix.as_deref(), target)?;
        let clamped_exp = bounds.verify_and_clamp_expires_at_ms(
            &self.bucket,
            &object_key,
            now_ms,
            requested_expires_at_ms,
        )?;
        presign_upload_part(
            &self.sigv4_context(),
            target,
            upload_id,
            part_number,
            content_length,
            sha256_hex,
            content_md5,
            now_ms,
            clamped_exp,
        )
    }

    /// Presign one create-only `CompleteMultipartUpload` bound to a D1
    /// `live_uploading` attempt and clamped inside `AttemptPresignBounds`
    /// (`R1`, `R2`, `M5`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if `target` disagrees with `bounds`, the
    /// attempt deadline window has closed, or any presign input is invalid.
    pub fn presign_complete_multipart_upload_bounded(
        &self,
        target: V2StagingTarget<'_>,
        upload_id: &str,
        now_ms: u64,
        requested_expires_at_ms: u64,
        bounds: &AttemptPresignBounds,
    ) -> Result<PresignedS3Request, &'static str> {
        let object_key = resolve_target_object_key(self.pool_prefix.as_deref(), target)?;
        let clamped_exp = bounds.verify_and_clamp_expires_at_ms(
            &self.bucket,
            &object_key,
            now_ms,
            requested_expires_at_ms,
        )?;
        self.presign_complete_multipart_upload(target, upload_id, now_ms, clamped_exp)
    }
}

/// Temporary S3 credentials carried only in one authenticated Hawk claim.
#[derive(Serialize)]
pub struct TemporaryCredentials {
    /// Parent access-key identity reused by R2 temporary credentials.
    pub access_key_id: String,
    /// SHA-256 of the signed JWT.
    pub secret_access_key: String,
    /// Base64-encoded `jwt/<signed JWT>` bearer.
    pub session_token: String,
    /// Whole-second credential expiry represented in milliseconds.
    pub expires_at_ms: u64,
}

#[derive(Serialize)]
struct Header<'a> {
    alg: &'a str,
    typ: &'a str,
}

#[derive(Serialize)]
struct Claims<'a> {
    bucket: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    actions: &'a [&'a str],
    #[serde(skip_serializing_if = "Option::is_none")]
    paths: Option<Paths<'a>>,
    sub: &'a str,
    iss: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Paths<'a> {
    prefix_paths: &'a [&'a str],
    object_paths: &'a [&'a str],
}

#[expect(
    clippy::too_many_arguments,
    reason = "the signer keeps every externally bound claim input explicit"
)]
fn mint_temporary_credentials(
    account_id: &str,
    endpoint_host: &str,
    parent_access_key_id: &str,
    parent_secret_access_key: &str,
    bucket: &str,
    now_ms: u64,
    expires_at_ms: u64,
    actions: &[&str],
) -> Result<TemporaryCredentials, &'static str> {
    mint_temporary_credentials_with_scope(
        account_id,
        endpoint_host,
        parent_access_key_id,
        parent_secret_access_key,
        bucket,
        now_ms,
        expires_at_ms,
        None,
        actions,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the signer keeps every externally bound claim input explicit"
)]
fn mint_temporary_credentials_with_scope(
    account_id: &str,
    endpoint_host: &str,
    parent_access_key_id: &str,
    parent_secret_access_key: &str,
    bucket: &str,
    now_ms: u64,
    expires_at_ms: u64,
    scope: Option<&str>,
    actions: &[&str],
) -> Result<TemporaryCredentials, &'static str> {
    mint_temporary_credentials_with_optional_paths(
        account_id,
        endpoint_host,
        parent_access_key_id,
        parent_secret_access_key,
        bucket,
        now_ms,
        expires_at_ms,
        scope,
        None,
        actions,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the signer keeps every externally bound claim input explicit"
)]
fn mint_temporary_credentials_with_paths(
    account_id: &str,
    endpoint_host: &str,
    parent_access_key_id: &str,
    parent_secret_access_key: &str,
    bucket: &str,
    now_ms: u64,
    expires_at_ms: u64,
    paths: &Paths<'_>,
    actions: &[&str],
) -> Result<TemporaryCredentials, &'static str> {
    mint_temporary_credentials_with_optional_paths(
        account_id,
        endpoint_host,
        parent_access_key_id,
        parent_secret_access_key,
        bucket,
        now_ms,
        expires_at_ms,
        None,
        Some(paths),
        actions,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the signer keeps every externally bound claim input explicit"
)]
fn mint_temporary_credentials_with_optional_paths(
    account_id: &str,
    endpoint_host: &str,
    parent_access_key_id: &str,
    parent_secret_access_key: &str,
    bucket: &str,
    now_ms: u64,
    expires_at_ms: u64,
    scope: Option<&str>,
    paths: Option<&Paths<'_>>,
    actions: &[&str],
) -> Result<TemporaryCredentials, &'static str> {
    if !valid_account_id(account_id)
        || endpoint_host.is_empty()
        || parent_access_key_id.is_empty()
        || parent_secret_access_key.is_empty()
        || bucket.is_empty()
    {
        return Err("invalid R2 temporary credential input");
    }
    let issued_at = now_ms / 1_000;
    let expires_at = expires_at_ms / 1_000;
    if expires_at <= issued_at || expires_at.saturating_sub(issued_at) > 6 * 60 * 60 {
        return Err("invalid R2 temporary credential lifetime");
    }
    let header = encode_json(&Header {
        alg: "HS256",
        typ: "JWT",
    })?;
    let claims = encode_json(&Claims {
        bucket,
        scope,
        actions,
        paths: paths.map(|value| Paths {
            prefix_paths: value.prefix_paths,
            object_paths: value.object_paths,
        }),
        sub: account_id,
        iss: parent_access_key_id,
        aud: endpoint_host,
        iat: issued_at,
        exp: expires_at,
    })?;
    let signing_input = format!("{header}.{claims}");
    let mut mac = HmacSha256::new_from_slice(parent_secret_access_key.as_bytes())
        .map_err(|_| "invalid R2 parent secret")?;
    mac.update(signing_input.as_bytes());
    let signature = general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    let jwt = format!("{signing_input}.{signature}");
    Ok(TemporaryCredentials {
        access_key_id: parent_access_key_id.to_owned(),
        secret_access_key: hex::encode(Sha256::digest(jwt.as_bytes())),
        session_token: general_purpose::STANDARD.encode(format!("jwt/{jwt}")),
        expires_at_ms: expires_at * 1_000,
    })
}

fn encode_json(value: &impl Serialize) -> Result<String, &'static str> {
    serde_json::to_vec(value)
        .map(|bytes| general_purpose::URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_| "serialize R2 temporary credential JWT")
}

fn valid_account_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn is_dedicated_v2_staging_bucket(bucket: &str) -> bool {
    let Some(suffix) = bucket.strip_prefix("carrack-v2-staging-") else {
        return false;
    };
    !suffix.is_empty()
        && bucket.len() <= 63
        && !suffix.ends_with('-')
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Validate a V2 staging pool ID (e.g. `apac-tokyo`) and return its uppercase
/// environment suffix (`APAC_TOKYO`).
fn v2_staging_pool_env_suffix(staging_pool_id: &str) -> Option<String> {
    if staging_pool_id.is_empty()
        || staging_pool_id.len() > 64
        || staging_pool_id.starts_with('-')
        || staging_pool_id.ends_with('-')
        || !staging_pool_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return None;
    }
    Some(staging_pool_id.replace('-', "_").to_ascii_uppercase())
}

/// Map a V2 staging pool such as `apac-tokyo` to the isolated secret prefix
/// `CARRACK_V2_STAGING_R2_APAC_TOKYO_PARENT`.
#[cfg(test)]
fn v2_staging_pool_parent_prefix(staging_pool_id: &str) -> Option<String> {
    v2_staging_pool_env_suffix(staging_pool_id)
        .map(|suffix| format!("CARRACK_V2_STAGING_R2_{suffix}_PARENT"))
}

/// Map a telemetry pool such as `tokyo-telemetry` to the secret prefix
/// `CARRACK_TELEMETRY_R2_TOKYO_TELEMETRY_PARENT`.
fn telemetry_pool_parent_prefix(telemetry_pool_id: &str) -> Option<String> {
    if telemetry_pool_id.is_empty()
        || telemetry_pool_id.len() > 64
        || !telemetry_pool_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return None;
    }
    let suffix = telemetry_pool_id.replace('-', "_").to_ascii_uppercase();
    Some(format!("CARRACK_TELEMETRY_R2_{suffix}_PARENT"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_pool_selects_a_bounded_parent_prefix() {
        assert_eq!(
            telemetry_pool_parent_prefix("tokyo-telemetry").as_deref(),
            Some("CARRACK_TELEMETRY_R2_TOKYO_TELEMETRY_PARENT")
        );
        assert_eq!(telemetry_pool_parent_prefix(""), None);
        assert_eq!(telemetry_pool_parent_prefix("Tokyo"), None);
        assert_eq!(telemetry_pool_parent_prefix("pool_x"), None);
    }

    #[test]
    fn credential_is_bucket_scoped_read_only_and_binds_claim_expiry() {
        let credential = mint_temporary_credentials(
            &"ab".repeat(16),
            "abababababababababababababababab.r2.cloudflarestorage.com",
            "parent-access",
            "parent-secret",
            "raw-bucket",
            1_000_123,
            7_000_999,
            &["GetObject", "HeadObject"],
        )
        .expect("credential");
        assert_eq!(credential.access_key_id, "parent-access");
        assert_eq!(credential.expires_at_ms, 7_000_000);
        assert_eq!(credential.secret_access_key.len(), 64);
        let token = general_purpose::STANDARD
            .decode(&credential.session_token)
            .expect("base64 session");
        let token = String::from_utf8(token).expect("utf8 session");
        let jwt = token.strip_prefix("jwt/").expect("JWT marker");
        let claims = jwt.split('.').nth(1).expect("claims");
        let claims: serde_json::Value = serde_json::from_slice(
            &general_purpose::URL_SAFE_NO_PAD
                .decode(claims)
                .expect("base64 claims"),
        )
        .expect("JSON claims");
        assert_eq!(claims["bucket"], "raw-bucket");
        assert!(claims.get("scope").is_none());
        assert_eq!(
            claims["actions"],
            serde_json::json!(["GetObject", "HeadObject"])
        );
        assert_eq!(claims["iat"], 1_000);
        assert_eq!(claims["exp"], 7_000);
    }

    #[test]
    fn rejects_overlong_or_invalid_credentials() {
        assert!(
            mint_temporary_credentials(
                "not-an-account",
                "example.com",
                "access",
                "secret",
                "bucket",
                0,
                60_000,
                &["GetObject", "HeadObject"],
            )
            .is_err()
        );
        assert!(
            mint_temporary_credentials(
                &"ab".repeat(16),
                "example.com",
                "access",
                "secret",
                "bucket",
                0,
                6 * 60 * 60 * 1_000 + 1_000,
                &["GetObject", "HeadObject"],
            )
            .is_err()
        );
    }

    #[test]
    fn catalog_credential_can_put_but_cannot_list_or_delete() {
        let credential = mint_temporary_credentials(
            &"cd".repeat(16),
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd.r2.cloudflarestorage.com",
            "catalog-access",
            "catalog-secret",
            "catalog-apac",
            1_000,
            3_601_000,
            &["GetObject", "HeadObject", "PutObject"],
        )
        .expect("credential");
        let token = general_purpose::STANDARD
            .decode(&credential.session_token)
            .expect("base64 session");
        let token = String::from_utf8(token).expect("utf8 session");
        let claims = token
            .strip_prefix("jwt/")
            .expect("JWT marker")
            .split('.')
            .nth(1)
            .expect("claims");
        let claims: serde_json::Value = serde_json::from_slice(
            &general_purpose::URL_SAFE_NO_PAD
                .decode(claims)
                .expect("base64 claims"),
        )
        .expect("JSON claims");
        assert!(claims.get("scope").is_none());
        assert_eq!(
            claims["actions"],
            serde_json::json!(["GetObject", "HeadObject", "PutObject"])
        );
        assert!(!claims["actions"].as_array().unwrap().iter().any(|action| {
            matches!(
                action.as_str(),
                Some("DeleteObject" | "DeleteObjects" | "ListObjectsV2")
            )
        }));
    }

    #[test]
    fn raw_destination_credential_can_resume_and_put_without_list_or_delete() {
        let issuer = CredentialIssuer {
            account_id: "ef".repeat(16),
            endpoint_host: "efefefefefefefefefefefefefefefef.r2.cloudflarestorage.com".to_owned(),
            parent_access_key_id: "raw-access".to_owned(),
            parent_secret_access_key: "raw-secret".to_owned(),
        };
        let credential = issuer
            .mint_raw_write("raw-apac", 1_000, 901_000)
            .expect("credential");
        let token = general_purpose::STANDARD
            .decode(&credential.session_token)
            .expect("base64 session");
        let token = String::from_utf8(token).expect("utf8 session");
        let claims = token
            .strip_prefix("jwt/")
            .expect("JWT marker")
            .split('.')
            .nth(1)
            .expect("claims");
        let claims: serde_json::Value = serde_json::from_slice(
            &general_purpose::URL_SAFE_NO_PAD
                .decode(claims)
                .expect("base64 claims"),
        )
        .expect("JSON claims");
        assert_eq!(claims["bucket"], "raw-apac");
        assert!(claims.get("scope").is_none());
        assert_eq!(
            claims["actions"],
            serde_json::json!(["GetObject", "HeadObject", "PutObject"])
        );
    }

    #[test]
    fn catalog_parent_read_session_is_action_only_and_excludes_put() {
        let issuer = CredentialIssuer {
            account_id: "12".repeat(16),
            endpoint_host: "12121212121212121212121212121212.r2.cloudflarestorage.com".to_owned(),
            parent_access_key_id: "catalog-access".to_owned(),
            parent_secret_access_key: "catalog-secret".to_owned(),
        };
        let credential = issuer
            .mint_catalog_read("catalog-apac", 1_000, 901_000)
            .expect("credential");
        let token = general_purpose::STANDARD
            .decode(&credential.session_token)
            .expect("base64 session");
        let token = String::from_utf8(token).expect("utf8 session");
        let claims = token
            .strip_prefix("jwt/")
            .expect("JWT marker")
            .split('.')
            .nth(1)
            .expect("claims");
        let claims: serde_json::Value = serde_json::from_slice(
            &general_purpose::URL_SAFE_NO_PAD
                .decode(claims)
                .expect("base64 claims"),
        )
        .expect("JSON claims");
        assert!(claims.get("scope").is_none());
        assert_eq!(
            claims["actions"],
            serde_json::json!(["GetObject", "HeadObject"])
        );
    }

    #[test]
    fn catalog_object_writer_is_bound_to_one_exact_key() {
        let issuer = CredentialIssuer {
            account_id: "34".repeat(16),
            endpoint_host: "34343434343434343434343434343434.r2.cloudflarestorage.com".to_owned(),
            parent_access_key_id: "catalog-access".to_owned(),
            parent_secret_access_key: "catalog-secret".to_owned(),
        };
        let credential = issuer
            .mint_catalog_object_write("catalog-apac", "repairs/exact.jsonl.zst", 1_000, 901_000)
            .expect("credential");
        let token = general_purpose::STANDARD
            .decode(&credential.session_token)
            .expect("base64 session");
        let token = String::from_utf8(token).expect("utf8 session");
        let claims = token
            .strip_prefix("jwt/")
            .expect("JWT marker")
            .split('.')
            .nth(1)
            .expect("claims");
        let claims: serde_json::Value = serde_json::from_slice(
            &general_purpose::URL_SAFE_NO_PAD
                .decode(claims)
                .expect("base64 claims"),
        )
        .expect("JSON claims");
        assert_eq!(
            claims["actions"],
            serde_json::json!(["HeadObject", "PutObject"])
        );
        assert_eq!(
            claims["paths"]["objectPaths"],
            serde_json::json!(["repairs/exact.jsonl.zst"])
        );
        assert_eq!(claims["paths"]["prefixPaths"], serde_json::json!([]));
    }

    #[test]
    fn v2_collector_ingest_credential_is_put_only_and_prefix_isolated() {
        for (pool_prefix, expected_prefix) in [
            (None, "v2/ingest/collector-tokyo-01/7/"),
            (Some("hl-pool"), "hl-pool/v2/ingest/collector-tokyo-01/7/"),
        ] {
            let issuer = V2StagingCredentialIssuer::from_validated(
                "apac-tokyo",
                "56".repeat(16),
                "56565656565656565656565656565656.r2.cloudflarestorage.com".to_owned(),
                "v2-ingest-access".to_owned(),
                "v2-ingest-secret".to_owned(),
                "carrack-v2-staging-example",
                pool_prefix,
            )
            .expect("v2 issuer");
            assert_eq!(issuer.staging_pool_id(), "apac-tokyo");
            assert_eq!(issuer.bucket(), "carrack-v2-staging-example");
            assert_eq!(issuer.pool_prefix(), pool_prefix);
            let credential = issuer
                .mint_collector_ingest_write("collector-tokyo-01", 7, 1_000, 901_000)
                .expect("v2 collector credential");
            let token = general_purpose::STANDARD
                .decode(&credential.session_token)
                .expect("base64 session");
            let token = String::from_utf8(token).expect("utf8 session");
            let claims = token
                .strip_prefix("jwt/")
                .expect("JWT marker")
                .split('.')
                .nth(1)
                .expect("claims");
            let claims: serde_json::Value = serde_json::from_slice(
                &general_purpose::URL_SAFE_NO_PAD
                    .decode(claims)
                    .expect("base64 claims"),
            )
            .expect("JSON claims");
            assert_eq!(claims["bucket"], "carrack-v2-staging-example");
            assert_eq!(claims["actions"], serde_json::json!(["PutObject"]));
            assert_eq!(
                claims["paths"]["prefixPaths"],
                serde_json::json!([expected_prefix])
            );
            assert_eq!(claims["paths"]["objectPaths"], serde_json::json!([]));
        }
    }

    #[test]
    fn v2_staging_pool_lookup_fails_closed_on_invalid_or_unconfigured_pools() {
        use std::collections::HashMap;

        let mut vars = HashMap::from([
            ("CARRACK_R2_ACCOUNT_ID", "56".repeat(16)),
            (
                "CARRACK_R2_ENDPOINT",
                "https://56565656565656565656565656565656.r2.cloudflarestorage.com".to_owned(),
            ),
            // Shared fallback explicitly bound ONLY to apac-tokyo.
            ("CARRACK_V2_STAGING_R2_POOL_ID", "apac-tokyo".to_owned()),
            (
                "CARRACK_V2_STAGING_R2_BUCKET",
                "carrack-v2-staging-example".to_owned(),
            ),
            ("CARRACK_V2_STAGING_R2_PREFIX", "hl-tokyo".to_owned()),
            // Pool-specific regional binding for enam-virginia.
            (
                "CARRACK_V2_STAGING_R2_ENAM_VIRGINIA_BUCKET",
                "carrack-v2-staging-enam-virginia".to_owned(),
            ),
            // Partial misconfiguration for eu-frankfurt (bucket without parent key).
            (
                "CARRACK_V2_STAGING_R2_EU_FRANKFURT_BUCKET",
                "carrack-v2-staging-eu-frankfurt".to_owned(),
            ),
        ]);
        let secrets = HashMap::from([
            (
                "CARRACK_V2_STAGING_R2_PARENT_ACCESS_KEY_ID",
                "fallback-access".to_owned(),
            ),
            (
                "CARRACK_V2_STAGING_R2_PARENT_SECRET_ACCESS_KEY",
                "fallback-secret".to_owned(),
            ),
            (
                "CARRACK_V2_STAGING_R2_ENAM_VIRGINIA_PARENT_ACCESS_KEY_ID",
                "enam-access".to_owned(),
            ),
            (
                "CARRACK_V2_STAGING_R2_ENAM_VIRGINIA_PARENT_SECRET_ACCESS_KEY",
                "enam-secret".to_owned(),
            ),
        ]);

        let resolve = |pool: &str, v: &HashMap<&str, String>| {
            V2StagingCredentialIssuer::from_lookup(
                pool,
                |k| v.get(k).cloned(),
                |k| secrets.get(k).cloned(),
            )
        };

        // Invalid pool IDs NEVER fall through to the shared parent.
        for bad_pool in ["", "../escape", "APAC", "-leading", "trailing-"] {
            assert!(
                resolve(bad_pool, &vars).is_none(),
                "invalid pool {bad_pool} must be rejected"
            );
        }

        // Unconfigured regional pool NEVER falls through to another pool's fallback.
        assert!(resolve("ap-singapore", &vars).is_none());
        // Partially configured regional pool NEVER falls through either.
        assert!(resolve("eu-frankfurt", &vars).is_none());

        // Pool-specific regional binding resolves its own bucket, prefix, and key.
        let enam = resolve("enam-virginia", &vars).expect("enam issuer");
        assert_eq!(enam.staging_pool_id(), "enam-virginia");
        assert_eq!(enam.bucket(), "carrack-v2-staging-enam-virginia");
        assert_eq!(enam.pool_prefix(), None);
        assert_eq!(enam.parent_access_key_id, "enam-access");

        // Fallback succeeds ONLY for the explicitly bound CARRACK_V2_STAGING_R2_POOL_ID.
        let apac = resolve("apac-tokyo", &vars).expect("apac fallback issuer");
        assert_eq!(apac.staging_pool_id(), "apac-tokyo");
        assert_eq!(apac.bucket(), "carrack-v2-staging-example");
        assert_eq!(apac.pool_prefix(), Some("hl-tokyo"));
        assert_eq!(apac.parent_access_key_id, "fallback-access");

        // Removing the fallback bucket binding fails closed even when secrets exist.
        vars.remove("CARRACK_V2_STAGING_R2_BUCKET");
        assert!(resolve("apac-tokyo", &vars).is_none());
    }

    #[test]
    fn v2_and_legacy_issuers_enforce_strict_bucket_and_prefix_isolation() {
        assert_eq!(
            v2_staging_pool_parent_prefix("apac-tokyo").as_deref(),
            Some("CARRACK_V2_STAGING_R2_APAC_TOKYO_PARENT")
        );
        assert!(v2_staging_pool_parent_prefix("../bad").is_none());

        // V2 issuer rejects shared V1 staging buckets and unsafe/v2 pool prefixes.
        for (bucket, pool_prefix) in [
            ("carrack-example-staging-apac", None),
            ("carrack-v2-staging-example", Some("v2/ingest/other/1")),
            ("carrack-v2-staging-example", Some("/abs")),
        ] {
            assert!(
                V2StagingCredentialIssuer::from_validated(
                    "apac-tokyo",
                    "56".repeat(16),
                    "56565656565656565656565656565656.r2.cloudflarestorage.com".to_owned(),
                    "v2-ingest-access".to_owned(),
                    "v2-ingest-secret".to_owned(),
                    bucket,
                    pool_prefix,
                )
                .is_err()
            );
        }

        let v2_issuer = V2StagingCredentialIssuer::from_validated(
            "apac-tokyo",
            "56".repeat(16),
            "56565656565656565656565656565656.r2.cloudflarestorage.com".to_owned(),
            "v2-ingest-access".to_owned(),
            "v2-ingest-secret".to_owned(),
            "carrack-v2-staging-example",
            None,
        )
        .expect("v2 issuer");
        assert!(
            v2_issuer
                .mint_collector_ingest_write("collector-1", 0, 1_000, 901_000)
                .is_err()
        );
        assert!(
            v2_issuer
                .mint_collector_ingest_write("../escape", 1, 1_000, 901_000)
                .is_err()
        );

        // Legacy V1 write methods MUST refuse dedicated V2 staging buckets.
        let legacy = CredentialIssuer {
            account_id: "56".repeat(16),
            endpoint_host: "56565656565656565656565656565656.r2.cloudflarestorage.com".to_owned(),
            parent_access_key_id: "legacy-access".to_owned(),
            parent_secret_access_key: "legacy-secret".to_owned(),
        };
        assert!(
            legacy
                .mint_raw_write("carrack-v2-staging-example", 1_000, 901_000)
                .is_err()
        );
        assert!(
            legacy
                .mint_catalog_write("carrack-v2-staging-example", 1_000, 901_000)
                .is_err()
        );
        assert!(
            legacy
                .mint_catalog_object_write(
                    "carrack-v2-staging-example",
                    "repairs/exact.jsonl.zst",
                    1_000,
                    901_000,
                )
                .is_err()
        );
    }

    #[test]
    fn v2_dataset_collector_ingest_scopes_prefix_per_dataset_and_collector() {
        for (pool_prefix, expected_prefix) in [
            (None, "v2/datasets/hl-main/ingest/collector-tokyo-01/7/"),
            (
                Some("hl-pool"),
                "hl-pool/v2/datasets/hl-main/ingest/collector-tokyo-01/7/",
            ),
        ] {
            let issuer = V2StagingCredentialIssuer::from_validated(
                "apac-tokyo",
                "56".repeat(16),
                "56565656565656565656565656565656.r2.cloudflarestorage.com".to_owned(),
                "v2-ingest-access".to_owned(),
                "v2-ingest-secret".to_owned(),
                "carrack-v2-staging-example",
                pool_prefix,
            )
            .expect("v2 issuer");
            let cred = issuer
                .mint_dataset_collector_ingest_write(
                    "hl-main",
                    "collector-tokyo-01",
                    7,
                    1_000,
                    901_000,
                )
                .expect("dataset scoped cred");
            let token = String::from_utf8(
                general_purpose::STANDARD
                    .decode(&cred.session_token)
                    .expect("b64"),
            )
            .expect("utf8");
            let jwt = token.strip_prefix("jwt/").expect("jwt");
            let claims: serde_json::Value = serde_json::from_slice(
                &general_purpose::URL_SAFE_NO_PAD
                    .decode(jwt.split('.').nth(1).expect("claims"))
                    .expect("claims b64"),
            )
            .expect("json");
            assert_eq!(claims["bucket"], "carrack-v2-staging-example");
            assert_eq!(claims["actions"], serde_json::json!(["PutObject"]));
            assert_eq!(
                claims["paths"],
                serde_json::json!({ "prefixPaths": [expected_prefix], "objectPaths": [] })
            );
            for bad_slug in ["", "v2", "Upper", "a/b", "../x", &"a".repeat(64)] {
                assert!(
                    issuer
                        .mint_dataset_collector_ingest_write(
                            bad_slug,
                            "collector-tokyo-01",
                            7,
                            1_000,
                            901_000,
                        )
                        .is_err(),
                    "bad slug [{bad_slug}] should be rejected"
                );
            }
        }
    }

    #[test]
    fn v2_staging_issuer_presigns_create_only_single_and_multipart_requests() {
        let issuer = V2StagingCredentialIssuer::from_validated(
            "apac-tokyo",
            "56".repeat(16),
            "56565656565656565656565656565656.r2.cloudflarestorage.com".to_owned(),
            "v2-staging-access".to_owned(),
            "v2-staging-secret".to_owned(),
            "carrack-v2-staging-example",
            Some("hl-pool"),
        )
        .expect("v2 issuer");
        let now_ms = 1_796_126_400_000;
        let expires_at_ms = now_ms + 900_000;
        let target = V2StagingTarget::AttemptObject {
            physical_root_slug: "hl-main",
            executor_id: "collector-tokyo-01",
            executor_generation: 7,
            attempt_id: "att-01j9abc",
            object_name: "pack-0001.carrpk",
        };

        let put = issuer
            .presign_create_only_put(target, 4_096, None, now_ms, expires_at_ms)
            .expect("presigned put");
        assert_eq!(put.method, "PUT");
        assert_eq!(put.bucket, "carrack-v2-staging-example");
        assert_eq!(
            put.object_key,
            "hl-pool/v2/datasets/hl-main/ingest/collector-tokyo-01/7/attempts/att-01j9abc/pack-0001.carrpk"
        );
        assert!(
            put.url
                .contains("X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match")
        );

        let create = issuer
            .presign_create_multipart_upload(target, now_ms, expires_at_ms)
            .expect("create mpu");
        assert_eq!(create.method, "POST");
        assert!(
            create
                .url
                .contains("X-Amz-SignedHeaders=host%3Bif-none-match")
        );
        assert!(create.url.contains("&uploads=&X-Amz-Signature="));

        let part = issuer
            .presign_upload_part(
                target,
                "mpu-id-1",
                1,
                8_388_608,
                None,
                now_ms,
                expires_at_ms,
            )
            .expect("upload part");
        assert_eq!(part.method, "PUT");
        assert!(
            part.url
                .contains("&partNumber=1&uploadId=mpu-id-1&X-Amz-Signature=")
        );

        let complete = issuer
            .presign_complete_multipart_upload(target, "mpu-id-1", now_ms, expires_at_ms)
            .expect("complete mpu");
        assert_eq!(complete.method, "POST");
        assert!(
            complete
                .url
                .contains("X-Amz-SignedHeaders=host%3Bif-none-match")
        );
        assert!(complete.url.contains("&uploadId=mpu-id-1&X-Amz-Signature="));
    }

    #[test]
    fn m5_v2_staging_issuer_bounded_presign_clamps_to_attempt_deadlines() {
        let issuer = V2StagingCredentialIssuer::from_validated(
            "apac-tokyo",
            "56".repeat(16),
            "56565656565656565656565656565656.r2.cloudflarestorage.com".to_owned(),
            "v2-staging-access".to_owned(),
            "v2-staging-secret".to_owned(),
            "carrack-v2-staging-example",
            Some("hl-pool"),
        )
        .expect("v2 issuer");
        let now_ms = 1_776_772_800_000_u64;
        let expires_at_ms = now_ms + 900_000;
        let target = V2StagingTarget::AttemptObject {
            physical_root_slug: "hl-main",
            executor_id: "collector-tokyo-01",
            executor_generation: 7,
            attempt_id: "att-01j9abc",
            object_name: "pack-0001.carrpk",
        };
        let expected_key = "hl-pool/v2/datasets/hl-main/ingest/collector-tokyo-01/7/attempts/att-01j9abc/pack-0001.carrpk";
        let bounds = AttemptPresignBounds::from_d1_live_uploading_attempt(
            "att-01j9abc",
            "live_uploading",
            "carrack-v2-staging-example",
            expected_key,
            now_ms + 300_000,
            now_ms + 360_000,
            120_000,
        )
        .expect("attempt bounds");
        let bounded_put = issuer
            .presign_create_only_put_bounded(target, 4_096, None, now_ms, expires_at_ms, &bounds)
            .expect("bounded put");
        assert_eq!(bounded_put.expires_at_ms, now_ms + 240_000);
        let bounded_create = issuer
            .presign_create_multipart_upload_bounded(target, now_ms, expires_at_ms, &bounds)
            .expect("bounded create");
        assert_eq!(bounded_create.expires_at_ms, now_ms + 240_000);
        let bounded_part = issuer
            .presign_upload_part_bounded(
                target,
                "mpu-id-1",
                1,
                8_388_608,
                None,
                None,
                now_ms,
                expires_at_ms,
                &bounds,
            )
            .expect("bounded part");
        assert_eq!(bounded_part.expires_at_ms, now_ms + 240_000);
        let bounded_complete = issuer
            .presign_complete_multipart_upload_bounded(
                target,
                "mpu-id-1",
                now_ms,
                expires_at_ms,
                &bounds,
            )
            .expect("bounded complete");
        assert_eq!(bounded_complete.expires_at_ms, now_ms + 240_000);
        assert!(
            issuer
                .presign_create_only_put_bounded(
                    target,
                    4_096,
                    None,
                    now_ms + 240_000,
                    expires_at_ms,
                    &bounds,
                )
                .is_err()
        );
        // M5: Mismatched attempt target MUST fail closed even inside the deadline window!
        let wrong_target = V2StagingTarget::AttemptObject {
            physical_root_slug: "hl-main",
            executor_id: "collector-tokyo-01",
            executor_generation: 7,
            attempt_id: "att-other",
            object_name: "pack-0001.carrpk",
        };
        assert!(
            issuer
                .presign_create_only_put_bounded(
                    wrong_target,
                    4_096,
                    None,
                    now_ms,
                    expires_at_ms,
                    &bounds,
                )
                .is_err()
        );
    }
}
