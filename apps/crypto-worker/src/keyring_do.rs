//! Isolated `CryptoKeyringDO` `SQLite` Durable Object (`D1`, `K1`, `K2`).
//!
//! Sole Cloudflare custodian of wrapped `ArchiveMasterKey` records. Every key
//! is envelope-wrapped using `carrack_backup_pack::wrapped_keyring` (`AES-256-GCM`
//! with `archive_id`, `key_id`, `wrapping_key_id`, and `created_at_ms` bound as AAD).
//!
//! Security invariants enforced here:
//! - Escrowed keys only: un-escrowed in-DO generation is rejected (`400 escrow_required`).
//! - Server-derived provenance: imports record `legacy_rebound` (preserving original
//!   `created_at_ms` and `status`); rehydration records `offline_rehydrated` and never
//!   reactivates a `retired_read_only` key back to `active`.
//! - Persistent `K2` drift fencing: any failed `audit-drift` durably fences sealing and
//!   new key imports (`409 keyring_drift_fenced`) until an anchored clean audit or
//!   anchored rehydration proves EVERY stored key unwraps cleanly.
//! - Live possession proof: `/do/keys/get` (used for `:attest`) unwraps the key under
//!   the active wrapping secret before returning metadata for P-256 signing.

#![cfg_attr(target_arch = "wasm32", allow(missing_docs))]

use carrack_backup_pack::{
    ArchiveKeyStatus, ArchiveMasterKey, KeyringExportBundle, KeyringWrappingSecret, PackError,
    WrappedArchiveKeyRecord, WrappedKeyOrigin, audit_keyring_two_way_drift,
    key_id_set_digest_from_parts, rehydrate_wrapped_keyring_from_export,
};
use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX, ENV_REQUIRE_TRACKED_GRANT_V2,
    SignedAttemptGrant, check_worker_tracked_grant_fence, verify_attempt_grant,
};
use carrack_cf_data_plane::auth::{decode_aes256_key_base64, valid_archive_id};
use carrack_cf_data_plane::crypto_keyring_attestation::{
    SignedKeyringAnchor, verify_keyring_anchor,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::{Env, Method, Request, Response, Result, SqlStorageValue, State};

pub(crate) mod export;

/// Environment secret holding base64-encoded 32-byte AES-256-GCM wrapping key.
pub const ENV_CRYPTO_WRAP_SECRET: &str = "CARRACK_CRYPTO_MASTER_KEY_WRAP_SECRET";

/// Optional wrapping key ID label (default `"cf-wrap-v1"`).
pub const ENV_CRYPTO_WRAP_KEY_ID: &str = "CARRACK_CRYPTO_WRAP_KEY_ID";

/// Internal Worker -> `CryptoKeyringDO` HTTP header carrying Control grant `expires_at_ms`
/// without adding unknown JSON fields to `DoKeyLookupRequest` during mixed-version rollout (`R10-H6`).
pub const HEADER_GRANT_EXPIRES_AT_MS: &str = "x-carrack-grant-expires-at-ms";

/// Internal Worker -> `CryptoKeyringDO` HTTP header carrying lowercase-hex-encoded UTF-8 JSON
/// of the Control-signed `CryptoSealEncrypt` [`SignedAttemptGrant`] so strict `CryptoKeyringDO`
/// verifies signature, explicit tracked marker, archive/key/epoch scope, and expiry BEFORE
/// advancing `min_cutover_epoch` or unwrapping `ArchiveMasterKey` while preserving mixed-version
/// JSON compatibility on `DoKeyLookupRequest` (`R12-H4`).
pub const HEADER_SIGNED_SEAL_GRANT_HEX: &str = "x-carrack-signed-seal-grant-hex";

const DEFAULT_WRAP_KEY_ID: &str = "cf-wrap-v1";

/// Request sent internally from `carrack-crypto-worker` to `CryptoKeyringDO`
/// to import an already-escrowed archive master key (`K1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoRegisterKeyRequest {
    /// Archive identifier (Migration 0111 contract: allows slashes and UTF-8).
    pub archive_id: String,
    /// Required base64-encoded 32-byte already-escrowed `ArchiveMasterKey`.
    pub master_key_b64: String,
    /// Authoritative status (`active` or `retired_read_only`).
    #[serde(default = "default_active_status")]
    pub status: ArchiveKeyStatus,
    /// Optional authoritative original creation timestamp (defaults to `now_ms`).
    #[serde(default)]
    pub created_at_ms: Option<u64>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

const fn default_active_status() -> ArchiveKeyStatus {
    ArchiveKeyStatus::Active
}

/// Metadata-only reply from `CryptoKeyringDO` (ZERO raw or wrapped key material).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoKeyMetadataReply {
    /// Archive identifier.
    pub archive_id: String,
    /// Canonical 16-hex `key_id`.
    pub key_id: String,
    /// Current key status (`active` or `retired_read_only`).
    pub status: ArchiveKeyStatus,
    /// Authoritative creation timestamp.
    pub created_at_ms: u64,
    /// Server-derived provenance (`legacy_rebound` or `offline_rehydrated`).
    pub key_origin: WrappedKeyOrigin,
    /// Whether this call created a new row (`false` on idempotent replay).
    pub created: bool,
}

/// Internal lookup request for `/do/keys/get`, `/do/keys/retire`, and `/do/keys/unwrap`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoKeyLookupRequest {
    /// Archive identifier.
    pub archive_id: String,
    /// Canonical 16-hex `key_id`.
    pub key_id: String,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
    /// For `/do/keys/unwrap`: whether this unwrap is for a new seal-encrypt write
    /// (which is blocked when `keyring_drift_fence` is active or key is retired).
    #[serde(default)]
    pub for_seal_write: bool,
    /// Required when `for_seal_write == true`: Control grant's `cutover_epoch` (`H6`).
    #[serde(default)]
    pub cutover_epoch: Option<u64>,
    /// Optional compatibility field for `/do/keys/unwrap`: Control grant `expires_at_ms`
    /// re-checked inside `CryptoKeyringDO` against the DO's own live clock (`R7-M1`).
    /// Omitted on serialization when `None` (new Workers pass [`HEADER_GRANT_EXPIRES_AT_MS`])
    /// so mixed-version Worker -> older `CryptoKeyringDO` requests stay free of unknown JSON
    /// fields (`R10-H6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_expires_at_ms: Option<u64>,
}

/// Admin request to monotonically advance `CryptoKeyringDO`'s cutover epoch fence (`H6`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoCutoverFenceRequest {
    /// Archive identifier.
    pub archive_id: String,
    /// Minimum acceptable `cutover_epoch` for future seal-encrypt unwraps.
    pub min_cutover_epoch: u64,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Internal-only reply from `/do/keys/unwrap` consumed strictly inside `carrack-crypto-worker`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoUnwrapKeyReply {
    /// Archive identifier.
    pub archive_id: String,
    /// Canonical 16-hex `key_id`.
    pub key_id: String,
    /// Current key status.
    pub status: ArchiveKeyStatus,
    /// Base64-encoded 32-byte `ArchiveMasterKey` (NEVER returned externally).
    pub master_key_b64: String,
}

/// Internal `K2` two-way drift audit request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoAuditDriftRequest {
    /// Archive identifier.
    pub archive_id: String,
    /// Independent historical Ed25519 verify public key (base64).
    pub ed25519_verify_public_key_b64: String,
    /// Sorted unique key IDs anchored in the offline manifest.
    pub anchored_key_ids: Vec<String>,
    /// Canonical `key_id_set_digest_hex` anchored outside Cloudflare.
    pub anchored_key_id_set_digest_hex: String,
    /// Control-signed recovery/audit anchor required to CLEAR an active drift fence (`H9`).
    #[serde(default)]
    pub signed_anchor: Option<SignedKeyringAnchor>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Internal `K2` offline export rehydration request verified strictly against a
/// Control-signed [`SignedKeyringAnchor`] carrying authoritative retired key IDs (`H9`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoRehydrateRequest {
    /// Offline keyring export bundle.
    pub bundle: KeyringExportBundle,
    /// Control-signed versioned recovery anchor (`H9`).
    pub signed_anchor: SignedKeyringAnchor,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

#[derive(Deserialize)]
struct KeyRow {
    archive_id: String,
    key_id: String,
    wrapping_key_id: String,
    wrapped_key_b64: String,
    wrap_nonce_b64: String,
    status: String,
    created_at_ms: i64,
    key_origin: String,
}

#[derive(Deserialize)]
struct DriftFenceRow {
    fenced: i64,
    reason: String,
}

#[derive(Deserialize)]
struct CutoverFenceRow {
    min_cutover_epoch: i64,
}

#[derive(Deserialize)]
struct AnchorStateRow {
    anchor_epoch: i64,
}

fn load_control_anchor_pubkey_hex(env: &Env) -> std::result::Result<String, String> {
    let raw = env
        .var(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)
        .ok()
        .map(|v| v.to_string())
        .or_else(|| {
            env.secret(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)
                .ok()
                .map(|s| s.to_string())
        })
        .ok_or_else(|| {
            format!("{ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX} is not configured on CryptoKeyringDO")
        })?;
    let trimmed = raw.trim().to_owned();
    if trimmed.len() != 66 {
        return Err(
            "CARRACK_CF_DATA_PLANE_GRANT_VERIFIER_PUBKEY_HEX must be 66 hex chars".to_owned(),
        );
    }
    Ok(trimmed)
}

fn parse_status(raw: &str) -> std::result::Result<ArchiveKeyStatus, &'static str> {
    match raw {
        "active" => Ok(ArchiveKeyStatus::Active),
        "retired_read_only" => Ok(ArchiveKeyStatus::RetiredReadOnly),
        _ => Err("invalid stored archive key status"),
    }
}

fn parse_origin(raw: &str) -> std::result::Result<WrappedKeyOrigin, &'static str> {
    match raw {
        "crypto_worker_generated" => Ok(WrappedKeyOrigin::CryptoWorkerGenerated),
        "legacy_rebound" => Ok(WrappedKeyOrigin::LegacyRebound),
        "offline_rehydrated" => Ok(WrappedKeyOrigin::OfflineRehydrated),
        _ => Err("invalid stored archive key origin"),
    }
}

fn status_str(status: ArchiveKeyStatus) -> &'static str {
    match status {
        ArchiveKeyStatus::Active => "active",
        ArchiveKeyStatus::RetiredReadOnly => "retired_read_only",
    }
}

fn load_wrapping_secret(env: &Env) -> std::result::Result<(KeyringWrappingSecret, String), String> {
    let raw = env
        .secret(ENV_CRYPTO_WRAP_SECRET)
        .map_err(|_| format!("{ENV_CRYPTO_WRAP_SECRET} is not configured"))?
        .to_string();
    let secret = decode_aes256_key_base64(&raw).map_err(str::to_owned)?;
    let key_id = env
        .var(ENV_CRYPTO_WRAP_KEY_ID)
        .ok()
        .map(|v| v.to_string().trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or_else(|| DEFAULT_WRAP_KEY_ID.to_owned());
    Ok((KeyringWrappingSecret::from_bytes(secret), key_id))
}

fn do_json(value: &impl Serialize, status: u16) -> Result<Response> {
    Response::from_json(value).map(|r| r.with_status(status))
}

fn do_error(code: &str, message: &str, status: u16) -> Result<Response> {
    do_json(
        &json!({
            "error": {
                "code": code,
                "message": message,
            }
        }),
        status,
    )
}

/// SQLite-backed Durable Object storing wrapped `ArchiveMasterKey` records and
/// durable `K2` drift fence state for one archive.
#[cfg_attr(target_arch = "wasm32", worker::durable_object(fetch))]
pub struct CryptoKeyringDO {
    state: State,
    env: Env,
}

#[cfg(not(target_arch = "wasm32"))]
impl worker::has_durable_object_attribute for CryptoKeyringDO {}

impl CryptoKeyringDO {
    fn ensure_schema(&self) -> Result<()> {
        let sql = self.state.storage().sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS wrapped_archive_keys (
                 archive_id TEXT NOT NULL,
                 key_id TEXT NOT NULL,
                 wrapping_key_id TEXT NOT NULL,
                 wrapped_key_b64 TEXT NOT NULL,
                 wrap_nonce_b64 TEXT NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('active', 'retired_read_only')),
                 created_at_ms INTEGER NOT NULL CHECK (created_at_ms > 0),
                 key_origin TEXT NOT NULL CHECK (
                     key_origin IN ('crypto_worker_generated', 'legacy_rebound', 'offline_rehydrated')
                 ),
                 updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms > 0),
                 PRIMARY KEY (archive_id, key_id)
             ) WITHOUT ROWID",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS keyring_drift_fence (
                 archive_id TEXT PRIMARY KEY NOT NULL,
                 fenced INTEGER NOT NULL CHECK (fenced IN (0, 1)),
                 reason TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms > 0)
             ) WITHOUT ROWID",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS keyring_cutover_fence (
                 archive_id TEXT PRIMARY KEY NOT NULL,
                 min_cutover_epoch INTEGER NOT NULL CHECK (min_cutover_epoch >= 0),
                 updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms > 0)
             ) WITHOUT ROWID",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS keyring_anchor_state (
                 archive_id TEXT PRIMARY KEY NOT NULL,
                 anchor_epoch INTEGER NOT NULL CHECK (anchor_epoch >= 1),
                 ed25519_verify_public_key_b64 TEXT NOT NULL,
                 anchored_key_id_set_digest_hex TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms > 0)
             ) WITHOUT ROWID",
            None,
        )?;
        // One key-release dispatch per shadow write attempt. The row survives
        // eviction and lost replies; reconciliation never replays the unwrap.
        sql.exec(
            "CREATE TABLE IF NOT EXISTS shadow_seal_dispatch (
            attempt_id TEXT PRIMARY KEY NOT NULL, reservation_id TEXT NOT NULL,
            grant_sha256_hex TEXT NOT NULL, dispatched_at_ms INTEGER NOT NULL
        ) WITHOUT ROWID",
            None,
        )?;
        Ok(())
    }

    fn load_min_cutover_epoch(&self, archive_id: &str) -> Result<u64> {
        let rows: Vec<CutoverFenceRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT min_cutover_epoch
                   FROM keyring_cutover_fence
                  WHERE archive_id = ?1",
                Some(vec![SqlStorageValue::String(archive_id.to_owned())]),
            )?
            .to_array()?;
        Ok(rows
            .into_iter()
            .next()
            .and_then(|r| u64::try_from(r.min_cutover_epoch).ok())
            .unwrap_or(0))
    }

    fn advance_min_cutover_epoch(&self, archive_id: &str, epoch: u64, now_ms: u64) -> Result<()> {
        let epoch_i64 = i64::try_from(epoch)
            .map_err(|_| worker::Error::RustError("cutover_epoch overflow".to_owned()))?;
        let now_i64 = i64::try_from(now_ms.max(1))
            .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
        self.state.storage().sql().exec(
            "INSERT INTO keyring_cutover_fence (archive_id, min_cutover_epoch, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(archive_id) DO UPDATE SET
                 min_cutover_epoch = MAX(keyring_cutover_fence.min_cutover_epoch, excluded.min_cutover_epoch),
                 updated_at_ms = excluded.updated_at_ms",
            Some(vec![
                SqlStorageValue::String(archive_id.to_owned()),
                SqlStorageValue::Integer(epoch_i64),
                SqlStorageValue::Integer(now_i64),
            ]),
        )?;
        Ok(())
    }

    fn load_anchor_epoch(&self, archive_id: &str) -> Result<u64> {
        let rows: Vec<AnchorStateRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT anchor_epoch
                   FROM keyring_anchor_state
                  WHERE archive_id = ?1",
                Some(vec![SqlStorageValue::String(archive_id.to_owned())]),
            )?
            .to_array()?;
        Ok(rows
            .into_iter()
            .next()
            .and_then(|r| u64::try_from(r.anchor_epoch).ok())
            .unwrap_or(0))
    }

    fn persist_anchor_state(&self, anchor: &SignedKeyringAnchor, now_ms: u64) -> Result<()> {
        let epoch_i64 = i64::try_from(anchor.anchor_epoch)
            .map_err(|_| worker::Error::RustError("anchor_epoch overflow".to_owned()))?;
        let now_i64 = i64::try_from(now_ms.max(1))
            .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
        self.state.storage().sql().exec(
            "INSERT INTO keyring_anchor_state (
                 archive_id, anchor_epoch, ed25519_verify_public_key_b64,
                 anchored_key_id_set_digest_hex, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(archive_id) DO UPDATE SET
                 anchor_epoch = MAX(keyring_anchor_state.anchor_epoch, excluded.anchor_epoch),
                 ed25519_verify_public_key_b64 = excluded.ed25519_verify_public_key_b64,
                 anchored_key_id_set_digest_hex = excluded.anchored_key_id_set_digest_hex,
                 updated_at_ms = excluded.updated_at_ms",
            Some(vec![
                SqlStorageValue::String(anchor.archive_id.clone()),
                SqlStorageValue::Integer(epoch_i64),
                SqlStorageValue::String(anchor.ed25519_verify_public_key_b64.clone()),
                SqlStorageValue::String(anchor.anchored_key_id_set_digest_hex.clone()),
                SqlStorageValue::Integer(now_i64),
            ]),
        )?;
        Ok(())
    }

    fn is_drift_fenced(&self, archive_id: &str) -> Result<Option<String>> {
        let rows: Vec<DriftFenceRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT fenced, reason
                   FROM keyring_drift_fence
                  WHERE archive_id = ?1",
                Some(vec![SqlStorageValue::String(archive_id.to_owned())]),
            )?
            .to_array()?;
        Ok(rows
            .into_iter()
            .next()
            .filter(|r| r.fenced == 1)
            .map(|r| r.reason))
    }

    fn set_drift_fence(
        &self,
        archive_id: &str,
        fenced: bool,
        reason: &str,
        now_ms: u64,
    ) -> Result<()> {
        let now_i64 = i64::try_from(now_ms.max(1))
            .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
        self.state.storage().sql().exec(
            "INSERT INTO keyring_drift_fence (archive_id, fenced, reason, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(archive_id) DO UPDATE SET
                 fenced = excluded.fenced,
                 reason = excluded.reason,
                 updated_at_ms = excluded.updated_at_ms",
            Some(vec![
                SqlStorageValue::String(archive_id.to_owned()),
                SqlStorageValue::Integer(i64::from(fenced)),
                SqlStorageValue::String(reason.to_owned()),
                SqlStorageValue::Integer(now_i64),
            ]),
        )?;
        Ok(())
    }

    fn load_archive_records(&self, archive_id: &str) -> Result<Vec<WrappedArchiveKeyRecord>> {
        let rows: Vec<KeyRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT archive_id, key_id, wrapping_key_id, wrapped_key_b64, wrap_nonce_b64,
                        status, created_at_ms, key_origin
                   FROM wrapped_archive_keys
                  WHERE archive_id = ?1
                  ORDER BY key_id ASC",
                Some(vec![SqlStorageValue::String(archive_id.to_owned())]),
            )?
            .to_array()?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let status = parse_status(&row.status)
                .map_err(|msg| worker::Error::RustError(msg.to_owned()))?;
            let origin = parse_origin(&row.key_origin)
                .map_err(|msg| worker::Error::RustError(msg.to_owned()))?;
            let created_at_ms = u64::try_from(row.created_at_ms)
                .map_err(|_| worker::Error::RustError("negative created_at_ms".to_owned()))?;
            out.push(WrappedArchiveKeyRecord {
                archive_id: row.archive_id,
                key_id: row.key_id,
                wrapping_key_id: row.wrapping_key_id,
                wrapped_key_b64: row.wrapped_key_b64,
                nonce_b64: row.wrap_nonce_b64,
                status,
                created_at_ms,
                key_origin: origin,
            });
        }
        Ok(out)
    }

    fn load_single_record(
        &self,
        archive_id: &str,
        key_id: &str,
    ) -> Result<Option<WrappedArchiveKeyRecord>> {
        let rows: Vec<KeyRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT archive_id, key_id, wrapping_key_id, wrapped_key_b64, wrap_nonce_b64,
                        status, created_at_ms, key_origin
                   FROM wrapped_archive_keys
                  WHERE archive_id = ?1
                    AND key_id = ?2",
                Some(vec![
                    SqlStorageValue::String(archive_id.to_owned()),
                    SqlStorageValue::String(key_id.to_owned()),
                ]),
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let status =
            parse_status(&row.status).map_err(|msg| worker::Error::RustError(msg.to_owned()))?;
        let origin = parse_origin(&row.key_origin)
            .map_err(|msg| worker::Error::RustError(msg.to_owned()))?;
        let created_at_ms = u64::try_from(row.created_at_ms)
            .map_err(|_| worker::Error::RustError("negative created_at_ms".to_owned()))?;
        Ok(Some(WrappedArchiveKeyRecord {
            archive_id: row.archive_id,
            key_id: row.key_id,
            wrapping_key_id: row.wrapping_key_id,
            wrapped_key_b64: row.wrapped_key_b64,
            nonce_b64: row.wrap_nonce_b64,
            status,
            created_at_ms,
            key_origin: origin,
        }))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validates escrow import, drift fence, idempotency, wrapping, and SQLite insert"
    )]
    async fn handle_register(&self, mut req: Request) -> Result<Response> {
        let payload: DoRegisterKeyRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed register key request", 400),
        };
        if !valid_archive_id(&payload.archive_id) {
            return do_error("invalid_archive_id", "archive_id is invalid", 400);
        }
        if let Some(reason) = self.is_drift_fenced(&payload.archive_id)? {
            return do_error(
                "keyring_drift_fenced",
                &format!(
                    "Archive keyring is drift-fenced; resolve via anchored rehydration first: {reason}"
                ),
                409,
            );
        }
        let (wrapping_secret, wrapping_key_id) = match load_wrapping_secret(&self.env) {
            Ok(cfg) => cfg,
            Err(msg) => return do_error("wrapping_secret_unavailable", &msg, 503),
        };

        let master_key = match ArchiveMasterKey::from_base64(&payload.master_key_b64) {
            Ok(k) => k,
            Err(err) => return do_error("invalid_master_key", &err.to_string(), 400),
        };
        let key_id = master_key.key_id_hex();
        let created_at_ms = payload.created_at_ms.unwrap_or(payload.now_ms).max(1);
        // Server-derived provenance: imported already-escrowed keys are NEVER marked
        // `crypto_worker_generated`.
        let key_origin = WrappedKeyOrigin::LegacyRebound;

        if let Some(existing) = self.load_single_record(&payload.archive_id, &key_id)? {
            let Ok(existing_key) = wrapping_secret.unwrap_archive_key(&existing) else {
                return do_error(
                    "stored_key_unreadable",
                    "Existing wrapped key could not be unwrapped under current wrapping secret",
                    409,
                );
            };
            if existing_key.to_base64().as_str() != master_key.to_base64().as_str() {
                return do_error(
                    "key_id_collision",
                    "Conflicting master key material for existing key_id",
                    409,
                );
            }
            return do_json(
                &DoKeyMetadataReply {
                    archive_id: existing.archive_id,
                    key_id: existing.key_id,
                    status: existing.status,
                    created_at_ms: existing.created_at_ms,
                    key_origin: existing.key_origin,
                    created: false,
                },
                200,
            );
        }

        let mut nonce = [0_u8; 12];
        if getrandom::getrandom(&mut nonce).is_err() {
            return do_error(
                "csprng_unavailable",
                "CSPRNG unavailable for wrapping nonce",
                500,
            );
        }
        let wrapped = match wrapping_secret.wrap_archive_key(
            &payload.archive_id,
            &master_key,
            &wrapping_key_id,
            nonce,
            payload.status,
            created_at_ms,
            key_origin,
        ) {
            Ok(rec) => rec,
            Err(err) => return do_error("wrap_failed", &err.to_string(), 500),
        };
        let created_i64 = i64::try_from(wrapped.created_at_ms)
            .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
        let now_i64 = i64::try_from(payload.now_ms.max(1))
            .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
        self.state.storage().sql().exec(
            "INSERT INTO wrapped_archive_keys (
                 archive_id, key_id, wrapping_key_id, wrapped_key_b64, wrap_nonce_b64,
                 status, created_at_ms, key_origin, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            Some(vec![
                SqlStorageValue::String(wrapped.archive_id.clone()),
                SqlStorageValue::String(wrapped.key_id.clone()),
                SqlStorageValue::String(wrapped.wrapping_key_id.clone()),
                SqlStorageValue::String(wrapped.wrapped_key_b64.clone()),
                SqlStorageValue::String(wrapped.nonce_b64.clone()),
                SqlStorageValue::String(status_str(wrapped.status).to_owned()),
                SqlStorageValue::Integer(created_i64),
                SqlStorageValue::String(wrapped.key_origin.as_str().to_owned()),
                SqlStorageValue::Integer(now_i64),
            ]),
        )?;

        do_json(
            &DoKeyMetadataReply {
                archive_id: wrapped.archive_id,
                key_id: wrapped.key_id,
                status: wrapped.status,
                created_at_ms: wrapped.created_at_ms,
                key_origin: wrapped.key_origin,
                created: true,
            },
            201,
        )
    }

    async fn handle_get(&self, mut req: Request) -> Result<Response> {
        let payload: DoKeyLookupRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed key lookup request", 400),
        };
        let (wrapping_secret, _) = match load_wrapping_secret(&self.env) {
            Ok(cfg) => cfg,
            Err(msg) => return do_error("wrapping_secret_unavailable", &msg, 503),
        };
        let Some(rec) = self.load_single_record(&payload.archive_id, &payload.key_id)? else {
            return do_error("key_not_found", "Wrapped archive key not found in DO", 404);
        };
        // Live possession check before issuing any fresh custody attestation:
        // verify the active wrapping secret can actually unwrap the stored key!
        if wrapping_secret.unwrap_archive_key(&rec).is_err() {
            self.set_drift_fence(
                &payload.archive_id,
                true,
                "Stored wrapped key failed live unwrap check during custody attestation",
                payload.now_ms.max(1),
            )?;
            return do_error(
                "stored_key_unreadable",
                "Stored wrapped key failed live unwrap check under active wrapping secret",
                409,
            );
        }
        do_json(
            &DoKeyMetadataReply {
                archive_id: rec.archive_id,
                key_id: rec.key_id,
                status: rec.status,
                created_at_ms: rec.created_at_ms,
                key_origin: rec.key_origin,
                created: false,
            },
            200,
        )
    }

    async fn handle_retire(&self, mut req: Request) -> Result<Response> {
        let payload: DoKeyLookupRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed retire key request", 400),
        };
        let (wrapping_secret, _) = match load_wrapping_secret(&self.env) {
            Ok(cfg) => cfg,
            Err(msg) => return do_error("wrapping_secret_unavailable", &msg, 503),
        };
        let Some(rec) = self.load_single_record(&payload.archive_id, &payload.key_id)? else {
            return do_error("key_not_found", "Wrapped archive key not found in DO", 404);
        };
        // Require live unwrap before issuing a signed retirement event (M4).
        if let Err(err) = wrapping_secret.unwrap_archive_key(&rec) {
            self.set_drift_fence(
                &payload.archive_id,
                true,
                "Archive key unwrap failed during retirement",
                payload.now_ms.max(1),
            )?;
            return do_error("unwrap_failed", &err.to_string(), 409);
        }
        if rec.status == ArchiveKeyStatus::Active {
            let now_i64 = i64::try_from(payload.now_ms.max(1))
                .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
            self.state.storage().sql().exec(
                "UPDATE wrapped_archive_keys
                    SET status = 'retired_read_only',
                        updated_at_ms = ?3
                  WHERE archive_id = ?1
                    AND key_id = ?2",
                Some(vec![
                    SqlStorageValue::String(payload.archive_id),
                    SqlStorageValue::String(payload.key_id),
                    SqlStorageValue::Integer(now_i64),
                ]),
            )?;
        }
        do_json(
            &DoKeyMetadataReply {
                archive_id: rec.archive_id,
                key_id: rec.key_id,
                status: ArchiveKeyStatus::RetiredReadOnly,
                created_at_ms: rec.created_at_ms,
                key_origin: rec.key_origin,
                created: false,
            },
            200,
        )
    }

    async fn handle_cutover_fence(&self, mut req: Request) -> Result<Response> {
        let payload: DoCutoverFenceRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed cutover fence request", 400),
        };
        if !valid_archive_id(&payload.archive_id) {
            return do_error("invalid_archive_id", "archive_id is invalid", 400);
        }
        self.advance_min_cutover_epoch(
            &payload.archive_id,
            payload.min_cutover_epoch,
            payload.now_ms.max(1),
        )?;
        let current = self.load_min_cutover_epoch(&payload.archive_id)?;
        do_json(
            &json!({
                "archive_id": payload.archive_id,
                "min_cutover_epoch": current,
            }),
            200,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "strict DO seal grant verification, drift fence, cutover epoch monotonicity, and AEAD unwrap"
    )]
    async fn handle_unwrap(&self, mut req: Request) -> Result<Response> {
        let header_expiry_raw = req.headers().get(HEADER_GRANT_EXPIRES_AT_MS).ok().flatten();
        let header_seal_grant_raw = req
            .headers()
            .get(HEADER_SIGNED_SEAL_GRANT_HEX)
            .ok()
            .flatten();
        let header_expires_at_ms =
            match parse_do_unwrap_grant_deadline_header(header_expiry_raw.as_deref()) {
                Ok(v) => v,
                Err((code, msg, status)) => return do_error(code, msg, status),
            };
        let payload: DoKeyLookupRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed unwrap request", 400),
        };
        let effective_grant_expires_at_ms = match combine_do_unwrap_grant_deadlines(
            header_expires_at_ms,
            payload.grant_expires_at_ms,
        ) {
            Ok(v) => v,
            Err((code, msg, status)) => return do_error(code, msg, status),
        };
        let require_tracked_grant_v2 = self
            .env
            .var(ENV_REQUIRE_TRACKED_GRANT_V2)
            .ok()
            .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"));
        // R7-M1 + R10-H6: Re-check Control grant expiry strictly inside CryptoKeyringDO against
        // the DO's own live clock BEFORE mutating `min_cutover_epoch` or unwrapping `master`.
        // Always enforced whenever present; missing header fails closed once
        // `CARRACK_REQUIRE_TRACKED_GRANT_V2=true` is set after Worker rollout completes.
        let do_now_ms = worker::Date::now().as_millis();
        if let Err((code, msg, status)) = validate_do_unwrap_grant_deadline(
            do_now_ms,
            effective_grant_expires_at_ms,
            require_tracked_grant_v2,
        ) {
            return do_error(code, msg, status);
        }
        // R12-H4 + R13-H1: For EVERY key unwrap (BOTH seal writes AND decrypt reads), verify the
        // Control-signed grant (`CryptoSealEncrypt` or `CryptoDecryptStream`) inside CryptoKeyringDO
        // whenever strict mode is enabled OR the header is present, and derive the permitted
        // operation strictly from the verified grant BEFORE checking/advancing `min_cutover_epoch`
        // or unwrapping raw key material!
        let verified_op = if require_tracked_grant_v2 || header_seal_grant_raw.is_some() {
            let control_pk = load_control_anchor_pubkey_hex(&self.env).ok();
            match validate_do_unwrap_grant(
                header_seal_grant_raw.as_deref(),
                control_pk.as_deref(),
                &payload,
                effective_grant_expires_at_ms,
                do_now_ms,
                require_tracked_grant_v2,
            ) {
                Ok(op) => op,
                Err((code, msg, status)) => return do_error(code, &msg, status),
            }
        } else {
            None
        };
        let (is_seal_write, effective_cutover_epoch) = match &verified_op {
            Some(
                VerifiedDoUnwrapOperation::SealWrite { cutover_epoch }
                | VerifiedDoUnwrapOperation::ShadowSealWrite { cutover_epoch, .. },
            ) => (true, Some(*cutover_epoch)),
            Some(VerifiedDoUnwrapOperation::DecryptRead) => (false, None),
            None => (payload.for_seal_write, payload.cutover_epoch),
        };
        if let Some(VerifiedDoUnwrapOperation::ShadowSealWrite {
            issuer_pubkey_hex, ..
        }) = &verified_op
        {
            let signing_key = match crate::load_attestation_signing_key(&self.env) {
                Ok(key) => key,
                Err(response) => return Ok(response),
            };
            if carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex(
                signing_key.verifying_key(),
            ) != *issuer_pubkey_hex
            {
                return do_error(
                    "shadow_keyring_issuer_mismatch",
                    "Current attested issuer required",
                    403,
                );
            }
        }
        let effective_now_ms = do_now_ms.max(payload.now_ms).max(1);
        let (wrapping_secret, _) = match load_wrapping_secret(&self.env) {
            Ok(cfg) => cfg,
            Err(msg) => return do_error("wrapping_secret_unavailable", &msg, 503),
        };
        let Some(rec) = self.load_single_record(&payload.archive_id, &payload.key_id)? else {
            return do_error("key_not_found", "Wrapped archive key not found in DO", 404);
        };
        if is_seal_write {
            // R13-M2: Reject retired keys inside CryptoKeyringDO BEFORE drift/epoch mutation or
            // key material unwrap so a retired key never crosses the DO boundary on a seal write.
            if let Err((code, msg, status)) = check_seal_unwrap_key_status(rec.status) {
                return do_error(code, msg, status);
            }
            if let Some(reason) = self.is_drift_fenced(&payload.archive_id)? {
                return do_error(
                    "keyring_drift_fenced",
                    &format!(
                        "Archive keyring is drift-fenced; new seal-encrypt writes blocked: {reason}"
                    ),
                    409,
                );
            }
            let Some(grant_epoch) = effective_cutover_epoch else {
                return do_error(
                    "missing_cutover_epoch",
                    "Seal-encrypt unwrap requires Control grant cutover_epoch",
                    400,
                );
            };
            let min_epoch = self.load_min_cutover_epoch(&payload.archive_id)?;
            if grant_epoch < min_epoch {
                return do_error(
                    "stale_cutover_epoch",
                    "Seal-encrypt grant cutover_epoch is older than CryptoKeyringDO cutover fence",
                    409,
                );
            }
            if grant_epoch > min_epoch {
                self.advance_min_cutover_epoch(&payload.archive_id, grant_epoch, effective_now_ms)?;
            }
        }
        if let Some(VerifiedDoUnwrapOperation::ShadowSealWrite {
            attempt_id,
            reservation_id,
            grant_sha256_hex,
            ..
        }) = verified_op
        {
            let sql = self.state.storage().sql();
            sql.exec(
                "INSERT OR IGNORE INTO shadow_seal_dispatch VALUES(?1,?2,?3,?4)",
                Some(vec![
                    SqlStorageValue::String(attempt_id),
                    SqlStorageValue::String(reservation_id),
                    SqlStorageValue::String(grant_sha256_hex),
                    SqlStorageValue::Integer(i64::try_from(do_now_ms).unwrap_or(i64::MAX)),
                ]),
            )?;
            let changed: Vec<serde_json::Value> =
                sql.exec("SELECT changes() AS n", None)?.to_array()?;
            if changed.first().and_then(|v| v["n"].as_u64()) != Some(1) {
                return do_error(
                    "shadow_seal_already_dispatched",
                    "An exact shadow attempt has already released its key; reconcile before new work",
                    409,
                );
            }
        }
        let master = match wrapping_secret.unwrap_archive_key(&rec) {
            Ok(k) => k,
            Err(err) => {
                self.set_drift_fence(
                    &payload.archive_id,
                    true,
                    "Archive key unwrap failed under active wrapping secret",
                    effective_now_ms,
                )?;
                return do_error("unwrap_failed", &err.to_string(), 409);
            }
        };
        do_json(
            &DoUnwrapKeyReply {
                archive_id: rec.archive_id,
                key_id: rec.key_id,
                status: rec.status,
                master_key_b64: master.to_base64().to_string(),
            },
            200,
        )
    }

    async fn handle_audit_drift(&self, mut req: Request) -> Result<Response> {
        let payload: DoAuditDriftRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed drift audit request", 400),
        };
        let (wrapping_secret, _) = match load_wrapping_secret(&self.env) {
            Ok(cfg) => cfg,
            Err(msg) => return do_error("wrapping_secret_unavailable", &msg, 503),
        };
        let records = self.load_archive_records(&payload.archive_id)?;
        let anchored_refs: Vec<&str> = payload
            .anchored_key_ids
            .iter()
            .map(String::as_str)
            .collect();
        let report = match audit_keyring_two_way_drift(
            &payload.archive_id,
            &payload.ed25519_verify_public_key_b64,
            &wrapping_secret,
            &records,
            &anchored_refs,
            &payload.anchored_key_id_set_digest_hex,
        ) {
            Ok(r) => r,
            Err(err) => return do_error("invalid_drift_audit", &err.to_string(), 400),
        };
        if !report.is_clean {
            self.set_drift_fence(
                &payload.archive_id,
                true,
                "Two-way K2 drift audit detected missing, extra, or unreadable keys",
                payload.now_ms.max(1),
            )?;
            return do_json(&report, 409);
        }

        // If a drift fence is currently active, NEVER clear it from an unsigned caller-supplied
        // anchor! Require a verified Control-signed monotonic SignedKeyringAnchor (H9).
        let currently_fenced = self.is_drift_fenced(&payload.archive_id)?.is_some();
        if let Some(anchor) = payload.signed_anchor.as_ref() {
            let control_pk = match load_control_anchor_pubkey_hex(&self.env) {
                Ok(pk) => pk,
                Err(msg) => return do_error("anchor_verifier_unavailable", &msg, 503),
            };
            if let Err(msg) = verify_keyring_anchor(anchor, &control_pk, payload.now_ms) {
                return do_error("invalid_keyring_anchor", msg, 403);
            }
            let stored_epoch = self.load_anchor_epoch(&payload.archive_id)?;
            if anchor.anchor_epoch < stored_epoch {
                return do_error(
                    "stale_keyring_anchor_epoch",
                    "Signed keyring anchor epoch is older than DO's persisted anchor epoch",
                    409,
                );
            }
            if anchor.archive_id != payload.archive_id
                || anchor.ed25519_verify_public_key_b64 != payload.ed25519_verify_public_key_b64
                || anchor.anchored_key_ids != payload.anchored_key_ids
                || anchor.anchored_key_id_set_digest_hex != payload.anchored_key_id_set_digest_hex
            {
                return do_error(
                    "keyring_anchor_mismatch",
                    "Signed keyring anchor disagrees with audit parameters",
                    409,
                );
            }
            for rkid in &anchor.retired_key_ids {
                if !records
                    .iter()
                    .any(|r| r.key_id == *rkid && r.status == ArchiveKeyStatus::RetiredReadOnly)
                {
                    return do_error(
                        "retired_key_status_drift",
                        "DO holds a key as active that Control's signed anchor marks retired_read_only",
                        409,
                    );
                }
            }
            self.persist_anchor_state(anchor, payload.now_ms.max(1))?;
            self.set_drift_fence(
                &payload.archive_id,
                false,
                "Clean two-way K2 drift audit verified against Control-signed anchor",
                payload.now_ms.max(1),
            )?;
        } else if currently_fenced {
            return do_error(
                "drift_fence_requires_signed_anchor",
                "Clearing an active keyring drift fence requires a Control-signed SignedKeyringAnchor",
                409,
            );
        }
        do_json(&report, 200)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Control-signed monotonic recovery anchor, preserves retired_key_ids, rehydrates wrapped keys, audits complete DO key set, and clears drift fence"
    )]
    async fn handle_rehydrate(&self, mut req: Request) -> Result<Response> {
        let payload: DoRehydrateRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed rehydrate request", 400),
        };
        let control_pk = match load_control_anchor_pubkey_hex(&self.env) {
            Ok(pk) => pk,
            Err(msg) => return do_error("anchor_verifier_unavailable", &msg, 503),
        };
        let anchor = &payload.signed_anchor;
        if let Err(msg) = verify_keyring_anchor(anchor, &control_pk, payload.now_ms) {
            return do_error("invalid_keyring_anchor", msg, 403);
        }
        let stored_epoch = self.load_anchor_epoch(&anchor.archive_id)?;
        if anchor.anchor_epoch < stored_epoch {
            return do_error(
                "stale_keyring_anchor_epoch",
                "Signed keyring anchor epoch is older than DO's persisted anchor epoch",
                409,
            );
        }
        if payload.bundle.archive_id != anchor.archive_id
            || payload.bundle.ed25519_verify_public_key_b64 != anchor.ed25519_verify_public_key_b64
        {
            return do_error(
                "rehydrate_anchor_mismatch",
                "Export bundle archive_id or ed25519_verify_public_key_b64 disagrees with Control-signed anchor",
                409,
            );
        }
        if let Some(exp_bundle_sha) = anchor.expected_export_sha256_hex.as_deref() {
            let bundle_bytes = serde_json::to_vec(&payload.bundle)
                .map_err(|err| worker::Error::RustError(err.to_string()))?;
            let actual_sha = hex::encode(Sha256::digest(&bundle_bytes));
            if actual_sha != exp_bundle_sha {
                return do_error(
                    "rehydrate_export_digest_mismatch",
                    "Export bundle SHA-256 disagrees with Control-signed expected_export_sha256_hex",
                    409,
                );
            }
        }
        let anchored_refs: Vec<&str> = anchor.anchored_key_ids.iter().map(String::as_str).collect();
        let computed_anchor_digest = match key_id_set_digest_from_parts(
            &anchor.archive_id,
            &anchor.ed25519_verify_public_key_b64,
            &anchored_refs,
        ) {
            Ok(d) => d,
            Err(err) => return do_error("invalid_rehydrate_anchor", &err.to_string(), 400),
        };
        if computed_anchor_digest != anchor.anchored_key_id_set_digest_hex {
            return do_error(
                "rehydrate_anchor_digest_mismatch",
                "anchored_key_ids does not match anchored_key_id_set_digest_hex",
                400,
            );
        }

        let (wrapping_secret, wrapping_key_id) = match load_wrapping_secret(&self.env) {
            Ok(cfg) => cfg,
            Err(msg) => return do_error("wrapping_secret_unavailable", &msg, 503),
        };
        let mut wrapped = match rehydrate_wrapped_keyring_from_export(
            &payload.bundle,
            &wrapping_secret,
            &wrapping_key_id,
            |_| {
                let mut nonce = [0_u8; 12];
                getrandom::getrandom(&mut nonce)
                    .map_err(|err| PackError::InvalidInput(format!("csprng failed: {err}")))?;
                Ok(nonce)
            },
        ) {
            Ok(recs) => recs,
            Err(err) => return do_error("rehydrate_failed", &err.to_string(), 400),
        };
        // Carry forward authoritative retired_key_ids from Control's signed anchor so
        // rebuilding a wiped DO from an older export bundle NEVER resurrects a retired key (H9)!
        for rec in &mut wrapped {
            if anchor.retired_key_ids.contains(&rec.key_id) {
                rec.status = ArchiveKeyStatus::RetiredReadOnly;
            }
        }

        let pre_audit = match audit_keyring_two_way_drift(
            &anchor.archive_id,
            &anchor.ed25519_verify_public_key_b64,
            &wrapping_secret,
            &wrapped,
            &anchored_refs,
            &anchor.anchored_key_id_set_digest_hex,
        ) {
            Ok(r) => r,
            Err(err) => return do_error("rehydrate_audit_failed", &err.to_string(), 400),
        };
        if !pre_audit.is_clean {
            return do_error(
                "rehydrate_incomplete_against_anchor",
                "Offline export bundle does not match the complete Control-signed key set",
                409,
            );
        }

        let now_i64 = i64::try_from(payload.now_ms.max(1))
            .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
        for rec in &wrapped {
            let created_i64 = i64::try_from(rec.created_at_ms)
                .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
            self.state.storage().sql().exec(
                "INSERT INTO wrapped_archive_keys (
                     archive_id, key_id, wrapping_key_id, wrapped_key_b64, wrap_nonce_b64,
                     status, created_at_ms, key_origin, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(archive_id, key_id) DO UPDATE SET
                     wrapping_key_id = excluded.wrapping_key_id,
                     wrapped_key_b64 = excluded.wrapped_key_b64,
                     wrap_nonce_b64 = excluded.wrap_nonce_b64,
                     status = CASE
                         WHEN wrapped_archive_keys.status = 'retired_read_only'
                         THEN 'retired_read_only'
                         ELSE excluded.status
                     END,
                     updated_at_ms = excluded.updated_at_ms",
                Some(vec![
                    SqlStorageValue::String(rec.archive_id.clone()),
                    SqlStorageValue::String(rec.key_id.clone()),
                    SqlStorageValue::String(rec.wrapping_key_id.clone()),
                    SqlStorageValue::String(rec.wrapped_key_b64.clone()),
                    SqlStorageValue::String(rec.nonce_b64.clone()),
                    SqlStorageValue::String(status_str(rec.status).to_owned()),
                    SqlStorageValue::Integer(created_i64),
                    SqlStorageValue::String(rec.key_origin.as_str().to_owned()),
                    SqlStorageValue::Integer(now_i64),
                ]),
            )?;
        }

        let final_records = self.load_archive_records(&anchor.archive_id)?;
        let post_audit = match audit_keyring_two_way_drift(
            &anchor.archive_id,
            &anchor.ed25519_verify_public_key_b64,
            &wrapping_secret,
            &final_records,
            &anchored_refs,
            &anchor.anchored_key_id_set_digest_hex,
        ) {
            Ok(r) => r,
            Err(err) => return do_error("rehydrate_post_audit_failed", &err.to_string(), 500),
        };
        if !post_audit.is_clean {
            self.set_drift_fence(
                &anchor.archive_id,
                true,
                "Post-rehydration complete DO key set failed two-way drift audit",
                payload.now_ms.max(1),
            )?;
            return do_error(
                "rehydrate_residual_drift",
                "DO still contains keys missing from or unreadable under the active wrapping secret",
                409,
            );
        }

        self.persist_anchor_state(anchor, payload.now_ms.max(1))?;
        self.set_drift_fence(
            &anchor.archive_id,
            false,
            "Control-anchored K2 rehydration verified complete DO key set",
            payload.now_ms.max(1),
        )?;
        do_json(
            &json!({
                "archive_id": anchor.archive_id,
                "anchor_epoch": anchor.anchor_epoch,
                "rehydrated_count": wrapped.len(),
                "wrapping_key_id": wrapping_key_id,
                "drift_fence_cleared": true,
            }),
            200,
        )
    }
}

fn parse_do_unwrap_grant_deadline_header(
    raw: Option<&str>,
) -> std::result::Result<Option<u64>, (&'static str, &'static str, u16)> {
    let Some(raw_val) = raw else {
        return Ok(None);
    };
    let trimmed = raw_val.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err((
            "invalid_grant_expiry",
            "Malformed x-carrack-grant-expires-at-ms header",
            400,
        ));
    }
    let parsed = trimmed.parse::<u64>().ok().filter(|&v| v > 0).ok_or((
        "invalid_grant_expiry",
        "Malformed x-carrack-grant-expires-at-ms header",
        400,
    ))?;
    Ok(Some(parsed))
}

fn combine_do_unwrap_grant_deadlines(
    header_expires_at_ms: Option<u64>,
    body_expires_at_ms: Option<u64>,
) -> std::result::Result<Option<u64>, (&'static str, &'static str, u16)> {
    if let (Some(h), Some(b)) = (header_expires_at_ms, body_expires_at_ms)
        && h != b
    {
        return Err((
            "grant_expiry_mismatch",
            "Header and body grant_expires_at_ms values disagree",
            400,
        ));
    }
    Ok(header_expires_at_ms.or(body_expires_at_ms))
}

fn validate_do_unwrap_grant_deadline(
    do_now_ms: u64,
    grant_expires_at_ms: Option<u64>,
    require_deadline: bool,
) -> std::result::Result<(), (&'static str, &'static str, u16)> {
    let Some(expires_at_ms) = grant_expires_at_ms else {
        if require_deadline {
            return Err((
                "missing_grant_expiry",
                "CryptoKeyringDO unwrap requires x-carrack-grant-expires-at-ms header",
                400,
            ));
        }
        return Ok(());
    };
    if do_now_ms >= expires_at_ms {
        return Err((
            "attempt_grant_expired",
            "Control grant expired before CryptoKeyringDO key unwrap",
            409,
        ));
    }
    Ok(())
}

/// Verified operation derived strictly from the Control-signed attempt grant inside
/// `CryptoKeyringDO::handle_unwrap` (`R12-H4`, `R13-H1`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum VerifiedDoUnwrapOperation {
    /// Verified `CryptoSealEncrypt` grant authorizing a seal-write unwrap at `cutover_epoch`.
    SealWrite { cutover_epoch: u64 },
    ShadowSealWrite {
        cutover_epoch: u64,
        attempt_id: String,
        reservation_id: String,
        grant_sha256_hex: String,
        issuer_pubkey_hex: String,
    },
    /// Verified `CryptoDecryptStream` grant authorizing a read-only restore decrypt unwrap.
    DecryptRead,
}

/// R13-M2: Reject retired archive keys inside `CryptoKeyringDO` for seal writes before
/// advancing `min_cutover_epoch` or unwrapping key material.
const fn check_seal_unwrap_key_status(
    status: ArchiveKeyStatus,
) -> std::result::Result<(), (&'static str, &'static str, u16)> {
    match status {
        ArchiveKeyStatus::Active => Ok(()),
        ArchiveKeyStatus::RetiredReadOnly => Err((
            "archive_key_retired",
            "Retired archive key cannot be unwrapped for new seal-encrypt writes",
            409,
        )),
    }
}

/// R12-H4 + R13-H1: Verifies the Control-signed unwrap grant (`CryptoSealEncrypt` or
/// `CryptoDecryptStream`) inside `CryptoKeyringDO::handle_unwrap` BEFORE checking/advancing
/// `min_cutover_epoch` or unwrapping `master`.
///
/// - When `require_tracked_grant_v2 == true`, EVERY unwrap (BOTH seal writes AND decrypt reads)
///   MUST carry a valid Control-signed grant; `CryptoSealEncrypt` grants must additionally carry
///   explicit `require_grant_digest_in_receipt == Some(true)`.
/// - Whenever the header is present (in BOTH permissive and strict modes), verifies the Control
///   P-256 signature, live DO clock expiry, exact `(archive_id, key_id, expires_at_ms)` binding,
///   and derives the permitted operation (`SealWrite` vs `DecryptRead`) strictly from the verified
///   grant payload (rejecting any caller mismatch on `for_seal_write` or `cutover_epoch`).
#[expect(
    clippy::too_many_lines,
    reason = "verifies Control P-256 signature, strict tracked-grant fence, live DO clock expiry, and exact operation/scope bindings for both seal writes and decrypt reads in one fail-closed path"
)]
fn validate_do_unwrap_grant(
    grant_hex_header: Option<&str>,
    control_pubkey_hex: Option<&str>,
    payload: &DoKeyLookupRequest,
    effective_grant_expires_at_ms: Option<u64>,
    do_now_ms: u64,
    require_tracked_grant_v2: bool,
) -> std::result::Result<Option<VerifiedDoUnwrapOperation>, (&'static str, String, u16)> {
    let Some(raw_hex) = grant_hex_header.map(str::trim).filter(|s| !s.is_empty()) else {
        if require_tracked_grant_v2 {
            return Err((
                "legacy_untracked_grant_rejected",
                "Strict CryptoKeyringDO unwrap requires Control-signed attempt grant header"
                    .to_owned(),
                403,
            ));
        }
        return Ok(None);
    };
    let raw_bytes = hex::decode(raw_hex).map_err(|_| {
        (
            "invalid_seal_grant_header",
            "Malformed hex in x-carrack-signed-seal-grant-hex header".to_owned(),
            400,
        )
    })?;
    let grant: SignedAttemptGrant = serde_json::from_slice(&raw_bytes).map_err(|_| {
        (
            "invalid_seal_grant_header",
            "Malformed SignedAttemptGrant JSON in x-carrack-signed-seal-grant-hex header"
                .to_owned(),
            400,
        )
    })?;
    let Some(control_pk) = control_pubkey_hex.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((
            "grant_verifier_pubkey_unavailable",
            format!("{ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX} is not configured on CryptoKeyringDO"),
            503,
        ));
    };
    verify_attempt_grant(&grant, control_pk, do_now_ms)
        .map_err(|msg| ("invalid_attempt_grant", msg.to_owned(), 403))?;
    if do_now_ms >= grant.expires_at_ms {
        return Err((
            "attempt_grant_expired",
            "Control unwrap grant expired before CryptoKeyringDO key unwrap".to_owned(),
            409,
        ));
    }
    if effective_grant_expires_at_ms.is_some_and(|exp| exp != grant.expires_at_ms)
        || (require_tracked_grant_v2 && effective_grant_expires_at_ms != Some(grant.expires_at_ms))
    {
        return Err((
            "seal_grant_scope_mismatch",
            "Unwrap grant expiry header disagrees with Control-signed attempt grant".to_owned(),
            403,
        ));
    }
    match &grant.payload {
        AttemptGrantPayload::Shadow { grant: shadow } => {
            use carrack_cf_data_plane::attempt_grant::{
                shadow::Work, signed_attempt_grant_digest_hex,
            };
            if !matches!(
                shadow.work,
                Work::Seal { .. } | Work::RepairSeal { .. } | Work::MarkerSeal { .. }
            ) || !payload.for_seal_write
                || shadow.scope.archive_id != payload.archive_id
                || shadow.key.key_id != payload.key_id
                || payload.cutover_epoch != Some(shadow.key.cutover_epoch)
                || effective_grant_expires_at_ms != Some(grant.expires_at_ms)
            {
                return Err((
                    "shadow_unwrap_scope_mismatch",
                    "Only the exact write seal capability may unwrap this archive key".into(),
                    403,
                ));
            }
            Ok(Some(VerifiedDoUnwrapOperation::ShadowSealWrite {
                cutover_epoch: shadow.key.cutover_epoch,
                attempt_id: shadow.attempt.attempt_id.clone(),
                reservation_id: shadow.scope.reservation_id.clone(),
                grant_sha256_hex: signed_attempt_grant_digest_hex(&grant)
                    .map_err(|m| ("invalid_attempt_grant", m.to_owned(), 403))?,
                issuer_pubkey_hex: shadow.key.issuer_pubkey_hex.clone(),
            }))
        }
        AttemptGrantPayload::CryptoSealEncrypt {
            dataset_id,
            archive_id,
            key_id,
            cutover_epoch,
            expected_pack_wire_version,
            ..
        } => {
            if expected_pack_wire_version.is_some()
                && !(*expected_pack_wire_version == Some(4)
                    && dataset_id == "canary-v2-google-001"
                    && archive_id == dataset_id)
            {
                return Err((
                    "pack_wire_version_not_enabled",
                    "Explicit pack wire version outside exact canary scope".to_owned(),
                    409,
                ));
            }
            if !payload.for_seal_write {
                return Err((
                    "wrong_grant_operation",
                    "CryptoSealEncrypt grant cannot be used for a non-seal read unwrap".to_owned(),
                    403,
                ));
            }
            if let Err(msg) = check_worker_tracked_grant_fence(&grant, require_tracked_grant_v2) {
                return Err(("legacy_untracked_grant_rejected", msg.to_owned(), 403));
            }
            if archive_id != &payload.archive_id
                || key_id != &payload.key_id
                || payload.cutover_epoch != Some(*cutover_epoch)
            {
                return Err((
                    "seal_grant_scope_mismatch",
                    "Seal unwrap archive_id, key_id, or cutover_epoch disagrees with Control-signed CryptoSealEncrypt grant"
                        .to_owned(),
                    403,
                ));
            }
            Ok(Some(VerifiedDoUnwrapOperation::SealWrite {
                cutover_epoch: *cutover_epoch,
            }))
        }
        AttemptGrantPayload::CryptoDecryptStream {
            archive_id, key_id, ..
        } => {
            if payload.for_seal_write {
                return Err((
                    "wrong_grant_operation",
                    "CryptoDecryptStream grant cannot authorize a seal-encrypt write unwrap"
                        .to_owned(),
                    403,
                ));
            }
            if archive_id != &payload.archive_id || key_id != &payload.key_id {
                return Err((
                    "seal_grant_scope_mismatch",
                    "Decrypt unwrap archive_id or key_id disagrees with Control-signed CryptoDecryptStream grant"
                        .to_owned(),
                    403,
                ));
            }
            Ok(Some(VerifiedDoUnwrapOperation::DecryptRead))
        }
        AttemptGrantPayload::SinkCopyVerify { .. }
        | AttemptGrantPayload::BackupRepairCopy { .. }
        | AttemptGrantPayload::SinkScrubVerify { .. } => Err((
            "wrong_grant_operation",
            "Sink copy or repair grant cannot authorize CryptoKeyringDO key unwrap".to_owned(),
            403,
        )),
    }
}

impl worker::DurableObject for CryptoKeyringDO {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.ensure_schema()?;
        let path = req.path();
        match (req.method(), path.as_str()) {
            (Method::Post, "/do/keys/register") => self.handle_register(req).await,
            (Method::Post, "/do/keys/get") => self.handle_get(req).await,
            (Method::Post, "/do/keys/export-ticket") => self.issue_export_ticket(req).await,
            (Method::Post, "/do/keys/export") => self.redeem_export_ticket(req).await,
            (Method::Post, "/do/keys/retire") => self.handle_retire(req).await,
            (Method::Post, "/do/keys/cutover-fence") => self.handle_cutover_fence(req).await,
            (Method::Post, "/do/keys/unwrap") => self.handle_unwrap(req).await,
            (Method::Post, "/do/keys/audit-drift") => self.handle_audit_drift(req).await,
            (Method::Post, "/do/keys/rehydrate") => self.handle_rehydrate(req).await,
            _ => do_error("not_found", "Unknown CryptoKeyringDO endpoint", 404),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact pre-0122 base `CryptoKeyringDO` wire contract (`#[serde(deny_unknown_fields)]`,
    /// no `grant_expires_at_ms` field) used to prove mixed-version compatibility (`R10-H6`).
    #[derive(Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct BaseDoKeyLookupRequest {
        archive_id: String,
        key_id: String,
        now_ms: u64,
        #[serde(default)]
        for_seal_write: bool,
        #[serde(default)]
        cutover_epoch: Option<u64>,
    }

    #[test]
    fn do_unwrap_grant_deadline_enforces_header_rollout_and_strict_fence() {
        // Strict post-cutover mode (`CARRACK_REQUIRE_TRACKED_GRANT_V2=true`) fails closed when missing.
        assert_eq!(
            validate_do_unwrap_grant_deadline(1_000, None, true)
                .unwrap_err()
                .0,
            "missing_grant_expiry"
        );
        // Rollout compatibility mode (`false`) permits base Worker requests omitting expiry header.
        assert!(validate_do_unwrap_grant_deadline(1_000, None, false).is_ok());

        // Whenever a deadline IS present, expiry is ALWAYS enforced regardless of rollout flag!
        for strict in [false, true] {
            assert_eq!(
                validate_do_unwrap_grant_deadline(1_000, Some(1_000), strict)
                    .unwrap_err()
                    .0,
                "attempt_grant_expired"
            );
            assert_eq!(
                validate_do_unwrap_grant_deadline(1_500, Some(1_000), strict)
                    .unwrap_err()
                    .0,
                "attempt_grant_expired"
            );
            assert!(validate_do_unwrap_grant_deadline(999, Some(1_000), strict).is_ok());
        }

        // Header parsing rejects empty, zero, signed, or non-digit values fail-closed.
        assert_eq!(parse_do_unwrap_grant_deadline_header(None).unwrap(), None);
        assert_eq!(
            parse_do_unwrap_grant_deadline_header(Some(" 42000 ")).unwrap(),
            Some(42_000)
        );
        for bad in ["", "   ", "0", "-1", "+10", "10ms", "abc"] {
            assert_eq!(
                parse_do_unwrap_grant_deadline_header(Some(bad))
                    .unwrap_err()
                    .0,
                "invalid_grant_expiry",
                "malformed header '{bad}' must fail closed"
            );
        }
        assert_eq!(
            combine_do_unwrap_grant_deadlines(Some(100), Some(200))
                .unwrap_err()
                .0,
            "grant_expiry_mismatch"
        );
        assert_eq!(
            combine_do_unwrap_grant_deadlines(Some(100), None).unwrap(),
            Some(100)
        );
        assert_eq!(
            combine_do_unwrap_grant_deadlines(Some(100), Some(100)).unwrap(),
            Some(100)
        );
    }

    #[test]
    fn mixed_version_worker_and_keyring_do_json_payloads_stay_compatible() {
        // Direction 1 (New Worker -> Base DO): new Worker sets `grant_expires_at_ms: None`
        // (passing deadline in HTTP header `x-carrack-grant-expires-at-ms`) on get, retire,
        // AND unwrap -> serialized JSON MUST NOT contain `grant_expires_at_ms` and MUST
        // deserialize cleanly into Base DO's `#[serde(deny_unknown_fields)]` struct!
        let new_worker_unwrap = DoKeyLookupRequest {
            archive_id: "arch/2026".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            now_ms: 1_000,
            for_seal_write: true,
            cutover_epoch: Some(2),
            grant_expires_at_ms: None,
        };
        let wire_json = serde_json::to_string(&new_worker_unwrap).expect("serialize new worker");
        assert!(
            !wire_json.contains("grant_expires_at_ms"),
            "R10-H6: None grant_expires_at_ms must be omitted from JSON wire body: {wire_json}"
        );
        let decoded_by_base: BaseDoKeyLookupRequest = serde_json::from_str(&wire_json)
            .expect("R10-H6: Base CryptoKeyringDO must accept upgraded Worker JSON body");
        assert_eq!(decoded_by_base.archive_id, "arch/2026");
        assert_eq!(decoded_by_base.cutover_epoch, Some(2));

        // Direction 2 (Base Worker -> New DO): base Worker JSON without `grant_expires_at_ms`
        // deserializes cleanly into upgraded `DoKeyLookupRequest` with `grant_expires_at_ms == None`!
        let base_worker_req = BaseDoKeyLookupRequest {
            archive_id: "arch/2026".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            now_ms: 1_000,
            for_seal_write: true,
            cutover_epoch: Some(1),
        };
        let base_json = serde_json::to_string(&base_worker_req).expect("serialize base worker");
        let decoded_by_new: DoKeyLookupRequest = serde_json::from_str(&base_json)
            .expect("R10-H6: Upgraded CryptoKeyringDO must accept Base Worker JSON body");
        assert_eq!(decoded_by_new.grant_expires_at_ms, None);
        assert!(
            validate_do_unwrap_grant_deadline(1_000, decoded_by_new.grant_expires_at_ms, false)
                .is_ok()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests R12-H4 CryptoKeyringDO seal grant verification across strict, permissive, missing, legacy, tampered, scope-mismatched, and tracked cases"
    )]
    fn do_seal_unwrap_grant_verifies_signature_marker_scope_and_expiry_in_strict_mode() {
        use carrack_cf_data_plane::attempt_grant::sign_attempt_grant;
        use p256::ecdsa::SigningKey;

        let sk = SigningKey::from_slice(&[0x51_u8; 32]).expect("p256 key");
        let pk_hex = hex::encode(sk.verifying_key().to_sec1_point(true).as_bytes());
        let base_req = DoKeyLookupRequest {
            archive_id: "arch/2026-\u{03b1}".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            now_ms: 5_000,
            for_seal_write: true,
            cutover_epoch: Some(3),
            grant_expires_at_ms: None,
        };
        let make_seal_payload = |tracked: Option<bool>, epoch: u64, key_id: &str| {
            AttemptGrantPayload::CryptoSealEncrypt {
                attempt_id: "att-kd-1".to_owned(),
                dataset_id: "ds-1".to_owned(),
                generation_seq: 1,
                logical_object_id: "pack-1".to_owned(),
                archive_id: base_req.archive_id.clone(),
                key_id: key_id.to_owned(),
                cutover_epoch: epoch,
                staging_bucket: "stg".to_owned(),
                staging_key: "v2/datasets/ds-1/staging/attempts/att-kd-1/p.carrpk".to_owned(),
                staging_etag: "etag-1".to_owned(),
                ciphertext_bucket: "ct".to_owned(),
                ciphertext_key: "v2/datasets/ds-1/ciphertext/attempts/att-kd-1/p.carrenc1"
                    .to_owned(),
                plan_binding_digest_hex: "a".repeat(64),
                expected_plaintext_sha256_hex: "b".repeat(64),
                expected_plaintext_bytes: 1024,
                expected_frame_manifest_digest_hex: "c".repeat(64),
                require_grant_digest_in_receipt: tracked,
                expected_pack_wire_version: None,
                frozen_ciphertext_part_bytes: None,
            }
        };
        let legacy_grant = sign_attempt_grant(
            &sk,
            make_seal_payload(None, 3, &base_req.key_id),
            1_000,
            60_000,
        )
        .unwrap();
        let legacy_hex = hex::encode(serde_json::to_vec(&legacy_grant).unwrap());
        let tracked_grant = sign_attempt_grant(
            &sk,
            make_seal_payload(Some(true), 3, &base_req.key_id),
            1_000,
            60_000,
        )
        .unwrap();
        let tracked_hex = hex::encode(serde_json::to_vec(&tracked_grant).unwrap());

        // Strict mode rejects missing header on BOTH seal writes AND decrypt reads!
        assert_eq!(
            validate_do_unwrap_grant(None, Some(&pk_hex), &base_req, Some(60_000), 5_000, true)
                .unwrap_err()
                .0,
            "legacy_untracked_grant_rejected"
        );
        let mut read_req = base_req.clone();
        read_req.for_seal_write = false;
        read_req.cutover_epoch = None;
        assert_eq!(
            validate_do_unwrap_grant(None, Some(&pk_hex), &read_req, Some(60_000), 5_000, true)
                .unwrap_err()
                .0,
            "legacy_untracked_grant_rejected",
            "R13-H1: strict DO must reject for_seal_write=false without a signed decrypt grant"
        );
        // R13-H1: Seal grant cannot be used on for_seal_write=false, and decrypt grant cannot be
        // used on for_seal_write=true; valid decrypt grant succeeds on for_seal_write=false!
        let decrypt_grant = sign_attempt_grant(
            &sk,
            AttemptGrantPayload::CryptoDecryptStream {
                archive_id: base_req.archive_id.clone(),
                key_id: base_req.key_id.clone(),
                ciphertext_bucket: "bkt-ct".to_owned(),
                ciphertext_key: "v2/datasets/ds-1/ciphertext/attempts/att-1/p.enc".to_owned(),
                ciphertext_etag: "0123456789abcdef0123456789abcdef".to_owned(),
                source_ciphertext_url: None,
                expected_plaintext_sha256_hex: "b".repeat(64),
                expected_plaintext_total_bytes: 1024,
                allowed_range_start: None,
                allowed_range_end: None,
            },
            1_000,
            60_000,
        )
        .unwrap();
        let decrypt_hex = hex::encode(serde_json::to_vec(&decrypt_grant).unwrap());
        assert_eq!(
            validate_do_unwrap_grant(
                Some(&tracked_hex),
                Some(&pk_hex),
                &read_req,
                Some(60_000),
                5_000,
                true
            )
            .unwrap_err()
            .0,
            "wrong_grant_operation"
        );
        assert_eq!(
            validate_do_unwrap_grant(
                Some(&decrypt_hex),
                Some(&pk_hex),
                &base_req,
                Some(60_000),
                5_000,
                true
            )
            .unwrap_err()
            .0,
            "wrong_grant_operation"
        );
        assert_eq!(
            validate_do_unwrap_grant(
                Some(&decrypt_hex),
                Some(&pk_hex),
                &read_req,
                Some(60_000),
                5_000,
                true
            )
            .unwrap(),
            Some(VerifiedDoUnwrapOperation::DecryptRead)
        );
        // R13-M2: Retired key must fail closed on seal unwrap before epoch advance or key unwrap!
        assert!(check_seal_unwrap_key_status(ArchiveKeyStatus::Active).is_ok());
        assert_eq!(
            check_seal_unwrap_key_status(ArchiveKeyStatus::RetiredReadOnly)
                .unwrap_err()
                .0,
            "archive_key_retired"
        );
        // Permissive mode allows missing header from older Worker isolates during rollout.
        assert_eq!(
            validate_do_unwrap_grant(None, Some(&pk_hex), &base_req, Some(60_000), 5_000, false)
                .unwrap(),
            None
        );
        // R12-H4: Strict mode rejects a validly Control-signed legacy untracked seal grant EVEN
        // when x-carrack-grant-expires-at-ms is valid!
        let legacy_err = validate_do_unwrap_grant(
            Some(&legacy_hex),
            Some(&pk_hex),
            &base_req,
            Some(60_000),
            5_000,
            true,
        )
        .unwrap_err();
        assert_eq!(legacy_err.0, "legacy_untracked_grant_rejected");
        assert_eq!(legacy_err.2, 403);
        // Permissive mode accepts valid legacy grant when scope matches, but rejects mismatched epoch!
        assert_eq!(
            validate_do_unwrap_grant(
                Some(&legacy_hex),
                Some(&pk_hex),
                &base_req,
                Some(60_000),
                5_000,
                false
            )
            .unwrap(),
            Some(VerifiedDoUnwrapOperation::SealWrite { cutover_epoch: 3 })
        );
        let mut wrong_epoch_req = base_req.clone();
        wrong_epoch_req.cutover_epoch = Some(4);
        assert_eq!(
            validate_do_unwrap_grant(
                Some(&tracked_hex),
                Some(&pk_hex),
                &wrong_epoch_req,
                Some(60_000),
                5_000,
                true
            )
            .unwrap_err()
            .0,
            "seal_grant_scope_mismatch"
        );
        // Mismatched expiry header vs signed grant fails closed.
        assert_eq!(
            validate_do_unwrap_grant(
                Some(&tracked_hex),
                Some(&pk_hex),
                &base_req,
                Some(60_001),
                5_000,
                true
            )
            .unwrap_err()
            .0,
            "seal_grant_scope_mismatch"
        );
        // Valid tracked seal grant with matching archive (UTF-8), key_id, cutover_epoch, and expiry succeeds!
        assert_eq!(
            validate_do_unwrap_grant(
                Some(&tracked_hex),
                Some(&pk_hex),
                &base_req,
                Some(60_000),
                5_000,
                true
            )
            .unwrap(),
            Some(VerifiedDoUnwrapOperation::SealWrite { cutover_epoch: 3 })
        );
    }
}
