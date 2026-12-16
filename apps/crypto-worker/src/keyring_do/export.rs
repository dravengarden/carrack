//! One-use, transport-encrypted offline recovery exports from the isolated keyring.

use carrack_backup_pack::{
    ArchiveMasterKey, ExportedArchiveKey, KEYRING_EXPORT_SCHEMA, KeyringExportBundle,
    KeyringWrappingSecret, WrappedArchiveKeyRecord, encrypt_carrenc1_bytes,
    key_id_set_digest_from_parts, validate_ed25519_verify_public_key,
};
use carrack_cf_data_plane::auth::{
    constant_time_eq, decode_aes256_key_base64, valid_archive_id, valid_hex_sha256,
};
use carrack_cf_data_plane::crypto_keyring_attestation::ENV_KEYRING_EXPORT_TRANSPORT_KEY;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::{Env, Headers, Request, Response, Result, SqlStorageValue as SqlValue};

use zeroize::Zeroizing;

use super::{CryptoKeyringDO, ENV_CRYPTO_WRAP_SECRET, do_error, load_wrapping_secret};

const SCOPE_BINDING: &str = "CARRACK_CRYPTO_KEYRING_EXPORT_SCOPE";
const MAX_SCOPE_BYTES: usize = 8 * 1024;
const MAX_KEYS: i64 = 256;
const TICKET_TTL_MS: i64 = 120_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportConfiguration {
    archive_id: String,
    ed25519_verify_public_key_b64: String,
}

struct ExportScope {
    config: ExportConfiguration,
    digest: String,
}

impl ExportScope {
    fn load(env: &Env, archive_id: &str) -> Option<Self> {
        let raw = env.var(SCOPE_BINDING).ok()?.to_string();
        Self::parse(&raw, archive_id)
    }

    fn parse(raw: &str, archive_id: &str) -> Option<Self> {
        if raw.len() > MAX_SCOPE_BYTES {
            return None;
        }
        let config: ExportConfiguration = serde_json::from_str(raw).ok()?;
        if config.archive_id != archive_id
            || !valid_archive_id(archive_id)
            || validate_ed25519_verify_public_key(&config.ed25519_verify_public_key_b64).is_err()
        {
            return None;
        }
        Some(Self {
            config,
            digest: hex::encode(Sha256::digest(raw.as_bytes())),
        })
    }
}

pub(crate) fn export_enabled_for(env: &Env, archive_id: &str) -> bool {
    ExportScope::load(env, archive_id).is_some()
}

fn load_transport_key(env: &Env) -> Option<ArchiveMasterKey> {
    let transport = Zeroizing::new(
        env.secret(ENV_KEYRING_EXPORT_TRANSPORT_KEY)
            .ok()?
            .to_string(),
    );
    let archive_wrapper = Zeroizing::new(env.secret(ENV_CRYPTO_WRAP_SECRET).ok()?.to_string());
    distinct_transport_key(&transport, &archive_wrapper)
}

fn distinct_transport_key(transport: &str, archive_wrapper: &str) -> Option<ArchiveMasterKey> {
    let transport = Zeroizing::new(decode_aes256_key_base64(transport).ok()?);
    let archive_wrapper = Zeroizing::new(decode_aes256_key_base64(archive_wrapper.trim()).ok()?);
    if constant_time_eq(transport.as_slice(), archive_wrapper.as_slice()) {
        return None;
    }
    Some(ArchiveMasterKey::from_bytes(*transport))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IssueExportTicket {
    pub archive_id: String,
    pub expected_key_id_set_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RedeemExportTicket {
    pub archive_id: String,
    pub ticket: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DoRedeemExportTicket {
    pub archive_id: String,
    pub ticket_sha256: String,
}

#[derive(Deserialize)]
struct TicketRow {
    key_id_set_digest: String,
}

fn clock_ms() -> Result<i64> {
    i64::try_from(worker::Date::now().as_millis())
        .map_err(|_| worker::Error::RustError("export clock overflow".to_owned()))
}

fn confidential_headers(content_type: &str) -> Result<Headers> {
    let headers = Headers::new();
    headers.set("cache-control", "no-store")?;
    headers.set("content-type", content_type)?;
    headers.set("x-content-type-options", "nosniff")?;
    Ok(headers)
}

impl CryptoKeyringDO {
    fn ensure_export_ledger(&self) -> Result<()> {
        self.state.storage().sql().exec(
            "CREATE TABLE IF NOT EXISTS archive_keyring_exports (
                 ticket_sha256 TEXT PRIMARY KEY NOT NULL,
                 archive_id TEXT NOT NULL,
                 scope_sha256 TEXT NOT NULL,
                 key_id_set_digest TEXT NOT NULL,
                 issued_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 exported_at_ms INTEGER,
                 export_bundle_sha256 TEXT,
                 CHECK ((exported_at_ms IS NULL) = (export_bundle_sha256 IS NULL))
             ) WITHOUT ROWID",
            None,
        )?;
        self.state.storage().sql().exec(
            "CREATE INDEX IF NOT EXISTS archive_keyring_exports_pending
                 ON archive_keyring_exports (expires_at_ms)
              WHERE exported_at_ms IS NULL",
            None,
        )?;
        Ok(())
    }

    fn find_export_ticket(
        &self,
        input: &DoRedeemExportTicket,
        scope: &ExportScope,
        now: i64,
    ) -> Result<Option<TicketRow>> {
        self.state
            .storage()
            .sql()
            .exec(
                "SELECT key_id_set_digest FROM archive_keyring_exports
                  WHERE ticket_sha256 = ?1 AND archive_id = ?2 AND scope_sha256 = ?3
                    AND issued_at_ms <= ?4 AND expires_at_ms > ?4 AND exported_at_ms IS NULL",
                Some(vec![
                    SqlValue::String(input.ticket_sha256.clone()),
                    SqlValue::String(input.archive_id.clone()),
                    SqlValue::String(scope.digest.clone()),
                    SqlValue::Integer(now),
                ]),
            )?
            .next::<TicketRow>()
            .next()
            .transpose()
    }

    fn bounded_export_records(
        &self,
        archive_id: &str,
    ) -> Result<Option<Vec<WrappedArchiveKeyRecord>>> {
        // Bound the scan before allocating any historical key material.
        let storage = self.state.storage();
        let sql = storage.sql();
        let extra = sql.exec(
            "SELECT key_id FROM wrapped_archive_keys
              WHERE archive_id = ?1 ORDER BY key_id LIMIT 1 OFFSET ?2",
            Some(vec![
                SqlValue::String(archive_id.to_owned()),
                SqlValue::Integer(MAX_KEYS),
            ]),
        )?;
        if extra.raw().next().transpose()?.is_some() {
            return Ok(None);
        }
        self.load_archive_records(archive_id).map(Some)
    }

    pub(super) async fn issue_export_ticket(&self, mut request: Request) -> Result<Response> {
        let Ok(input) = request.json::<IssueExportTicket>().await else {
            return do_error(
                "invalid_export_ticket_request",
                "Invalid export ticket request",
                400,
            );
        };
        let Some(scope) = ExportScope::load(&self.env, &input.archive_id) else {
            return do_error(
                "export_unavailable",
                "No export scope for this archive",
                404,
            );
        };
        if !valid_hex_sha256(&input.expected_key_id_set_digest) {
            return do_error(
                "invalid_key_id_set_digest",
                "Expected a SHA-256 digest",
                400,
            );
        }
        self.ensure_export_ledger()?;

        let mut ticket = [0_u8; 32];
        if getrandom::getrandom(&mut ticket).is_err() {
            return do_error(
                "csprng_unavailable",
                "Unable to generate an export ticket",
                503,
            );
        }
        let ticket = hex::encode(ticket);
        let ticket_sha256 = hex::encode(Sha256::digest(ticket.as_bytes()));
        let now = clock_ms()?;
        let expiry = now + TICKET_TTL_MS;
        let storage = self.state.storage();
        let sql = storage.sql();
        // Only abandoned, expired tickets are disposable. Successful export
        // digests are preserved for exact custody receipt matching.
        sql.exec(
            "DELETE FROM archive_keyring_exports
              WHERE exported_at_ms IS NULL AND expires_at_ms <= ?1",
            Some(vec![SqlValue::Integer(now)]),
        )?;
        let inserted = sql.exec(
            "INSERT INTO archive_keyring_exports (
                 ticket_sha256, archive_id, scope_sha256, key_id_set_digest,
                 issued_at_ms, expires_at_ms
             )
             SELECT ?1, ?2, ?3, ?4, ?5, ?6
              WHERE NOT EXISTS (
                     SELECT 1 FROM archive_keyring_exports
                      WHERE exported_at_ms IS NULL AND expires_at_ms > ?5
                )
             RETURNING 1",
            Some(vec![
                SqlValue::String(ticket_sha256),
                SqlValue::String(input.archive_id),
                SqlValue::String(scope.digest),
                SqlValue::String(input.expected_key_id_set_digest),
                SqlValue::Integer(now),
                SqlValue::Integer(expiry),
            ]),
        )?;
        if inserted.raw().next().transpose()?.is_none() {
            return do_error(
                "export_ticket_unavailable",
                "Export ticket or ledger limit reached",
                409,
            );
        }
        let response = Response::from_json(&json!({"ticket": ticket, "expires_at_ms": expiry}))?;
        Ok(response
            .with_status(201)
            .with_headers(confidential_headers("application/json")?))
    }

    pub(super) async fn redeem_export_ticket(&self, mut request: Request) -> Result<Response> {
        let Ok(input) = request.json::<DoRedeemExportTicket>().await else {
            return do_error("invalid_export_request", "Invalid export request", 400);
        };
        let Some(scope) = ExportScope::load(&self.env, &input.archive_id) else {
            return do_error(
                "export_unavailable",
                "No export scope for this archive",
                404,
            );
        };
        if !valid_hex_sha256(&input.ticket_sha256) {
            return do_error("invalid_export_request", "Invalid export request", 400);
        }
        self.ensure_export_ledger()?;

        let now = clock_ms()?;
        let Some(ticket) = self.find_export_ticket(&input, &scope, now)? else {
            return do_error("invalid_export_ticket", "Export ticket is unavailable", 403);
        };
        let Some(records) = self.bounded_export_records(&input.archive_id)? else {
            return do_error(
                "keyring_export_too_large",
                "Keyring exceeds the export limit",
                409,
            );
        };
        let ids = records
            .iter()
            .map(|record| record.key_id.as_str())
            .collect::<Vec<_>>();
        let observed = key_id_set_digest_from_parts(
            &input.archive_id,
            &scope.config.ed25519_verify_public_key_b64,
            &ids,
        );
        if observed.as_deref().ok() != Some(ticket.key_id_set_digest.as_str()) {
            return do_error(
                "export_key_set_mismatch",
                "Live keyring differs from export ticket",
                409,
            );
        }
        let Ok((wrapping_secret, wrapping_key_id)) = load_wrapping_secret(&self.env) else {
            return do_error(
                "wrapping_secret_unavailable",
                "Archive wrapping configuration is unavailable",
                503,
            );
        };
        let Some(transport_key) = load_transport_key(&self.env) else {
            return do_error(
                "export_transport_unavailable",
                "Dedicated export transport key is unavailable",
                503,
            );
        };
        let Some((ciphertext, export_sha256)) = encrypt_export(
            &scope,
            &records,
            &wrapping_secret,
            &wrapping_key_id,
            &transport_key,
            u64::try_from(now)
                .map_err(|_| worker::Error::RustError("invalid export clock".to_owned()))?,
        ) else {
            return do_error(
                "keyring_export_failed",
                "Could not authenticate and encrypt the complete keyring",
                409,
            );
        };

        let headers = confidential_headers("application/octet-stream")?;
        headers.set("x-carrack-export-bundle-sha256", &export_sha256)?;
        headers.set("x-carrack-key-id-set-digest", &ticket.key_id_set_digest)?;
        let response = Response::from_bytes(ciphertext)?.with_headers(headers);
        let storage = self.state.storage();
        let sql = storage.sql();
        let consumed = sql.exec(
            "UPDATE archive_keyring_exports
                SET exported_at_ms = ?4, export_bundle_sha256 = ?5
              WHERE ticket_sha256 = ?1 AND archive_id = ?2 AND scope_sha256 = ?3
                AND issued_at_ms <= ?4 AND expires_at_ms > ?4 AND exported_at_ms IS NULL
              RETURNING 1",
            Some(vec![
                SqlValue::String(input.ticket_sha256),
                SqlValue::String(input.archive_id),
                SqlValue::String(scope.digest),
                SqlValue::Integer(clock_ms()?),
                SqlValue::String(export_sha256),
            ]),
        )?;
        if consumed.raw().next().transpose()?.is_none() {
            return do_error("invalid_export_ticket", "Export ticket is unavailable", 403);
        }
        Ok(response)
    }
}

fn encrypt_export(
    scope: &ExportScope,
    records: &[WrappedArchiveKeyRecord],
    wrapping_secret: &KeyringWrappingSecret,
    wrapping_key_id: &str,
    transport_key: &ArchiveMasterKey,
    now_ms: u64,
) -> Option<(Vec<u8>, String)> {
    let mut keys = Vec::with_capacity(records.len());
    let transport_key_id = transport_key.key_id_hex();
    for record in records {
        if record.archive_id != scope.config.archive_id
            || record.wrapping_key_id != wrapping_key_id
            || record.key_id == transport_key_id
        {
            return None;
        }
        let master = wrapping_secret.unwrap_archive_key(record).ok()?;
        keys.push(ExportedArchiveKey {
            key_id: record.key_id.clone(),
            key_material_b64: master.to_base64(),
            created_at_ms: record.created_at_ms,
            status: record.status,
        });
    }
    let bundle = KeyringExportBundle {
        schema: KEYRING_EXPORT_SCHEMA.to_owned(),
        archive_id: scope.config.archive_id.clone(),
        ed25519_verify_public_key_b64: scope.config.ed25519_verify_public_key_b64.clone(),
        exported_at_ms: now_ms,
        keys,
    };
    let (plaintext, sha256) = bundle.encode_canonical().ok()?;
    let (_, ciphertext) = encrypt_carrenc1_bytes(transport_key, &plaintext).ok()?;
    Some((ciphertext, sha256))
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_backup_pack::{ArchiveKeyStatus, WrappedKeyOrigin, decrypt_carrenc1_bytes};

    const ARCHIVE_ID: &str = "archive-export-test";
    const CHECKPOINT_VERIFY_KEY_B64: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    #[test]
    fn transport_key_must_differ_from_normalized_archive_wrapper() {
        let transport = ArchiveMasterKey::from_bytes([6; 32]).to_base64();
        let wrapper = ArchiveMasterKey::from_bytes([5; 32]).to_base64();
        assert!(distinct_transport_key(&transport, &wrapper).is_some());
        assert!(
            distinct_transport_key(&transport, &format!(" {}\n", transport.as_str())).is_none()
        );
        assert!(distinct_transport_key(&transport, "invalid").is_none());
    }

    #[test]
    fn transport_export_contains_the_complete_canonical_historical_keyring() {
        let scope_json = json!({
            "archive_id": ARCHIVE_ID,
            "ed25519_verify_public_key_b64": CHECKPOINT_VERIFY_KEY_B64,
        })
        .to_string();
        let scope = ExportScope::parse(&scope_json, ARCHIVE_ID).unwrap();
        assert!(ExportScope::parse(&scope_json, "other-archive").is_none());

        let wrapping = KeyringWrappingSecret::from_bytes([5; 32]);
        let mut records = [ArchiveKeyStatus::Active, ArchiveKeyStatus::RetiredReadOnly]
            .into_iter()
            .enumerate()
            .map(|(index, status)| {
                let value = u8::try_from(index + 1).unwrap();
                wrapping
                    .wrap_archive_key(
                        ARCHIVE_ID,
                        &ArchiveMasterKey::from_bytes([value; 32]),
                        "wrap-fixture",
                        [value; 12],
                        status,
                        1,
                        WrappedKeyOrigin::OfflineRehydrated,
                    )
                    .unwrap()
            })
            .collect::<Vec<_>>();
        records.sort_by(|left, right| left.key_id.cmp(&right.key_id));
        let transport = ArchiveMasterKey::from_bytes([6; 32]);
        let (ciphertext, digest) =
            encrypt_export(&scope, &records, &wrapping, "wrap-fixture", &transport, 2).unwrap();
        let (_, plaintext) = decrypt_carrenc1_bytes(&transport, &ciphertext).unwrap();
        let plaintext = Zeroizing::new(plaintext);
        let verified = KeyringExportBundle::parse_and_verify_for_archive(
            &plaintext,
            ARCHIVE_ID,
            CHECKPOINT_VERIFY_KEY_B64,
        )
        .unwrap();
        assert_eq!(verified.export_bundle_sha256, digest);
        assert_eq!(verified.bundle.keys.len(), records.len());
        for (key, record) in verified.bundle.keys.iter().zip(&records) {
            assert_eq!(key.key_id, record.key_id);
            assert_eq!(key.status, record.status);
        }
        assert!(
            decrypt_carrenc1_bytes(&ArchiveMasterKey::from_bytes([7; 32]), &ciphertext).is_err()
        );
        assert!(
            encrypt_export(&scope, &records, &wrapping, "different-wrap", &transport, 2).is_none()
        );
        let mut corrupted = records;
        corrupted[0].wrapped_key_b64 = corrupted[1].wrapped_key_b64.clone();
        assert!(
            encrypt_export(&scope, &corrupted, &wrapping, "wrap-fixture", &transport, 2).is_none()
        );
    }
}
