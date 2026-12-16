//! Offline verification for canonical archive keyring exports.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, IsTerminal as _, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::recovery_v2::{
    CheckpointSigningKey, ExpectedKeys, KEYRING_PREIMPORT_SCHEMA, KeyringPreimport,
};
use carrack_backup_pack::{ArchiveMasterKey, KeyringExportBundle, decrypt_carrenc1_bytes};
use carrack_cf_data_plane::auth::valid_hex_sha256;
use carrack_cf_data_plane::crypto_keyring_attestation::ENV_KEYRING_EXPORT_TRANSPORT_KEY;
use clap::Args;
use serde::Serialize;
use zeroize::Zeroizing;

// Match the Crypto Worker's administrative request size ceiling.
const MAX_EXPORT_BYTES: usize = 2 * 1024 * 1024;
// A 256-key Crypto export fits in one authenticated frame.
const MAX_TRANSPORT_BYTES: usize = 128 * 1024;
const MAX_RECIPIENT_FILE_BYTES: usize = 8192;

#[derive(Args, Debug)]
pub(crate) struct VerifyOptions {
    /// Archive identity from the trusted recovery authority.
    #[arg(long)]
    archive_id: String,
    /// Trusted base64 Ed25519 checkpoint verifying public key.
    #[arg(long)]
    checkpoint_verifying_key_b64: String,
    /// SHA-256 of the exact canonical export from the independent custody record.
    #[arg(long)]
    expected_export_sha256: String,
    /// Digest of the complete historical key set from the same custody record.
    #[arg(long)]
    expected_key_id_set_digest: String,
}

#[derive(Args, Debug)]
pub(crate) struct EscrowOptions {
    #[command(flatten)]
    verify: VerifyOptions,
    /// Trusted age recipient list for the offline custody copies.
    #[arg(long)]
    recipients_file: PathBuf,
    /// Metadata-only exact pre-import key set. Required for the Phase 1 canary.
    #[arg(long)]
    expected_keys: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub(crate) struct InitOptions {
    /// Exact isolated Phase 1 archive identity.
    #[arg(long)]
    archive_id: String,
    /// New owner-private directory on Hawk's tmpfs.
    #[arg(long)]
    output: PathBuf,
}

pub(crate) fn init(options: &InitOptions) -> Result<()> {
    use carrack_backup_pack::{ArchiveKeyStatus, ExportedArchiveKey};
    use std::os::unix::fs::OpenOptionsExt as _;
    ensure!(
        options.archive_id == "canary-v2-google-001",
        "initial keyring ceremony is restricted to the reviewed canary"
    );
    let parent = options
        .output
        .parent()
        .context("keygen output needs a tmpfs parent")?;
    #[cfg(target_os = "linux")]
    ensure!(
        rustix::fs::statfs(parent)?.f_type == 0x0102_1994,
        "key generation requires tmpfs custody"
    );
    #[cfg(not(target_os = "linux"))]
    anyhow::bail!("key generation is restricted to Hawk Linux tmpfs");
    let pending = crate::v2_pack::stage_directory(&options.output)?;
    let mut master = Zeroizing::new([0_u8; 32]);
    let mut seed = Zeroizing::new([0_u8; 32]);
    getrandom::getrandom(master.as_mut()).map_err(|_| anyhow!("generate initial archive key"))?;
    getrandom::getrandom(seed.as_mut()).map_err(|_| anyhow!("generate checkpoint signing key"))?;
    let key = ArchiveMasterKey::from_bytes(*master);
    let signing = CheckpointSigningKey::from_bytes(&seed);
    let created_at_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?;
    let preimport = KeyringPreimport {
        schema: KEYRING_PREIMPORT_SCHEMA.to_owned(),
        archive_id: options.archive_id.clone(),
        keys: vec![ExportedArchiveKey {
            key_id: key.key_id_hex(),
            key_material_b64: key.to_base64(),
            created_at_ms,
            status: ArchiveKeyStatus::Active,
        }],
        ed25519_signing_key_b64: Zeroizing::new(STANDARD.encode(seed.as_slice())),
        ed25519_verify_public_key_b64: signing.verifying_key_b64(),
    };
    let expected = preimport.expected_keys()?;
    let private = |name: &str| -> Result<File> {
        Ok(File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(pending.path().join(name))?)
    };
    let mut export = private("preimport.json")?;
    serde_json::to_writer(&mut export, &preimport)?;
    export.sync_all()?;
    let mut signing_key = private("ed25519-signing-key")?;
    signing_key.write_all(seed.as_slice())?;
    signing_key.sync_all()?;
    let mut expected_file = private("expected-keys.json")?;
    serde_json::to_writer(&mut expected_file, &expected)?;
    expected_file.sync_all()?;
    let preimport_sha256 =
        crate::v2_generation::file_sha256(&pending.path().join("preimport.json"))?;
    crate::v2_pack::publish_directory(&pending, &options.output)?;
    println!(
        "{}",
        serde_json::json!({"archive_id": options.archive_id, "key_id": key.key_id_hex(), "created_at_ms": created_at_ms, "ed25519_verify_public_key_b64": signing.verifying_key_b64(), "preimport_sha256": preimport_sha256})
    );
    Ok(())
}

#[derive(Debug, Serialize)]
struct Verification<'a> {
    archive_id: &'a str,
    key_count: usize,
    export_bundle_sha256: String,
    key_id_set_digest: String,
}

/// Read one decrypted canonical export from stdin and emit a metadata-only result.
pub(crate) fn run(options: &VerifyOptions) -> Result<()> {
    let input = io::stdin().lock();
    ensure!(
        !input.is_terminal(),
        "supply the decrypted keyring export on stdin through a pipe or file redirection"
    );
    let verified = verify(input, options)?;
    println!("{}", serde_json::to_string(&verified)?);
    Ok(())
}

/// Convert a verified Crypto transport envelope to age without saving plaintext.
pub(crate) fn escrow(options: &EscrowOptions) -> Result<()> {
    let input = io::stdin().lock();
    ensure!(
        !input.is_terminal(),
        "supply the transport ciphertext on stdin"
    );
    ensure!(
        !io::stdout().is_terminal(),
        "redirect stdout to a private age ciphertext file"
    );
    let secret = Zeroizing::new(
        std::env::var(ENV_KEYRING_EXPORT_TRANSPORT_KEY)
            .context("dedicated keyring export transport key is required")?,
    );
    let transport_key = ArchiveMasterKey::from_base64(&secret)
        .map_err(|_| anyhow!("invalid keyring export transport key"))?;
    let mut ciphertext = Vec::new();
    input
        .take(MAX_TRANSPORT_BYTES as u64 + 1)
        .read_to_end(&mut ciphertext)?;
    ensure!(
        ciphertext.len() <= MAX_TRANSPORT_BYTES,
        "keyring transport exceeds the input limit"
    );
    let (_, plaintext) = decrypt_carrenc1_bytes(&transport_key, &ciphertext)
        .map_err(|_| anyhow!("keyring transport authentication failed"))?;
    let plaintext = Zeroizing::new(plaintext);
    verify_bundle(&plaintext, &options.verify)?;
    ensure!(
        options.verify.archive_id != "canary-v2-google-001" || options.expected_keys.is_some(),
        "canary export requires the exact pre-import expected-keys document"
    );
    if let Some(expected_path) = &options.expected_keys {
        let expected: ExpectedKeys =
            crate::v2_generation::read_canonical(expected_path, MAX_EXPORT_BYTES as u64)?;
        let actual = KeyringExportBundle::parse_and_verify(&plaintext)
            .map_err(|_| anyhow!("keyring export failed canonical verification"))?;
        expected
            .verify_bundle(&actual.bundle)
            .map_err(|_| anyhow!("keyring export metadata differs from pre-import escrow"))?;
    }

    let recipients = load_recipients(&options.recipients_file)?;
    let mut age = Command::new("age")
        .arg("--encrypt")
        .args(
            recipients
                .iter()
                .flat_map(|recipient| ["--recipient", recipient]),
        )
        .env_remove(ENV_KEYRING_EXPORT_TRANSPORT_KEY)
        .env_remove("CRYPTO_WORKER_EXPORT_TOKEN")
        .stdin(Stdio::piped())
        .spawn()
        .context("start age encryption")?;
    let written = age
        .stdin
        .take()
        .context("open age input")
        .and_then(|mut pipe| {
            pipe.write_all(&plaintext)
                .context("write verified keyring to age")
        });
    if written.is_err() {
        let _ = age.kill();
    }
    let status = age.wait().context("wait for age encryption")?;
    written?;
    ensure!(status.success(), "age encryption failed");
    Ok(())
}

pub(super) fn load_recipients(path: &Path) -> Result<BTreeSet<String>> {
    let mut contents = String::new();
    File::open(path)?
        .take(MAX_RECIPIENT_FILE_BYTES as u64 + 1)
        .read_to_string(&mut contents)?;
    ensure!(
        contents.len() <= MAX_RECIPIENT_FILE_BYTES,
        "age recipient file exceeds the input limit"
    );
    let mut recipients = BTreeSet::new();
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let first = fields.next().unwrap_or_default();
        let recipient = if first == "ssh-ed25519" {
            let public_key = fields.next().context("missing SSH Ed25519 public key")?;
            format!("{first} {public_key}")
        } else {
            ensure!(
                first.starts_with("age1")
                    && first.len() == 62
                    && first
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                    && fields.next().is_none(),
                "recipient must be a native age X25519 or SSH Ed25519 public key"
            );
            first.to_owned()
        };
        ensure!(recipients.insert(recipient), "duplicate age recipient");
    }
    ensure!(
        recipients.len() == 4,
        "exactly four approved age recipients are required"
    );
    Ok(recipients)
}

fn verify(input: impl Read, options: &VerifyOptions) -> Result<Verification<'_>> {
    let mut input_bytes = Zeroizing::new(Vec::with_capacity(MAX_EXPORT_BYTES + 1));
    input
        .take(MAX_EXPORT_BYTES as u64 + 1)
        .read_to_end(&mut input_bytes)
        .map_err(|_| anyhow!("could not read keyring export from stdin"))?;
    verify_bundle(&input_bytes, options)
}

fn verify_bundle<'a>(input_bytes: &[u8], options: &'a VerifyOptions) -> Result<Verification<'a>> {
    ensure!(
        valid_hex_sha256(&options.expected_export_sha256)
            && valid_hex_sha256(&options.expected_key_id_set_digest),
        "expected keyring export and key-set digests must be lowercase SHA-256 hex"
    );
    ensure!(
        input_bytes.len() <= MAX_EXPORT_BYTES,
        "keyring export exceeds the 2 MiB input limit"
    );

    // Parser and validation diagnostics can contain caller-supplied fields.
    let verified = KeyringExportBundle::parse_and_verify_for_archive(
        input_bytes,
        &options.archive_id,
        &options.checkpoint_verifying_key_b64,
    )
    .map_err(|_| anyhow!("keyring export failed canonical or archive verification"))?;
    ensure!(
        verified.export_bundle_sha256 == options.expected_export_sha256,
        "keyring export digest differs from the trusted custody record"
    );
    ensure!(
        verified.key_id_set_digest == options.expected_key_id_set_digest,
        "key ID set differs from the trusted custody record"
    );

    Ok(Verification {
        archive_id: &options.archive_id,
        key_count: verified.bundle.keys.len(),
        export_bundle_sha256: verified.export_bundle_sha256,
        key_id_set_digest: verified.key_id_set_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_backup_pack::{
        ArchiveKeyStatus, ArchiveMasterKey, ExportedArchiveKey, KEYRING_EXPORT_SCHEMA,
    };

    fn fixture() -> (KeyringExportBundle, VerifyOptions) {
        let checkpoint_key = STANDARD.encode(
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .expect("RFC 8032 public key"),
        );
        let key = ArchiveMasterKey::from_bytes([0x11; 32]);
        let bundle = KeyringExportBundle {
            schema: KEYRING_EXPORT_SCHEMA.to_owned(),
            archive_id: "archive-canary".to_owned(),
            exported_at_ms: 2,
            ed25519_verify_public_key_b64: checkpoint_key.clone(),
            keys: vec![ExportedArchiveKey {
                key_id: key.key_id_hex(),
                key_material_b64: key.to_base64(),
                created_at_ms: 1,
                status: ArchiveKeyStatus::Active,
            }],
        };
        let (_, digest) = bundle.encode_canonical().expect("canonical fixture");
        let options = VerifyOptions {
            archive_id: bundle.archive_id.clone(),
            checkpoint_verifying_key_b64: checkpoint_key,
            expected_export_sha256: digest,
            expected_key_id_set_digest: bundle.key_id_set_digest().expect("key set digest"),
        };
        (bundle, options)
    }

    #[test]
    fn offline_keyring_verification_emits_only_bound_metadata() {
        let (bundle, options) = fixture();
        let (bytes, _) = bundle.encode_canonical().unwrap();
        let verified = verify(bytes.as_slice(), &options).unwrap();
        assert_eq!(verified.key_count, 1);
        assert_eq!(verified.archive_id, options.archive_id);
        assert_eq!(
            verified.export_bundle_sha256,
            options.expected_export_sha256
        );
        assert_eq!(
            verified.key_id_set_digest,
            options.expected_key_id_set_digest
        );
        let output = serde_json::to_string(&verified).unwrap();
        assert!(!output.contains(bundle.keys[0].key_material_b64.as_str()));
    }

    #[test]
    fn offline_keyring_verification_rejects_each_mismatched_binding() {
        let (bundle, options) = fixture();
        let (bytes, _) = bundle.encode_canonical().unwrap();
        let mut wrong_archive = fixture().1;
        wrong_archive.archive_id = "another-archive".to_owned();
        let mut wrong_checkpoint_key = fixture().1;
        wrong_checkpoint_key.checkpoint_verifying_key_b64 = STANDARD.encode(
            hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .expect("different RFC 8032 public key"),
        );
        let mut wrong_export_digest = fixture().1;
        wrong_export_digest.expected_export_sha256 = "0".repeat(64);
        let mut wrong_key_set = options;
        wrong_key_set.expected_key_id_set_digest = "0".repeat(64);
        for incorrect in [
            wrong_archive,
            wrong_checkpoint_key,
            wrong_export_digest,
            wrong_key_set,
        ] {
            assert!(verify(bytes.as_slice(), &incorrect).is_err());
        }
    }

    #[test]
    fn offline_keyring_rejects_oversized_and_malformed_input_without_echoing_bytes() {
        let (_, options) = fixture();
        let secret_shaped_field = r#"{"sensitive_payload_in_unknown_field":true}"#;
        let error = verify(secret_shaped_field.as_bytes(), &options).unwrap_err();
        assert_eq!(
            error.to_string(),
            "keyring export failed canonical or archive verification"
        );
        let input = io::repeat(0).take(MAX_EXPORT_BYTES as u64 + 1);
        let error = verify(input, &options).unwrap_err();
        assert_eq!(
            error.to_string(),
            "keyring export exceeds the 2 MiB input limit"
        );
    }
}

/// Metadata-only shadow checks; no export, unwrap, migration, or keyring
/// mutation is available to the assigned-work runner.
#[allow(
    dead_code,
    reason = "P2-08 consumes fresh selected-work custody; P2-06 uses the pinned anchor"
)]
pub(crate) mod shadow {
    use super::{BTreeSet, Result, Serialize, anyhow, ensure};
    use carrack_backup_pack::{
        ArchiveKeyStatus,
        recovery_v2::{KeyringAnchor, canonical_sha256},
    };
    use carrack_cf_data_plane::auth::{decode_p256_verifying_key_hex, valid_safe_id};
    use serde::Deserialize;
    use std::time::Instant;

    const AUDIT_MAX_AGE_MS: u64 = 36 * 60 * 60 * 1000;

    /// Exact non-secret M1 `EscrowBinding` projection.
    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct EscrowBinding {
        pub(crate) audit_id: String,
        pub(crate) key_backup_receipt_id: String,
        pub(crate) key_id_set_digest_hex: String,
        pub(crate) key_ids_json: String,
        pub(crate) export_sha256_hex: String,
        pub(crate) issuer_pubkey_hex: String,
        pub(crate) grant_revision: u64,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct AttestedKey {
        pub(crate) key_id: String,
        pub(crate) status: ArchiveKeyStatus,
        pub(crate) created_at_ms: u64,
        pub(crate) attested_at_ms: u64,
        pub(crate) issuer_pubkey_hex: String,
    }

    /// Independently pinned enrollment, latest escrow binding and anchor.
    /// The assigned side spec (or offline custody record for recovery)
    /// supplies this independently; do not construct it from an audit.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct CustodyExpectation {
        pub(crate) enrollment_id: String,
        pub(crate) archive_id: String,
        pub(crate) activation_seq: u64,
        pub(crate) domains: [String; 2],
        pub(crate) anchor_sha256_hex: String,
        pub(crate) binding: EscrowBinding,
    }

    /// Exact accepted audit and historical-key escrow metadata. No field
    /// can carry archive master keys, wrapped keys, or access credentials.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct CustodyEvidence {
        pub(crate) enrollment_id: String,
        pub(crate) activation_seq: u64,
        pub(crate) binding: EscrowBinding,
        pub(crate) mode: String,
        pub(crate) cutover_epoch: u64,
        pub(crate) audit_status: String,
        pub(crate) observed_at_ms: u64,
        pub(crate) recorded_at_ms: u64,
        pub(crate) receipt_verified_at_ms: u64,
        pub(crate) offline_copy_count: u64,
        pub(crate) offline_failure_domains: Vec<String>,
        pub(crate) anchor: KeyringAnchor,
        pub(crate) keys: Vec<AttestedKey>,
    }

    fn offline_domain(domain: &str) -> bool {
        valid_safe_id(domain, 128)
            && domain == domain.to_ascii_lowercase()
            && !matches!(domain, "hawk" | "cloudflare")
    }

    /// A verified metadata capability, valid only inside the finite
    /// selected task. Control repeats the live checks in its transaction.
    pub(crate) struct VerifiedCustody {
        expectation: CustodyExpectation,
        anchor: KeyringAnchor,
        valid_for_ms: u64,
        checked_at: Instant,
    }

    impl CustodyEvidence {
        pub(crate) fn verify(
            &self,
            expected: &CustodyExpectation,
            server_now_ms: u64,
        ) -> Result<VerifiedCustody> {
            let b = &self.binding;
            let a = &self.anchor;
            a.validate()
                .map_err(|_| anyhow!("invalid independent shadow anchor"))?;
            let ids: Vec<String> = serde_json::from_str(&b.key_ids_json)
                .map_err(|_| anyhow!("invalid attested key ID projection"))?;
            ensure!(
                self.enrollment_id == expected.enrollment_id
                    && self.activation_seq == expected.activation_seq
                    && self.activation_seq > 0
                    && valid_safe_id(&self.enrollment_id, 128)
                    && a.archive_id == expected.archive_id
                    && a.archive_id != crate::v2_operator::CANARY
                    && b == &expected.binding
                    && valid_safe_id(&b.audit_id, 128)
                    && valid_safe_id(&b.key_backup_receipt_id, 128)
                    && b.grant_revision > 0
                    && self.mode == "crypto_attested_only"
                    && self.cutover_epoch > 0
                    && decode_p256_verifying_key_hex(&b.issuer_pubkey_hex).is_ok()
                    && self.audit_status == "clean"
                    && self.observed_at_ms > 0
                    && self.observed_at_ms <= self.recorded_at_ms
                    && self.recorded_at_ms <= server_now_ms
                    && server_now_ms - self.observed_at_ms < AUDIT_MAX_AGE_MS
                    && canonical_sha256(a)? == expected.anchor_sha256_hex
                    && b.key_id_set_digest_hex == a.key_id_set_digest
                    && b.export_sha256_hex == a.export_sha256_hex
                    && ids == a.key_ids
                    && (1..=256).contains(&ids.len())
                    && self.receipt_verified_at_ms > 0
                    && self.receipt_verified_at_ms <= self.observed_at_ms,
                "shadow keyring escrow identity, attestation or freshness mismatch"
            );
            let domains: BTreeSet<_> = self
                .offline_failure_domains
                .iter()
                .map(String::as_str)
                .collect();
            ensure!(
                expected
                    .domains
                    .iter()
                    .all(|d| offline_domain(d) && domains.contains(d.as_str()))
                    && expected.domains[0] != expected.domains[1]
                    && domains.len() == self.offline_failure_domains.len()
                    && domains.iter().all(|d| offline_domain(d))
                    && self.offline_copy_count >= 2
                    && domains.len() >= 2,
                "shadow key escrow lacks two exact independent offline custody domains"
            );
            // M1 records a clean audit only after the two-way Crypto
            // drift check passed. Its immutable latest status (not an
            // unstored raw drift report) is the authority for the runner.
            ensure!(
                self.keys.len() == ids.len()
                    && self.keys.iter().zip(&ids).all(|(key, id)| key.key_id == *id
                        && key.issuer_pubkey_hex == b.issuer_pubkey_hex
                        && key.created_at_ms > 0
                        && key.created_at_ms <= self.receipt_verified_at_ms
                        && key.created_at_ms <= key.attested_at_ms
                        && key.attested_at_ms <= self.observed_at_ms)
                    && self
                        .keys
                        .iter()
                        .any(|key| key.status == ArchiveKeyStatus::Active),
                "shadow attested historical-key set differs from accepted clean audit"
            );
            Ok(VerifiedCustody {
                expectation: expected.clone(),
                anchor: a.clone(),
                valid_for_ms: AUDIT_MAX_AGE_MS - (server_now_ms - self.observed_at_ms),
                checked_at: Instant::now(),
            })
        }
    }

    impl VerifiedCustody {
        pub(crate) fn require(
            &self,
            enrollment: &str,
            archive: &str,
            activation_seq: u64,
        ) -> Result<&KeyringAnchor> {
            ensure!(
                self.expectation.enrollment_id == enrollment
                    && self.expectation.archive_id == archive
                    && self.expectation.activation_seq == activation_seq
                    && self.checked_at.elapsed().as_millis() < u128::from(self.valid_for_ms),
                "shadow custody expired or differs from assigned scope"
            );
            Ok(&self.anchor)
        }

        pub(crate) fn binding(&self) -> &EscrowBinding {
            &self.expectation.binding
        }
    }
}

#[cfg(test)]
pub(crate) mod shadow_tests {
    use super::shadow::*;
    use super::*;
    use carrack_backup_pack::{
        ArchiveKeyStatus, key_id_set_digest_from_parts,
        recovery_v2::{KeyringAnchor, canonical_sha256},
    };

    pub(crate) const NOW: u64 = 1_800_000_000_000;

    pub(crate) fn fixture(
        archive: &str,
        enrollment: &str,
    ) -> Result<(CustodyEvidence, CustodyExpectation, CheckpointSigningKey)> {
        let signer = CheckpointSigningKey::from_bytes(&[13; 32]);
        let ids = vec!["1111111111111111".to_owned(), "2222222222222222".to_owned()];
        let key_digest = key_id_set_digest_from_parts(
            archive,
            &signer.verifying_key_b64(),
            &ids.iter().map(String::as_str).collect::<Vec<_>>(),
        )?;
        let anchor = KeyringAnchor {
            archive_id: archive.into(),
            key_ids: ids.clone(),
            key_id_set_digest: key_digest.clone(),
            ed25519_verify_public_key_b64: signer.verifying_key_b64(),
            export_sha256_hex: "d".repeat(64),
            anchor_seq: 2,
        };
        let issuer =
            "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296".to_owned();
        let binding = EscrowBinding {
            audit_id: "audit-shadow".into(),
            key_backup_receipt_id: "key-receipt".into(),
            key_id_set_digest_hex: key_digest.clone(),
            key_ids_json: serde_json::to_string(&ids)?,
            export_sha256_hex: anchor.export_sha256_hex.clone(),
            issuer_pubkey_hex: issuer.clone(),
            grant_revision: 3,
        };
        let expected = CustodyExpectation {
            archive_id: archive.into(),
            enrollment_id: enrollment.into(),
            activation_seq: 1,
            domains: ["offline-a".into(), "offline-b".into()],
            anchor_sha256_hex: canonical_sha256(&anchor)?,
            binding: binding.clone(),
        };
        let evidence = CustodyEvidence {
            enrollment_id: enrollment.into(),
            activation_seq: 1,
            binding,
            mode: "crypto_attested_only".into(),
            cutover_epoch: 1,
            audit_status: "clean".into(),
            observed_at_ms: NOW - 20,
            recorded_at_ms: NOW - 10,
            receipt_verified_at_ms: NOW - 50,
            offline_copy_count: 2,
            offline_failure_domains: expected.domains.to_vec(),
            keys: ids
                .into_iter()
                .enumerate()
                .map(|(i, key_id)| AttestedKey {
                    key_id,
                    status: if i == 0 {
                        ArchiveKeyStatus::RetiredReadOnly
                    } else {
                        ArchiveKeyStatus::Active
                    },
                    created_at_ms: NOW - 100,
                    attested_at_ms: NOW - 75,
                    issuer_pubkey_hex: issuer.clone(),
                })
                .collect(),
            anchor,
        };
        Ok((evidence, expected, signer))
    }

    #[test]
    fn shadow_custody_requires_exact_fresh_attested_historical_set() -> Result<()> {
        let (evidence, expected, _) = fixture("shadow-archive", "enrolled")?;
        let checked = evidence.verify(&expected, NOW)?;
        assert_eq!(
            checked
                .require("enrolled", "shadow-archive", 1)?
                .key_ids
                .len(),
            2
        );
        assert!(checked.require("enrolled", "other-archive", 1).is_err());
        assert!(
            evidence
                .verify(&expected, evidence.observed_at_ms + 36 * 60 * 60 * 1000)
                .is_err()
        );
        assert!(
            evidence
                .verify(&expected, evidence.observed_at_ms - 1)
                .is_err()
        );
        let mut changed = evidence.clone();
        changed.keys.remove(0);
        assert!(changed.verify(&expected, NOW).is_err());
        changed = evidence.clone();
        changed.offline_failure_domains[1] = changed.offline_failure_domains[0].clone();
        assert!(changed.verify(&expected, NOW).is_err());
        changed = evidence.clone();
        changed.keys[0].issuer_pubkey_hex = "0".repeat(66);
        assert!(changed.verify(&expected, NOW).is_err());
        changed = evidence.clone();
        changed.audit_status = "held".into();
        assert!(changed.verify(&expected, NOW).is_err());
        changed = evidence.clone();
        changed.binding.grant_revision += 1;
        assert!(changed.verify(&expected, NOW).is_err());
        let mut json = serde_json::to_value(&evidence)?;
        json["keys"][0]["key_material_b64"] = serde_json::json!("synthetic secret-shaped field");
        assert!(serde_json::from_value::<CustodyEvidence>(json).is_err());
        Ok(())
    }
}
