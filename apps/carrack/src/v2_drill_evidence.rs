//! Canonical, metadata-only evidence for two distinct recovery drills.
//! The online credential is deliberately a separate private tmpfs artifact;
//! neither a bearer nor its reusable contents enter any durable evidence.

use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use carrack_backup_pack::recovery_v2::{
    ReplicaManifestEntry, VerifiedRestoreAuthority, canonical_json_bytes, canonical_sha256,
    parse_canonical_json, sha256_bytes,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::v2_generation::{file_sha256, valid_digest};
use crate::v2_operator::{ACCOUNT, CANARY, ENDPOINT, MAX_CLOCK_SKEW_MS, SINK, new_id};

pub(super) const ONLINE_CONSENT_SCHEMA: &str = "carrack-v2-restore-online-consent/v1";
pub(super) const FETCH_EVIDENCE_SCHEMA: &str = "carrack-v2-api-fetch-evidence/v1";
pub(super) const CUSTODY_EVIDENCE_SCHEMA: &str = "carrack-v2-drill-custody/v1";
pub(super) const RESTORE_EVIDENCE_SCHEMA: &str = "carrack-v2-offline-restore-evidence/v1";
pub(super) const GOOGLE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
pub(super) const RECEIPT_VALIDITY_MS: u64 = 90 * 86_400_000;
const CONSENT_MAX_MS: u64 = 3_600_000;

fn id_with_prefix(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

pub(super) fn valid_drill_id(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value
            .bytes()
            .enumerate()
            .all(|(index, b)| matches!(b,b'a'..=b'z'|b'0'..=b'9') || (index > 0 && b == b'-'))
}

/// Exact committed authority, not a caller-provided grant label or plan.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ProofBinding {
    pub(super) archive_id: String,
    pub(super) generation_seq: u64,
    pub(super) proof_id: String,
    pub(super) authority_sha256: String,
    pub(super) checkpoint_sha256: String,
    pub(super) namespace_root_sha256: String,
    pub(super) replica_root_sha256: String,
    pub(super) key_id_set_digest_hex: String,
    pub(super) commit_attestation_sha256: String,
    pub(super) committed_at_ms: u64,
    pub(super) sink_id: String,
    pub(super) account_id: String,
    pub(super) endpoint_generation: String,
}

impl ProofBinding {
    pub(super) fn from_authority(verified: &VerifiedRestoreAuthority) -> Result<Self> {
        let authority = &verified.authority;
        let proof = &authority.proof;
        ensure!(
            authority.generation.archive_id == CANARY
                && authority.generation.dataset_id == CANARY
                && authority.generation.generation_seq == 1
                && authority.sink.sink_id == SINK
                && authority.sink.account_id == ACCOUNT
                && authority.sink.endpoint_generation == ENDPOINT,
            "drill must bind the exact committed first-generation canary proof"
        );
        Ok(Self {
            archive_id: authority.generation.archive_id.clone(),
            generation_seq: authority.generation.generation_seq,
            proof_id: proof.proof_id.clone(),
            authority_sha256: verified.authority_sha256.clone(),
            checkpoint_sha256: proof.reserved_checkpoint_sha256.clone(),
            namespace_root_sha256: proof.namespace_root_sha256.clone(),
            replica_root_sha256: proof.replica_root_sha256.clone(),
            key_id_set_digest_hex: authority.generation.key_id_set_digest_hex.clone(),
            commit_attestation_sha256: authority.generation.commit_attestation_sha256.clone(),
            committed_at_ms: authority.generation.committed_at_ms,
            sink_id: proof.sink_id.clone(),
            account_id: proof.account_id.clone(),
            endpoint_generation: proof.endpoint_generation.clone(),
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct OnlineConsentEvidence {
    schema: String,
    pub(super) consent_id: String,
    pub(super) proof: ProofBinding,
    scope: String,
    access_type: String,
    pub(super) consented_at_ms: u64,
    pub(super) expires_at_ms: u64,
}

impl OnlineConsentEvidence {
    pub(super) fn new(proof: ProofBinding, issued: u64, expires_in_secs: u64) -> Result<Self> {
        ensure!(
            (1..=3600).contains(&expires_in_secs)
                && issued.saturating_add(MAX_CLOCK_SKEW_MS) >= proof.committed_at_ms,
            "online consent must follow the exact committed proof and have at most one-hour lifetime"
        );
        let issued = issued.max(proof.committed_at_ms);
        Ok(Self {
            schema: ONLINE_CONSENT_SCHEMA.to_owned(),
            consent_id: new_id("gdrive-restore-online")?,
            proof,
            scope: GOOGLE_SCOPE.to_owned(),
            access_type: "online".to_owned(),
            consented_at_ms: issued,
            expires_at_ms: issued
                .checked_add(expires_in_secs * 1000)
                .context("consent expiry overflow")?,
        })
    }

    fn validate(&self, proof: &ProofBinding) -> Result<()> {
        ensure!(
            self.schema == ONLINE_CONSENT_SCHEMA
                && id_with_prefix(&self.consent_id, "gdrive-restore-online-")
                && self.proof == *proof
                && self.scope == GOOGLE_SCOPE
                && self.access_type == "online"
                && self.consented_at_ms >= proof.committed_at_ms
                && self.expires_at_ms > self.consented_at_ms
                && self.expires_at_ms - self.consented_at_ms <= CONSENT_MAX_MS,
            "online consent is not a distinct exact proof-bound restore consent"
        );
        Ok(())
    }
}

// Keep token serialization in zeroizing memory. No Debug implementation,
// and none of these credential bytes are included in fetch/offline evidence.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OnlineRestoreCredential {
    pub(super) consent: OnlineConsentEvidence,
    #[serde(with = "secret_string")]
    access_token: Zeroizing<String>,
}

mod secret_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

impl OnlineRestoreCredential {
    pub(super) fn new(
        consent: OnlineConsentEvidence,
        access_token: Zeroizing<String>,
    ) -> Result<Self> {
        ensure!(
            !access_token.is_empty() && !access_token.chars().any(char::is_whitespace),
            "invalid online restore token"
        );
        Ok(Self {
            consent,
            access_token,
        })
    }

    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(serde_json::to_vec(self)?))
    }

    pub(super) fn parse(bytes: &[u8], proof: &ProofBinding, now: u64) -> Result<Self> {
        let value: Self = serde_json::from_slice(bytes)
            .map_err(|_| anyhow::anyhow!("invalid separate online restore credential"))?;
        ensure!(
            value.encode()?.as_slice() == bytes,
            "noncanonical online restore credential"
        );
        value.consent.validate(proof)?;
        ensure!(
            !value.access_token.is_empty()
                && !value.access_token.chars().any(char::is_whitespace)
                && value.consent.consented_at_ms <= now.saturating_add(MAX_CLOCK_SKEW_MS)
                && value.consent.expires_at_ms > now.saturating_add(MAX_CLOCK_SKEW_MS),
            "online restore consent is stale, future, or expired"
        );
        Ok(value)
    }

    pub(super) fn token(&self) -> &str {
        self.access_token.as_str()
    }
}

/// Produced only after the complete exact Google revision body was read and
/// hashed. File names are deliberately *not* the integrity authority.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct FetchedRevision {
    pub(super) ordinal: String,
    pub(super) provider_file_id: String,
    pub(super) head_revision_id: String,
    pub(super) cipher_sha256_hex: String,
    pub(super) encoded_bytes: u64,
}

impl From<&ReplicaManifestEntry> for FetchedRevision {
    fn from(entry: &ReplicaManifestEntry) -> Self {
        Self {
            ordinal: entry.ordinal.clone(),
            provider_file_id: entry.provider_file_id.clone(),
            head_revision_id: entry.head_revision_id.clone(),
            encoded_bytes: entry.encoded_bytes,
            cipher_sha256_hex: entry.cipher_sha256_hex.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ApiFetchEvidence {
    schema: String,
    pub(super) fetch_id: String,
    pub(super) drill_id: String,
    pub(super) consent: OnlineConsentEvidence,
    pub(super) started_at_ms: u64,
    pub(super) completed_at_ms: u64,
    pub(super) object_set_sha256_hex: String,
    pub(super) revisions: Vec<FetchedRevision>,
}

impl ApiFetchEvidence {
    pub(super) fn new(
        drill_id: String,
        consent: OnlineConsentEvidence,
        started: u64,
        completed: u64,
        revisions: Vec<FetchedRevision>,
        verified: &VerifiedRestoreAuthority,
    ) -> Result<Self> {
        let evidence = Self {
            schema: FETCH_EVIDENCE_SCHEMA.to_owned(),
            fetch_id: new_id("fetch")?,
            drill_id,
            consent,
            started_at_ms: started,
            completed_at_ms: completed,
            object_set_sha256_hex: canonical_sha256(&revisions)?,
            revisions,
        };
        evidence.verify(verified, &evidence.drill_id, completed)?;
        Ok(evidence)
    }

    fn verify(
        &self,
        verified: &VerifiedRestoreAuthority,
        drill_id: &str,
        offline_at: u64,
    ) -> Result<()> {
        self.consent
            .validate(&ProofBinding::from_authority(verified)?)?;
        ensure!(
            self.schema == FETCH_EVIDENCE_SCHEMA
                && id_with_prefix(&self.fetch_id, "fetch-")
                && valid_drill_id(drill_id)
                && self.drill_id == drill_id
                && self.started_at_ms >= self.consent.consented_at_ms
                && self.completed_at_ms >= self.started_at_ms
                && self.completed_at_ms <= self.consent.expires_at_ms
                && self.completed_at_ms <= offline_at.saturating_add(MAX_CLOCK_SKEW_MS)
                && self.object_set_sha256_hex == canonical_sha256(&self.revisions)?
                && self.revisions.len() == verified.replica_manifest.entries.len()
                && self
                    .revisions
                    .iter()
                    .zip(&verified.replica_manifest.entries)
                    .all(|(actual, expected)| *actual == FetchedRevision::from(expected)),
            "fetch evidence does not prove every exact committed Google revision in this distinct consent/drill"
        );
        Ok(())
    }

    pub(super) fn parse_and_verify(
        bytes: &[u8],
        expected_sha256: &str,
        verified: &VerifiedRestoreAuthority,
        drill_id: &str,
        offline_at: u64,
    ) -> Result<Self> {
        ensure!(
            valid_digest(expected_sha256) && sha256_bytes(bytes) == expected_sha256,
            "immutable fetch evidence digest mismatch"
        );
        let evidence: Self = parse_canonical_json(bytes)?;
        evidence.verify(verified, drill_id, offline_at)?;
        Ok(evidence)
    }
}

/// Exact Control fetch-evidence DTO. Both this artifact and the richer
/// local proof/consent observation are published together at fetch time.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ControlFetchEvidence {
    schema: String,
    pub(super) consent_id: String,
    authority_sha256_hex: String,
    completed_at_ms: u64,
    revisions: Vec<FetchedRevision>,
}

impl ApiFetchEvidence {
    pub(super) fn control_evidence(&self) -> ControlFetchEvidence {
        ControlFetchEvidence {
            schema: "carrack-v2-fetch-evidence/v1".to_owned(),
            consent_id: self.consent.consent_id.clone(),
            authority_sha256_hex: self.consent.proof.authority_sha256.clone(),
            completed_at_ms: self.completed_at_ms,
            revisions: self.revisions.clone(),
        }
    }

    pub(super) fn verify_control_artifact(&self, bytes: &[u8]) -> Result<ControlFetchEvidence> {
        // Control's receipt contract hashes the recursively key-sorted JSON
        // Value, not Rust declaration order. Preserve exactly those bytes
        // in the immutable fetch handoff.
        let value: serde_json::Value = parse_canonical_json(bytes)?;
        let observed: ControlFetchEvidence = serde_json::from_value(value)?;
        ensure!(
            observed == self.control_evidence(),
            "fetch authority DTO differs from the immutable proof-bound fetch observation"
        );
        Ok(observed)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Custodian {
    Falcon,
    MacbookAir,
}

impl Custodian {
    pub(super) const fn wire(self) -> &'static str {
        match self {
            Self::Falcon => "falcon",
            Self::MacbookAir => "macbook-air",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct CustodyEvidence {
    schema: String,
    pub(super) custody_id: String,
    pub(super) custodian: Custodian,
    pub(super) authority_sha256: String,
    pub(super) authority_age_sha256: String,
    pub(super) keyring_sha256: String,
    pub(super) keyring_age_sha256: String,
    pub(super) observed_at_ms: u64,
}

/// The copied escrow must match both independent custodian pins, not just
/// whichever file the receiving host was handed.
#[derive(Clone, Copy)]
pub(super) struct EscrowCopy<'a> {
    pub(super) path: &'a Path,
    pub(super) plaintext_sha256: &'a str,
    pub(super) ciphertext_sha256: &'a str,
}

impl EscrowCopy<'_> {
    fn validate(&self) -> Result<()> {
        ensure!(
            valid_digest(self.plaintext_sha256)
                && valid_digest(self.ciphertext_sha256)
                && file_sha256(self.path)? == self.ciphertext_sha256,
            "escrow copy does not match independent custodian digest"
        );
        Ok(())
    }
}

impl CustodyEvidence {
    pub(super) fn new(
        custodian: Custodian,
        authority: EscrowCopy<'_>,
        keyring: EscrowCopy<'_>,
        observed_at_ms: u64,
    ) -> Result<Self> {
        authority.validate()?;
        keyring.validate()?;
        ensure!(observed_at_ms > 0, "invalid custody observation time");
        Ok(Self {
            schema: CUSTODY_EVIDENCE_SCHEMA.to_owned(),
            custody_id: new_id("custody")?,
            custodian,
            authority_sha256: authority.plaintext_sha256.to_owned(),
            authority_age_sha256: authority.ciphertext_sha256.to_owned(),
            keyring_sha256: keyring.plaintext_sha256.to_owned(),
            keyring_age_sha256: keyring.ciphertext_sha256.to_owned(),
            observed_at_ms,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "independently pinned encrypted and plaintext inputs, custody source and time are all required"
    )]
    pub(super) fn parse_and_verify(
        bytes: &[u8],
        expected_sha256: &str,
        expected_custodian: Custodian,
        proof: &ProofBinding,
        keyring_sha256: &str,
        authority_age: &Path,
        keyring_age: &Path,
        now: u64,
    ) -> Result<Self> {
        ensure!(
            valid_digest(expected_sha256) && sha256_bytes(bytes) == expected_sha256,
            "immutable custody evidence digest mismatch"
        );
        let evidence: Self = parse_canonical_json(bytes)?;
        ensure!(
            evidence.schema == CUSTODY_EVIDENCE_SCHEMA
                && id_with_prefix(&evidence.custody_id, "custody-")
                && evidence.custodian == expected_custodian
                && evidence.authority_sha256 == proof.authority_sha256
                && evidence.keyring_sha256 == keyring_sha256
                && evidence.authority_age_sha256 == file_sha256(authority_age)?
                && evidence.keyring_age_sha256 == file_sha256(keyring_age)?
                && evidence.observed_at_ms >= proof.committed_at_ms
                && evidence.observed_at_ms <= now.saturating_add(MAX_CLOCK_SKEW_MS),
            "custody evidence does not bind the independently pinned escrow copies and committed proof"
        );
        Ok(evidence)
    }
}

pub(super) fn canonical_evidence_bytes(value: &impl Serialize) -> Result<Vec<u8>> {
    Ok(canonical_json_bytes(value)?)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use carrack_backup_pack::recovery_v2::RestoreAuthority;

    pub(crate) fn authority() -> Result<VerifiedRestoreAuthority> {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../crates/carrack-backup-pack/tests/fixtures/recovery-v2-golden.json"
        ))?;
        let bytes = STANDARD.decode(
            fixture["restore_authority"]["canonical_b64"]
                .as_str()
                .context("fixture bytes")?,
        )?;
        Ok(RestoreAuthority::parse_and_verify(
            &bytes,
            &sha256_bytes(&bytes),
        )?)
    }

    fn check_control_fetch_wire(fetch: &ApiFetchEvidence, other_consent: &str) -> Result<()> {
        let wire = fetch.control_evidence();
        let wire_value = serde_json::to_value(&wire)?;
        let wire_bytes = canonical_evidence_bytes(&wire_value)?;
        assert_eq!(fetch.verify_control_artifact(&wire_bytes)?, wire);
        assert_eq!(canonical_sha256(&wire_value)?, sha256_bytes(&wire_bytes));
        assert!(
            fetch
                .verify_control_artifact(&canonical_evidence_bytes(&wire)?)
                .is_err()
        );
        let mut false_wire = wire.clone();
        false_wire.consent_id = other_consent.to_owned();
        assert!(
            fetch
                .verify_control_artifact(&canonical_evidence_bytes(&serde_json::to_value(
                    &false_wire
                )?)?)
                .is_err()
        );
        false_wire = wire;
        false_wire.revisions[0].cipher_sha256_hex = "0".repeat(64);
        assert!(
            fetch
                .verify_control_artifact(&canonical_evidence_bytes(&serde_json::to_value(
                    &false_wire
                )?)?)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn api_fetch_requires_distinct_online_consent_exact_revisions_and_independent_pin() -> Result<()>
    {
        let authority = authority()?;
        let proof = ProofBinding::from_authority(&authority)?;
        let consent = OnlineConsentEvidence::new(proof.clone(), 10_000, 3599)?;
        let other = OnlineConsentEvidence::new(proof.clone(), 10_000, 3599)?;
        assert_ne!(consent.consent_id, other.consent_id);
        let credential = OnlineRestoreCredential::new(
            consent.clone(),
            Zeroizing::new("synthetic-online-token".to_owned()),
        )?;
        let encoded = credential.encode()?;
        assert!(OnlineRestoreCredential::parse(&encoded, &proof, 20_000).is_ok());
        assert!(OnlineRestoreCredential::parse(b"synthetic-raw-token", &proof, 20_000).is_err());
        let mut wrong_proof = proof.clone();
        wrong_proof.proof_id = "different".to_owned();
        assert!(OnlineRestoreCredential::parse(&encoded, &wrong_proof, 20_000).is_err());
        assert!(OnlineRestoreCredential::parse(&encoded, &proof, consent.expires_at_ms).is_err());
        let revisions = authority
            .replica_manifest
            .entries
            .iter()
            .map(FetchedRevision::from)
            .collect();
        let fetch = ApiFetchEvidence::new(
            "api-drill-1".to_owned(),
            consent,
            11_000,
            12_000,
            revisions,
            &authority,
        )?;
        let bytes = canonical_evidence_bytes(&fetch)?;
        let digest = sha256_bytes(&bytes);
        assert_eq!(
            ApiFetchEvidence::parse_and_verify(&bytes, &digest, &authority, "api-drill-1", 13_000)?,
            fetch
        );
        check_control_fetch_wire(&fetch, &other.consent_id)?;
        assert!(
            ApiFetchEvidence::parse_and_verify(&bytes, &digest, &authority, "api-drill-2", 13_000)
                .is_err()
        );
        assert!(
            ApiFetchEvidence::parse_and_verify(
                &bytes,
                &"0".repeat(64),
                &authority,
                "api-drill-1",
                13_000
            )
            .is_err()
        );
        let mut tampered = fetch.clone();
        tampered.revisions[0].head_revision_id = "other-revision".to_owned();
        tampered.object_set_sha256_hex = canonical_sha256(&tampered.revisions)?;
        let changed = canonical_evidence_bytes(&tampered)?;
        assert!(
            ApiFetchEvidence::parse_and_verify(
                &changed,
                &sha256_bytes(&changed),
                &authority,
                "api-drill-1",
                13_000
            )
            .is_err()
        );
        tampered = fetch.clone();
        tampered.revisions.pop();
        tampered.object_set_sha256_hex = canonical_sha256(&tampered.revisions)?;
        let changed = canonical_evidence_bytes(&tampered)?;
        assert!(
            ApiFetchEvidence::parse_and_verify(
                &changed,
                &sha256_bytes(&changed),
                &authority,
                "api-drill-1",
                13_000
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn local_and_api_custody_are_not_interchangeable_and_ciphertext_pins_fail_closed() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let authority = authority()?;
        let proof = ProofBinding::from_authority(&authority)?;
        let authority_age = root.path().join("authority.age");
        let keyring_age = root.path().join("keyring.age");
        std::fs::write(&authority_age, b"synthetic authority ciphertext")?;
        std::fs::write(&keyring_age, b"synthetic keyring ciphertext")?;
        let keyring_sha = "a".repeat(64);
        let authority_ciphertext = file_sha256(&authority_age)?;
        let keyring_ciphertext = file_sha256(&keyring_age)?;
        let authority_copy = || EscrowCopy {
            path: &authority_age,
            plaintext_sha256: &proof.authority_sha256,
            ciphertext_sha256: &authority_ciphertext,
        };
        let keyring_copy = || EscrowCopy {
            path: &keyring_age,
            plaintext_sha256: &keyring_sha,
            ciphertext_sha256: &keyring_ciphertext,
        };
        let evidence =
            CustodyEvidence::new(Custodian::Falcon, authority_copy(), keyring_copy(), 10_000)?;
        let bytes = canonical_evidence_bytes(&evidence)?;
        let pin = sha256_bytes(&bytes);
        assert!(
            CustodyEvidence::parse_and_verify(
                &bytes,
                &pin,
                Custodian::Falcon,
                &proof,
                &keyring_sha,
                &authority_age,
                &keyring_age,
                11_000
            )
            .is_ok()
        );
        assert!(
            CustodyEvidence::parse_and_verify(
                &bytes,
                &pin,
                Custodian::MacbookAir,
                &proof,
                &keyring_sha,
                &authority_age,
                &keyring_age,
                11_000
            )
            .is_err()
        );
        std::fs::write(&keyring_age, b"changed ciphertext")?;
        assert!(
            CustodyEvidence::new(
                Custodian::MacbookAir,
                authority_copy(),
                keyring_copy(),
                11_000
            )
            .is_err()
        );
        assert!(
            CustodyEvidence::parse_and_verify(
                &bytes,
                &pin,
                Custodian::Falcon,
                &proof,
                &keyring_sha,
                &authority_age,
                &keyring_age,
                11_000
            )
            .is_err()
        );
        Ok(())
    }
}

/// Wave 1 bounded batch assignment, separate from legacy Phase 1 receipts.
#[allow(
    dead_code,
    reason = "P2-07/P2-08/P2-11 wire sealed shadow batch and isolated drill inputs"
)]
pub(crate) mod shadow {
    use super::*;
    use crate::v2_discover::{CustodyBundle, RecoveryTrust, verify_drill_snapshot};
    use carrack_backup_pack::recovery_v2::{
        canonical_sha256, sha256_bytes,
        shadow::{
            AnchorPin, AnchoredChain, CustodyPin, VerifiedWindow,
            drill::{
                DRILL_SCHEMA, DRILL_VALIDITY_MS, Disposition, DrillMode, DrillRequest,
                DrillStatement, DrillTarget, GenerationEvidence, evidence_root, target_set_digest,
            },
            safe_id,
        },
    };

    /// Exact Control-confirmed incident that was still open at the frozen
    /// snapshot. An unavailable target alone cannot construct an exclusion.
    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ConfirmedLoss {
        pub(crate) reservation_id: String,
        pub(crate) proof_id: String,
        pub(crate) incident_id: String,
        pub(crate) confirmed_at_ms: u64,
        pub(crate) resolved_at_ms: Option<u64>,
        pub(crate) evidence_sha256_hex: String,
    }

    /// Independently pinned finite P2-07 batch selection. Control checks
    /// these exact incident/target bindings again on receipt acceptance.
    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct BatchSnapshot {
        pub(crate) enrollment_id: String,
        pub(crate) batch_id: String,
        pub(crate) anchor: AnchorPin,
        pub(crate) captured_at_ms: u64,
        pub(crate) sealed_at_ms: u64,
        pub(crate) targets: Vec<DrillTarget>,
        pub(crate) target_set_sha256_hex: String,
        /// In canonical reservation order, at most one exact open incident
        /// per affected proof (Control selects it, not a failed restore).
        pub(crate) exclusions: Vec<ConfirmedLoss>,
        pub(crate) api_custody_domain: String,
        pub(crate) local_custody_domain: String,
    }

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Assignment {
        pub(crate) schema: String,
        pub(crate) batch: BatchSnapshot,
        pub(crate) mode: DrillMode,
        pub(crate) receipt_id: String,
    }

    impl BatchSnapshot {
        fn domain(&self, mode: DrillMode) -> &str {
            match mode {
                DrillMode::ApiCleanRestore => &self.api_custody_domain,
                DrillMode::LocalDirRestore => &self.local_custody_domain,
            }
        }

        fn validate(&self, chain: &AnchoredChain) -> Result<()> {
            let anchor = chain.anchor();
            ensure!(
                safe_id(&self.batch_id, 128)
                    && chain.metadata().scope().enrollment_id == self.enrollment_id
                    && self.anchor.revision == anchor.anchor.anchor_revision
                    && self.anchor.sha256_hex == anchor.digest()?
                    && self.captured_at_ms >= anchor.anchor.issued_at_ms
                    && self.sealed_at_ms >= self.captured_at_ms
                    && target_set_digest(&self.targets)? == self.target_set_sha256_hex
                    && self.api_custody_domain != self.local_custody_domain
                    && chain.custody_pin(&self.api_custody_domain).is_some()
                    && chain.custody_pin(&self.local_custody_domain).is_some(),
                "shadow drill batch scope, anchor, target set or distinct custody mismatch"
            );
            let metadata = chain.metadata();
            let windows = metadata.windows();
            for t in &self.targets {
                let window = windows
                    .iter()
                    .find(|w| target_matches(t, w))
                    .context("shadow drill target not in exact anchored chain")?;
                let seq = window
                    .retained()
                    .signed
                    .marker
                    .authority
                    .reservation
                    .generation_seq;
                ensure!(
                    metadata.superseding_window(seq).is_none() || self.loss(window).is_some(),
                    "superseded shadow drill target requires exact incident exclusion"
                );
            }
            ensure!(
                self.exclusions.len() <= windows.len()
                    && self
                        .exclusions
                        .windows(2)
                        .all(|p| p[0].reservation_id < p[1].reservation_id),
                "shadow incident exclusions must be bounded, ordered and unique"
            );
            let mut incidents = std::collections::BTreeSet::new();
            for loss in &self.exclusions {
                ensure!(
                    safe_id(&loss.incident_id, 128)
                        && incidents.insert(&loss.incident_id)
                        && crate::v2_generation::valid_digest(&loss.evidence_sha256_hex)
                        && loss.confirmed_at_ms > 0
                        && loss.confirmed_at_ms <= self.captured_at_ms
                        && loss.resolved_at_ms.is_none_or(|t| t > self.captured_at_ms)
                        && windows.iter().any(|w| {
                            let a = &w.retained().signed.marker.authority;
                            a.reservation.reservation_id == loss.reservation_id
                                && a.proof_id == loss.proof_id
                                && a.committed_at_ms <= loss.confirmed_at_ms
                                && metadata
                                    .superseding_window(a.reservation.generation_seq)
                                    .is_none_or(|successor| {
                                        let marker = &successor.retained().signed.marker;
                                        marker.repair.as_ref().is_some_and(|link| {
                                            link.link.incident_id == loss.incident_id
                                                && loss.confirmed_at_ms
                                                    <= marker.authority.committed_at_ms
                                        })
                                    })
                        }),
                    "confirmed loss does not bind exact open incident at drill snapshot"
                );
            }
            Ok(())
        }

        fn is_target(&self, w: &VerifiedWindow) -> bool {
            self.targets.iter().any(|t| target_matches(t, w))
        }

        fn loss(&self, w: &VerifiedWindow) -> Option<&ConfirmedLoss> {
            let a = &w.retained().signed.marker.authority;
            self.exclusions.iter().find(|l| {
                l.reservation_id == a.reservation.reservation_id && l.proof_id == a.proof_id
            })
        }

        fn allowed_disposition(&self, g: &GenerationEvidence, w: &VerifiedWindow) -> bool {
            if let Some(loss) = self.loss(w) {
                return g.disposition == Disposition::ExcludedConfirmedLoss
                    && g.incident_id.as_deref() == Some(&loss.incident_id);
            }
            g.incident_id.is_none()
                && if self.is_target(w) {
                    matches!(g.disposition, Disposition::Qualified | Disposition::Failed)
                } else {
                    g.disposition == Disposition::MetadataOnly
                }
        }
    }

    fn target_matches(t: &DrillTarget, w: &VerifiedWindow) -> bool {
        let a = &w.retained().signed.marker.authority;
        t.reservation_id == a.reservation.reservation_id && t.proof_id == a.proof_id
    }

    /// Verified batch capability, not a latest-head discovery result.
    pub(crate) struct VerifiedAssignment {
        assignment: Assignment,
        chain: AnchoredChain,
        digest: String,
    }

    impl VerifiedAssignment {
        pub(crate) fn verify(
            assignment: Assignment,
            expected_sha256: &str,
            trust: &RecoveryTrust,
            custody: CustodyBundle,
        ) -> Result<Self> {
            let digest = canonical_sha256(&assignment)?;
            ensure!(
                assignment.schema == "carrack-v2-shadow-drill-assignment/v1"
                    && digest == expected_sha256
                    && safe_id(&assignment.receipt_id, 128),
                "invalid independently assigned shadow drill"
            );
            let chain = verify_drill_snapshot(trust, custody, &assignment.batch.anchor)?;
            assignment.batch.validate(&chain)?;
            Ok(Self {
                assignment,
                chain,
                digest,
            })
        }

        pub(crate) fn mode(&self) -> DrillMode {
            self.assignment.mode
        }
        pub(crate) fn digest(&self) -> &str {
            &self.digest
        }
        pub(crate) fn batch(&self) -> &BatchSnapshot {
            &self.assignment.batch
        }
        pub(crate) fn chain(&self) -> &AnchoredChain {
            &self.chain
        }
        pub(crate) fn pin(&self) -> &CustodyPin {
            self.chain
                .custody_pin(self.batch().domain(self.mode()))
                .expect("verified assigned domain")
        }

        pub(crate) fn loss(&self, w: &VerifiedWindow) -> Option<&ConfirmedLoss> {
            self.batch().loss(w)
        }
        pub(crate) fn is_target(&self, w: &VerifiedWindow) -> bool {
            self.batch().is_target(w)
        }
        pub(crate) fn payload_targets(&self) -> impl Iterator<Item = &VerifiedWindow> {
            self.chain
                .metadata()
                .windows()
                .iter()
                .filter(|w| self.is_target(w) && self.loss(w).is_none())
        }

        /// Seal the exact whole-chain evidence root only after every
        /// target payload and every metadata-only/excluded member has
        /// a disposition. The independent custody signer binds it all.
        pub(crate) fn sign_result(
            &self,
            generations: Vec<GenerationEvidence>,
            reason: String,
            signer: &carrack_backup_pack::recovery_v2::CheckpointSigningKey,
            completed: u64,
        ) -> Result<DrillRequest> {
            ensure!(
                completed >= self.batch().sealed_at_ms,
                "shadow drill completed before sealed snapshot"
            );
            self.verify_rows(&generations)?;
            let expires = completed
                .checked_add(DRILL_VALIDITY_MS)
                .context("shadow drill expiry overflow")?;
            let statement = DrillStatement {
                schema: DRILL_SCHEMA.into(),
                receipt_id: self.assignment.receipt_id.clone(),
                enrollment_id: self.batch().enrollment_id.clone(),
                batch_id: self.batch().batch_id.clone(),
                anchor_revision: self.batch().anchor.revision,
                anchor_sha256_hex: self.batch().anchor.sha256_hex.clone(),
                target_set_sha256_hex: self.batch().target_set_sha256_hex.clone(),
                chain_metadata_sha256_hex: self.chain.metadata().digest().into(),
                mode: self.mode(),
                custody_domain: self.pin().domain.clone(),
                custody_signer: self.pin().signer.clone(),
                chain_generation_count: generations.len() as u64,
                generation_evidence_root_sha256_hex: evidence_root(&generations)?,
                verified_at_ms: completed,
                expires_at_ms: expires,
            };
            Ok(DrillRequest::sign(
                statement,
                generations,
                reason,
                self.pin(),
                signer,
            )?)
        }

        fn verify_rows(&self, rows: &[GenerationEvidence]) -> Result<()> {
            let windows = self.chain.metadata().windows();
            ensure!(
                rows.len() == windows.len(),
                "partial shadow drill chain evidence"
            );
            for (g, w) in rows.iter().zip(windows) {
                let a = &w.retained().signed.marker.authority;
                ensure!(
                    g.reservation_id == a.reservation.reservation_id
                        && g.generation_seq == a.reservation.generation_seq
                        && g.proof_id == a.proof_id
                        && g.authority_digest_hex == w.authority_digest_hex()
                        && g.checkpoint_sha256_hex == a.reserved_checkpoint_sha256
                        && g.replica_root_sha256_hex == a.replica_root_sha256_hex
                        && g.namespace_root_sha256_hex == a.namespace_root_sha256
                        && self.batch().allowed_disposition(g, w),
                    "shadow drill row does not bind exact anchored proof/disposition"
                );
            }
            Ok(())
        }

        fn verify_result(&self, r: &DrillRequest, now: u64) -> Result<()> {
            r.verify(self.pin(), now)?;
            let s = &r.statement;
            ensure!(
                s.receipt_id == self.assignment.receipt_id
                    && s.enrollment_id == self.batch().enrollment_id
                    && s.batch_id == self.batch().batch_id
                    && s.anchor_revision == self.batch().anchor.revision
                    && s.anchor_sha256_hex == self.batch().anchor.sha256_hex
                    && s.target_set_sha256_hex == self.batch().target_set_sha256_hex
                    && s.chain_metadata_sha256_hex == self.chain.metadata().digest()
                    && s.mode == self.mode()
                    && s.verified_at_ms >= self.batch().sealed_at_ms,
                "shadow drill result differs from independently frozen assignment"
            );
            self.verify_rows(&r.generations)
        }
    }

    /// Local proof comparison uses the same receipt boundaries as Control.
    /// Return only exact targets that passed BOTH independent modes; failed,
    /// metadata-only and confirmed-loss exclusions never qualify.
    pub(crate) fn qualified_targets(
        api: (&VerifiedAssignment, &DrillRequest),
        local: (&VerifiedAssignment, &DrillRequest),
        now: u64,
    ) -> Result<Vec<DrillTarget>> {
        let (a, ar) = api;
        let (b, br) = local;
        ensure!(
            a.batch() == b.batch()
                && a.mode() == DrillMode::ApiCleanRestore
                && b.mode() == DrillMode::LocalDirRestore
                && a.pin().domain != b.pin().domain
                && a.pin().signer != b.pin().signer
                && a.chain.metadata().digest() == b.chain.metadata().digest(),
            "qualification requires exact batch and both distinct offline domains"
        );
        a.verify_result(ar, now)?;
        b.verify_result(br, now)?;
        Ok(a.batch()
            .targets
            .iter()
            .filter(|t| {
                [ar, br].iter().all(|r| {
                    r.generations.iter().any(|g| {
                        g.reservation_id == t.reservation_id
                            && g.proof_id == t.proof_id
                            && g.disposition == Disposition::Qualified
                    })
                })
            })
            .cloned()
            .collect())
    }

    /// Separate short-lived read credential received through isolated
    /// `LoadCredential`; no refresh token or Control bearer.
    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReadCredential {
        schema: String,
        consent_id: String,
        assignment_sha256_hex: String,
        scope_sha256_hex: String,
        scope: String,
        consented_at_ms: u64,
        expires_at_ms: u64,
        #[serde(with = "secret_string")]
        access_token: Zeroizing<String>,
    }
    impl ReadCredential {
        pub(crate) fn parse(bytes: &[u8], a: &VerifiedAssignment, now: u64) -> Result<Self> {
            let c: Self = serde_json::from_slice(bytes)
                .map_err(|_| anyhow::anyhow!("invalid separate shadow online credential"))?;
            ensure!(
                Zeroizing::new(serde_json::to_vec(&c)?).as_slice() == bytes
                    && c.schema == "carrack-v2-shadow-drill-consent/v1"
                    && a.mode() == DrillMode::ApiCleanRestore
                    && safe_id(&c.consent_id, 128)
                    && c.assignment_sha256_hex == a.digest()
                    && c.scope_sha256_hex == a.chain.metadata().scope().digest()?
                    && c.scope == GOOGLE_SCOPE
                    && !c.access_token.is_empty()
                    && !c.access_token.chars().any(char::is_whitespace)
                    && c.consented_at_ms >= a.batch().sealed_at_ms
                    && c.consented_at_ms <= now
                    && now < c.expires_at_ms
                    && c.expires_at_ms - c.consented_at_ms <= 3_600_000,
                "shadow online consent binding or lifetime mismatch"
            );
            Ok(c)
        }
        pub(crate) fn token(&self) -> &str {
            &self.access_token
        }
        pub(crate) fn consent_id(&self) -> &str {
            &self.consent_id
        }
        pub(crate) fn expires_at_ms(&self) -> u64 {
            self.expires_at_ms
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
    pub(crate) enum FetchOutcome {
        Verified { revisions: Vec<FetchedRevision> },
        Failed,
    }

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct TargetFetch {
        pub(crate) reservation_id: String,
        pub(crate) proof_id: String,
        pub(crate) generation_seq: u64,
        pub(crate) outcome: FetchOutcome,
    }

    /// Complete immutable separate API unit handoff for exactly the
    /// eligible target set. It is pinned by the next finite task.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct FetchEvidence {
        pub(crate) schema: String,
        pub(crate) drill_id: String,
        pub(crate) assignment_sha256_hex: String,
        pub(crate) anchor_sha256_hex: String,
        pub(crate) custody_domain: String,
        pub(crate) consent_id: String,
        pub(crate) consent_expires_at_ms: u64,
        pub(crate) started_at_ms: u64,
        pub(crate) completed_at_ms: u64,
        pub(crate) targets: Vec<TargetFetch>,
    }

    pub(crate) struct VerifiedFetch {
        pub(crate) digest: String,
        evidence: FetchEvidence,
    }

    impl VerifiedFetch {
        pub(crate) fn parse(
            bytes: &[u8],
            expected_sha256: &str,
            a: &VerifiedAssignment,
            drill_id: &str,
            now: u64,
        ) -> Result<Self> {
            ensure!(
                sha256_bytes(bytes) == expected_sha256,
                "shadow fetch handoff digest mismatch"
            );
            let evidence: FetchEvidence =
                carrack_backup_pack::recovery_v2::parse_canonical_json(bytes)?;
            let eligible: Vec<_> = a.payload_targets().collect();
            ensure!(
                evidence.schema == "carrack-v2-shadow-api-fetch-evidence/v1"
                    && a.mode() == DrillMode::ApiCleanRestore
                    && evidence.drill_id == drill_id
                    && evidence.assignment_sha256_hex == a.digest()
                    && evidence.anchor_sha256_hex == a.batch().anchor.sha256_hex
                    && evidence.custody_domain == a.pin().domain
                    && safe_id(&evidence.consent_id, 128)
                    && evidence.started_at_ms >= a.batch().sealed_at_ms
                    && evidence.completed_at_ms >= evidence.started_at_ms
                    && evidence.completed_at_ms < evidence.consent_expires_at_ms
                    && evidence.completed_at_ms <= now
                    && eligible.len() == evidence.targets.len(),
                "shadow API clean fetch scope, time or target set mismatch"
            );
            for (w, f) in eligible.into_iter().zip(&evidence.targets) {
                let a = &w.retained().signed.marker.authority;
                ensure!(
                    f.reservation_id == a.reservation.reservation_id
                        && f.proof_id == a.proof_id
                        && f.generation_seq == a.reservation.generation_seq,
                    "API fetch handoff does not name exact committed proof"
                );
                if let FetchOutcome::Verified { revisions } = &f.outcome {
                    ensure!(
                        w.documents()
                            .manifest
                            .entries
                            .iter()
                            .map(FetchedRevision::from)
                            .eq(revisions.iter().cloned()),
                        "API fetch handoff differs from exact ordered D/R revisions"
                    );
                }
            }
            Ok(Self {
                digest: expected_sha256.into(),
                evidence,
            })
        }

        pub(crate) fn succeeded(&self, w: &VerifiedWindow) -> bool {
            let a = &w.retained().signed.marker.authority;
            self.evidence.targets.iter().any(|f| {
                f.reservation_id == a.reservation.reservation_id
                    && f.proof_id == a.proof_id
                    && matches!(f.outcome, FetchOutcome::Verified { .. })
            })
        }
    }
}
