//! Separate read-only Google revision verification evidence. A scrub receipt
//! cannot be substituted for a copy/repair publication receipt: its signed
//! domain and the exact digest of the Control scrub grant are distinct.

use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};

use crate::attempt_grant::{
    AttemptGrantPayload, SignedAttemptGrant, SinkScrubMode, signed_attempt_grant_digest_hex,
};
use crate::auth::{
    sign_p256_message_hex, valid_hex_sha256, valid_safe_id, verify_p256_signature_hex,
};

const SCRUB_RECEIPT_DOMAIN: &[u8] = b"carrack.cf-data-plane.sink-scrub-receipt.v1\0";

/// Closed set of outcomes from verification of the exact authorized revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkScrubOutcome {
    /// All required checks of the pinned revision succeeded.
    Ok,
    /// The pinned provider file or revision is absent.
    Missing,
    /// The observed metadata or bytes disagree with the pinned revision.
    Mismatch,
    /// Verification could not establish any of the preceding outcomes.
    Inconclusive,
}

impl SinkScrubOutcome {
    /// Exact canonical signed outcome name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Mismatch => "mismatch",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Byte-Mover P-256 attestation to a single Control-authorized scrub result.
/// All provider, account, revision, size, and digest fields are bound by the
/// exact signed grant digest; no provider response body or token is included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSinkScrubReceipt {
    /// Unique scrub execution ID also present in the signed grant.
    pub scrub_id: String,
    /// SHA-256 of the entire signed `SinkScrubVerify` grant envelope.
    pub attempt_grant_digest_hex: String,
    /// Verification method actually executed (must match the grant).
    pub mode: SinkScrubMode,
    /// Verification result for that exact grant and provider revision.
    pub outcome: SinkScrubOutcome,
    /// Time the verifier finished checking the pinned revision.
    pub verified_at_ms: u64,
    /// Compressed SEC1 P-256 public key of the pinned Byte-Mover verifier.
    pub issuer_pubkey_hex: String,
    /// Raw 64-byte P-256 signature over the canonical message (hex).
    pub signature_hex: String,
}

fn push_text(out: &mut Vec<u8>, text: &str) -> Result<(), &'static str> {
    let len = u32::try_from(text.len()).map_err(|_| "scrub receipt field exceeds u32 length")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Canonical length-prefixed, domain-separated scrub receipt message.
///
/// # Errors
/// Returns an error for invalid IDs, digests, or timestamps.
pub fn canonical_sink_scrub_receipt_message(
    receipt: &SignedSinkScrubReceipt,
) -> Result<Vec<u8>, &'static str> {
    if !valid_safe_id(&receipt.scrub_id, 128)
        || !valid_hex_sha256(&receipt.attempt_grant_digest_hex)
        || receipt.verified_at_ms == 0
    {
        return Err("invalid sink scrub receipt fields");
    }
    let mut message = Vec::with_capacity(256);
    message.extend_from_slice(SCRUB_RECEIPT_DOMAIN);
    push_text(&mut message, &receipt.scrub_id)?;
    push_text(&mut message, &receipt.attempt_grant_digest_hex)?;
    push_text(&mut message, receipt.mode.as_str())?;
    push_text(&mut message, receipt.outcome.as_str())?;
    message.extend_from_slice(&receipt.verified_at_ms.to_be_bytes());
    Ok(message)
}

/// Sign a scrub receipt with the existing dedicated Byte-Mover verifier key.
///
/// # Errors
/// Returns an error for invalid canonical receipt fields.
pub fn sign_sink_scrub_receipt(
    signing_key: &SigningKey,
    mut receipt: SignedSinkScrubReceipt,
) -> Result<SignedSinkScrubReceipt, &'static str> {
    let message = canonical_sink_scrub_receipt_message(&receipt)?;
    (receipt.issuer_pubkey_hex, receipt.signature_hex) =
        sign_p256_message_hex(signing_key, &message);
    Ok(receipt)
}

/// Verify a receipt against the pinned verifier and the exact previously
/// authenticated Control grant. The caller must independently reconcile that
/// grant with the current Control scrub execution and sink state.
///
/// # Errors
/// Returns an error for an unrelated grant, invalid verification timestamp,
/// issuer mismatch, malformed receipt, or invalid signature.
pub fn verify_sink_scrub_receipt(
    receipt: &SignedSinkScrubReceipt,
    pinned_verifier_pubkey_hex: &str,
    grant: &SignedAttemptGrant,
) -> Result<(), &'static str> {
    let AttemptGrantPayload::SinkScrubVerify { scrub_id, mode, .. } = &grant.payload else {
        return Err("receipt requires a sink_scrub_verify grant");
    };
    if receipt.scrub_id != *scrub_id
        || receipt.mode != *mode
        || receipt.attempt_grant_digest_hex != signed_attempt_grant_digest_hex(grant)?
        || !(grant.issued_at_ms..=grant.expires_at_ms).contains(&receipt.verified_at_ms)
        || receipt.issuer_pubkey_hex != pinned_verifier_pubkey_hex
    {
        return Err("scrub receipt does not match the pinned grant or verifier");
    }
    verify_p256_signature_hex(
        pinned_verifier_pubkey_hex,
        &canonical_sink_scrub_receipt_message(receipt)?,
        &receipt.signature_hex,
    )
}

/// Independent read-only shadow verification domain. Its purpose is signed,
/// so even a successful full scrub is not precommit verification evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowVerificationPurpose {
    /// Periodic committed-object integrity check.
    Scrub,
    /// Reserved-ordinal precommit verification with a source retention pin.
    Precommit,
}

/// Signed result of an exact read-only shadow capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedShadowVerificationReceipt {
    /// Exact verification execution identity.
    pub verification_id: String,
    /// Exact tracked grant digest.
    pub grant_sha256_hex: String,
    /// Independent verification purpose.
    pub purpose: ShadowVerificationPurpose,
    /// Executed read-only method.
    pub mode: SinkScrubMode,
    /// Result for the exact pinned provider revision.
    pub outcome: SinkScrubOutcome,
    /// Completion timestamp.
    pub verified_at_ms: u64,
    /// Pinned Byte-Mover verifier public key.
    pub issuer_pubkey_hex: String,
    /// Signature over the shadow verification domain.
    pub signature_hex: String,
}

impl SignedShadowVerificationReceipt {
    fn message(&self) -> Result<Vec<u8>, &'static str> {
        if !valid_safe_id(&self.verification_id, 128)
            || !valid_hex_sha256(&self.grant_sha256_hex)
            || self.verified_at_ms == 0
            || (self.purpose == ShadowVerificationPurpose::Precommit
                && self.mode != SinkScrubMode::Full)
        {
            return Err("invalid shadow verification receipt");
        }
        let mut msg = b"carrack.cf-data-plane.shadow-verification-receipt.v1\0".to_vec();
        push_text(&mut msg, &self.verification_id)?;
        push_text(&mut msg, &self.grant_sha256_hex)?;
        push_text(
            &mut msg,
            match self.purpose {
                ShadowVerificationPurpose::Scrub => "scrub",
                ShadowVerificationPurpose::Precommit => "precommit",
            },
        )?;
        push_text(&mut msg, self.mode.as_str())?;
        push_text(&mut msg, self.outcome.as_str())?;
        msg.extend_from_slice(&self.verified_at_ms.to_be_bytes());
        Ok(msg)
    }
    /// Sign the exact read-only verification result.
    ///
    /// # Errors
    /// Rejects malformed receipt or non-full precommit proof.
    pub fn sign(mut self, key: &SigningKey) -> Result<Self, &'static str> {
        (self.issuer_pubkey_hex, self.signature_hex) = sign_p256_message_hex(key, &self.message()?);
        Ok(self)
    }
    /// Verify against the exact independently authenticated capability.
    ///
    /// # Errors
    /// Rejects unrelated grants, purposes, deadlines and signatures.
    pub fn verify(&self, signed: &SignedAttemptGrant) -> Result<(), &'static str> {
        use crate::attempt_grant::shadow::Work;
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Err("shadow read capability required");
        };
        let (purpose, mode) = match grant.work {
            Work::Scrub { mode, .. } => (ShadowVerificationPurpose::Scrub, mode),
            Work::Precommit { .. } => (ShadowVerificationPurpose::Precommit, SinkScrubMode::Full),
            _ => return Err("wrong shadow verification operation"),
        };
        if self.verification_id != grant.attempt.grant_id
            || self.purpose != purpose
            || self.mode != mode
            || self.issuer_pubkey_hex != grant.google.verifier_pubkey_hex
            || self.grant_sha256_hex != signed_attempt_grant_digest_hex(signed)?
            || !(signed.issued_at_ms..signed.expires_at_ms).contains(&self.verified_at_ms)
        {
            return Err("shadow verification receipt scope mismatch");
        }
        verify_p256_signature_hex(
            &self.issuer_pubkey_hex,
            &self.message()?,
            &self.signature_hex,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attempt_grant::{
        MAX_SINK_SCRUB_GRANT_TTL_MS, check_worker_tracked_grant_fence, sign_attempt_grant,
        verify_attempt_grant,
    };

    #[test]
    fn scrub_signature_binds_revision_mode_and_exact_ttl() {
        let control_key = SigningKey::from_slice(&[0x31; 32]).unwrap();
        let verifier_key = SigningKey::from_slice(&[0x32; 32]).unwrap();
        let payload = AttemptGrantPayload::SinkScrubVerify {
            scrub_id: "scrub-1".into(),
            dataset_id: "canary-v2-google-001".into(),
            generation_seq: 1,
            ordinal: "D0".into(),
            account_id: "account-1".into(),
            sink_id: "sink-1".into(),
            endpoint_generation: "endpoint-1".into(),
            grant_id: "grant-1".into(),
            grant_revision: 3,
            provider_file_id: "file-1".into(),
            head_revision_id: "revision-1".into(),
            remote_parent_id: "parent-1".into(),
            encoded_bytes: 4_096,
            cipher_sha256_hex: "a1".repeat(32),
            mode: SinkScrubMode::Full,
        };
        let grant = sign_attempt_grant(&control_key, payload.clone(), 1_000, 61_000).unwrap();
        assert!(grant.payload.uses_v2_grant_envelope());
        assert!(grant.payload.requires_grant_digest_in_receipt());
        // The separate read-only operation is not a legacy tracked write grant.
        assert!(check_worker_tracked_grant_fence(&grant, true).is_err());
        assert!(verify_attempt_grant(&grant, &grant.issuer_pubkey_hex, 2_000).is_ok());
        assert!(
            sign_attempt_grant(
                &control_key,
                payload,
                1_000,
                1_001 + MAX_SINK_SCRUB_GRANT_TTL_MS
            )
            .is_err()
        );

        let receipt = sign_sink_scrub_receipt(
            &verifier_key,
            SignedSinkScrubReceipt {
                scrub_id: "scrub-1".into(),
                attempt_grant_digest_hex: signed_attempt_grant_digest_hex(&grant).unwrap(),
                mode: SinkScrubMode::Full,
                outcome: SinkScrubOutcome::Ok,
                verified_at_ms: 2_000,
                issuer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
        )
        .unwrap();
        let verifier_pubkey = receipt.issuer_pubkey_hex.clone();
        assert!(verify_sink_scrub_receipt(&receipt, &verifier_pubkey, &grant).is_ok());
        let mut changed_result = receipt.clone();
        changed_result.outcome = SinkScrubOutcome::Mismatch;
        assert!(verify_sink_scrub_receipt(&changed_result, &verifier_pubkey, &grant).is_err());
        let mut changed_grant = grant;
        if let AttemptGrantPayload::SinkScrubVerify {
            head_revision_id, ..
        } = &mut changed_grant.payload
        {
            *head_revision_id = "revision-2".into();
        }
        assert!(
            verify_attempt_grant(&changed_grant, &changed_grant.issuer_pubkey_hex, 2_000).is_err()
        );
        assert!(verify_sink_scrub_receipt(&receipt, &verifier_pubkey, &changed_grant).is_err());
    }
}
