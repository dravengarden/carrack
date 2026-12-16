//! P-256 signed seal-encrypt receipts issued by `carrack-crypto-worker` and
//! verified by `carrack-control-worker` at `crypto_seal_encrypt` publication (`R3`, `E1`).
//!
//! Multipart R2 `HEAD` omits a whole-object SHA-256 checksum for objects above
//! the single-PUT threshold. Signing the verified `R3` seal + `CARRENC1` ciphertext
//! digest + exact committed `ciphertext_etag` + `plan_binding_digest_hex` lets Control
//! publish normal-sized multipart packs (64 MiB–1 GiB+) safely without streaming
//! ciphertext back through Control Worker.

use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};

use crate::auth::{
    sign_p256_message_hex, valid_archive_id, valid_hex_sha256, valid_safe_id,
    verify_p256_signature_hex,
};

const CRYPTO_SEAL_RECEIPT_DOMAIN: &[u8] = b"carrack.cf-data-plane.crypto-seal-receipt.v1\0";
const CRYPTO_SEAL_RECEIPT_DOMAIN_V2: &[u8] = b"carrack.cf-data-plane.crypto-seal-receipt.v2\0";

/// P-256 signed receipt proving `carrack-crypto-worker` sealed and encrypted the
/// exact Control-authorized frozen manifest to `ciphertext_key` and observed the
/// committed R2 incarnation `ciphertext_etag`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCryptoSealReceipt {
    /// Control write attempt ID.
    pub attempt_id: String,
    /// Archive ID owning `key_id`.
    pub archive_id: String,
    /// Canonical 16-hex archive key ID bound into the `CARRENC1` header.
    pub key_id: String,
    /// Control keyring `cutover_epoch` bound into the authorizing seal grant (`K1`).
    pub cutover_epoch: u64,
    /// Ciphertext R2 bucket name.
    pub ciphertext_bucket: String,
    /// Attempt-unique ciphertext R2 object key.
    pub ciphertext_key: String,
    /// Exact committed R2 `ETag` observed after create-only write completion.
    pub ciphertext_etag: String,
    /// Whole-object SHA-256 hex of the emitted `CARRENC1` ciphertext stream.
    pub cipher_sha256_hex: String,
    /// Exact emitted `CARRENC1` ciphertext byte length.
    pub encoded_bytes: u64,
    /// Verified `CARRPKV2` plaintext SHA-256 hex.
    pub plaintext_sha256_hex: String,
    /// Verified `CARRPKV2` plaintext exact byte length.
    pub plaintext_bytes: u64,
    /// Verified `CARRENC1` frame manifest commitment digest (`H4`).
    pub frame_manifest_digest_hex: String,
    /// Control-pinned plan binding digest bound into the attempt grant.
    pub plan_binding_digest_hex: String,
    /// Verified member count inside the sealed `CARRPKV2` pack.
    pub member_count: u64,
    /// Unix epoch milliseconds when sealing + ciphertext commit completed.
    pub sealed_at_ms: u64,
    /// SHA-256 digest of the exact Control-signed attempt grant authorizing this seal
    /// execution (`R8-H3`). Signed under v2 domain when present; omitted on legacy v1 receipts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_grant_digest_hex: Option<String>,
    /// Compressed SEC1 P-256 public key hex (66 lowercase hex chars) of `carrack-crypto-worker`.
    pub issuer_pubkey_hex: String,
    /// Raw 64-byte ECDSA P-256 signature hex (128 lowercase hex chars).
    pub signature_hex: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) -> Result<(), &'static str> {
    let len = u32::try_from(value.len()).map_err(|_| "seal receipt field exceeds u32 length")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Canonical length-prefixed, domain-separated bytes signed for [`SignedCryptoSealReceipt`].
///
/// # Errors
///
/// Returns a static error message if any string exceeds `u32` byte length.
pub fn canonical_crypto_seal_receipt_message(
    receipt: &SignedCryptoSealReceipt,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(560);
    out.extend_from_slice(if receipt.attempt_grant_digest_hex.is_some() {
        CRYPTO_SEAL_RECEIPT_DOMAIN_V2
    } else {
        CRYPTO_SEAL_RECEIPT_DOMAIN
    });
    push_len_prefixed(&mut out, &receipt.attempt_id)?;
    push_len_prefixed(&mut out, &receipt.archive_id)?;
    push_len_prefixed(&mut out, &receipt.key_id)?;
    out.extend_from_slice(&receipt.cutover_epoch.to_be_bytes());
    push_len_prefixed(&mut out, &receipt.ciphertext_bucket)?;
    push_len_prefixed(&mut out, &receipt.ciphertext_key)?;
    push_len_prefixed(&mut out, &receipt.ciphertext_etag)?;
    push_len_prefixed(&mut out, &receipt.cipher_sha256_hex)?;
    out.extend_from_slice(&receipt.encoded_bytes.to_be_bytes());
    push_len_prefixed(&mut out, &receipt.plaintext_sha256_hex)?;
    out.extend_from_slice(&receipt.plaintext_bytes.to_be_bytes());
    push_len_prefixed(&mut out, &receipt.frame_manifest_digest_hex)?;
    push_len_prefixed(&mut out, &receipt.plan_binding_digest_hex)?;
    out.extend_from_slice(&receipt.member_count.to_be_bytes());
    out.extend_from_slice(&receipt.sealed_at_ms.to_be_bytes());
    if let Some(grant_digest) = receipt.attempt_grant_digest_hex.as_deref() {
        push_len_prefixed(&mut out, grant_digest)?;
    }
    Ok(out)
}

/// Signs a [`SignedCryptoSealReceipt`] with `carrack-crypto-worker`'s P-256 signing key.
///
/// # Errors
///
/// Returns a static error message if required receipt fields are invalid.
pub fn sign_crypto_seal_receipt(
    signing_key: &SigningKey,
    mut receipt: SignedCryptoSealReceipt,
) -> Result<SignedCryptoSealReceipt, &'static str> {
    validate_crypto_seal_receipt_fields(&receipt)?;
    let msg = canonical_crypto_seal_receipt_message(&receipt)?;
    let (pubkey_hex, sig_hex) = sign_p256_message_hex(signing_key, &msg);
    receipt.issuer_pubkey_hex = pubkey_hex;
    receipt.signature_hex = sig_hex;
    Ok(receipt)
}

/// Verifies [`SignedCryptoSealReceipt`] against Control's pinned `carrack-crypto-worker`
/// attestation issuer public key.
///
/// # Errors
///
/// Returns a static error message if fields, issuer key, or ECDSA signature are invalid.
pub fn verify_crypto_seal_receipt(
    receipt: &SignedCryptoSealReceipt,
    pinned_crypto_pubkey_hex: &str,
) -> Result<(), &'static str> {
    validate_crypto_seal_receipt_fields(receipt)?;
    if receipt.issuer_pubkey_hex != pinned_crypto_pubkey_hex {
        return Err("crypto seal receipt issuer_pubkey_hex does not match pinned crypto issuer");
    }
    let msg = canonical_crypto_seal_receipt_message(receipt)?;
    verify_p256_signature_hex(pinned_crypto_pubkey_hex, &msg, &receipt.signature_hex)
}

fn validate_crypto_seal_receipt_fields(
    receipt: &SignedCryptoSealReceipt,
) -> Result<(), &'static str> {
    if !valid_safe_id(&receipt.attempt_id, 128)
        || !valid_archive_id(&receipt.archive_id)
        || receipt.key_id.len() != 16
        || !receipt
            .key_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || receipt.ciphertext_bucket.trim().is_empty()
        || receipt.ciphertext_key.trim().is_empty()
        || receipt.ciphertext_etag.trim().is_empty()
        || !valid_hex_sha256(&receipt.cipher_sha256_hex)
        || receipt.encoded_bytes < 80
        || !valid_hex_sha256(&receipt.plaintext_sha256_hex)
        || !valid_hex_sha256(&receipt.frame_manifest_digest_hex)
        || !valid_hex_sha256(&receipt.plan_binding_digest_hex)
        || receipt.sealed_at_ms == 0
        || receipt
            .attempt_grant_digest_hex
            .as_deref()
            .is_some_and(|d| !valid_hex_sha256(d))
    {
        return Err("crypto seal receipt contains invalid fields");
    }
    Ok(())
}

/// Verifies the existing digest-bearing V4 pack seal receipt against its
/// independent shadow capability. The signed grant digest binds the
/// reservation, revision and any reconstruction authority.
///
/// # Errors
/// Rejects non-pack capabilities, wrong issuer, geometry, scope or expiry.
pub fn verify_shadow_pack_seal_receipt(
    receipt: &SignedCryptoSealReceipt,
    signed: &crate::attempt_grant::SignedAttemptGrant,
) -> Result<(), &'static str> {
    use crate::attempt_grant::{
        AttemptGrantPayload,
        shadow::{Content, Work},
        signed_attempt_grant_digest_hex,
    };
    let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
        return Err("shadow pack receipt requires shadow grant");
    };
    let (
        Work::Seal { target, .. } | Work::RepairSeal { target, .. },
        Content::Pack {
            frame_manifest_digest_hex,
            ..
        },
    ) = (&grant.work, &grant.plan.content)
    else {
        return Err("shadow pack receipt requires pack seal");
    };
    verify_crypto_seal_receipt(receipt, &grant.key.issuer_pubkey_hex)?;
    if receipt.attempt_id != grant.attempt.attempt_id
        || receipt.archive_id != grant.scope.archive_id
        || receipt.key_id != grant.key.key_id
        || receipt.cutover_epoch != grant.key.cutover_epoch
        || receipt.ciphertext_bucket != target.bucket
        || receipt.ciphertext_key != target.key
        || receipt.encoded_bytes != grant.plan.ciphertext_bytes
        || receipt.plaintext_bytes != grant.plan.plaintext_bytes
        || receipt.plaintext_sha256_hex != grant.plan.plaintext_sha256_hex
        || receipt.frame_manifest_digest_hex != *frame_manifest_digest_hex
        || receipt.plan_binding_digest_hex != grant.plan.plan_binding_digest_hex
        || receipt.attempt_grant_digest_hex.as_deref()
            != Some(&signed_attempt_grant_digest_hex(signed)?)
        || !(signed.issued_at_ms..signed.expires_at_ms).contains(&receipt.sealed_at_ms)
    {
        return Err("shadow pack seal receipt scope mismatch");
    }
    Ok(())
}

/// Metadata-only CARRENC1 seal evidence. No pack member or frame-manifest
/// fields exist in this domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMetadataMarkerSealReceipt {
    /// Exact signed marker seal capability digest.
    pub grant_sha256_hex: String,
    /// Exact create-only ciphertext incarnation.
    pub ciphertext_etag: String,
    /// Whole ciphertext SHA-256.
    pub cipher_sha256_hex: String,
    /// Complete CARRENC1 encoded length.
    pub encoded_bytes: u64,
    /// Timestamp of successful create-only completion.
    pub sealed_at_ms: u64,
    /// Attested Crypto issuer.
    pub issuer_pubkey_hex: String,
    /// Signature over the distinct marker-seal receipt domain.
    pub signature_hex: String,
}

impl SignedMetadataMarkerSealReceipt {
    fn message(&self) -> Result<Vec<u8>, &'static str> {
        if !valid_hex_sha256(&self.grant_sha256_hex)
            || !valid_hex_sha256(&self.cipher_sha256_hex)
            || self.ciphertext_etag.is_empty()
            || self.ciphertext_etag.len() > 256
            || !self
                .ciphertext_etag
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"')
            || self.encoded_bytes == 0
            || self.sealed_at_ms == 0
        {
            return Err("invalid metadata seal receipt");
        }
        let mut message = b"carrack.cf-data-plane.shadow-marker-seal-receipt.v1\0".to_vec();
        push_len_prefixed(&mut message, &self.grant_sha256_hex)?;
        push_len_prefixed(&mut message, &self.ciphertext_etag)?;
        push_len_prefixed(&mut message, &self.cipher_sha256_hex)?;
        message.extend_from_slice(&self.encoded_bytes.to_be_bytes());
        message.extend_from_slice(&self.sealed_at_ms.to_be_bytes());
        Ok(message)
    }

    /// Sign only metadata-marker ciphertext completion evidence.
    ///
    /// # Errors
    /// Rejects malformed receipt fields.
    pub fn sign(mut self, key: &SigningKey) -> Result<Self, &'static str> {
        (self.issuer_pubkey_hex, self.signature_hex) = sign_p256_message_hex(key, &self.message()?);
        Ok(self)
    }

    /// Verify against the exact previously authenticated marker capability.
    ///
    /// # Errors
    /// Rejects pack grants, wrong scope, deadline or signature.
    pub fn verify(
        &self,
        signed: &crate::attempt_grant::SignedAttemptGrant,
    ) -> Result<(), &'static str> {
        use crate::attempt_grant::{
            AttemptGrantPayload, shadow::Work, signed_attempt_grant_digest_hex,
        };
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Err("marker receipt requires shadow grant");
        };
        if !matches!(grant.work, Work::MarkerSeal { .. })
            || self.grant_sha256_hex != signed_attempt_grant_digest_hex(signed)?
            || self.encoded_bytes != grant.plan.ciphertext_bytes
            || self.issuer_pubkey_hex != grant.key.issuer_pubkey_hex
            || !(signed.issued_at_ms..signed.expires_at_ms).contains(&self.sealed_at_ms)
        {
            return Err("metadata seal receipt scope mismatch");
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

    #[test]
    fn crypto_seal_receipt_signs_and_rejects_tampering() {
        let sk = SigningKey::from_slice(&[0x33_u8; 32]).expect("sk");
        let signed = sign_crypto_seal_receipt(
            &sk,
            SignedCryptoSealReceipt {
                attempt_id: "att-1".to_owned(),
                archive_id: "archive/2026".to_owned(),
                key_id: "0123456789abcdef".to_owned(),
                cutover_epoch: 2,
                ciphertext_bucket: "bkt".to_owned(),
                ciphertext_key: "v2/datasets/hl/packs/attempts/att-1/up-1.carrenc1".to_owned(),
                ciphertext_etag: "etag-123".to_owned(),
                cipher_sha256_hex: "aa".repeat(32),
                encoded_bytes: 1024,
                plaintext_sha256_hex: "bb".repeat(32),
                plaintext_bytes: 944,
                frame_manifest_digest_hex: "cc".repeat(32),
                plan_binding_digest_hex: "dd".repeat(32),
                member_count: 2,
                sealed_at_ms: 1_700_000_000_000,
                attempt_grant_digest_hex: Some("ee".repeat(32)),
                issuer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
        )
        .expect("sign");
        let pk = signed.issuer_pubkey_hex.clone();
        verify_crypto_seal_receipt(&signed, &pk).expect("verify");

        let mut tampered_digest = signed.clone();
        tampered_digest.attempt_grant_digest_hex = Some("ff".repeat(32));
        assert!(verify_crypto_seal_receipt(&tampered_digest, &pk).is_err());

        let mut stripped_digest = signed.clone();
        stripped_digest.attempt_grant_digest_hex = None;
        assert!(verify_crypto_seal_receipt(&stripped_digest, &pk).is_err());

        let mut tampered = signed;
        tampered.ciphertext_etag = "etag-999".to_owned();
        assert!(verify_crypto_seal_receipt(&tampered, &pk).is_err());
    }
}
