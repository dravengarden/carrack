//! Shared constant-time bearer auth, P-256 signing/verification, AEAD at-rest
//! secret sealing, historical archive-ID validation, and streaming SHA-1 helpers
//! for isolated Cloudflare data-plane Workers.

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

/// Constant-time byte-slice equality without short-circuiting on mismatched bytes.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Verifies that a bearer secret is at least 32 bytes and consists solely of
/// visible, header-safe ASCII bytes (`0x21..=0x7e`) with no whitespace, CR/LF,
/// or control characters so it can always be sent verbatim in an HTTP
/// `Authorization: Bearer <token>` header (`R7-H4`, `R8-M8`).
#[must_use]
pub fn valid_http_bearer_secret(secret: &str) -> bool {
    secret.len() >= 32 && secret.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Normalizes a bearer secret for collision & blocklist fingerprinting by trimming
/// leading/trailing whitespace and ASCII control characters (`R8-H1`, `R9-H3`).
///
/// For any valid HTTP bearer secret (`valid_http_bearer_secret(s) == true`), this
/// returns `s` verbatim. For a malformed provisioned secret such as
/// `"<PRIVILEGED_TOKEN>\n"`, this recovers `"<PRIVILEGED_TOKEN>"` so fingerprint-only
/// remote Worker checks and rotated previous-fingerprint lists still catch the exposure.
#[must_use]
pub fn normalize_bearer_secret_for_collision(secret: &str) -> &str {
    secret.trim_matches(|c: char| c.is_whitespace() || c.is_control())
}

/// Returns `true` when two bearer secrets match either verbatim OR after
/// trimming leading/trailing whitespace and ASCII control characters (such as a
/// trailing newline from secret provisioning) so a malformed tuner secret like
/// `<CONTROL_API_TOKEN>\n` can never bypass collision guards (`R8-H1`).
#[must_use]
pub fn bearer_secrets_collide_normalized(left: &str, right: &str) -> bool {
    if constant_time_eq(left.as_bytes(), right.as_bytes()) {
        return true;
    }
    let left_norm = normalize_bearer_secret_for_collision(left);
    let right_norm = normalize_bearer_secret_for_collision(right);
    !left_norm.is_empty()
        && !right_norm.is_empty()
        && constant_time_eq(left_norm.as_bytes(), right_norm.as_bytes())
}

/// Validates an `Authorization: Bearer <token>` header against an expected secret token.
#[must_use]
pub fn verify_bearer_header(header_value: Option<&str>, expected_token: &str) -> bool {
    if !valid_http_bearer_secret(expected_token) {
        return false;
    }
    let Some(raw) = header_value else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected_token.as_bytes())
}

/// Domain separator for normalized v2 `TUNER_API_TOKEN_SHA256_HEX` fingerprints
/// (`v2:<64-lowercase-hex>`) deployed to remote privileged Workers (`R9-H3`, `R10-H3`).
///
/// Bumping from bare `v1` 64-hex strings to explicitly tagged `v2:<64-hex>` normalized
/// fingerprints mechanically rejects any previously distributed raw-byte fingerprint
/// computed over a malformed whitespace/newline-suffixed credential!
pub const TUNER_TOKEN_FINGERPRINT_DOMAIN: &[u8] = b"carrack-tuner-token-fingerprint:v2\0";

/// Required version prefix for normalized `TUNER_API_TOKEN` fingerprints (`R10-H3`).
pub const TUNER_TOKEN_FINGERPRINT_PREFIX: &str = "v2:";

/// Validates a normalized v2 tuner token fingerprint formatted as `v2:<64-lowercase-hex>`
/// (`R10-H3`). Rejects legacy bare 64-hex strings that may have been hashed from un-normalized
/// malformed credentials.
#[must_use]
pub fn valid_tuner_token_fingerprint(value: &str) -> bool {
    value
        .strip_prefix(TUNER_TOKEN_FINGERPRINT_PREFIX)
        .is_some_and(valid_hex_sha256)
}

/// Computes the versioned, normalized domain-separated SHA-256 fingerprint
/// (`v2:<64-lowercase-hex>`) of a bearer token (`R9-H3`, `R10-H3`).
///
/// For any valid visible-ASCII bearer secret, the normalized form equals the verbatim
/// bytes. For a malformed secret containing trailing whitespace/control bytes (such as
/// `"<PRIVILEGED>\n"`), normalizing before hashing ensures fingerprint-only remote
/// Workers and rotated previous-fingerprint lists still reject `"<PRIVILEGED>"`.
#[must_use]
pub fn tuner_token_fingerprint_hex(secret: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let normalized = normalize_bearer_secret_for_collision(secret);
    let material = if normalized.is_empty() {
        secret.as_bytes()
    } else {
        normalized.as_bytes()
    };
    let mut hasher = Sha256::new();
    hasher.update(TUNER_TOKEN_FINGERPRINT_DOMAIN);
    hasher.update(material);
    format!(
        "{TUNER_TOKEN_FINGERPRINT_PREFIX}{}",
        hex::encode(hasher.finalize())
    )
}

/// Validates a raw candidate `TUNER_API_TOKEN` against [`valid_http_bearer_secret`]
/// BEFORE computing its versioned `v2:<64-hex>` fingerprint for distribution/preflight
/// (`R9-H3`, `R10-H3`).
///
/// # Errors
///
/// Returns `"invalid_tuner_token_syntax"` if `secret` is shorter than 32 bytes or
/// contains whitespace, CR/LF, or non-visible-ASCII control bytes.
pub fn tuner_token_fingerprint_hex_checked(
    secret: &str,
) -> std::result::Result<String, &'static str> {
    if !valid_http_bearer_secret(secret) {
        return Err("invalid_tuner_token_syntax");
    }
    Ok(tuner_token_fingerprint_hex(secret))
}

/// Computes regenerated `v2:<64-hex>` blocklist fingerprints for an existing or rotated
/// tuner credential, normalizing leading/trailing whitespace and control characters so
/// incident blocklists always catch any embedded privileged bearer (`R9-H3`, `R10-H3`).
///
/// # Errors
///
/// Returns `"empty_tuner_token"` if `secret` is empty or contains only whitespace/control
/// bytes (in which case the operator must rotate affected privileged credentials).
pub fn tuner_token_blocklist_fingerprints_hex(
    secret: &str,
) -> std::result::Result<Vec<String>, &'static str> {
    let normalized = normalize_bearer_secret_for_collision(secret);
    if normalized.is_empty() {
        return Err("empty_tuner_token");
    }
    Ok(vec![tuner_token_fingerprint_hex(normalized)])
}

/// Parses one or more comma-separated versioned `v2:<64-hex>` tuner token fingerprints
/// from an environment variable. Returns `Err(())` if any entry is empty, uses an
/// un-regenerated bare 64-hex legacy format, is otherwise malformed, or exceeds `max_entries`.
fn parse_fingerprint_list(raw: &str, max_entries: usize) -> std::result::Result<Vec<&str>, ()> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !valid_tuner_token_fingerprint(trimmed) {
            return Err(());
        }
        out.push(trimmed);
        if out.len() > max_entries {
            return Err(());
        }
    }
    if out.is_empty() {
        return Err(());
    }
    Ok(out)
}

/// Validates a candidate `TUNER_API_TOKEN_SHA256_HEX` fingerprint (`v2:<64-hex>`) during
/// rotation preflight against all local privileged Worker bearer bindings without ever
/// transmitting plaintext `TUNER_API_TOKEN` to the remote Worker (`R4-H3`, `R10-H3`).
///
/// # Errors
///
/// Returns an error code when `candidate_fp_hex` is malformed/legacy-unversioned or
/// matches any local Worker secret's normalized v2 fingerprint.
pub fn verify_candidate_tuner_fingerprint_distinct(
    candidate_fp_hex: &str,
    worker_secrets: &[&str],
) -> std::result::Result<usize, &'static str> {
    let trimmed = candidate_fp_hex.trim();
    if !valid_tuner_token_fingerprint(trimmed) {
        return Err("invalid_tuner_fingerprint");
    }
    let mut checked = 0_usize;
    for &secret in worker_secrets {
        if secret.trim().is_empty() {
            return Err("worker_secret_missing");
        }
        if !valid_http_bearer_secret(secret) {
            return Err("worker_secret_invalid");
        }
        let worker_fp = tuner_token_fingerprint_hex(secret);
        if constant_time_eq(worker_fp.as_bytes(), trimmed.as_bytes()) {
            return Err("tuner_fingerprint_collision");
        }
        checked += 1;
    }
    if checked == 0 {
        return Err("worker_secret_missing");
    }
    Ok(checked)
}

/// Exact candidate fingerprint membership and binding counts reported by remote
/// Worker rotation preflight (`/api/v1/auth/verify-tuner-fingerprint`, R6-M3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TunerFingerprintPreflightStatus {
    /// Number of valid fingerprints in `TUNER_API_TOKEN_SHA256_HEX`.
    pub active_fingerprints_configured: usize,
    /// Number of valid fingerprints in `TUNER_API_TOKEN_PREVIOUS_SHA256_HEX`.
    pub previous_fingerprints_configured: usize,
    /// Whether the candidate fingerprint is present in `TUNER_API_TOKEN_SHA256_HEX`.
    pub candidate_in_active_list: bool,
    /// Whether the candidate fingerprint is present in `TUNER_API_TOKEN_PREVIOUS_SHA256_HEX`.
    pub candidate_in_previous_list: bool,
}

impl TunerFingerprintPreflightStatus {
    /// Returns `true` iff the candidate fingerprint is actively enforced on this Worker
    /// (in either the active or previous fingerprint list).
    #[must_use]
    pub const fn candidate_enforced(&self) -> bool {
        self.candidate_in_active_list || self.candidate_in_previous_list
    }
}

/// Inspects a remote Worker's configured `TUNER_API_TOKEN_SHA256_HEX` and optional
/// `TUNER_API_TOKEN_PREVIOUS_SHA256_HEX` bindings to prove exact candidate membership
/// before Control activates a rotated `TUNER_API_TOKEN` (R6-M3).
///
/// # Errors
///
/// Returns an error code when `candidate_fp_hex` is malformed or the Worker's own
/// active/previous fingerprint bindings are missing, blank, or malformed.
pub fn inspect_configured_tuner_fingerprints_for_candidate(
    candidate_fp_hex: &str,
    tuner_token_fingerprint_hex_env: Option<&str>,
    previous_tuner_token_fingerprint_hex_env: Option<&str>,
) -> std::result::Result<TunerFingerprintPreflightStatus, &'static str> {
    let candidate = candidate_fp_hex.trim();
    if !valid_tuner_token_fingerprint(candidate) {
        return Err("invalid_tuner_fingerprint");
    }
    let Some(primary_raw) = tuner_token_fingerprint_hex_env.map(str::trim) else {
        return Err("tuner_fingerprint_config_invalid");
    };
    let Ok(primary) = parse_fingerprint_list(primary_raw, 4) else {
        return Err("tuner_fingerprint_config_invalid");
    };
    let previous = match previous_tuner_token_fingerprint_hex_env {
        None => Vec::new(),
        Some(raw) => {
            let Ok(list) = parse_fingerprint_list(raw.trim(), 4) else {
                return Err("tuner_fingerprint_config_invalid");
            };
            list
        }
    };
    let candidate_in_active_list = primary
        .iter()
        .any(|fp| constant_time_eq(fp.as_bytes(), candidate.as_bytes()));
    let candidate_in_previous_list = previous
        .iter()
        .any(|fp| constant_time_eq(fp.as_bytes(), candidate.as_bytes()));
    Ok(TunerFingerprintPreflightStatus {
        active_fingerprints_configured: primary.len(),
        previous_fingerprints_configured: previous.len(),
        candidate_in_active_list,
        candidate_in_previous_list,
    })
}

/// Counts configured fingerprints in primary and optional previous fingerprint env
/// bindings, returning `None` if primary is absent/malformed or if a present
/// previous binding is blank or malformed (R5-H1).
#[must_use]
pub fn count_configured_tuner_fingerprints(
    tuner_token_fingerprint_hex_env: Option<&str>,
    previous_tuner_token_fingerprint_hex_env: Option<&str>,
) -> Option<(usize, usize)> {
    let primary_raw = tuner_token_fingerprint_hex_env.map(str::trim)?;
    let primary = parse_fingerprint_list(primary_raw, 4).ok()?;
    let prev_count = match previous_tuner_token_fingerprint_hex_env {
        Some(prev_raw) => parse_fingerprint_list(prev_raw.trim(), 4).ok()?.len(),
        None => 0,
    };
    Some((primary.len(), prev_count))
}

/// Validates a remote privileged Worker bearer header while failing closed if:
/// 1. `TUNER_API_TOKEN_SHA256_HEX` is absent or malformed (1..=4 comma-separated 64-hex digests),
/// 2. optional `TUNER_API_TOKEN_PREVIOUS_SHA256_HEX` is present but blank or malformed (R4-H3, R5-H1),
/// 3. `expected_worker_token` equals `sibling_worker_token` (routine/admin collision, R4-M12),
/// 4. `expected_worker_token` (or `sibling_worker_token`) hashes to ANY configured active,
///    staged, or previous tuner fingerprint, or
/// 5. an optional raw `TUNER_API_TOKEN` in env collides with `expected_worker_token`.
#[must_use]
pub fn verify_isolated_worker_bearer(
    header_value: Option<&str>,
    expected_worker_token: &str,
    sibling_worker_token: Option<&str>,
    tuner_token_fingerprint_hex_env: Option<&str>,
    previous_tuner_token_fingerprint_hex_env: Option<&str>,
    raw_tuner_token_env: Option<&str>,
) -> bool {
    if !valid_http_bearer_secret(expected_worker_token) {
        return false;
    }
    let Some(primary_raw) = tuner_token_fingerprint_hex_env.map(str::trim) else {
        return false;
    };
    let Ok(mut blocked_fps) = parse_fingerprint_list(primary_raw, 4) else {
        return false;
    };
    // R5-H1: Only an absent (`None`) previous-fingerprint binding is optional; a present
    // empty or whitespace-only binding fails closed so rotation misconfiguration never opens a gap.
    if let Some(prev_raw) = previous_tuner_token_fingerprint_hex_env {
        let Ok(prev_fps) = parse_fingerprint_list(prev_raw.trim(), 4) else {
            return false;
        };
        blocked_fps.extend(prev_fps);
    }

    let worker_fp = tuner_token_fingerprint_hex(expected_worker_token);
    if blocked_fps
        .iter()
        .any(|fp| constant_time_eq(worker_fp.as_bytes(), fp.as_bytes()))
    {
        return false;
    }

    // R9-L1: Optional handling applies strictly to absent (`None`) bindings; any present
    // sibling bearer (including explicitly empty `Some("")` or whitespace/control malformed)
    // MUST satisfy `valid_http_bearer_secret` and stay distinct from both `expected_worker_token`
    // and all configured tuner fingerprints.
    if let Some(sibling) = sibling_worker_token {
        if !valid_http_bearer_secret(sibling) {
            return false;
        }
        if bearer_secrets_collide_normalized(expected_worker_token, sibling) {
            return false;
        }
        let sibling_fp = tuner_token_fingerprint_hex(sibling);
        if blocked_fps
            .iter()
            .any(|fp| constant_time_eq(sibling_fp.as_bytes(), fp.as_bytes()))
        {
            return false;
        }
    }

    // R9-L1: Any present raw `TUNER_API_TOKEN` binding on a remote Worker (including
    // `Some("")` or a malformed non-colliding token) MUST also satisfy `valid_http_bearer_secret`
    // and never collide with either routine or admin secrets.
    if let Some(raw_tuner) = raw_tuner_token_env {
        if !valid_http_bearer_secret(raw_tuner) {
            return false;
        }
        if bearer_secrets_collide_normalized(expected_worker_token, raw_tuner) {
            return false;
        }
        if let Some(sibling) = sibling_worker_token
            && bearer_secrets_collide_normalized(sibling, raw_tuner)
        {
            return false;
        }
    }
    verify_bearer_header(header_value, expected_worker_token)
}

/// Validates a 64-char lowercase hex SHA-256 digest string.
#[must_use]
pub fn valid_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a 66-char lowercase hex compressed SEC1 P-256 public key.
#[must_use]
pub fn valid_compressed_p256_pubkey_hex(value: &str) -> bool {
    value.len() == 66
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a 128-char lowercase hex raw P-256 ECDSA signature.
#[must_use]
pub fn valid_raw_p256_sig_hex(value: &str) -> bool {
    value.len() == 128
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a safe non-empty ASCII identifier token (`[A-Za-z0-9._:-]`).
#[must_use]
pub fn valid_safe_id(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Validates a canonical `archive_id` matching Migration 0111 / 0116 rules:
/// 1..=128 UTF-8 bytes, trimmed non-empty, no NUL (`0x00`), and no ASCII
/// control bytes (`0x01..=0x1f`, `0x7f`). Slash-bearing and non-ASCII
/// historical archive IDs are explicitly preserved.
#[must_use]
pub fn valid_archive_id(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 128 && !value.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

/// Decodes a 64-char hex raw 32-byte P-256 signing key.
///
/// # Errors
///
/// Returns a static error message if the hex string is not a valid 32-byte P-256 scalar.
pub fn decode_p256_signing_key_hex(encoded_hex: &str) -> Result<SigningKey, &'static str> {
    let trimmed = encoded_hex.trim();
    if trimmed.len() != 64 {
        return Err("P-256 signing key must be 64 hex chars");
    }
    let bytes = hex::decode(trimmed).map_err(|_| "P-256 signing key hex decode failed")?;
    SigningKey::from_slice(&bytes).map_err(|_| "P-256 signing key bytes are invalid")
}

/// Decodes a 66-char lowercase hex compressed SEC1 P-256 verifying key.
///
/// # Errors
///
/// Returns a static error message if the hex string is not a valid compressed SEC1 P-256 key.
pub fn decode_p256_verifying_key_hex(pubkey_hex: &str) -> Result<VerifyingKey, &'static str> {
    if !valid_compressed_p256_pubkey_hex(pubkey_hex) {
        return Err("P-256 verifying key must be 66 lowercase hex chars");
    }
    let bytes = hex::decode(pubkey_hex).map_err(|_| "P-256 verifying key hex decode failed")?;
    VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| "P-256 verifying key bytes are invalid")
}

/// Signs `message` with P-256 ECDSA and returns `(issuer_pubkey_hex, signature_hex)`.
#[must_use]
pub fn sign_p256_message_hex(signing_key: &SigningKey, message: &[u8]) -> (String, String) {
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_sec1_point(true).as_bytes());
    let sig: Signature = signing_key.sign(message);
    (pubkey_hex, hex::encode(sig.to_bytes()))
}

/// Verifies a raw 64-byte P-256 ECDSA signature (128 lowercase hex chars) against a
/// compressed SEC1 P-256 verifying key (66 lowercase hex chars).
///
/// # Errors
///
/// Returns a static error message if key decoding, signature decoding, or ECDSA verification fails.
pub fn verify_p256_signature_hex(
    pubkey_hex: &str,
    message: &[u8],
    sig_hex: &str,
) -> Result<(), &'static str> {
    let vk = decode_p256_verifying_key_hex(pubkey_hex)?;
    if !valid_raw_p256_sig_hex(sig_hex) {
        return Err("P-256 signature must be 128 lowercase hex chars");
    }
    let sig_bytes = hex::decode(sig_hex).map_err(|_| "P-256 signature hex decode failed")?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "P-256 signature bytes are invalid")?;
    vk.verify(message, &sig)
        .map_err(|_| "P-256 signature verification failed")
}

/// Decodes a base64-encoded 32-byte AES-256-GCM secret key.
///
/// # Errors
///
/// Returns a static error message if base64 decoding fails or length != 32 bytes.
pub fn decode_aes256_key_base64(encoded_b64: &str) -> Result<[u8; 32], &'static str> {
    let raw = STANDARD
        .decode(encoded_b64.trim())
        .map_err(|_| "AES-256 key base64 decode failed")?;
    raw.try_into()
        .map_err(|_| "AES-256 key must decode to exactly 32 bytes")
}

/// Encrypts a UTF-8 secret with AES-256-GCM and a fresh 96-bit CSPRNG nonce,
/// binding `aad` to prevent cross-account or cross-slot substitution.
///
/// Returns `(ciphertext_b64, nonce_b64)`.
///
/// # Errors
///
/// Returns a static error message if CSPRNG or AEAD sealing fails.
pub fn aead_seal_secret(
    key_bytes: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(String, String), &'static str> {
    let mut nonce_bytes = [0_u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| "CSPRNG unavailable for AEAD nonce")?;
    let cipher = Aes256Gcm::new_from_slice(key_bytes).map_err(|_| "invalid AES-256 key length")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM secret encryption failed")?;
    Ok((STANDARD.encode(ciphertext), STANDARD.encode(nonce_bytes)))
}

/// Decrypts an AES-256-GCM sealed secret and authenticates `aad`.
///
/// # Errors
///
/// Returns a static error message if base64 decoding, nonce length, or AEAD tag verification fails.
pub fn aead_open_secret(
    key_bytes: &[u8; 32],
    aad: &[u8],
    ciphertext_b64: &str,
    nonce_b64: &str,
) -> Result<Vec<u8>, &'static str> {
    let ciphertext = STANDARD
        .decode(ciphertext_b64.trim())
        .map_err(|_| "sealed secret ciphertext base64 decode failed")?;
    let nonce_raw = STANDARD
        .decode(nonce_b64.trim())
        .map_err(|_| "sealed secret nonce base64 decode failed")?;
    let nonce_arr: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| "sealed secret nonce must be 12 bytes")?;
    let cipher = Aes256Gcm::new_from_slice(key_bytes).map_err(|_| "invalid AES-256 key length")?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_arr),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM secret decryption failed")
}

/// Minimal FIPS 180-4 streaming SHA-1 hasher used solely to cross-check
/// Aliyun Drive `content_hash` (`sha1`) alongside canonical SHA-256 during
/// full streaming read-back verification (`V1`).
#[derive(Clone, Debug)]
pub struct Sha1Hasher {
    state: [u32; 5],
    block: [u8; 64],
    block_len: usize,
    total_bits: u64,
}

impl Default for Sha1Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1Hasher {
    /// Creates a new SHA-1 hasher initialized to the FIPS 180-4 IV.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            block: [0_u8; 64],
            block_len: 0,
            total_bits: 0,
        }
    }

    /// Feeds bytes into the running SHA-1 digest.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self
            .total_bits
            .wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0_u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// Finalizes and returns the 40-char lowercase hex SHA-1 digest.
    #[must_use]
    pub fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bits;
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block.fill(0);
        } else {
            self.block[self.block_len..56].fill(0);
        }
        self.block[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.block;
        self.compress(&block);

        let mut out = [0_u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        hex::encode(out)
    }

    #[expect(
        clippy::many_single_char_names,
        reason = "FIPS 180-4 standard SHA-1 round state names"
    )]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0_u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_aead_archive_id_and_sha1_vectors() {
        let valid_secret = "valid-bearer-secret-0123456789abcdef";
        assert!(verify_bearer_header(
            Some(&format!("Bearer {valid_secret}")),
            valid_secret
        ));
        assert!(!verify_bearer_header(
            Some("Bearer valid-bearer-secret-0123456789abcdeg"),
            valid_secret
        ));
        assert!(!verify_bearer_header(
            Some(&format!("Basic {valid_secret}")),
            valid_secret
        ));
        assert!(!verify_bearer_header(None, valid_secret));
        assert!(!verify_bearer_header(Some("Bearer "), ""));
        // R8-M8: Malformed bearer secrets (short, internal space, trailing newline, CR, NUL) fail closed!
        assert!(!verify_bearer_header(
            Some("Bearer secret-123"),
            "secret-123"
        ));
        assert!(!verify_bearer_header(
            Some("Bearer valid-bearer secret-0123456789abcdef"),
            "valid-bearer secret-0123456789abcdef"
        ));
        assert!(!verify_bearer_header(
            Some(&format!("Bearer {valid_secret}\n")),
            &format!("{valid_secret}\n")
        ));

        let key = [0x42_u8; 32];
        let (ct, nonce) = aead_seal_secret(&key, b"acct:1", b"refresh-tok").expect("seal");
        let opened = aead_open_secret(&key, b"acct:1", &ct, &nonce).expect("open");
        assert_eq!(opened, b"refresh-tok");
        assert!(aead_open_secret(&key, b"acct:2", &ct, &nonce).is_err());

        // Historical archive IDs with slashes & non-ASCII MUST be accepted.
        assert!(valid_archive_id("archive/2026/hl-main"));
        assert!(valid_archive_id("archive/α-β/主库"));
        assert!(!valid_archive_id(""));
        assert!(valid_archive_id(" leading-space "));
        assert!(!valid_archive_id("   "));
        assert!(!valid_archive_id("has\0nul"));
        assert!(!valid_archive_id(
            "has
newline"
        ));

        // FIPS 180-4 / RFC 3174 SHA-1 test vectors.
        let mut h_empty = Sha1Hasher::new();
        h_empty.update(b"");
        assert_eq!(
            h_empty.finalize_hex(),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        let mut h_abc = Sha1Hasher::new();
        h_abc.update(b"a");
        h_abc.update(b"bc");
        assert_eq!(
            h_abc.finalize_hex(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let mut h_long = Sha1Hasher::new();
        h_long.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            h_long.finalize_hex(),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive isolated worker bearer collision and rotation fingerprint test matrix"
    )]
    fn isolated_worker_bearer_requires_fingerprint_and_rejects_tuner_and_sibling_collisions() {
        let routine_secret = "remote-worker-routine-token-0123456789abcd";
        let admin_secret = "remote-worker-admin-token-0123456789abcdef";
        let distinct_tuner = "distinct-tuner-token-0123456789abcdef012345";
        let next_tuner = "next-rotated-tuner-token-0123456789abcdef01";
        let distinct_fp = tuner_token_fingerprint_hex(distinct_tuner);
        let next_fp = tuner_token_fingerprint_hex(next_tuner);
        let admin_fp = tuner_token_fingerprint_hex(admin_secret);
        let routine_fp = tuner_token_fingerprint_hex(routine_secret);
        let admin_hdr = format!("Bearer {admin_secret}");
        let routine_hdr = format!("Bearer {routine_secret}");

        // Distinct active + previous fingerprints succeed for both routine and admin routes.
        assert!(verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&next_fp),
            Some(&distinct_fp),
            None
        ));
        assert!(verify_isolated_worker_bearer(
            Some(&routine_hdr),
            routine_secret,
            Some(admin_secret),
            Some(&format!("{next_fp},{distinct_fp}")),
            None,
            None
        ));
        // Missing or malformed primary or previous fingerprint fails closed!
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            None,
            None,
            None
        ));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some("not-hex"),
            None,
            None
        ));
        // R5-H1: Present blank or whitespace-only previous fingerprint MUST fail closed!
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            Some(""),
            None
        ));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            Some("   "),
            None
        ));
        assert_eq!(
            count_configured_tuner_fingerprints(Some(&distinct_fp), Some("")),
            None
        );
        assert_eq!(
            count_configured_tuner_fingerprints(Some(&distinct_fp), Some("   ")),
            None
        );
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            Some("malformed-prev"),
            None
        ));
        // R4-M12: Colliding routine/admin local credentials fail closed on BOTH route classes!
        assert!(!verify_isolated_worker_bearer(
            Some(&routine_hdr),
            routine_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            None,
            None
        ));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(admin_secret),
            Some(&distinct_fp),
            None,
            None
        ));
        // R4-H3: Previous fingerprint retained during rotation blocks colliding worker credential!
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&next_fp),
            Some(&admin_fp),
            None
        ));
        // Comma-separated staged + active fingerprint blocks colliding credential too!
        assert!(!verify_isolated_worker_bearer(
            Some(&routine_hdr),
            routine_secret,
            Some(admin_secret),
            Some(&format!("{next_fp},{routine_fp}")),
            None,
            None
        ));
        // Rotation preflight helper rejects candidate colliding with either routine or admin secret!
        assert_eq!(
            verify_candidate_tuner_fingerprint_distinct(&next_fp, &[routine_secret, admin_secret]),
            Ok(2)
        );
        assert_eq!(
            verify_candidate_tuner_fingerprint_distinct(&admin_fp, &[routine_secret, admin_secret]),
            Err("tuner_fingerprint_collision")
        );
        assert_eq!(
            verify_candidate_tuner_fingerprint_distinct(
                &routine_fp,
                &[routine_secret, admin_secret]
            ),
            Err("tuner_fingerprint_collision")
        );
        // R8-M8: Malformed routine/admin bindings (spaces, trailing newline) fail closed in auth & preflight!
        let spaced_routine = "remote-worker routine-token-0123456789abcd";
        let newline_routine = format!("{routine_secret}\n");
        assert!(!verify_isolated_worker_bearer(
            Some(&format!("Bearer {spaced_routine}")),
            spaced_routine,
            Some(admin_secret),
            Some(&distinct_fp),
            None,
            None
        ));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(&newline_routine),
            Some(&distinct_fp),
            None,
            None
        ));
        assert_eq!(
            verify_candidate_tuner_fingerprint_distinct(
                &next_fp,
                &[&newline_routine, admin_secret]
            ),
            Err("worker_secret_invalid")
        );
        // R8-H1: Newline-suffixed raw tuner secret colliding with worker token fails closed!
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            None,
            Some(&format!("{admin_secret}\n"))
        ));
        assert_eq!(
            verify_candidate_tuner_fingerprint_distinct("bad", &[routine_secret, admin_secret]),
            Err("invalid_tuner_fingerprint")
        );

        // R6-M3: Exact candidate membership inspection proves staging before activation!
        let not_staged =
            inspect_configured_tuner_fingerprints_for_candidate(&next_fp, Some(&distinct_fp), None)
                .expect("valid config with unstaged candidate");
        assert!(!not_staged.candidate_enforced());
        assert!(!not_staged.candidate_in_active_list);
        assert!(!not_staged.candidate_in_previous_list);
        assert_eq!(not_staged.active_fingerprints_configured, 1);

        let staged_active = inspect_configured_tuner_fingerprints_for_candidate(
            &next_fp,
            Some(&format!("{distinct_fp},{next_fp}")),
            None,
        )
        .expect("staged in active list");
        assert!(staged_active.candidate_enforced());
        assert!(staged_active.candidate_in_active_list);
        assert!(!staged_active.candidate_in_previous_list);
        assert_eq!(staged_active.active_fingerprints_configured, 2);

        let staged_prev = inspect_configured_tuner_fingerprints_for_candidate(
            &next_fp,
            Some(&distinct_fp),
            Some(&next_fp),
        )
        .expect("staged in previous list");
        assert!(staged_prev.candidate_enforced());
        assert!(!staged_prev.candidate_in_active_list);
        assert!(staged_prev.candidate_in_previous_list);

        assert_eq!(
            inspect_configured_tuner_fingerprints_for_candidate(
                &next_fp,
                Some(&distinct_fp),
                Some("  "),
            ),
            Err("tuner_fingerprint_config_invalid")
        );
        assert_eq!(
            inspect_configured_tuner_fingerprints_for_candidate(&next_fp, None, None),
            Err("tuner_fingerprint_config_invalid")
        );

        // R9-H3: Malformed tuner credentials containing a privileged bearer plus trailing
        // whitespace/newline MUST be rejected before fingerprint distribution, AND normalized
        // fingerprinting ensures fingerprint-only remote Workers and rotated previous-fp lists
        // still catch the exposed privileged bearer!
        let malformed_admin_tuner = format!("{admin_secret}\n");
        assert_eq!(
            tuner_token_fingerprint_hex_checked(&malformed_admin_tuner),
            Err("invalid_tuner_token_syntax")
        );
        assert_eq!(
            tuner_token_fingerprint_hex_checked(distinct_tuner),
            Ok(distinct_fp.clone())
        );
        let malformed_admin_fp = tuner_token_fingerprint_hex(&malformed_admin_tuner);
        assert_eq!(malformed_admin_fp, admin_fp);
        assert!(valid_tuner_token_fingerprint(&malformed_admin_fp));
        let blocklist_fps = tuner_token_blocklist_fingerprints_hex(&malformed_admin_tuner)
            .expect("non-empty normalized blocklist");
        assert_eq!(blocklist_fps, vec![admin_fp.clone()]);
        assert_eq!(
            tuner_token_blocklist_fingerprints_hex(" \r\n\t "),
            Err("empty_tuner_token")
        );
        // R10-H3: Un-regenerated legacy bare 64-hex fingerprints MUST fail closed on both
        // runtime auth and rotation preflight!
        let legacy_bare_hex = "a".repeat(64);
        assert!(!valid_tuner_token_fingerprint(&legacy_bare_hex));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&legacy_bare_hex),
            None,
            None
        ));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            Some(&legacy_bare_hex),
            None
        ));
        assert_eq!(
            verify_candidate_tuner_fingerprint_distinct(
                &legacy_bare_hex,
                &[routine_secret, admin_secret]
            ),
            Err("invalid_tuner_fingerprint")
        );
        assert_eq!(
            inspect_configured_tuner_fingerprints_for_candidate(
                &legacy_bare_hex,
                Some(&distinct_fp),
                None
            ),
            Err("invalid_tuner_fingerprint")
        );
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&malformed_admin_fp),
            None,
            None
        ));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            Some(&malformed_admin_fp),
            None
        ));

        // R9-L1: Explicitly present empty sibling or empty/malformed non-colliding raw tuner
        // bindings MUST fail closed instead of leaving privileged routes enabled!
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(""),
            Some(&distinct_fp),
            None,
            None
        ));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            None,
            Some("")
        ));
        assert!(!verify_isolated_worker_bearer(
            Some(&admin_hdr),
            admin_secret,
            Some(routine_secret),
            Some(&distinct_fp),
            None,
            Some("distinct-malformed-non-colliding-tuner-012345\n")
        ));
    }
}
