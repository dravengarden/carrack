//! Deterministic `CARRENC1` (`aead-framed/v1`) framed encryption codec.
//!
//! Blinds cloud-drive vendors to both payload bytes and filenames while
//! preserving idempotent retries, cross-sink byte-identical ciphertext,
//! exact `1 MiB` ciphertext frames (`4 x 256 KiB`), and `O(1)` Range
//! decryption across native Rust and Cloudflare Workers `WebCrypto` (`wasm32`).

use crate::PackError;
use crate::hash::validate_sha256;
use crate::seal_sha256::SealSha256;
use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize as _, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Normative encryption codec identifier.
pub const CARRENC1_CODEC_ID: &str = "aead-framed/v1";
/// Fixed 8-byte wire magic prefix for `CARRENC1` envelopes.
pub const CARRENC1_MAGIC: &[u8; 8] = b"CARRENC1";
/// Wire format version (`1`).
pub const CARRENC1_VERSION: u16 = 1;
/// Cipher suite identifier for AES-256-GCM.
pub const CARRENC1_CIPHER_AES_256_GCM: u16 = 1;
/// Fixed header length in bytes.
pub const CARRENC1_HEADER_BYTES: u64 = 64;
/// Fixed header length as `usize`.
pub const CARRENC1_HEADER_BYTES_USIZE: usize = 64;
/// AES-256-GCM authentication tag length in bytes.
pub const CARRENC1_TAG_BYTES: u64 = 16;
/// AES-256-GCM authentication tag length as `usize`.
pub const CARRENC1_TAG_BYTES_USIZE: usize = 16;
/// Exact ciphertext length of every full frame (`1 MiB` = `4 x 256 KiB`).
pub const CARRENC1_FRAME_CIPHERTEXT_BYTES: u64 = 1_048_576;
/// Exact plaintext capacity of every full frame (`1 MiB - 16 B`).
pub const CARRENC1_FRAME_PLAINTEXT_BYTES: u32 = 1_048_560;
/// Exact plaintext capacity of every full frame as `u64`.
pub const CARRENC1_FRAME_PLAINTEXT_BYTES_U64: u64 = 1_048_560;
/// Exact plaintext capacity of every full frame as `usize`.
pub const CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE: usize = 1_048_560;

const KEY_ID_DOMAIN: &[u8] = b"carrack-key-id/v1";
const SUBKEY_SALT_INFO: &[u8] = b"carrack-k-salt/v1";
const SUBKEY_NAME_INFO: &[u8] = b"carrack-k-name/v1";
const SUBKEY_ENC_INFO: &[u8] = b"carrack-k-enc/v1";
const SALT_DOMAIN: &[u8] = b"carrack-salt/v1";
const NAME_DOMAIN: &[u8] = b"carrack-name/v1";
const DEK_INFO: &[u8] = b"carrack-enc/v1";
const FRAME_MANIFEST_DOMAIN: &[u8] = b"carrack-carrenc1-frame-manifest/v1";
/// Maximum S3/R2 multipart part count supported by [`plan_carrenc1_cipher_parts`].
pub const MAX_CARRENC1_CIPHER_PARTS: usize = 10_000;

const _: () = assert!(
    CARRENC1_FRAME_PLAINTEXT_BYTES_U64 + CARRENC1_TAG_BYTES == CARRENC1_FRAME_CIPHERTEXT_BYTES
);
const _: () = assert!(CARRENC1_FRAME_CIPHERTEXT_BYTES.is_multiple_of(256 * 1024));

/// 32-byte per-archive master key zeroized on drop.
///
/// Deliberately implements neither `Debug`, `Clone`, nor `Serialize` so raw
/// key material cannot accidentally leak into logs, receipts, or D1 payloads.
pub struct ArchiveMasterKey(Zeroizing<[u8; 32]>);

impl ArchiveMasterKey {
    /// Wraps 32 raw master-key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Decodes a standard 44-character base64 32-byte master key directly into
    /// zeroizing memory without creating unzeroized stack copies.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if base64 decoding fails or does
    /// not yield exactly 32 bytes.
    pub fn from_base64(encoded: &str) -> Result<Self, PackError> {
        if encoded.len() != 44 {
            return Err(PackError::InvalidInput(
                "master key must be exactly 32 bytes (44-char standard base64)".to_owned(),
            ));
        }
        let mut scratch = Zeroizing::new([0_u8; 33]);
        let written = BASE64_STANDARD
            .decode_slice(encoded.as_bytes(), scratch.as_mut())
            .map_err(|error| PackError::InvalidInput(format!("decode master key: {error}")))?;
        if written != 32 {
            return Err(PackError::InvalidInput(
                "master key must be exactly 32 bytes".to_owned(),
            ));
        }
        let mut key = Zeroizing::new([0_u8; 32]);
        key.copy_from_slice(&scratch[..32]);
        Ok(Self(key))
    }

    /// Encodes this key as standard base64 for explicit keyring export only.
    #[must_use]
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(BASE64_STANDARD.encode(self.0.as_slice()))
    }

    #[must_use]
    pub(crate) fn as_raw_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Computes the deterministic 8-byte `key_id` bound into `CARRENC1` headers.
    #[must_use]
    pub fn key_id_bytes(&self) -> [u8; 8] {
        let mut hasher = Sha256::new();
        hasher.update(KEY_ID_DOMAIN);
        hasher.update(self.0.as_slice());
        let digest = hasher.finalize();
        let mut id = [0_u8; 8];
        id.copy_from_slice(&digest[..8]);
        id
    }

    /// Computes the lowercase 16-hex-character `key_id` used in D1 and receipts.
    #[must_use]
    pub fn key_id_hex(&self) -> String {
        hex::encode(self.key_id_bytes())
    }

    /// Derives the deterministic 16-byte plaintext-bound salt.
    ///
    /// `salt = HMAC-SHA256(K_salt, "carrack-salt/v1" || sha256_raw_32B || u64_le(plaintext_len))[0..16]`
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `plaintext_sha256_hex` is not a
    /// valid lowercase 64-char SHA-256 digest.
    pub fn derive_salt(
        &self,
        plaintext_sha256_hex: &str,
        plaintext_len: u64,
    ) -> Result<[u8; 16], PackError> {
        let sha_raw = decode_sha256_32("plaintext sha256", plaintext_sha256_hex)?;
        let k_salt = hkdf_sha256_32(&*self.0, &[], SUBKEY_SALT_INFO);
        let mut mac = hmac_new(&*k_salt);
        mac.update(SALT_DOMAIN);
        mac.update(&sha_raw);
        mac.update(&plaintext_len.to_le_bytes());
        let tag = mac.finalize().into_bytes();
        let mut salt = [0_u8; 16];
        salt.copy_from_slice(&tag[..16]);
        Ok(salt)
    }

    /// Derives the deterministic 64-hex-character opaque object filename stem.
    ///
    /// `opaque_name = hex(HMAC-SHA256(K_name, "carrack-name/v1\0" || object_kind || "\0" || sha256_raw_32B))`
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `object_kind` is empty or
    /// contains NUL bytes, or if `plaintext_sha256_hex` is malformed.
    pub fn derive_opaque_name(
        &self,
        object_kind: &str,
        plaintext_sha256_hex: &str,
    ) -> Result<String, PackError> {
        if object_kind.is_empty() || object_kind.len() > 64 || object_kind.bytes().any(|b| b == 0) {
            return Err(PackError::InvalidInput(
                "object_kind must be 1..=64 non-NUL bytes".to_owned(),
            ));
        }
        let sha_raw = decode_sha256_32("plaintext sha256", plaintext_sha256_hex)?;
        let k_name = hkdf_sha256_32(&*self.0, &[], SUBKEY_NAME_INFO);
        let mut mac = hmac_new(&*k_name);
        mac.update(NAME_DOMAIN);
        mac.update(&[0]);
        mac.update(object_kind.as_bytes());
        mac.update(&[0]);
        mac.update(&sha_raw);
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    /// Derives the ephemeral per-object AES-256-GCM DEK from `K_enc` and `salt`.
    fn derive_object_dek(&self, salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
        let k_enc = hkdf_sha256_32(&*self.0, &[], SUBKEY_ENC_INFO);
        hkdf_sha256_32(&*k_enc, salt, DEK_INFO)
    }

    /// Creates a decrypt-only frame decoder bound to one parsed [`CarrencHeader`].
    ///
    /// Parsed headers can ONLY be used for decryption — never encryption — so
    /// untrusted or reused salts cannot cause AES-GCM nonce reuse.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `header.key_id` does not match this
    /// master key.
    pub fn frame_decryptor(
        &self,
        header: CarrencHeader,
    ) -> Result<CarrencFrameDecryptor, PackError> {
        CarrencFrameDecryptor::new(self, header)
    }

    /// Starts a sequential streaming encryptor bound to an immutable
    /// [`VerifiedSourceSeal`] starting at frame `0`.
    ///
    /// Derives the deterministic salt and header internally, enforces strictly
    /// monotonic frame indices `0..frame_count`, and verifies the incremental
    /// SHA-256 of all streamed plaintext bytes against
    /// `seal.plaintext_sha256_hex()` BEFORE emitting the final frame.
    ///
    /// # Security invariant
    ///
    /// Because non-final frames are emitted while streaming, deterministic
    /// `(DEK, nonce)` uniqueness relies on every read coming from the exact
    /// immutable snapshot pinned by `seal.immutable_source_pin()` (e.g. R2
    /// `If-Match: <etag>`). If [`CarrencStreamEncryptor::encrypt_next_frame`]
    /// returns [`PackError::Corrupt`], callers MUST abort the entire upload
    /// session, raise an alert, and NEVER retry with different bytes under the
    /// same `(plaintext_sha256, plaintext_total_bytes)`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if the seal fails validation.
    pub fn start_stream_encryption(
        &self,
        seal: VerifiedSourceSeal,
    ) -> Result<CarrencStreamEncryptor, PackError> {
        CarrencStreamEncryptor::new(self, seal, 0)
    }

    /// Starts a monotonic resumed streaming encryptor from `resume_from_frame`
    /// (`0 <= resume_from_frame < frame_count`) for stateless cloud upload
    /// resumption (architecture V2 §5.2) over a commitment-verified
    /// [`VerifiedSourceSeal`].
    ///
    /// Frame indices advance strictly monotonically from `resume_from_frame`
    /// to `frame_count - 1`. Async or sync callers read the exact range
    /// described by [`CarrencStreamEncryptor::expected_next_frame_request`]
    /// with `If-Match: <immutable_source_pin>` and pass the bytes to
    /// [`CarrencStreamEncryptor::encrypt_next_frame`], which verifies the
    /// sealed per-frame SHA-256 BEFORE running AES-256-GCM so wrong ranges or
    /// drifted bytes can never emit ciphertext or cause GCM nonce reuse.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `resume_from_frame` is out of
    /// bounds (`>= frame_count`).
    pub fn start_resumed_stream_encryption(
        &self,
        seal: VerifiedSourceSeal,
        resume_from_frame: u64,
    ) -> Result<CarrencStreamEncryptor, PackError> {
        CarrencStreamEncryptor::new(self, seal, resume_from_frame)
    }

    /// Builds a deterministic `CARRENC1` header for a plaintext object whose
    /// SHA-256 and exact length are known.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `plaintext_sha256_hex` is invalid.
    pub fn build_header(
        &self,
        plaintext_sha256_hex: &str,
        plaintext_total_bytes: u64,
    ) -> Result<CarrencHeader, PackError> {
        let salt = self.derive_salt(plaintext_sha256_hex, plaintext_total_bytes)?;
        Ok(CarrencHeader {
            key_id: self.key_id_bytes(),
            salt,
            plaintext_total_bytes,
        })
    }
}

/// Decrypt-only `CARRENC1` frame decoder permanently binding one parsed
/// [`CarrencHeader`] to the exact ephemeral AES-256-GCM DEK derived from its
/// `salt` and the archive master key.
///
/// Parsed headers are strictly decrypt-only and cannot be used to encrypt new
/// frames. Key material is zeroized on drop and never implements `Debug`,
/// `Clone`, or `Serialize`.
pub struct CarrencFrameDecryptor {
    header: CarrencHeader,
    header_bytes: [u8; CARRENC1_HEADER_BYTES_USIZE],
    dek: Zeroizing<[u8; 32]>,
}

impl CarrencFrameDecryptor {
    /// Binds one parsed [`CarrencHeader`] to its deterministically derived
    /// per-object DEK for decryption after verifying
    /// `header.key_id == master_key.key_id_bytes()`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `header.key_id` does not match
    /// `master_key`.
    pub fn new(master_key: &ArchiveMasterKey, header: CarrencHeader) -> Result<Self, PackError> {
        if header.key_id != master_key.key_id_bytes() {
            return Err(PackError::Corrupt(
                "CARRENC1 header key_id does not match supplied archive master key".to_owned(),
            ));
        }
        let header_bytes = header.encode();
        let dek = master_key.derive_object_dek(&header.salt);
        Ok(Self {
            header,
            header_bytes,
            dek,
        })
    }

    /// Returns the validated header bound to this decryptor.
    #[must_use]
    pub const fn header(&self) -> &CarrencHeader {
        &self.header
    }

    /// Verifies that this decryptor's header matches the deterministic header
    /// expected for `(expected_plaintext_sha256_hex, expected_plaintext_total_bytes)`.
    ///
    /// Prevents cross-object substitution under the same [`ArchiveMasterKey`]
    /// during partial Range decryption or periodic scrubs where full-object
    /// plaintext re-hashing is not performed.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `expected_plaintext_sha256_hex`
    /// is malformed, or [`PackError::Corrupt`] if `header.salt`, `header.key_id`,
    /// or `header.plaintext_total_bytes` disagrees with the expected object.
    pub fn verify_header_for(
        &self,
        master_key: &ArchiveMasterKey,
        expected_plaintext_sha256_hex: &str,
        expected_plaintext_total_bytes: u64,
    ) -> Result<(), PackError> {
        let expected = master_key.build_header(
            expected_plaintext_sha256_hex,
            expected_plaintext_total_bytes,
        )?;
        if self.header != expected {
            return Err(PackError::Corrupt(
                "CARRENC1 header does not match expected plaintext object digest and length"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Decrypts and authenticates one `CARRENC1` ciphertext frame whose
    /// finality and exact byte length are derived strictly from the bound
    /// header and `frame_index`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `frame_index` is out of bounds,
    /// `ciphertext_chunk.len()` disagrees with the bound header's geometry, or
    /// AES-256-GCM tag/AAD authentication fails.
    pub fn decrypt_frame(
        &self,
        frame_index: u64,
        ciphertext_chunk: &[u8],
    ) -> Result<Vec<u8>, PackError> {
        let is_final = self
            .header
            .is_final_frame(frame_index)
            .map_err(|error| PackError::Corrupt(error.to_string()))?;
        let expected_plain_len = self
            .header
            .expected_frame_plaintext_bytes(frame_index)
            .map_err(|error| PackError::Corrupt(error.to_string()))?;
        let expected_cipher_len = expected_plain_len
            .checked_add(CARRENC1_TAG_BYTES_USIZE)
            .ok_or_else(|| PackError::Corrupt("expected ciphertext length overflow".to_owned()))?;
        if ciphertext_chunk.len() != expected_cipher_len {
            return Err(PackError::Corrupt(
                "ciphertext frame length does not match CARRENC1 header frame geometry".to_owned(),
            ));
        }
        let cipher = Aes256Gcm::new_from_slice(&*self.dek)
            .map_err(|_| PackError::Corrupt("initialize AES-256-GCM cipher".to_owned()))?;
        let nonce_bytes = frame_nonce(frame_index);
        let aad = frame_aad(&self.header_bytes, frame_index, is_final);
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext_chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| PackError::Corrupt("CARRENC1 frame authentication failed".to_owned()))
    }

    /// Returns the exact nonce, AAD, plaintext offset, and length for `frame_index`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `frame_index` is out of bounds.
    pub fn frame_spec(&self, frame_index: u64) -> Result<CarrencFrameEncryptSpec, PackError> {
        self.header.derive_frame_encrypt_spec(frame_index)
    }

    /// Imports this decryptor's derived 32-byte DEK directly into Cloudflare
    /// Workers `WebCrypto` `SubtleCrypto` as a non-extractable decrypt-only
    /// `AES-GCM` `CryptoKey` without ever exposing raw DEK bytes to callers (`D2`).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `SubtleCrypto.importKey` fails to start.
    #[cfg(all(feature = "webcrypto", target_arch = "wasm32"))]
    pub fn import_webcrypto_decrypt_key_promise(
        &self,
        subtle: &web_sys::SubtleCrypto,
    ) -> Result<js_sys::Promise, PackError> {
        use wasm_bindgen::JsValue;

        let alg = js_sys::Object::new();
        js_sys::Reflect::set(
            &alg,
            &JsValue::from_str("name"),
            &JsValue::from_str("AES-GCM"),
        )
        .map_err(|_| PackError::Corrupt("construct WebCrypto AES-GCM key algorithm".to_owned()))?;
        let usages = js_sys::Array::new();
        usages.push(&JsValue::from_str("decrypt"));
        let raw_key = js_sys::Uint8Array::from(self.dek.as_slice());
        subtle
            .import_key_with_object("raw", raw_key.as_ref(), &alg, false, usages.as_ref())
            .map_err(|_| PackError::Corrupt("SubtleCrypto.importKey call failed".to_owned()))
    }
}

/// Computes the canonical commitment digest binding a sealed object's
/// `(plaintext_sha256_hex, plaintext_total_bytes)` to its exact ordered
/// per-frame SHA-256 digest list (`frame_sha256s`).
///
/// `frame_manifest_digest = hex(SHA-256("carrack-carrenc1-frame-manifest/v1\0" || plaintext_sha256_raw_32B || u64_le(plaintext_total_bytes) || u64_le(frame_count) || frame_sha256[0] || ...))`
///
/// Native pack sealers compute this digest alongside `plaintext_sha256` and
/// `reference_cipher_sha256`, and the control plane pins it into the lease
/// `transfer_binding_digest` so resumed §5.2 streamers can authenticate the
/// per-frame manifest before encrypting any resumed frame.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `plaintext_sha256_hex` is malformed
/// or `frame_sha256s.len()` disagrees with `carrenc1_frame_count(plaintext_total_bytes)`.
pub fn carrenc1_frame_manifest_digest(
    plaintext_sha256_hex: &str,
    plaintext_total_bytes: u64,
    frame_sha256s: &[[u8; 32]],
) -> Result<String, PackError> {
    let sha_raw = decode_sha256_32("plaintext sha256", plaintext_sha256_hex)?;
    let expected_frames = carrenc1_frame_count(plaintext_total_bytes);
    let observed_frames = u64::try_from(frame_sha256s.len()).map_err(|error| {
        PackError::InvalidInput(format!("frame digest count conversion: {error}"))
    })?;
    if observed_frames != expected_frames {
        return Err(PackError::InvalidInput(format!(
            "frame_sha256s length {observed_frames} does not match expected frame count {expected_frames}"
        )));
    }
    let mut hasher = Sha256::new();
    hasher.update(FRAME_MANIFEST_DOMAIN);
    hasher.update([0_u8]);
    hasher.update(sha_raw);
    hasher.update(plaintext_total_bytes.to_le_bytes());
    hasher.update(expected_frames.to_le_bytes());
    for frame_digest in frame_sha256s {
        hasher.update(frame_digest);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Cryptographic witness binding a streaming `CARRENC1` encryption session to
/// one immutable sealed plaintext snapshot, its strong source pin (such as a
/// strong HTTP `If-Match` `ETag` or content-addressed SHA-256 pin), its ordered
/// per-frame SHA-256 digests, and their commitment digest
/// (`frame_manifest_digest_hex`).
///
/// Because [`VerifiedSourceSeal::from_pinned_frame_manifest`] verifies
/// `frame_manifest_digest_hex` against the control-plane pinned commitment on
/// construction and [`CarrencStreamEncryptor::encrypt_next_frame`] checks each
/// frame's SHA-256 BEFORE AES-256-GCM runs, neither mismatched manifests nor
/// wrong/drifted ranges can release ciphertext under a deterministic
/// `(DEK, nonce)` — on full OR statelessly resumed streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSourceSeal {
    plaintext_sha256_hex: String,
    plaintext_total_bytes: u64,
    immutable_source_pin: String,
    frame_sha256s: Vec<[u8; 32]>,
    frame_manifest_digest_hex: String,
}

fn validate_immutable_source_pin(pin: &str) -> Result<(), PackError> {
    if pin.is_empty()
        || pin.len() > 256
        || pin.trim() != pin
        || pin.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return Err(PackError::InvalidInput(
            "immutable_source_pin must be 1..=256 trimmed printable non-control bytes".to_owned(),
        ));
    }
    let unquoted = pin.trim_matches('"');
    if pin == "*"
        || unquoted == "*"
        || unquoted.is_empty()
        || pin.starts_with("W/")
        || pin.starts_with("w/")
        || pin.contains(',')
    {
        return Err(PackError::InvalidInput(
            "immutable_source_pin must be a single strong non-wildcard snapshot validator"
                .to_owned(),
        ));
    }
    Ok(())
}

impl VerifiedSourceSeal {
    /// Hashes an immutable in-memory plaintext slice directly to create a
    /// verified seal including exact per-frame SHA-256 digests and their
    /// canonical commitment digest.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `plaintext.len()` exceeds `u64`.
    pub fn from_in_memory_bytes(plaintext: &[u8]) -> Result<Self, PackError> {
        let plaintext_total_bytes = u64::try_from(plaintext.len()).map_err(|error| {
            PackError::InvalidInput(format!("plaintext length conversion: {error}"))
        })?;
        let plaintext_sha256_hex = hex::encode(Sha256::digest(plaintext));
        let total_frames = usize::try_from(carrenc1_frame_count(plaintext_total_bytes))
            .map_err(|error| PackError::InvalidInput(format!("frame count conversion: {error}")))?;
        let mut frame_sha256s = Vec::with_capacity(total_frames);
        if plaintext.is_empty() {
            frame_sha256s.push(Sha256::digest(b"").into());
        } else {
            for chunk in plaintext.chunks(CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE) {
                frame_sha256s.push(Sha256::digest(chunk).into());
            }
        }
        let frame_manifest_digest_hex = carrenc1_frame_manifest_digest(
            &plaintext_sha256_hex,
            plaintext_total_bytes,
            &frame_sha256s,
        )?;
        let immutable_source_pin = format!("sha256:{plaintext_sha256_hex}");
        Ok(Self {
            plaintext_sha256_hex,
            plaintext_total_bytes,
            immutable_source_pin,
            frame_sha256s,
            frame_manifest_digest_hex,
        })
    }

    /// Streams an immutable plaintext reader once in bounded `1 MiB` RAM to
    /// derive a verified seal containing the whole-object SHA-256, every
    /// per-frame SHA-256 digest, and their commitment digest bound to
    /// `immutable_source_pin`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `immutable_source_pin` is not a
    /// strong single-version validator or if reading fails.
    pub fn from_reader<R: std::io::Read>(
        reader: &mut R,
        immutable_source_pin: &str,
    ) -> Result<Self, PackError> {
        validate_immutable_source_pin(immutable_source_pin)?;
        let mut whole_hasher = Sha256::new();
        let mut frame_sha256s = Vec::new();
        let mut total_bytes = 0_u64;
        let mut buf = vec![0_u8; CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE];
        loop {
            let mut filled = 0_usize;
            while filled < buf.len() {
                match reader.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(err) => {
                        return Err(PackError::InvalidInput(format!(
                            "read plaintext for CARRENC1 seal: {err}"
                        )));
                    }
                }
            }
            if filled == 0 {
                break;
            }
            let slice = &buf[..filled];
            whole_hasher.update(slice);
            frame_sha256s.push(Sha256::digest(slice).into());
            total_bytes = total_bytes
                .checked_add(u64::try_from(filled).map_err(|error| {
                    PackError::InvalidInput(format!("plaintext length overflow: {error}"))
                })?)
                .ok_or_else(|| PackError::InvalidInput("plaintext length overflow".to_owned()))?;
            if filled < buf.len() {
                break;
            }
        }
        if frame_sha256s.is_empty() {
            frame_sha256s.push(Sha256::digest(b"").into());
        }
        let plaintext_sha256_hex = hex::encode(whole_hasher.finalize());
        let frame_manifest_digest_hex =
            carrenc1_frame_manifest_digest(&plaintext_sha256_hex, total_bytes, &frame_sha256s)?;
        Ok(Self {
            plaintext_sha256_hex,
            plaintext_total_bytes: total_bytes,
            immutable_source_pin: immutable_source_pin.to_owned(),
            frame_sha256s,
            frame_manifest_digest_hex,
        })
    }

    /// Reconstructs a witness for stateless §5.2 resumption ONLY after
    /// verifying that `(plaintext_sha256_hex, plaintext_total_bytes, frame_sha256s)`
    /// matches `expected_frame_manifest_digest_hex` (pinned in the signed lease
    /// `transfer_binding_digest`) and that `immutable_source_pin` is a strong
    /// single-version validator.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if any digest, pin, or frame count
    /// is malformed, or [`PackError::Corrupt`] if the frame manifest does not
    /// match `expected_frame_manifest_digest_hex`.
    pub fn from_pinned_frame_manifest(
        plaintext_sha256_hex: &str,
        plaintext_total_bytes: u64,
        immutable_source_pin: &str,
        frame_sha256s: Vec<[u8; 32]>,
        expected_frame_manifest_digest_hex: &str,
    ) -> Result<Self, PackError> {
        let _ = decode_sha256_32("plaintext sha256", plaintext_sha256_hex)?;
        let _ = decode_sha256_32(
            "expected frame manifest digest",
            expected_frame_manifest_digest_hex,
        )?;
        validate_immutable_source_pin(immutable_source_pin)?;
        let computed = carrenc1_frame_manifest_digest(
            plaintext_sha256_hex,
            plaintext_total_bytes,
            &frame_sha256s,
        )?;
        if computed != expected_frame_manifest_digest_hex {
            return Err(PackError::Corrupt(
                "CARRENC1 frame_sha256s manifest does not match pinned frame_manifest_digest"
                    .to_owned(),
            ));
        }
        Ok(Self {
            plaintext_sha256_hex: plaintext_sha256_hex.to_owned(),
            plaintext_total_bytes,
            immutable_source_pin: immutable_source_pin.to_owned(),
            frame_sha256s,
            frame_manifest_digest_hex: computed,
        })
    }

    /// Lowercase 64-hex SHA-256 digest of the sealed plaintext object.
    #[must_use]
    pub fn plaintext_sha256_hex(&self) -> &str {
        &self.plaintext_sha256_hex
    }

    /// Exact plaintext length in bytes.
    #[must_use]
    pub const fn plaintext_total_bytes(&self) -> u64 {
        self.plaintext_total_bytes
    }

    /// Immutable strong source pin (e.g., strong R2 `If-Match` `ETag` or
    /// content-addressed SHA-256) bound to this seal.
    #[must_use]
    pub fn immutable_source_pin(&self) -> &str {
        &self.immutable_source_pin
    }

    /// Canonical commitment digest binding `(plaintext_sha256, plaintext_total_bytes)`
    /// to the exact ordered `frame_sha256s` list.
    #[must_use]
    pub fn frame_manifest_digest_hex(&self) -> &str {
        &self.frame_manifest_digest_hex
    }

    /// Returns the expected SHA-256 digest for `frame_index`, if in range.
    #[must_use]
    pub fn frame_sha256(&self, frame_index: u64) -> Option<&[u8; 32]> {
        usize::try_from(frame_index)
            .ok()
            .and_then(|idx| self.frame_sha256s.get(idx))
    }

    /// Verifies `SHA-256(plaintext) == self.frame_sha256(frame_index)` before
    /// any AES-256-GCM invocation so drifted or swapped bytes can NEVER be
    /// encrypted under a deterministic `(DEK, nonce)` (`H4`).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `frame_index` is out of bounds or the
    /// plaintext SHA-256 disagrees with this seal.
    pub fn verify_frame_plaintext(
        &self,
        frame_index: u64,
        plaintext: &[u8],
    ) -> Result<(), PackError> {
        let expected_digest = self.frame_sha256(frame_index).ok_or_else(|| {
            PackError::Corrupt("frame_index missing from VerifiedSourceSeal".to_owned())
        })?;
        let observed_digest = SealSha256::digest(plaintext);
        if observed_digest != *expected_digest {
            return Err(PackError::Corrupt(format!(
                "frame {frame_index} SHA-256 disagrees with VerifiedSourceSeal before AES-GCM"
            )));
        }
        Ok(())
    }

    /// Returns all sealed per-frame SHA-256 digests in frame order.
    #[must_use]
    pub fn frame_sha256s(&self) -> &[[u8; 32]] {
        &self.frame_sha256s
    }
}

/// Exact next plaintext frame read parameters emitted by
/// [`CarrencStreamEncryptor::expected_next_frame_request`] for async or sync
/// callers (e.g., Cloudflare `BackupStreamerDO` issuing an `If-Match` R2 Range
/// request).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrencPlaintextFrameRequest<'a> {
    /// Zero-based sequential frame index to fetch next.
    pub frame_index: u64,
    /// Exact plaintext byte offset (`frame_index * 1_048_560`).
    pub byte_offset: u64,
    /// Exact plaintext byte length expected for this frame (`0..=1_048_560`).
    pub plaintext_len: usize,
    /// Strong source validator (e.g., R2 `If-Match` `ETag`) to enforce on read.
    pub immutable_source_pin: &'a str,
}

/// Encrypt-only, async-friendly monotonic `CARRENC1` streaming encryptor bound
/// to a commitment-verified [`VerifiedSourceSeal`].
///
/// The salt and DEK are derived internally from the sealed digest (never from
/// an untrusted caller-supplied header). Frame indices advance strictly
/// monotonically (`resume_from_frame..frame_count`). For EVERY frame —
/// non-final, final, and statelessly resumed (`resume_from_frame > 0`) —
/// [`Self::encrypt_next_frame`] verifies `SHA-256(plaintext_chunk)` against
/// `seal.frame_sha256(frame_index)` BEFORE running AES-256-GCM encryption, and
/// poisons the session on any mismatch so drifted or misaligned reads can never
/// emit ciphertext or cause GCM nonce reuse.
pub struct CarrencStreamEncryptor {
    seal: VerifiedSourceSeal,
    header: CarrencHeader,
    header_bytes: [u8; CARRENC1_HEADER_BYTES_USIZE],
    dek: Zeroizing<[u8; 32]>,
    hasher: Option<Sha256>,
    next_frame_index: u64,
    total_frames: u64,
    finished: bool,
}

impl CarrencStreamEncryptor {
    /// Initializes a monotonic encryptor from `resume_from_frame` (`0` for a
    /// full verified stream; `1..frame_count` for stateless §5.2 upload resume
    /// over a commitment-verified [`VerifiedSourceSeal`]).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `seal` is malformed or
    /// `resume_from_frame >= frame_count`.
    pub fn new(
        master_key: &ArchiveMasterKey,
        seal: VerifiedSourceSeal,
        resume_from_frame: u64,
    ) -> Result<Self, PackError> {
        let header =
            master_key.build_header(&seal.plaintext_sha256_hex, seal.plaintext_total_bytes)?;
        let total_frames = header.frame_count();
        if resume_from_frame >= total_frames {
            return Err(PackError::InvalidInput(format!(
                "resume_from_frame {resume_from_frame} out of range for {total_frames}-frame object"
            )));
        }
        let header_bytes = header.encode();
        let dek = master_key.derive_object_dek(&header.salt);
        let hasher = (resume_from_frame == 0).then(Sha256::new);
        Ok(Self {
            seal,
            header,
            header_bytes,
            dek,
            hasher,
            next_frame_index: resume_from_frame,
            total_frames,
            finished: false,
        })
    }

    /// Returns the deterministic header derived for this sealed source.
    #[must_use]
    pub const fn header(&self) -> &CarrencHeader {
        &self.header
    }

    /// Returns the canonical 64-byte wire header to emit before frame `0`.
    #[must_use]
    pub const fn header_bytes(&self) -> &[u8; CARRENC1_HEADER_BYTES_USIZE] {
        &self.header_bytes
    }

    /// Returns the bound [`VerifiedSourceSeal`].
    #[must_use]
    pub const fn seal(&self) -> &VerifiedSourceSeal {
        &self.seal
    }

    /// Returns the next frame index expected by [`Self::encrypt_next_frame`].
    #[must_use]
    pub const fn next_frame_index(&self) -> u64 {
        self.next_frame_index
    }

    /// Returns the exact `(frame_index, byte_offset, plaintext_len, immutable_source_pin)`
    /// that the caller should fetch next (e.g., via an async `If-Match` R2
    /// Range read), or `None` if the stream has finished or been poisoned.
    #[must_use]
    pub fn expected_next_frame_request(&self) -> Option<CarrencPlaintextFrameRequest<'_>> {
        if self.finished || self.next_frame_index >= self.total_frames {
            return None;
        }
        let frame_index = self.next_frame_index;
        let byte_offset = frame_index.checked_mul(CARRENC1_FRAME_PLAINTEXT_BYTES_U64)?;
        let plaintext_len = self
            .header
            .expected_frame_plaintext_bytes(frame_index)
            .ok()?;
        Some(CarrencPlaintextFrameRequest {
            frame_index,
            byte_offset,
            plaintext_len,
            immutable_source_pin: self.seal.immutable_source_pin(),
        })
    }

    /// Authenticates `plaintext_chunk` against the sealed per-frame SHA-256
    /// digest and encrypts the next sequential frame
    /// (`resume_from_frame..frame_count`) with AES-256-GCM.
    ///
    /// For full streams (`resume_from_frame == 0`), additionally verifies the
    /// running whole-object SHA-256 on the final frame BEFORE encrypting. Any
    /// per-frame or whole-object digest mismatch permanently poisons the
    /// encryptor without releasing ciphertext.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if all frames were already emitted,
    /// the session was poisoned, or `plaintext_chunk.len()` disagrees with the
    /// frame's expected plaintext geometry; returns [`PackError::Corrupt`] if
    /// the per-frame or whole-object digest mismatches or AES-256-GCM fails.
    pub fn encrypt_next_frame(&mut self, plaintext_chunk: &[u8]) -> Result<Vec<u8>, PackError> {
        if self.finished || self.next_frame_index >= self.total_frames {
            return Err(PackError::InvalidInput(
                "CARRENC1 stream encryptor already emitted all frames or was poisoned".to_owned(),
            ));
        }
        let frame_index = self.next_frame_index;
        let is_final = self.header.is_final_frame(frame_index)?;
        let expected_plain_len = self.header.expected_frame_plaintext_bytes(frame_index)?;
        if plaintext_chunk.len() != expected_plain_len {
            return Err(PackError::InvalidInput(
                "plaintext chunk length does not match CARRENC1 header frame geometry".to_owned(),
            ));
        }
        let Some(expected_frame_sha256) = self.seal.frame_sha256(frame_index).copied() else {
            self.finished = true;
            return Err(PackError::Corrupt(
                "missing sealed per-frame digest for CARRENC1 frame".to_owned(),
            ));
        };

        let observed_frame_sha256: [u8; 32] = Sha256::digest(plaintext_chunk).into();
        if observed_frame_sha256 != expected_frame_sha256 {
            self.finished = true;
            return Err(PackError::Corrupt(format!(
                "CARRENC1 frame {frame_index} plaintext digest drifted from sealed per-frame digest"
            )));
        }

        let next_hasher = if let Some(existing) = &self.hasher {
            let mut updated = existing.clone();
            updated.update(plaintext_chunk);
            if is_final {
                let observed_sha256 = hex::encode(updated.clone().finalize());
                if observed_sha256 != self.seal.plaintext_sha256_hex {
                    self.finished = true;
                    return Err(PackError::Corrupt(
                        "plaintext stream digest drifted from sealed CARRENC1 header".to_owned(),
                    ));
                }
            }
            Some(updated)
        } else {
            None
        };

        let cipher = Aes256Gcm::new_from_slice(&*self.dek).map_err(|_| {
            self.finished = true;
            PackError::Corrupt("initialize AES-256-GCM cipher".to_owned())
        })?;
        let nonce_bytes = frame_nonce(frame_index);
        let aad = frame_aad(&self.header_bytes, frame_index, is_final);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext_chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                self.finished = true;
                PackError::Corrupt("AES-256-GCM frame encryption failed".to_owned())
            })?;
        self.hasher = next_hasher;
        self.next_frame_index += 1;
        if is_final {
            self.finished = true;
        }
        Ok(ciphertext)
    }

    /// Consumes the encryptor after all frames have been emitted and verified.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if the stream was incomplete or poisoned.
    pub fn finish(self) -> Result<CarrencHeader, PackError> {
        if !self.finished || self.next_frame_index != self.total_frames {
            return Err(PackError::Corrupt(
                "CARRENC1 stream encryptor finished before emitting all verified frames".to_owned(),
            ));
        }
        Ok(self.header)
    }
}

/// Parsed 64-byte `CARRENC1` envelope header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarrencHeader {
    /// 8-byte key identifier (`SHA256("carrack-key-id/v1" || master_key)[0..8]`).
    pub key_id: [u8; 8],
    /// 16-byte deterministic plaintext-bound salt.
    pub salt: [u8; 16],
    /// Total unencrypted payload length in bytes.
    pub plaintext_total_bytes: u64,
}

impl CarrencHeader {
    /// Returns the lowercase 16-hex-character `key_id`.
    #[must_use]
    pub fn key_id_hex(&self) -> String {
        hex::encode(self.key_id)
    }

    /// Serializes this header into its exact 64-byte wire representation.
    #[must_use]
    pub fn encode(&self) -> [u8; CARRENC1_HEADER_BYTES_USIZE] {
        let mut out = [0_u8; CARRENC1_HEADER_BYTES_USIZE];
        out[0..8].copy_from_slice(CARRENC1_MAGIC);
        out[8..10].copy_from_slice(&CARRENC1_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&CARRENC1_CIPHER_AES_256_GCM.to_le_bytes());
        out[12..16].copy_from_slice(&CARRENC1_FRAME_PLAINTEXT_BYTES.to_le_bytes());
        out[16..24].copy_from_slice(&self.key_id);
        out[24..40].copy_from_slice(&self.salt);
        out[40..48].copy_from_slice(&self.plaintext_total_bytes.to_le_bytes());
        // Bytes [48..64] are reserved zero.
        out
    }

    /// Decodes and strictly validates a 64-byte `CARRENC1` wire header.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if magic, version, cipher suite,
    /// frame size, or reserved zero bytes do not match `CARRENC1`.
    pub fn decode(bytes: &[u8; CARRENC1_HEADER_BYTES_USIZE]) -> Result<Self, PackError> {
        if &bytes[0..8] != CARRENC1_MAGIC
            || u16::from_le_bytes([bytes[8], bytes[9]]) != CARRENC1_VERSION
            || u16::from_le_bytes([bytes[10], bytes[11]]) != CARRENC1_CIPHER_AES_256_GCM
            || u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]])
                != CARRENC1_FRAME_PLAINTEXT_BYTES
            || bytes[48..64].iter().any(|byte| *byte != 0)
        {
            return Err(PackError::Corrupt(
                "unsupported or non-zero CARRENC1 fixed header".to_owned(),
            ));
        }
        let mut key_id = [0_u8; 8];
        key_id.copy_from_slice(&bytes[16..24]);
        let mut salt = [0_u8; 16];
        salt.copy_from_slice(&bytes[24..40]);
        let plaintext_total_bytes = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        Ok(Self {
            key_id,
            salt,
            plaintext_total_bytes,
        })
    }

    /// Total number of authenticated ciphertext frames (`>= 1`, even for 0-byte objects).
    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        carrenc1_frame_count(self.plaintext_total_bytes)
    }

    /// Total encoded ciphertext size in bytes including 64-byte header and all tags.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] on 64-bit arithmetic overflow.
    pub fn encoded_bytes(&self) -> Result<u64, PackError> {
        carrenc1_encoded_bytes(self.plaintext_total_bytes)
    }

    /// Returns `true` if `frame_index` is the final authenticated frame of this
    /// envelope.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `frame_index >= self.frame_count()`.
    pub fn is_final_frame(&self, frame_index: u64) -> Result<bool, PackError> {
        let total = self.frame_count();
        if frame_index >= total {
            return Err(PackError::InvalidInput(
                "CARRENC1 frame_index is outside header frame_count".to_owned(),
            ));
        }
        Ok(frame_index + 1 == total)
    }

    /// Returns the exact plaintext byte length required for `frame_index`.
    ///
    /// Non-final frames MUST contain exact `1,048,560` bytes; the final frame
    /// MUST contain exact `plaintext_total_bytes - frame_index * 1_048_560`
    /// bytes (`0` for an empty 0-byte object).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `frame_index >= self.frame_count()`.
    pub fn expected_frame_plaintext_bytes(&self, frame_index: u64) -> Result<usize, PackError> {
        let is_final = self.is_final_frame(frame_index)?;
        if !is_final {
            return Ok(CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE);
        }
        let prefix = frame_index
            .checked_mul(CARRENC1_FRAME_PLAINTEXT_BYTES_U64)
            .ok_or_else(|| PackError::InvalidInput("frame offset overflow".to_owned()))?;
        let remaining = self
            .plaintext_total_bytes
            .checked_sub(prefix)
            .ok_or_else(|| PackError::InvalidInput("frame remainder underflow".to_owned()))?;
        usize::try_from(remaining)
            .map_err(|error| PackError::InvalidInput(format!("frame length conversion: {error}")))
    }
}

/// Exact ciphertext frame window enclosing a plaintext `[start, end)` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrencFrameSpan {
    /// Zero-based first ciphertext frame index.
    pub first_frame: u64,
    /// Zero-based inclusive last ciphertext frame index.
    pub last_frame_inclusive: u64,
    /// Exact byte offset in the `.enc` object where `first_frame` begins.
    pub ciphertext_offset: u64,
    /// Exact total ciphertext bytes spanning `[first_frame ..= last_frame_inclusive]`.
    pub ciphertext_length: u64,
    /// Byte offset inside the decrypted `first_frame` where `plaintext_start` begins.
    pub slice_offset_in_first_frame: usize,
}

/// Number of authenticated frames for a plaintext object (`max(1, ceil(len / 1_048_560))`).
#[must_use]
pub const fn carrenc1_frame_count(plaintext_total_bytes: u64) -> u64 {
    if plaintext_total_bytes == 0 {
        1
    } else {
        plaintext_total_bytes.div_ceil(CARRENC1_FRAME_PLAINTEXT_BYTES_U64)
    }
}

/// Exact encoded byte length of a `CARRENC1` object for `plaintext_total_bytes`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] on overflow.
pub fn carrenc1_encoded_bytes(plaintext_total_bytes: u64) -> Result<u64, PackError> {
    let frames = carrenc1_frame_count(plaintext_total_bytes);
    let tag_bytes = frames
        .checked_mul(CARRENC1_TAG_BYTES)
        .ok_or_else(|| PackError::InvalidInput("CARRENC1 tag length overflow".to_owned()))?;
    CARRENC1_HEADER_BYTES
        .checked_add(plaintext_total_bytes)
        .and_then(|total| total.checked_add(tag_bytes))
        .ok_or_else(|| PackError::InvalidInput("CARRENC1 encoded length overflow".to_owned()))
}

/// Maximum plaintext byte length whose `CARRENC1` envelope fits within
/// `max_encoded_bytes` (e.g., `1 GiB` = `1_073_741_824` -> `1_073_725_376`).
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `max_encoded_bytes` cannot fit even
/// an empty `CARRENC1` object (`80` bytes).
pub fn carrenc1_max_plaintext_for_encoded_ceiling(
    max_encoded_bytes: u64,
) -> Result<u64, PackError> {
    let min_encoded = CARRENC1_HEADER_BYTES + CARRENC1_TAG_BYTES;
    if max_encoded_bytes < min_encoded {
        return Err(PackError::InvalidInput(
            "encoded ceiling is smaller than an empty CARRENC1 envelope".to_owned(),
        ));
    }
    let body_budget = max_encoded_bytes - CARRENC1_HEADER_BYTES;
    let full_frames = body_budget / CARRENC1_FRAME_CIPHERTEXT_BYTES;
    let remainder = body_budget % CARRENC1_FRAME_CIPHERTEXT_BYTES;
    let tail_plaintext = remainder.saturating_sub(CARRENC1_TAG_BYTES);
    full_frames
        .checked_mul(CARRENC1_FRAME_PLAINTEXT_BYTES_U64)
        .and_then(|bytes| bytes.checked_add(tail_plaintext))
        .ok_or_else(|| PackError::InvalidInput("CARRENC1 plaintext ceiling overflow".to_owned()))
}

/// Computes the exact ciphertext byte span enclosing plaintext `[start, end)`.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `start >= end` or `end > plaintext_total_bytes`.
pub fn carrenc1_frame_span_for_plaintext_range(
    plaintext_start: u64,
    plaintext_end: u64,
    plaintext_total_bytes: u64,
) -> Result<CarrencFrameSpan, PackError> {
    if plaintext_start >= plaintext_end || plaintext_end > plaintext_total_bytes {
        return Err(PackError::InvalidInput(
            "invalid plaintext range for CARRENC1 frame mapping".to_owned(),
        ));
    }
    let first_frame = plaintext_start / CARRENC1_FRAME_PLAINTEXT_BYTES_U64;
    let last_frame_inclusive = (plaintext_end - 1) / CARRENC1_FRAME_PLAINTEXT_BYTES_U64;
    let ciphertext_offset = CARRENC1_HEADER_BYTES
        .checked_add(
            first_frame
                .checked_mul(CARRENC1_FRAME_CIPHERTEXT_BYTES)
                .ok_or_else(|| PackError::InvalidInput("ciphertext offset overflow".to_owned()))?,
        )
        .ok_or_else(|| PackError::InvalidInput("ciphertext offset overflow".to_owned()))?;
    let total_encoded = carrenc1_encoded_bytes(plaintext_total_bytes)?;
    let last_frame_end = if last_frame_inclusive + 1 == carrenc1_frame_count(plaintext_total_bytes)
    {
        total_encoded
    } else {
        CARRENC1_HEADER_BYTES
            .checked_add(
                (last_frame_inclusive + 1)
                    .checked_mul(CARRENC1_FRAME_CIPHERTEXT_BYTES)
                    .ok_or_else(|| PackError::InvalidInput("ciphertext end overflow".to_owned()))?,
            )
            .ok_or_else(|| PackError::InvalidInput("ciphertext end overflow".to_owned()))?
    };
    let ciphertext_length = last_frame_end
        .checked_sub(ciphertext_offset)
        .ok_or_else(|| PackError::InvalidInput("ciphertext span underflow".to_owned()))?;
    let slice_offset_in_first_frame =
        usize::try_from(plaintext_start % CARRENC1_FRAME_PLAINTEXT_BYTES_U64).map_err(|error| {
            PackError::InvalidInput(format!("frame offset conversion: {error}"))
        })?;
    Ok(CarrencFrameSpan {
        first_frame,
        last_frame_inclusive,
        ciphertext_offset,
        ciphertext_length,
        slice_offset_in_first_frame,
    })
}

/// Encrypts a complete in-memory plaintext payload into a deterministic
/// `CARRENC1` envelope.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] on overflow or encryption failure.
pub fn encrypt_carrenc1_bytes(
    master_key: &ArchiveMasterKey,
    plaintext: &[u8],
) -> Result<(CarrencHeader, Vec<u8>), PackError> {
    // Fast path for an immutable `&[u8]` borrow (which cannot drift during
    // encryption): compute whole-object SHA-256 ONCE, derive header + DEK,
    // initialize AES-256-GCM once, and encrypt each frame slice directly.
    let plaintext_total_bytes = u64::try_from(plaintext.len()).map_err(|error| {
        PackError::InvalidInput(format!("plaintext length conversion: {error}"))
    })?;
    let plaintext_sha256_hex = hex::encode(Sha256::digest(plaintext));
    let header = master_key.build_header(&plaintext_sha256_hex, plaintext_total_bytes)?;
    let header_bytes = header.encode();
    let expected_encoded = usize::try_from(header.encoded_bytes()?)
        .map_err(|error| PackError::InvalidInput(format!("encoded length conversion: {error}")))?;
    let dek = master_key.derive_object_dek(&header.salt);
    let cipher = Aes256Gcm::new_from_slice(&*dek)
        .map_err(|_| PackError::Corrupt("initialize AES-256-GCM cipher".to_owned()))?;

    let mut output = Vec::with_capacity(expected_encoded);
    output.extend_from_slice(&header_bytes);

    let total_frames = header.frame_count();
    for frame_index in 0..total_frames {
        let is_final = frame_index + 1 == total_frames;
        let start = usize::try_from(frame_index * CARRENC1_FRAME_PLAINTEXT_BYTES_U64)
            .map_err(|error| PackError::InvalidInput(format!("frame start conversion: {error}")))?;
        let end = plaintext
            .len()
            .min(start.saturating_add(CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE));
        let chunk = if plaintext.is_empty() {
            &[][..]
        } else {
            &plaintext[start..end]
        };
        let nonce_bytes = frame_nonce(frame_index);
        let aad = frame_aad(&header_bytes, frame_index, is_final);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| PackError::Corrupt("AES-256-GCM frame encryption failed".to_owned()))?;
        output.extend_from_slice(&ciphertext);
    }
    debug_assert_eq!(output.len(), expected_encoded);
    Ok((header, output))
}

/// Decrypts and fully authenticates a complete in-memory `CARRENC1` envelope.
///
/// # Errors
///
/// Returns [`PackError::Corrupt`] if the header, key ID, encoded length, or
/// any frame authentication tag fails verification.
pub fn decrypt_carrenc1_bytes(
    master_key: &ArchiveMasterKey,
    ciphertext: &[u8],
) -> Result<(CarrencHeader, Vec<u8>), PackError> {
    if ciphertext.len() < CARRENC1_HEADER_BYTES_USIZE {
        return Err(PackError::Corrupt(
            "CARRENC1 envelope is shorter than its 64-byte header".to_owned(),
        ));
    }
    let header_bytes: [u8; CARRENC1_HEADER_BYTES_USIZE] = ciphertext[..CARRENC1_HEADER_BYTES_USIZE]
        .try_into()
        .map_err(|_| PackError::Corrupt("CARRENC1 header slice mismatch".to_owned()))?;
    let header = CarrencHeader::decode(&header_bytes)?;
    let cipher = CarrencFrameDecryptor::new(master_key, header.clone())?;
    let expected_encoded = header.encoded_bytes()?;
    let observed_encoded = u64::try_from(ciphertext.len())
        .map_err(|error| PackError::Corrupt(format!("ciphertext length conversion: {error}")))?;
    if observed_encoded != expected_encoded {
        return Err(PackError::Corrupt(
            "CARRENC1 encoded byte length does not match header plaintext_total_bytes".to_owned(),
        ));
    }
    let expected_plaintext = usize::try_from(header.plaintext_total_bytes)
        .map_err(|error| PackError::Corrupt(format!("plaintext length conversion: {error}")))?;
    let mut plaintext = Vec::with_capacity(expected_plaintext);
    let total_frames = header.frame_count();
    let frame_cipher_usize = usize::try_from(CARRENC1_FRAME_CIPHERTEXT_BYTES)
        .map_err(|error| PackError::Corrupt(format!("frame length conversion: {error}")))?;

    let mut cursor = CARRENC1_HEADER_BYTES_USIZE;
    for frame_index in 0..total_frames {
        let is_final = frame_index + 1 == total_frames;
        let end = if is_final {
            ciphertext.len()
        } else {
            cursor
                .checked_add(frame_cipher_usize)
                .ok_or_else(|| PackError::Corrupt("ciphertext cursor overflow".to_owned()))?
        };
        let plain_chunk = cipher.decrypt_frame(frame_index, &ciphertext[cursor..end])?;
        plaintext.extend_from_slice(&plain_chunk);
        cursor = end;
    }
    if plaintext.len() != expected_plaintext {
        return Err(PackError::Corrupt(
            "decrypted CARRENC1 length disagrees with header plaintext_total_bytes".to_owned(),
        ));
    }
    let plaintext_sha256 = crate::hash::body_sha256(&plaintext);
    let expected_salt = master_key.derive_salt(&plaintext_sha256, header.plaintext_total_bytes)?;
    if expected_salt != header.salt {
        return Err(PackError::Corrupt(
            "CARRENC1 header salt does not match deterministic plaintext digest".to_owned(),
        ));
    }
    Ok((header, plaintext))
}

/// Decrypts an exact plaintext `[plaintext_start, plaintext_end)` slice from
/// only the enclosing ciphertext frames fetched via HTTP Range reads, first
/// binding `header` to the expected `(expected_plaintext_sha256_hex,
/// expected_plaintext_total_bytes)` object identity.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] or [`PackError::Corrupt`] if the header
/// does not match the expected object digest/length, the frame bytes do not
/// match the computed [`CarrencFrameSpan`], key ID mismatches, or any enclosing
/// frame fails AES-256-GCM authentication.
/// Decrypts an exact plaintext `[plaintext_start, plaintext_end)` slice from
/// only the enclosing ciphertext frames, decrypting ONE `1 MiB` frame at a
/// time and delivering only each authenticated frame's overlapping bytes to
/// `sink` (no full-range intermediate plaintext buffer).
///
/// Each frame delivered to `sink` is independently authenticated by AES-256-GCM
/// against `header || frame_index || is_final` before its slice is emitted. If
/// a subsequent frame fails authentication, an error is returned immediately.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] or [`PackError::Corrupt`] if the header
/// does not match the expected object digest/length, the frame span disagrees
/// with `enclosing_ciphertext_frames`, any frame fails AES-256-GCM
/// authentication, or `sink` returns an error.
#[expect(
    clippy::too_many_arguments,
    reason = "range decryptor keeps archive key, expected object identity, byte bounds, and sink explicit"
)]
pub fn decrypt_carrenc1_plaintext_range_to_sink<F>(
    master_key: &ArchiveMasterKey,
    header: &CarrencHeader,
    expected_plaintext_sha256_hex: &str,
    expected_plaintext_total_bytes: u64,
    plaintext_start: u64,
    plaintext_end: u64,
    enclosing_ciphertext_frames: &[u8],
    mut sink: F,
) -> Result<(), PackError>
where
    F: FnMut(&[u8]) -> Result<(), PackError>,
{
    let cipher = CarrencFrameDecryptor::new(master_key, header.clone())?;
    cipher.verify_header_for(
        master_key,
        expected_plaintext_sha256_hex,
        expected_plaintext_total_bytes,
    )?;
    let span = carrenc1_frame_span_for_plaintext_range(
        plaintext_start,
        plaintext_end,
        header.plaintext_total_bytes,
    )?;
    let observed_len = u64::try_from(enclosing_ciphertext_frames.len())
        .map_err(|error| PackError::Corrupt(format!("ciphertext span conversion: {error}")))?;
    if observed_len != span.ciphertext_length {
        return Err(PackError::Corrupt(
            "supplied ciphertext frame bytes do not match expected CARRENC1 frame span".to_owned(),
        ));
    }
    let total_frames = header.frame_count();
    let frame_cipher_usize = usize::try_from(CARRENC1_FRAME_CIPHERTEXT_BYTES)
        .map_err(|error| PackError::Corrupt(format!("frame size conversion: {error}")))?;
    let wanted_len = usize::try_from(plaintext_end - plaintext_start)
        .map_err(|error| PackError::InvalidInput(format!("range length conversion: {error}")))?;

    let mut cursor = 0_usize;
    let mut emitted = 0_usize;
    for frame_index in span.first_frame..=span.last_frame_inclusive {
        let is_final = frame_index + 1 == total_frames;
        let end = if is_final {
            enclosing_ciphertext_frames.len()
        } else {
            cursor
                .checked_add(frame_cipher_usize)
                .ok_or_else(|| PackError::Corrupt("range cursor overflow".to_owned()))?
        };
        let plain = cipher.decrypt_frame(frame_index, &enclosing_ciphertext_frames[cursor..end])?;
        cursor = end;

        let slice_start = if frame_index == span.first_frame {
            span.slice_offset_in_first_frame
        } else {
            0
        };
        if slice_start > plain.len() {
            return Err(PackError::Corrupt(
                "decrypted CARRENC1 frame shorter than requested slice offset".to_owned(),
            ));
        }
        let remaining = wanted_len.saturating_sub(emitted);
        let take = remaining.min(plain.len() - slice_start);
        if take > 0 {
            sink(&plain[slice_start..slice_start + take])?;
            emitted += take;
        }
    }
    if emitted != wanted_len {
        return Err(PackError::Corrupt(
            "decrypted CARRENC1 frames shorter than requested plaintext range".to_owned(),
        ));
    }
    Ok(())
}

/// Decrypts an exact plaintext `[plaintext_start, plaintext_end)` slice into a
/// single pre-sized output buffer without retaining an extra full-range copy.
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] or [`PackError::Corrupt`] if the header
/// does not match the expected object digest/length, the frame span disagrees,
/// or any enclosing frame fails AES-256-GCM authentication.
pub fn decrypt_carrenc1_plaintext_range(
    master_key: &ArchiveMasterKey,
    header: &CarrencHeader,
    expected_plaintext_sha256_hex: &str,
    expected_plaintext_total_bytes: u64,
    plaintext_start: u64,
    plaintext_end: u64,
    enclosing_ciphertext_frames: &[u8],
) -> Result<Vec<u8>, PackError> {
    let wanted_len = plaintext_end
        .checked_sub(plaintext_start)
        .and_then(|len| usize::try_from(len).ok())
        .ok_or_else(|| PackError::InvalidInput("invalid plaintext range bounds".to_owned()))?;
    let mut output = Vec::with_capacity(wanted_len);
    decrypt_carrenc1_plaintext_range_to_sink(
        master_key,
        header,
        expected_plaintext_sha256_hex,
        expected_plaintext_total_bytes,
        plaintext_start,
        plaintext_end,
        enclosing_ciphertext_frames,
        |slice| {
            output.extend_from_slice(slice);
            Ok(())
        },
    )?;
    debug_assert_eq!(output.len(), wanted_len);
    Ok(output)
}

fn frame_nonce(frame_index: u64) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[4..12].copy_from_slice(&frame_index.to_be_bytes());
    nonce
}

fn frame_aad(
    header_bytes: &[u8; CARRENC1_HEADER_BYTES_USIZE],
    frame_index: u64,
    is_final: bool,
) -> [u8; 73] {
    let mut aad = [0_u8; 73];
    aad[0..64].copy_from_slice(header_bytes);
    aad[64..72].copy_from_slice(&frame_index.to_be_bytes());
    aad[72] = u8::from(is_final);
    aad
}

fn hmac_new(key: &[u8]) -> HmacSha256 {
    // HMAC-SHA-256 accepts keys of any length; new_from_slice is infallible.
    let Ok(mac) = <HmacSha256 as hmac::Mac>::new_from_slice(key) else {
        unreachable!("HMAC-SHA-256 accepts any key length");
    };
    mac
}

/// RFC 5869 HKDF-SHA-256 producing a 32-byte key (single expand block `T(1)`).
fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let effective_salt = if salt.is_empty() {
        &[0_u8; 32][..]
    } else {
        salt
    };
    let mut extract = hmac_new(effective_salt);
    extract.update(ikm);
    let mut prk_raw = extract.finalize().into_bytes();
    let mut prk = Zeroizing::new([0_u8; 32]);
    prk.copy_from_slice(&prk_raw);
    prk_raw.zeroize();

    let mut expand = hmac_new(&*prk);
    expand.update(info);
    expand.update(&[1_u8]);
    let mut okm_raw = expand.finalize().into_bytes();
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(&okm_raw);
    okm_raw.zeroize();
    out
}

fn decode_sha256_32(name: &str, hex_value: &str) -> Result<[u8; 32], PackError> {
    validate_sha256(name, hex_value)?;
    let decoded = hex::decode(hex_value)
        .map_err(|error| PackError::InvalidInput(format!("decode {name}: {error}")))?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| PackError::InvalidInput(format!("{name} must decode to 32 bytes")))
}

/// Exact per-frame encryption parameters for an external or async `CARRENC1`
/// AES-256-GCM backend (such as Cloudflare Workers `WebCrypto` `SubtleCrypto`).
///
/// All fields are private so callers cannot forge mismatched
/// `(frame_index, nonce, aad)` tuples (`H4`). Specs can only be produced from a
/// bound [`CarrencExternalEncryptSession`] or [`CarrencHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrencFrameEncryptSpec {
    frame_index: u64,
    plaintext_offset: u64,
    plaintext_len: usize,
    is_final: bool,
    nonce: [u8; 12],
    aad: [u8; 73],
}

impl CarrencFrameEncryptSpec {
    /// Zero-based sequential frame index.
    #[must_use]
    pub const fn frame_index(&self) -> u64 {
        self.frame_index
    }

    /// Exact plaintext byte offset (`frame_index * 1_048_560`).
    #[must_use]
    pub const fn plaintext_offset(&self) -> u64 {
        self.plaintext_offset
    }

    /// Exact plaintext length required for this frame (`0..=1_048_560`).
    #[must_use]
    pub const fn plaintext_len(&self) -> usize {
        self.plaintext_len
    }

    /// Whether this frame is the final authenticated frame of the envelope.
    #[must_use]
    pub const fn is_final(&self) -> bool {
        self.is_final
    }

    /// Deterministic 12-byte AES-256-GCM nonce (`[0,0,0,0] || u64_be(frame_index)`).
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }

    /// Exact 73-byte authenticated additional data
    /// (`header_64B || u64_be(frame_index) || is_final_u8`).
    #[must_use]
    pub const fn aad(&self) -> &[u8; 73] {
        &self.aad
    }
}

impl CarrencHeader {
    /// Derives the canonical [`CarrencFrameEncryptSpec`] for `frame_index`
    /// directly from this `CARRENC1` header.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `frame_index >= self.frame_count()`.
    pub fn derive_frame_encrypt_spec(
        &self,
        frame_index: u64,
    ) -> Result<CarrencFrameEncryptSpec, PackError> {
        let is_final = self.is_final_frame(frame_index)?;
        let plaintext_len = self.expected_frame_plaintext_bytes(frame_index)?;
        let plaintext_offset = frame_index
            .checked_mul(CARRENC1_FRAME_PLAINTEXT_BYTES_U64)
            .ok_or_else(|| PackError::InvalidInput("frame plaintext offset overflow".to_owned()))?;
        let header_bytes = self.encode();
        Ok(CarrencFrameEncryptSpec {
            frame_index,
            plaintext_offset,
            plaintext_len,
            is_final,
            nonce: frame_nonce(frame_index),
            aad: frame_aad(&header_bytes, frame_index, is_final),
        })
    }

    /// Re-derives the canonical spec from `(self, spec.frame_index())` and
    /// rejects any cross-session or mismatched spec (`H4`).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `spec` does not match the canonical
    /// spec derived from this header.
    pub fn verify_frame_encrypt_spec(
        &self,
        spec: &CarrencFrameEncryptSpec,
    ) -> Result<CarrencFrameEncryptSpec, PackError> {
        let canonical = self
            .derive_frame_encrypt_spec(spec.frame_index)
            .map_err(|error| PackError::Corrupt(error.to_string()))?;
        if *spec != canonical {
            return Err(PackError::Corrupt(format!(
                "frame {} encrypt spec does not match bound CARRENC1 header/nonce/AAD",
                spec.frame_index
            )));
        }
        Ok(canonical)
    }
}

/// Deterministic `CARRENC1` key/header session for external or async AES-256-GCM
/// engines (`WebCrypto` `SubtleCrypto` on `wasm32` or native Rust in tests).
///
/// Centralizes all key-derivation, header serialization, nonce, AAD, and frame
/// geometry rules inside `carrack-backup-pack` so Workers `WebCrypto` and native
/// Rust can never diverge. Zeroizes its derived DEK on drop and never exposes
/// raw DEK bytes to caller code; implements neither `Debug`, `Clone`, nor
/// `Serialize`.
pub struct CarrencExternalEncryptSession {
    seal: VerifiedSourceSeal,
    header: CarrencHeader,
    header_bytes: [u8; CARRENC1_HEADER_BYTES_USIZE],
    dek: Zeroizing<[u8; 32]>,
    total_frames: u64,
}

impl CarrencExternalEncryptSession {
    /// Derives the deterministic `CARRENC1` header and per-object 32-byte DEK
    /// strictly from a commitment-verified [`VerifiedSourceSeal`].
    ///
    /// Gating construction on [`VerifiedSourceSeal`] preserves the nonce-reuse
    /// invariant: every frame's SHA-256 MUST match `seal.frame_sha256(frame_index)`
    /// BEFORE AES-256-GCM can encrypt bytes under `(DEK, nonce)`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `seal` is malformed.
    pub fn new(master_key: &ArchiveMasterKey, seal: VerifiedSourceSeal) -> Result<Self, PackError> {
        let header =
            master_key.build_header(seal.plaintext_sha256_hex(), seal.plaintext_total_bytes())?;
        let header_bytes = header.encode();
        let dek = master_key.derive_object_dek(&header.salt);
        let total_frames = header.frame_count();
        Ok(Self {
            seal,
            header,
            header_bytes,
            dek,
            total_frames,
        })
    }

    /// Returns the commitment-verified [`VerifiedSourceSeal`] bound to this session.
    #[must_use]
    pub const fn seal(&self) -> &VerifiedSourceSeal {
        &self.seal
    }

    /// Returns the parsed `CARRENC1` header bound to this session.
    #[must_use]
    pub const fn header(&self) -> &CarrencHeader {
        &self.header
    }

    /// Returns the exact 64-byte serialized `CARRENC1` wire header.
    #[must_use]
    pub const fn header_bytes(&self) -> &[u8; CARRENC1_HEADER_BYTES_USIZE] {
        &self.header_bytes
    }

    /// Imports this session's derived 32-byte DEK directly into Cloudflare
    /// Workers `WebCrypto` `SubtleCrypto` as a non-extractable encrypt-only
    /// `AES-GCM` `CryptoKey` without ever exposing raw DEK bytes to callers (`H4`).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `SubtleCrypto.importKey` fails to start.
    #[cfg(all(feature = "webcrypto", target_arch = "wasm32"))]
    pub fn import_webcrypto_encrypt_key_promise(
        &self,
        subtle: &web_sys::SubtleCrypto,
    ) -> Result<js_sys::Promise, PackError> {
        use wasm_bindgen::JsValue;

        let alg = js_sys::Object::new();
        js_sys::Reflect::set(
            &alg,
            &JsValue::from_str("name"),
            &JsValue::from_str("AES-GCM"),
        )
        .map_err(|_| PackError::Corrupt("construct WebCrypto AES-GCM key algorithm".to_owned()))?;
        let usages = js_sys::Array::new();
        usages.push(&JsValue::from_str("encrypt"));
        let raw_key = js_sys::Uint8Array::from(self.dek.as_slice());
        subtle
            .import_key_with_object("raw", raw_key.as_ref(), &alg, false, usages.as_ref())
            .map_err(|_| PackError::Corrupt("SubtleCrypto.importKey call failed".to_owned()))
    }

    /// Builds an owned, zeroize-on-drop native [`CarrencNativeFrameCipher`] bound
    /// to this session's [`VerifiedSourceSeal`], [`CarrencHeader`], and derived DEK.
    #[must_use]
    pub fn to_native_cipher(&self) -> CarrencNativeFrameCipher {
        CarrencNativeFrameCipher {
            seal: self.seal.clone(),
            header: self.header.clone(),
            dek: Zeroizing::new(*self.dek),
        }
    }

    /// Total number of authenticated ciphertext frames (`>= 1`).
    #[must_use]
    pub const fn total_frames(&self) -> u64 {
        self.total_frames
    }

    /// Returns exact nonce, AAD, plaintext offset, and length for `frame_index`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `frame_index >= total_frames`.
    pub fn frame_spec(&self, frame_index: u64) -> Result<CarrencFrameEncryptSpec, PackError> {
        self.header.derive_frame_encrypt_spec(frame_index)
    }

    /// Verifies `SHA-256(plaintext) == seal.frame_sha256(frame_index)` BEFORE
    /// running AES-256-GCM encryption so drifted or forged bytes can NEVER be
    /// encrypted under a deterministic `(DEK, nonce)`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `frame_index` is out of bounds,
    /// `plaintext.len()` disagrees with `spec.plaintext_len()`, or the frame
    /// digest disagrees with the bound [`VerifiedSourceSeal`].
    pub fn verify_frame_plaintext(
        &self,
        frame_index: u64,
        plaintext: &[u8],
    ) -> Result<CarrencFrameEncryptSpec, PackError> {
        let spec = self.frame_spec(frame_index)?;
        if plaintext.len() != spec.plaintext_len {
            return Err(PackError::Corrupt(format!(
                "frame {frame_index} plaintext length {} disagrees with expected {}",
                plaintext.len(),
                spec.plaintext_len
            )));
        }
        self.seal.verify_frame_plaintext(frame_index, plaintext)?;
        Ok(spec)
    }

    /// Verifies `plaintext` against [`VerifiedSourceSeal`] and encrypts one
    /// frame using native Rust AES-256-GCM.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if frame verification or AES-256-GCM
    /// encryption fails.
    pub fn encrypt_frame_native(
        &self,
        frame_index: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PackError> {
        let spec = self.verify_frame_plaintext(frame_index, plaintext)?;
        let cipher = Aes256Gcm::new_from_slice(&*self.dek)
            .map_err(|_| PackError::Corrupt("initialize AES-256-GCM cipher".to_owned()))?;
        cipher
            .encrypt(
                Nonce::from_slice(&spec.nonce),
                Payload {
                    msg: plaintext,
                    aad: &spec.aad,
                },
            )
            .map_err(|_| PackError::Corrupt("AES-256-GCM frame encryption failed".to_owned()))
    }
}

/// Owned, zeroize-on-drop native AES-256-GCM frame encryptor permanently bound
/// to one [`VerifiedSourceSeal`], its [`CarrencHeader`], and its derived
/// 32-byte `CARRENC1` DEK.
///
/// Always re-derives `(nonce, aad)` from `(header, spec.frame_index())`, rejects
/// cross-session specs, and verifies `SHA-256(plaintext) == seal.frame_sha256`
/// BEFORE invoking AES-256-GCM (`H4`).
pub struct CarrencNativeFrameCipher {
    seal: VerifiedSourceSeal,
    header: CarrencHeader,
    dek: Zeroizing<[u8; 32]>,
}

impl CarrencNativeFrameCipher {
    /// Verifies `spec` against the bound [`CarrencHeader`], verifies `plaintext`
    /// against the bound [`VerifiedSourceSeal`], and encrypts one frame using
    /// internally re-derived `(nonce, aad)` (`H4`).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `spec` does not belong to this header,
    /// `plaintext` disagrees with `spec.plaintext_len()` or `VerifiedSourceSeal`,
    /// or AES-256-GCM fails.
    pub fn encrypt_frame(
        &self,
        spec: &CarrencFrameEncryptSpec,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PackError> {
        let canonical = self.header.verify_frame_encrypt_spec(spec)?;
        if plaintext.len() != canonical.plaintext_len {
            return Err(PackError::Corrupt(format!(
                "frame {} plaintext length {} disagrees with expected {}",
                canonical.frame_index,
                plaintext.len(),
                canonical.plaintext_len
            )));
        }
        self.seal
            .verify_frame_plaintext(canonical.frame_index, plaintext)?;
        let cipher = Aes256Gcm::new_from_slice(&*self.dek)
            .map_err(|_| PackError::Corrupt("initialize AES-256-GCM cipher".to_owned()))?;
        cipher
            .encrypt(
                Nonce::from_slice(&canonical.nonce),
                Payload {
                    msg: plaintext,
                    aad: &canonical.aad,
                },
            )
            .map_err(|_| PackError::Corrupt("AES-256-GCM frame encryption failed".to_owned()))
    }
}

/// One frame ciphertext contribution to a multipart upload part (`E2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrencFrameCipherSlice {
    /// Zero-based `CARRENC1` frame index.
    pub frame_index: u64,
    /// Zero-based byte offset of this frame's plaintext within the source object.
    pub plaintext_offset: u64,
    /// Exact plaintext length of this frame (`0..=1_048_560`).
    pub plaintext_len: usize,
    /// Whether this frame is the final frame of the `CARRENC1` envelope.
    pub is_final: bool,
    /// Inclusive start byte offset inside this frame's ciphertext (`0..frame_cipher_len`).
    pub cipher_slice_start: usize,
    /// Exclusive end byte offset inside this frame's ciphertext (`1..=frame_cipher_len`).
    pub cipher_slice_end: usize,
}

/// Exact deterministic byte composition of one multipart ciphertext part (`E2`).
///
/// Concatenating the optional `header_slice` followed by every `frame_slices`
/// contribution yields the exact wire bytes for `part_number`, preserving
/// bit-for-bit parity across header-only parts, split frames, exact multiples,
/// short tails, and empty inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarrencCipherPartPlan {
    /// One-based S3/R2 multipart part number (`1..=10_000`).
    pub part_number: u16,
    /// Zero-based byte offset in the complete `CARRENC1` ciphertext stream.
    pub ciphertext_offset: u64,
    /// Exact byte length of this part (`>= 1`).
    pub ciphertext_len: u64,
    /// Optional byte slice `[start..end)` of the 64-byte `CARRENC1` header.
    pub header_slice: Option<(usize, usize)>,
    /// Ordered frame ciphertext slices contributing to this part.
    pub frame_slices: Vec<CarrencFrameCipherSlice>,
}

/// Plans exact multipart ciphertext byte slices for a `CARRENC1` envelope of
/// `plaintext_total_bytes` split into parts of `part_size_bytes` (`E2`).
///
/// Supports every boundary shape required by `E2`:
/// - header-only parts (when `part_size_bytes <= 64`),
/// - split-frame boundaries (where the 64-byte header shifts frames across
///   multipart part boundaries),
/// - exact frame and part multiples,
/// - short-tail final frames and parts, and
/// - empty `0`-byte plaintext inputs (`80`-byte ciphertext envelope).
///
/// # Errors
///
/// Returns [`PackError::InvalidInput`] if `part_size_bytes == 0`, arithmetic
/// overflows, or the resulting part count exceeds [`MAX_CARRENC1_CIPHER_PARTS`].
pub fn plan_carrenc1_cipher_parts(
    plaintext_total_bytes: u64,
    part_size_bytes: u64,
) -> Result<Vec<CarrencCipherPartPlan>, PackError> {
    if part_size_bytes == 0 {
        return Err(PackError::InvalidInput(
            "part_size_bytes must be positive".to_owned(),
        ));
    }
    let total_encoded = carrenc1_encoded_bytes(plaintext_total_bytes)?;
    let part_count = total_encoded.div_ceil(part_size_bytes);
    let max_parts = u64::try_from(MAX_CARRENC1_CIPHER_PARTS).unwrap_or(10_000);
    if part_count == 0 || part_count > max_parts {
        return Err(PackError::InvalidInput(format!(
            "CARRENC1 multipart count {part_count} exceeds limit {MAX_CARRENC1_CIPHER_PARTS}"
        )));
    }
    let total_frames = carrenc1_frame_count(plaintext_total_bytes);
    let mut plans = Vec::with_capacity(
        usize::try_from(part_count)
            .map_err(|error| PackError::InvalidInput(format!("part count conversion: {error}")))?,
    );

    for part_idx in 0..part_count {
        let part_start = part_idx
            .checked_mul(part_size_bytes)
            .ok_or_else(|| PackError::InvalidInput("part offset overflow".to_owned()))?;
        let part_end = part_start
            .saturating_add(part_size_bytes)
            .min(total_encoded);
        let part_len = part_end - part_start;

        let header_slice = if part_start < CARRENC1_HEADER_BYTES {
            let start = usize::try_from(part_start)
                .map_err(|_| PackError::InvalidInput("header start conversion".to_owned()))?;
            let end = usize::try_from(part_end.min(CARRENC1_HEADER_BYTES))
                .map_err(|_| PackError::InvalidInput("header end conversion".to_owned()))?;
            Some((start, end))
        } else {
            None
        };

        let mut frame_slices = Vec::new();
        if part_end > CARRENC1_HEADER_BYTES {
            let body_start = part_start.saturating_sub(CARRENC1_HEADER_BYTES);
            let body_end = part_end - CARRENC1_HEADER_BYTES;
            let first_frame = body_start / CARRENC1_FRAME_CIPHERTEXT_BYTES;
            let last_frame = (body_end - 1) / CARRENC1_FRAME_CIPHERTEXT_BYTES;

            for frame_index in first_frame..=last_frame {
                let is_final = frame_index + 1 == total_frames;
                let frame_cipher_start = frame_index
                    .checked_mul(CARRENC1_FRAME_CIPHERTEXT_BYTES)
                    .ok_or_else(|| {
                    PackError::InvalidInput("frame offset overflow".to_owned())
                })?;
                let plaintext_offset = frame_index
                    .checked_mul(CARRENC1_FRAME_PLAINTEXT_BYTES_U64)
                    .ok_or_else(|| {
                        PackError::InvalidInput("frame plaintext offset overflow".to_owned())
                    })?;
                let plaintext_len_u64 = if is_final {
                    plaintext_total_bytes - plaintext_offset
                } else {
                    CARRENC1_FRAME_PLAINTEXT_BYTES_U64
                };
                let frame_cipher_len = plaintext_len_u64 + CARRENC1_TAG_BYTES;
                let frame_cipher_end = frame_cipher_start + frame_cipher_len;

                let slice_start = body_start.max(frame_cipher_start) - frame_cipher_start;
                let slice_end = body_end.min(frame_cipher_end) - frame_cipher_start;
                frame_slices.push(CarrencFrameCipherSlice {
                    frame_index,
                    plaintext_offset,
                    plaintext_len: usize::try_from(plaintext_len_u64).map_err(|_| {
                        PackError::InvalidInput("frame plaintext length conversion".to_owned())
                    })?,
                    is_final,
                    cipher_slice_start: usize::try_from(slice_start).map_err(|_| {
                        PackError::InvalidInput("frame cipher slice start conversion".to_owned())
                    })?,
                    cipher_slice_end: usize::try_from(slice_end).map_err(|_| {
                        PackError::InvalidInput("frame cipher slice end conversion".to_owned())
                    })?,
                });
            }
        }

        let part_number = u16::try_from(part_idx + 1)
            .map_err(|error| PackError::InvalidInput(format!("part number conversion: {error}")))?;
        plans.push(CarrencCipherPartPlan {
            part_number,
            ciphertext_offset: part_start,
            ciphertext_len: part_len,
            header_slice,
            frame_slices,
        });
    }

    Ok(plans)
}
