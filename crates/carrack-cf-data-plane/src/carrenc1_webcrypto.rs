//! Rust-Wasm `WebCrypto` `CARRENC1` streaming cipher and fused single-pass
//! pack seal-encrypt-digest pipeline (`E2`, `E3`, `R3`).
//!
//! On `wasm32-unknown-unknown` (Cloudflare Workers), AES-256-GCM frame
//! encryption executes natively inside `web_sys::SubtleCrypto` (`BoringSSL`
//! hardware AES-GCM, ~3 ms CPU/MiB fused) using a non-extractable `CryptoKey`
//! imported once per pack via [`CarrencExternalEncryptSession::import_webcrypto_encrypt_key_promise`].
//! All key derivation, header encoding, nonce/AAD construction, frame
//! boundaries, and `R3` pack verification remain single-sourced in
//! `carrack-backup-pack`.

use std::fmt;
use std::future::Future;

use carrack_backup_pack::{
    ArchiveMasterKey, CarrencExternalEncryptSession, CarrencFrameEncryptSpec,
    CarrencNativeFrameCipher, FrozenPackManifest, FusedSealEncryptCoordinator,
    FusedSealEncryptReceipt, MAX_CARRENC1_CIPHER_PARTS, VerifiedSealFrame, VerifiedSourceSeal,
};

#[cfg(target_arch = "wasm32")]
use carrack_backup_pack::{CARRENC1_FRAME_PLAINTEXT_BYTES, CarrencFrameDecryptor, CarrencHeader};
#[cfg(target_arch = "wasm32")]
use js_sys::{Object, Reflect, Uint8Array};
#[cfg(target_arch = "wasm32")]
use web_sys::{CryptoKey, SubtleCrypto, WorkerGlobalScope};
#[cfg(target_arch = "wasm32")]
use worker::wasm_bindgen::{JsCast as _, JsValue};
#[cfg(target_arch = "wasm32")]
use worker::wasm_bindgen_futures::JsFuture;

/// Error returned by the fused streaming seal-and-encrypt pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSealError(pub String);

impl fmt::Display for StreamSealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StreamSealError {}

/// A verified cipher's frame output. The Rust bytes remain the input to the
/// canonical seal coordinator, while the Worker writer may reuse the original
/// JS-owned encrypted buffer instead of copying the frame back into JS.
pub struct EncryptedFrameBytes {
    bytes: Vec<u8>,
    #[cfg(target_arch = "wasm32")]
    native: Option<Uint8Array>,
}

/// Async per-frame AES-256-GCM cipher bound to one derived `CARRENC1` DEK.
pub trait CarrencFrameCipher {
    /// Encrypts one exact plaintext frame using internally derived nonce and AAD verified against `spec`,
    /// returning `plaintext.len() + 16` ciphertext+tag bytes.
    fn encrypt_frame(
        &self,
        spec: &CarrencFrameEncryptSpec,
        plaintext: &[u8],
    ) -> impl Future<Output = Result<Vec<u8>, StreamSealError>>;

    /// Encrypts a frame already verified by the fused seal coordinator.
    fn encrypt_verified_frame(
        &self,
        frame: &VerifiedSealFrame,
    ) -> impl Future<Output = Result<Vec<u8>, StreamSealError>> {
        self.encrypt_frame(frame.spec(), frame.plaintext())
    }

    /// Returns the same canonical cipher bytes with an optional native
    /// buffer for zero-extra-copy Worker writes.
    fn encrypt_verified_frame_for_sink(
        &self,
        frame: &VerifiedSealFrame,
    ) -> impl Future<Output = Result<EncryptedFrameBytes, StreamSealError>> {
        async {
            Ok(EncryptedFrameBytes {
                bytes: self.encrypt_verified_frame(frame).await?,
                #[cfg(target_arch = "wasm32")]
                native: None,
            })
        }
    }
}

/// Pull-based async stream of raw `CARRPKV2` staging pack chunks (e.g., 4 MiB
/// BYOB `readAtLeast` reads from R2).
pub trait PlaintextChunkSource {
    /// Returns the next contiguous chunk, or `Ok(None)` at clean EOF.
    fn next_chunk(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>, StreamSealError>>;
}

/// Multipart ciphertext output sink (e.g., R2 Worker binding multipart upload
/// targeting a fresh attempt-unique ciphertext key `E1`).
pub trait CiphertextMultipartSink {
    /// Opens one contiguous part with an exact wire length (`1..=10_000`).
    fn begin_part(
        &mut self,
        part_number: u16,
        length: usize,
    ) -> impl Future<Output = Result<(), StreamSealError>>;

    /// Writes a slice of the current part, awaiting backpressure before returning.
    fn write_part_chunk(
        &mut self,
        bytes: &[u8],
    ) -> impl Future<Output = Result<(), StreamSealError>>;

    /// Writes the original JS-owned subview from the cipher, whose exact
    /// Rust copy has already been recorded by the seal coordinator. Native
    /// views are immutable for the duration of the awaited write.
    #[cfg(target_arch = "wasm32")]
    fn write_native_part_chunk(
        &mut self,
        bytes: &[u8],
        _native: Uint8Array,
    ) -> impl Future<Output = Result<(), StreamSealError>> {
        self.write_part_chunk(bytes)
    }

    /// Finishes the current part and checks the storage acknowledgement.
    fn finish_part(&mut self) -> impl Future<Output = Result<(), StreamSealError>>;

    /// Completes the multipart upload ONLY after `R3` seal verification passes.
    fn complete(&mut self) -> impl Future<Output = Result<(), StreamSealError>>;

    /// Aborts the incomplete multipart upload on any verification, I/O, or
    /// eviction failure so unpublished ciphertext is never committed.
    fn abort(&mut self) -> impl Future<Output = ()>;
}

/// Hardware-backed Cloudflare Workers `WebCrypto` AES-256-GCM frame cipher.
///
/// Imports the derived 32-byte DEK once as a non-extractable, encrypt-only
/// `CryptoKey` and executes `SubtleCrypto.encrypt` per `CARRENC1` frame.
#[cfg(target_arch = "wasm32")]
pub struct WebCryptoCarrencCipher {
    subtle: SubtleCrypto,
    key: CryptoKey,
    seal: VerifiedSourceSeal,
    header: CarrencHeader,
    plaintext_buffer: Uint8Array,
}

#[cfg(target_arch = "wasm32")]
impl WebCryptoCarrencCipher {
    /// Imports a 32-byte `CARRENC1` DEK directly from a
    /// [`VerifiedSourceSeal`]-bound session into `SubtleCrypto` as a
    /// non-extractable encrypt-only `AES-GCM` `CryptoKey` without ever exposing
    /// raw DEK bytes, and retains the bound seal + header to verify every frame
    /// BEFORE encryption (`H4`).
    ///
    /// # Errors
    ///
    /// Returns [`StreamSealError`] if `WorkerGlobalScope.crypto.subtle` is
    /// unavailable or `importKey` rejects the key.
    pub async fn import_from_session(
        session: &CarrencExternalEncryptSession,
    ) -> Result<Self, StreamSealError> {
        let global: WorkerGlobalScope = js_sys::global().unchecked_into();
        let crypto = global
            .crypto()
            .map_err(|_| StreamSealError("WorkerGlobalScope.crypto unavailable".to_owned()))?;
        let subtle = crypto.subtle();

        let promise = session
            .import_webcrypto_encrypt_key_promise(&subtle)
            .map_err(|error| StreamSealError(error.to_string()))?;
        let imported = JsFuture::from(promise)
            .await
            .map_err(|_| StreamSealError("SubtleCrypto.importKey rejected".to_owned()))?;
        let key = imported.dyn_into::<CryptoKey>().map_err(|_| {
            StreamSealError("SubtleCrypto.importKey did not return CryptoKey".to_owned())
        })?;
        Ok(Self {
            subtle,
            key,
            seal: session.seal().clone(),
            header: session.header().clone(),
            plaintext_buffer: Uint8Array::new_with_length(CARRENC1_FRAME_PLAINTEXT_BYTES),
        })
    }
}

#[cfg(target_arch = "wasm32")]
impl CarrencFrameCipher for WebCryptoCarrencCipher {
    async fn encrypt_frame(
        &self,
        spec: &CarrencFrameEncryptSpec,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StreamSealError> {
        // H4: Re-derive canonical (nonce, aad) from the bound header AND verify
        // SHA-256(plaintext) against VerifiedSourceSeal BEFORE SubtleCrypto.encrypt,
        // protecting both the fused coordinator path and E2 parallel-part paths.
        let canonical = self
            .header
            .verify_frame_encrypt_spec(spec)
            .map_err(|error| StreamSealError(error.to_string()))?;
        if plaintext.len() != canonical.plaintext_len() {
            return Err(StreamSealError(format!(
                "frame {} plaintext length {} disagrees with expected {}",
                canonical.frame_index(),
                plaintext.len(),
                canonical.plaintext_len()
            )));
        }
        self.seal
            .verify_frame_plaintext(canonical.frame_index(), plaintext)
            .map_err(|error| StreamSealError(error.to_string()))?;
        self.encrypt_checked_view(&canonical, plaintext)
            .await
            .map(|view| view.to_vec())
    }

    async fn encrypt_verified_frame(
        &self,
        frame: &VerifiedSealFrame,
    ) -> Result<Vec<u8>, StreamSealError> {
        self.encrypt_verified_frame_for_sink(frame)
            .await
            .map(|frame| frame.bytes)
    }

    async fn encrypt_verified_frame_for_sink(
        &self,
        frame: &VerifiedSealFrame,
    ) -> Result<EncryptedFrameBytes, StreamSealError> {
        let canonical = self
            .header
            .verify_frame_encrypt_spec(frame.spec())
            .map_err(|error| StreamSealError(error.to_string()))?;
        // Even a frame verified by another coordinator must match this key
        // session's pinned frame digest before using its nonce.
        if self.seal.frame_sha256(canonical.frame_index()) != Some(frame.sha256()) {
            return Err(StreamSealError(format!(
                "frame {} is not verified for the cipher's source seal",
                canonical.frame_index()
            )));
        }
        let native = self
            .encrypt_checked_view(&canonical, frame.plaintext())
            .await?;
        Ok(EncryptedFrameBytes {
            bytes: native.to_vec(),
            native: Some(native),
        })
    }
}

#[cfg(target_arch = "wasm32")]
impl WebCryptoCarrencCipher {
    async fn encrypt_checked_view(
        &self,
        canonical: &CarrencFrameEncryptSpec,
        plaintext: &[u8],
    ) -> Result<Uint8Array, StreamSealError> {
        let params = Object::new();
        let iv = Uint8Array::from(canonical.nonce().as_slice());
        let aad = Uint8Array::from(canonical.aad().as_slice());
        Reflect::set(
            &params,
            &JsValue::from_str("name"),
            &JsValue::from_str("AES-GCM"),
        )
        .and_then(|_| Reflect::set(&params, &JsValue::from_str("iv"), &iv))
        .and_then(|_| Reflect::set(&params, &JsValue::from_str("additionalData"), &aad))
        .and_then(|_| {
            Reflect::set(
                &params,
                &JsValue::from_str("tagLength"),
                &JsValue::from_f64(128.0),
            )
        })
        .map_err(|_| StreamSealError("construct WebCrypto AesGcmParams".to_owned()))?;

        let length = u32::try_from(plaintext.len())
            .map_err(|_| StreamSealError("WebCrypto plaintext length overflow".to_owned()))?;
        let plain_u8 = self.plaintext_buffer.subarray(0, length);
        plain_u8.copy_from(plaintext);
        // SubtleCrypto takes a synchronous copy of the BufferSource before
        // returning its Promise. Clear the scratch view before any suspension.
        let encryption = self
            .subtle
            .encrypt_with_object_and_js_u8_array(&params, &self.key, &plain_u8);
        plain_u8.fill(0, 0, length);
        let promise = encryption
            .map_err(|_| StreamSealError("SubtleCrypto.encrypt call failed".to_owned()))?;
        let buffer = JsFuture::from(promise)
            .await
            .map_err(|_| StreamSealError("SubtleCrypto.encrypt rejected".to_owned()))?;
        let out_u8 = Uint8Array::new(&buffer);
        if usize::try_from(out_u8.byte_length()).ok() != plaintext.len().checked_add(16) {
            return Err(StreamSealError(
                "WebCrypto ciphertext frame length mismatch".into(),
            ));
        }
        Ok(out_u8)
    }
}

/// Hardware-backed Cloudflare Workers `WebCrypto` AES-256-GCM frame decryptor
/// for routine streaming restores (`D1`, `D2`, `D6`).
#[cfg(target_arch = "wasm32")]
pub struct WebCryptoCarrencDecryptor {
    subtle: SubtleCrypto,
    key: CryptoKey,
    header: CarrencHeader,
}

#[cfg(target_arch = "wasm32")]
impl WebCryptoCarrencDecryptor {
    /// Imports the derived DEK once as a non-extractable, decrypt-only `WebCrypto` `CryptoKey`.
    ///
    /// # Errors
    ///
    /// Returns [`StreamSealError`] if `SubtleCrypto` is unavailable or `importKey` fails.
    pub async fn from_decryptor(
        decryptor: &CarrencFrameDecryptor,
    ) -> Result<Self, StreamSealError> {
        let global: WorkerGlobalScope = js_sys::global().unchecked_into();
        let subtle = global
            .crypto()
            .map_err(|_| StreamSealError("missing global crypto object".to_owned()))?
            .subtle();
        let promise = decryptor
            .import_webcrypto_decrypt_key_promise(&subtle)
            .map_err(|error| StreamSealError(error.to_string()))?;
        let key_js = JsFuture::from(promise)
            .await
            .map_err(|_| StreamSealError("SubtleCrypto.importKey rejected".to_owned()))?;
        let key: CryptoKey = key_js
            .dyn_into()
            .map_err(|_| StreamSealError("imported WebCrypto key is not a CryptoKey".to_owned()))?;
        Ok(Self {
            subtle,
            key,
            header: decryptor.header().clone(),
        })
    }

    /// Decrypts and authenticates one exact `CARRENC1` ciphertext frame using hardware AES-256-GCM.
    ///
    /// # Errors
    ///
    /// Returns [`StreamSealError`] if frame geometry disagrees or AES-GCM tag authentication fails.
    pub async fn decrypt_frame(
        &self,
        frame_index: u64,
        ciphertext_chunk: &[u8],
    ) -> Result<Vec<u8>, StreamSealError> {
        let spec = self
            .header
            .derive_frame_encrypt_spec(frame_index)
            .map_err(|error| StreamSealError(error.to_string()))?;
        let expected_cipher_len = spec
            .plaintext_len()
            .checked_add(16)
            .ok_or_else(|| StreamSealError("ciphertext frame length overflow".to_owned()))?;
        if ciphertext_chunk.len() != expected_cipher_len {
            return Err(StreamSealError(
                "ciphertext frame length disagrees with CARRENC1 header geometry".to_owned(),
            ));
        }

        let params = Object::new();
        let iv = Uint8Array::from(spec.nonce().as_slice());
        let aad = Uint8Array::from(spec.aad().as_slice());
        Reflect::set(
            &params,
            &JsValue::from_str("name"),
            &JsValue::from_str("AES-GCM"),
        )
        .and_then(|_| Reflect::set(&params, &JsValue::from_str("iv"), &iv))
        .and_then(|_| Reflect::set(&params, &JsValue::from_str("additionalData"), &aad))
        .and_then(|_| {
            Reflect::set(
                &params,
                &JsValue::from_str("tagLength"),
                &JsValue::from_f64(128.0),
            )
        })
        .map_err(|_| StreamSealError("construct WebCrypto AesGcmParams".to_owned()))?;

        let cipher_u8 = Uint8Array::from(ciphertext_chunk);
        let promise = self
            .subtle
            .decrypt_with_object_and_js_u8_array(&params, &self.key, &cipher_u8)
            .map_err(|_| StreamSealError("SubtleCrypto.decrypt call failed".to_owned()))?;
        let buffer = JsFuture::from(promise).await.map_err(|_| {
            StreamSealError("CARRENC1 WebCrypto frame authentication failed".to_owned())
        })?;
        let out_u8 = Uint8Array::new(&buffer);
        let mut plaintext = vec![0_u8; usize::try_from(out_u8.byte_length()).unwrap_or(0)];
        out_u8.copy_to(&mut plaintext);
        Ok(plaintext)
    }
}

/// Native Rust AES-256-GCM frame cipher implementing [`CarrencFrameCipher`] for
/// deterministic host-side conformance and eviction tests.
pub struct NativeCarrencCipher {
    inner: CarrencNativeFrameCipher,
}

impl NativeCarrencCipher {
    /// Builds a native AES-256-GCM frame cipher bound to a
    /// [`VerifiedSourceSeal`]-verified session.
    #[must_use]
    pub fn from_session(session: &CarrencExternalEncryptSession) -> Self {
        Self {
            inner: session.to_native_cipher(),
        }
    }
}

impl CarrencFrameCipher for NativeCarrencCipher {
    async fn encrypt_frame(
        &self,
        spec: &CarrencFrameEncryptSpec,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StreamSealError> {
        self.inner
            .encrypt_frame(spec, plaintext)
            .map_err(|error| StreamSealError(error.to_string()))
    }
}

/// Runs one fused single-pass `CARRPKV2` seal + `CARRENC1` encryption +
/// ciphertext-digest pipeline over `source` and writes exact multipart parts of
/// `part_size_bytes` to `sink` (`D3`, `R3`, `E2`, `E3`).
///
/// Guarantees:
/// - `sink.complete()` is called ONLY AFTER [`FusedSealEncryptCoordinator::finish`]
///   passes every `R3` pack/member/footer/trailer/whole-pack digest check;
/// - any source error, truncation/eviction, `R3` mismatch, cipher failure, or
///   part-upload failure immediately calls `sink.abort()` and returns an error.
///
/// # Errors
///
/// Returns [`StreamSealError`] if inputs are invalid, `R3` verification fails,
/// the source stream truncates/errors, encryption fails, or multipart I/O fails.
#[expect(
    clippy::too_many_arguments,
    reason = "fused stream pipeline keeps key, manifest, bounds, part sizing, and I/O adapters explicit"
)]
pub async fn seal_and_encrypt_pack_stream<S, K, C, F>(
    master_key: &ArchiveMasterKey,
    object_kind: &str,
    manifest: FrozenPackManifest,
    source_seal: VerifiedSourceSeal,
    max_pack_bytes: u64,
    max_footer_bytes: u64,
    part_size_bytes: usize,
    source: &mut S,
    sink: &mut K,
    build_cipher: F,
) -> Result<FusedSealEncryptReceipt, StreamSealError>
where
    S: PlaintextChunkSource,
    K: CiphertextMultipartSink,
    C: CarrencFrameCipher,
    F: AsyncFnOnce(&CarrencExternalEncryptSession) -> Result<C, StreamSealError>,
{
    if part_size_bytes == 0 {
        return Err(StreamSealError(
            "part_size_bytes must be positive".to_owned(),
        ));
    }
    let mut coord = FusedSealEncryptCoordinator::new(
        master_key,
        object_kind,
        manifest,
        source_seal,
        max_pack_bytes,
        max_footer_bytes,
    )
    .map_err(|error| StreamSealError(error.to_string()))?;

    let part_size = u64::try_from(part_size_bytes)
        .map_err(|_| StreamSealError("part_size_bytes conversion overflow".to_owned()))?;
    let expected_parts = coord.encoded_bytes().div_ceil(part_size);
    if expected_parts == 0
        || expected_parts > u64::try_from(MAX_CARRENC1_CIPHER_PARTS).unwrap_or(10_000)
    {
        return Err(StreamSealError(format!(
            "planned multipart count {expected_parts} exceeds S3/R2 limit {MAX_CARRENC1_CIPHER_PARTS}"
        )));
    }

    let mut parts = CiphertextPartCursor {
        part_size,
        object_remaining: coord.encoded_bytes(),
        part_remaining: 0,
        next_part_number: 1,
    };
    let mut header = Some(*coord.header_bytes());
    let result = async {
        let cipher = build_cipher(coord.session()).await?;
        while let Some(chunk) = source.next_chunk().await? {
            let ready_frames = coord
                .push_plaintext_chunk(&chunk)
                .map_err(|error| StreamSealError(error.to_string()))?;
            for frame in ready_frames {
                let ct = cipher.encrypt_verified_frame_for_sink(&frame).await?;
                coord
                    .record_ciphertext_frame(frame.spec().frame_index(), &ct.bytes)
                    .map_err(|error| StreamSealError(error.to_string()))?;
                // The first frame must pass source verification before opening an upload.
                if let Some(header) = header.take() {
                    parts.write(&header, sink, None).await?;
                }
                parts.write(&ct.bytes, sink, Some(&ct)).await?;
            }
        }

        // A completed UploadPart is not a published object. Check exact length
        // and the verified plaintext seal before dispatching the object commit.
        let receipt = coord
            .finish()
            .map_err(|error| StreamSealError(error.to_string()))?;
        if parts.object_remaining != 0 {
            return Err(StreamSealError("short ciphertext stream".to_owned()));
        }
        sink.complete().await?;
        Ok(receipt)
    }
    .await;

    if result.is_err() {
        sink.abort().await;
    }
    result
}

struct CiphertextPartCursor {
    part_size: u64,
    object_remaining: u64,
    part_remaining: usize,
    next_part_number: u16,
}

impl CiphertextPartCursor {
    async fn write<K: CiphertextMultipartSink>(
        &mut self,
        mut bytes: &[u8],
        sink: &mut K,
        frame: Option<&EncryptedFrameBytes>,
    ) -> Result<(), StreamSealError> {
        #[cfg(not(target_arch = "wasm32"))]
        let _ = frame;
        #[cfg(target_arch = "wasm32")]
        let mut native_offset = 0_u32;
        while !bytes.is_empty() {
            if self.part_remaining == 0 {
                if self.object_remaining == 0 {
                    return Err(StreamSealError("long ciphertext stream".to_owned()));
                }
                self.part_remaining = usize::try_from(self.part_size.min(self.object_remaining))
                    .map_err(|_| StreamSealError("ciphertext part length overflow".to_owned()))?;
                sink.begin_part(self.next_part_number, self.part_remaining)
                    .await?;
                self.next_part_number += 1; // At most 10,000 parts, checked before opening the sink.
            }
            let take = self.part_remaining.min(bytes.len());
            let (chunk, rest) = bytes.split_at(take);
            #[cfg(target_arch = "wasm32")]
            {
                if let Some(native) = frame.and_then(|frame| frame.native.as_ref()) {
                    let end = native_offset
                        .checked_add(u32::try_from(take).map_err(|_| {
                            StreamSealError("native ciphertext chunk length overflow".into())
                        })?)
                        .ok_or_else(|| {
                            StreamSealError("native ciphertext offset overflow".into())
                        })?;
                    sink.write_native_part_chunk(chunk, native.subarray(native_offset, end))
                        .await?;
                    native_offset = end;
                } else {
                    sink.write_part_chunk(chunk).await?;
                }
            }
            #[cfg(not(target_arch = "wasm32"))]
            sink.write_part_chunk(chunk).await?;
            bytes = rest;
            self.part_remaining -= take;
            self.object_remaining -= take as u64;
            if self.part_remaining == 0 {
                sink.finish_part().await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use carrack_backup_pack::{
        MAX_CLOUDFLARE_SEAL_PACK_BYTES, PackFooter, PackFooterMember, RAW_PACK_FOOTER_SCHEMA,
        RAW_PACK_FORMAT_REVISION, RAW_PACK_HEADER_BYTES, RAW_PACK_TRAILER_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES, decrypt_carrenc1_bytes, encrypt_carrenc1_bytes,
    };
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut pinned = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("in-memory test future yielded Pending"),
        }
    }
    use sha2::{Digest as _, Sha256};

    struct VecChunkSource {
        data: Vec<u8>,
        cursor: usize,
        chunk_size: usize,
        evict_after_bytes: Option<usize>,
    }

    impl PlaintextChunkSource for VecChunkSource {
        async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, StreamSealError> {
            if let Some(limit) = self.evict_after_bytes
                && self.cursor >= limit
            {
                return Err(StreamSealError(format!(
                    "simulated Worker eviction at byte {limit}"
                )));
            }
            if self.cursor >= self.data.len() {
                return Ok(None);
            }
            let mut end = (self.cursor + self.chunk_size).min(self.data.len());
            if let Some(limit) = self.evict_after_bytes {
                end = end.min(limit);
            }
            let slice = self.data[self.cursor..end].to_vec();
            self.cursor = end;
            Ok(Some(slice))
        }
    }

    struct MemoryMultipartSink {
        parts: Vec<(u16, Vec<u8>)>,
        current: Option<(u16, usize, Vec<u8>)>,
        fail_on_part: Option<u16>,
        fail_on_complete: bool,
        completed: bool,
        aborted: bool,
    }

    impl MemoryMultipartSink {
        fn new() -> Self {
            Self {
                parts: Vec::new(),
                current: None,
                fail_on_part: None,
                fail_on_complete: false,
                completed: false,
                aborted: false,
            }
        }

        fn concatenated(&self) -> Vec<u8> {
            let mut out = Vec::new();
            for (_, bytes) in &self.parts {
                out.extend_from_slice(bytes);
            }
            out
        }
    }

    impl CiphertextMultipartSink for MemoryMultipartSink {
        async fn begin_part(
            &mut self,
            part_number: u16,
            length: usize,
        ) -> Result<(), StreamSealError> {
            if self.fail_on_part == Some(part_number) {
                return Err(StreamSealError(format!(
                    "simulated R2 multipart failure on part {part_number}"
                )));
            }
            assert!(self.current.is_none());
            self.current = Some((part_number, length, Vec::new()));
            Ok(())
        }

        async fn write_part_chunk(&mut self, bytes: &[u8]) -> Result<(), StreamSealError> {
            self.current
                .as_mut()
                .expect("open part")
                .2
                .extend_from_slice(bytes);
            Ok(())
        }

        async fn finish_part(&mut self) -> Result<(), StreamSealError> {
            let (number, length, bytes) = self.current.take().expect("open part");
            assert_eq!(length, bytes.len());
            self.parts.push((number, bytes));
            Ok(())
        }

        async fn complete(&mut self) -> Result<(), StreamSealError> {
            if self.fail_on_complete {
                return Err(StreamSealError(
                    "simulated R2 multipart complete failure".to_owned(),
                ));
            }
            self.completed = true;
            Ok(())
        }

        async fn abort(&mut self) {
            self.aborted = true;
        }
    }

    fn build_test_pack(members: &[(&str, &str, Vec<u8>)]) -> (Vec<u8>, FrozenPackManifest) {
        let mut header = [0_u8; 32];
        header[..8].copy_from_slice(b"CARRPKV2");
        header[8..10].copy_from_slice(&2_u16.to_le_bytes());
        header[10..12].copy_from_slice(&32_u16.to_le_bytes());

        let mut pack = Vec::new();
        pack.extend_from_slice(&header);

        let mut footer_members = Vec::with_capacity(members.len());
        let mut frozen_members = Vec::with_capacity(members.len());
        let mut member_bytes = 0_u64;
        for (member_id, logical_path, body) in members {
            let offset = u64::try_from(pack.len()).expect("offset");
            let length = u64::try_from(body.len()).expect("length");
            let sha256 = hex::encode(Sha256::digest(body));
            let path_digest = hex::encode(Sha256::digest(logical_path.as_bytes()));
            pack.extend_from_slice(body);
            footer_members.push(PackFooterMember {
                logical_member_id: (*member_id).to_owned(),
                logical_path_digest: path_digest.clone(),
                offset,
                length,
                sha256: sha256.clone(),
                encoding: None,
            });
            frozen_members.push(carrack_backup_pack::FrozenPackMember {
                logical_member_id: (*member_id).to_owned(),
                logical_path_digest: path_digest,
                length,
                sha256,
                encoding: None,
            });
            member_bytes += length;
        }

        let footer_offset = u64::try_from(pack.len()).expect("footer offset");
        let footer = PackFooter {
            schema: RAW_PACK_FOOTER_SCHEMA.to_owned(),
            format_revision: RAW_PACK_FORMAT_REVISION.to_owned(),
            header_bytes: RAW_PACK_HEADER_BYTES,
            member_bytes,
            members: footer_members,
        };
        let footer_json = serde_json::to_vec(&footer).expect("footer json");
        let footer_len = u64::try_from(footer_json.len()).expect("footer len");
        let footer_hash = Sha256::digest(&footer_json);
        pack.extend_from_slice(&footer_json);

        let total_pack_bytes =
            u64::try_from(pack.len()).expect("pack len") + RAW_PACK_TRAILER_BYTES;
        let mut trailer = [0_u8; 96];
        trailer[..8].copy_from_slice(b"CARRTRL2");
        trailer[8..10].copy_from_slice(&2_u16.to_le_bytes());
        trailer[10..12].copy_from_slice(&96_u16.to_le_bytes());
        trailer[16..24].copy_from_slice(&footer_offset.to_le_bytes());
        trailer[24..32].copy_from_slice(&footer_len.to_le_bytes());
        trailer[32..40].copy_from_slice(&total_pack_bytes.to_le_bytes());
        trailer[40..72].copy_from_slice(&footer_hash);
        pack.extend_from_slice(&trailer);

        let manifest = FrozenPackManifest {
            wire_version: None,
            expected_pack_bytes: total_pack_bytes,
            expected_pack_sha256: hex::encode(Sha256::digest(&pack)),
            members: frozen_members,
        };
        (pack, manifest)
    }

    #[test]
    fn fused_stream_matches_monolithic_carrenc1_across_split_frame_multiparts() {
        let master_key = ArchiveMasterKey::from_bytes([0x55_u8; 32]);
        let member_a: Vec<u8> = (0..700_000)
            .map(|i| u8::try_from((i * 19 + 5) % 256).expect("byte"))
            .collect();
        let member_b: Vec<u8> = (0..500_000)
            .map(|i| u8::try_from((i * 37 + 11) % 256).expect("byte"))
            .collect();
        let (pack, manifest) = build_test_pack(&[
            ("m-1", "dataset/a.zst", member_a),
            ("m-2", "dataset/b.zst", member_b),
        ]);
        let (expected_header, expected_ct) =
            encrypt_carrenc1_bytes(&master_key, &pack).expect("monolithic");
        let expected_ct_sha = hex::encode(Sha256::digest(&expected_ct));

        // Test split-frame multipart sizes (including 512 KiB and 1 MiB where the 64B header shifts frames).
        let encoded_len = expected_ct.len();
        for (read_chunk, part_size) in [
            (4 * 1024 * 1024, 524_288),
            (65_536, 1_048_576),
            (65_536, encoded_len - 1),
            (65_536, encoded_len),
            (65_536, 256 * 1024 * 1024),
        ] {
            let mut source = VecChunkSource {
                data: pack.clone(),
                cursor: 0,
                chunk_size: read_chunk,
                evict_after_bytes: None,
            };
            let mut sink = MemoryMultipartSink::new();
            let receipt = block_on(seal_and_encrypt_pack_stream(
                &master_key,
                "pack",
                manifest.clone(),
                VerifiedSourceSeal::from_in_memory_bytes(&pack).expect("seal"),
                MAX_CLOUDFLARE_SEAL_PACK_BYTES,
                WORKER_MAX_RECOVERY_FOOTER_BYTES,
                part_size,
                &mut source,
                &mut sink,
                async |session| Ok(NativeCarrencCipher::from_session(session)),
            ))
            .expect("fused stream");

            assert!(sink.completed);
            assert!(!sink.aborted);
            assert_eq!(receipt.header, expected_header);
            assert_eq!(receipt.cipher_sha256, expected_ct_sha);
            assert_eq!(sink.parts.len(), encoded_len.div_ceil(part_size));
            let combined = sink.concatenated();
            assert_eq!(combined, expected_ct);
            let (_, plain) = decrypt_carrenc1_bytes(&master_key, &combined).expect("decrypt");
            assert_eq!(plain, pack);
        }
    }

    #[test]
    fn e3_eviction_and_io_failures_abort_multipart_and_never_complete() {
        let master_key = ArchiveMasterKey::from_bytes([0x77_u8; 32]);
        let (pack, manifest) = build_test_pack(&[
            ("m-1", "dataset/a.zst", vec![0xab_u8; 600_000]),
            ("m-2", "dataset/b.zst", vec![0xcd_u8; 600_000]),
        ]);

        // Eviction mid-header, mid-member-0, mid-member-1, mid-footer, mid-trailer.
        for evict_at in [
            16_usize,
            100_000,
            900_000,
            pack.len() - 120,
            pack.len() - 16,
        ] {
            let mut source = VecChunkSource {
                data: pack.clone(),
                cursor: 0,
                chunk_size: 65_536,
                evict_after_bytes: Some(evict_at),
            };
            let mut sink = MemoryMultipartSink::new();
            let res = block_on(seal_and_encrypt_pack_stream(
                &master_key,
                "pack",
                manifest.clone(),
                VerifiedSourceSeal::from_in_memory_bytes(&pack).expect("seal"),
                MAX_CLOUDFLARE_SEAL_PACK_BYTES,
                WORKER_MAX_RECOVERY_FOOTER_BYTES,
                524_288,
                &mut source,
                &mut sink,
                async |session| Ok(NativeCarrencCipher::from_session(session)),
            ));
            assert!(res.is_err(), "eviction at {evict_at} must fail");
            assert!(sink.aborted, "eviction at {evict_at} must abort sink");
            assert!(
                !sink.completed,
                "eviction at {evict_at} must never complete"
            );
        }

        // Silent truncation (clean EOF before pack_bytes) MUST abort and never complete.
        let mut trunc_source = VecChunkSource {
            data: pack[..pack.len() - 1].to_vec(),
            cursor: 0,
            chunk_size: 262_144,
            evict_after_bytes: None,
        };
        let mut trunc_sink = MemoryMultipartSink::new();
        assert!(
            block_on(seal_and_encrypt_pack_stream(
                &master_key,
                "pack",
                manifest.clone(),
                VerifiedSourceSeal::from_in_memory_bytes(&pack).expect("seal"),
                MAX_CLOUDFLARE_SEAL_PACK_BYTES,
                WORKER_MAX_RECOVERY_FOOTER_BYTES,
                524_288,
                &mut trunc_source,
                &mut trunc_sink,
                async |session| Ok(NativeCarrencCipher::from_session(session)),
            ))
            .is_err()
        );
        assert!(trunc_sink.aborted);
        assert!(!trunc_sink.completed);

        // Sink failure mid-upload (part 2) and on complete MUST abort and never complete.
        for (fail_part, fail_complete) in [(Some(1), false), (Some(2), false), (None, true)] {
            let mut source = VecChunkSource {
                data: pack.clone(),
                cursor: 0,
                chunk_size: 262_144,
                evict_after_bytes: None,
            };
            let mut sink = MemoryMultipartSink::new();
            sink.fail_on_part = fail_part;
            sink.fail_on_complete = fail_complete;
            assert!(
                block_on(seal_and_encrypt_pack_stream(
                    &master_key,
                    "pack",
                    manifest.clone(),
                    VerifiedSourceSeal::from_in_memory_bytes(&pack).expect("seal"),
                    MAX_CLOUDFLARE_SEAL_PACK_BYTES,
                    WORKER_MAX_RECOVERY_FOOTER_BYTES,
                    524_288,
                    &mut source,
                    &mut sink,
                    async |session| Ok(NativeCarrencCipher::from_session(session)),
                ))
                .is_err()
            );
            assert!(sink.aborted);
            assert!(!sink.completed);
        }
    }

    #[test]
    fn h4_drifted_staging_bytes_fail_before_any_ciphertext_emitted() {
        let master_key = ArchiveMasterKey::from_bytes([0x88_u8; 32]);
        let (pack, manifest) = build_test_pack(&[
            ("m-1", "dataset/a.zst", vec![0xaa_u8; 700_000]),
            ("m-2", "dataset/b.zst", vec![0xbb_u8; 500_000]),
        ]);
        let seal = VerifiedSourceSeal::from_in_memory_bytes(&pack).expect("seal");

        // Flip 1 byte in frame 0 while preserving exact pack length and manifest claims!
        let mut drifted = pack;
        drifted[100] ^= 0x01;
        let mut source = VecChunkSource {
            data: drifted,
            cursor: 0,
            chunk_size: 4 * 1024 * 1024,
            evict_after_bytes: None,
        };
        let mut sink = MemoryMultipartSink::new();
        let res = block_on(seal_and_encrypt_pack_stream(
            &master_key,
            "pack",
            manifest,
            seal,
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
            524_288,
            &mut source,
            &mut sink,
            async |session| Ok(NativeCarrencCipher::from_session(session)),
        ));
        assert!(res.is_err(), "drifted frame MUST fail before AES-GCM");
        assert!(sink.aborted);
        assert!(!sink.completed);
        assert!(
            sink.parts.is_empty(),
            "ZERO ciphertext parts may be uploaded when frame 0 fails VerifiedSourceSeal"
        );
    }
}
