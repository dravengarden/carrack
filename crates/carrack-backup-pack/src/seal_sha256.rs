//! SHA-256 backend for the streaming pack seal and frame checks.
//!
//! The Crypto Worker opts into workerd's synchronous native crypto API.
//! Native binaries and other Wasm runtimes retain Rust SHA-256.

#[cfg(not(all(target_arch = "wasm32", feature = "workerd-hashing")))]
mod backend {
    use sha2::{Digest as _, Sha256};

    /// Streaming SHA-256.
    pub struct SealSha256(Sha256);

    impl Default for SealSha256 {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SealSha256 {
        /// Starts an empty hash.
        #[must_use]
        pub fn new() -> Self {
            Self(Sha256::new())
        }

        /// Adds bytes.
        pub fn update(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }

        /// Returns the digest.
        #[must_use]
        pub fn finalize(self) -> [u8; 32] {
            self.0.finalize().into()
        }

        pub(crate) fn finalize_reset(&mut self) -> [u8; 32] {
            self.0.finalize_reset().into()
        }

        /// Hashes one byte string.
        #[must_use]
        pub fn digest(bytes: &[u8]) -> [u8; 32] {
            Sha256::digest(bytes).into()
        }
    }
}

#[cfg(all(target_arch = "wasm32", feature = "workerd-hashing"))]
mod backend {
    use js_sys::Uint8Array;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        type NativeCrypto;
        type NativeHash;

        #[wasm_bindgen(js_namespace = process, js_name = getBuiltinModule)]
        fn get_builtin_module(name: &str) -> NativeCrypto;

        #[wasm_bindgen(method, js_name = createHash)]
        fn create_hash(this: &NativeCrypto, algorithm: &str) -> NativeHash;

        #[wasm_bindgen(method, js_name = update)]
        fn update(this: &NativeHash, bytes: &Uint8Array);

        #[wasm_bindgen(method, js_name = digest)]
        fn digest(this: &NativeHash) -> Uint8Array;
    }

    const CHUNK_BYTES: u32 = 1024 * 1024;

    thread_local! {
        static CRYPTO_MODULE: NativeCrypto = get_builtin_module("node:crypto");
        static HASH_INPUT: Uint8Array = Uint8Array::new_with_length(CHUNK_BYTES);
    }

    /// Streaming SHA-256 computed by workerd.
    pub struct SealSha256(NativeHash);

    impl Default for SealSha256 {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SealSha256 {
        /// Starts an empty hash.
        #[must_use]
        pub fn new() -> Self {
            Self(CRYPTO_MODULE.with(|crypto| crypto.create_hash("sha256")))
        }

        /// Adds bytes.
        pub fn update(&mut self, bytes: &[u8]) {
            // Native Hash.update consumes its argument synchronously. The JS
            // scratch view never crosses an await or backs an outgoing body.
            HASH_INPUT.with(|buffer| {
                for chunk in bytes.chunks(CHUNK_BYTES as usize) {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "a chunk is at most CHUNK_BYTES, which is a u32"
                    )]
                    let view = buffer.subarray(0, chunk.len() as u32);
                    view.copy_from(chunk);
                    self.0.update(&view);
                    view.fill(0, 0, view.length());
                }
            });
        }

        /// Returns the digest.
        #[must_use]
        pub fn finalize(self) -> [u8; 32] {
            let mut digest = [0; 32];
            self.0.digest().copy_to(&mut digest);
            digest
        }

        pub(crate) fn finalize_reset(&mut self) -> [u8; 32] {
            std::mem::take(self).finalize()
        }

        /// Hashes one byte string.
        #[must_use]
        pub fn digest(bytes: &[u8]) -> [u8; 32] {
            let mut hash = Self::new();
            hash.update(bytes);
            hash.finalize()
        }
    }
}

pub use backend::SealSha256;
