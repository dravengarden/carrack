//! SHA-256 backend for the streaming pack seal and frame checks.
//!
//! The Crypto Worker opts into workerd's synchronous native crypto API.
//! Native binaries and other Wasm runtimes retain Rust SHA-256.

#[cfg(not(all(target_arch = "wasm32", feature = "workerd-hashing")))]
mod backend {
    use sha2::{Digest as _, Sha256};

    pub(crate) struct SealSha256(Sha256);

    impl SealSha256 {
        pub(crate) fn new() -> Self {
            Self(Sha256::new())
        }

        pub(crate) fn update(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }

        pub(crate) fn finalize(self) -> [u8; 32] {
            self.0.finalize().into()
        }

        pub(crate) fn finalize_reset(&mut self) -> [u8; 32] {
            self.0.finalize_reset().into()
        }

        pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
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

    pub(crate) struct SealSha256(NativeHash);

    impl SealSha256 {
        pub(crate) fn new() -> Self {
            Self(CRYPTO_MODULE.with(|crypto| crypto.create_hash("sha256")))
        }

        pub(crate) fn update(&mut self, bytes: &[u8]) {
            // Native Hash.update consumes its argument synchronously. The JS
            // scratch view never crosses an await or backs an outgoing body.
            HASH_INPUT.with(|buffer| {
                for chunk in bytes.chunks(CHUNK_BYTES as usize) {
                    let view = buffer.subarray(0, chunk.len() as u32);
                    view.copy_from(chunk);
                    self.0.update(&view);
                    view.fill(0, 0, view.length());
                }
            });
        }

        pub(crate) fn finalize(self) -> [u8; 32] {
            let mut digest = [0; 32];
            self.0.digest().copy_to(&mut digest);
            digest
        }

        pub(crate) fn finalize_reset(&mut self) -> [u8; 32] {
            std::mem::replace(self, Self::new()).finalize()
        }

        pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
            let mut hash = Self::new();
            hash.update(bytes);
            hash.finalize()
        }
    }
}

pub(crate) use backend::SealSha256;
