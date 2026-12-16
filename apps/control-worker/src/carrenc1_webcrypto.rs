//! Re-exports the canonical `WebCrypto` `CARRENC1` streaming cipher and fused
//! seal-encrypt pipeline from [`carrack_cf_data_plane::carrenc1_webcrypto`].

#[cfg(target_arch = "wasm32")]
pub use carrack_cf_data_plane::carrenc1_webcrypto::WebCryptoCarrencCipher;
pub use carrack_cf_data_plane::carrenc1_webcrypto::{
    CarrencFrameCipher, CiphertextMultipartSink, NativeCarrencCipher, PlaintextChunkSource,
    StreamSealError, seal_and_encrypt_pack_stream,
};
