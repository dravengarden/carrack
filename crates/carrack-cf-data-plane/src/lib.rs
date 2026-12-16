//! Shared Cloudflare backup data-plane contracts, `WebCrypto` `CARRENC1` streaming
//! cipher, `K1` P-256 keyring attestation, Control capability grants, signed Crypto
//! seal receipts, S3 create-only multipart signing, `V1`/`V2`/`D4.6`/`G5` sink
//! byte-mover contracts, and signed Byte-Mover verification receipts.
//!
//! This crate intentionally contains ZERO Control D1 bindings and ZERO `#[event]`
//! entrypoints so `carrack-control-worker`, `carrack-crypto-worker`, and
//! `carrack-byte-mover-worker` can share one canonical protocol while maintaining
//! strict `D1` runtime and credential isolation.

pub mod attempt_grant;
pub mod auth;
pub mod carrenc1_webcrypto;
pub mod crypto_keyring_attestation;
pub mod crypto_seal_receipt;
pub mod s3_create_only;
pub mod sink_byte_movers;
pub mod sink_receipt;
pub mod sink_scrub_receipt;

pub mod worker_stream;
