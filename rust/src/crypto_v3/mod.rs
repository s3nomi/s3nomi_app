//! Version 3 (`S3N\x03`) zero-knowledge cryptographic engine (`30.9`).
//!
//! Provides domain-separated per-tenant Argon2id (`64 MiB`, `t = 3`, `p = 1`) and keyed BLAKE3 KDFs,
//! 32-byte `EnvelopeHeaderV3` wire framing and $O(1)$ `V3WireLayout` range geometry, unified
//! single-chunk and multi-chunk ChaCha20-Poly1305 STREAM AEAD sealing/opening (`37B` per-chunk AAD),
//! and per-bucket `.s3nomi-vault-canary.v3` salted trailer codecs with zero upward dependency on
//! `crate::api`.

pub mod bip39;
pub mod canary;
pub mod datamap_seal;
pub mod entropy;
pub mod header;
pub mod kdf;
pub mod mlock_secret;
pub mod object_bind;
pub mod path_siv;
pub mod stream_aead;
pub mod vault_epoch;

pub use bip39::*;
pub use canary::*;
pub use datamap_seal::*;
pub use entropy::*;
pub use header::*;
pub use kdf::*;
pub use mlock_secret::*;
pub use object_bind::*;
pub use path_siv::*;
pub use stream_aead::*;
pub use vault_epoch::*;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod proptests;
#[cfg(test)]
mod tests;
