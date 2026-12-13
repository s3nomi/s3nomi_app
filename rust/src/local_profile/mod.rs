//! Pure-Rust local vault posture codecs: `.s3nomi-kit` / `s3nomi-kit-v1:` /
//! `s3nomi://claim/v1#` (`kit_codec`) and Argon2id + ChaCha20-Poly1305 `.s3nomi-profile.v3`
//! with `COMPILED_SECURITY_EPOCH` anti-downgrade protection (`sealed_profile`) (`33.1`).
//!
//! Zero upward dependencies on `crate::api`.

pub mod kit_codec;
pub mod sealed_profile;

pub use kit_codec::*;
pub use sealed_profile::*;

#[cfg(test)]
mod tests;
