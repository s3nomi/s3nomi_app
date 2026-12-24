//! Compromise-proof 2-of-2 split-trust hybrid post-quantum self-updater (`Ed25519 + FIPS 204
//! ML-DSA-65` offline root + Autonomi `Pointer` witness + pure-Rust TOCTOU-free FD extraction) (`39.2`).

pub mod apk;
pub mod extract;
pub mod manifest;
pub mod verify;

#[cfg(test)]
pub(crate) mod tests;

pub use apk::*;
pub use extract::*;
pub(crate) use manifest::is_store_build_env_value;
pub use manifest::*;
pub use verify::*;
