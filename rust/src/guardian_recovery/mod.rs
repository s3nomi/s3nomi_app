//! Zero-custody Family Guardian Recovery (`S3G\x01` `GF(2^8)` Shamir capsules, printable
//! ISO/IEC 18004 Alphanumeric QR fridge sheets, and fresh-nonce `K_rec`-sealed `.s3nomi-manifest.v3`
//! rescue bundles) (`40.1`).
//!
//! Pure-Rust domain engine with zero upward dependencies on `crate::api` UI layers, zero lookup
//! tables in field arithmetic (cache-timing resistant), and deterministic `Zeroize` / `Zeroizing`
//! scrubbing of recovery keys and vault credentials.

pub mod codec;
pub mod gf256;
pub mod manifest_bundle;
pub mod qr_sheet;

pub use codec::*;
pub use gf256::*;
pub use manifest_bundle::*;
pub use qr_sheet::*;

#[cfg(test)]
mod tests;
