//! Hybrid `X25519 + ML-KEM-768` (`X-Wing`) `SLOT4-SAS4-PIN4` device pairing, shared `v = 1`
//! claim/rotation/guardian envelope parsing, 3-word Visual Vault & Binary Build Fingerprints,
//! and pure-Rust ISO/IEC 18004 Byte/Alphanumeric QR encoding/decoding (`33.2`, `40.2.2`).
//!
//! Pure-Rust dual-target domain module supporting native strict TLS 1.3 `X25519MLKEM768` (`0x11ec`)
//! and `wasm32` synchronous `XMLHttpRequest` transport.

pub mod envelope;
pub mod qr;
pub mod relay;

pub use envelope::*;
pub use qr::*;
pub use relay::*;

#[cfg(test)]
mod tests;
