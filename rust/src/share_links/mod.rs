//! Zero-Knowledge Sealed Share Links (`S3S\x01`) (`35.1`).
//!
//! Provides:
//! - [`capsule`]: `S3S\x01` ChaCha20-Poly1305 sealed share capsule wire codec (`48..=4096 B`),
//!   domain-separated BLAKE3 KDF (`"s3nomi-v3-share-capsule-key-v1"`), `43`-char `base64url_nopad`
//!   `#fragment` token encoding/decoding, `V3Subkey` + `RawCiphertext` payload modes, and strict
//!   control/traversal-free `display_filename` basename sanitization (`<= 255 B`).
//! - [`mint`]: Stateless on-demand per-object `payload_key` derivation from out-of-band `S3N\x03`
//!   `32B` header reads (`0` `master_key` exposure, `0` local key-table persistence), explicit
//!   `RawCiphertext` opt-in with single-part 64-hex BLAKE3 `ETag` embedding, and strict standalone
//!   (`is_standalone && batch_offset == 0 && root_index.file_size() == file_length`) enforcement.

pub mod capsule;
pub mod mint;

pub use capsule::{
    decode_base64url_nopad_bounded, decode_capsule_fragment_token, derive_share_capsule_aead_key,
    encode_base64url_nopad, encode_capsule_fragment_token, generate_share_capsule_key,
    sanitize_share_display_filename, seal_share_capsule_v1, unseal_share_capsule_from_fragment,
    unseal_share_capsule_v1, validate_sealed_share_capsule_envelope, ShareCapsuleV1,
    SharePayloadMode, MAX_SHARE_DISPLAY_FILENAME_BYTES, SHARE_CAPSULE_AEAD_AAD,
    SHARE_CAPSULE_FRAGMENT_TOKEN_LEN, SHARE_CAPSULE_KEY_KDF_CONTEXT, SHARE_CAPSULE_MAGIC_V1,
    SHARE_CAPSULE_MAX_WIRE_BYTES, SHARE_CAPSULE_MIN_WIRE_BYTES, SHARE_CAPSULE_NONCE_LEN,
    SHARE_CAPSULE_OVERHEAD_BYTES, SHARE_CAPSULE_TAG_LEN,
};
pub use mint::{
    mint_share_capsule_from_header_probe, validate_standalone_share_eligibility,
    MintedShareCapsule, ShareMintCoordinates,
};

#[cfg(not(target_arch = "wasm32"))]
pub use mint::{mint_share_capsule_oob_async, mint_share_capsule_oob_with_fetcher};

#[cfg(test)]
mod tests;
