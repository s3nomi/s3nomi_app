//! Zero-Knowledge Sealed Share Links (`S3S\x01`) (`35.1`, `35.2`).
//!
//! Provides:
//! - [`capsule`]: `S3S\x01` ChaCha20-Poly1305 self-attested share capsule wire codec (`48..=4096 B`),
//!   client-derived `share_id` (`sh_<32-char-base64url>` from `"s3nomi-v3-share-id-v1"`),
//!   per-share Poly1305 AAD (`b"S3S\x01:" || share_id.as_bytes()`), client-enforced UTC expiry
//!   (`expires_at_unix_ms`), canonical `datamap_root_blake3` digest binding, domain-separated
//!   BLAKE3 KDF (`"s3nomi-v3-share-capsule-key-v1"`), `43`-char `base64url_nopad` `#fragment`
//!   token encoding/decoding, `V3Subkey` + `RawCiphertext` payload modes, and strict
//!   control/traversal-free `display_filename` basename sanitization (`<= 255 B`).
//! - [`mint`]: Stateless on-demand per-object `payload_key` derivation from out-of-band `S3N\x03`
//!   `32B` header reads (`0` `master_key` exposure, `0` local key-table persistence), explicit
//!   `RawCiphertext` opt-in with single-part 64-hex BLAKE3 `ETag` embedding, and strict standalone
//!   (`is_standalone && batch_offset == 0 && root_index.file_size() == file_length`) enforcement.

pub mod capsule;
pub mod mint;
pub mod native_open;

pub use capsule::{
    build_share_capsule_aad, compute_datamap_root_blake3_for_uri,
    compute_datamap_root_blake3_from_chunk_tuples, decode_base64url_nopad_bounded,
    decode_capsule_fragment_token, derive_share_capsule_aead_key, derive_share_id_from_token,
    encode_base64url_nopad, encode_capsule_fragment_token, generate_share_capsule_id_token,
    generate_share_capsule_key, sanitize_share_display_filename, seal_share_capsule_v1,
    unseal_share_capsule_from_fragment, unseal_share_capsule_v1, validate_capsule_share_id,
    validate_sealed_share_capsule_envelope, verify_child_datamap_digest_if_matching,
    ShareCapsuleV1, SharePayloadMode, MAX_SHARE_DATAMAP_CHILD_DEPTH,
    MAX_SHARE_DISPLAY_FILENAME_BYTES, MAX_SHARE_ID_LEN, SHARE_CAPSULE_AEAD_AAD_PREFIX,
    SHARE_CAPSULE_FRAGMENT_TOKEN_LEN, SHARE_CAPSULE_KEY_KDF_CONTEXT, SHARE_CAPSULE_MAGIC_V1,
    SHARE_CAPSULE_MAX_WIRE_BYTES, SHARE_CAPSULE_MIN_WIRE_BYTES, SHARE_CAPSULE_NONCE_LEN,
    SHARE_CAPSULE_OVERHEAD_BYTES, SHARE_CAPSULE_TAG_LEN, SHARE_DATAMAP_CHILD_KDF_CONTEXT,
    SHARE_DATAMAP_ROOT_KDF_CONTEXT, SHARE_ID_KDF_CONTEXT, SHARE_ID_PREFIX, SHARE_ID_TOKEN_LEN,
};
#[cfg(not(target_arch = "wasm32"))]
pub use capsule::{
    compute_datamap_child_blake3, compute_datamap_root_blake3, verify_unwrapped_root_datamap_digest,
};
pub use mint::{
    derive_deterministic_share_slot, derive_raw_share_capability_root_from_secret,
    derive_revoke_verifier_from_token, derive_share_capability_root_from_master_key,
    mint_share_capsule_from_header_probe, mint_share_capsule_from_header_probe_with_id_token,
    validate_standalone_share_eligibility, MintedShareCapsule, ShareCapabilitySlot,
    ShareMintCoordinates, MAX_SHARE_SLOTS_PER_OBJECT, SHARE_CAPABILITY_ROOT_DOMAIN,
    SHARE_RAW_CAPABILITY_ROOT_DOMAIN, SHARE_REVOKE_VERIFIER_DOMAIN,
};
pub use native_open::{
    cascade_revoke_object_share_links, list_object_share_links_for_session,
    list_share_links_with_status, mint_and_register_object_share_link, parse_share_link_url,
    revoke_object_share_link_for_session, DEFAULT_OFFICIAL_SHARE_ORIGIN, MintShareSessionResult,
    ParsedShareLinkUrl, ShareLinkStatusItem,
};

#[cfg(not(target_arch = "wasm32"))]
pub use mint::{mint_share_capsule_oob_async, mint_share_capsule_oob_with_fetcher};
#[cfg(not(target_arch = "wasm32"))]
pub use native_open::{
    download_unsealed_share_oob_to_downloads_dir, download_unsealed_share_oob_to_path,
    download_unsealed_share_with_fetcher_to_downloads_dir,
    download_unsealed_share_with_fetcher_to_path, fetch_and_unseal_share_link, UnsealedShareHandle,
};

#[cfg(test)]
mod tests;
