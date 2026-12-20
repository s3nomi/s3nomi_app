//! `S3S\x01` ChaCha20-Poly1305 self-attested sealed share capsule wire codec (`35.1`, `35.2`).
//!
//! Wire envelope (`48..=4096` bytes):
//! `[4B magic b"S3S\x01" || 12B CSPRNG nonce || ciphertext || 16B Poly1305 tag]`
//!
//! Associated Data (`AAD`): `b"S3S\x01:" || share_id.as_bytes()` (`share_id` starting with `"sh_"`).
//!
//! Inner binary plaintext schema (version `0x01`, `batch_offset` strictly `0`):
//! - `inner_version: u8` (`0x01`)
//! - `mode_tag: u8`:
//!   - `0x01` (`V3Subkey`): `[32B payload_key || 8B plaintext_size_be]`
//!   - `0x02` (`RawCiphertext`): `[1B has_etag (0x00 | 0x01) || optional 32B expected_blake3_etag]`
//! - `file_length_be: [u8; 8]` (`u64` Autonomi wire object length; `>= 48` and `> plaintext_size` for `V3Subkey`)
//! - `has_expiry: u8` (`0x00` | `0x01`):
//!   - when `0x01`: `expires_at_unix_ms_be: [u8; 8]` (`u64` BE UTC milliseconds)
//! - `datamap_root_blake3: [u8; 32]` (`BLAKE3` over canonical unwrapped root `DataMap` + `file_length_be`)
//! - `has_display_filename: u8` (`0x00` | `0x01`):
//!   - when `0x01`: `[1B name_len (1..=255) || UTF-8 sanitized basename bytes]`
//! - `datamap_len_be: [u8; 2]` (`u16` byte length > 0) + `UTF-8 normalized "autonomi://..." DataMap URI`

use crate::crypto_v3::{
    ct_eq_bytes, EnvelopeHeaderV3, V3WireLayout, KDF_PROFILE_ARGON2ID_64MIB,
    MAX_STREAM_CHUNK_SHIFT, MIN_STREAM_CHUNK_SHIFT,
};
use crate::errors::S3nomiError;
use crate::s3_utils::{is_committed_datamap, normalize_manifest_datamap};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// 4-byte wire magic prefix identifying an `S3S\x01` sealed share capsule (`35.1`).
pub const SHARE_CAPSULE_MAGIC_V1: [u8; 4] = *b"S3S\x01";

/// 12-byte CSPRNG ChaCha20-Poly1305 nonce length (`35.1`).
pub const SHARE_CAPSULE_NONCE_LEN: usize = 12;

/// 16-byte detached Poly1305 authentication tag length (`35.1`).
pub const SHARE_CAPSULE_TAG_LEN: usize = 16;

/// Total outer AEAD framing overhead (`4B magic + 12B nonce + 16B tag = 32B`).
pub const SHARE_CAPSULE_OVERHEAD_BYTES: usize =
    SHARE_CAPSULE_MAGIC_V1.len() + SHARE_CAPSULE_NONCE_LEN + SHARE_CAPSULE_TAG_LEN;

/// Hard minimum wire size (`48` bytes) for a valid `S3S\x01` sealed share capsule (`35.1`).
pub const SHARE_CAPSULE_MIN_WIRE_BYTES: usize = 48;

/// Hard maximum wire size (`4096` bytes) for a valid `S3S\x01` sealed share capsule (`35.1`).
pub const SHARE_CAPSULE_MAX_WIRE_BYTES: usize = 4096;

/// Domain-separated BLAKE3 KDF context deriving the 256-bit ChaCha20-Poly1305 capsule key (`35.1`).
pub const SHARE_CAPSULE_KEY_KDF_CONTEXT: &str = "s3nomi-v3-share-capsule-key-v1";

/// Prefix of the self-attested Poly1305 Associated Data (`AAD = b"S3S\x01:" || share_id.as_bytes()`) (`35.2`).
pub const SHARE_CAPSULE_AEAD_AAD_PREFIX: &[u8] = b"S3S\x01:";

/// Domain-separated BLAKE3 KDF context deriving client-attested `share_id` from `capsule_id_token` (`35.2`).
pub const SHARE_ID_KDF_CONTEXT: &str = "s3nomi-v3-share-id-v1";

/// Byte length (`24` bytes -> `32`-char `base64url_nopad`) of the CSPRNG `capsule_id_token` (`35.2`).
pub const SHARE_ID_TOKEN_LEN: usize = 24;

/// Canonical `share_id` prefix (`"sh_"`) enforced on seal, unseal, and `POST /_s3nomi/shares` (`35.2`).
pub const SHARE_ID_PREFIX: &str = "sh_";

/// Maximum `share_id` length (`128` ASCII `[A-Za-z0-9_-]` characters) (`35.2`).
pub const MAX_SHARE_ID_LEN: usize = 128;

/// Domain-separated BLAKE3 context committing `datamap_root_blake3` to unwrapped root `DataMap` chunks + `file_length` (`35.2`).
pub const SHARE_DATAMAP_ROOT_KDF_CONTEXT: &[u8] = b"s3nomi-v3-share-datamap-root-v1:";

/// Domain-separated BLAKE3 context committing `datamap_root_blake3` to a Child `DataMap`
/// (`child: Some(depth)`, `1 <= depth <= 4`) + `file_length` without requiring UDP unwrap (`43.2`).
pub const SHARE_DATAMAP_CHILD_KDF_CONTEXT: &[u8] = b"s3nomi-v3-share-child-datamap-b3-v1:";

/// Domain-separated BLAKE3 context for non-`DataMap` synthetic test URIs (`35.2`).
pub const SHARE_DATAMAP_URI_FALLBACK_KDF_CONTEXT: &[u8] = b"s3nomi-v3-share-datamap-uri-v1:";

/// Maximum child `DataMap` unwrap depth permitted for share capsules (`<= 4`) (`35.2`).
pub const MAX_SHARE_DATAMAP_CHILD_DEPTH: usize = 4;

/// Exact length (`43` characters) of a `base64url_nopad`-encoded 32-byte `capsule_key` (`35.1`).
pub const SHARE_CAPSULE_FRAGMENT_TOKEN_LEN: usize = 43;

/// Maximum UTF-8 byte length (`255` bytes) of an optional sanitized `display_filename` (`35.1`).
pub const MAX_SHARE_DISPLAY_FILENAME_BYTES: usize = 255;

const INNER_SCHEMA_VERSION_V1: u8 = 0x01;
const MODE_TAG_V3_SUBKEY: u8 = 0x01;
const MODE_TAG_RAW_CIPHERTEXT: u8 = 0x02;

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn fallible_zeroizing_vec(cap: usize, label: &str) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let mut v = Vec::new();
    if cap > 0 && v.try_reserve_exact(cap).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {cap} bytes for {label}"
        )));
    }
    Ok(Zeroizing::new(v))
}

#[inline]
fn decode_base64url_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Encodes arbitrary bytes into canonical RFC 4648 §5 `base64url` without `'='` padding inside a
/// `Zeroizing<String>`.
pub fn encode_base64url_nopad(bytes: &[u8]) -> Result<Zeroizing<String>, S3nomiError> {
    let out_len = (bytes.len().saturating_mul(4)).div_ceil(3);
    let mut out = fallible_zeroizing_vec(out_len, "base64url encode buffer")?;

    let mut idx = 0usize;
    while idx + 3 <= bytes.len() {
        let b0 = bytes[idx];
        let b1 = bytes[idx + 1];
        let b2 = bytes[idx + 2];
        out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize]);
        out.push(BASE64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(BASE64URL_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
        out.push(BASE64URL_ALPHABET[(b2 & 0x3f) as usize]);
        idx += 3;
    }

    let rem = bytes.len() - idx;
    if rem == 1 {
        let b0 = bytes[idx];
        out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize]);
        out.push(BASE64URL_ALPHABET[((b0 & 0x03) << 4) as usize]);
    } else if rem == 2 {
        let b0 = bytes[idx];
        let b1 = bytes[idx + 1];
        out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize]);
        out.push(BASE64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(BASE64URL_ALPHABET[((b1 & 0x0f) << 2) as usize]);
    }

    let raw_vec = std::mem::take(&mut *out);
    let s = String::from_utf8(raw_vec)
        .map_err(|_| S3nomiError::internal("base64url alphabet produced invalid UTF-8"))?;
    Ok(Zeroizing::new(s))
}

/// Strictly decodes canonical RFC 4648 §5 `base64url` (without `'='` padding, whitespace, or
/// non-zero trailing padding bits) up to `max_decoded_bytes` into a `Zeroizing<Vec<u8>>`.
///
/// Never echoes the raw token into error messages so secret `#fragment` keys cannot leak into logs.
pub fn decode_base64url_nopad_bounded(
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let src = encoded.as_bytes();
    let rem = src.len() % 4;
    if rem == 1 {
        return Err(S3nomiError::share_capsule_invalid(
            "Malformed base64url token length",
        ));
    }
    let decoded_len = (src.len() / 4) * 3
        + match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => unreachable!(),
        };
    if decoded_len > max_decoded_bytes {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Decoded base64url payload ({decoded_len} bytes) exceeds {max_decoded_bytes}-byte limit"
        )));
    }

    let mut out = fallible_zeroizing_vec(decoded_len, "base64url decode buffer")?;
    let full_quads = src.len() / 4;
    for q in 0..full_quads {
        let base = q * 4;
        let s0 = decode_base64url_sextet(src[base])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[base + 1])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        let s2 = decode_base64url_sextet(src[base + 2])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        let s3 = decode_base64url_sextet(src[base + 3])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        out.push((s0 << 2) | (s1 >> 4));
        out.push((s1 << 4) | (s2 >> 2));
        out.push((s2 << 6) | s3);
    }

    let tail = full_quads * 4;
    if rem == 2 {
        let s0 = decode_base64url_sextet(src[tail])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[tail + 1])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        if (s1 & 0x0f) != 0 {
            return Err(S3nomiError::share_capsule_invalid(
                "Non-canonical trailing bits in base64url token",
            ));
        }
        out.push((s0 << 2) | (s1 >> 4));
    } else if rem == 3 {
        let s0 = decode_base64url_sextet(src[tail])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[tail + 1])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        let s2 = decode_base64url_sextet(src[tail + 2])
            .ok_or_else(|| S3nomiError::share_capsule_invalid("Invalid base64url character"))?;
        if (s2 & 0x03) != 0 {
            return Err(S3nomiError::share_capsule_invalid(
                "Non-canonical trailing bits in base64url token",
            ));
        }
        out.push((s0 << 2) | (s1 >> 4));
        out.push((s1 << 4) | (s2 >> 2));
    }

    Ok(out)
}

/// Generates a fresh 32-byte CSPRNG `capsule_key` wrapped in `Zeroizing` (`35.1`).
pub fn generate_share_capsule_key() -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut key[..])
        .map_err(|e| S3nomiError::internal(format!("CSPRNG failure generating share key: {e}")))?;
    if ct_eq_bytes(&key, &[0u8; 32]) {
        return Err(S3nomiError::internal(
            "CSPRNG returned all-zero share capsule key",
        ));
    }
    Ok(key)
}

/// Encodes a 32-byte `capsule_key` into its canonical `43`-character `base64url_nopad` `#fragment`
/// token (`35.1`).
pub fn encode_capsule_fragment_token(
    capsule_key: &[u8; 32],
) -> Result<Zeroizing<String>, S3nomiError> {
    if ct_eq_bytes(capsule_key, &[0u8; 32]) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule key cannot be all zeros",
        ));
    }
    let token = encode_base64url_nopad(capsule_key)?;
    debug_assert_eq!(token.len(), SHARE_CAPSULE_FRAGMENT_TOKEN_LEN);
    Ok(token)
}

/// Decodes a `43`-character `base64url_nopad` URL `#fragment` token (accepting at most one leading
/// `'#'`) into a `Zeroizing<[u8; 32]>` `capsule_key` (`35.1`).
pub fn decode_capsule_fragment_token(token: &str) -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    let body = token.strip_prefix('#').unwrap_or(token);
    if body.len() != SHARE_CAPSULE_FRAGMENT_TOKEN_LEN {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link fragment key must be exactly 43 base64url characters",
        ));
    }
    let decoded = decode_base64url_nopad_bounded(body, 32)?;
    if decoded.len() != 32 {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link fragment key did not decode to 32 bytes",
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    if ct_eq_bytes(&key, &[0u8; 32]) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule key cannot be all zeros",
        ));
    }
    Ok(key)
}

/// Derives the 256-bit ChaCha20-Poly1305 capsule encryption key via
/// `blake3::derive_key("s3nomi-v3-share-capsule-key-v1", capsule_key)` (`35.1`).
pub fn derive_share_capsule_aead_key(
    capsule_key: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    if ct_eq_bytes(capsule_key, &[0u8; 32]) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule key cannot be all zeros",
        ));
    }
    Ok(Zeroizing::new(blake3::derive_key(
        SHARE_CAPSULE_KEY_KDF_CONTEXT,
        capsule_key,
    )))
}

/// Generates a fresh 24-byte CSPRNG `capsule_id_token` wrapped in `Zeroizing` (`35.2`).
pub fn generate_share_capsule_id_token() -> Result<Zeroizing<[u8; SHARE_ID_TOKEN_LEN]>, S3nomiError>
{
    let mut token = Zeroizing::new([0u8; SHARE_ID_TOKEN_LEN]);
    getrandom::getrandom(&mut token[..]).map_err(|e| {
        S3nomiError::internal(format!("CSPRNG failure generating capsule_id_token: {e}"))
    })?;
    if ct_eq_bytes(&token, &[0u8; SHARE_ID_TOKEN_LEN]) {
        return Err(S3nomiError::internal(
            "CSPRNG returned all-zero capsule_id_token",
        ));
    }
    Ok(token)
}

/// Deterministically derives `share_id = "sh_" + base64url_nopad(blake3::derive_key("s3nomi-v3-share-id-v1", token)[..24])` (`35.2`).
pub fn derive_share_id_from_token(token: &[u8; SHARE_ID_TOKEN_LEN]) -> Result<String, S3nomiError> {
    if ct_eq_bytes(token, &[0u8; SHARE_ID_TOKEN_LEN]) {
        return Err(S3nomiError::share_capsule_invalid(
            "capsule_id_token cannot be all zeros",
        ));
    }
    let derived = Zeroizing::new(blake3::derive_key(SHARE_ID_KDF_CONTEXT, token));
    let encoded = encode_base64url_nopad(&derived[..SHARE_ID_TOKEN_LEN])?;
    Ok(format!("{SHARE_ID_PREFIX}{}", *encoded))
}

/// Strictly validates a canonical `share_id` bound into `S3S\x01` Poly1305 AAD (`"sh_..."`,
/// `4..=128` ASCII `[A-Za-z0-9_-]` characters, never echoing raw input into errors) (`35.2`).
pub fn validate_capsule_share_id(share_id: &str) -> Result<&str, S3nomiError> {
    if !share_id.starts_with(SHARE_ID_PREFIX)
        || share_id.len() <= SHARE_ID_PREFIX.len()
        || share_id.len() > MAX_SHARE_ID_LEN
        || !share_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link ID must start with 'sh_' and contain 4..=128 ASCII [A-Za-z0-9_-] characters",
        ));
    }
    Ok(share_id)
}

/// Builds the self-attested `S3S\x01` Poly1305 Associated Data (`b"S3S\x01:" || share_id.as_bytes()`) (`35.2`).
pub fn build_share_capsule_aad(share_id: &str) -> Result<Vec<u8>, S3nomiError> {
    let valid_id = validate_capsule_share_id(share_id)?;
    let total = SHARE_CAPSULE_AEAD_AAD_PREFIX.len() + valid_id.len();
    let mut aad = Vec::new();
    if aad.try_reserve_exact(total).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Unable to reserve share capsule AAD buffer",
        ));
    }
    aad.extend_from_slice(SHARE_CAPSULE_AEAD_AAD_PREFIX);
    aad.extend_from_slice(valid_id.as_bytes());
    Ok(aad)
}

/// Computes canonical `datamap_root_blake3` over sorted root `DataMap` chunk descriptors and `file_length` (`35.2`).
pub fn compute_datamap_root_blake3_from_chunk_tuples<'a>(
    chunks: impl Iterator<Item = (u64, &'a [u8; 32], &'a [u8; 32], u64)>,
    chunk_count: u64,
    file_length: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHARE_DATAMAP_ROOT_KDF_CONTEXT);
    hasher.update(&chunk_count.to_be_bytes());
    for (index, dst_hash, src_hash, src_size) in chunks {
        hasher.update(&index.to_be_bytes());
        hasher.update(dst_hash);
        hasher.update(src_hash);
        hasher.update(&src_size.to_be_bytes());
    }
    hasher.update(&file_length.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes canonical `datamap_root_blake3` from an unwrapped root `self_encryption::DataMap` and
/// `file_length` (`35.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn compute_datamap_root_blake3(
    root_datamap: &self_encryption::DataMap,
    file_length: u64,
) -> Result<[u8; 32], S3nomiError> {
    if root_datamap.is_child() {
        return Err(S3nomiError::share_capsule_invalid(
            "Cannot compute root DataMap digest from an un-unwrapped child DataMap",
        ));
    }
    let index = self_encryption::DataMapIndex::new(root_datamap).map_err(|e| {
        S3nomiError::share_capsule_invalid(format!("Invalid root DataMap chunk index: {e}"))
    })?;
    let infos = index.infos();
    Ok(compute_datamap_root_blake3_from_chunk_tuples(
        infos.iter().map(|c| {
            (
                c.index as u64,
                &c.dst_hash.0,
                &c.src_hash.0,
                c.src_size as u64,
            )
        }),
        infos.len() as u64,
        file_length,
    ))
}

fn compute_datamap_child_blake3_from_chunk_tuples<'a>(
    child_depth: u64,
    chunks: impl IntoIterator<Item = (u64, &'a [u8; 32], &'a [u8; 32], u64)>,
    chunk_count: u64,
    file_length: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHARE_DATAMAP_CHILD_KDF_CONTEXT);
    hasher.update(&child_depth.to_be_bytes());
    hasher.update(&chunk_count.to_be_bytes());
    for (index, dst_hash, src_hash, src_size) in chunks {
        hasher.update(&index.to_be_bytes());
        hasher.update(dst_hash);
        hasher.update(src_hash);
        hasher.update(&src_size.to_be_bytes());
    }
    hasher.update(&file_length.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes canonical Child-`DataMap` commitment (`s3nomi-v3-share-child-datamap-b3-v1:`)
/// from a `self_encryption::DataMap` whose `is_child() == true` (`43.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn compute_datamap_child_blake3(
    child_datamap: &self_encryption::DataMap,
    file_length: u64,
) -> Result<[u8; 32], S3nomiError> {
    let Some(depth) = child_datamap.child() else {
        return Err(S3nomiError::share_capsule_invalid(
            "Cannot compute child DataMap digest from a root DataMap",
        ));
    };
    if depth == 0 || depth > MAX_SHARE_DATAMAP_CHILD_DEPTH {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share DataMap child depth ({depth}) out of supported range 1..={MAX_SHARE_DATAMAP_CHILD_DEPTH}"
        )));
    }
    let index = self_encryption::DataMapIndex::new(child_datamap).map_err(|e| {
        S3nomiError::share_capsule_invalid(format!("Invalid child DataMap chunk index: {e}"))
    })?;
    let infos = index.infos();
    Ok(compute_datamap_child_blake3_from_chunk_tuples(
        depth as u64,
        infos.iter().map(|c| {
            (
                c.index as u64,
                &c.dst_hash.0,
                &c.src_hash.0,
                c.src_size as u64,
            )
        }),
        infos.len() as u64,
        file_length,
    ))
}

/// Verifies an unwrapped root `self_encryption::DataMap` + `file_length` against a sealed capsule's
/// `datamap_root_blake3` in constant time (`35.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_unwrapped_root_datamap_digest(
    capsule: &ShareCapsuleV1,
    root_datamap: &self_encryption::DataMap,
) -> Result<(), S3nomiError> {
    let expected = compute_datamap_root_blake3(root_datamap, capsule.file_length)?;
    if !ct_eq_bytes(&expected, &capsule.datamap_root_blake3) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule datamap_root_blake3 mismatch against unwrapped root DataMap",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedCapsuleDataMapDigest {
    Root([u8; 32]),
    Child([u8; 32]),
    OpaqueUri([u8; 32]),
}

#[cfg(target_arch = "wasm32")]
#[derive(serde::Deserialize)]
struct JsonChunkInfoView {
    index: u64,
    dst_hash: String,
    src_hash: String,
    src_size: u64,
}

#[cfg(target_arch = "wasm32")]
#[derive(serde::Deserialize)]
struct JsonDataMapView {
    chunk_identifiers: Vec<JsonChunkInfoView>,
    #[serde(default)]
    child: Option<usize>,
}

#[cfg(target_arch = "wasm32")]
fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let clean = raw.strip_prefix("0x").unwrap_or(raw);
    if clean.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(clean, &mut out).ok()?;
    Some(out)
}

fn compute_uri_fallback_digest(normalized_dm: &str, file_length: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHARE_DATAMAP_URI_FALLBACK_KDF_CONTEXT);
    hasher.update(normalized_dm.as_bytes());
    hasher.update(&file_length.to_be_bytes());
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
pub(crate) fn parse_bincode_v1_datamap_digest_raw(
    bytes: &[u8],
    file_length: u64,
) -> Option<[u8; 32]> {
    match parse_bincode_v1_datamap_digest(bytes, file_length)? {
        ParsedCapsuleDataMapDigest::Root(d) => Some(d),
        _ => None,
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn parse_bincode_v1_datamap_digest(
    bytes: &[u8],
    file_length: u64,
) -> Option<ParsedCapsuleDataMapDigest> {
    // `self_encryption` binary DataMap v1 layout:
    // [1B version=1][8B LE chunk_count][chunk_count * (8B index + 32B dst + 32B src + 8B src_size)][1B child_tag (+ 8B LE child_depth)]
    let mut cur = 0usize;
    let ver = *bytes.get(cur)?;
    cur += 1;
    if ver != 1 {
        return None;
    }
    let count_raw = bytes.get(cur..cur + 8)?;
    cur += 8;
    let count_u64 = u64::from_le_bytes(count_raw.try_into().ok()?);
    let count = usize::try_from(count_u64).ok()?;
    if count == 0 || count > 64 {
        return None;
    }
    let mut chunks: Vec<(u64, [u8; 32], [u8; 32], u64)> = Vec::new();
    if chunks.try_reserve_exact(count).is_err() {
        return None;
    }
    for _ in 0..count {
        let entry = bytes.get(cur..cur + 80)?;
        cur += 80;
        let idx = u64::from_le_bytes(entry[0..8].try_into().ok()?);
        let mut dst = [0u8; 32];
        dst.copy_from_slice(&entry[8..40]);
        let mut src = [0u8; 32];
        src.copy_from_slice(&entry[40..72]);
        let sz = u64::from_le_bytes(entry[72..80].try_into().ok()?);
        chunks.push((idx, dst, src, sz));
    }
    let child_tag = *bytes.get(cur)?;
    cur += 1;
    let child_depth_opt = match child_tag {
        0 => {
            if cur != bytes.len() {
                return None;
            }
            None
        }
        1 => {
            let depth_raw = bytes.get(cur..cur + 8)?;
            cur += 8;
            if cur != bytes.len() {
                return None;
            }
            let depth = u64::from_le_bytes(depth_raw.try_into().ok()?);
            if depth == 0 || depth > MAX_SHARE_DATAMAP_CHILD_DEPTH as u64 {
                return None;
            }
            Some(depth)
        }
        _ => return None,
    };
    chunks.sort_by_key(|c| c.0);
    if let Some(child_depth) = child_depth_opt {
        return Some(ParsedCapsuleDataMapDigest::Child(
            compute_datamap_child_blake3_from_chunk_tuples(
                child_depth,
                chunks.iter().map(|c| (c.0, &c.1, &c.2, c.3)),
                chunks.len() as u64,
                file_length,
            ),
        ));
    }
    Some(ParsedCapsuleDataMapDigest::Root(
        compute_datamap_root_blake3_from_chunk_tuples(
            chunks.iter().map(|c| (c.0, &c.1, &c.2, c.3)),
            chunks.len() as u64,
            file_length,
        ),
    ))
}

fn inspect_capsule_datamap_digest(
    normalized_dm: &str,
    file_length: u64,
) -> Result<ParsedCapsuleDataMapDigest, S3nomiError> {
    let body = normalized_dm
        .strip_prefix("autonomi://")
        .unwrap_or(normalized_dm)
        .trim();

    #[cfg(not(target_arch = "wasm32"))]
    {
        let parsed_opt = if body.starts_with('{') {
            serde_json::from_str::<self_encryption::DataMap>(body).ok()
        } else if body.len().is_multiple_of(2) && body.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut decoded = Zeroizing::new(Vec::new());
            if decoded.try_reserve_exact(body.len() / 2).is_err() {
                return Err(S3nomiError::object_too_large_for_buffer(
                    "Unable to reserve decode buffer for hex DataMap",
                ));
            }
            decoded.resize(body.len() / 2, 0);
            if hex::decode_to_slice(body, &mut decoded).is_ok() {
                self_encryption::DataMap::from_bytes(&decoded)
                    .or_else(|_| serde_json::from_slice::<self_encryption::DataMap>(&decoded))
                    .ok()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(dm) = parsed_opt {
            if dm.is_child() {
                return Ok(ParsedCapsuleDataMapDigest::Child(
                    compute_datamap_child_blake3(&dm, file_length)?,
                ));
            }
            return Ok(ParsedCapsuleDataMapDigest::Root(
                compute_datamap_root_blake3(&dm, file_length)?,
            ));
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        if body.starts_with('{') {
            if let Ok(view) = serde_json::from_str::<JsonDataMapView>(body) {
                if !view.chunk_identifiers.is_empty() {
                    let mut chunks = Vec::with_capacity(view.chunk_identifiers.len());
                    let mut all_ok = true;
                    for c in &view.chunk_identifiers {
                        if let (Some(dst), Some(src)) =
                            (decode_hex_32(&c.dst_hash), decode_hex_32(&c.src_hash))
                        {
                            chunks.push((c.index, dst, src, c.src_size));
                        } else {
                            all_ok = false;
                            break;
                        }
                    }
                    if all_ok {
                        chunks.sort_by_key(|c| c.0);
                        if let Some(depth) = view.child {
                            if depth == 0 || depth > MAX_SHARE_DATAMAP_CHILD_DEPTH {
                                return Err(S3nomiError::share_capsule_invalid(format!(
                                    "Share DataMap child depth ({depth}) out of supported range 1..={MAX_SHARE_DATAMAP_CHILD_DEPTH}"
                                )));
                            }
                            return Ok(ParsedCapsuleDataMapDigest::Child(
                                compute_datamap_child_blake3_from_chunk_tuples(
                                    depth as u64,
                                    chunks.iter().map(|c| (c.0, &c.1, &c.2, c.3)),
                                    chunks.len() as u64,
                                    file_length,
                                ),
                            ));
                        }
                        return Ok(ParsedCapsuleDataMapDigest::Root(
                            compute_datamap_root_blake3_from_chunk_tuples(
                                chunks.iter().map(|c| (c.0, &c.1, &c.2, c.3)),
                                chunks.len() as u64,
                                file_length,
                            ),
                        ));
                    }
                } else if view.child.is_some() {
                    return Err(S3nomiError::share_capsule_invalid(
                        "Child DataMap contains no chunk identifiers",
                    ));
                }
            }
        } else if body.len().is_multiple_of(2) && body.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut decoded = Zeroizing::new(Vec::new());
            if decoded.try_reserve_exact(body.len() / 2).is_err() {
                return Err(S3nomiError::object_too_large_for_buffer(
                    "Unable to reserve decode buffer for hex DataMap",
                ));
            }
            decoded.resize(body.len() / 2, 0);
            if hex::decode_to_slice(body, &mut decoded).is_ok() {
                if let Some(res) = parse_bincode_v1_datamap_digest(&decoded, file_length) {
                    return Ok(res);
                }
            }
        }
    }

    Ok(ParsedCapsuleDataMapDigest::OpaqueUri(
        compute_uri_fallback_digest(normalized_dm, file_length),
    ))
}

/// Computes `datamap_root_blake3` for a `DataMap` URI (`autonomi://...`) and `file_length` (`35.2`, `43.2`).
///
/// Supports both root `DataMap` URIs and shrunk Child `DataMap` URIs (`child: Some(1..=4)`),
/// committing Child `DataMap`s via domain-separated `s3nomi-v3-share-child-datamap-b3-v1:` so
/// `> 12.0 MiB` share minting works over HTTPS (`Range: bytes=0-31`) on `wasm32`, Privacy-Proxy
/// native, and UDP-blocked networks.
pub fn compute_datamap_root_blake3_for_uri(
    raw_datamap: &str,
    file_length: u64,
) -> Result<[u8; 32], S3nomiError> {
    let normalized = validate_capsule_datamap_uri(raw_datamap)?;
    match inspect_capsule_datamap_digest(&normalized, file_length)? {
        ParsedCapsuleDataMapDigest::Root(digest)
        | ParsedCapsuleDataMapDigest::Child(digest)
        | ParsedCapsuleDataMapDigest::OpaqueUri(digest) => Ok(digest),
    }
}

/// Returns `Ok(true)` when `normalized_dm` is a Child `DataMap` whose domain-separated
/// `s3nomi-v3-share-child-datamap-b3-v1:` commitment matches `claimed_digest` (`43.2`).
pub fn verify_child_datamap_digest_if_matching(
    normalized_dm: &str,
    file_length: u64,
    claimed_digest: &[u8; 32],
) -> Result<bool, S3nomiError> {
    match inspect_capsule_datamap_digest(normalized_dm, file_length)? {
        ParsedCapsuleDataMapDigest::Child(expected) => {
            Ok(ct_eq_bytes(&expected, claimed_digest))
        }
        _ => Ok(false),
    }
}

fn try_truncate_utf8_preserving_ext(name: &str, max_bytes: usize) -> Option<String> {
    if name.len() <= max_bytes {
        let mut out = String::new();
        out.try_reserve(name.len()).ok()?;
        out.push_str(name);
        return Some(out);
    }
    if let Some(last_dot) = name.rfind('.') {
        let dot_idx = if last_dot >= 4 && name[..last_dot].to_ascii_lowercase().ends_with(".tar") {
            last_dot - 4
        } else {
            last_dot
        };
        let ext = &name[dot_idx..];
        // Preserve reasonable extension (`<= 32` bytes, not the entire leading-dot filename).
        if dot_idx > 0 && ext.len() > 1 && ext.len() <= 32 && ext.len() < max_bytes {
            let stem_budget = max_bytes - ext.len();
            let mut end = stem_budget.min(dot_idx);
            while end > 0 && !name.is_char_boundary(end) {
                end -= 1;
            }
            let stem = name[..end].trim_end_matches(|c: char| c.is_whitespace() || c == '.');
            if !stem.is_empty() {
                let mut out = String::new();
                out.try_reserve(stem.len() + ext.len()).ok()?;
                out.push_str(stem);
                out.push_str(ext);
                return Some(out);
            }
        }
    }
    let mut end = max_bytes;
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = name[..end].trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    let mut out = String::new();
    out.try_reserve(prefix.len()).ok()?;
    out.push_str(prefix);
    Some(out)
}

/// Sanitizes an optional share `display_filename` to a single control-free, bidi-safe,
/// tag/zero-width-free basename (`<= 255` UTF-8 bytes), stripping ANSI/C1 escapes,
/// `U+061C`/bidi controls, zero-width/`Cf` chars, Unicode Tags, and C0/C1 controls BEFORE
/// `/` and `\` directory splitting, using fallible `try_reserve` allocation (`35.1`, `36.2`).
pub fn sanitize_share_display_filename(raw: Option<&str>) -> Option<String> {
    let input = raw?;
    let clean_all = Zeroizing::new(crate::s3_utils::strip_escapes_bidi_zw_controls(input));
    let trimmed_outer = clean_all.trim();
    if trimmed_outer.is_empty() || trimmed_outer.ends_with(['/', '\\']) {
        return None;
    }
    let raw_leaf = trimmed_outer.rsplit(['/', '\\']).next()?;
    let leaf_trimmed = raw_leaf.trim();
    if leaf_trimmed.is_empty() || leaf_trimmed == "." || leaf_trimmed == ".." {
        return None;
    }

    let normalized = leaf_trimmed
        .trim_start_matches(|c: char| c.is_whitespace())
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    if normalized.is_empty() || normalized == "." || normalized == ".." {
        return None;
    }
    let bounded = try_truncate_utf8_preserving_ext(normalized, MAX_SHARE_DISPLAY_FILENAME_BYTES)?;
    if bounded.is_empty() || bounded == "." || bounded == ".." {
        None
    } else {
        Some(bounded)
    }
}

/// Validates that an unauthenticated outer `S3S\x01` capsule byte slice satisfies the `48..=4096 B`
/// wire bounds and `b"S3S\x01"` magic header (`35.1`).
pub fn validate_sealed_share_capsule_envelope(wire_bytes: &[u8]) -> Result<(), S3nomiError> {
    if wire_bytes.len() < SHARE_CAPSULE_MIN_WIRE_BYTES {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share capsule is truncated ({} bytes < minimum {} bytes)",
            wire_bytes.len(),
            SHARE_CAPSULE_MIN_WIRE_BYTES
        )));
    }
    if wire_bytes.len() > SHARE_CAPSULE_MAX_WIRE_BYTES {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share capsule exceeds maximum wire ceiling ({} bytes > {} bytes)",
            wire_bytes.len(),
            SHARE_CAPSULE_MAX_WIRE_BYTES
        )));
    }
    if wire_bytes[..SHARE_CAPSULE_MAGIC_V1.len()] != SHARE_CAPSULE_MAGIC_V1 {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule magic mismatch (expected S3S\\x01)",
        ));
    }
    Ok(())
}

fn validate_capsule_datamap_uri(raw_datamap: &str) -> Result<String, S3nomiError> {
    let normalized = normalize_manifest_datamap(raw_datamap);
    if !is_committed_datamap(&normalized) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule DataMap is not a committed autonomi:// coordinate",
        ));
    }
    if normalized == "autonomi://"
        || normalized.starts_with("autonomi://datamap/")
        || normalized.starts_with("autonomi://folder-marker/")
    {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule DataMap cannot use a synthetic placeholder URI",
        ));
    }
    Ok(normalized)
}

/// Explicit decryption / verification mode sealed inside an [`ShareCapsuleV1`] (`35.1`).
pub enum SharePayloadMode {
    /// Per-object `S3N\x03` 256-bit `payload_key` (`derive_payload_key_v3`) enabling recipients to
    /// authenticate and decrypt `8 MiB` `StreamDecryptorV3` frames without `master_key`.
    V3Subkey {
        payload_key: Zeroizing<[u8; 32]>,
        plaintext_size: u64,
    },
    /// External CLI/SDK pre-encrypted ciphertext (`batch_offset == 0`) with optional single-part
    /// 64-hex BLAKE3 `ETag` digest verified prior to download completion.
    RawCiphertext {
        expected_blake3_etag: Option<[u8; 32]>,
    },
}

impl SharePayloadMode {
    #[inline]
    pub fn v3_subkey_zeroizing(mut payload_key: [u8; 32], plaintext_size: u64) -> Self {
        let mut guarded = Zeroizing::new([0u8; 32]);
        guarded.copy_from_slice(&payload_key);
        payload_key.zeroize();
        Self::V3Subkey {
            payload_key: guarded,
            plaintext_size,
        }
    }
}

/// Verifies that `(file_length, plaintext_size)` corresponds to an exact `S3N\x03` STREAM wire
/// layout for at least one valid `chunk_shift` in `MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT`
/// (`16..=24`), rejecting impossible combinations such as `(plaintext_size = 47, file_length = 48)`
/// or `u64::MAX` arithmetic wrap (`35.1`).
fn is_valid_v3_wire_plaintext_pair(file_length: u64, plaintext_size: u64) -> bool {
    (MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT).any(|chunk_shift| {
        let probe_hdr = EnvelopeHeaderV3 {
            kdf_profile: KDF_PROFILE_ARGON2ID_64MIB,
            chunk_shift,
            salt: [0u8; 16],
            base_nonce: [0u8; 8],
        };
        V3WireLayout::compute(probe_hdr, file_length)
            .is_ok_and(|layout| layout.total_plaintext_len == plaintext_size)
    })
}

impl Clone for SharePayloadMode {
    fn clone(&self) -> Self {
        match self {
            Self::V3Subkey {
                payload_key,
                plaintext_size,
            } => {
                let mut copy = Zeroizing::new([0u8; 32]);
                copy.copy_from_slice(&payload_key[..]);
                Self::V3Subkey {
                    payload_key: copy,
                    plaintext_size: *plaintext_size,
                }
            }
            Self::RawCiphertext {
                expected_blake3_etag,
            } => Self::RawCiphertext {
                expected_blake3_etag: *expected_blake3_etag,
            },
        }
    }
}

impl PartialEq for SharePayloadMode {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::V3Subkey {
                    payload_key: a_key,
                    plaintext_size: a_sz,
                },
                Self::V3Subkey {
                    payload_key: b_key,
                    plaintext_size: b_sz,
                },
            ) => a_sz == b_sz && ct_eq_bytes(a_key, b_key),
            (
                Self::RawCiphertext {
                    expected_blake3_etag: a_etag,
                },
                Self::RawCiphertext {
                    expected_blake3_etag: b_etag,
                },
            ) => match (a_etag, b_etag) {
                (Some(a), Some(b)) => ct_eq_bytes(a, b),
                (None, None) => true,
                _ => false,
            },
            _ => false,
        }
    }
}

impl Eq for SharePayloadMode {}

impl fmt::Debug for SharePayloadMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V3Subkey { plaintext_size, .. } => f
                .debug_struct("V3Subkey")
                .field("payload_key", &"***REDACTED***")
                .field("plaintext_size", plaintext_size)
                .finish(),
            Self::RawCiphertext {
                expected_blake3_etag,
            } => f
                .debug_struct("RawCiphertext")
                .field("has_expected_blake3_etag", &expected_blake3_etag.is_some())
                .finish(),
        }
    }
}

/// Unsealed contents of a zero-knowledge `S3S\x01` share capsule (`batch_offset` strictly `0`) (`35.1`, `35.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct ShareCapsuleV1 {
    pub data_map: String,
    pub file_length: u64,
    pub expires_at_unix_ms: Option<u64>,
    pub datamap_root_blake3: [u8; 32],
    pub display_filename: Option<String>,
    pub payload_mode: SharePayloadMode,
}

impl ShareCapsuleV1 {
    /// Standalone share capsules strictly enforce `batch_offset == 0` (`1` Autonomi `DataMap` per shared file).
    #[inline]
    pub const fn batch_offset(&self) -> u64 {
        0
    }
}

impl fmt::Debug for ShareCapsuleV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareCapsuleV1")
            .field("data_map", &"***REDACTED***")
            .field("file_length", &self.file_length)
            .field("has_expiry", &self.expires_at_unix_ms.is_some())
            .field("datamap_root_blake3", &"***REDACTED***")
            .field("has_display_filename", &self.display_filename.is_some())
            .field("payload_mode", &self.payload_mode)
            .finish()
    }
}

impl Drop for ShareCapsuleV1 {
    fn drop(&mut self) {
        self.data_map.zeroize();
        self.file_length = 0;
        self.expires_at_unix_ms = None;
        self.datamap_root_blake3.zeroize();
        if let Some(ref mut name) = self.display_filename {
            name.zeroize();
        }
        self.display_filename = None;
        if let SharePayloadMode::RawCiphertext {
            expected_blake3_etag: Some(ref mut digest),
        } = self.payload_mode
        {
            digest.zeroize();
        }
    }
}

fn verify_capsule_datamap_digest(
    normalized_dm: &str,
    file_length: u64,
    claimed_digest: &[u8; 32],
) -> Result<(), S3nomiError> {
    if ct_eq_bytes(claimed_digest, &[0u8; 32]) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule datamap_root_blake3 cannot be all zeros",
        ));
    }
    match inspect_capsule_datamap_digest(normalized_dm, file_length)? {
        ParsedCapsuleDataMapDigest::Root(expected)
        | ParsedCapsuleDataMapDigest::Child(expected)
        | ParsedCapsuleDataMapDigest::OpaqueUri(expected) => {
            if !ct_eq_bytes(&expected, claimed_digest) {
                return Err(S3nomiError::share_capsule_invalid(
                    "Share capsule datamap_root_blake3 mismatch",
                ));
            }
        }
    }
    Ok(())
}

/// Seals a [`ShareCapsuleV1`] into its `[4B b"S3S\x01" || 12B nonce || ciphertext || 16B tag]`
/// wire envelope (`48..=4096 B`) under `capsule_key` bound to `aad = b"S3S\x01:" || share_id.as_bytes()` (`35.1`, `35.2`).
pub fn seal_share_capsule_v1(
    capsule: &ShareCapsuleV1,
    capsule_key: &[u8; 32],
    share_id: &str,
) -> Result<Vec<u8>, S3nomiError> {
    let aad = build_share_capsule_aad(share_id)?;
    let aead_key = derive_share_capsule_aead_key(capsule_key)?;
    let normalized_dm = validate_capsule_datamap_uri(&capsule.data_map)?;
    let dm_bytes = normalized_dm.as_bytes();
    if dm_bytes.is_empty() || dm_bytes.len() > u16::MAX as usize {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule DataMap length out of bounds",
        ));
    }
    if capsule.expires_at_unix_ms == Some(0) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule expires_at_unix_ms cannot be 0",
        ));
    }
    verify_capsule_datamap_digest(
        &normalized_dm,
        capsule.file_length,
        &capsule.datamap_root_blake3,
    )?;

    match &capsule.payload_mode {
        SharePayloadMode::V3Subkey {
            payload_key,
            plaintext_size,
        } => {
            if ct_eq_bytes(payload_key, &[0u8; 32]) {
                return Err(S3nomiError::share_capsule_invalid(
                    "V3Subkey share capsule payload_key cannot be all zeros",
                ));
            }
            if !is_valid_v3_wire_plaintext_pair(capsule.file_length, *plaintext_size) {
                return Err(S3nomiError::share_capsule_invalid(
                    "V3Subkey share capsule wire file_length is inconsistent with plaintext_size",
                ));
            }
        }
        SharePayloadMode::RawCiphertext { .. } => {}
    }

    let clean_filename = sanitize_share_display_filename(capsule.display_filename.as_deref());
    let mode_len = match &capsule.payload_mode {
        SharePayloadMode::V3Subkey { .. } => 32 + 8,
        SharePayloadMode::RawCiphertext {
            expected_blake3_etag,
        } => {
            if expected_blake3_etag.is_some() {
                1 + 32
            } else {
                1
            }
        }
    };
    let expiry_wire_len = if capsule.expires_at_unix_ms.is_some() {
        1 + 8
    } else {
        1
    };
    let name_wire_len = match clean_filename.as_ref() {
        Some(name) => 1 + 1 + name.len(),
        None => 1,
    };
    let inner_len =
        1 + 1 + mode_len + 8 + expiry_wire_len + 32 + name_wire_len + 2 + dm_bytes.len();
    let total_wire_len = SHARE_CAPSULE_OVERHEAD_BYTES
        .checked_add(inner_len)
        .ok_or_else(|| S3nomiError::share_capsule_invalid("Share capsule wire size overflow"))?;

    if total_wire_len < SHARE_CAPSULE_MIN_WIRE_BYTES {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share capsule wire size ({total_wire_len} bytes) is below minimum {SHARE_CAPSULE_MIN_WIRE_BYTES} bytes"
        )));
    }
    if total_wire_len > SHARE_CAPSULE_MAX_WIRE_BYTES {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share capsule wire size ({total_wire_len} bytes) exceeds {SHARE_CAPSULE_MAX_WIRE_BYTES}-byte ceiling"
        )));
    }

    let mut inner = fallible_zeroizing_vec(inner_len, "share capsule plaintext")?;
    inner.push(INNER_SCHEMA_VERSION_V1);
    match &capsule.payload_mode {
        SharePayloadMode::V3Subkey {
            payload_key,
            plaintext_size,
        } => {
            inner.push(MODE_TAG_V3_SUBKEY);
            inner.extend_from_slice(&payload_key[..]);
            inner.extend_from_slice(&plaintext_size.to_be_bytes());
        }
        SharePayloadMode::RawCiphertext {
            expected_blake3_etag,
        } => {
            inner.push(MODE_TAG_RAW_CIPHERTEXT);
            match expected_blake3_etag {
                Some(digest) => {
                    inner.push(0x01);
                    inner.extend_from_slice(digest);
                }
                None => {
                    inner.push(0x00);
                }
            }
        }
    }
    inner.extend_from_slice(&capsule.file_length.to_be_bytes());
    match capsule.expires_at_unix_ms {
        Some(exp_ms) => {
            inner.push(0x01);
            inner.extend_from_slice(&exp_ms.to_be_bytes());
        }
        None => {
            inner.push(0x00);
        }
    }
    inner.extend_from_slice(&capsule.datamap_root_blake3);
    match clean_filename.as_ref() {
        Some(name) => {
            inner.push(0x01);
            inner.push(name.len() as u8);
            inner.extend_from_slice(name.as_bytes());
        }
        None => {
            inner.push(0x00);
        }
    }
    inner.extend_from_slice(&(dm_bytes.len() as u16).to_be_bytes());
    inner.extend_from_slice(dm_bytes);
    debug_assert_eq!(inner.len(), inner_len);

    let mut nonce_bytes = [0u8; SHARE_CAPSULE_NONCE_LEN];
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| {
        S3nomiError::internal(format!(
            "CSPRNG failure generating share capsule nonce: {e}"
        ))
    })?;

    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &aad, &mut inner)
        .map_err(|e| S3nomiError::internal(format!("Share capsule AEAD seal failure: {e}")))?;

    let mut wire = Vec::new();
    if wire.try_reserve_exact(total_wire_len).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {total_wire_len} bytes for sealed share capsule"
        )));
    }
    wire.extend_from_slice(&SHARE_CAPSULE_MAGIC_V1);
    wire.extend_from_slice(&nonce_bytes);
    wire.extend_from_slice(&inner);
    wire.extend_from_slice(tag.as_slice());
    nonce_bytes.zeroize();
    debug_assert_eq!(wire.len(), total_wire_len);
    Ok(wire)
}

/// Authenticates and unseals an `S3S\x01` share capsule (`48..=4096 B`) using `capsule_key`,
/// verifying `aad = b"S3S\x01:" || share_id.as_bytes()`, enforcing client-side `expires_at_unix_ms`
/// against `now_unix_ms`, and verifying `datamap_root_blake3` in $O(1)$ (`35.1`, `35.2`).
pub fn unseal_share_capsule_v1(
    wire_bytes: &[u8],
    capsule_key: &[u8; 32],
    share_id: &str,
    now_unix_ms: u64,
) -> Result<ShareCapsuleV1, S3nomiError> {
    validate_sealed_share_capsule_envelope(wire_bytes)?;
    let aad = build_share_capsule_aad(share_id)?;
    let aead_key = derive_share_capsule_aead_key(capsule_key)?;

    let magic_len = SHARE_CAPSULE_MAGIC_V1.len();
    let nonce_end = magic_len + SHARE_CAPSULE_NONCE_LEN;
    let tag_start = wire_bytes.len() - SHARE_CAPSULE_TAG_LEN;
    let nonce = chacha20poly1305::Nonce::from_slice(&wire_bytes[magic_len..nonce_end]);
    let tag = chacha20poly1305::Tag::from_slice(&wire_bytes[tag_start..]);
    let ciphertext = &wire_bytes[nonce_end..tag_start];

    let mut plain = fallible_zeroizing_vec(ciphertext.len(), "share capsule unseal buffer")?;
    plain.extend_from_slice(ciphertext);

    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    cipher
        .decrypt_in_place_detached(nonce, &aad, &mut plain, tag)
        .map_err(|_| {
            S3nomiError::share_capsule_invalid(
                "Share capsule AEAD authentication failed (wrong #fragment key, share_id mismatch, or tampered capsule)",
            )
        })?;

    parse_inner_capsule_v1(&plain, now_unix_ms)
}

/// Convenience wrapper decoding a `43`-char `base64url_nopad` URL `#fragment` token and unsealing
/// `wire_bytes` in `Zeroizing` memory with `share_id` AAD and `now_unix_ms` expiry check (`35.1`, `35.2`).
pub fn unseal_share_capsule_from_fragment(
    wire_bytes: &[u8],
    share_id: &str,
    fragment_token: &str,
    now_unix_ms: u64,
) -> Result<ShareCapsuleV1, S3nomiError> {
    let capsule_key = decode_capsule_fragment_token(fragment_token)?;
    unseal_share_capsule_v1(wire_bytes, &capsule_key, share_id, now_unix_ms)
}

fn parse_inner_capsule_v1(plain: &[u8], now_unix_ms: u64) -> Result<ShareCapsuleV1, S3nomiError> {
    let mut cur = 0usize;
    let read_u8 = |cur: &mut usize| -> Result<u8, S3nomiError> {
        if *cur >= plain.len() {
            return Err(S3nomiError::share_capsule_invalid(
                "Truncated inner share capsule payload",
            ));
        }
        let b = plain[*cur];
        *cur += 1;
        Ok(b)
    };
    let read_slice = |cur: &mut usize, len: usize| -> Result<&[u8], S3nomiError> {
        let end = cur.checked_add(len).ok_or_else(|| {
            S3nomiError::share_capsule_invalid("Inner share capsule offset overflow")
        })?;
        if end > plain.len() {
            return Err(S3nomiError::share_capsule_invalid(
                "Truncated inner share capsule field",
            ));
        }
        let slice = &plain[*cur..end];
        *cur = end;
        Ok(slice)
    };

    let version = read_u8(&mut cur)?;
    if version != INNER_SCHEMA_VERSION_V1 {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Unsupported inner share capsule schema version 0x{version:02x}"
        )));
    }

    let mode_tag = read_u8(&mut cur)?;
    let payload_mode = match mode_tag {
        MODE_TAG_V3_SUBKEY => {
            let key_slice = read_slice(&mut cur, 32)?;
            let mut payload_key = Zeroizing::new([0u8; 32]);
            payload_key.copy_from_slice(key_slice);
            if ct_eq_bytes(&payload_key, &[0u8; 32]) {
                return Err(S3nomiError::share_capsule_invalid(
                    "V3Subkey share capsule payload_key cannot be all zeros",
                ));
            }
            let sz_slice = read_slice(&mut cur, 8)?;
            let mut sz_arr = [0u8; 8];
            sz_arr.copy_from_slice(sz_slice);
            let plaintext_size = u64::from_be_bytes(sz_arr);
            SharePayloadMode::V3Subkey {
                payload_key,
                plaintext_size,
            }
        }
        MODE_TAG_RAW_CIPHERTEXT => {
            let has_etag = read_u8(&mut cur)?;
            let expected_blake3_etag = match has_etag {
                0x00 => None,
                0x01 => {
                    let digest_slice = read_slice(&mut cur, 32)?;
                    let mut digest = [0u8; 32];
                    digest.copy_from_slice(digest_slice);
                    Some(digest)
                }
                _ => {
                    return Err(S3nomiError::share_capsule_invalid(
                        "Invalid RawCiphertext ETag presence flag in share capsule",
                    ))
                }
            };
            SharePayloadMode::RawCiphertext {
                expected_blake3_etag,
            }
        }
        _ => {
            return Err(S3nomiError::share_capsule_invalid(format!(
                "Unknown share capsule payload mode tag 0x{mode_tag:02x}"
            )))
        }
    };

    let flen_slice = read_slice(&mut cur, 8)?;
    let mut flen_arr = [0u8; 8];
    flen_arr.copy_from_slice(flen_slice);
    let file_length = u64::from_be_bytes(flen_arr);

    if let SharePayloadMode::V3Subkey { plaintext_size, .. } = &payload_mode {
        if !is_valid_v3_wire_plaintext_pair(file_length, *plaintext_size) {
            return Err(S3nomiError::share_capsule_invalid(
                "V3Subkey share capsule wire file_length is inconsistent with plaintext_size",
            ));
        }
    }

    let has_expiry = read_u8(&mut cur)?;
    let expires_at_unix_ms = match has_expiry {
        0x00 => None,
        0x01 => {
            let exp_slice = read_slice(&mut cur, 8)?;
            let mut exp_arr = [0u8; 8];
            exp_arr.copy_from_slice(exp_slice);
            let exp_ms = u64::from_be_bytes(exp_arr);
            if exp_ms == 0 {
                return Err(S3nomiError::share_capsule_invalid(
                    "Invalid zero expires_at_unix_ms in share capsule",
                ));
            }
            Some(exp_ms)
        }
        _ => {
            return Err(S3nomiError::share_capsule_invalid(
                "Invalid expiry presence flag in share capsule",
            ))
        }
    };

    let dm_digest_slice = read_slice(&mut cur, 32)?;
    let mut datamap_root_blake3 = [0u8; 32];
    datamap_root_blake3.copy_from_slice(dm_digest_slice);

    let has_name = read_u8(&mut cur)?;
    let display_filename = match has_name {
        0x00 => None,
        0x01 => {
            let name_len = read_u8(&mut cur)? as usize;
            if name_len == 0 || name_len > MAX_SHARE_DISPLAY_FILENAME_BYTES {
                return Err(S3nomiError::share_capsule_invalid(
                    "Invalid display_filename length in share capsule",
                ));
            }
            let name_bytes = read_slice(&mut cur, name_len)?;
            let raw_name = std::str::from_utf8(name_bytes).map_err(|_| {
                S3nomiError::share_capsule_invalid(
                    "Invalid UTF-8 display_filename in share capsule",
                )
            })?;
            let sanitized = sanitize_share_display_filename(Some(raw_name)).ok_or_else(|| {
                S3nomiError::share_capsule_invalid(
                    "Unsanitized or traversal display_filename in share capsule",
                )
            })?;
            if sanitized != raw_name {
                return Err(S3nomiError::share_capsule_invalid(
                    "Non-canonical display_filename in share capsule",
                ));
            }
            Some(sanitized)
        }
        _ => {
            return Err(S3nomiError::share_capsule_invalid(
                "Invalid display_filename flag in share capsule",
            ))
        }
    };

    let dm_len_slice = read_slice(&mut cur, 2)?;
    let dm_len = u16::from_be_bytes([dm_len_slice[0], dm_len_slice[1]]) as usize;
    if dm_len == 0 {
        return Err(S3nomiError::share_capsule_invalid(
            "Empty DataMap in share capsule",
        ));
    }
    let dm_bytes = read_slice(&mut cur, dm_len)?;
    if cur != plain.len() {
        return Err(S3nomiError::share_capsule_invalid(
            "Trailing unparsed bytes in inner share capsule",
        ));
    }
    let dm_str = std::str::from_utf8(dm_bytes).map_err(|_| {
        S3nomiError::share_capsule_invalid("Invalid UTF-8 DataMap URI in share capsule")
    })?;
    let data_map = validate_capsule_datamap_uri(dm_str)?;

    if let Some(exp_ms) = expires_at_unix_ms {
        if now_unix_ms >= exp_ms {
            return Err(S3nomiError::share_link_expired_or_revoked(
                "Share link has expired (enforced by sealed capsule TTL)",
            ));
        }
    }

    verify_capsule_datamap_digest(&data_map, file_length, &datamap_root_blake3)?;

    Ok(ShareCapsuleV1 {
        data_map,
        file_length,
        expires_at_unix_ms,
        datamap_root_blake3,
        display_filename,
        payload_mode,
    })
}
