//! `S3S\x01` ChaCha20-Poly1305 sealed share capsule wire codec (`35.1`).
//!
//! Wire envelope (`48..=4096` bytes):
//! `[4B magic b"S3S\x01" || 12B CSPRNG nonce || ciphertext || 16B Poly1305 tag]`
//!
//! Inner binary plaintext schema (version `0x01`, `batch_offset` strictly `0`):
//! - `inner_version: u8` (`0x01`)
//! - `mode_tag: u8`:
//!   - `0x01` (`V3Subkey`): `[32B payload_key || 8B plaintext_size_be]`
//!   - `0x02` (`RawCiphertext`): `[1B has_etag (0x00 | 0x01) || optional 32B expected_blake3_etag]`
//! - `file_length_be: [u8; 8]` (`u64` Autonomi wire object length; `>= 48` and `> plaintext_size` for `V3Subkey`)
//! - `has_display_filename: u8` (`0x00` | `0x01`):
//!   - when `0x01`: `[1B name_len (1..=255) || UTF-8 sanitized basename bytes]`
//! - `datamap_len_be: [u8; 2]` (`u16` byte length) + `UTF-8 normalized "autonomi://..." DataMap URI`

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

/// Domain-separated Poly1305 Associated Data (`AAD`) authenticating the `S3S\x01` capsule (`35.1`).
pub const SHARE_CAPSULE_AEAD_AAD: &[u8] = b"s3nomi-v3-share-capsule-aad-v1";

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

#[inline]
fn is_forbidden_filename_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn truncate_utf8_preserving_ext(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_string();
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
                return format!("{stem}{ext}");
            }
        }
    }
    let mut end = max_bytes;
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end]
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.')
        .to_string()
}

/// Sanitizes an optional share `display_filename` to a single control-free, bidi-safe basename
/// (`<= 255` UTF-8 bytes), stripping leading directory components and rejecting traversal leaves
/// (`"."`, `".."`, trailing-slash directory paths, or control-only strings) (`35.1`).
pub fn sanitize_share_display_filename(raw: Option<&str>) -> Option<String> {
    let input = raw?;
    let trimmed_outer = input.trim();
    if trimmed_outer.is_empty() || trimmed_outer.ends_with(['/', '\\']) {
        return None;
    }
    let raw_leaf = trimmed_outer.rsplit(['/', '\\']).next()?;
    let leaf_trimmed = raw_leaf.trim();
    if leaf_trimmed.is_empty() || leaf_trimmed == "." || leaf_trimmed == ".." {
        return None;
    }

    let mut cleaned = Zeroizing::new(String::with_capacity(leaf_trimmed.len()));
    for ch in leaf_trimmed.chars() {
        if !is_forbidden_filename_char(ch) {
            cleaned.push(ch);
        }
    }
    let normalized = cleaned
        .trim_start_matches(|c: char| c.is_whitespace())
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    if normalized.is_empty() || normalized == "." || normalized == ".." {
        return None;
    }
    let bounded = truncate_utf8_preserving_ext(normalized, MAX_SHARE_DISPLAY_FILENAME_BYTES);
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

/// Unsealed contents of a zero-knowledge `S3S\x01` share capsule (`batch_offset` strictly `0`) (`35.1`).
#[derive(Clone, PartialEq, Eq)]
pub struct ShareCapsuleV1 {
    pub data_map: String,
    pub file_length: u64,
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
            .field("has_display_filename", &self.display_filename.is_some())
            .field("payload_mode", &self.payload_mode)
            .finish()
    }
}

impl Drop for ShareCapsuleV1 {
    fn drop(&mut self) {
        self.data_map.zeroize();
        self.file_length = 0;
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

/// Seals a [`ShareCapsuleV1`] into its `[4B b"S3S\x01" || 12B nonce || ciphertext || 16B tag]`
/// wire envelope (`48..=4096 B`) under `capsule_key` (`35.1`).
pub fn seal_share_capsule_v1(
    capsule: &ShareCapsuleV1,
    capsule_key: &[u8; 32],
) -> Result<Vec<u8>, S3nomiError> {
    let aead_key = derive_share_capsule_aead_key(capsule_key)?;
    let normalized_dm = validate_capsule_datamap_uri(&capsule.data_map)?;
    let dm_bytes = normalized_dm.as_bytes();
    if dm_bytes.is_empty() || dm_bytes.len() > u16::MAX as usize {
        return Err(S3nomiError::share_capsule_invalid(
            "Share capsule DataMap length out of bounds",
        ));
    }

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
    let name_wire_len = match clean_filename.as_ref() {
        Some(name) => 1 + 1 + name.len(),
        None => 1,
    };
    let inner_len = 1 + 1 + mode_len + 8 + name_wire_len + 2 + dm_bytes.len();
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
        .encrypt_in_place_detached(nonce, SHARE_CAPSULE_AEAD_AAD, &mut inner)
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

/// Authenticates and unseals an `S3S\x01` share capsule (`48..=4096 B`) using `capsule_key` (`35.1`).
pub fn unseal_share_capsule_v1(
    wire_bytes: &[u8],
    capsule_key: &[u8; 32],
) -> Result<ShareCapsuleV1, S3nomiError> {
    validate_sealed_share_capsule_envelope(wire_bytes)?;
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
        .decrypt_in_place_detached(nonce, SHARE_CAPSULE_AEAD_AAD, &mut plain, tag)
        .map_err(|_| {
            S3nomiError::share_capsule_invalid(
                "Share capsule AEAD authentication failed (wrong #fragment key or tampered capsule)",
            )
        })?;

    parse_inner_capsule_v1(&plain)
}

/// Convenience wrapper decoding a `43`-char `base64url_nopad` URL `#fragment` token and unsealing
/// `wire_bytes` in `Zeroizing` memory (`35.1`).
pub fn unseal_share_capsule_from_fragment(
    wire_bytes: &[u8],
    fragment_token: &str,
) -> Result<ShareCapsuleV1, S3nomiError> {
    let capsule_key = decode_capsule_fragment_token(fragment_token)?;
    unseal_share_capsule_v1(wire_bytes, &capsule_key)
}

fn parse_inner_capsule_v1(plain: &[u8]) -> Result<ShareCapsuleV1, S3nomiError> {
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

    Ok(ShareCapsuleV1 {
        data_map,
        file_length,
        display_filename,
        payload_mode,
    })
}
