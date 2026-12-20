//! Self-attested `S3S\x01` share capsule unsealing, client TTL & `datamap_root_blake3`
//! verification, and zero-gateway `S3N\x03` / `RawCiphertext` WebRTC streaming (`35.2`).

use crate::error::OobWasmError;
use crate::reader::{
    check_cancelled, parse_autonomi_datamap_uri_with_limits, read_oob_wire_range_with_fetcher,
    resolve_root_datamap_with_limits, validate_container_window, validate_datamap_chunk_bounds,
    CancelSignal, LocalBoxFuture, OobSidecarRegistry, OobWasmRetryPolicy, WasmChunkFetcher,
    MAX_SHARE_CHUNK_COUNT, MAX_SHARE_DATAMAP_CHILD_DEPTH, MAX_SHARE_SERIALIZED_DATAMAP_BYTES,
    MAX_WASM_SINGLE_RANGE_READ_BYTES,
};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use self_encryption::{DataMap, DataMapIndex};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;
use zeroize::{Zeroize, Zeroizing};

pub const SHARE_CAPSULE_MAGIC_V1: [u8; 4] = *b"S3S\x01";
pub const SHARE_CAPSULE_NONCE_LEN: usize = 12;
pub const SHARE_CAPSULE_TAG_LEN: usize = 16;
pub const SHARE_CAPSULE_OVERHEAD_BYTES: usize =
    SHARE_CAPSULE_MAGIC_V1.len() + SHARE_CAPSULE_NONCE_LEN + SHARE_CAPSULE_TAG_LEN;
pub const SHARE_CAPSULE_MIN_WIRE_BYTES: usize = 48;
pub const SHARE_CAPSULE_MAX_WIRE_BYTES: usize = 4096;

pub const SHARE_CAPSULE_KEY_KDF_CONTEXT: &str = "s3nomi-v3-share-capsule-key-v1";
pub const SHARE_CAPSULE_AEAD_AAD_PREFIX: &[u8] = b"S3S\x01:";
pub const SHARE_DATAMAP_ROOT_KDF_CONTEXT: &[u8] = b"s3nomi-v3-share-datamap-root-v1:";
pub const SHARE_DATAMAP_CHILD_KDF_CONTEXT: &[u8] = b"s3nomi-v3-share-child-datamap-b3-v1:";

pub const SHARE_ID_PREFIX: &str = "sh_";
pub const MAX_SHARE_ID_LEN: usize = 128;
pub const SHARE_CAPSULE_FRAGMENT_TOKEN_LEN: usize = 43;
pub const MAX_SHARE_DISPLAY_FILENAME_BYTES: usize = 255;

pub const MAX_OPEN_SHARE_CAPSULES: usize = 64;
pub const RAW_CIPHERTEXT_STREAM_SLICE_BYTES: u64 = 4 * 1024 * 1024;

pub const ENVELOPE_MAGIC_V3: [u8; 4] = *b"S3N\x03";
pub const KDF_PROFILE_ARGON2ID_64MIB: u8 = 0x01;
pub const MIN_STREAM_CHUNK_SHIFT: u8 = 16;
pub const MAX_STREAM_CHUNK_SHIFT: u8 = 24;
pub const ENVELOPE_SALT_LEN: usize = 16;
pub const ENVELOPE_BASE_NONCE_LEN: usize = 8;
pub const ENVELOPE_NONCE_LEN: usize = 12;
pub const ENVELOPE_HEADER_LEN: usize = 32;
pub const ENVELOPE_TAG_LEN: usize = 16;
pub const ENVELOPE_OVERHEAD_LEN: usize = ENVELOPE_HEADER_LEN + ENVELOPE_TAG_LEN;
pub const STREAM_CHUNK_AAD_LEN: usize = ENVELOPE_HEADER_LEN + 4 + 1;

const INNER_SCHEMA_VERSION_V1: u8 = 0x01;
const MODE_TAG_V3_SUBKEY: u8 = 0x01;
const MODE_TAG_RAW_CIPHERTEXT: u8 = 0x02;

#[cfg(any(test, s3nomi_it_hooks))]
const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[inline]
pub fn ct_eq_bytes<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0u8;
    for i in 0..N {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn fallible_zeroizing_vec(cap: usize, label: &str) -> Result<Zeroizing<Vec<u8>>, OobWasmError> {
    let mut v = Vec::new();
    if cap > 0 && v.try_reserve_exact(cap).is_err() {
        return Err(OobWasmError::too_large(format!(
            "Unable to reserve {cap} bytes for {label}"
        )));
    }
    Ok(Zeroizing::new(v))
}

/// Validates a canonical `share_id` (`"sh_..."` prefix, ASCII `[A-Za-z0-9_-]`, `4..=128` chars,
/// rejecting leading/trailing whitespace) (`35.2`).
pub fn validate_capsule_share_id(raw: &str) -> Result<&str, OobWasmError> {
    if raw.len() <= SHARE_ID_PREFIX.len()
        || raw.len() > MAX_SHARE_ID_LEN
        || !raw.starts_with(SHARE_ID_PREFIX)
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(OobWasmError::share_capsule_invalid(
            "Invalid share_id format for S3S\\x01 capsule AAD (expected 4..=128 ASCII sh_<alnum_dash_underscore>)",
        ));
    }
    Ok(raw)
}

/// Builds `aad = b"S3S\x01:" || share_id.as_bytes()` (`35.2`).
pub fn build_share_capsule_aead_aad(share_id: &str) -> Result<Vec<u8>, OobWasmError> {
    let valid_id = validate_capsule_share_id(share_id)?;
    let mut aad = Vec::new();
    let total_len = SHARE_CAPSULE_AEAD_AAD_PREFIX.len() + valid_id.len();
    if aad.try_reserve_exact(total_len).is_err() {
        return Err(OobWasmError::too_large(
            "Unable to reserve S3S\\x01 share capsule AAD buffer",
        ));
    }
    aad.extend_from_slice(SHARE_CAPSULE_AEAD_AAD_PREFIX);
    aad.extend_from_slice(valid_id.as_bytes());
    Ok(aad)
}

/// Derives the 256-bit ChaCha20-Poly1305 AEAD key from the 32-byte URL fragment `capsule_key` (`35.1`).
pub fn derive_share_capsule_aead_key(
    capsule_key: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, OobWasmError> {
    if ct_eq_bytes(capsule_key, &[0u8; 32]) {
        return Err(OobWasmError::share_capsule_invalid(
            "Share capsule key cannot be all zeros",
        ));
    }
    let derived = blake3::derive_key(SHARE_CAPSULE_KEY_KDF_CONTEXT, capsule_key);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&derived);
    Ok(out)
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

/// Decodes a canonical `base64url_nopad` token without padding or non-canonical trailing bits (`35.1`).
pub fn decode_base64url_nopad_bounded(
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, OobWasmError> {
    let src = encoded.as_bytes();
    if src.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let rem = src.len() % 4;
    if rem == 1 {
        return Err(OobWasmError::share_capsule_invalid(
            "Invalid base64url token length",
        ));
    }
    let tail_bytes = match rem {
        0 => 0usize,
        2 => 1usize,
        3 => 2usize,
        _ => {
            return Err(OobWasmError::share_capsule_invalid(
                "Invalid base64url token remainder",
            ))
        }
    };
    let decoded_len = (src.len() / 4)
        .checked_mul(3)
        .and_then(|v| v.checked_add(tail_bytes))
        .ok_or_else(|| OobWasmError::share_capsule_invalid("Base64url token length overflow"))?;
    if decoded_len > max_decoded_bytes {
        return Err(OobWasmError::share_capsule_invalid(format!(
            "Decoded base64url payload ({decoded_len} bytes) exceeds {max_decoded_bytes}-byte limit"
        )));
    }

    let mut out = fallible_zeroizing_vec(decoded_len, "base64url decode buffer")?;
    let full_quads = src.len() / 4;
    for q in 0..full_quads {
        let base = q * 4;
        let s0 = decode_base64url_sextet(src[base])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[base + 1])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        let s2 = decode_base64url_sextet(src[base + 2])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        let s3 = decode_base64url_sextet(src[base + 3])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        out.push((s0 << 2) | (s1 >> 4));
        out.push((s1 << 4) | (s2 >> 2));
        out.push((s2 << 6) | s3);
    }

    let tail = full_quads * 4;
    if rem == 2 {
        let s0 = decode_base64url_sextet(src[tail])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[tail + 1])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        if (s1 & 0x0f) != 0 {
            return Err(OobWasmError::share_capsule_invalid(
                "Non-canonical trailing bits in base64url token",
            ));
        }
        out.push((s0 << 2) | (s1 >> 4));
    } else if rem == 3 {
        let s0 = decode_base64url_sextet(src[tail])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[tail + 1])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        let s2 = decode_base64url_sextet(src[tail + 2])
            .ok_or_else(|| OobWasmError::share_capsule_invalid("Invalid base64url character"))?;
        if (s2 & 0x03) != 0 {
            return Err(OobWasmError::share_capsule_invalid(
                "Non-canonical trailing bits in base64url token",
            ));
        }
        out.push((s0 << 2) | (s1 >> 4));
        out.push((s1 << 4) | (s2 >> 2));
    }

    Ok(out)
}

/// Decodes a `43`-character `base64url_nopad` URL `#fragment` token into a `Zeroizing<[u8; 32]>` (`35.1`).
pub fn decode_capsule_fragment_token(token: &str) -> Result<Zeroizing<[u8; 32]>, OobWasmError> {
    let body = token.strip_prefix('#').unwrap_or(token);
    if body.len() != SHARE_CAPSULE_FRAGMENT_TOKEN_LEN {
        return Err(OobWasmError::share_capsule_invalid(
            "Share link fragment key must be exactly 43 base64url characters",
        ));
    }
    let decoded = decode_base64url_nopad_bounded(body, 32)?;
    if decoded.len() != 32 {
        return Err(OobWasmError::share_capsule_invalid(
            "Share link fragment key did not decode to 32 bytes",
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    if ct_eq_bytes(&key, &[0u8; 32]) {
        return Err(OobWasmError::share_capsule_invalid(
            "Share capsule key cannot be all zeros",
        ));
    }
    Ok(key)
}

#[cfg(any(test, s3nomi_it_hooks))]
pub fn encode_base64url_nopad(bytes: &[u8]) -> Result<Zeroizing<String>, OobWasmError> {
    let out_len = (bytes.len() / 3)
        .checked_mul(4)
        .and_then(|v| match bytes.len() % 3 {
            0 => Some(v),
            1 => v.checked_add(2),
            _ => v.checked_add(3),
        })
        .ok_or_else(|| OobWasmError::too_large("base64url output size overflow"))?;
    let mut out = Zeroizing::new(String::new());
    if out.try_reserve_exact(out_len).is_err() {
        return Err(OobWasmError::too_large(
            "Unable to reserve base64url encode buffer",
        ));
    }
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let b0 = bytes[i];
        let b1 = bytes[i + 1];
        let b2 = bytes[i + 2];
        out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize] as char);
        out.push(BASE64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(BASE64URL_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        out.push(BASE64URL_ALPHABET[(b2 & 0x3f) as usize] as char);
        i += 3;
    }
    match bytes.len() - i {
        1 => {
            let b0 = bytes[i];
            out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize] as char);
            out.push(BASE64URL_ALPHABET[((b0 & 0x03) << 4) as usize] as char);
        }
        2 => {
            let b0 = bytes[i];
            let b1 = bytes[i + 1];
            out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize] as char);
            out.push(BASE64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(BASE64URL_ALPHABET[((b1 & 0x0f) << 2) as usize] as char);
        }
        _ => {}
    }
    Ok(out)
}

#[cfg(any(test, s3nomi_it_hooks))]
pub fn derive_share_id_from_token(token: &[u8; 24]) -> Result<String, OobWasmError> {
    let derived = blake3::derive_key("s3nomi-v3-share-id-v1", token);
    let suffix = encode_base64url_nopad(&derived[..24])?;
    Ok(format!("{SHARE_ID_PREFIX}{}", *suffix))
}

#[inline]
fn is_unicode_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

#[inline]
fn is_zero_width_spoof_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

#[inline]
fn skip_csi_sequence(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], 0x20..=0x3F) {
        i += 1;
    }
    if i < bytes.len() && matches!(bytes[i], 0x40..=0x7E) {
        i += 1;
    }
    i
}

#[inline]
fn skip_string_escape_sequence(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x07 || b == 0x18 || b == 0x1A {
            return i + 1;
        }
        if b == b'\n' || b == b'\r' {
            return i;
        }
        if b == 0x1B {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                return i + 2;
            }
            return i;
        }
        if b == 0xC2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9C {
            return i + 2;
        }
        let step = s[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    i
}

#[inline]
fn skip_esc_sequence(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    i += 1;
    if i >= bytes.len() {
        return i;
    }
    match bytes[i] {
        b'[' => skip_csi_sequence(bytes, i + 1),
        b']' | b'P' | b'X' | b'^' | b'_' => skip_string_escape_sequence(s, i + 1),
        0x20..=0x2F => {
            while i < bytes.len() && matches!(bytes[i], 0x20..=0x2F) {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], 0x30..=0x7E) {
                i += 1;
            }
            i
        }
        0x30..=0x7E => i + 1,
        _ => i,
    }
}

/// Exact 1:1 mirror of `crate::s3_utils::strip_escapes_bidi_zw_controls` using fallible `try_reserve`.
fn strip_escapes_bidi_zw_controls(input: &str) -> Option<String> {
    if input.is_empty() {
        return Some(String::new());
    }
    let bytes = input.as_bytes();
    let mut out = String::new();
    out.try_reserve(input.len().min(64 * 1024)).ok()?;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i = skip_esc_sequence(input, i);
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        let next_i = i + ch.len_utf8();
        match ch {
            '\u{009B}' => {
                i = skip_csi_sequence(bytes, next_i);
                continue;
            }
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                i = skip_string_escape_sequence(input, next_i);
                continue;
            }
            _ => {}
        }
        if is_unicode_bidi_control(ch) || is_zero_width_spoof_char(ch) || ch.is_control() {
            i = next_i;
            continue;
        }
        out.try_reserve(ch.len_utf8()).ok()?;
        out.push(ch);
        i = next_i;
    }
    Some(out)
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
/// `/` and `\` splitting, 1:1 matching `rust/src/share_links/capsule.rs` (`35.1`, `36.2`).
pub fn sanitize_share_display_filename(raw: Option<&str>) -> Option<String> {
    let input = raw?;
    let clean_all = Zeroizing::new(strip_escapes_bidi_zw_controls(input)?);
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

/// Computes canonical `datamap_root_blake3` over unwrapped root `DataMapIndex` + `file_length` (`35.2`).
pub fn compute_datamap_root_blake3_from_index(index: &DataMapIndex, file_length: u64) -> [u8; 32] {
    let infos = index.infos();
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHARE_DATAMAP_ROOT_KDF_CONTEXT);
    hasher.update(&(infos.len() as u64).to_be_bytes());
    for info in infos {
        hasher.update(&(info.index as u64).to_be_bytes());
        hasher.update(&info.dst_hash.0);
        hasher.update(&info.src_hash.0);
        hasher.update(&(info.src_size as u64).to_be_bytes());
    }
    hasher.update(&file_length.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes canonical Child-`DataMap` commitment (`s3nomi-v3-share-child-datamap-b3-v1:`)
/// over a Child `DataMap` (`child: Some(1..=4)`) + `file_length` (`43.2`).
pub fn compute_datamap_child_blake3_from_datamap(
    child_dm: &DataMap,
    file_length: u64,
) -> Result<[u8; 32], OobWasmError> {
    let Some(depth) = child_dm.child() else {
        return Err(OobWasmError::share_capsule_invalid(
            "Cannot compute child DataMap digest from a root DataMap",
        ));
    };
    if depth == 0 || depth > MAX_SHARE_DATAMAP_CHILD_DEPTH {
        return Err(OobWasmError::share_capsule_invalid(format!(
            "Share DataMap child depth ({depth}) out of supported range 1..={MAX_SHARE_DATAMAP_CHILD_DEPTH}"
        )));
    }
    let index = DataMapIndex::new(child_dm).map_err(|e| {
        OobWasmError::coordinate_invalid(format!("Invalid child share DataMap index: {e}"))
    })?;
    let infos = index.infos();
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHARE_DATAMAP_CHILD_KDF_CONTEXT);
    hasher.update(&(depth as u64).to_be_bytes());
    hasher.update(&(infos.len() as u64).to_be_bytes());
    for info in infos {
        hasher.update(&(info.index as u64).to_be_bytes());
        hasher.update(&info.dst_hash.0);
        hasher.update(&info.src_hash.0);
        hasher.update(&(info.src_size as u64).to_be_bytes());
    }
    hasher.update(&file_length.to_be_bytes());
    Ok(*hasher.finalize().as_bytes())
}

/// Verifies `index` + `file_length` against a sealed capsule's `datamap_root_blake3` (`35.2`).
pub fn verify_root_datamap_digest(
    index: &DataMapIndex,
    file_length: u64,
    expected_root_blake3: &[u8; 32],
) -> Result<(), OobWasmError> {
    let actual = compute_datamap_root_blake3_from_index(index, file_length);
    if !ct_eq_bytes(&actual, expected_root_blake3) {
        return Err(OobWasmError::share_capsule_invalid(
            "Share capsule datamap_root_blake3 mismatch against unwrapped root DataMap",
        ));
    }
    Ok(())
}

/// Decoded 32-byte `S3N\x03` header (`35.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareEnvelopeHeaderV3 {
    pub kdf_profile: u8,
    pub chunk_shift: u8,
    pub salt: [u8; ENVELOPE_SALT_LEN],
    pub base_nonce: [u8; ENVELOPE_BASE_NONCE_LEN],
    pub raw_header: [u8; ENVELOPE_HEADER_LEN],
}

impl ShareEnvelopeHeaderV3 {
    #[inline]
    pub fn chunk_plain_len(&self) -> usize {
        1usize << (self.chunk_shift as usize)
    }

    #[inline]
    pub fn chunk_wire_len(&self) -> usize {
        self.chunk_plain_len() + ENVELOPE_TAG_LEN
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, OobWasmError> {
        if bytes.len() < ENVELOPE_HEADER_LEN {
            return Err(OobWasmError::share_capsule_invalid(
                "Payload too short for ChaCha20-Poly1305 S3N\\x03 envelope",
            ));
        }
        if bytes[0..4] != ENVELOPE_MAGIC_V3 {
            return Err(OobWasmError::non_v3_bespoke_ciphertext(
                "Shared Autonomi object is not a valid S3N\\x03 v3 encrypted stream",
            ));
        }
        let kdf_profile = bytes[4];
        if kdf_profile != KDF_PROFILE_ARGON2ID_64MIB {
            return Err(OobWasmError::share_capsule_invalid(format!(
                "Unsupported S3N\\x03 KDF profile 0x{kdf_profile:02x}"
            )));
        }
        let chunk_shift = bytes[5];
        if !(MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT).contains(&chunk_shift) {
            return Err(OobWasmError::share_capsule_invalid(format!(
                "Invalid S3N\\x03 chunk_shift {chunk_shift} (allowed {MIN_STREAM_CHUNK_SHIFT}..={MAX_STREAM_CHUNK_SHIFT})"
            )));
        }
        if bytes[6] != 0 || bytes[7] != 0 {
            return Err(OobWasmError::share_capsule_invalid(
                "Unsupported non-zero reserved flags in S3N\\x03 header",
            ));
        }
        let mut raw_header = [0u8; ENVELOPE_HEADER_LEN];
        raw_header.copy_from_slice(&bytes[..ENVELOPE_HEADER_LEN]);
        let mut salt = [0u8; ENVELOPE_SALT_LEN];
        salt.copy_from_slice(&bytes[8..24]);
        let mut base_nonce = [0u8; ENVELOPE_BASE_NONCE_LEN];
        base_nonce.copy_from_slice(&bytes[24..32]);
        Ok(Self {
            kdf_profile,
            chunk_shift,
            salt,
            base_nonce,
            raw_header,
        })
    }
}

/// Deterministic `O(1)` wire layout calculator for `S3N\x03` objects (`35.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareV3WireLayout {
    pub header: ShareEnvelopeHeaderV3,
    pub total_wire_len: u64,
    pub total_plaintext_len: u64,
    pub total_chunks: u32,
}

impl ShareV3WireLayout {
    pub fn compute(
        header: ShareEnvelopeHeaderV3,
        total_wire_len: u64,
    ) -> Result<Self, OobWasmError> {
        if total_wire_len < ENVELOPE_OVERHEAD_LEN as u64 {
            return Err(OobWasmError::share_capsule_invalid(format!(
                "Truncated S3N\\x03 stream: wire size {total_wire_len} < minimum {ENVELOPE_OVERHEAD_LEN} bytes"
            )));
        }
        let body_len = total_wire_len - (ENVELOPE_HEADER_LEN as u64);
        let full_frame_wire = header.chunk_wire_len() as u64;

        let total_chunks_u64 = if body_len <= full_frame_wire {
            1
        } else {
            let rem = body_len % full_frame_wire;
            if rem != 0 && rem <= ENVELOPE_TAG_LEN as u64 {
                return Err(OobWasmError::share_capsule_invalid(format!(
                    "Corrupt S3N\\x03 stream: trailing frame length {rem} cannot hold ciphertext + tag"
                )));
            }
            body_len.div_ceil(full_frame_wire)
        };

        if total_chunks_u64 > 0x7FFF_FFFFu64 {
            return Err(OobWasmError::too_large(
                "S3N\\x03 stream exceeds maximum supported chunk count",
            ));
        }
        let total_chunks = total_chunks_u64 as u32;
        let total_tag_bytes = total_chunks_u64
            .checked_mul(ENVELOPE_TAG_LEN as u64)
            .ok_or_else(|| OobWasmError::too_large("S3N\\x03 tag overhead arithmetic overflow"))?;
        let total_plaintext_len = body_len.checked_sub(total_tag_bytes).ok_or_else(|| {
            OobWasmError::share_capsule_invalid(
                "Truncated S3N\\x03 stream: insufficient bytes for Poly1305 tags",
            )
        })?;

        Ok(Self {
            header,
            total_wire_len,
            total_plaintext_len,
            total_chunks,
        })
    }

    /// Returns `(start_offset, end_exclusive)` in the wire stream for `chunk_index` (`0..total_chunks`).
    pub fn chunk_wire_range(&self, chunk_index: u32) -> Result<(u64, u64), OobWasmError> {
        if chunk_index >= self.total_chunks {
            return Err(OobWasmError::coordinate_invalid(format!(
                "S3N\\x03 chunk index {chunk_index} out of bounds (total_chunks: {})",
                self.total_chunks
            )));
        }
        let full_frame_wire = self.header.chunk_wire_len() as u64;
        if chunk_index == 0 {
            let end = ((ENVELOPE_HEADER_LEN as u64) + full_frame_wire).min(self.total_wire_len);
            Ok((0, end))
        } else {
            let start = (ENVELOPE_HEADER_LEN as u64) + (chunk_index as u64) * full_frame_wire;
            let end = start
                .saturating_add(full_frame_wire)
                .min(self.total_wire_len);
            Ok((start, end))
        }
    }
}

#[inline]
pub fn derive_stream_chunk_nonce(
    base_nonce: &[u8; ENVELOPE_BASE_NONCE_LEN],
    chunk_index: u32,
    is_final: bool,
) -> Result<[u8; ENVELOPE_NONCE_LEN], OobWasmError> {
    if chunk_index > 0x7FFF_FFFF {
        return Err(OobWasmError::coordinate_invalid(
            "STREAM chunk index exceeds 31-bit counter limit",
        ));
    }
    let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
    nonce[0..8].copy_from_slice(base_nonce);
    let counter_word = (chunk_index << 1) | u32::from(is_final);
    nonce[8..12].copy_from_slice(&counter_word.to_be_bytes());
    Ok(nonce)
}

#[inline]
pub fn build_stream_chunk_aad(
    header_bytes: &[u8; ENVELOPE_HEADER_LEN],
    chunk_index: u32,
    is_final: bool,
) -> [u8; STREAM_CHUNK_AAD_LEN] {
    let mut aad = [0u8; STREAM_CHUNK_AAD_LEN];
    aad[0..ENVELOPE_HEADER_LEN].copy_from_slice(header_bytes);
    aad[ENVELOPE_HEADER_LEN..ENVELOPE_HEADER_LEN + 4].copy_from_slice(&chunk_index.to_be_bytes());
    aad[ENVELOPE_HEADER_LEN + 4] = u8::from(is_final);
    aad
}

fn is_valid_v3_wire_plaintext_pair(file_length: u64, plaintext_size: u64) -> bool {
    (MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT).any(|chunk_shift| {
        let probe_hdr = ShareEnvelopeHeaderV3 {
            kdf_profile: KDF_PROFILE_ARGON2ID_64MIB,
            chunk_shift,
            salt: [0u8; ENVELOPE_SALT_LEN],
            base_nonce: [0u8; ENVELOPE_BASE_NONCE_LEN],
            raw_header: [0u8; ENVELOPE_HEADER_LEN],
        };
        ShareV3WireLayout::compute(probe_hdr, file_length)
            .is_ok_and(|layout| layout.total_plaintext_len == plaintext_size)
    })
}

/// Decrypts a single `S3N\x03` chunk (`[ct || 16B tag]`) in-place, returning the plaintext slice length (`35.2`).
pub fn decrypt_v3_stream_chunk_in_place(
    header: &ShareEnvelopeHeaderV3,
    payload_key: &[u8; 32],
    chunk_index: u32,
    is_final: bool,
    ct_and_tag: &mut [u8],
) -> Result<usize, OobWasmError> {
    if ct_and_tag.len() < ENVELOPE_TAG_LEN {
        return Err(OobWasmError::aead_decryption_failed(format!(
            "S3N\\x03 chunk {chunk_index} shorter than 16-byte Poly1305 tag"
        )));
    }
    let ct_len = ct_and_tag.len() - ENVELOPE_TAG_LEN;
    let max_ct_len = header.chunk_plain_len();
    if ct_len > max_ct_len {
        return Err(OobWasmError::share_capsule_invalid(format!(
            "S3N\\x03 chunk {chunk_index} length {ct_len} exceeds chunk_plain_len {max_ct_len}"
        )));
    }
    if !is_final && ct_len != max_ct_len {
        return Err(OobWasmError::share_capsule_invalid(format!(
            "Non-final S3N\\x03 chunk {chunk_index} truncated ({ct_len} != {max_ct_len})"
        )));
    }
    if is_final && chunk_index > 0 && ct_len == 0 {
        return Err(OobWasmError::share_capsule_invalid(
            "Final non-zero S3N\\x03 chunk cannot have 0 plaintext bytes",
        ));
    }

    let nonce = derive_stream_chunk_nonce(&header.base_nonce, chunk_index, is_final)?;
    let aad = build_stream_chunk_aad(&header.raw_header, chunk_index, is_final);
    let (ct_slice, tag_slice) = ct_and_tag.split_at_mut(ct_len);
    let mut tag_arr = [0u8; ENVELOPE_TAG_LEN];
    tag_arr.copy_from_slice(tag_slice);

    let cipher = ChaCha20Poly1305::new(payload_key.into());
    if cipher
        .decrypt_in_place_detached(&nonce.into(), &aad, ct_slice, &tag_arr.into())
        .is_err()
    {
        ct_slice.zeroize();
        return Err(OobWasmError::aead_decryption_failed(format!(
            "ChaCha20-Poly1305 authentication failed on S3N\\x03 chunk {chunk_index}"
        )));
    }
    Ok(ct_len)
}

/// Share decryption / retrieval mode encoded inside `S3S\x01` (`35.1`).
pub enum SharePayloadMode {
    V3Subkey {
        payload_key: Zeroizing<[u8; 32]>,
        plaintext_size: u64,
    },
    RawCiphertext {
        expected_blake3_etag: Option<[u8; 32]>,
    },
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
                .field("has_expected_etag", &expected_blake3_etag.is_some())
                .finish(),
        }
    }
}

/// Verified, unsealed `S3S\x01` share capsule backed by an upfront-parsed `DataMap` (`35.2`).
#[derive(Clone)]
pub struct UnsealedShareCapsule {
    pub share_id: String,
    pub data_map: DataMap,
    pub file_length: u64,
    pub expires_at_unix_ms: Option<u64>,
    pub datamap_root_blake3: [u8; 32],
    pub display_filename: Option<String>,
    pub payload_mode: SharePayloadMode,
}

impl fmt::Debug for UnsealedShareCapsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnsealedShareCapsule")
            .field("share_id", &self.share_id)
            .field("is_child_datamap", &self.data_map.is_child())
            .field("chunk_count", &self.data_map.infos().len())
            .field("file_length", &self.file_length)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("display_filename", &self.display_filename)
            .field("payload_mode", &self.payload_mode)
            .finish()
    }
}

impl Drop for UnsealedShareCapsule {
    fn drop(&mut self) {
        self.share_id.zeroize();
        for info in &mut self.data_map.chunk_identifiers {
            info.dst_hash.0.zeroize();
            info.src_hash.0.zeroize();
            info.index = 0;
            info.src_size = 0;
        }
        self.data_map.chunk_identifiers.clear();
        self.data_map.child = None;
        self.file_length = 0;
        self.expires_at_unix_ms = None;
        self.datamap_root_blake3.zeroize();
        if let Some(ref mut name) = self.display_filename {
            name.zeroize();
        }
        self.display_filename = None;
        match &mut self.payload_mode {
            SharePayloadMode::V3Subkey { plaintext_size, .. } => {
                *plaintext_size = 0;
            }
            SharePayloadMode::RawCiphertext {
                expected_blake3_etag: Some(ref mut digest),
            } => {
                digest.zeroize();
            }
            SharePayloadMode::RawCiphertext {
                expected_blake3_etag: None,
            } => {}
        }
    }
}

fn read_u8(buf: &[u8], cur: &mut usize) -> Result<u8, OobWasmError> {
    let b = *buf.get(*cur).ok_or_else(|| {
        OobWasmError::share_capsule_invalid("Truncated inner S3S\\x01 share capsule payload")
    })?;
    *cur += 1;
    Ok(b)
}

fn read_slice<'a>(buf: &'a [u8], cur: &mut usize, len: usize) -> Result<&'a [u8], OobWasmError> {
    let end = cur.checked_add(len).ok_or_else(|| {
        OobWasmError::share_capsule_invalid("Share capsule offset arithmetic overflow")
    })?;
    let slice = buf.get(*cur..end).ok_or_else(|| {
        OobWasmError::share_capsule_invalid("Truncated inner S3S\\x01 share capsule field")
    })?;
    *cur = end;
    Ok(slice)
}

/// Verifies `S3S\x01` AEAD tag with `aad = b"S3S\x01:" || share_id.as_bytes()`, validates schema,
/// enforces client-side `expires_at_unix_ms`, parses the inner `DataMap` with hostile-capsule bounds,
/// and verifies `datamap_root_blake3` in `$O(1)$` when the capsule holds a root `DataMap` (`35.2`).
pub fn unseal_share_capsule_v1(
    sealed_bytes: &[u8],
    share_id: &str,
    capsule_key: &[u8; 32],
    now_unix_ms: u64,
) -> Result<UnsealedShareCapsule, OobWasmError> {
    let valid_share_id = validate_capsule_share_id(share_id)?;
    let aad = build_share_capsule_aead_aad(valid_share_id)?;
    if sealed_bytes.len() < SHARE_CAPSULE_MIN_WIRE_BYTES
        || sealed_bytes.len() > SHARE_CAPSULE_MAX_WIRE_BYTES
    {
        return Err(OobWasmError::share_capsule_invalid(format!(
            "Sealed share capsule size ({} bytes) outside valid 48..=4096 byte envelope bounds",
            sealed_bytes.len()
        )));
    }
    if sealed_bytes[0..4] != SHARE_CAPSULE_MAGIC_V1 {
        return Err(OobWasmError::share_capsule_invalid(
            "Invalid share capsule magic header (expected S3S\\x01)",
        ));
    }

    let mut nonce = [0u8; SHARE_CAPSULE_NONCE_LEN];
    nonce.copy_from_slice(&sealed_bytes[4..16]);
    let ct_and_tag = &sealed_bytes[16..];
    if ct_and_tag.len() <= SHARE_CAPSULE_TAG_LEN {
        return Err(OobWasmError::share_capsule_invalid(
            "Sealed share capsule ciphertext cannot be empty",
        ));
    }
    let ct_len = ct_and_tag.len() - SHARE_CAPSULE_TAG_LEN;
    let mut tag = [0u8; SHARE_CAPSULE_TAG_LEN];
    tag.copy_from_slice(&ct_and_tag[ct_len..]);

    let mut plain = fallible_zeroizing_vec(ct_len, "S3S\\x01 capsule unseal buffer")?;
    plain.extend_from_slice(&ct_and_tag[..ct_len]);

    let aead_key = derive_share_capsule_aead_key(capsule_key)?;
    let cipher = ChaCha20Poly1305::new(aead_key.as_ref().into());
    if cipher
        .decrypt_in_place_detached(&nonce.into(), &aad, &mut plain, &tag.into())
        .is_err()
    {
        return Err(OobWasmError::aead_decryption_failed(
            "Share capsule AEAD authentication failed (wrong URL fragment key, wrong share_id, or tampered capsule)",
        ));
    }

    let mut cur = 0usize;
    let version = read_u8(&plain, &mut cur)?;
    if version != INNER_SCHEMA_VERSION_V1 {
        return Err(OobWasmError::share_capsule_invalid(format!(
            "Unsupported inner share capsule schema version 0x{version:02x}"
        )));
    }

    let mode_tag = read_u8(&plain, &mut cur)?;
    let payload_mode = match mode_tag {
        MODE_TAG_V3_SUBKEY => {
            let key_slice = read_slice(&plain, &mut cur, 32)?;
            let mut payload_key = Zeroizing::new([0u8; 32]);
            payload_key.copy_from_slice(key_slice);
            if ct_eq_bytes(&payload_key, &[0u8; 32]) {
                return Err(OobWasmError::share_capsule_invalid(
                    "V3Subkey share capsule payload_key cannot be all zeros",
                ));
            }
            let sz_slice = read_slice(&plain, &mut cur, 8)?;
            let mut sz_arr = [0u8; 8];
            sz_arr.copy_from_slice(sz_slice);
            let plaintext_size = u64::from_be_bytes(sz_arr);
            SharePayloadMode::V3Subkey {
                payload_key,
                plaintext_size,
            }
        }
        MODE_TAG_RAW_CIPHERTEXT => {
            let has_etag = read_u8(&plain, &mut cur)?;
            let expected_blake3_etag = match has_etag {
                0x00 => None,
                0x01 => {
                    let digest_slice = read_slice(&plain, &mut cur, 32)?;
                    let mut digest = [0u8; 32];
                    digest.copy_from_slice(digest_slice);
                    Some(digest)
                }
                _ => {
                    return Err(OobWasmError::share_capsule_invalid(
                        "Invalid RawCiphertext ETag flag in share capsule",
                    ))
                }
            };
            SharePayloadMode::RawCiphertext {
                expected_blake3_etag,
            }
        }
        _ => {
            return Err(OobWasmError::share_capsule_invalid(format!(
                "Unknown share capsule payload mode tag 0x{mode_tag:02x}"
            )))
        }
    };

    let flen_slice = read_slice(&plain, &mut cur, 8)?;
    let mut flen_arr = [0u8; 8];
    flen_arr.copy_from_slice(flen_slice);
    let file_length = u64::from_be_bytes(flen_arr);

    if let SharePayloadMode::V3Subkey { plaintext_size, .. } = &payload_mode {
        if !is_valid_v3_wire_plaintext_pair(file_length, *plaintext_size) {
            return Err(OobWasmError::share_capsule_invalid(
                "V3Subkey share capsule wire file_length is inconsistent with plaintext_size",
            ));
        }
    }

    let has_expiry = read_u8(&plain, &mut cur)?;
    let expires_at_unix_ms = match has_expiry {
        0x00 => None,
        0x01 => {
            let exp_slice = read_slice(&plain, &mut cur, 8)?;
            let mut exp_arr = [0u8; 8];
            exp_arr.copy_from_slice(exp_slice);
            let exp_ms = u64::from_be_bytes(exp_arr);
            if exp_ms == 0 {
                return Err(OobWasmError::share_capsule_invalid(
                    "Invalid zero expires_at_unix_ms in share capsule",
                ));
            }
            Some(exp_ms)
        }
        _ => {
            return Err(OobWasmError::share_capsule_invalid(
                "Invalid expiry presence flag in share capsule",
            ))
        }
    };

    let dm_digest_slice = read_slice(&plain, &mut cur, 32)?;
    let mut datamap_root_blake3 = [0u8; 32];
    datamap_root_blake3.copy_from_slice(dm_digest_slice);
    if ct_eq_bytes(&datamap_root_blake3, &[0u8; 32]) {
        return Err(OobWasmError::share_capsule_invalid(
            "Share capsule datamap_root_blake3 cannot be all zeros",
        ));
    }

    let has_name = read_u8(&plain, &mut cur)?;
    let display_filename = match has_name {
        0x00 => None,
        0x01 => {
            let name_len = read_u8(&plain, &mut cur)? as usize;
            if name_len == 0 || name_len > MAX_SHARE_DISPLAY_FILENAME_BYTES {
                return Err(OobWasmError::share_capsule_invalid(
                    "Invalid display_filename length in share capsule",
                ));
            }
            let name_bytes = read_slice(&plain, &mut cur, name_len)?;
            let raw_name = std::str::from_utf8(name_bytes).map_err(|_| {
                OobWasmError::share_capsule_invalid(
                    "Invalid UTF-8 display_filename in share capsule",
                )
            })?;
            let sanitized = sanitize_share_display_filename(Some(raw_name)).ok_or_else(|| {
                OobWasmError::share_capsule_invalid(
                    "Unsanitized or traversal display_filename in share capsule",
                )
            })?;
            if sanitized != raw_name {
                return Err(OobWasmError::share_capsule_invalid(
                    "Non-canonical display_filename in share capsule",
                ));
            }
            Some(sanitized)
        }
        _ => {
            return Err(OobWasmError::share_capsule_invalid(
                "Invalid display_filename flag in share capsule",
            ))
        }
    };

    let dm_len_slice = read_slice(&plain, &mut cur, 2)?;
    let dm_len = u16::from_be_bytes([dm_len_slice[0], dm_len_slice[1]]) as usize;
    if dm_len == 0 {
        return Err(OobWasmError::share_capsule_invalid(
            "Empty DataMap URI inside share capsule",
        ));
    }
    let dm_bytes = read_slice(&plain, &mut cur, dm_len)?;
    if cur != plain.len() {
        return Err(OobWasmError::share_capsule_invalid(
            "Trailing unparsed bytes in inner share capsule",
        ));
    }

    let dm_str = std::str::from_utf8(dm_bytes).map_err(|_| {
        OobWasmError::share_capsule_invalid("Invalid UTF-8 DataMap URI in share capsule")
    })?;

    if let Some(exp_ms) = expires_at_unix_ms {
        if now_unix_ms >= exp_ms {
            return Err(OobWasmError::share_link_expired_or_revoked(
                "Share link has expired (enforced by sealed capsule TTL)",
            ));
        }
    }

    let data_map = parse_autonomi_datamap_uri_with_limits(
        dm_str,
        MAX_SHARE_SERIALIZED_DATAMAP_BYTES,
        MAX_SHARE_CHUNK_COUNT,
    )?;
    if let Some(level) = data_map.child() {
        if level > MAX_SHARE_DATAMAP_CHILD_DEPTH {
            return Err(OobWasmError::coordinate_invalid(format!(
                "DataMap child nesting level ({level}) exceeds maximum share capsule depth ({MAX_SHARE_DATAMAP_CHILD_DEPTH})"
            )));
        }
    }

    if !data_map.is_child() {
        let index = DataMapIndex::new(&data_map).map_err(|e| {
            OobWasmError::coordinate_invalid(format!("Invalid share DataMap index: {e}"))
        })?;
        validate_container_window(&index, 0, file_length)?;
        verify_root_datamap_digest(&index, file_length, &datamap_root_blake3)?;
    }

    Ok(UnsealedShareCapsule {
        share_id: valid_share_id.to_string(),
        data_map,
        file_length,
        expires_at_unix_ms,
        datamap_root_blake3,
        display_filename,
        payload_mode,
    })
}

/// Maximum raw HTTP response byte size accepted for public `GET /_s3nomi/shares/{id}` (`35.2`).
pub const MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES: usize = 8192;

/// Unwraps JSON `{"capsule_b64": "<base64url_nopad>"}` public share capsule wrappers
/// within `MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES` (`<= 8192 B`), rejecting non-canonical
/// encodings or wire sizes outside `48..=4096 B` (`35.2`).
pub fn unwrap_json_share_capsule(input: &[u8]) -> Result<Zeroizing<Vec<u8>>, OobWasmError> {
    if input.len() > MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES {
        return Err(OobWasmError::share_capsule_invalid(
            "Share capsule response exceeds 8192-byte safety limit",
        ));
    }
    let start = input
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(input.len());
    if !input[start..].starts_with(b"{") {
        return Err(OobWasmError::share_capsule_invalid(
            "Share capsule must start with S3S\\x01 or JSON object {\"capsule_b64\":...}",
        ));
    }
    #[derive(serde::Deserialize)]
    struct JsonShareCapsule {
        capsule_b64: String,
    }
    let parsed: JsonShareCapsule = serde_json::from_slice(input)
        .map_err(|_| OobWasmError::share_capsule_invalid("Malformed JSON share capsule wrapper"))?;
    let b64 = Zeroizing::new(parsed.capsule_b64);
    let decoded = decode_base64url_nopad_bounded(&b64, SHARE_CAPSULE_MAX_WIRE_BYTES)?;
    if !(SHARE_CAPSULE_MIN_WIRE_BYTES..=SHARE_CAPSULE_MAX_WIRE_BYTES).contains(&decoded.len())
        || !decoded.starts_with(&SHARE_CAPSULE_MAGIC_V1)
    {
        return Err(OobWasmError::share_capsule_invalid(
            "Decoded capsule_b64 payload outside 48..=4096B S3S\\x01 bounds",
        ));
    }
    Ok(decoded)
}

/// Decodes URL `#fragment` `capsule_key` and unseals `sealed_bytes` with `aad = b"S3S\x01:" || share_id` (`35.2`).
pub fn unseal_share_capsule_from_fragment(
    sealed_bytes: &[u8],
    share_id: &str,
    fragment_token: &str,
    now_unix_ms: u64,
) -> Result<UnsealedShareCapsule, OobWasmError> {
    let key = decode_capsule_fragment_token(fragment_token)?;
    unseal_share_capsule_v1(sealed_bytes, share_id, &key, now_unix_ms)
}

#[cfg(any(test, s3nomi_it_hooks))]
#[allow(clippy::too_many_arguments)]
pub fn seal_share_capsule_v1(
    share_id: &str,
    capsule_key: &[u8; 32],
    nonce: &[u8; SHARE_CAPSULE_NONCE_LEN],
    datamap_uri: &str,
    file_length: u64,
    expires_at_unix_ms: Option<u64>,
    datamap_root_blake3: [u8; 32],
    display_filename: Option<&str>,
    payload_mode: &SharePayloadMode,
) -> Result<Zeroizing<Vec<u8>>, OobWasmError> {
    let aad = build_share_capsule_aead_aad(share_id)?;
    let dm_bytes = datamap_uri.trim().as_bytes();
    let dm_len = u16::try_from(dm_bytes.len())
        .map_err(|_| OobWasmError::share_capsule_invalid("DataMap URI exceeds 64 KiB"))?;
    let sanitized_name = sanitize_share_display_filename(display_filename);

    let mut plain = fallible_zeroizing_vec(256 + dm_bytes.len(), "seal capsule inner buffer")?;
    plain.push(INNER_SCHEMA_VERSION_V1);
    match payload_mode {
        SharePayloadMode::V3Subkey {
            payload_key,
            plaintext_size,
        } => {
            if ct_eq_bytes(payload_key, &[0u8; 32]) {
                return Err(OobWasmError::share_capsule_invalid(
                    "V3Subkey payload_key cannot be all zeros",
                ));
            }
            if !is_valid_v3_wire_plaintext_pair(file_length, *plaintext_size) {
                return Err(OobWasmError::share_capsule_invalid(
                    "V3Subkey file_length inconsistent with plaintext_size",
                ));
            }
            plain.push(MODE_TAG_V3_SUBKEY);
            plain.extend_from_slice(&payload_key[..]);
            plain.extend_from_slice(&plaintext_size.to_be_bytes());
        }
        SharePayloadMode::RawCiphertext {
            expected_blake3_etag,
        } => {
            plain.push(MODE_TAG_RAW_CIPHERTEXT);
            match expected_blake3_etag {
                None => plain.push(0x00),
                Some(digest) => {
                    plain.push(0x01);
                    plain.extend_from_slice(digest);
                }
            }
        }
    }
    plain.extend_from_slice(&file_length.to_be_bytes());
    match expires_at_unix_ms {
        None => plain.push(0x00),
        Some(exp) => {
            if exp == 0 {
                return Err(OobWasmError::share_capsule_invalid(
                    "expires_at_unix_ms must be non-zero when present",
                ));
            }
            plain.push(0x01);
            plain.extend_from_slice(&exp.to_be_bytes());
        }
    }
    plain.extend_from_slice(&datamap_root_blake3);
    match &sanitized_name {
        None => plain.push(0x00),
        Some(name) => {
            let nb = name.as_bytes();
            let nb_len = u8::try_from(nb.len())
                .map_err(|_| OobWasmError::share_capsule_invalid("display_filename > 255B"))?;
            plain.push(0x01);
            plain.push(nb_len);
            plain.extend_from_slice(nb);
        }
    }
    plain.extend_from_slice(&dm_len.to_be_bytes());
    plain.extend_from_slice(dm_bytes);

    let total_wire = SHARE_CAPSULE_OVERHEAD_BYTES + plain.len();
    if !(SHARE_CAPSULE_MIN_WIRE_BYTES..=SHARE_CAPSULE_MAX_WIRE_BYTES).contains(&total_wire) {
        return Err(OobWasmError::share_capsule_invalid(format!(
            "Sealed share capsule size ({total_wire} bytes) outside 48..=4096 byte envelope bounds"
        )));
    }

    let aead_key = derive_share_capsule_aead_key(capsule_key)?;
    let cipher = ChaCha20Poly1305::new(aead_key.as_ref().into());
    let tag = cipher
        .encrypt_in_place_detached(nonce.into(), &aad, &mut plain)
        .map_err(|_| {
            OobWasmError::share_capsule_invalid("ChaCha20-Poly1305 capsule seal failed")
        })?;

    let mut out = fallible_zeroizing_vec(total_wire, "sealed S3S\\x01 wire buffer")?;
    out.extend_from_slice(&SHARE_CAPSULE_MAGIC_V1);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&plain);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

#[derive(Clone)]
pub struct ShareCapsuleHandleEntry {
    pub capsule: UnsealedShareCapsule,
    pub seed_profile_key: String,
    pub oob_reader_handle: Option<u32>,
}

/// Registry for open unsealed share capsule handles (`35.2`).
///
/// Never hold a `RefCell` borrow across `.await`.
pub struct ShareCapsuleRegistry {
    next_handle: u32,
    entries: HashMap<u32, ShareCapsuleHandleEntry>,
}

impl Default for ShareCapsuleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ShareCapsuleRegistry {
    pub fn new() -> Self {
        Self {
            next_handle: 1,
            entries: HashMap::new(),
        }
    }

    pub fn open_count(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, handle: u32) -> Result<ShareCapsuleHandleEntry, OobWasmError> {
        self.entries.get(&handle).cloned().ok_or_else(|| {
            OobWasmError::share_capsule_invalid(format!(
                "Share capsule handle {handle} is invalid or already closed"
            ))
        })
    }

    pub fn register(
        &mut self,
        capsule: UnsealedShareCapsule,
        seed_profile_key: String,
    ) -> Result<u32, OobWasmError> {
        if self.entries.len() >= MAX_OPEN_SHARE_CAPSULES {
            return Err(OobWasmError::too_large(format!(
                "Too many open share capsule handles (limit {MAX_OPEN_SHARE_CAPSULES})"
            )));
        }
        let mut guard = 0usize;
        while self.entries.contains_key(&self.next_handle) || self.next_handle == 0 {
            self.next_handle = self.next_handle.wrapping_add(1).max(1);
            guard += 1;
            if guard > MAX_OPEN_SHARE_CAPSULES + 4 {
                return Err(OobWasmError::share_capsule_invalid(
                    "Share capsule handle space exhausted",
                ));
            }
        }
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.entries.insert(
            handle,
            ShareCapsuleHandleEntry {
                capsule,
                seed_profile_key,
                oob_reader_handle: None,
            },
        );
        Ok(handle)
    }

    pub fn is_open(&self, handle: u32) -> bool {
        self.entries.contains_key(&handle)
    }

    /// Attaches `oob_handle` when unset or previously closed in `oob_registry`.
    ///
    /// Returns `Err(Some(existing))` if an active `oob_reader_handle` is already
    /// attached (so concurrent callers close the duplicate handle and reuse
    /// `existing` without orphaning it), or `Err(None)` if `handle` is closed.
    pub fn set_oob_reader_handle(
        &mut self,
        handle: u32,
        oob_handle: u32,
        oob_registry: &Rc<RefCell<OobSidecarRegistry>>,
    ) -> Result<u32, Option<u32>> {
        let Some(entry) = self.entries.get_mut(&handle) else {
            return Err(None);
        };
        if let Some(existing) = entry.oob_reader_handle {
            if existing == oob_handle {
                return Ok(existing);
            }
            if oob_registry.borrow().is_reader_open(existing) {
                return Err(Some(existing));
            }
        }
        entry.oob_reader_handle = Some(oob_handle);
        Ok(oob_handle)
    }

    pub fn set_seed_profile_key(&mut self, handle: u32, seed_profile_key: String) {
        if let Some(entry) = self.entries.get_mut(&handle) {
            entry.seed_profile_key = seed_profile_key;
        }
    }

    pub fn has_open_for_seed_key(&self, seed_key: &str) -> bool {
        self.entries
            .values()
            .any(|entry| entry.seed_profile_key == seed_key)
    }

    pub fn close(&mut self, handle: u32, oob_registry: &Rc<RefCell<OobSidecarRegistry>>) -> bool {
        let Some(removed) = self.entries.remove(&handle) else {
            return false;
        };
        if let Some(oob_handle) = removed.oob_reader_handle {
            let _ = oob_registry.borrow_mut().close_reader(oob_handle);
        }
        true
    }

    pub fn scrub_all(&mut self, oob_registry: &Rc<RefCell<OobSidecarRegistry>>) {
        let drained: Vec<(u32, ShareCapsuleHandleEntry)> = self.entries.drain().collect();
        let mut oob = oob_registry.borrow_mut();
        for (_id, entry) in drained {
            if let Some(oob_handle) = entry.oob_reader_handle {
                let _ = oob.close_reader(oob_handle);
            }
        }
    }
}

/// Async streaming plaintext sink supporting JS backpressure (`showSaveFilePicker`) cleanly (`35.2`).
pub trait SharePlaintextSink {
    fn emit_chunk<'a>(
        &'a mut self,
        chunk: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<(), OobWasmError>>;
}

/// Reads `[start .. end_exclusive)` from `oob_reader_handle` in bounded slices (`<= MAX_WASM_SINGLE_RANGE_READ_BYTES`).
async fn read_wire_slice_bounded(
    oob_registry: &Rc<RefCell<OobSidecarRegistry>>,
    oob_handle: u32,
    start: u64,
    end_exclusive: u64,
    fetcher: &dyn WasmChunkFetcher,
    policy: &OobWasmRetryPolicy,
    cancel: &dyn CancelSignal,
) -> Result<Zeroizing<Vec<u8>>, OobWasmError> {
    let total_len_u64 = end_exclusive
        .checked_sub(start)
        .ok_or_else(|| OobWasmError::coordinate_invalid("Invalid wire range end < start"))?;
    let total_len = usize::try_from(total_len_u64)
        .map_err(|_| OobWasmError::too_large("Wire slice exceeds WASM address space"))?;
    let slice_cap = (MAX_WASM_SINGLE_RANGE_READ_BYTES / 2).max(4 * 1024 * 1024) as u64;
    if total_len_u64 <= slice_cap {
        return read_oob_wire_range_with_fetcher(
            oob_registry,
            oob_handle,
            start,
            total_len_u64,
            fetcher,
            policy,
            cancel,
        )
        .await;
    }

    let mut combined = fallible_zeroizing_vec(total_len, "S3N\\x03 frame reassembly buffer")?;
    let mut cursor = start;
    while cursor < end_exclusive {
        check_cancelled(cancel)?;
        let step = (end_exclusive - cursor).min(slice_cap);
        let part = read_oob_wire_range_with_fetcher(
            oob_registry,
            oob_handle,
            cursor,
            step,
            fetcher,
            policy,
            cancel,
        )
        .await?;
        combined.extend_from_slice(&part);
        cursor = cursor
            .checked_add(step)
            .ok_or_else(|| OobWasmError::coordinate_invalid("Wire cursor overflow"))?;
    }
    Ok(combined)
}

/// Resolves any child `DataMap` (`<= 4` levels), verifies `datamap_root_blake3` in `$O(1)$`,
/// and streams verified/decrypted payload chunks (`V3Subkey` or `RawCiphertext`) exclusively via
/// `fetcher` without touching any gateway HTTP endpoint (`35.2`).
#[allow(clippy::too_many_arguments)]
pub async fn stream_shared_object_with_fetcher(
    share_registry: &Rc<RefCell<ShareCapsuleRegistry>>,
    oob_registry: &Rc<RefCell<OobSidecarRegistry>>,
    handle: u32,
    now_unix_ms: u64,
    fetcher: &dyn WasmChunkFetcher,
    policy: &OobWasmRetryPolicy,
    cancel: &dyn CancelSignal,
    sink: &mut dyn SharePlaintextSink,
) -> Result<u64, OobWasmError> {
    check_cancelled(cancel)?;
    let entry = share_registry.borrow().get(handle)?;
    let capsule = entry.capsule;

    if let Some(exp_ms) = capsule.expires_at_unix_ms {
        if now_unix_ms >= exp_ms {
            return Err(OobWasmError::share_link_expired_or_revoked(
                "Share link has expired before streaming began (enforced by sealed capsule TTL)",
            ));
        }
    }

    let (root_dm, child_digest_verified) = if capsule.data_map.is_child() {
        let child_expected =
            compute_datamap_child_blake3_from_datamap(&capsule.data_map, capsule.file_length)?;
        if !ct_eq_bytes(&child_expected, &capsule.datamap_root_blake3) {
            // Fail closed BEFORE fetching any wrapper chunks from the network.
            return Err(OobWasmError::share_capsule_invalid(
                "Share capsule Child-DataMap digest mismatch",
            ));
        }
        let unwrapped = resolve_root_datamap_with_limits(
            capsule.data_map.clone(),
            MAX_SHARE_DATAMAP_CHILD_DEPTH,
            MAX_SHARE_SERIALIZED_DATAMAP_BYTES,
            MAX_SHARE_CHUNK_COUNT,
            fetcher,
            policy,
            cancel,
        )
        .await?;
        (unwrapped, true)
    } else {
        (capsule.data_map.clone(), false)
    };
    check_cancelled(cancel)?;

    validate_datamap_chunk_bounds(&root_dm, MAX_SHARE_CHUNK_COUNT)?;
    let index = DataMapIndex::new(&root_dm).map_err(|e| {
        OobWasmError::coordinate_invalid(format!("Invalid unwrapped share root DataMap: {e}"))
    })?;
    let _ = validate_container_window(&index, 0, capsule.file_length)?;
    if !child_digest_verified {
        verify_root_datamap_digest(&index, capsule.file_length, &capsule.datamap_root_blake3)?;
    }

    let oob_handle = match entry.oob_reader_handle {
        Some(existing) if oob_registry.borrow().is_reader_open(existing) => existing,
        _ => {
            if !share_registry.borrow().is_open(handle) {
                return Err(OobWasmError::share_capsule_invalid(
                    "Share capsule was closed while unwrapping DataMap",
                ));
            }
            let new_h = oob_registry.borrow_mut().register_reader(
                index,
                0,
                capsule.file_length,
                entry.seed_profile_key.clone(),
            )?;
            match share_registry
                .borrow_mut()
                .set_oob_reader_handle(handle, new_h, oob_registry)
            {
                Ok(bound) => bound,
                Err(Some(existing)) => {
                    let _ = oob_registry.borrow_mut().close_reader(new_h);
                    existing
                }
                Err(None) => {
                    let _ = oob_registry.borrow_mut().close_reader(new_h);
                    return Err(OobWasmError::share_capsule_invalid(
                        "Share capsule was closed concurrently before reader binding",
                    ));
                }
            }
        }
    };

    match &capsule.payload_mode {
        SharePayloadMode::V3Subkey {
            payload_key,
            plaintext_size,
        } => {
            if capsule.file_length < ENVELOPE_OVERHEAD_LEN as u64 {
                return Err(OobWasmError::share_capsule_invalid(
                    "V3Subkey object file_length shorter than 48-byte S3N\\x03 envelope",
                ));
            }
            let header_bytes = read_oob_wire_range_with_fetcher(
                oob_registry,
                oob_handle,
                0,
                ENVELOPE_HEADER_LEN as u64,
                fetcher,
                policy,
                cancel,
            )
            .await?;
            let header = ShareEnvelopeHeaderV3::decode(&header_bytes)?;
            let layout = ShareV3WireLayout::compute(header, capsule.file_length)?;
            if layout.total_plaintext_len != *plaintext_size {
                return Err(OobWasmError::share_capsule_invalid(format!(
                    "S3N\\x03 header chunk_shift {} predicts {} plaintext bytes, capsule declared {plaintext_size}",
                    header.chunk_shift, layout.total_plaintext_len
                )));
            }

            let mut total_emitted = 0u64;
            for chunk_idx in 0..layout.total_chunks {
                check_cancelled(cancel)?;
                let (wire_start, wire_end) = layout.chunk_wire_range(chunk_idx)?;
                let fetch_start = if chunk_idx == 0 {
                    wire_start + (ENVELOPE_HEADER_LEN as u64)
                } else {
                    wire_start
                };
                let mut frame = read_wire_slice_bounded(
                    oob_registry,
                    oob_handle,
                    fetch_start,
                    wire_end,
                    fetcher,
                    policy,
                    cancel,
                )
                .await?;
                let is_final = (chunk_idx + 1) == layout.total_chunks;
                let pt_len = decrypt_v3_stream_chunk_in_place(
                    &header,
                    payload_key,
                    chunk_idx,
                    is_final,
                    &mut frame,
                )?;
                check_cancelled(cancel)?;
                sink.emit_chunk(&frame[..pt_len]).await?;
                total_emitted = total_emitted
                    .checked_add(pt_len as u64)
                    .ok_or_else(|| OobWasmError::too_large("Emitted plaintext length overflow"))?;
            }
            if total_emitted != *plaintext_size {
                return Err(OobWasmError::stream_interrupted(format!(
                    "Truncated V3Subkey stream: emitted {total_emitted} of {plaintext_size} bytes"
                )));
            }
            Ok(total_emitted)
        }
        SharePayloadMode::RawCiphertext {
            expected_blake3_etag,
        } => {
            let mut hasher = expected_blake3_etag.map(|_| blake3::Hasher::new());
            if capsule.file_length == 0 {
                if let Some(expected_digest) = expected_blake3_etag {
                    let empty_digest = *blake3::hash(&[]).as_bytes();
                    if !ct_eq_bytes(&empty_digest, expected_digest) {
                        return Err(OobWasmError::aead_decryption_failed(
                            "RawCiphertext BLAKE3 integrity digest mismatch on empty object",
                        ));
                    }
                }
                sink.emit_chunk(&[]).await?;
                return Ok(0);
            }

            let mut cursor = 0u64;
            while cursor < capsule.file_length {
                check_cancelled(cancel)?;
                let step = (capsule.file_length - cursor).min(RAW_CIPHERTEXT_STREAM_SLICE_BYTES);
                let slice = read_oob_wire_range_with_fetcher(
                    oob_registry,
                    oob_handle,
                    cursor,
                    step,
                    fetcher,
                    policy,
                    cancel,
                )
                .await?;
                if slice.len() as u64 != step {
                    return Err(OobWasmError::stream_interrupted(format!(
                        "Truncated RawCiphertext slice at offset {cursor}: expected {step}, got {}",
                        slice.len()
                    )));
                }
                if let Some(h) = hasher.as_mut() {
                    h.update(&slice);
                }
                check_cancelled(cancel)?;
                sink.emit_chunk(&slice).await?;
                cursor = cursor
                    .checked_add(step)
                    .ok_or_else(|| OobWasmError::coordinate_invalid("Stream cursor overflow"))?;
            }

            if let (Some(h), Some(expected_digest)) = (hasher, expected_blake3_etag) {
                let actual = *h.finalize().as_bytes();
                if !ct_eq_bytes(&actual, expected_digest) {
                    return Err(OobWasmError::aead_decryption_failed(
                        "RawCiphertext BLAKE3 ETag integrity digest mismatch",
                    ));
                }
            }
            Ok(capsule.file_length)
        }
    }
}

#[cfg(any(test, s3nomi_it_hooks))]
pub fn encrypt_v3_stream_envelope_for_test(
    plaintext: &[u8],
    payload_key: &[u8; 32],
    chunk_shift: u8,
    salt: [u8; ENVELOPE_SALT_LEN],
    base_nonce: [u8; ENVELOPE_BASE_NONCE_LEN],
) -> Result<Vec<u8>, OobWasmError> {
    if !(MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT).contains(&chunk_shift) {
        return Err(OobWasmError::share_capsule_invalid(
            "Invalid test chunk_shift",
        ));
    }
    let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
    header_bytes[0..4].copy_from_slice(&ENVELOPE_MAGIC_V3);
    header_bytes[4] = KDF_PROFILE_ARGON2ID_64MIB;
    header_bytes[5] = chunk_shift;
    header_bytes[8..24].copy_from_slice(&salt);
    header_bytes[24..32].copy_from_slice(&base_nonce);

    let chunk_plain = 1usize << (chunk_shift as usize);
    let cipher = ChaCha20Poly1305::new(payload_key.into());
    let mut out = Vec::new();
    out.extend_from_slice(&header_bytes);

    if plaintext.is_empty() {
        let nonce = derive_stream_chunk_nonce(&base_nonce, 0, true)?;
        let aad = build_stream_chunk_aad(&header_bytes, 0, true);
        let mut empty = [];
        let tag = cipher
            .encrypt_in_place_detached(&nonce.into(), &aad, &mut empty)
            .map_err(|_| OobWasmError::share_capsule_invalid("S3N\\x03 empty test seal failed"))?;
        out.extend_from_slice(tag.as_slice());
        return Ok(out);
    }

    let total_chunks = plaintext.len().div_ceil(chunk_plain);
    for (idx, chunk) in plaintext.chunks(chunk_plain).enumerate() {
        let idx_u32 =
            u32::try_from(idx).map_err(|_| OobWasmError::too_large("Test chunk index overflow"))?;
        let is_final = idx + 1 == total_chunks;
        let nonce = derive_stream_chunk_nonce(&base_nonce, idx_u32, is_final)?;
        let aad = build_stream_chunk_aad(&header_bytes, idx_u32, is_final);
        let mut buf = chunk.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(&nonce.into(), &aad, &mut buf)
            .map_err(|_| OobWasmError::share_capsule_invalid("S3N\\x03 chunk test seal failed"))?;
        out.extend_from_slice(&buf);
        out.extend_from_slice(tag.as_slice());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_share_display_filename_matches_host_capsule_sanitization() {
        assert_eq!(sanitize_share_display_filename(Some("..")), None);
        assert_eq!(sanitize_share_display_filename(Some("dir/..")), None);
        assert_eq!(sanitize_share_display_filename(Some("dir/")), None);
        assert_eq!(sanitize_share_display_filename(Some("dir/\x1b[31m")), None);
        assert_eq!(
            sanitize_share_display_filename(Some("dir/..\u{e0041}")),
            None
        );
        assert_eq!(
            sanitize_share_display_filename(Some("dir/a\x1b]0;hdr/evil.exe\x07")),
            Some("a".to_string())
        );
        assert_eq!(
            sanitize_share_display_filename(Some(
                "../../nested/dir/quarterly\x00\u{202E}_report.pdf"
            )),
            Some("quarterly_report.pdf".to_string())
        );
        assert_eq!(
            sanitize_share_display_filename(Some(
                "docs/\u{061c}rep\u{200b}ort\u{e0041}\u{00ad}.pdf"
            )),
            Some("report.pdf".to_string())
        );
        assert_eq!(
            sanitize_share_display_filename(Some("\x00\x07\u{202E}")),
            None
        );
    }
}
