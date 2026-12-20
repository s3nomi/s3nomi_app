//! Deterministic prefix-preserving SIV object path encryption (`33.2.3`, companion to
//! `../s3nomi` `13.6`).
//!
//! Encrypts each `/`-delimited object key segment independently into a canonical
//! `base64url_nopad` opaque segment (`>= 29` raw bytes -> `>= 39` `[A-Za-z0-9_-]` chars,
//! zero `.` characters, zero whitespace) chained through `parent_ctx` so identical prefixes
//! map deterministically to identical encrypted directory prefixes while identical filenames in
//! distinct directories or buckets produce completely unrelated ciphertexts.
//!
//! Reserved vault sentinels (`.s3nomi-vault-canary.v3` and `.s3nomi-vault-epoch.v3`) are
//! exempted and passed through unchanged.

use crate::crypto_v3::ct_eq_bytes;
use crate::errors::S3nomiError;
use crate::s3_utils::{
    is_empty_or_slash_only_key, is_reserved_vault_sentinel_key, normalize_object_key,
    validate_bucket_name, validate_object_key,
};
use crate::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305};
use zeroize::{Zeroize, Zeroizing};

/// Minimum raw wire segment length: `12B` synthetic IV + `1B` segment + `16B` Poly1305 tag.
pub const PATH_SIV_MIN_WIRE_SEGMENT_BYTES: usize = 29;

const PATH_SIV_BUCKET_DOMAIN: &[u8] = b"s3nomi-v3-path-siv-bucket-v1:";
const PATH_SIV_IV_DOMAIN: &[u8] = b"s3nomi-v3-path-siv-iv-v1:";
const PATH_SIV_KEY_DOMAIN: &[u8] = b"s3nomi-v3-path-siv-key-v1:";
const PATH_SIV_CHAIN_DOMAIN: &[u8] = b"s3nomi-v3-path-siv-chain-v1:";

fn derive_bucket_path_key(
    master_key: &[u8; 32],
    bucket: &str,
) -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    if bucket.chars().any(char::is_control) {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot contain control characters",
        ));
    }
    let trimmed_bucket = bucket.trim();
    validate_bucket_name(trimmed_bucket)?;

    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(PATH_SIV_BUCKET_DOMAIN);
    hasher.update(trimmed_bucket.as_bytes());
    let mut digest = hasher.finalize();
    hasher.zeroize();
    let out = Zeroizing::new(*digest.as_bytes());
    digest.zeroize();
    Ok(out)
}

fn compute_segment_siv_nonce(
    path_key: &[u8; 32],
    parent_ctx: &[u8; 32],
    seg_bytes: &[u8],
) -> Result<[u8; 12], S3nomiError> {
    let seg_len_u32 = u32::try_from(seg_bytes.len())
        .map_err(|_| S3nomiError::invalid_object_key("Object key path segment exceeds u32"))?;
    let mut hasher = blake3::Hasher::new_keyed(path_key);
    hasher.update(PATH_SIV_IV_DOMAIN);
    hasher.update(parent_ctx);
    hasher.update(&seg_len_u32.to_be_bytes());
    hasher.update(seg_bytes);
    let mut digest = hasher.finalize();
    hasher.zeroize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest.as_bytes()[..12]);
    digest.zeroize();
    Ok(nonce)
}

fn derive_segment_key(path_key: &[u8; 32], parent_ctx: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(path_key);
    hasher.update(PATH_SIV_KEY_DOMAIN);
    hasher.update(parent_ctx);
    let mut digest = hasher.finalize();
    hasher.zeroize();
    let out = Zeroizing::new(*digest.as_bytes());
    digest.zeroize();
    out
}

fn advance_parent_ctx(path_key: &[u8; 32], parent_ctx: &mut [u8; 32], wire_raw: &[u8]) {
    let mut hasher = blake3::Hasher::new_keyed(path_key);
    hasher.update(PATH_SIV_CHAIN_DOMAIN);
    hasher.update(parent_ctx);
    hasher.update(wire_raw);
    let mut digest = hasher.finalize();
    hasher.zeroize();
    parent_ctx.copy_from_slice(digest.as_bytes());
    digest.zeroize();
}

/// Deterministically encrypts a logical S3 object key into prefix-preserving SIV segments.
///
/// Exempts reserved vault sentinels (`.s3nomi-vault-canary.v3`, `.s3nomi-vault-epoch.v3`)
/// unchanged, preserves trailing `'/'` virtual folder markers, rejects empty intermediate
/// segments (`"a//b"`), and enforces S3's `<= 1024`-byte wire key limit.
pub fn encrypt_siv_object_key(
    master_key: &[u8; 32],
    bucket: &str,
    logical_key: &str,
) -> Result<String, S3nomiError> {
    let path_key = derive_bucket_path_key(master_key, bucket)?;
    validate_object_key(logical_key)?;
    if is_reserved_vault_sentinel_key(logical_key) {
        return Ok(logical_key.to_string());
    }

    let clean = normalize_object_key(logical_key);
    let trailing_slash = clean.ends_with('/');
    let core = if trailing_slash {
        &clean[..clean.len() - 1]
    } else {
        clean
    };
    if core.is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }

    let mut parent_ctx = Zeroizing::new([0u8; 32]);
    let mut wire_key = String::new();

    for (idx, seg) in core.split('/').enumerate() {
        if seg.is_empty() {
            return Err(S3nomiError::invalid_object_key(
                "Object key cannot contain empty intermediate path segments",
            ));
        }

        let nonce_12 = compute_segment_siv_nonce(&path_key, &parent_ctx, seg.as_bytes())?;
        let seg_key = derive_segment_key(&path_key, &parent_ctx);

        let wire_raw_len = 12usize
            .checked_add(seg.len())
            .and_then(|n| n.checked_add(16))
            .ok_or_else(|| S3nomiError::invalid_object_key("Path segment length overflow"))?;
        let mut wire_raw = Zeroizing::new(Vec::new());
        if wire_raw.try_reserve_exact(wire_raw_len).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(
                "Unable to reserve SIV path segment buffer",
            ));
        }
        wire_raw.extend_from_slice(&nonce_12);
        wire_raw.extend_from_slice(seg.as_bytes());

        let cipher = ChaCha20Poly1305::new((&*seg_key).into());
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce_12);
        let tag = cipher
            .encrypt_in_place_detached(nonce, &*parent_ctx, &mut wire_raw[12..])
            .map_err(|e| S3nomiError::internal(format!("Path SIV AEAD encryption failed: {e}")))?;
        wire_raw.extend_from_slice(tag.as_slice());

        let wire_seg = encode_base64url_nopad(&wire_raw)?;
        if idx > 0 {
            wire_key.push('/');
        }
        wire_key.push_str(&wire_seg);

        advance_parent_ctx(&path_key, &mut parent_ctx, &wire_raw);
    }

    if trailing_slash {
        wire_key.push('/');
    }
    validate_object_key(&wire_key)?;
    Ok(wire_key)
}

/// S3 maximum UTF-8 object key wire length in bytes (`44.6`).
pub const MAX_S3_OBJECT_KEY_BYTES: usize = 1024;

/// Computes the exact encrypted `path_siv` wire byte length for `logical_key`
/// without requiring any key material (depends strictly on UTF-8 segment lengths) (`44.6`).
pub fn estimate_siv_wire_key_len(logical_key: &str) -> Result<usize, S3nomiError> {
    validate_object_key(logical_key)?;
    if is_reserved_vault_sentinel_key(logical_key) {
        return Ok(logical_key.len());
    }
    let clean = normalize_object_key(logical_key);
    let trailing_slash = clean.ends_with('/');
    let core = if trailing_slash {
        &clean[..clean.len() - 1]
    } else {
        clean
    };
    if core.is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }
    let mut total = 0usize;
    for (idx, seg) in core.split('/').enumerate() {
        if seg.is_empty() {
            return Err(S3nomiError::invalid_object_key(
                "Object key cannot contain empty intermediate path segments",
            ));
        }
        let raw_len = 12usize
            .checked_add(seg.len())
            .and_then(|n| n.checked_add(16))
            .ok_or_else(|| S3nomiError::invalid_object_key("Path segment length overflow"))?;
        // Unpadded base64url encoding length: ceil(raw_len * 4 / 3).
        let b64_len = raw_len.saturating_mul(4).div_ceil(3);
        if idx > 0 {
            total = total.saturating_add(1);
        }
        total = total.saturating_add(b64_len);
    }
    if trailing_slash {
        total = total.saturating_add(1);
    }
    Ok(total)
}

/// Validates that `logical_key`'s encrypted `path_siv` wire form fits within S3's `1024`-byte limit (`44.6`).
pub fn validate_siv_wire_key_len(logical_key: &str) -> Result<usize, S3nomiError> {
    let wire_len = estimate_siv_wire_key_len(logical_key)?;
    if wire_len > MAX_S3_OBJECT_KEY_BYTES {
        return Err(S3nomiError::invalid_object_key(format!(
            "Encrypted SIV wire key length ({wire_len} bytes) exceeds S3's {MAX_S3_OBJECT_KEY_BYTES}-byte limit; shorten folder or file names"
        )));
    }
    Ok(wire_len)
}

/// Encrypts a logical folder listing prefix (`""` / `"   "` / `"/"` -> `""`, otherwise
/// normalized `"docs/2026"` or `"docs/2026/"` -> `"<enc_docs>/<enc_2026>/"`) so S3 `?prefix=`
/// listings preserve exact hierarchical prefix matching.
pub fn encrypt_siv_listing_prefix(
    master_key: &[u8; 32],
    bucket: &str,
    logical_prefix: &str,
) -> Result<String, S3nomiError> {
    let _path_key = derive_bucket_path_key(master_key, bucket)?;
    if is_empty_or_slash_only_key(logical_prefix) {
        return Ok(String::new());
    }
    validate_object_key(logical_prefix)?;
    let clean = normalize_object_key(logical_prefix);
    let mut folder_key = clean.to_string();
    if !folder_key.ends_with('/') {
        folder_key.push('/');
    }
    encrypt_siv_object_key(master_key, bucket, &folder_key)
}

/// Decrypts an encrypted SIV wire object key back to its validated logical object key,
/// verifying both Poly1305 AEAD tags and recomputed synthetic IVs in constant time.
pub fn decrypt_siv_object_key(
    master_key: &[u8; 32],
    bucket: &str,
    wire_key: &str,
) -> Result<String, S3nomiError> {
    let path_key = derive_bucket_path_key(master_key, bucket)?;
    validate_object_key(wire_key)?;
    if is_reserved_vault_sentinel_key(wire_key) {
        return Ok(wire_key.to_string());
    }

    let clean = normalize_object_key(wire_key);
    let trailing_slash = clean.ends_with('/');
    let core = if trailing_slash {
        &clean[..clean.len() - 1]
    } else {
        clean
    };
    if core.is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Wire object key cannot be empty",
        ));
    }

    let mut parent_ctx = Zeroizing::new([0u8; 32]);
    let mut logical_key = Zeroizing::new(String::new());

    for (idx, seg) in core.split('/').enumerate() {
        if seg.is_empty() {
            return Err(S3nomiError::invalid_object_key(
                "Wire object key cannot contain empty intermediate path segments",
            ));
        }
        if seg.contains('.') {
            return Err(S3nomiError::aead_decryption_failed(
                "Encrypted SIV path segment cannot contain '.'",
            ));
        }

        let wire_raw = decode_base64url_nopad_bounded(seg, 1024).map_err(|_| {
            S3nomiError::aead_decryption_failed("Invalid base64url encoding in SIV path segment")
        })?;
        if wire_raw.len() < PATH_SIV_MIN_WIRE_SEGMENT_BYTES {
            return Err(S3nomiError::aead_decryption_failed(
                "Truncated SIV path segment",
            ));
        }

        let mut nonce_12 = [0u8; 12];
        nonce_12.copy_from_slice(&wire_raw[..12]);
        let seg_key = derive_segment_key(&path_key, &parent_ctx);
        let cipher = ChaCha20Poly1305::new((&*seg_key).into());
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce_12);

        let mut plain_buf = Zeroizing::new(wire_raw[12..].to_vec());
        cipher
            .decrypt_in_place(nonce, &*parent_ctx, &mut *plain_buf)
            .map_err(|_| {
                S3nomiError::aead_decryption_failed("SIV path segment AEAD authentication failed")
            })?;
        if plain_buf.is_empty() {
            return Err(S3nomiError::aead_decryption_failed(
                "Decrypted SIV path segment cannot be empty",
            ));
        }

        let seg_str = std::str::from_utf8(&plain_buf).map_err(|_| {
            S3nomiError::aead_decryption_failed("Decrypted SIV path segment is not valid UTF-8")
        })?;
        if seg_str.contains('/') {
            return Err(S3nomiError::aead_decryption_failed(
                "Decrypted SIV path segment cannot contain '/'",
            ));
        }

        let expected_nonce_12 = compute_segment_siv_nonce(&path_key, &parent_ctx, &plain_buf)?;
        if !ct_eq_bytes(&nonce_12, &expected_nonce_12) {
            return Err(S3nomiError::aead_decryption_failed(
                "SIV path segment synthetic IV verification failed",
            ));
        }

        if idx > 0 {
            logical_key.push('/');
        }
        logical_key.push_str(seg_str);

        advance_parent_ctx(&path_key, &mut parent_ctx, &wire_raw);
    }

    if trailing_slash {
        logical_key.push('/');
    }
    validate_object_key(&logical_key)?;
    Ok(std::mem::take(&mut *logical_key))
}

/// Attempts SIV decryption of `wire_key`, returning `(logical_key, true)` when `wire_key` is
/// a valid encrypted SIV path (and non-sentinel), or `(wire_key.to_string(), false)` for
/// reserved vault sentinels or external cleartext keys in mixed buckets.
pub fn decode_wire_key_siv_or_cleartext(
    master_key: &[u8; 32],
    bucket: &str,
    wire_key: &str,
) -> (String, bool) {
    if is_reserved_vault_sentinel_key(wire_key) {
        return (wire_key.to_string(), false);
    }
    match decrypt_siv_object_key(master_key, bucket, wire_key) {
        Ok(logical_key) => (logical_key, true),
        Err(_) => (wire_key.to_string(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::S3nomiErrorCode;

    #[test]
    fn test_path_siv_rejects_empty_segments_invalid_buckets_and_1024b_overflow() {
        let mk = [0x5Au8; 32];
        assert_eq!(
            encrypt_siv_object_key(&mk, "valid-bucket", "a//b")
                .expect_err("empty intermediate segment")
                .code,
            S3nomiErrorCode::InvalidObjectKey
        );
        assert_eq!(
            encrypt_siv_object_key(&mk, "valid-bucket", "a/b//")
                .expect_err("double trailing slash")
                .code,
            S3nomiErrorCode::InvalidObjectKey
        );
        assert_eq!(
            encrypt_siv_object_key(&mk, "../bad", "docs/a.txt")
                .expect_err("invalid bucket")
                .code,
            S3nomiErrorCode::InvalidBucketName
        );
        assert_eq!(
            encrypt_siv_listing_prefix(&mk, "../bad", "docs/")
                .expect_err("invalid bucket in prefix")
                .code,
            S3nomiErrorCode::InvalidBucketName
        );

        // Deep path whose encrypted SIV wire representation exceeds S3's 1024-byte limit.
        let deep_segments: Vec<&str> = (0..26).map(|_| "sub").collect();
        let deep_key = deep_segments.join("/");
        assert!(deep_key.len() <= 1024);
        let overflow_err = encrypt_siv_object_key(&mk, "valid-bucket", &deep_key)
            .expect_err("wire key > 1024B must fail cleanly");
        assert_eq!(overflow_err.code, S3nomiErrorCode::InvalidObjectKey);

        // Leading '/' normalizes cleanly and roundtrips without leading '/'.
        let enc_leading = encrypt_siv_object_key(&mk, "valid-bucket", "/docs/file.txt")
            .expect("encrypt leading slash");
        let enc_plain =
            encrypt_siv_object_key(&mk, "valid-bucket", "docs/file.txt").expect("encrypt plain");
        assert_eq!(enc_leading, enc_plain);
        assert_eq!(
            decrypt_siv_object_key(&mk, "valid-bucket", &enc_leading).expect("decrypt"),
            "docs/file.txt"
        );

        // Pre-flight estimator matches real encrypted wire length and rejects > 1024 B keys.
        let sample = "docs/2026/report.pdf";
        let actual_enc = encrypt_siv_object_key(&mk, "valid-bucket", sample).expect("encrypt");
        assert_eq!(
            estimate_siv_wire_key_len(sample).expect("estimate"),
            actual_enc.len()
        );
        assert!(validate_siv_wire_key_len(sample).is_ok());
        assert_eq!(
            validate_siv_wire_key_len(&deep_key)
                .expect_err("deep key must fail pre-flight check")
                .code,
            S3nomiErrorCode::InvalidObjectKey
        );
    }
}
