//! Cryptographic binding between `(bucket, wire_s3_key)` and the `32 B` `EnvelopeHeaderV3`
//! (`x-amz-meta-s3n-bind`, `38.1`).
//!
//! Defeats cross-key / cross-bucket ciphertext transplant attacks by a compromised gateway
//! while keeping `EnvelopeHeaderV3` and its per-chunk AAD independent of key name so zero-copy
//! S3 `CopyObject` re-binds the tag using only the `32 B` header prefix (`Range: bytes=0-31`).

use super::header::{ct_eq_32, ENVELOPE_HEADER_LEN};
use zeroize::Zeroizing;

/// BLAKE3 `derive_key` domain separation context for `x-amz-meta-s3n-bind` (`38.1`).
pub const OBJECT_PATH_BIND_CONTEXT_V1: &str = "s3nomi-v3-object-path-bind-v1";

/// HTTP header name carrying the 64-char hex binding tag on `PutObject`,
/// `CreateMultipartUpload`, `CopyObject`, `HeadObject`, and `GetObject`.
pub const HEADER_S3N_BIND: &str = "x-amz-meta-s3n-bind";

/// Derives the 256-bit `path_bind_key` from `master_key` inside a `Zeroizing` wrapper.
#[inline]
pub fn derive_object_path_bind_key(master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(OBJECT_PATH_BIND_CONTEXT_V1, master_key))
}

/// Computes the raw 32-byte BLAKE3 keyed MAC binding `(bucket, wire_s3_key, header_32b)`
/// without heap concatenation.
pub fn compute_object_path_bind_tag_bytes(
    master_key: &[u8; 32],
    bucket: &str,
    wire_s3_key: &str,
    header_32b: &[u8; ENVELOPE_HEADER_LEN],
) -> [u8; 32] {
    let path_bind_key = derive_object_path_bind_key(master_key);
    let mut hasher = blake3::Hasher::new_keyed(&path_bind_key);
    hasher.update(bucket.as_bytes());
    hasher.update(b"\0");
    hasher.update(wire_s3_key.as_bytes());
    hasher.update(b"\0");
    hasher.update(header_32b);
    *hasher.finalize().as_bytes()
}

/// Derives the lowercase 64-character hex `x-amz-meta-s3n-bind` header value for an `S3N\x03` object.
pub fn derive_object_path_bind_tag_hex(
    master_key: &[u8; 32],
    bucket: &str,
    wire_s3_key: &str,
    header_32b: &[u8; ENVELOPE_HEADER_LEN],
) -> String {
    let tag = compute_object_path_bind_tag_bytes(master_key, bucket, wire_s3_key, header_32b);
    hex::encode(tag)
}

/// Verifies a wire/manifest `x-amz-meta-s3n-bind` hex tag against `(master_key, bucket,
/// wire_s3_key, header_32b)` in constant time (`ct_eq_32`), rejecting wrong lengths or
/// non-hex values.
pub fn verify_object_path_bind_tag_ct(
    master_key: &[u8; 32],
    bucket: &str,
    wire_s3_key: &str,
    header_32b: &[u8; ENVELOPE_HEADER_LEN],
    wire_tag_hex: &str,
) -> bool {
    if wire_tag_hex.len() != 64 {
        return false;
    }
    let mut decoded = [0u8; 32];
    if hex::decode_to_slice(wire_tag_hex, &mut decoded).is_err() {
        return false;
    }
    let expected = compute_object_path_bind_tag_bytes(master_key, bucket, wire_s3_key, header_32b);
    ct_eq_32(&expected, &decoded)
}
