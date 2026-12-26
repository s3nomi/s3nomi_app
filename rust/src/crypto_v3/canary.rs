use zeroize::{Zeroize, Zeroizing};

use crate::crypto_v3::header::{
    ct_eq_16, EnvelopeHeaderV3, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_OVERHEAD_LEN,
    ENVELOPE_SALT_LEN, ENVELOPE_TAG_LEN,
};
use crate::crypto_v3::stream_aead::{
    encrypt_chunk_detached_raw, init_single_chunk_v3_context, open_single_chunk_v3, ChunkAeadParams,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};

/// Authenticated JSON domain marker inside per-bucket v3 vault canary objects (`29.5`, `29.6`).
pub const VAULT_CANARY_MAGIC_V3: &str = "s3nomi-vault-canary-v3";

/// Size of each per-canary salted identifier tag (`16B` tenant tag and `16B` key tag) (`29.6`).
pub const VAULT_CANARY_TAG_LEN: usize = 16;

/// Trailing `[16B salted_tenant_tag || 16B salted_key_tag]` appended to `.s3nomi-vault-canary.v3`
/// and cryptographically cross-verified inside the authenticated v3 AEAD payload (`29.6`, `29.37`).
pub const VAULT_CANARY_TRAILER_LEN: usize = VAULT_CANARY_TAG_LEN * 2;

fn decode_canary_hex_tag(raw_hex: &str) -> Option<[u8; VAULT_CANARY_TAG_LEN]> {
    if raw_hex.len() != VAULT_CANARY_TAG_LEN * 2 {
        return None;
    }
    let mut out = [0u8; VAULT_CANARY_TAG_LEN];
    hex::decode_to_slice(raw_hex.as_bytes(), &mut out).ok()?;
    Some(out)
}

/// Derives a 128-bit domain-separated tenant identifier tag salted with the canary's CSPRNG
/// `canary_salt` (`EnvelopeHeaderV3.salt`) so two buckets under the same tenant never share
/// correlated outer tags while wrong-tenant vs wrong-passphrase mismatches remain distinguishable (`29.6`, `29.37`).
pub fn compute_salted_canary_tenant_tag(
    canary_salt: &[u8; ENVELOPE_SALT_LEN],
    tenant_id: &str,
) -> [u8; VAULT_CANARY_TAG_LEN] {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        return [0u8; VAULT_CANARY_TAG_LEN];
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"s3nomi-v3-canary-tenant-tag-v2:");
    hasher.update(canary_salt);
    hasher.update(b":");
    hasher.update(trimmed.as_bytes());
    let mut digest = hasher.finalize();
    hasher.zeroize();
    let mut tag = [0u8; VAULT_CANARY_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..VAULT_CANARY_TAG_LEN]);
    digest.zeroize();
    tag
}

/// Derives a 128-bit domain-separated master-key identifier tag via BLAKE3 keyed PRF salted with
/// the canary's CSPRNG `canary_salt` (`29.6`, `29.37`).
pub fn compute_salted_canary_key_tag(
    master_key: &[u8; 32],
    canary_salt: &[u8; ENVELOPE_SALT_LEN],
) -> [u8; VAULT_CANARY_TAG_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(b"s3nomi-v3-canary-key-tag-v2:");
    hasher.update(canary_salt);
    let mut digest = hasher.finalize();
    hasher.zeroize();
    let mut tag = [0u8; VAULT_CANARY_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..VAULT_CANARY_TAG_LEN]);
    digest.zeroize();
    tag
}

pub(crate) fn is_sealed_canary_wire_sane(wire: &[u8], expected_len: usize) -> bool {
    if wire.len() != expected_len
        || wire.len() < ENVELOPE_OVERHEAD_LEN + VAULT_CANARY_TRAILER_LEN
        || wire[..4] != ENVELOPE_MAGIC_V3
    {
        return false;
    }
    let body_end = wire.len() - VAULT_CANARY_TRAILER_LEN;
    let ct_and_tag = &wire[ENVELOPE_HEADER_LEN..body_end];
    if ct_and_tag.len() <= ENVELOPE_TAG_LEN {
        return false;
    }
    let tag = &ct_and_tag[ct_and_tag.len() - ENVELOPE_TAG_LEN..];
    if tag.iter().all(|&b| b == 0) {
        return false;
    }
    let first = ct_and_tag[0];
    !ct_and_tag.iter().all(|&b| b == first)
}

/// Constructs an authenticated v3 STREAM AEAD vault canary bound to `(master_key, bucket, tenant_id)`
/// with a 32-byte `[16B salted_tenant_tag || 16B salted_key_tag]` trailer cross-verified inside the
/// encrypted JSON payload (`29.5`, `29.6`, `29.37`).
pub fn build_vault_canary_v3(
    mut master_key: [u8; 32],
    bucket: &str,
    tenant_id: &str,
) -> Result<bytes::Bytes, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    let clean_bucket = crate::s3_utils::normalize_bucket_name(bucket);
    if clean_bucket.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty for vault canary initialization",
        ));
    }

    for _ in 0..8 {
        let ctx = init_single_chunk_v3_context(&key_guard)?;
        let tenant_tag = compute_salted_canary_tenant_tag(&ctx.header.salt, tenant_id);
        let mut key_tag = compute_salted_canary_key_tag(&key_guard, &ctx.header.salt);

        let plain_json = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "magic": VAULT_CANARY_MAGIC_V3,
                "version": 3u8,
                "bucket": clean_bucket,
                "tenant_tag": hex::encode(tenant_tag),
                "key_tag": hex::encode(key_tag),
            }))
            .map_err(|e| {
                key_tag.zeroize();
                S3nomiError::internal(format!("Failed encoding vault canary metadata: {e}"))
            })?,
        );

        let total_len =
            ENVELOPE_HEADER_LEN + plain_json.len() + ENVELOPE_TAG_LEN + VAULT_CANARY_TRAILER_LEN;
        let mut wire = Vec::with_capacity(total_len);
        wire.extend_from_slice(&ctx.header_bytes);
        wire.extend_from_slice(&plain_json);

        let mut aead_tag = match encrypt_chunk_detached_raw(
            ChunkAeadParams {
                payload_key: &ctx.payload_key,
                base_nonce: &ctx.header.base_nonce,
                header_bytes: &ctx.header_bytes,
                chunk_index: 0,
                is_final: true,
            },
            &mut wire[ENVELOPE_HEADER_LEN..],
            "Vault canary encryption failure",
        ) {
            Ok(t) => t,
            Err(e) => {
                wire.zeroize();
                key_tag.zeroize();
                return Err(e);
            }
        };
        wire.extend_from_slice(&aead_tag);
        wire.extend_from_slice(&tenant_tag);
        wire.extend_from_slice(&key_tag);
        aead_tag.zeroize();
        key_tag.zeroize();

        if is_sealed_canary_wire_sane(&wire, total_len) {
            return Ok(bytes::Bytes::from(wire));
        }
        wire.zeroize();
    }

    Err(S3nomiError::internal(
        "Failed to produce a valid sealed vault canary envelope",
    ))
}

/// Decrypts and verifies a per-bucket v3 vault canary against `master_key`, `expected_bucket`,
/// and `expected_tenant`, distinguishing wrong-tenant vs wrong-passphrase errors and rejecting
/// corrupt envelopes, tampered outer tags, and cross-bucket canary transplants (`29.5`, `29.6`, `29.35`, `29.37`).
pub fn verify_vault_canary_v3(
    wire_bytes: &[u8],
    mut master_key: [u8; 32],
    expected_bucket: &str,
    expected_tenant: &str,
) -> Result<(), S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    let clean_bucket = crate::s3_utils::normalize_bucket_name(expected_bucket);
    if wire_bytes.len() < ENVELOPE_OVERHEAD_LEN + VAULT_CANARY_TRAILER_LEN
        || wire_bytes[..4] != ENVELOPE_MAGIC_V3
    {
        return Err(S3nomiError::internal(format!(
            "Corrupt or unsupported vault canary in bucket '{clean_bucket}'"
        )));
    }
    let header = EnvelopeHeaderV3::decode(&wire_bytes[..ENVELOPE_HEADER_LEN]).map_err(|_| {
        S3nomiError::internal(format!(
            "Corrupt or unsupported vault canary in bucket '{clean_bucket}'"
        ))
    })?;

    let envelope_end = wire_bytes.len() - VAULT_CANARY_TRAILER_LEN;
    let envelope_slice = &wire_bytes[..envelope_end];
    let trailer = &wire_bytes[envelope_end..];
    let mut outer_tenant_tag = [0u8; VAULT_CANARY_TAG_LEN];
    outer_tenant_tag.copy_from_slice(&trailer[..VAULT_CANARY_TAG_LEN]);
    let mut outer_key_tag = [0u8; VAULT_CANARY_TAG_LEN];
    outer_key_tag.copy_from_slice(&trailer[VAULT_CANARY_TAG_LEN..]);

    let expected_key_tag = Zeroizing::new(compute_salted_canary_key_tag(&key_guard, &header.salt));
    let plain_bytes = match open_single_chunk_v3(envelope_slice, *key_guard) {
        Ok(plain) => plain,
        Err(e) if e.code == S3nomiErrorCode::AeadDecryptionFailed => {
            let trimmed_expected_tenant = expected_tenant.trim();
            if outer_tenant_tag != [0u8; VAULT_CANARY_TAG_LEN] {
                if trimmed_expected_tenant.is_empty() {
                    return Err(S3nomiError::vault_tenant_mismatch(format!(
                        "Vault tenant mismatch for bucket '{clean_bucket}': this vault was initialized with a Tenant ID, but Tenant ID is empty and was not provided by the gateway."
                    )));
                }
                let expected_tenant_tag =
                    compute_salted_canary_tenant_tag(&header.salt, trimmed_expected_tenant);
                if !ct_eq_16(&outer_tenant_tag, &expected_tenant_tag) {
                    return Err(S3nomiError::vault_tenant_mismatch(format!(
                        "Vault tenant mismatch for bucket '{clean_bucket}': this vault was initialized under a different Tenant ID than '{trimmed_expected_tenant}'. Verify exact Tenant ID spelling and capitalization (or leave Tenant ID blank to auto-detect from the gateway)."
                    )));
                }
            }
            return Err(S3nomiError::vault_passphrase_mismatch(format!(
                "Vault passphrase mismatch for bucket '{clean_bucket}': failed to unlock existing vault canary. Enter the passphrase used when this vault was created."
            )));
        }
        Err(_) => {
            return Err(S3nomiError::internal(format!(
                "Corrupt or unsupported vault canary in bucket '{clean_bucket}'"
            )));
        }
    };

    let parsed: serde_json::Value = serde_json::from_slice(&plain_bytes).map_err(|_| {
        S3nomiError::internal(format!(
            "Corrupt vault canary payload in bucket '{clean_bucket}'"
        ))
    })?;
    let magic = parsed.get("magic").and_then(|v| v.as_str()).unwrap_or("");
    let version = parsed.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
    if magic != VAULT_CANARY_MAGIC_V3 || version != 3 {
        return Err(S3nomiError::internal(format!(
            "Unsupported vault canary format in bucket '{clean_bucket}'"
        )));
    }
    let canary_bucket = parsed.get("bucket").and_then(|v| v.as_str()).unwrap_or("");
    if canary_bucket != clean_bucket {
        return Err(S3nomiError::internal(format!(
            "Vault canary integrity error: canary belongs to bucket '{canary_bucket}' rather than '{clean_bucket}'"
        )));
    }

    let Some(inner_tenant_tag) = parsed
        .get("tenant_tag")
        .and_then(|v| v.as_str())
        .and_then(decode_canary_hex_tag)
    else {
        return Err(S3nomiError::internal(format!(
            "Corrupt or tampered vault canary in bucket '{clean_bucket}'"
        )));
    };
    let Some(mut inner_key_tag) = parsed
        .get("key_tag")
        .and_then(|v| v.as_str())
        .and_then(decode_canary_hex_tag)
    else {
        return Err(S3nomiError::internal(format!(
            "Corrupt or tampered vault canary in bucket '{clean_bucket}'"
        )));
    };

    let key_tags_valid = ct_eq_16(&inner_tenant_tag, &outer_tenant_tag)
        && ct_eq_16(&inner_key_tag, &outer_key_tag)
        && ct_eq_16(&inner_key_tag, &expected_key_tag);
    inner_key_tag.zeroize();
    outer_key_tag.zeroize();
    if !key_tags_valid {
        return Err(S3nomiError::internal(format!(
            "Corrupt or tampered vault canary in bucket '{clean_bucket}'"
        )));
    }

    let trimmed_expected_tenant = expected_tenant.trim();
    if !trimmed_expected_tenant.is_empty() && outer_tenant_tag != [0u8; VAULT_CANARY_TAG_LEN] {
        let expected_tenant_tag =
            compute_salted_canary_tenant_tag(&header.salt, trimmed_expected_tenant);
        if !ct_eq_16(&outer_tenant_tag, &expected_tenant_tag) {
            return Err(S3nomiError::vault_tenant_mismatch(format!(
                "Vault tenant mismatch for bucket '{clean_bucket}': canary was initialized under a different Tenant ID than '{trimmed_expected_tenant}'."
            )));
        }
    }
    Ok(())
}
