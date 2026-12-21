//! Sealed per-bucket multi-device monotonic vector clock (`.s3nomi-vault-epoch.v3`, `38.1`).
//!
//! Defeats silent server-side snapshot rollback (e.g., restoring yesterday's Fjall database)
//! without generating false positives across multiple legitimate client devices (`Desktop`,
//! `Mobile`, `s3nomi-cli`) writing concurrently to the same vault bucket.

use super::header::ENVELOPE_MAGIC_V3;
use super::stream_aead::{
    open_single_chunk_v3_with_aad_suffix, seal_single_chunk_v3_slice_with_aad_suffix,
};
use crate::errors::S3nomiError;
use crate::s3_utils::{normalize_bucket_name, validate_bucket_name};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const VAULT_EPOCH_AAD_DOMAIN: &[u8] = b":s3nomi-vault-epoch-v3:";

fn canonical_epoch_bucket(bucket: &str) -> Result<&str, S3nomiError> {
    let clean = normalize_bucket_name(bucket);
    if clean.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Vault epoch bucket cannot be empty",
        ));
    }
    validate_bucket_name(clean)?;
    Ok(clean)
}

fn vault_epoch_aad_suffix(canonical_bucket: &str) -> Vec<u8> {
    let mut suffix = Vec::with_capacity(VAULT_EPOCH_AAD_DOMAIN.len() + canonical_bucket.len());
    suffix.extend_from_slice(VAULT_EPOCH_AAD_DOMAIN);
    suffix.extend_from_slice(canonical_bucket.as_bytes());
    suffix
}

/// Schema version of the decrypted `.s3nomi-vault-epoch.v3` JSON document.
pub const VAULT_EPOCH_PAYLOAD_VERSION_V1: u32 = 1;

/// Maximum number of distinct `client_instance_id` clock entries retained per bucket (`38.1`).
pub const MAX_VAULT_EPOCH_DEVICES: usize = 64;

/// Maximum serialized plaintext size accepted for `.s3nomi-vault-epoch.v3` JSON (`64 KiB`).
pub const MAX_VAULT_EPOCH_PLAINTEXT_BYTES: usize = 64 * 1024;

/// Maximum length of a valid `client_instance_id` string.
pub const MAX_VAULT_EPOCH_DEVICE_ID_LEN: usize = 128;

/// Decrypted `.s3nomi-vault-epoch.v3` JSON vector-clock payload sealed under `S3N\x03`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEpochDocumentV1 {
    pub v: u32,
    pub bucket: String,
    pub clocks: BTreeMap<String, u64>,
    pub lru: Vec<String>,
}

impl VaultEpochDocumentV1 {
    /// Creates an empty vector-clock document bound to `bucket`.
    pub fn empty_for_bucket(bucket: &str) -> Result<Self, S3nomiError> {
        let clean = canonical_epoch_bucket(bucket)?;
        Ok(Self {
            v: VAULT_EPOCH_PAYLOAD_VERSION_V1,
            bucket: clean.to_string(),
            clocks: BTreeMap::new(),
            lru: Vec::new(),
        })
    }

    /// Normalizes `lru` order and evicts the least-recently-active device IDs if `> 64`,
    /// always keeping `protected_device_id` (when provided) out of the eviction victim set.
    pub fn canonicalize_lru(&mut self, protected_device_id: Option<&str>) {
        let mut deduped: Vec<String> = Vec::with_capacity(self.clocks.len());
        let mut seen = std::collections::BTreeSet::new();

        for id in &self.lru {
            if self.clocks.contains_key(id) && seen.insert(id.clone()) {
                deduped.push(id.clone());
            }
        }
        for id in self.clocks.keys() {
            if seen.insert(id.clone()) {
                deduped.push(id.clone());
            }
        }

        if let Some(protected) = protected_device_id {
            if self.clocks.contains_key(protected) {
                deduped.retain(|id| id != protected);
                deduped.push(protected.to_string());
            }
        }

        while deduped.len() > MAX_VAULT_EPOCH_DEVICES {
            let victim_idx = deduped
                .iter()
                .position(|id| protected_device_id != Some(id.as_str()))
                .unwrap_or(0);
            let evicted = deduped.remove(victim_idx);
            self.clocks.remove(&evicted);
        }
        self.lru = deduped;
    }
}

fn validate_device_id(device_id: &str) -> Result<&str, S3nomiError> {
    let trimmed = device_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_VAULT_EPOCH_DEVICE_ID_LEN
        || trimmed.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err(S3nomiError::internal(
            "Invalid client_instance_id for vault epoch vector clock",
        ));
    }
    Ok(trimmed)
}

/// Seals `doc` inside a single-chunk `S3N\x03` authenticated envelope with a fresh random
/// per-object Argon2id/BLAKE3 salt and nonce.
pub fn build_vault_epoch_v3(
    master_key: [u8; 32],
    doc: &VaultEpochDocumentV1,
) -> Result<Vec<u8>, S3nomiError> {
    if doc.v != VAULT_EPOCH_PAYLOAD_VERSION_V1 {
        return Err(S3nomiError::internal(format!(
            "Unsupported vault epoch schema version {}",
            doc.v
        )));
    }
    let clean_bucket = canonical_epoch_bucket(&doc.bucket)?;

    let mut canonical = doc.clone();
    canonical.bucket = clean_bucket.to_string();
    for id in canonical.clocks.keys() {
        validate_device_id(id)?;
    }
    canonical.canonicalize_lru(None);

    let serialized = Zeroizing::new(serde_json::to_vec(&canonical).map_err(|e| {
        S3nomiError::internal(format!("Failed to serialize vault epoch JSON: {e}"))
    })?);
    if serialized.len() > MAX_VAULT_EPOCH_PLAINTEXT_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Serialized vault epoch document exceeds 64 KiB cap",
        ));
    }
    let aad_suffix = vault_epoch_aad_suffix(clean_bucket);
    let sealed = seal_single_chunk_v3_slice_with_aad_suffix(&serialized, master_key, &aad_suffix)?;
    Ok(sealed.to_vec())
}

/// Decrypts and verifies `.s3nomi-vault-epoch.v3` against `(master_key, expected_bucket)`.
///
/// Rejects wrong-bucket transplants at Poly1305 AEAD verification before JSON parsing, as well as
/// malformed schema versions, oversized/corrupt device maps, and tampered ciphertexts cleanly.
pub fn open_vault_epoch_v3(
    wire_bytes: &[u8],
    master_key: [u8; 32],
    expected_bucket: &str,
) -> Result<VaultEpochDocumentV1, S3nomiError> {
    let clean_bucket = canonical_epoch_bucket(expected_bucket)?;
    if wire_bytes.len() < ENVELOPE_MAGIC_V3.len()
        || wire_bytes[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3
    {
        return Err(S3nomiError::server_rollback_detected(
            "Server returned malformed non-v3 .s3nomi-vault-epoch.v3 sentinel",
        ));
    }

    let aad_suffix = vault_epoch_aad_suffix(clean_bucket);
    let plain =
        open_single_chunk_v3_with_aad_suffix(wire_bytes, master_key, &aad_suffix).map_err(|e| {
            if e.code == crate::errors::S3nomiErrorCode::AeadDecryptionFailed {
                S3nomiError::server_rollback_detected(format!(
                    "Failed to authenticate .s3nomi-vault-epoch.v3 sentinel: {}",
                    e.message
                ))
            } else {
                e
            }
        })?;
    if plain.len() > MAX_VAULT_EPOCH_PLAINTEXT_BYTES {
        return Err(S3nomiError::server_rollback_detected(
            "Decrypted .s3nomi-vault-epoch.v3 payload exceeds 64 KiB bound",
        ));
    }

    let mut doc: VaultEpochDocumentV1 = serde_json::from_slice(&plain).map_err(|_| {
        S3nomiError::server_rollback_detected("Corrupt JSON inside .s3nomi-vault-epoch.v3 sentinel")
    })?;
    if doc.v != VAULT_EPOCH_PAYLOAD_VERSION_V1 {
        return Err(S3nomiError::server_rollback_detected(format!(
            "Unsupported .s3nomi-vault-epoch.v3 schema version {}",
            doc.v
        )));
    }
    if doc.bucket != clean_bucket {
        return Err(S3nomiError::server_rollback_detected(format!(
            "Bucket mismatch inside .s3nomi-vault-epoch.v3: expected '{clean_bucket}', got '{}'",
            doc.bucket
        )));
    }
    if doc.clocks.len() > MAX_VAULT_EPOCH_DEVICES {
        return Err(S3nomiError::server_rollback_detected(format!(
            "Invalid .s3nomi-vault-epoch.v3 clock count ({} > {MAX_VAULT_EPOCH_DEVICES})",
            doc.clocks.len()
        )));
    }
    for id in doc.clocks.keys() {
        if validate_device_id(id).is_err() {
            return Err(S3nomiError::server_rollback_detected(
                "Malformed device identifier inside .s3nomi-vault-epoch.v3",
            ));
        }
    }
    doc.canonicalize_lru(None);
    Ok(doc)
}

/// Checks whether the remote epoch document satisfies `remote[my_device_id] >= local_min_clock`,
/// failing closed with [`S3nomiErrorCode::ServerRollbackDetected`](crate::errors::S3nomiErrorCode::ServerRollbackDetected)
/// if the server stripped or rolled back this device's persisted epoch counter (`38.1`).
pub fn verify_vault_epoch_not_regressed(
    remote_opt: Option<&VaultEpochDocumentV1>,
    expected_bucket: &str,
    my_device_id: &str,
    local_min_clock: u64,
) -> Result<u64, S3nomiError> {
    let dev_id = validate_device_id(my_device_id)?;
    let clean_bucket = canonical_epoch_bucket(expected_bucket)?;

    match remote_opt {
        None => {
            if local_min_clock > 0 {
                return Err(S3nomiError::server_rollback_detected(format!(
                    "Missing .s3nomi-vault-epoch.v3 on server for bucket '{clean_bucket}' while local persisted clock is {local_min_clock}"
                )));
            }
            Ok(0)
        }
        Some(remote) => {
            if remote.bucket != clean_bucket {
                return Err(S3nomiError::server_rollback_detected(format!(
                    "Bucket mismatch in .s3nomi-vault-epoch.v3: expected '{clean_bucket}', got '{}'",
                    remote.bucket
                )));
            }
            match remote.clocks.get(dev_id).copied() {
                Some(remote_clock) => {
                    if remote_clock < local_min_clock {
                        return Err(S3nomiError::server_rollback_detected(format!(
                            "Server rolled back bucket '{clean_bucket}' epoch for device '{dev_id}' from {local_min_clock} to {remote_clock}"
                        )));
                    }
                    Ok(remote_clock)
                }
                None => {
                    if remote.clocks.len() >= MAX_VAULT_EPOCH_DEVICES {
                        // Device entry was legitimately LRU-evicted once the 64-device cap filled.
                        Ok(local_min_clock)
                    } else if local_min_clock > 0 {
                        Err(S3nomiError::server_rollback_detected(format!(
                            "Server rolled back bucket '{clean_bucket}' epoch for device '{dev_id}' from {local_min_clock} to 0"
                        )))
                    } else {
                        Ok(0)
                    }
                }
            }
        }
    }
}

/// Verifies monotonic anti-rollback, merges remote device clocks component-wise, bumps
/// `my_device_id` by `+1`, and enforces the `<= 64` LRU device cap (`38.1`).
pub fn merge_and_bump_vault_epoch(
    remote_opt: Option<&VaultEpochDocumentV1>,
    expected_bucket: &str,
    my_device_id: &str,
    local_min_clock: u64,
) -> Result<(VaultEpochDocumentV1, u64), S3nomiError> {
    let dev_id = validate_device_id(my_device_id)?;
    let remote_my =
        verify_vault_epoch_not_regressed(remote_opt, expected_bucket, dev_id, local_min_clock)?;

    let mut merged = match remote_opt {
        Some(remote) => remote.clone(),
        None => VaultEpochDocumentV1::empty_for_bucket(expected_bucket)?,
    };

    let next_clock = remote_my
        .max(local_min_clock)
        .checked_add(1)
        .ok_or_else(|| S3nomiError::internal("Vault epoch monotonic counter overflow"))?;
    merged.clocks.insert(dev_id.to_string(), next_clock);
    merged.canonicalize_lru(Some(dev_id));
    Ok((merged, next_clock))
}
