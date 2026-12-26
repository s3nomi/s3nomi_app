//! Out-of-Band Autonomi P2P Read Engine (`34.2`).
//!
//! Routes committed (`autonomi://...`) object reads directly from the decentralized Autonomi P2P
//! network on native desktop & mobile targets (`ant-core` multi-peer QUIC + `self_encryption`
//! chunk-selective `DataMapIndex::chunks_overlapping`), enforcing:
//! - Bounded `ChunkCache` (`8` chunks `<= 32 MiB` on desktop, `4` chunks `<= 16 MiB` on mobile,
//!   never `0`) and bounded adaptive fetch concurrency (`8` desktop / `4` mobile).
//! - Read-only `ant_core::data::Client` pooling (zero EVM wallet/gas keys), local `--devnet`
//!   manifest/loopback discovery, off-thread retired client teardown, and instant cache scrubbing
//!   on vault lock / credential forget / session drop.
//! - Strict `S3N\x03` (`8 MiB` STREAM ChaCha20-Poly1305) decryption by default (failing closed
//!   with [`crate::errors::S3nomiErrorCode::NonV3BespokeCiphertext`] on non-v3 payloads so
//!   unauthenticated bytes can never silently downgrade to plaintext), alongside an explicit
//!   Raw-Ciphertext Passthrough mode with streaming single-part 64-hex BLAKE3 `ETag` verification
//!   prior to atomic `.part` commit.

use crate::crypto_v3::{ct_eq_bytes, ENVELOPE_MAGIC_V3};
use crate::errors::S3nomiError;
use crate::s3_utils::normalize_etag;
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(target_arch = "wasm32"))]
pub mod client_pool;
#[cfg(not(target_arch = "wasm32"))]
pub mod datamap_range;
#[cfg(not(target_arch = "wasm32"))]
pub mod stream_reader;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

#[cfg(not(target_arch = "wasm32"))]
pub use client_pool::{
    block_on_oob, build_oob_client_config, classify_ant_connect_error,
    detect_ipv4_tunnel_ipv6_asymmetry, discover_local_devnet_peers,
    evict_and_retire_all_oob_clients, evict_incompatible_ipv6_oob_clients,
    filter_bootstrap_seeds_for_ipv6, global_oob_client_pool, is_global_unicast_ipv6,
    is_likely_windows_tunnel_adapter, is_tunnel_egress, is_tunnel_interface_name,
    oob_ipv4_only_explicit_global, parse_custom_quic_seeds, parse_env_bool_flag,
    parse_linux_sysfs_arphrd_type, probe_outbound_route_symmetry, resolve_effective_oob_ipv6,
    resolve_effective_oob_ipv6_from_policy, resolve_oob_bootstrap_peers,
    resolve_oob_bootstrap_peers_for_ipv6, scrub_oob_chunk_caches, set_oob_ipv4_only_global,
    AntCoreChunkFetcher, OobBootstrapSource, OobClientPool, OutboundEgress, OutboundRouteProbe,
    OOB_ADAPTIVE_MAX_FETCH, OOB_CHUNK_CACHE_CAPACITY,
};
#[cfg(not(target_arch = "wasm32"))]
pub use datamap_range::{
    fetch_oob_wire_range_async, is_blind_chunks_endpoint_unsupported, parse_autonomi_datamap_uri,
    resolve_root_datamap, stream_container_subrange_async, validate_container_window,
    verify_committed_datamap_spot_check_async, ChunkFetcher, HttpGatewayChunkFetcher,
    OobContainerSubrangeRequest, OobRangeRetryPolicy, MAX_DATAMAP_CHILD_DEPTH,
    MAX_SERIALIZED_DATAMAP_BYTES, OOB_CHUNK_MAX_ATTEMPTS, OOB_DOWNLOAD_IDLE_TIMEOUT,
};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use datamap_range::{stream_indexed_root_subrange_async, IndexedSubrangeSpec};
#[cfg(not(target_arch = "wasm32"))]
pub use stream_reader::{
    read_oob_first_v3_chunk_preview, read_oob_first_v3_chunk_preview_with_header_verify,
    stream_oob_object_to_atomic_path, stream_oob_object_to_downloads_dir,
    stream_oob_object_to_writer, stream_oob_object_to_writer_async,
    stream_oob_object_verified_to_atomic_path, stream_oob_object_verified_to_downloads_dir,
    stream_oob_object_verified_to_writer_async, stream_oob_object_verified_with_header_check_async,
    stream_oob_object_with_header_verify_to_atomic_path,
    stream_oob_object_with_header_verify_to_downloads_dir,
    stream_oob_object_with_header_verify_to_writer, OobHeaderBindVerifier, OobObjectCoordinates,
};

/// Explicit payload handling mode for Out-of-Band Autonomi object reads (`34.2`, `35.3`).
pub enum OobReadMode {
    /// Default zero-knowledge vault mode: requires a valid 32-byte `S3N\x03` header, fails closed
    /// with `S3nomiErrorCode::NonV3BespokeCiphertext` if `file_length > 0` lacks `b"S3N\x03"`, and
    /// authenticates every `8 MiB` `StreamDecryptorV3` frame + `is_final == 1` EOF marker.
    StrictV3 { master_key: Zeroizing<[u8; 32]> },
    /// Sealed-share recipient mode (`35.3`): authenticates and decrypts `S3N\x03` `8 MiB` STREAM
    /// frames using a pre-derived 256-bit per-object `payload_key` (`StreamDecryptorV3::from_header_and_payload_key`)
    /// without requiring the sender's vault `master_key`.
    StrictV3PayloadKey { payload_key: Zeroizing<[u8; 32]> },
    /// Explicit user-requested escape hatch for bespoke pre-encrypted S3 objects (`.age`, `.gpg`,
    /// `rclone`, `restic`, SDK ciphertexts): streams unwrapped `[batch_offset .. batch_offset + file_length)`
    /// bytes verbatim and verifies single-part 64-hex BLAKE3 `ETag` (when present) before commit.
    RawCiphertextPassthrough { expected_etag: Option<String> },
}

impl OobReadMode {
    /// Constructs [`OobReadMode::StrictV3`] directly from a borrowed 32-byte key reference without
    /// creating an un-zeroized `[u8; 32]` stack value.
    #[inline]
    pub fn strict_v3_from_key_ref(master_key: &[u8; 32]) -> Self {
        let mut guarded = Zeroizing::new([0u8; 32]);
        guarded.copy_from_slice(master_key);
        Self::StrictV3 {
            master_key: guarded,
        }
    }

    /// Constructs [`OobReadMode::StrictV3`] from an owned key array, immediately zeroizing the
    /// caller's parameter slot.
    #[inline]
    pub fn strict_v3_zeroizing(mut master_key: [u8; 32]) -> Self {
        let out = Self::strict_v3_from_key_ref(&master_key);
        master_key.zeroize();
        out
    }

    /// Constructs [`OobReadMode::StrictV3PayloadKey`] directly from a borrowed 32-byte per-object
    /// `payload_key` reference (`35.3`).
    #[inline]
    pub fn strict_v3_payload_key_from_ref(payload_key: &[u8; 32]) -> Self {
        let mut guarded = Zeroizing::new([0u8; 32]);
        guarded.copy_from_slice(payload_key);
        Self::StrictV3PayloadKey {
            payload_key: guarded,
        }
    }

    /// Constructs [`OobReadMode::RawCiphertextPassthrough`] with optional `ETag` verification,
    /// normalizing empty or quote-only strings (`""` / `"\"\""`) to `None` so they never shadow
    /// `OobObjectCoordinates.etag`.
    #[inline]
    pub fn raw_ciphertext(expected_etag: Option<String>) -> Self {
        let cleaned = expected_etag.filter(|s| !normalize_etag(s).is_empty());
        Self::RawCiphertextPassthrough {
            expected_etag: cleaned,
        }
    }
}

impl std::fmt::Debug for OobReadMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StrictV3 { .. } => f
                .debug_struct("StrictV3")
                .field("master_key", &"***REDACTED***")
                .finish(),
            Self::StrictV3PayloadKey { .. } => f
                .debug_struct("StrictV3PayloadKey")
                .field("payload_key", &"***REDACTED***")
                .finish(),
            Self::RawCiphertextPassthrough { expected_etag } => f
                .debug_struct("RawCiphertextPassthrough")
                .field("expected_etag", expected_etag)
                .finish(),
        }
    }
}

/// Summary metrics produced by a completed Out-of-Band object stream (`34.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OobReadOutcome {
    /// Wire bytes read from `[batch_offset .. batch_offset + file_length)` on Autonomi.
    pub wire_bytes_read: u64,
    /// Output bytes written to the destination (`plaintext` in `StrictV3`, `wire` in `RawCiphertextPassthrough`).
    pub output_bytes_written: u64,
    /// `true` when a single-part 64-hex BLAKE3 `ETag` was verified against the streamed raw ciphertext.
    pub verified_blake3_etag: bool,
    /// Optional committed local filesystem path when written via `AtomicPartFile`.
    pub committed_path: Option<String>,
}

/// Parses an S3 `ETag` string as a single-part 64-hex BLAKE3 digest (`32` bytes), returning `None`
/// for empty strings, composite S3 multipart ETags (`<hex>-<parts>`), or non-64-hex (e.g. 32-hex MD5)
/// digests (`34.2`).
pub fn parse_single_part_blake3_etag(raw_etag: &str) -> Option<[u8; 32]> {
    let clean = normalize_etag(raw_etag);
    if clean.len() != 64 || clean.contains('-') {
        return None;
    }
    if !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(&clean, &mut out).ok()?;
    Some(out)
}

/// Constant-time verification of a streamed raw-ciphertext BLAKE3 digest against an optional S3
/// `ETag` (`34.2`). Ignores absent, composite multipart (`-<N>`), or non-64-hex ETags (returning
/// `Ok(false)`), and returns `Ok(true)` on an exact 32-byte constant-time match.
pub fn verify_raw_ciphertext_blake3_etag(
    expected_etag: Option<&str>,
    actual_blake3: &[u8; 32],
) -> Result<bool, S3nomiError> {
    let Some(raw) = expected_etag else {
        return Ok(false);
    };
    let Some(expected_digest) = parse_single_part_blake3_etag(raw) else {
        return Ok(false);
    };
    if !ct_eq_bytes(&expected_digest, actual_blake3) {
        return Err(S3nomiError::aead_decryption_failed(format!(
            "Raw ciphertext BLAKE3 ETag mismatch (expected {}, got {})",
            hex::encode(expected_digest),
            hex::encode(actual_blake3)
        )));
    }
    Ok(true)
}

/// Validates that the leading wire bytes of a non-empty object begin with `b"S3N\x03"`, failing
/// closed with [`S3nomiError::non_v3_bespoke_ciphertext`] whenever `leading_wire_bytes` lacks the
/// 4-byte v3 magic prefix (`34.2`).
#[inline]
pub fn ensure_leading_v3_magic(leading_wire_bytes: &[u8]) -> Result<(), S3nomiError> {
    if leading_wire_bytes.len() < ENVELOPE_MAGIC_V3.len()
        || leading_wire_bytes[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3
    {
        return Err(S3nomiError::non_v3_bespoke_ciphertext(
            "Object lacks S3N\\x03 v3 vault envelope header (external bespoke pre-encryption); use Download Raw Ciphertext to save the raw encrypted file",
        ));
    }
    Ok(())
}
