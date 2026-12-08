//! Stateless zero-knowledge share capsule minting & standalone eligibility enforcement (`35.1`).
//!
//! - Enforces standalone commit invariants (`is_committed_datamap`, `is_standalone`,
//!   `batch_offset == 0`, and unwrapped `root_index.file_size() == file_length`) before any key
//!   derivation or sealing so co-batched `__batch__` containers can never be leaked in a share link.
//! - Inspects only the leading `32 B` wire prefix out-of-band:
//!   - Valid `S3N\x03` `EnvelopeHeaderV3` -> derives only that object's 256-bit `payload_key`
//!     (`derive_payload_key_v3`) on demand (`0` `master_key` or sibling-object exposure, `0` local
//!     key-table persistence) and computes exact `plaintext_size` via `V3WireLayout::compute`.
//!   - Non-`S3N\x03` external ciphertext -> fails closed with `NonV3BespokeCiphertext` unless
//!     `allow_raw_ciphertext == true`, in which case a `RawCiphertext` capsule is minted carrying
//!     any single-part 64-hex BLAKE3 `ETag`.

use super::capsule::{
    encode_capsule_fragment_token, generate_share_capsule_key, sanitize_share_display_filename,
    seal_share_capsule_v1, ShareCapsuleV1, SharePayloadMode,
};
use crate::crypto_v3::{
    derive_payload_key_v3, EnvelopeHeaderV3, V3WireLayout, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3,
    ENVELOPE_OVERHEAD_LEN,
};
use crate::errors::S3nomiError;
use crate::oob_read::parse_single_part_blake3_etag;
use crate::s3_utils::{is_committed_datamap, normalize_manifest_datamap};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Authoritative object coordinates evaluated when minting a share link (`35.1`).
#[derive(Clone, PartialEq, Eq)]
pub struct ShareMintCoordinates {
    pub data_map: String,
    pub is_standalone: bool,
    pub batch_offset: u64,
    pub file_length: u64,
    pub etag: Option<String>,
}

impl fmt::Debug for ShareMintCoordinates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareMintCoordinates")
            .field("data_map", &"***REDACTED***")
            .field("is_standalone", &self.is_standalone)
            .field("batch_offset", &self.batch_offset)
            .field("file_length", &self.file_length)
            .field("has_etag", &self.etag.is_some())
            .finish()
    }
}

impl Drop for ShareMintCoordinates {
    fn drop(&mut self) {
        self.data_map.zeroize();
        self.is_standalone = false;
        self.batch_offset = 0;
        self.file_length = 0;
        if let Some(ref mut tag) = self.etag {
            tag.zeroize();
        }
        self.etag = None;
    }
}

/// Newly minted sealed `S3S\x01` capsule + URL `#fragment` key ready for `POST /_s3nomi/shares` (`35.1`).
pub struct MintedShareCapsule {
    /// Opaque `S3S\x01` ChaCha20-Poly1305 sealed capsule (`48..=4096 B`) uploaded to `/_s3nomi/shares`.
    pub sealed_capsule: Vec<u8>,
    /// 32-byte CSPRNG `capsule_key` (never sent to the gateway).
    pub capsule_key: Zeroizing<[u8; 32]>,
    /// Canonical `43`-char `base64url_nopad` `#fragment` token encoding `capsule_key`.
    pub fragment_token: Zeroizing<String>,
    /// `true` when minted in `RawCiphertext` mode; `false` when minted in `V3Subkey` mode.
    pub is_raw_ciphertext: bool,
    /// Recipient output size (`plaintext_size` for `V3Subkey`, `file_length` for `RawCiphertext`).
    pub output_size_bytes: u64,
    /// Autonomi wire object size (`file_length`).
    pub wire_size_bytes: u64,
    /// `true` when a single-part 64-hex BLAKE3 `ETag` is embedded for `RawCiphertext` verification.
    pub has_verified_blake3_etag: bool,
    /// Optional sanitized basename embedded inside the encrypted capsule.
    pub display_filename: Option<String>,
}

impl fmt::Debug for MintedShareCapsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedShareCapsule")
            .field("sealed_capsule_len", &self.sealed_capsule.len())
            .field("capsule_key", &"***REDACTED***")
            .field("fragment_token", &"***REDACTED***")
            .field("is_raw_ciphertext", &self.is_raw_ciphertext)
            .field("output_size_bytes", &self.output_size_bytes)
            .field("wire_size_bytes", &self.wire_size_bytes)
            .field("has_verified_blake3_etag", &self.has_verified_blake3_etag)
            .field("has_display_filename", &self.display_filename.is_some())
            .finish()
    }
}

/// Validates that `coords` belongs to a committed, standalone (`is_standalone && batch_offset == 0`)
/// 1-object Autonomi `DataMap` whose unwrapped `root_index.file_size()` equals `file_length` (`35.1`).
///
/// Returns the canonical `"autonomi://..."` `DataMap` URI on success.
pub fn validate_standalone_share_eligibility(
    coords: &ShareMintCoordinates,
    unwrapped_root_file_size: Option<u64>,
) -> Result<String, S3nomiError> {
    let trimmed = coords
        .data_map
        .trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("spooled") {
        return Err(S3nomiError::out_of_band_not_committed(
            "Object is still spooled on the S3nomi gateway and must finish committing to Autonomi before a share link can be created",
        ));
    }
    let normalized_dm = normalize_manifest_datamap(trimmed);
    if !is_committed_datamap(&normalized_dm)
        || normalized_dm == "autonomi://"
        || normalized_dm.starts_with("autonomi://datamap/")
        || normalized_dm.starts_with("autonomi://folder-marker/")
    {
        return Err(S3nomiError::out_of_band_not_committed(
            "Object does not have a committed Autonomi DataMap yet",
        ));
    }
    if !coords.is_standalone {
        return Err(S3nomiError::share_requires_standalone_commit(
            "Object was uploaded in private batched mode without standalone link-sharing opt-in (re-upload with Allow Link Sharing enabled)",
        ));
    }
    if coords.batch_offset != 0 {
        return Err(S3nomiError::share_requires_standalone_commit(format!(
            "Co-batched object (batch_offset={}) shares a multi-object Autonomi container and cannot be shared via link",
            coords.batch_offset
        )));
    }
    if let Some(root_size) = unwrapped_root_file_size {
        if root_size != coords.file_length {
            return Err(S3nomiError::share_requires_standalone_commit(format!(
                "Autonomi DataMap container size ({root_size} bytes) does not equal object file_length ({} bytes); standalone 1-object DataMap required",
                coords.file_length
            )));
        }
    }
    Ok(normalized_dm)
}

/// Pure cross-platform (`native` + `wasm32`) share capsule minter operating on pre-probed
/// `unwrapped_root_file_size` and leading `<= 32 B` wire header bytes (`35.1`).
///
/// Borrows `master_key` by reference (`Option<&[u8; 32]>`) so caller-owned `Zeroizing<[u8; 32]>`
/// vault keys are never copied by value onto intermediate stack or async future frames.
pub fn mint_share_capsule_from_header_probe(
    coords: &ShareMintCoordinates,
    unwrapped_root_file_size: u64,
    leading_wire_bytes: &[u8],
    master_key: Option<&[u8; 32]>,
    allow_raw_ciphertext: bool,
    display_filename: Option<&str>,
) -> Result<MintedShareCapsule, S3nomiError> {
    let normalized_dm =
        validate_standalone_share_eligibility(coords, Some(unwrapped_root_file_size))?;
    let expected_prefix_len = coords.file_length.min(ENVELOPE_HEADER_LEN as u64) as usize;
    if leading_wire_bytes.len() < expected_prefix_len {
        return Err(S3nomiError::out_of_band_p2p_failed(format!(
            "Leading header probe returned {} bytes (expected {expected_prefix_len} bytes)",
            leading_wire_bytes.len()
        )));
    }

    let has_v3_magic = leading_wire_bytes.len() >= ENVELOPE_MAGIC_V3.len()
        && leading_wire_bytes[..ENVELOPE_MAGIC_V3.len()] == ENVELOPE_MAGIC_V3;

    let (payload_mode, is_raw_ciphertext, output_size_bytes, has_verified_blake3_etag) =
        if has_v3_magic {
            if coords.file_length < ENVELOPE_OVERHEAD_LEN as u64
                || leading_wire_bytes.len() < ENVELOPE_HEADER_LEN
            {
                return Err(S3nomiError::aead_decryption_failed(format!(
                    "Truncated S3N\\x03 v3 envelope ({} wire bytes < minimum {} bytes)",
                    coords.file_length, ENVELOPE_OVERHEAD_LEN
                )));
            }
            let header = EnvelopeHeaderV3::decode(&leading_wire_bytes[..ENVELOPE_HEADER_LEN])
                .map_err(|e| {
                    S3nomiError::aead_decryption_failed(format!(
                        "Invalid S3N\\x03 v3 envelope header: {}",
                        e.message
                    ))
                })?;
            let layout = V3WireLayout::compute(header, coords.file_length).map_err(|e| {
                S3nomiError::aead_decryption_failed(format!(
                    "Invalid S3N\\x03 v3 wire layout for {}-byte object: {}",
                    coords.file_length, e.message
                ))
            })?;
            let Some(mk) = master_key else {
                return Err(S3nomiError::missing_vault_key(
                    "Vault must be unlocked to derive a per-object share key for an S3N\\x03 object",
                ));
            };
            let derived_payload_key = Zeroizing::new(derive_payload_key_v3(
                mk,
                header.kdf_profile,
                header.chunk_shift,
                &header.salt,
            ));
            (
                SharePayloadMode::V3Subkey {
                    payload_key: derived_payload_key,
                    plaintext_size: layout.total_plaintext_len,
                },
                false,
                layout.total_plaintext_len,
                false,
            )
        } else {
            if !allow_raw_ciphertext {
                return Err(S3nomiError::non_v3_bespoke_ciphertext(
                    "Object lacks S3N\\x03 v3 vault envelope header (external bespoke pre-encryption); explicit confirmation is required to mint a Raw Ciphertext Share Link",
                ));
            }
            let expected_blake3_etag = coords
                .etag
                .as_deref()
                .and_then(parse_single_part_blake3_etag);
            let has_etag = expected_blake3_etag.is_some();
            (
                SharePayloadMode::RawCiphertext {
                    expected_blake3_etag,
                },
                true,
                coords.file_length,
                has_etag,
            )
        };

    let clean_filename = sanitize_share_display_filename(display_filename);
    let capsule = ShareCapsuleV1 {
        data_map: normalized_dm,
        file_length: coords.file_length,
        display_filename: clean_filename.clone(),
        payload_mode,
    };

    let capsule_key = generate_share_capsule_key()?;
    let fragment_token = encode_capsule_fragment_token(&capsule_key)?;
    let sealed_capsule = seal_share_capsule_v1(&capsule, &capsule_key)?;

    Ok(MintedShareCapsule {
        sealed_capsule,
        capsule_key,
        fragment_token,
        is_raw_ciphertext,
        output_size_bytes,
        wire_size_bytes: coords.file_length,
        has_verified_blake3_etag,
        display_filename: clean_filename,
    })
}

#[cfg(not(target_arch = "wasm32"))]
use crate::oob_read::{
    block_on_oob, parse_autonomi_datamap_uri, resolve_root_datamap,
    stream_indexed_root_subrange_async, ChunkFetcher, IndexedSubrangeSpec, OobRangeRetryPolicy,
};
#[cfg(not(target_arch = "wasm32"))]
use self_encryption::DataMapIndex;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;

/// Native async out-of-band share capsule minter (`35.1`):
/// 1. Validates standalone eligibility (`is_committed_datamap && is_standalone && batch_offset == 0`).
/// 2. Unwraps any hierarchical `Child` `DataMap` via `fetcher` and verifies
///    `root_index.file_size() == coords.file_length` (`ShareRequiresStandaloneCommit` on mismatch).
/// 3. Fetches only the leading `<= 32 B` (`0..min(32, file_length)`) out-of-band into a `Zeroizing`
///    buffer and delegates to [`mint_share_capsule_from_header_probe`].
#[cfg(not(target_arch = "wasm32"))]
pub async fn mint_share_capsule_oob_async<'a>(
    fetcher: &'a dyn ChunkFetcher,
    coords: &'a ShareMintCoordinates,
    master_key: Option<&'a [u8; 32]>,
    allow_raw_ciphertext: bool,
    display_filename: Option<&'a str>,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&'a AtomicBool>,
) -> Result<MintedShareCapsule, S3nomiError> {
    let normalized_dm = validate_standalone_share_eligibility(coords, None)?;
    let parsed_dm = parse_autonomi_datamap_uri(&normalized_dm)?;
    let root_dm = resolve_root_datamap(parsed_dm, fetcher, &policy, cancel_flag).await?;
    let root_index = DataMapIndex::new(&root_dm).map_err(|e| {
        S3nomiError::out_of_band_coordinate_invalid(format!(
            "Invalid root DataMap index while minting share capsule: {e}"
        ))
    })?;
    let root_file_size = root_index.file_size();
    if root_file_size != coords.file_length {
        return Err(S3nomiError::share_requires_standalone_commit(format!(
            "Autonomi DataMap container size ({root_file_size} bytes) does not equal object file_length ({} bytes); standalone 1-object DataMap required",
            coords.file_length
        )));
    }

    let probe_len = coords.file_length.min(ENVELOPE_HEADER_LEN as u64);
    let mut leading = Zeroizing::new(Vec::with_capacity(probe_len as usize));
    if probe_len > 0 {
        stream_indexed_root_subrange_async(
            IndexedSubrangeSpec {
                index: &root_index,
                batch_offset: 0,
                file_length: coords.file_length,
                rel_range: 0..probe_len,
            },
            fetcher,
            &policy,
            cancel_flag,
            |slice| {
                leading.extend_from_slice(slice);
                Ok(())
            },
        )
        .await?;
    }

    mint_share_capsule_from_header_probe(
        coords,
        root_file_size,
        &leading,
        master_key,
        allow_raw_ciphertext,
        display_filename,
    )
}

/// Synchronous wrapper executing [`mint_share_capsule_oob_async`] on the shared OOB Tokio runtime (`35.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn mint_share_capsule_oob_with_fetcher(
    fetcher: &dyn ChunkFetcher,
    coords: &ShareMintCoordinates,
    master_key: Option<&[u8; 32]>,
    allow_raw_ciphertext: bool,
    display_filename: Option<&str>,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<MintedShareCapsule, S3nomiError> {
    block_on_oob(mint_share_capsule_oob_async(
        fetcher,
        coords,
        master_key,
        allow_raw_ciphertext,
        display_filename,
        policy,
        cancel_flag,
    ))
}
