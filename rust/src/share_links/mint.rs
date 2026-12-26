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

#[cfg(not(target_arch = "wasm32"))]
use super::capsule::MAX_SHARE_DATAMAP_CHILD_DEPTH;
use super::capsule::{
    compute_datamap_root_blake3_for_uri, derive_share_id_from_token, encode_capsule_fragment_token,
    generate_share_capsule_id_token, generate_share_capsule_key, sanitize_share_display_filename,
    seal_share_capsule_v1, ShareCapsuleV1, SharePayloadMode, SHARE_ID_TOKEN_LEN,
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

/// Domain-separated context deriving the share-capability root key from `master_key` (`42.2`).
pub const SHARE_CAPABILITY_ROOT_DOMAIN: &str = "s3nomi-v3-share-capability-root-v2";

/// Domain-separated context deriving the share-capability root key from `secret_access_key`
/// for passphrase-less `RawCiphertext` sessions (`42.2`).
pub const SHARE_RAW_CAPABILITY_ROOT_DOMAIN: &str = "s3nomi-v3-raw-share-capability-root-v2";

/// Domain-separated context deriving `revoke_verifier_32B` from `revoke_token_32B` (`42.2`).
pub const SHARE_REVOKE_VERIFIER_DOMAIN: &str = "s3nomi-v3-share-revoke-verifier-v2";

/// Maximum concurrent deterministic share capability slots (`0..16`) per object version (`42.2`).
pub const MAX_SHARE_SLOTS_PER_OBJECT: u16 = 16;

/// Deterministic capability slot credentials for `(bucket, wire_key, version_id_or_etag, slot_idx)` (`42.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct ShareCapabilitySlot {
    pub slot_idx: u16,
    pub capsule_id_token: Zeroizing<[u8; SHARE_ID_TOKEN_LEN]>,
    pub share_id: String,
    pub revoke_token: Zeroizing<[u8; 32]>,
    pub revoke_verifier: [u8; 32],
}

impl fmt::Debug for ShareCapabilitySlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareCapabilitySlot")
            .field("slot_idx", &self.slot_idx)
            .field("share_id", &self.share_id)
            .field("capsule_id_token", &"***REDACTED***")
            .field("revoke_token", &"***REDACTED***")
            .field("revoke_verifier", &"***REDACTED***")
            .finish()
    }
}

/// Derives the tenant-blind share-capability root key from an unlocked vault's `master_key` (`42.2`).
pub fn derive_share_capability_root_from_master_key(master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(SHARE_CAPABILITY_ROOT_DOMAIN, master_key))
}

/// Derives the share-capability root key for a passphrase-less `RawCiphertext` session (`42.2`).
pub fn derive_raw_share_capability_root_from_secret(
    secret_access_key: &str,
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        SHARE_RAW_CAPABILITY_ROOT_DOMAIN,
        secret_access_key.as_bytes(),
    ))
}

/// Derives the 32-byte server-stored `revoke_verifier` from a raw 32-byte `revoke_token` (`42.2`).
pub fn derive_revoke_verifier_from_token(revoke_token: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(SHARE_REVOKE_VERIFIER_DOMAIN, revoke_token)
}

/// Derives a deterministic capability slot (`capsule_id_token`, `share_id`, `revoke_token`,
/// `revoke_verifier`) for `(bucket, wire_key, version_id_or_etag, slot_idx)` (`42.2`).
///
/// Uses canonical `u32`-length-prefixed fields fed into keyed BLAKE3. The `#<capsule_key>` URL
/// fragment is **never** derived here and remains fresh `OsRng` CSPRNG on every mint.
pub fn derive_deterministic_share_slot(
    cap_root: &[u8; 32],
    bucket: &str,
    wire_key: &str,
    version_id_or_etag: &str,
    slot_idx: u16,
) -> Result<ShareCapabilitySlot, S3nomiError> {
    if slot_idx >= MAX_SHARE_SLOTS_PER_OBJECT {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share capability slot index {slot_idx} exceeds limit ({MAX_SHARE_SLOTS_PER_OBJECT})"
        )));
    }
    let write_lp = |h: &mut blake3::Hasher, s: &[u8]| {
        h.update(&(s.len() as u32).to_le_bytes());
        h.update(s);
    };

    let mut id_hasher = blake3::Hasher::new_keyed(cap_root);
    id_hasher.update(b"id\0");
    write_lp(&mut id_hasher, bucket.as_bytes());
    write_lp(&mut id_hasher, wire_key.as_bytes());
    write_lp(&mut id_hasher, version_id_or_etag.as_bytes());
    id_hasher.update(&slot_idx.to_le_bytes());
    let id_digest = Zeroizing::new(*id_hasher.finalize().as_bytes());
    let mut capsule_id_token = Zeroizing::new([0u8; SHARE_ID_TOKEN_LEN]);
    capsule_id_token.copy_from_slice(&id_digest[..SHARE_ID_TOKEN_LEN]);
    let share_id = derive_share_id_from_token(&capsule_id_token)?;

    let mut rev_hasher = blake3::Hasher::new_keyed(cap_root);
    rev_hasher.update(b"rv\0");
    write_lp(&mut rev_hasher, bucket.as_bytes());
    write_lp(&mut rev_hasher, wire_key.as_bytes());
    write_lp(&mut rev_hasher, version_id_or_etag.as_bytes());
    rev_hasher.update(&slot_idx.to_le_bytes());
    let revoke_token = Zeroizing::new(*rev_hasher.finalize().as_bytes());
    let revoke_verifier = derive_revoke_verifier_from_token(&revoke_token);

    Ok(ShareCapabilitySlot {
        slot_idx,
        capsule_id_token,
        share_id,
        revoke_token,
        revoke_verifier,
    })
}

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

/// Newly minted self-attested `S3S\x01` capsule + URL `#fragment` key + `capsule_id_token`
/// ready for `POST /_s3nomi/shares` (`35.1`, `35.2`).
pub struct MintedShareCapsule {
    /// Client-derived canonical `share_id` (`"sh_<32-char-base64url>"`) bound into `S3S\x01` AAD.
    pub share_id: String,
    /// Fresh 24-byte CSPRNG `capsule_id_token` sent as `capsule_id_token_b64` in `POST /_s3nomi/shares`.
    pub capsule_id_token: Zeroizing<[u8; SHARE_ID_TOKEN_LEN]>,
    /// Opaque `S3S\x01` ChaCha20-Poly1305 sealed capsule (`48..=4096 B`) uploaded to `/_s3nomi/shares`.
    pub sealed_capsule: Vec<u8>,
    /// 32-byte CSPRNG `capsule_key` (never sent to the gateway).
    pub capsule_key: Zeroizing<[u8; 32]>,
    /// Canonical `43`-char `base64url_nopad` `#fragment` token encoding `capsule_key`.
    pub fragment_token: Zeroizing<String>,
    /// Optional client-enforced UTC expiration timestamp in Unix milliseconds.
    pub expires_at_unix_ms: Option<u64>,
    /// BLAKE3 commitment over canonical unwrapped root `DataMap` chunks + `file_length`.
    pub datamap_root_blake3: [u8; 32],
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
            .field("share_id", &self.share_id)
            .field("capsule_id_token", &"***REDACTED***")
            .field("sealed_capsule_len", &self.sealed_capsule.len())
            .field("capsule_key", &"***REDACTED***")
            .field("fragment_token", &"***REDACTED***")
            .field("has_expiry", &self.expires_at_unix_ms.is_some())
            .field("datamap_root_blake3", &"***REDACTED***")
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
            "Object is still spooled on the s3nomi gateway and must finish committing to Autonomi before a share link can be created",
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
#[allow(clippy::too_many_arguments)]
pub fn mint_share_capsule_from_header_probe(
    coords: &ShareMintCoordinates,
    unwrapped_root_file_size: u64,
    datamap_root_blake3: Option<[u8; 32]>,
    leading_wire_bytes: &[u8],
    master_key: Option<&[u8; 32]>,
    allow_raw_ciphertext: bool,
    display_filename: Option<&str>,
    ttl_secs: Option<u64>,
) -> Result<MintedShareCapsule, S3nomiError> {
    mint_share_capsule_from_header_probe_with_id_token(
        coords,
        unwrapped_root_file_size,
        datamap_root_blake3,
        leading_wire_bytes,
        master_key,
        allow_raw_ciphertext,
        display_filename,
        ttl_secs,
        None,
    )
}

/// Variant of [`mint_share_capsule_from_header_probe`] allowing a deterministic capability-slot
/// `capsule_id_token` while keeping `#<capsule_key>` fresh `OsRng` CSPRNG (`42.2`).
#[allow(clippy::too_many_arguments)]
pub fn mint_share_capsule_from_header_probe_with_id_token(
    coords: &ShareMintCoordinates,
    unwrapped_root_file_size: u64,
    datamap_root_blake3: Option<[u8; 32]>,
    leading_wire_bytes: &[u8],
    master_key: Option<&[u8; 32]>,
    allow_raw_ciphertext: bool,
    display_filename: Option<&str>,
    ttl_secs: Option<u64>,
    explicit_id_token: Option<&[u8; SHARE_ID_TOKEN_LEN]>,
) -> Result<MintedShareCapsule, S3nomiError> {
    let mut normalized_dm =
        validate_standalone_share_eligibility(coords, Some(unwrapped_root_file_size))?;
    let mut unsealed_dm =
        crate::s3_utils::unseal_datamap_uri_if_sealed(&normalized_dm, master_key)?;
    normalized_dm.zeroize();
    if ttl_secs == Some(0) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link ttl_secs must be strictly positive when specified",
        ));
    }
    let expires_at_unix_ms = match ttl_secs {
        Some(secs) => {
            let now_ms = crate::utc_time::now_unix_millis().max(0) as u64;
            let ttl_ms = secs.checked_mul(1000).ok_or_else(|| {
                S3nomiError::share_capsule_invalid("Share link ttl_secs overflow")
            })?;
            let exp_ms = now_ms.checked_add(ttl_ms).ok_or_else(|| {
                S3nomiError::share_capsule_invalid("Share link expiration timestamp overflow")
            })?;
            Some(exp_ms)
        }
        None => None,
    };
    let resolved_root_digest = match datamap_root_blake3 {
        Some(d) => d,
        None => compute_datamap_root_blake3_for_uri(&unsealed_dm, coords.file_length)?,
    };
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
    let capsule_id_token = match explicit_id_token {
        Some(tok) => Zeroizing::new(*tok),
        None => generate_share_capsule_id_token()?,
    };
    let share_id = derive_share_id_from_token(&capsule_id_token)?;
    let capsule = ShareCapsuleV1 {
        data_map: std::mem::take(&mut *unsealed_dm),
        file_length: coords.file_length,
        expires_at_unix_ms,
        datamap_root_blake3: resolved_root_digest,
        display_filename: clean_filename.clone(),
        payload_mode,
    };

    let capsule_key = generate_share_capsule_key()?;
    let fragment_token = encode_capsule_fragment_token(&capsule_key)?;
    let sealed_capsule = seal_share_capsule_v1(&capsule, &capsule_key, &share_id)?;

    Ok(MintedShareCapsule {
        share_id,
        capsule_id_token,
        sealed_capsule,
        capsule_key,
        fragment_token,
        expires_at_unix_ms,
        datamap_root_blake3: resolved_root_digest,
        is_raw_ciphertext,
        output_size_bytes,
        wire_size_bytes: coords.file_length,
        has_verified_blake3_etag,
        display_filename: clean_filename,
    })
}

#[cfg(not(target_arch = "wasm32"))]
use super::capsule::compute_datamap_root_blake3;
#[cfg(not(target_arch = "wasm32"))]
use crate::oob_read::{
    block_on_oob, parse_autonomi_datamap_uri, stream_indexed_root_subrange_async, ChunkFetcher,
    IndexedSubrangeSpec, OobRangeRetryPolicy,
};
#[cfg(not(target_arch = "wasm32"))]
use self_encryption::DataMapIndex;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;

/// Validates an `S3N\x03` object's `x-amz-meta-s3n-bind` tag in constant time before deriving
/// its `payload_key` for share-link minting (unconditional; zero `local_clock == 0` exemption).
pub fn verify_v3_share_header_bind_ct(
    master_key: &[u8; 32],
    bucket: &str,
    wire_key: &str,
    header_32b: &[u8; ENVELOPE_HEADER_LEN],
    s3n_bind: Option<&str>,
    context: &str,
) -> Result<(), S3nomiError> {
    let Some(raw_tag) = s3n_bind.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(S3nomiError::server_object_swap_detected(format!(
            "Missing required x-amz-meta-s3n-bind binding tag for '{wire_key}' in bucket '{bucket}' ({context})"
        )));
    };
    let normalized = raw_tag.to_ascii_lowercase();
    if !crate::crypto_v3::verify_object_path_bind_tag_ct(
        master_key,
        bucket,
        wire_key,
        header_32b,
        &normalized,
    ) {
        return Err(S3nomiError::server_object_swap_detected(format!(
            "Object '{wire_key}' failed x-amz-meta-s3n-bind verification in bucket '{bucket}' ({context})"
        )));
    }
    Ok(())
}

/// Return type of [`probe_share_header_oob_async`] / [`probe_share_header_oob_with_fetcher`]:
/// `(unwrapped_root_file_size, datamap_root_blake3, leading_wire_bytes)`.
#[cfg(not(target_arch = "wasm32"))]
pub type OobShareHeaderProbe = (u64, [u8; 32], Zeroizing<Vec<u8>>);

/// Native async out-of-band header probe returning
/// `(unwrapped_root_file_size, datamap_root_blake3, leading_wire_bytes)`.
///
/// 1. Validates standalone eligibility (`is_committed_datamap && is_standalone && batch_offset == 0`).
/// 2. Unwraps any hierarchical `Child` `DataMap` (`depth <= 4`) via `fetcher`, verifies
///    `root_index.file_size() == coords.file_length` (`ShareRequiresStandaloneCommit` on mismatch),
///    and computes `datamap_root_blake3` over the canonical root chunk table + `file_length`.
/// 3. Fetches only the leading `<= 32 B` (`0..min(32, file_length)`) out-of-band into a `Zeroizing`
///    buffer without deriving any `payload_key`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn probe_share_header_oob_async<'a>(
    fetcher: &'a dyn ChunkFetcher,
    coords: &'a ShareMintCoordinates,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&'a AtomicBool>,
) -> Result<OobShareHeaderProbe, S3nomiError> {
    probe_share_header_oob_with_key_async(fetcher, coords, None, policy, cancel_flag).await
}

/// Variant of [`probe_share_header_oob_async`] that unseals tenant-sealed `s3dm1:` /
/// `autonomi-sealed://s3dm1:` DataMaps strictly in client RAM using the owner's `master_key`
/// prior to unwrapping Child DataMaps and probing the leading `<= 32 B` wire header.
#[cfg(not(target_arch = "wasm32"))]
pub async fn probe_share_header_oob_with_key_async<'a>(
    fetcher: &'a dyn ChunkFetcher,
    coords: &'a ShareMintCoordinates,
    master_key: Option<&'a [u8; 32]>,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&'a AtomicBool>,
) -> Result<OobShareHeaderProbe, S3nomiError> {
    const MAX_SHARE_SERIALIZED_DATAMAP_BYTES: u64 = 16 * 1024 * 1024;
    let normalized_dm = validate_standalone_share_eligibility(coords, None)?;
    let unsealed_dm = crate::s3_utils::unseal_datamap_uri_if_sealed(&normalized_dm, master_key)?;
    let mut current_dm = parse_autonomi_datamap_uri(&unsealed_dm)?;
    drop(unsealed_dm);
    // Commit the domain-separated Child-DataMap digest uniformly across OOB and HTTPS mint paths
    // so openers can verify the commitment BEFORE fetching wrapper chunks.
    let child_digest = if current_dm.is_child() {
        Some(crate::share_links::compute_datamap_child_blake3(
            &current_dm,
            coords.file_length,
        )?)
    } else {
        None
    };
    for _depth in 0..MAX_SHARE_DATAMAP_CHILD_DEPTH {
        if let Some(level) = current_dm.child() {
            if level > MAX_SHARE_DATAMAP_CHILD_DEPTH {
                return Err(S3nomiError::share_capsule_invalid(format!(
                    "Share DataMap child depth exceeds maximum ({MAX_SHARE_DATAMAP_CHILD_DEPTH})"
                )));
            }
        }
        if !current_dm.is_child() {
            break;
        }
        let map_index = DataMapIndex::new(&current_dm).map_err(|e| {
            S3nomiError::out_of_band_coordinate_invalid(format!(
                "Invalid child DataMap index while minting share capsule: {e}"
            ))
        })?;
        let map_len = map_index.file_size();
        if map_len == 0 || map_len > MAX_SHARE_SERIALIZED_DATAMAP_BYTES {
            return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
                "Invalid serialized parent DataMap size ({map_len} bytes, limit {} MiB)",
                MAX_SHARE_SERIALIZED_DATAMAP_BYTES / (1024 * 1024)
            )));
        }
        let cap = usize::try_from(map_len).map_err(|_| {
            S3nomiError::object_too_large_for_buffer("Serialized parent DataMap exceeds usize")
        })?;
        let mut serialized = Zeroizing::new(Vec::new());
        if serialized.try_reserve_exact(cap).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {cap} bytes for parent DataMap unwrap"
            )));
        }
        stream_indexed_root_subrange_async(
            IndexedSubrangeSpec {
                index: &map_index,
                batch_offset: 0,
                file_length: map_len,
                rel_range: 0..map_len,
            },
            fetcher,
            &policy,
            cancel_flag,
            |slice| {
                serialized.extend_from_slice(slice);
                Ok(())
            },
        )
        .await?;
        if (serialized.len() as u64) != map_len {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Truncated parent DataMap unwrap: expected {map_len} bytes, got {}",
                serialized.len()
            )));
        }
        current_dm = self_encryption::DataMap::from_bytes(&serialized)
            .or_else(|_| serde_json::from_slice::<self_encryption::DataMap>(&serialized))
            .map_err(|_| {
                S3nomiError::out_of_band_coordinate_invalid(
                    "Failed to deserialize unwrapped parent DataMap",
                )
            })?;
    }
    if current_dm.is_child() {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share DataMap child depth exceeds maximum ({MAX_SHARE_DATAMAP_CHILD_DEPTH})"
        )));
    }
    let root_dm = current_dm;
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
    let root_digest = match child_digest {
        Some(d) => d,
        None => compute_datamap_root_blake3(&root_dm, coords.file_length)?,
    };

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

    Ok((root_file_size, root_digest, leading))
}

/// Synchronous wrapper executing [`probe_share_header_oob_async`] on the shared OOB Tokio runtime.
#[cfg(not(target_arch = "wasm32"))]
pub fn probe_share_header_oob_with_fetcher(
    fetcher: &dyn ChunkFetcher,
    coords: &ShareMintCoordinates,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<OobShareHeaderProbe, S3nomiError> {
    block_on_oob(probe_share_header_oob_async(
        fetcher,
        coords,
        policy,
        cancel_flag,
    ))
}

/// Synchronous wrapper executing [`probe_share_header_oob_with_key_async`] on the shared OOB Tokio runtime.
#[cfg(not(target_arch = "wasm32"))]
pub fn probe_share_header_oob_with_key_and_fetcher(
    fetcher: &dyn ChunkFetcher,
    coords: &ShareMintCoordinates,
    master_key: Option<&[u8; 32]>,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<OobShareHeaderProbe, S3nomiError> {
    block_on_oob(probe_share_header_oob_with_key_async(
        fetcher,
        coords,
        master_key,
        policy,
        cancel_flag,
    ))
}

/// Native async out-of-band share capsule minter (`35.1`, `35.2`):
/// Probes the unwrapped root `DataMap` and leading `<= 32 B` header via
/// [`probe_share_header_oob_with_key_async`], then delegates to [`mint_share_capsule_from_header_probe`].
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub async fn mint_share_capsule_oob_async<'a>(
    fetcher: &'a dyn ChunkFetcher,
    coords: &'a ShareMintCoordinates,
    master_key: Option<&'a [u8; 32]>,
    allow_raw_ciphertext: bool,
    display_filename: Option<&'a str>,
    ttl_secs: Option<u64>,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&'a AtomicBool>,
) -> Result<MintedShareCapsule, S3nomiError> {
    let (root_file_size, root_digest, leading) =
        probe_share_header_oob_with_key_async(fetcher, coords, master_key, policy, cancel_flag)
            .await?;

    mint_share_capsule_from_header_probe(
        coords,
        root_file_size,
        Some(root_digest),
        &leading,
        master_key,
        allow_raw_ciphertext,
        display_filename,
        ttl_secs,
    )
}

/// Synchronous wrapper executing [`mint_share_capsule_oob_async`] on the shared OOB Tokio runtime (`35.1`, `35.2`).
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn mint_share_capsule_oob_with_fetcher(
    fetcher: &dyn ChunkFetcher,
    coords: &ShareMintCoordinates,
    master_key: Option<&[u8; 32]>,
    allow_raw_ciphertext: bool,
    display_filename: Option<&str>,
    ttl_secs: Option<u64>,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<MintedShareCapsule, S3nomiError> {
    block_on_oob(mint_share_capsule_oob_async(
        fetcher,
        coords,
        master_key,
        allow_raw_ciphertext,
        display_filename,
        ttl_secs,
        policy,
        cancel_flag,
    ))
}
