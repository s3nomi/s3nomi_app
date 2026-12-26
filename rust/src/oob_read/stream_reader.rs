//! Streaming Out-of-Band object reader supporting strict `S3N\x03` (`8 MiB` STREAM ChaCha20-Poly1305)
//! decryption by default and explicit BLAKE3-verified Raw-Ciphertext Passthrough (`34.2`).

use super::client_pool::run_on_oob_runtime;
use super::datamap_range::{
    parse_autonomi_datamap_uri, resolve_root_datamap, stream_indexed_root_subrange_async,
    validate_container_window, ChunkFetcher, IndexedSubrangeSpec, OobRangeRetryPolicy,
};
use super::{
    ensure_leading_v3_magic, verify_raw_ciphertext_blake3_etag, OobReadMode, OobReadOutcome,
};
use crate::api::payload::S3nomiPayload;
use crate::crypto_v3::{
    ct_eq_bytes, try_grow_zeroizing_exact, EnvelopeHeaderV3, StreamDecryptorV3, V3WireLayout,
    ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_OVERHEAD_LEN, STREAM_FRAME_WIRE_LEN,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::fs_security::{
    prepare_canonical_parent_and_leaf, resolve_download_target_in_dir,
    validate_and_prepare_download_target, validate_downloads_dir_path, verify_path_no_symlinks,
    AtomicPartFile,
};
use crate::s3_client::ResolvedObjectCoordinates;
use crate::s3_utils::{is_committed_datamap, sanitize_download_filename};
use crate::transfer_engine::context::validate_single_file_download_key;
use self_encryption::DataMapIndex;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// Optional `32 B` `EnvelopeHeaderV3` verification callback invoked before decryption/commit (`38.1`).
pub type OobHeaderBindVerifier =
    Arc<dyn Fn(&[u8; ENVELOPE_HEADER_LEN]) -> Result<(), S3nomiError> + Send + Sync>;

/// Validated coordinate tuple required to read an object slice directly from Autonomi (`34.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct OobObjectCoordinates {
    pub datamap: String,
    pub batch_offset: u64,
    pub file_length: u64,
    pub etag: Option<String>,
}

impl std::fmt::Debug for OobObjectCoordinates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OobObjectCoordinates")
            .field("datamap_committed", &is_committed_datamap(&self.datamap))
            .field("datamap_len", &self.datamap.len())
            .field("batch_offset", &self.batch_offset)
            .field("file_length", &self.file_length)
            .field("etag", &self.etag)
            .finish()
    }
}

impl From<&ResolvedObjectCoordinates> for OobObjectCoordinates {
    fn from(resolved: &ResolvedObjectCoordinates) -> Self {
        let etag = (!resolved.etag.trim().is_empty()).then(|| resolved.etag.clone());
        Self {
            datamap: resolved.data_map.clone(),
            batch_offset: resolved.batch_offset,
            file_length: resolved.file_length,
            etag,
        }
    }
}

struct StrictV3StreamSink<'a, W: Write> {
    writer: &'a mut W,
    key: Zeroizing<[u8; 32]>,
    is_pre_derived_payload_key: bool,
    expected_wire_len: u64,
    header_buf: [u8; ENVELOPE_HEADER_LEN],
    header_filled: usize,
    magic_checked: bool,
    header_bind_verifier: Option<OobHeaderBindVerifier>,
    decryptor: Option<StreamDecryptorV3>,
    layout: Option<V3WireLayout>,
    frame_buf: Zeroizing<Vec<u8>>,
    wire_bytes_received: u64,
    plaintext_bytes_written: u64,
}

impl<'a, W: Write> Drop for StrictV3StreamSink<'a, W> {
    fn drop(&mut self) {
        self.header_buf.zeroize();
        self.frame_buf.zeroize();
    }
}

impl<'a, W: Write> StrictV3StreamSink<'a, W> {
    fn new(
        writer: &'a mut W,
        key: Zeroizing<[u8; 32]>,
        is_pre_derived_payload_key: bool,
        expected_wire_len: u64,
        header_bind_verifier: Option<OobHeaderBindVerifier>,
    ) -> Self {
        Self {
            writer,
            key,
            is_pre_derived_payload_key,
            expected_wire_len,
            header_buf: [0u8; ENVELOPE_HEADER_LEN],
            header_filled: 0,
            magic_checked: false,
            header_bind_verifier,
            decryptor: None,
            layout: None,
            frame_buf: Zeroizing::new(Vec::new()),
            wire_bytes_received: 0,
            plaintext_bytes_written: 0,
        }
    }

    fn expected_frame_body_len(
        layout: &V3WireLayout,
        chunk_idx: u32,
    ) -> Result<usize, S3nomiError> {
        let (start, end) = layout.chunk_wire_range(chunk_idx).map_err(|e| {
            S3nomiError::aead_decryption_failed(format!(
                "Invalid v3 frame wire range: {}",
                e.message
            ))
        })?;
        let raw_len = if chunk_idx == 0 {
            end.checked_sub(ENVELOPE_HEADER_LEN as u64).ok_or_else(|| {
                S3nomiError::aead_decryption_failed("Corrupt Chunk 0 wire range in v3 layout")
            })?
        } else {
            end.checked_sub(start).ok_or_else(|| {
                S3nomiError::aead_decryption_failed("Corrupt frame wire range in v3 layout")
            })?
        };
        usize::try_from(raw_len)
            .map_err(|_| S3nomiError::object_too_large_for_buffer("v3 STREAM frame exceeds usize"))
    }

    fn init_decryptor_from_header(&mut self) -> Result<(), S3nomiError> {
        ensure_leading_v3_magic(&self.header_buf)?;
        self.magic_checked = true;

        let header = EnvelopeHeaderV3::decode(&self.header_buf).map_err(|e| {
            S3nomiError::aead_decryption_failed(format!(
                "Invalid S3N\\x03 v3 envelope header: {}",
                e.message
            ))
        })?;
        if let Some(ref verifier) = self.header_bind_verifier {
            verifier(&self.header_buf)?;
        }
        let layout = V3WireLayout::compute(header, self.expected_wire_len).map_err(|e| {
            S3nomiError::aead_decryption_failed(format!(
                "Invalid S3N\\x03 v3 wire layout for {}-byte object: {}",
                self.expected_wire_len, e.message
            ))
        })?;

        let mut key_copy = [0u8; 32];
        key_copy.copy_from_slice(&*self.key);
        let dec_res = if self.is_pre_derived_payload_key {
            StreamDecryptorV3::from_header_and_payload_key(key_copy, &self.header_buf)
        } else {
            StreamDecryptorV3::from_header_bytes(key_copy, &self.header_buf)
        };
        key_copy.zeroize();
        let decryptor = dec_res.map_err(|e| {
            if e.code == S3nomiErrorCode::Internal {
                S3nomiError::aead_decryption_failed(e.message)
            } else {
                e
            }
        })?;

        let frame_cap = decryptor.chunk_wire_len();
        let mut buf = Zeroizing::new(Vec::new());
        if buf.try_reserve_exact(frame_cap).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {frame_cap} bytes for Out-of-Band v3 STREAM frame"
            )));
        }

        self.frame_buf = buf;
        self.layout = Some(layout);
        self.decryptor = Some(decryptor);
        Ok(())
    }

    fn push_slice(&mut self, mut slice: &[u8]) -> Result<(), S3nomiError> {
        while !slice.is_empty() {
            if self.header_filled < ENVELOPE_HEADER_LEN {
                let need = ENVELOPE_HEADER_LEN - self.header_filled;
                let take = need.min(slice.len());
                self.header_buf[self.header_filled..self.header_filled + take]
                    .copy_from_slice(&slice[..take]);
                self.header_filled += take;
                self.wire_bytes_received = self.wire_bytes_received.saturating_add(take as u64);
                slice = &slice[take..];

                if !self.magic_checked && self.header_filled >= ENVELOPE_MAGIC_V3.len() {
                    ensure_leading_v3_magic(&self.header_buf[..ENVELOPE_MAGIC_V3.len()])?;
                    self.magic_checked = true;
                    if self.expected_wire_len < ENVELOPE_OVERHEAD_LEN as u64 {
                        return Err(S3nomiError::aead_decryption_failed(format!(
                            "Truncated S3N\\x03 v3 object: wire size {} < {} minimum envelope bytes",
                            self.expected_wire_len, ENVELOPE_OVERHEAD_LEN
                        )));
                    }
                }

                if self.header_filled == ENVELOPE_HEADER_LEN {
                    self.init_decryptor_from_header()?;
                }
                continue;
            }

            let layout = self.layout.ok_or_else(|| {
                S3nomiError::internal("StrictV3StreamSink missing initialized V3WireLayout")
            })?;
            let chunk_idx = self
                .decryptor
                .as_ref()
                .ok_or_else(|| {
                    S3nomiError::internal(
                        "StrictV3StreamSink missing initialized StreamDecryptorV3",
                    )
                })?
                .next_chunk_index();
            if chunk_idx >= layout.total_chunks {
                return Err(S3nomiError::aead_decryption_failed(
                    "Trailing bytes encountered after authenticated final v3 STREAM frame",
                ));
            }

            let target_frame_len = Self::expected_frame_body_len(&layout, chunk_idx)?;
            let need = target_frame_len.saturating_sub(self.frame_buf.len());
            let take = need.min(slice.len());
            self.frame_buf.extend_from_slice(&slice[..take]);
            self.wire_bytes_received = self.wire_bytes_received.saturating_add(take as u64);
            slice = &slice[take..];

            if self.frame_buf.len() == target_frame_len {
                let is_final = chunk_idx + 1 == layout.total_chunks;
                let dec = self.decryptor.as_mut().ok_or_else(|| {
                    S3nomiError::internal("StrictV3StreamSink missing StreamDecryptorV3")
                })?;
                if let Err(e) = dec.decrypt_chunk_in_place(&mut self.frame_buf, is_final) {
                    self.frame_buf.zeroize();
                    self.frame_buf.clear();
                    return Err(e);
                }
                if !self.frame_buf.is_empty() {
                    if let Err(io_err) = self.writer.write_all(&self.frame_buf) {
                        self.frame_buf.zeroize();
                        self.frame_buf.clear();
                        return Err(S3nomiError::internal(format!(
                            "Failed writing decrypted Out-of-Band chunk: {io_err}"
                        )));
                    }
                    self.plaintext_bytes_written = self
                        .plaintext_bytes_written
                        .saturating_add(self.frame_buf.len() as u64);
                }
                self.frame_buf.zeroize();
                self.frame_buf.clear();
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<OobReadOutcome, S3nomiError> {
        if self.wire_bytes_received != self.expected_wire_len {
            return Err(S3nomiError::stream_interrupted(format!(
                "Truncated Out-of-Band v3 stream: read {} of {} expected wire bytes",
                self.wire_bytes_received, self.expected_wire_len
            )));
        }
        if self.header_filled < ENVELOPE_HEADER_LEN {
            if self.header_filled < ENVELOPE_MAGIC_V3.len()
                || self.header_buf[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3
            {
                return Err(S3nomiError::non_v3_bespoke_ciphertext(
                    "Object lacks S3N\\x03 v3 vault envelope header (external bespoke pre-encryption); use Download Raw Ciphertext to save the raw encrypted file",
                ));
            }
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Truncated S3N\\x03 v3 object: wire size {} < {} minimum envelope bytes",
                self.expected_wire_len, ENVELOPE_OVERHEAD_LEN
            )));
        }
        if !self.frame_buf.is_empty() {
            self.frame_buf.zeroize();
            self.frame_buf.clear();
            return Err(S3nomiError::aead_decryption_failed(
                "Truncated Out-of-Band v3 stream: incomplete trailing Poly1305 frame",
            ));
        }
        let dec = self.decryptor.take().ok_or_else(|| {
            S3nomiError::aead_decryption_failed("Missing authenticated S3N\\x03 v3 stream state")
        })?;
        dec.finish()?;
        Ok(OobReadOutcome {
            wire_bytes_read: self.wire_bytes_received,
            output_bytes_written: self.plaintext_bytes_written,
            verified_blake3_etag: false,
            committed_path: None,
        })
    }
}

/// Asynchronously streams `[batch_offset .. batch_offset + file_length)` from Autonomi through
/// either strict `S3N\x03` AEAD frame decryption (`StrictV3` or `StrictV3PayloadKey`) or
/// BLAKE3-verified Raw-Ciphertext Passthrough into `writer` (`34.2`, `35.3`).
pub async fn stream_oob_object_to_writer_async<W: Write>(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    writer: &mut W,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_verified_to_writer_async(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        None,
        writer,
    )
    .await
}

/// Same as [`stream_oob_object_to_writer_async`], additionally verifying `datamap_root_blake3`
/// over the unwrapped root `DataMap` (supporting both root and depth-bounded child `DataMap`s)
/// and `root_index.file_size() == coords.file_length` (`batch_offset == 0`) when
/// `expected_datamap_root_blake3` is `Some` (`35.3`).
pub async fn stream_oob_object_verified_to_writer_async<W: Write>(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    expected_datamap_root_blake3: Option<[u8; 32]>,
    writer: &mut W,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_verified_with_header_check_async(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        expected_datamap_root_blake3,
        None,
        None,
        writer,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn stream_oob_object_verified_with_header_check_async<W: Write>(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    expected_datamap_root_blake3: Option<[u8; 32]>,
    header_bind_verifier: Option<OobHeaderBindVerifier>,
    unseal_master_key: Option<&[u8; 32]>,
    writer: &mut W,
) -> Result<OobReadOutcome, S3nomiError> {
    if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
        return Err(S3nomiError::cancelled());
    }

    let master_key_opt = match &mode {
        OobReadMode::StrictV3 { master_key } => Some(&**master_key),
        _ => unseal_master_key,
    };
    let unsealed_uri =
        crate::s3_utils::unseal_datamap_uri_if_sealed(&coords.datamap, master_key_opt)?;
    let initial_dm = parse_autonomi_datamap_uri(&unsealed_uri)?;
    drop(unsealed_uri);
    let child_digest_verified = match expected_datamap_root_blake3 {
        Some(expected_digest) if initial_dm.is_child() => {
            if coords.batch_offset != 0 {
                return Err(S3nomiError::share_capsule_invalid(
                    "Standalone share capsule must use batch_offset == 0",
                ));
            }
            let child_actual =
                crate::share_links::compute_datamap_child_blake3(&initial_dm, coords.file_length)?;
            if !ct_eq_bytes(&child_actual, &expected_digest) {
                // Fail closed BEFORE fetching any wrapper chunks from the network.
                return Err(S3nomiError::share_capsule_invalid(
                    "Share capsule Child-DataMap digest mismatch",
                ));
            }
            true
        }
        _ => false,
    };
    let root = resolve_root_datamap(initial_dm, fetcher, policy, cancel_flag).await?;
    if let Some(expected_digest) = expected_datamap_root_blake3 {
        if coords.batch_offset != 0 {
            return Err(S3nomiError::share_capsule_invalid(
                "Standalone share capsule must use batch_offset == 0",
            ));
        }
        if !child_digest_verified {
            let actual_digest =
                crate::share_links::compute_datamap_root_blake3(&root, coords.file_length)?;
            if !ct_eq_bytes(&actual_digest, &expected_digest) {
                return Err(S3nomiError::share_capsule_invalid(
                    "Share capsule datamap_root_blake3 mismatch against unwrapped root DataMap",
                ));
            }
        }
    }
    let index = DataMapIndex::new(&root).map_err(|e| {
        S3nomiError::out_of_band_coordinate_invalid(format!("Invalid root DataMap index: {e}"))
    })?;
    if expected_datamap_root_blake3.is_some() && index.file_size() != coords.file_length {
        return Err(S3nomiError::share_requires_standalone_commit(format!(
            "Autonomi DataMap container size ({} bytes) does not equal object file_length ({} bytes); standalone 1-object DataMap required",
            index.file_size(),
            coords.file_length
        )));
    }
    let _ = validate_container_window(&index, coords.batch_offset, coords.file_length)?;

    match mode {
        OobReadMode::StrictV3 { master_key } => {
            if coords.file_length == 0 {
                return Err(S3nomiError::aead_decryption_failed(
                    "Empty 0-byte wire payload lacks 48-byte S3N\\x03 authenticated vault envelope",
                ));
            }

            let mut sink = StrictV3StreamSink::new(
                writer,
                master_key,
                false,
                coords.file_length,
                header_bind_verifier,
            );
            stream_indexed_root_subrange_async(
                IndexedSubrangeSpec {
                    index: &index,
                    batch_offset: coords.batch_offset,
                    file_length: coords.file_length,
                    rel_range: 0..coords.file_length,
                },
                fetcher,
                policy,
                cancel_flag,
                |slice| sink.push_slice(slice),
            )
            .await?;
            sink.finish()
        }
        OobReadMode::StrictV3PayloadKey { payload_key } => {
            if coords.file_length == 0 {
                return Err(S3nomiError::aead_decryption_failed(
                    "Empty 0-byte wire payload lacks 48-byte S3N\\x03 authenticated vault envelope",
                ));
            }

            let mut sink =
                StrictV3StreamSink::new(writer, payload_key, true, coords.file_length, None);
            stream_indexed_root_subrange_async(
                IndexedSubrangeSpec {
                    index: &index,
                    batch_offset: coords.batch_offset,
                    file_length: coords.file_length,
                    rel_range: 0..coords.file_length,
                },
                fetcher,
                policy,
                cancel_flag,
                |slice| sink.push_slice(slice),
            )
            .await?;
            sink.finish()
        }
        OobReadMode::RawCiphertextPassthrough { expected_etag } => {
            let mut hasher = blake3::Hasher::new();
            let mut wire_written: u64 = 0;
            let effective_etag = expected_etag
                .as_deref()
                .filter(|s| !crate::s3_utils::normalize_etag(s).is_empty())
                .or_else(|| {
                    coords
                        .etag
                        .as_deref()
                        .filter(|s| !crate::s3_utils::normalize_etag(s).is_empty())
                });

            if coords.file_length > 0 {
                let stream_res = stream_indexed_root_subrange_async(
                    IndexedSubrangeSpec {
                        index: &index,
                        batch_offset: coords.batch_offset,
                        file_length: coords.file_length,
                        rel_range: 0..coords.file_length,
                    },
                    fetcher,
                    policy,
                    cancel_flag,
                    |slice| {
                        hasher.update(slice);
                        writer.write_all(slice).map_err(|e| {
                            S3nomiError::internal(format!(
                                "Failed writing raw Out-of-Band ciphertext slice: {e}"
                            ))
                        })?;
                        wire_written = wire_written.saturating_add(slice.len() as u64);
                        Ok(())
                    },
                )
                .await;

                if let Err(err) = stream_res {
                    hasher.zeroize();
                    return Err(err);
                }
            }
            if wire_written != coords.file_length {
                hasher.zeroize();
                return Err(S3nomiError::stream_interrupted(format!(
                    "Truncated raw Out-of-Band download: wrote {wire_written} of {} expected bytes",
                    coords.file_length
                )));
            }

            let digest = hasher.finalize();
            let mut actual_blake3 = *digest.as_bytes();
            hasher.zeroize();
            let verified_res = verify_raw_ciphertext_blake3_etag(effective_etag, &actual_blake3);
            actual_blake3.zeroize();
            let verified_blake3_etag = verified_res?;

            Ok(OobReadOutcome {
                wire_bytes_read: wire_written,
                output_bytes_written: wire_written,
                verified_blake3_etag,
                committed_path: None,
            })
        }
    }
}

/// Synchronous wrapper executing [`stream_oob_object_to_writer_async`] on the bounded OOB Tokio
/// runtime (`34.2`). Safe across plain OS threads as well as nested `CurrentThread` / `MultiThread`
/// / `Handle::enter()` Tokio contexts.
pub fn stream_oob_object_to_writer<W: Write + Send>(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    writer: &mut W,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_with_header_verify_to_writer(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        None,
        None,
        writer,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stream_oob_object_with_header_verify_to_writer<W: Write + Send>(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    header_bind_verifier: Option<OobHeaderBindVerifier>,
    unseal_master_key: Option<&[u8; 32]>,
    writer: &mut W,
) -> Result<OobReadOutcome, S3nomiError> {
    run_on_oob_runtime(stream_oob_object_verified_with_header_check_async(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        None,
        header_bind_verifier,
        unseal_master_key,
        writer,
    ))
}

/// Validates the destination path upfront via [`validate_and_prepare_download_target`] (rejecting
/// `!overwrite` existing files, directories, `..`, and symlinks **before** fetching P2P chunks),
/// streams the Out-of-Band Autonomi object into an `O_NOFOLLOW` `0600` sibling [`AtomicPartFile`],
/// and verifies full `S3N\x03` AEAD stream finality (`StrictV3` / `StrictV3PayloadKey`) or
/// single-part 64-hex BLAKE3 `ETag` (`RawCiphertextPassthrough`) **before** `sync_all()` + atomic
/// target commit (`34.2`, `35.3`).
fn verify_expected_output_size(
    expected_output_size: Option<u64>,
    outcome: &OobReadOutcome,
) -> Result<(), S3nomiError> {
    if let Some(expected_out) = expected_output_size {
        if outcome.output_bytes_written != expected_out {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Decrypted share payload length ({} bytes) does not match expected size ({expected_out} bytes)",
                outcome.output_bytes_written
            )));
        }
    }
    Ok(())
}

pub fn stream_oob_object_to_atomic_path(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    original_file_path: &Path,
    overwrite: bool,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_with_header_verify_to_atomic_path(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        None,
        None,
        original_file_path,
        overwrite,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stream_oob_object_with_header_verify_to_atomic_path(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    header_bind_verifier: Option<OobHeaderBindVerifier>,
    unseal_master_key: Option<&[u8; 32]>,
    original_file_path: &Path,
    overwrite: bool,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_verified_with_header_check_to_atomic_path(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        None,
        None,
        header_bind_verifier,
        unseal_master_key,
        original_file_path,
        overwrite,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stream_oob_object_verified_to_atomic_path(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    expected_datamap_root_blake3: Option<[u8; 32]>,
    expected_output_size: Option<u64>,
    original_file_path: &Path,
    overwrite: bool,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_verified_with_header_check_to_atomic_path(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        expected_datamap_root_blake3,
        expected_output_size,
        None,
        None,
        original_file_path,
        overwrite,
    )
}

#[allow(clippy::too_many_arguments)]
fn stream_oob_object_verified_with_header_check_to_atomic_path(
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    expected_datamap_root_blake3: Option<[u8; 32]>,
    expected_output_size: Option<u64>,
    header_bind_verifier: Option<OobHeaderBindVerifier>,
    unseal_master_key: Option<&[u8; 32]>,
    original_file_path: &Path,
    overwrite: bool,
) -> Result<OobReadOutcome, S3nomiError> {
    let target_str = original_file_path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Target download path must be valid UTF-8")
    })?;
    let resolved_target = validate_and_prepare_download_target(target_str, overwrite)?;
    let parent_dir = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut part_file = AtomicPartFile::create_sibling(parent_dir, original_file_path)?;
    let mut outcome = run_on_oob_runtime(stream_oob_object_verified_with_header_check_async(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        expected_datamap_root_blake3,
        header_bind_verifier,
        unseal_master_key,
        part_file.file_mut()?,
    ))?;
    // Verify sealed capsule plaintext_size BEFORE committing AtomicPartFile so a
    // mismatched stream drops uncommitted and unlinks `.s3nomi.part`.
    verify_expected_output_size(expected_output_size, &outcome)?;
    part_file.commit_to_target(&resolved_target, original_file_path, overwrite)?;
    outcome.committed_path = Some(resolved_target.to_string_lossy().to_string());
    Ok(outcome)
}

/// Validates `clean_key` via [`validate_single_file_download_key`] (rejecting empty keys,
/// reserved vault sentinels such as `.s3nomi-vault-canary.v3` and `.s3nomi-vault-epoch.v3`,
/// and trailing-`'/'` folder markers) and `dl_dir` via
/// [`validate_downloads_dir_path`], streams the Out-of-Band Autonomi object into a `0600` sibling
/// [`AtomicPartFile`] inside `dl_dir`, and atomically links it into the first non-colliding
/// `stem (n).ext` filename slot (`34.2`).
pub fn stream_oob_object_to_downloads_dir(
    clean_key: &str,
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    dl_dir: &str,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_verified_with_header_check_to_downloads_dir(
        clean_key,
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        None,
        None,
        None,
        None,
        dl_dir,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stream_oob_object_with_header_verify_to_downloads_dir(
    clean_key: &str,
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    header_bind_verifier: Option<OobHeaderBindVerifier>,
    unseal_master_key: Option<&[u8; 32]>,
    dl_dir: &str,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_verified_with_header_check_to_downloads_dir(
        clean_key,
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        None,
        None,
        header_bind_verifier,
        unseal_master_key,
        dl_dir,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stream_oob_object_verified_to_downloads_dir(
    clean_key: &str,
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    expected_datamap_root_blake3: Option<[u8; 32]>,
    expected_output_size: Option<u64>,
    dl_dir: &str,
) -> Result<OobReadOutcome, S3nomiError> {
    stream_oob_object_verified_with_header_check_to_downloads_dir(
        clean_key,
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        expected_datamap_root_blake3,
        expected_output_size,
        None,
        None,
        dl_dir,
    )
}

#[allow(clippy::too_many_arguments)]
fn stream_oob_object_verified_with_header_check_to_downloads_dir(
    clean_key: &str,
    coords: &OobObjectCoordinates,
    mode: OobReadMode,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    expected_datamap_root_blake3: Option<[u8; 32]>,
    expected_output_size: Option<u64>,
    header_bind_verifier: Option<OobHeaderBindVerifier>,
    unseal_master_key: Option<&[u8; 32]>,
    dl_dir: &str,
) -> Result<OobReadOutcome, S3nomiError> {
    let validated_key = validate_single_file_download_key(clean_key)?;
    let validated_dl_dir = validate_downloads_dir_path(dl_dir)?;
    let probe_candidate = resolve_download_target_in_dir(&validated_dl_dir, &validated_key)?;
    let sanitized = probe_candidate
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| sanitize_download_filename(&validated_key));
    let dir = Path::new(&validated_dl_dir);
    let base = Path::new(&sanitized);
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&sanitized);
    let ext = base.extension().and_then(|e| e.to_str());

    verify_path_no_symlinks(&probe_candidate, true)?;
    let canonical_probe = prepare_canonical_parent_and_leaf(&probe_candidate, true)?;
    let canonical_dir = canonical_probe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(dir);

    let mut part_file = AtomicPartFile::create_sibling(canonical_dir, &probe_candidate)?;
    let mut outcome = run_on_oob_runtime(stream_oob_object_verified_with_header_check_async(
        coords,
        mode,
        fetcher,
        policy,
        cancel_flag,
        expected_datamap_root_blake3,
        header_bind_verifier,
        unseal_master_key,
        part_file.file_mut()?,
    ))?;
    // Verify sealed capsule plaintext_size BEFORE sync/commit so mismatch leaves zero files.
    verify_expected_output_size(expected_output_size, &outcome)?;
    part_file.sync_and_close()?;

    let mut n = 0u32;
    loop {
        let candidate_name = if n == 0 {
            sanitized.clone()
        } else {
            match ext {
                Some(e) => format!("{stem} ({n}).{e}"),
                None => format!("{stem} ({n})"),
            }
        };
        let resolved_candidate = canonical_dir.join(&candidate_name);
        if resolved_candidate.exists() || resolved_candidate.symlink_metadata().is_ok() {
            n = n.saturating_add(1);
            continue;
        }
        match part_file.try_commit_non_overwriting(&resolved_candidate) {
            Ok(()) => {
                outcome.committed_path = Some(resolved_candidate.to_string_lossy().to_string());
                return Ok(outcome);
            }
            Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
                n = n.saturating_add(1);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Fetches and decrypts **only** Chunk 0 (`<= 8 MiB + 48 B` default, up to `16 MiB + 48 B` when
/// `chunk_shift == 24`) of a committed `S3N\x03` object directly from Autonomi into an in-memory
/// [`S3nomiPayload`] for first-chunk preview (`34.2`).
pub fn read_oob_first_v3_chunk_preview(
    coords: &OobObjectCoordinates,
    master_key: &[u8; 32],
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<S3nomiPayload, S3nomiError> {
    read_oob_first_v3_chunk_preview_with_header_verify(
        coords,
        master_key,
        fetcher,
        policy,
        cancel_flag,
        None,
    )
}

pub fn read_oob_first_v3_chunk_preview_with_header_verify(
    coords: &OobObjectCoordinates,
    master_key: &[u8; 32],
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    header_bind_verifier: Option<OobHeaderBindVerifier>,
) -> Result<S3nomiPayload, S3nomiError> {
    let raw_chunk0 = run_on_oob_runtime(async {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(S3nomiError::cancelled());
        }
        let unsealed_uri =
            crate::s3_utils::unseal_datamap_uri_if_sealed(&coords.datamap, Some(master_key))?;
        let initial_dm = parse_autonomi_datamap_uri(&unsealed_uri)?;
        drop(unsealed_uri);
        let root = resolve_root_datamap(initial_dm, fetcher, policy, cancel_flag).await?;
        let index = DataMapIndex::new(&root).map_err(|e| {
            S3nomiError::out_of_band_coordinate_invalid(format!("Invalid root DataMap index: {e}"))
        })?;
        let _ = validate_container_window(&index, coords.batch_offset, coords.file_length)?;
        if coords.file_length == 0 {
            return Err(S3nomiError::aead_decryption_failed(
                "Empty 0-byte wire payload lacks 48-byte S3N\\x03 authenticated vault envelope",
            ));
        }

        let initial_end = coords
            .file_length
            .min((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64);
        let initial_cap = usize::try_from(initial_end).map_err(|_| {
            S3nomiError::object_too_large_for_buffer("Chunk 0 preview window exceeds usize")
        })?;
        let mut buf = Zeroizing::new(Vec::new());
        if initial_cap > 0 && buf.try_reserve_exact(initial_cap).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {initial_cap} bytes for Out-of-Band Chunk 0 preview"
            )));
        }
        stream_indexed_root_subrange_async(
            IndexedSubrangeSpec {
                index: &index,
                batch_offset: coords.batch_offset,
                file_length: coords.file_length,
                rel_range: 0..initial_end,
            },
            fetcher,
            policy,
            cancel_flag,
            |slice| {
                buf.extend_from_slice(slice);
                Ok(())
            },
        )
        .await?;

        ensure_leading_v3_magic(&buf)?;
        if buf.len() < ENVELOPE_OVERHEAD_LEN {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Truncated S3N\\x03 v3 object: wire size {} < {} minimum envelope bytes",
                coords.file_length, ENVELOPE_OVERHEAD_LEN
            )));
        }

        let header = EnvelopeHeaderV3::decode(&buf[..ENVELOPE_HEADER_LEN]).map_err(|e| {
            S3nomiError::aead_decryption_failed(format!(
                "Invalid S3N\\x03 v3 envelope header: {}",
                e.message
            ))
        })?;
        if let Some(ref verifier) = header_bind_verifier {
            let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
            hdr32.copy_from_slice(&buf[..ENVELOPE_HEADER_LEN]);
            verifier(&hdr32)?;
        }
        let layout = V3WireLayout::compute(header, coords.file_length).map_err(|e| {
            S3nomiError::aead_decryption_failed(format!(
                "Invalid S3N\\x03 v3 wire layout for {}-byte object: {}",
                coords.file_length, e.message
            ))
        })?;
        let (_, expected_end0) = layout.chunk_wire_range(0).map_err(|e| {
            S3nomiError::aead_decryption_failed(format!(
                "Invalid Chunk 0 wire range in v3 layout: {}",
                e.message
            ))
        })?;

        // Support `chunk_shift == 24` (`16 MiB` frames): fetch exact Chunk 0 remainder via
        // zeroizing relocation (`try_grow_zeroizing_exact`) without re-resolving `root`.
        if (buf.len() as u64) < expected_end0 {
            let full_cap = usize::try_from(expected_end0).map_err(|_| {
                S3nomiError::object_too_large_for_buffer("Chunk 0 wire length exceeds usize")
            })?;
            try_grow_zeroizing_exact(&mut buf, full_cap, "Out-of-Band v3 Chunk 0 preview")?;
            let rem_start = buf.len() as u64;
            stream_indexed_root_subrange_async(
                IndexedSubrangeSpec {
                    index: &index,
                    batch_offset: coords.batch_offset,
                    file_length: coords.file_length,
                    rel_range: rem_start..expected_end0,
                },
                fetcher,
                policy,
                cancel_flag,
                |slice| {
                    buf.extend_from_slice(slice);
                    Ok(())
                },
            )
            .await?;
        } else if (buf.len() as u64) > expected_end0 {
            let end_idx = expected_end0 as usize;
            buf[end_idx..].zeroize();
            buf.truncate(end_idx);
        }

        Ok(buf)
    })?;

    let mut key_copy = [0u8; 32];
    key_copy.copy_from_slice(master_key);
    let res = S3nomiPayload::decrypt_first_chunk_preview(&raw_chunk0, coords.file_length, key_copy)
        .map_err(|e| {
            if e.code == S3nomiErrorCode::Internal {
                S3nomiError::aead_decryption_failed(e.message)
            } else {
                e
            }
        });
    key_copy.zeroize();
    res
}
