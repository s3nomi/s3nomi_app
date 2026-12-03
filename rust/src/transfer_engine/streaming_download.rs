use super::context::{
    diagnose_object_decryption_error, prepare_download_target, PreparedDownloadTarget,
};
use crate::api::client::session::S3nomiSession;
use crate::crypto_v3::{
    EnvelopeHeaderV3, StreamDecryptorV3, V3WireLayout, ENVELOPE_HEADER_LEN, STREAM_FRAME_WIRE_LEN,
};
use crate::errors::S3nomiError;
use crate::s3_client::S3HttpClient;
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

struct StreamingDownloadInner {
    http_client: S3HttpClient,
    target_bucket: String,
    clean_key: String,
    etag: String,
    layout: V3WireLayout,
    decryptor: StreamDecryptorV3,
    buffered_first_chunk: Option<Zeroizing<Vec<u8>>>,
    yielded_chunks: u32,
    hasher: blake3::Hasher,
}

impl Drop for StreamingDownloadInner {
    fn drop(&mut self) {
        self.hasher.zeroize();
    }
}

/// Core stateful chunked HTTP `Range` (`If-Match`) streaming AEAD download engine (`30.12`).
pub struct StreamingDownloadCore {
    inner: Mutex<StreamingDownloadInner>,
    total_plaintext_bytes: u64,
    total_chunks: u32,
}

impl StreamingDownloadCore {
    pub fn begin(
        target: PreparedDownloadTarget,
        effective_tenant: &str,
        mut derived_key: [u8; 32],
    ) -> Result<Self, S3nomiError> {
        let key_guard = Zeroizing::new(derived_key);
        derived_key.zeroize();

        let trimmed_key = target.clean_key.as_str();
        let chunk0_max_end = ((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64) - 1;
        let first_range = target.http_client.get_object_range(
            &target.target_bucket,
            trimmed_key,
            0,
            chunk0_max_end,
            None,
        )?;
        if first_range.bytes.len() < ENVELOPE_HEADER_LEN {
            return Err(S3nomiError::internal(format!(
                "Failed to decrypt '{trimmed_key}': Payload too short for ChaCha20-Poly1305 v3 envelope"
            )));
        }

        let header = EnvelopeHeaderV3::decode(&first_range.bytes[..ENVELOPE_HEADER_LEN])
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{trimmed_key}'")))?;
        let layout = V3WireLayout::compute(header, first_range.total_object_size)
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{trimmed_key}'")))?;
        let (_, expected_end0) = layout.chunk_wire_range(0)?;

        // If header configured a larger `chunk_shift` (e.g. 24 = 16 MiB) than our initial 8 MiB probe,
        // fetch the exact remainder of chunk 0 using `If-Match`.
        let mut raw_chunk0 = Zeroizing::new(first_range.bytes);
        if (raw_chunk0.len() as u64) < expected_end0 {
            let extra = target.http_client.get_object_range(
                &target.target_bucket,
                trimmed_key,
                raw_chunk0.len() as u64,
                expected_end0 - 1,
                if first_range.etag.is_empty() {
                    None
                } else {
                    Some(first_range.etag.as_str())
                },
            )?;
            // Zeroizing relocation growth (`32.13`): `raw_chunk0` is a live `Zeroizing<Vec<u8>>`
            // — a direct `try_reserve` that MOVES the block frees the old buffer unzeroized, and
            // an infallible `extend_from_slice` realloc of a chunk up to 16 MiB on the shared
            // `wasm32` heap is a `panic = "abort"` trap. Relocate into a fresh exact-capacity
            // vector (zeroizing the old allocation) and surface `ObjectTooLargeForBuffer` instead.
            let new_len = raw_chunk0
                .len()
                .checked_add(extra.bytes.len())
                .ok_or_else(|| {
                    S3nomiError::object_too_large_for_buffer(format!(
                        "Chunk 0 of '{trimmed_key}' length overflows addressable memory"
                    ))
                })?;
            crate::crypto_v3::try_grow_zeroizing_exact(
                &mut raw_chunk0,
                new_len,
                &format!("chunk 0 of '{trimmed_key}'"),
            )
            .map_err(|_| {
                S3nomiError::object_too_large_for_buffer(format!(
                    "Unable to reserve {} bytes to complete chunk 0 of '{trimmed_key}'",
                    extra.bytes.len()
                ))
            })?;
            raw_chunk0.extend_from_slice(&extra.bytes);
        } else if (raw_chunk0.len() as u64) > expected_end0 {
            raw_chunk0.truncate(expected_end0 as usize);
        }
        if (raw_chunk0.len() as u64) != expected_end0 {
            return Err(S3nomiError::stream_interrupted(format!(
                "Failed to decrypt '{trimmed_key}': truncated chunk 0 ({} of {expected_end0} bytes)",
                raw_chunk0.len()
            )));
        }

        let mut decryptor =
            StreamDecryptorV3::from_header_bytes(*key_guard, &raw_chunk0[..ENVELOPE_HEADER_LEN])
                .map_err(|e| e.with_prefix(format!("Failed to decrypt '{trimmed_key}'")))?;
        let is_final = layout.total_chunks == 1;
        // In-place frame 0 compaction (`32.1`): the previous implementation copied
        // `raw_chunk0[32..]` into a second `frame0` buffer while `raw_chunk0` stayed live
        // (2x simultaneous peak, up to ~32 MiB for a 16 MiB chunk). Instead, shift the
        // `[ciphertext || tag]` frame leftward over the 32-byte header in-place, zeroize the
        // stale ciphertext/tag tail BEFORE truncating (so no un-zeroized remnants survive in
        // `len..capacity` spare capacity), and decrypt in place — `1x` peak.
        let frame0_len = raw_chunk0.len() - ENVELOPE_HEADER_LEN;
        raw_chunk0.copy_within(ENVELOPE_HEADER_LEN.., 0);
        Zeroize::zeroize(&mut raw_chunk0[frame0_len..]);
        raw_chunk0.truncate(frame0_len);
        let mut frame0: Zeroizing<Vec<u8>> = raw_chunk0;
        if let Err(e) = decryptor.decrypt_chunk_in_place(&mut frame0, is_final) {
            return Err(diagnose_object_decryption_error(
                &target.http_client,
                &target.target_bucket,
                trimmed_key,
                effective_tenant,
                *key_guard,
                e,
                false,
            ));
        }

        Ok(Self {
            total_plaintext_bytes: layout.total_plaintext_len,
            total_chunks: layout.total_chunks,
            inner: Mutex::new(StreamingDownloadInner {
                http_client: target.http_client,
                target_bucket: target.target_bucket,
                clean_key: target.clean_key,
                etag: first_range.etag,
                layout,
                decryptor,
                buffered_first_chunk: Some(frame0),
                yielded_chunks: 0,
                hasher: blake3::Hasher::new(),
            }),
        })
    }

    pub fn total_plaintext_bytes(&self) -> u64 {
        self.total_plaintext_bytes
    }

    pub fn total_chunks(&self) -> u32 {
        self.total_chunks
    }

    pub fn blake3_hex(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.hasher.finalize().to_hex().to_string()
    }

    pub fn read_next_chunk(&self) -> Result<Option<Vec<u8>>, S3nomiError> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.http_client.is_cancelled() {
            return Err(S3nomiError::cancelled());
        }
        if guard.yielded_chunks >= guard.layout.total_chunks {
            if !guard.decryptor.is_finished() {
                return Err(S3nomiError::aead_decryption_failed(
                    "Decryption failure: stream ended without authenticated final frame",
                ));
            }
            return Ok(None);
        }

        if guard.yielded_chunks == 0 {
            if let Some(mut first) = guard.buffered_first_chunk.take() {
                guard.hasher.update(&first);
                guard.yielded_chunks = 1;
                return Ok(Some(std::mem::take(&mut *first)));
            }
        }

        let idx = guard.yielded_chunks;
        let (start, end_excl) = guard.layout.chunk_wire_range(idx)?;
        let if_match = if guard.etag.is_empty() {
            None
        } else {
            Some(guard.etag.as_str())
        };
        let range_res = guard.http_client.get_object_range(
            &guard.target_bucket,
            &guard.clean_key,
            start,
            end_excl - 1,
            if_match,
        )?;
        let expected_len = (end_excl - start) as usize;
        if range_res.bytes.len() != expected_len {
            return Err(S3nomiError::stream_interrupted(format!(
                "Failed to decrypt '{}': incomplete Range frame {} ({} of {expected_len} bytes)",
                guard.clean_key,
                idx,
                range_res.bytes.len()
            )));
        }

        let is_final = idx + 1 == guard.layout.total_chunks;
        let mut frame = Zeroizing::new(range_res.bytes);
        let clean_key_copy = guard.clean_key.clone();
        guard
            .decryptor
            .decrypt_chunk_in_place(&mut frame, is_final)
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{clean_key_copy}'")))?;
        guard.hasher.update(&frame);
        guard.yielded_chunks = idx + 1;
        Ok(Some(std::mem::take(&mut *frame)))
    }
}

pub fn session_begin_streaming_download(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<StreamingDownloadCore, S3nomiError> {
    let (target, tenant) = {
        let inner = session.read_inner();
        let target =
            prepare_download_target(&inner.vault_auth, &inner.catalog, key, bucket, false)?;
        (target, inner.vault_auth.config().tenant.clone())
    };
    let derived_key = Zeroizing::new(session.derive_vault_key()?);
    StreamingDownloadCore::begin(target, &tenant, *derived_key)
}
