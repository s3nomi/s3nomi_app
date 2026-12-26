use super::context::{diagnose_object_decryption_error, PreparedDownloadTarget};
#[cfg(not(target_arch = "wasm32"))]
use super::oob_router::{ObjectReadRoutePlan, RoutedOobCoordinates};
use super::vault_epoch::{verify_object_s3n_bind_header, ObjectBindCheckContext};
use crate::api::client::session::S3nomiSession;
#[cfg(not(target_arch = "wasm32"))]
use crate::crypto_v3::ENVELOPE_OVERHEAD_LEN;
use crate::crypto_v3::{
    try_grow_zeroizing_exact, EnvelopeHeaderV3, StreamDecryptorV3, V3WireLayout,
    ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, STREAM_CHUNK_PLAIN_LEN, STREAM_FRAME_WIRE_LEN,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::oob_read::{ensure_leading_v3_magic, verify_raw_ciphertext_blake3_etag};
use crate::s3_client::S3HttpClient;
use crate::s3_utils::normalize_etag;
#[cfg(not(target_arch = "wasm32"))]
use crate::session_core::OobReadTelemetry;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

enum StreamingDownloadTransport {
    HttpRange {
        http_client: S3HttpClient,
        target_bucket: String,
        clean_key: String,
        wire_key: String,
        etag: String,
    },
    #[cfg(not(target_arch = "wasm32"))]
    NativeOob {
        fetcher: Arc<dyn crate::oob_read::ChunkFetcher>,
        index: self_encryption::DataMapIndex,
        batch_offset: u64,
        file_length: u64,
        clean_key: String,
        cancel_flag: Arc<AtomicBool>,
        telemetry: Arc<OobReadTelemetry>,
        policy: crate::oob_read::OobRangeRetryPolicy,
    },
}

impl StreamingDownloadTransport {
    fn is_cancelled(&self) -> bool {
        match self {
            Self::HttpRange { http_client, .. } => http_client.is_cancelled(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::NativeOob { cancel_flag, .. } => cancel_flag.load(Ordering::Relaxed),
        }
    }

    fn clean_key(&self) -> &str {
        match self {
            Self::HttpRange { clean_key, .. } => clean_key,
            #[cfg(not(target_arch = "wasm32"))]
            Self::NativeOob { clean_key, .. } => clean_key,
        }
    }

    fn record_oob_completed_if_applicable(&self, recorded: &mut bool) {
        #[cfg(not(target_arch = "wasm32"))]
        if !*recorded {
            if let Self::NativeOob { telemetry, .. } = self {
                telemetry.record_oob_read_completed();
                *recorded = true;
            }
        }
        #[cfg(target_arch = "wasm32")]
        let _ = recorded;
    }

    fn fetch_wire_range(
        &self,
        start: u64,
        end_excl: u64,
    ) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
        if end_excl <= start {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let expected_len = usize::try_from(end_excl - start).map_err(|_| {
            S3nomiError::object_too_large_for_buffer("Streaming frame range exceeds usize")
        })?;
        match self {
            Self::HttpRange {
                http_client,
                target_bucket,
                clean_key,
                wire_key,
                etag,
            } => {
                let if_match = (!etag.is_empty()).then_some(etag.as_str());
                let range_res = http_client.get_object_range(
                    target_bucket,
                    wire_key,
                    start,
                    end_excl - 1,
                    if_match,
                )?;
                if range_res.bytes.len() != expected_len {
                    return Err(S3nomiError::stream_interrupted(format!(
                        "Incomplete HTTP Range slice for '{clean_key}' ({} of {expected_len} bytes)",
                        range_res.bytes.len()
                    )));
                }
                Ok(Zeroizing::new(range_res.bytes))
            }
            #[cfg(not(target_arch = "wasm32"))]
            Self::NativeOob {
                fetcher,
                index,
                batch_offset,
                file_length,
                clean_key,
                cancel_flag,
                policy,
                ..
            } => {
                let mut out = Vec::new();
                if out.try_reserve_exact(expected_len).is_err() {
                    return Err(S3nomiError::object_too_large_for_buffer(format!(
                        "Unable to reserve {expected_len} bytes for Out-of-Band streaming frame of '{clean_key}'"
                    )));
                }
                let mut guarded = Zeroizing::new(out);
                crate::oob_read::client_pool::run_on_oob_runtime(
                    crate::oob_read::stream_indexed_root_subrange_async(
                        crate::oob_read::IndexedSubrangeSpec {
                            index,
                            batch_offset: *batch_offset,
                            file_length: *file_length,
                            rel_range: start..end_excl,
                        },
                        fetcher.as_ref(),
                        policy,
                        Some(cancel_flag.as_ref()),
                        |slice| {
                            let next_len =
                                guarded.len().checked_add(slice.len()).ok_or_else(|| {
                                    S3nomiError::object_too_large_for_buffer("Frame slice overflow")
                                })?;
                            if next_len > expected_len {
                                return Err(S3nomiError::aead_decryption_failed(format!(
                                    "Out-of-Band frame exceeded requested length ({next_len} > {expected_len})"
                                )));
                            }
                            guarded.extend_from_slice(slice);
                            Ok(())
                        },
                    ),
                )?;
                if guarded.len() != expected_len {
                    return Err(S3nomiError::stream_interrupted(format!(
                        "Incomplete Out-of-Band frame for '{clean_key}' ({} of {expected_len} bytes)",
                        guarded.len()
                    )));
                }
                Ok(guarded)
            }
        }
    }
}

enum StreamingDownloadPayloadMode {
    StrictV3 {
        layout: V3WireLayout,
        decryptor: StreamDecryptorV3,
    },
    RawCiphertext {
        expected_etag: Option<String>,
        total_wire_len: u64,
        wire_hasher: Box<blake3::Hasher>,
        etag_verified: bool,
    },
}

impl Drop for StreamingDownloadPayloadMode {
    fn drop(&mut self) {
        if let Self::RawCiphertext { wire_hasher, .. } = self {
            wire_hasher.zeroize();
        }
    }
}

struct StreamingDownloadInner {
    transport: StreamingDownloadTransport,
    mode: StreamingDownloadPayloadMode,
    buffered_first_chunk: Option<Zeroizing<Vec<u8>>>,
    yielded_chunks: u32,
    total_chunks: u32,
    hasher: blake3::Hasher,
    oob_telemetry_recorded: bool,
}

impl Drop for StreamingDownloadInner {
    fn drop(&mut self) {
        self.hasher.zeroize();
    }
}

/// Core stateful chunked streaming download engine (`30.12`, `34.4`).
///
/// Drives **Out-of-Band Autonomi P2P** by default on native mobile (`AndroidSafBridge`,
/// `AppleStorageBridge`) & desktop chunked streams, falling back strictly to HTTP `Range` +
/// `If-Match` when `"spooled"` or `OutOfBandUdpBlocked`, and supporting both strict `S3N\x03`
/// AEAD (`StrictV3`) and BLAKE3-verified `RawCiphertext` passthrough.
pub struct StreamingDownloadCore {
    inner: Mutex<StreamingDownloadInner>,
    total_plaintext_bytes: u64,
    total_chunks: u32,
}

impl StreamingDownloadCore {
    pub(crate) fn begin_http_range_strict_v3(
        target: PreparedDownloadTarget,
        wire_key: &str,
        effective_tenant: &str,
        mut derived_key: [u8; 32],
        catalog_s3n_bind: Option<&str>,
        recovery_alt_bind_key: Option<&str>,
    ) -> Result<Self, S3nomiError> {
        let key_guard = Zeroizing::new(derived_key);
        derived_key.zeroize();

        let trimmed_key = target.clean_key.as_str();
        let chunk0_max_end = ((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64) - 1;
        let (first_range, resp_s3n_bind) = target
            .http_client
            .get_object_range_with_bind(&target.target_bucket, wire_key, 0, chunk0_max_end, None)
            .map_err(|e| {
                if wire_key != trimmed_key && e.code == S3nomiErrorCode::NotFound {
                    diagnose_object_decryption_error(
                        &target.http_client,
                        &target.target_bucket,
                        trimmed_key,
                        effective_tenant,
                        *key_guard,
                        e,
                        false,
                    )
                } else {
                    e
                }
            })?;
        let mut raw_chunk0 = Zeroizing::new(first_range.bytes);
        if !raw_chunk0.is_empty()
            && (raw_chunk0.len() < ENVELOPE_MAGIC_V3.len()
                || raw_chunk0[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3)
        {
            return Err(ensure_leading_v3_magic(&raw_chunk0)
                .unwrap_err()
                .with_prefix(format!("Failed to decrypt '{trimmed_key}'")));
        }
        if raw_chunk0.len() < ENVELOPE_HEADER_LEN {
            return Err(S3nomiError::internal(format!(
                "Failed to decrypt '{trimmed_key}': Payload too short for ChaCha20-Poly1305 v3 envelope"
            )));
        }

        let header = EnvelopeHeaderV3::decode(&raw_chunk0[..ENVELOPE_HEADER_LEN])
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{trimmed_key}'")))?;
        let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
        hdr32.copy_from_slice(&raw_chunk0[..ENVELOPE_HEADER_LEN]);
        verify_object_s3n_bind_header(
            &ObjectBindCheckContext {
                http_client: Some(&target.http_client),
                endpoint: &target.http_client.endpoint,
                tenant: effective_tenant,
                target_bucket: &target.target_bucket,
                clean_key: wire_key,
                master_key: &key_guard,
                is_recovery_only: false,
                catalog_s3n_bind,
                inline_s3n_bind: resp_s3n_bind.as_deref(),
                recovery_alt_bind_key,
            },
            &hdr32,
        )?;
        let layout = V3WireLayout::compute(header, first_range.total_object_size)
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{trimmed_key}'")))?;
        let (_, expected_end0) = layout.chunk_wire_range(0)?;

        while (raw_chunk0.len() as u64) < expected_end0 {
            let extra = target.http_client.get_object_range(
                &target.target_bucket,
                wire_key,
                raw_chunk0.len() as u64,
                expected_end0 - 1,
                if first_range.etag.is_empty() {
                    None
                } else {
                    Some(first_range.etag.as_str())
                },
            )?;
            if extra.bytes.is_empty() {
                break;
            }
            let new_len = raw_chunk0
                .len()
                .checked_add(extra.bytes.len())
                .ok_or_else(|| {
                    S3nomiError::object_too_large_for_buffer(format!(
                        "Chunk 0 of '{trimmed_key}' length overflows addressable memory"
                    ))
                })?;
            try_grow_zeroizing_exact(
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
        }
        if (raw_chunk0.len() as u64) > expected_end0 {
            let end_usize = expected_end0 as usize;
            raw_chunk0[end_usize..].zeroize();
            raw_chunk0.truncate(end_usize);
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
                transport: StreamingDownloadTransport::HttpRange {
                    http_client: target.http_client,
                    target_bucket: target.target_bucket,
                    clean_key: target.clean_key,
                    wire_key: wire_key.to_string(),
                    etag: first_range.etag,
                },
                mode: StreamingDownloadPayloadMode::StrictV3 { layout, decryptor },
                buffered_first_chunk: Some(frame0),
                yielded_chunks: 0,
                total_chunks: layout.total_chunks,
                hasher: blake3::Hasher::new(),
                oob_telemetry_recorded: false,
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn begin_http_range_raw_ciphertext_for_test(
        target: PreparedDownloadTarget,
        expected_etag_hint: Option<String>,
    ) -> Result<Self, S3nomiError> {
        let clean_wire = target.clean_key.clone();
        Self::begin_http_range_raw_ciphertext(target, &clean_wire, expected_etag_hint)
    }

    fn begin_http_range_raw_ciphertext(
        target: PreparedDownloadTarget,
        wire_key: &str,
        expected_etag_hint: Option<String>,
    ) -> Result<Self, S3nomiError> {
        let trimmed_key = target.clean_key.as_str();
        let frame_cap = STREAM_CHUNK_PLAIN_LEN as u64;

        // Probe via HEAD first only when `expected_size == 0` (avoiding redundant HEAD calls when
        // `resolve_web_object_read_plan_for_session` or catalog size is already > 0) so 0-byte
        // bespoke objects don't trigger HTTP 416 Range Not Satisfiable.
        let head = if target.expected_size == 0 {
            target
                .http_client
                .head_object(&target.target_bucket, wire_key)
                .ok()
        } else {
            None
        };
        let head_len = head.as_ref().and_then(|h| {
            h.content_length
                .or_else(|| (h.file_length > 0).then_some(h.file_length))
        });
        let head_etag = head
            .as_ref()
            .map(|h| normalize_etag(&h.etag))
            .filter(|e| !e.is_empty());

        if head_len == Some(0) {
            let effective_etag = head_etag.or_else(|| {
                expected_etag_hint
                    .map(|e| normalize_etag(&e))
                    .filter(|e| !e.is_empty())
            });
            let empty_digest = *blake3::hash(&[]).as_bytes();
            let _ = verify_raw_ciphertext_blake3_etag(effective_etag.as_deref(), &empty_digest)?;
            return Ok(Self {
                total_plaintext_bytes: 0,
                total_chunks: 0,
                inner: Mutex::new(StreamingDownloadInner {
                    transport: StreamingDownloadTransport::HttpRange {
                        http_client: target.http_client,
                        target_bucket: target.target_bucket,
                        clean_key: target.clean_key,
                        wire_key: wire_key.to_string(),
                        etag: effective_etag.clone().unwrap_or_default(),
                    },
                    mode: StreamingDownloadPayloadMode::RawCiphertext {
                        expected_etag: effective_etag,
                        total_wire_len: 0,
                        wire_hasher: Box::new(blake3::Hasher::new()),
                        etag_verified: true,
                    },
                    buffered_first_chunk: None,
                    yielded_chunks: 0,
                    total_chunks: 0,
                    hasher: blake3::Hasher::new(),
                    oob_telemetry_recorded: false,
                }),
            });
        }

        let first_range = target.http_client.get_object_range(
            &target.target_bucket,
            wire_key,
            0,
            frame_cap - 1,
            None,
        )?;
        let total_wire_len = first_range.total_object_size;
        let total_chunks_u64 = if total_wire_len == 0 {
            0
        } else {
            total_wire_len.div_ceil(frame_cap)
        };
        let total_chunks = u32::try_from(total_chunks_u64).map_err(|_| {
            S3nomiError::object_too_large_for_buffer("Raw streaming chunk count overflows u32")
        })?;
        let effective_etag = if !first_range.etag.is_empty() {
            Some(first_range.etag.clone())
        } else {
            head_etag.or_else(|| {
                expected_etag_hint
                    .map(|e| normalize_etag(&e))
                    .filter(|e| !e.is_empty())
            })
        };
        let expected_first_len = total_wire_len.min(frame_cap);
        let buffered = if total_wire_len == 0 {
            None
        } else {
            let mut raw_chunk0 = Zeroizing::new(first_range.bytes);
            while (raw_chunk0.len() as u64) < expected_first_len {
                let extra = target.http_client.get_object_range(
                    &target.target_bucket,
                    wire_key,
                    raw_chunk0.len() as u64,
                    expected_first_len - 1,
                    effective_etag.as_deref(),
                )?;
                if extra.bytes.is_empty() {
                    break;
                }
                let new_len = raw_chunk0
                    .len()
                    .checked_add(extra.bytes.len())
                    .ok_or_else(|| {
                        S3nomiError::object_too_large_for_buffer(format!(
                            "Raw chunk 0 of '{trimmed_key}' length overflows addressable memory"
                        ))
                    })?;
                try_grow_zeroizing_exact(
                    &mut raw_chunk0,
                    new_len,
                    &format!("raw chunk 0 of '{trimmed_key}'"),
                )
                .map_err(|_| {
                    S3nomiError::object_too_large_for_buffer(format!(
                        "Unable to reserve {} bytes to complete raw chunk 0 of '{trimmed_key}'",
                        extra.bytes.len()
                    ))
                })?;
                raw_chunk0.extend_from_slice(&extra.bytes);
            }
            if (raw_chunk0.len() as u64) > expected_first_len {
                let end_usize = expected_first_len as usize;
                raw_chunk0[end_usize..].zeroize();
                raw_chunk0.truncate(end_usize);
            }
            if (raw_chunk0.len() as u64) != expected_first_len {
                return Err(S3nomiError::stream_interrupted(format!(
                    "Failed to download raw ciphertext '{trimmed_key}': truncated chunk 0 ({} of {expected_first_len} bytes)",
                    raw_chunk0.len()
                )));
            }
            Some(raw_chunk0)
        };

        Ok(Self {
            total_plaintext_bytes: total_wire_len,
            total_chunks,
            inner: Mutex::new(StreamingDownloadInner {
                transport: StreamingDownloadTransport::HttpRange {
                    http_client: target.http_client,
                    target_bucket: target.target_bucket,
                    clean_key: target.clean_key,
                    wire_key: wire_key.to_string(),
                    etag: effective_etag.clone().unwrap_or_default(),
                },
                mode: StreamingDownloadPayloadMode::RawCiphertext {
                    expected_etag: effective_etag,
                    total_wire_len,
                    wire_hasher: Box::new(blake3::Hasher::new()),
                    etag_verified: false,
                },
                buffered_first_chunk: buffered,
                yielded_chunks: 0,
                total_chunks,
                hasher: blake3::Hasher::new(),
                oob_telemetry_recorded: false,
            }),
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[allow(clippy::too_many_arguments)]
    fn begin_native_oob(
        target_bucket: &str,
        clean_key: &str,
        wire_key: &str,
        recovery_alt_bind_key: Option<&str>,
        effective_tenant: &str,
        coords: &RoutedOobCoordinates,
        custom_seeds: &[String],
        endpoint_hint: Option<&str>,
        http_client_for_diag: Option<&S3HttpClient>,
        cancel_flag: Arc<AtomicBool>,
        telemetry: Arc<OobReadTelemetry>,
        raw_ciphertext: bool,
        derived_key: Option<Zeroizing<[u8; 32]>>,
        is_recovery_only: bool,
    ) -> Result<Self, S3nomiError> {
        let fetcher = super::oob_router::connect_native_oob_fetcher(endpoint_hint, custom_seeds)?;
        Self::begin_native_with_fetcher(
            fetcher,
            target_bucket,
            clean_key,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            endpoint_hint,
            http_client_for_diag,
            cancel_flag,
            telemetry,
            raw_ciphertext,
            derived_key,
            is_recovery_only,
        )
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[allow(clippy::too_many_arguments)]
    fn begin_native_with_fetcher(
        fetcher: Arc<dyn crate::oob_read::ChunkFetcher>,
        target_bucket: &str,
        clean_key: &str,
        wire_key: &str,
        recovery_alt_bind_key: Option<&str>,
        effective_tenant: &str,
        coords: &RoutedOobCoordinates,
        endpoint_hint: Option<&str>,
        http_client_for_diag: Option<&S3HttpClient>,
        cancel_flag: Arc<AtomicBool>,
        telemetry: Arc<OobReadTelemetry>,
        raw_ciphertext: bool,
        derived_key: Option<Zeroizing<[u8; 32]>>,
        is_recovery_only: bool,
    ) -> Result<Self, S3nomiError> {
        let policy = crate::oob_read::OobRangeRetryPolicy::default();
        let unsealed_uri =
            crate::s3_utils::unseal_datamap_uri_if_sealed(&coords.datamap, derived_key.as_deref())?;
        let initial_dm = crate::oob_read::parse_autonomi_datamap_uri(&unsealed_uri)?;
        drop(unsealed_uri);
        let root_dm = crate::oob_read::client_pool::run_on_oob_runtime(
            crate::oob_read::resolve_root_datamap(
                initial_dm,
                fetcher.as_ref(),
                &policy,
                Some(cancel_flag.as_ref()),
            ),
        )?;
        let index = self_encryption::DataMapIndex::new(&root_dm).map_err(|e| {
            S3nomiError::out_of_band_coordinate_invalid(format!(
                "Invalid root DataMap index for '{clean_key}': {e}"
            ))
        })?;
        let _ = crate::oob_read::validate_container_window(
            &index,
            coords.batch_offset,
            coords.file_length,
        )?;

        let transport = StreamingDownloadTransport::NativeOob {
            fetcher,
            index,
            batch_offset: coords.batch_offset,
            file_length: coords.file_length,
            clean_key: clean_key.to_string(),
            cancel_flag,
            telemetry,
            policy,
        };

        if raw_ciphertext {
            let total_wire_len = coords.file_length;
            let frame_cap = STREAM_CHUNK_PLAIN_LEN as u64;
            let total_chunks_u64 = if total_wire_len == 0 {
                0
            } else {
                total_wire_len.div_ceil(frame_cap)
            };
            let total_chunks = u32::try_from(total_chunks_u64).map_err(|_| {
                S3nomiError::object_too_large_for_buffer("Raw streaming chunk count overflows u32")
            })?;
            let effective_etag = coords
                .etag
                .as_deref()
                .map(normalize_etag)
                .filter(|e| !e.is_empty());

            if total_wire_len == 0 {
                let empty_digest = *blake3::hash(&[]).as_bytes();
                let _ =
                    verify_raw_ciphertext_blake3_etag(effective_etag.as_deref(), &empty_digest)?;
                let mut recorded = false;
                transport.record_oob_completed_if_applicable(&mut recorded);
                return Ok(Self {
                    total_plaintext_bytes: 0,
                    total_chunks: 0,
                    inner: Mutex::new(StreamingDownloadInner {
                        transport,
                        mode: StreamingDownloadPayloadMode::RawCiphertext {
                            expected_etag: effective_etag,
                            total_wire_len: 0,
                            wire_hasher: Box::new(blake3::Hasher::new()),
                            etag_verified: true,
                        },
                        buffered_first_chunk: None,
                        yielded_chunks: 0,
                        total_chunks: 0,
                        hasher: blake3::Hasher::new(),
                        oob_telemetry_recorded: recorded,
                    }),
                });
            }

            let first_end = total_wire_len.min(frame_cap);
            let first_frame = transport.fetch_wire_range(0, first_end)?;
            return Ok(Self {
                total_plaintext_bytes: total_wire_len,
                total_chunks,
                inner: Mutex::new(StreamingDownloadInner {
                    transport,
                    mode: StreamingDownloadPayloadMode::RawCiphertext {
                        expected_etag: effective_etag,
                        total_wire_len,
                        wire_hasher: Box::new(blake3::Hasher::new()),
                        etag_verified: false,
                    },
                    buffered_first_chunk: Some(first_frame),
                    yielded_chunks: 0,
                    total_chunks,
                    hasher: blake3::Hasher::new(),
                    oob_telemetry_recorded: false,
                }),
            });
        }

        // `StrictV3` mode over `NativeOob`: pre-fetch and authenticate Chunk 0 during `begin` so
        // `NonV3BespokeCiphertext`, wrong passphrase, or `OutOfBandUdpBlocked` fail before the
        // caller opens a local output stream (`AndroidSafBridge` / `AppleStorageBridge`).
        let key_guard = derived_key.ok_or_else(|| {
            S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            )
        })?;
        if coords.file_length == 0 {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Failed to decrypt '{clean_key}': Empty 0-byte wire payload lacks 48-byte S3N\\x03 authenticated vault envelope"
            )));
        }

        let probe_end = coords
            .file_length
            .min((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64);
        let mut raw_chunk0 = transport.fetch_wire_range(0, probe_end)?;
        if raw_chunk0.len() < ENVELOPE_MAGIC_V3.len()
            || raw_chunk0[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3
        {
            return Err(ensure_leading_v3_magic(&raw_chunk0)
                .unwrap_err()
                .with_prefix(format!("Failed to decrypt '{clean_key}'")));
        }
        if coords.file_length < ENVELOPE_OVERHEAD_LEN as u64
            || raw_chunk0.len() < ENVELOPE_HEADER_LEN
        {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Failed to decrypt '{clean_key}': Payload too short for ChaCha20-Poly1305 v3 envelope"
            )));
        }

        let header = EnvelopeHeaderV3::decode(&raw_chunk0[..ENVELOPE_HEADER_LEN])
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{clean_key}'")))?;
        let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
        hdr32.copy_from_slice(&raw_chunk0[..ENVELOPE_HEADER_LEN]);
        verify_object_s3n_bind_header(
            &ObjectBindCheckContext {
                http_client: http_client_for_diag,
                endpoint: endpoint_hint.unwrap_or(""),
                tenant: effective_tenant,
                target_bucket,
                clean_key: wire_key,
                master_key: &key_guard,
                is_recovery_only,
                catalog_s3n_bind: coords.s3n_bind.as_deref(),
                inline_s3n_bind: None,
                recovery_alt_bind_key,
            },
            &hdr32,
        )?;
        let layout = V3WireLayout::compute(header, coords.file_length)
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{clean_key}'")))?;
        let (_, expected_end0) = layout.chunk_wire_range(0)?;

        if (raw_chunk0.len() as u64) < expected_end0 {
            let extra = transport.fetch_wire_range(raw_chunk0.len() as u64, expected_end0)?;
            let new_len = raw_chunk0.len().checked_add(extra.len()).ok_or_else(|| {
                S3nomiError::object_too_large_for_buffer(format!(
                    "Chunk 0 of '{clean_key}' length overflows addressable memory"
                ))
            })?;
            try_grow_zeroizing_exact(
                &mut raw_chunk0,
                new_len,
                &format!("Out-of-Band chunk 0 of '{clean_key}'"),
            )?;
            raw_chunk0.extend_from_slice(&extra);
        } else if (raw_chunk0.len() as u64) > expected_end0 {
            let end_usize = expected_end0 as usize;
            raw_chunk0[end_usize..].zeroize();
            raw_chunk0.truncate(end_usize);
        }

        let mut decryptor =
            StreamDecryptorV3::from_header_bytes(*key_guard, &raw_chunk0[..ENVELOPE_HEADER_LEN])
                .map_err(|e| e.with_prefix(format!("Failed to decrypt '{clean_key}'")))?;
        let is_final = layout.total_chunks == 1;
        let frame0_len = raw_chunk0.len() - ENVELOPE_HEADER_LEN;
        raw_chunk0.copy_within(ENVELOPE_HEADER_LEN.., 0);
        Zeroize::zeroize(&mut raw_chunk0[frame0_len..]);
        raw_chunk0.truncate(frame0_len);
        let mut frame0: Zeroizing<Vec<u8>> = raw_chunk0;
        if let Err(e) = decryptor.decrypt_chunk_in_place(&mut frame0, is_final) {
            if let Some(client) = http_client_for_diag {
                return Err(diagnose_object_decryption_error(
                    client,
                    target_bucket,
                    clean_key,
                    effective_tenant,
                    *key_guard,
                    e,
                    false,
                ));
            }
            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
        }

        Ok(Self {
            total_plaintext_bytes: layout.total_plaintext_len,
            total_chunks: layout.total_chunks,
            inner: Mutex::new(StreamingDownloadInner {
                transport,
                mode: StreamingDownloadPayloadMode::StrictV3 { layout, decryptor },
                buffered_first_chunk: Some(frame0),
                yielded_chunks: 0,
                total_chunks: layout.total_chunks,
                hasher: blake3::Hasher::new(),
                oob_telemetry_recorded: false,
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
        if guard.transport.is_cancelled() {
            return Err(S3nomiError::cancelled());
        }
        if guard.yielded_chunks >= guard.total_chunks {
            match &mut guard.mode {
                StreamingDownloadPayloadMode::StrictV3 { decryptor, .. } => {
                    if !decryptor.is_finished() {
                        return Err(S3nomiError::aead_decryption_failed(
                            "Decryption failure: stream ended without authenticated final frame",
                        ));
                    }
                }
                StreamingDownloadPayloadMode::RawCiphertext {
                    expected_etag,
                    wire_hasher,
                    etag_verified,
                    ..
                } => {
                    if !*etag_verified {
                        let digest = wire_hasher.finalize();
                        let mut actual_blake3 = *digest.as_bytes();
                        let verify_res = verify_raw_ciphertext_blake3_etag(
                            expected_etag.as_deref(),
                            &actual_blake3,
                        );
                        actual_blake3.zeroize();
                        verify_res?;
                        *etag_verified = true;
                    }
                }
            }
            let StreamingDownloadInner {
                transport,
                oob_telemetry_recorded,
                ..
            } = &mut *guard;
            transport.record_oob_completed_if_applicable(oob_telemetry_recorded);
            return Ok(None);
        }

        if guard.yielded_chunks == 0 {
            if let Some(mut first) = guard.buffered_first_chunk.take() {
                let is_last = guard.total_chunks == 1;
                if let StreamingDownloadPayloadMode::RawCiphertext {
                    expected_etag,
                    wire_hasher,
                    etag_verified,
                    ..
                } = &mut guard.mode
                {
                    wire_hasher.update(&first);
                    if is_last && !*etag_verified {
                        let digest = wire_hasher.finalize();
                        let mut actual_blake3 = *digest.as_bytes();
                        let verify_res = verify_raw_ciphertext_blake3_etag(
                            expected_etag.as_deref(),
                            &actual_blake3,
                        );
                        actual_blake3.zeroize();
                        verify_res?;
                        *etag_verified = true;
                    }
                }
                guard.hasher.update(&first);
                guard.yielded_chunks = 1;
                if is_last {
                    let StreamingDownloadInner {
                        transport,
                        oob_telemetry_recorded,
                        ..
                    } = &mut *guard;
                    transport.record_oob_completed_if_applicable(oob_telemetry_recorded);
                }
                return Ok(Some(std::mem::take(&mut *first)));
            }
        }

        let idx = guard.yielded_chunks;
        let is_final = idx + 1 == guard.total_chunks;
        let (start, end_excl) = match &guard.mode {
            StreamingDownloadPayloadMode::StrictV3 { layout, .. } => {
                layout.chunk_wire_range(idx)?
            }
            StreamingDownloadPayloadMode::RawCiphertext { total_wire_len, .. } => {
                let frame_cap = STREAM_CHUNK_PLAIN_LEN as u64;
                let s = (idx as u64).saturating_mul(frame_cap);
                let e = s.saturating_add(frame_cap).min(*total_wire_len);
                (s, e)
            }
        };

        let mut frame = guard.transport.fetch_wire_range(start, end_excl)?;
        let clean_key_copy = guard.transport.clean_key().to_string();

        match &mut guard.mode {
            StreamingDownloadPayloadMode::StrictV3 { decryptor, .. } => {
                decryptor
                    .decrypt_chunk_in_place(&mut frame, is_final)
                    .map_err(|e| e.with_prefix(format!("Failed to decrypt '{clean_key_copy}'")))?;
            }
            StreamingDownloadPayloadMode::RawCiphertext {
                expected_etag,
                wire_hasher,
                etag_verified,
                ..
            } => {
                wire_hasher.update(&frame);
                if is_final && !*etag_verified {
                    let digest = wire_hasher.finalize();
                    let mut actual_blake3 = *digest.as_bytes();
                    let verify_res =
                        verify_raw_ciphertext_blake3_etag(expected_etag.as_deref(), &actual_blake3);
                    actual_blake3.zeroize();
                    verify_res?;
                    *etag_verified = true;
                }
            }
        }

        guard.hasher.update(&frame);
        guard.yielded_chunks = idx + 1;
        if is_final {
            let StreamingDownloadInner {
                transport,
                oob_telemetry_recorded,
                ..
            } = &mut *guard;
            transport.record_oob_completed_if_applicable(oob_telemetry_recorded);
        }
        Ok(Some(std::mem::take(&mut *frame)))
    }
}

pub fn session_begin_streaming_download(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<StreamingDownloadCore, S3nomiError> {
    session_begin_streaming_download_mode(session, key, bucket, false)
}

pub fn session_begin_streaming_download_mode(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<StreamingDownloadCore, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        // On `wasm32`, `WebOobPreparedDownload.tryOpen` (`resolve_web_object_read_plan_for_session`)
        // already performed the Out-of-Band coordinate check, cached any `HEAD` `ETag`, and
        // recorded `+1` fallback telemetry; `begin_streaming_download_mode` executes the HTTP
        // `Range` fallback directly without issuing a duplicate `HEAD` or double-counting telemetry.
        let (target, wire_key, effective_tenant, expected_etag) =
            super::oob_router::prepare_http_gateway_stream_fallback_with_wire_for_session(
                session,
                key,
                bucket,
                raw_ciphertext,
            )?;
        if raw_ciphertext {
            return StreamingDownloadCore::begin_http_range_raw_ciphertext(
                target,
                &wire_key,
                expected_etag,
            );
        }
        let key_guard = Zeroizing::new(session.derive_vault_key()?);
        let catalog_bind = {
            let inner = session.read_inner();
            inner
                .catalog
                .get_visible_object_in_bucket(&target.target_bucket, &target.clean_key)
                .and_then(|o| o.s3n_bind)
        };
        StreamingDownloadCore::begin_http_range_strict_v3(
            target,
            &wire_key,
            &effective_tenant,
            *key_guard,
            catalog_bind.as_deref(),
            None,
        )
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
        let route = super::oob_router::resolve_read_route_for_session(
            session,
            key,
            bucket,
            raw_ciphertext,
            false,
        )?;

        let derived_key = if raw_ciphertext {
            match &route {
                ObjectReadRoutePlan::BlindGatewayChunks { coords, .. }
                | ObjectReadRoutePlan::CommittedOob { coords, .. }
                    if crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap) =>
                {
                    match session.derive_vault_key() {
                        Ok(key) => Some(Zeroizing::new(key)),
                        Err(e) if e.code == crate::errors::S3nomiErrorCode::MissingVaultKey => None,
                        Err(e) => return Err(e),
                    }
                }
                _ => None,
            }
        } else {
            Some(Zeroizing::new(session.derive_vault_key()?))
        };

        match route {
            ObjectReadRoutePlan::HttpGatewayFallback {
                target,
                wire_key,
                recovery_alt_bind_key,
                effective_tenant,
                expected_etag,
            } => {
                if raw_ciphertext {
                    StreamingDownloadCore::begin_http_range_raw_ciphertext(
                        target,
                        &wire_key,
                        expected_etag,
                    )
                } else {
                    let key_guard = derived_key.ok_or_else(|| {
                        S3nomiError::missing_vault_key(
                            "Vault passphrase is required for zero-knowledge encryption/decryption",
                        )
                    })?;
                    let catalog_bind = {
                        let inner = session.read_inner();
                        inner
                            .catalog
                            .get_visible_object_in_bucket(&target.target_bucket, &target.clean_key)
                            .and_then(|o| o.s3n_bind)
                    };
                    StreamingDownloadCore::begin_http_range_strict_v3(
                        target,
                        &wire_key,
                        &effective_tenant,
                        *key_guard,
                        catalog_bind.as_deref(),
                        recovery_alt_bind_key.as_deref(),
                    )
                }
            }
            ObjectReadRoutePlan::BlindGatewayChunks {
                target_bucket,
                clean_key,
                wire_key,
                recovery_alt_bind_key,
                effective_tenant,
                coords,
                http_client,
                legacy_get_object_fallback,
                cancel_flag,
                telemetry,
            } => {
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let blind_fetcher: Arc<dyn crate::oob_read::ChunkFetcher> = Arc::new(
                    crate::oob_read::HttpGatewayChunkFetcher::new(http_client.clone()),
                );
                match StreamingDownloadCore::begin_native_with_fetcher(
                    blind_fetcher,
                    &target_bucket,
                    &clean_key,
                    &wire_key,
                    recovery_alt_bind_key.as_deref(),
                    &effective_tenant,
                    &coords,
                    Some(&http_client.endpoint),
                    Some(&http_client),
                    cancel_flag,
                    Arc::clone(&telemetry),
                    raw_ciphertext,
                    derived_key.clone(),
                    is_recovery_only,
                ) {
                    Ok(core) => Ok(core),
                    Err(e)
                        if !is_sealed
                            && crate::oob_read::is_blind_chunks_endpoint_unsupported(&e) =>
                    {
                        if let Some(target) = legacy_get_object_fallback {
                            telemetry.record_gateway_udp_blocked_fallback();
                            if raw_ciphertext {
                                StreamingDownloadCore::begin_http_range_raw_ciphertext(
                                    target,
                                    &wire_key,
                                    coords.etag,
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                StreamingDownloadCore::begin_http_range_strict_v3(
                                    target,
                                    &wire_key,
                                    &effective_tenant,
                                    *key_guard,
                                    coords.s3n_bind.as_deref(),
                                    recovery_alt_bind_key.as_deref(),
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            ObjectReadRoutePlan::CommittedOob {
                target_bucket,
                clean_key,
                wire_key,
                recovery_alt_bind_key,
                effective_tenant,
                coords,
                custom_seeds,
                fallback_target,
                cancel_flag,
                telemetry,
            } => {
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let diag_client = fallback_target.as_ref().map(|t| &t.http_client);
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                match StreamingDownloadCore::begin_native_oob(
                    &target_bucket,
                    &clean_key,
                    &wire_key,
                    recovery_alt_bind_key.as_deref(),
                    &effective_tenant,
                    &coords,
                    &custom_seeds,
                    endpoint_hint,
                    diag_client,
                    cancel_flag.clone(),
                    Arc::clone(&telemetry),
                    raw_ciphertext,
                    derived_key.clone(),
                    is_recovery_only,
                ) {
                    Ok(core) => Ok(core),
                    Err(e)
                        if matches!(
                            e.code,
                            S3nomiErrorCode::OutOfBandUdpBlocked
                                | S3nomiErrorCode::OutOfBandP2pFailed
                        ) =>
                    {
                        if let Some(target) = fallback_target {
                            let blind_fetcher: Arc<dyn crate::oob_read::ChunkFetcher> =
                                Arc::new(crate::oob_read::HttpGatewayChunkFetcher::new(
                                    target.http_client.clone(),
                                ));
                            match StreamingDownloadCore::begin_native_with_fetcher(
                                blind_fetcher,
                                &target_bucket,
                                &clean_key,
                                &wire_key,
                                recovery_alt_bind_key.as_deref(),
                                &effective_tenant,
                                &coords,
                                Some(&target.http_client.endpoint),
                                Some(&target.http_client),
                                cancel_flag,
                                Arc::clone(&telemetry),
                                raw_ciphertext,
                                derived_key.clone(),
                                is_recovery_only,
                            ) {
                                Ok(core) => Ok(core),
                                Err(blind_err)
                                    if !is_sealed
                                        && crate::oob_read::is_blind_chunks_endpoint_unsupported(
                                            &blind_err,
                                        ) =>
                                {
                                    telemetry.record_gateway_udp_blocked_fallback();
                                    if raw_ciphertext {
                                        StreamingDownloadCore::begin_http_range_raw_ciphertext(
                                            target,
                                            &wire_key,
                                            coords.etag,
                                        )
                                    } else {
                                        let key_guard = derived_key.ok_or_else(|| {
                                            S3nomiError::missing_vault_key(
                                                "Vault passphrase is required for zero-knowledge encryption/decryption",
                                            )
                                        })?;
                                        StreamingDownloadCore::begin_http_range_strict_v3(
                                            target,
                                            &wire_key,
                                            &effective_tenant,
                                            *key_guard,
                                            coords.s3n_bind.as_deref(),
                                            recovery_alt_bind_key.as_deref(),
                                        )
                                    }
                                }
                                Err(blind_err) => Err(blind_err),
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }
}
