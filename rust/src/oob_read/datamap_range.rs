//! Hierarchical (`is_child()`) `DataMap` resolution and chunk-selective range fetching via
//! `self_encryption::DataMapIndex::chunks_overlapping` (`34.2`).

use super::client_pool::OOB_ADAPTIVE_MAX_FETCH;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use ant_core::data::XorName;
use bytes::Bytes;
use futures::stream::{FuturesOrdered, StreamExt};
use self_encryption::{DataMap, DataMapIndex};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Maximum allowed recursion depth when unwrapping shrunk (`is_child()`) `DataMap`s (`34.2`).
pub const MAX_DATAMAP_CHILD_DEPTH: usize = 8;

/// Upper bound on serialized parent `DataMap` plaintext size (`64 MiB`, sufficient for `> 700,000`
/// chunks / `> 2.8 TiB`) so a malformed child `DataMap` cannot trigger multi-GB allocations (`34.2`).
pub const MAX_SERIALIZED_DATAMAP_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum retry attempts per Autonomi chunk fetch (`3` attempts) (`34.2`).
pub const OOB_CHUNK_MAX_ATTEMPTS: usize = 3;

/// Default linear retry backoff unit (`50ms`, `100ms`) between chunk fetch attempts (`34.2`).
pub const OOB_CHUNK_BASE_BACKOFF: Duration = Duration::from_millis(50);

/// Maximum idle time (`120s`) waiting for an in-flight P2P chunk wave before aborting (`34.2`).
pub const OOB_DOWNLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Polling cadence (`20ms`) used to race cooperative `AtomicBool` transfer cancellation against
/// in-flight P2P chunk awaits so cancelling a stalled `120s` QUIC fetch aborts in `< 50ms`.
const OOB_CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Injectable async chunk-fetching seam enabling deterministic `< 50ms` offline unit tests (`34.2`).
pub trait ChunkFetcher: Send + Sync {
    fn fetch_chunk<'a>(
        &'a self,
        addr: XorName,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>>;
}

#[inline]
fn is_chunk_not_found_error(err: &S3nomiError) -> bool {
    err.code == S3nomiErrorCode::NotFound
        && matches!(
            crate::s3_client::parse_structured_http_error_prefix(&err.message),
            Some((404, Some("ChunkNotFound")))
        )
}

/// Returns `true` when an error returned by `GET /_s3nomi/chunks/{xorname}` indicates the gateway
/// does not implement the blind chunk proxy endpoint (HTTP `405`/`501`, or a plain `404` /
/// generic JSON `NotFound` without structured `ChunkNotFound` or `NoSuchBucket`).
pub fn is_blind_chunks_endpoint_unsupported(err: &S3nomiError) -> bool {
    let Some((status, code)) = crate::s3_client::parse_structured_http_error_prefix(&err.message)
    else {
        return false;
    };
    if status == 501 || status == 405 {
        return true;
    }
    status == 404
        && err.code == S3nomiErrorCode::NotFound
        && matches!(code, None | Some("NotFound"))
}

/// Object-blind HTTPS chunk fetcher backed by SigV4-authenticated `GET /_s3nomi/chunks/{xorname_hex}`.
///
/// Routes automatically through `S3HttpClient`'s configured `HTTPS_PROXY` / `ALL_PROXY` / SOCKS5 /
/// Tor transport while verifying `self_encryption::hash::content_hash(&bytes) == addr` on every
/// returned chunk so a malicious or compromised gateway cannot inject corrupted bytes.
pub struct HttpGatewayChunkFetcher {
    client: crate::s3_client::S3HttpClient,
}

impl HttpGatewayChunkFetcher {
    pub fn new(client: crate::s3_client::S3HttpClient) -> Self {
        Self { client }
    }
}

impl ChunkFetcher for HttpGatewayChunkFetcher {
    fn fetch_chunk<'a>(
        &'a self,
        addr: XorName,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>> {
        let client = self.client.clone();
        let xorname_hex = hex::encode(addr);
        Box::pin(async move {
            let res = tokio::task::spawn_blocking(move || {
                client.fetch_encrypted_autonomi_chunk(&xorname_hex)
            })
            .await
            .map_err(|e| {
                S3nomiError::internal(format!("Blind chunk fetch worker task failed: {e}"))
            })?;
            match res {
                Ok(bytes) => Ok(Some(Bytes::from(bytes))),
                Err(e) if is_chunk_not_found_error(&e) => Ok(None),
                Err(e) => Err(e),
            }
        })
    }
}

/// Configurable retry, backoff, idle-timeout, and bounded prefetch window policy (`34.2`).
#[derive(Debug, Clone, Copy)]
pub struct OobRangeRetryPolicy {
    pub max_attempts: usize,
    pub base_backoff: Duration,
    pub idle_timeout: Duration,
    pub prefetch_chunks: usize,
}

impl Default for OobRangeRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: OOB_CHUNK_MAX_ATTEMPTS,
            base_backoff: OOB_CHUNK_BASE_BACKOFF,
            idle_timeout: OOB_DOWNLOAD_IDLE_TIMEOUT,
            prefetch_chunks: OOB_ADAPTIVE_MAX_FETCH,
        }
    }
}

#[inline]
fn check_cancelled(cancel_flag: Option<&AtomicBool>) -> Result<(), S3nomiError> {
    if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
        return Err(S3nomiError::cancelled());
    }
    Ok(())
}

#[inline]
fn zeroize_owned_bytes(bytes: Bytes) {
    if let Ok(mut mut_buf) = bytes.try_into_mut() {
        mut_buf.zeroize();
    }
}

/// Awaits `fut` up to `idle_timeout` while cooperatively polling `cancel_flag` every `20ms` so
/// mid-flight cancellation aborts immediately without waiting for `idle_timeout` (`120s`).
async fn await_with_idle_timeout_and_cancel<T, Fut, F>(
    fut: Fut,
    idle_timeout: Duration,
    cancel_flag: Option<&AtomicBool>,
    on_timeout: F,
) -> Result<T, S3nomiError>
where
    Fut: Future<Output = T>,
    F: FnOnce() -> S3nomiError,
{
    check_cancelled(cancel_flag)?;
    tokio::pin!(fut);
    let deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(deadline);

    match cancel_flag {
        Some(flag) => loop {
            if flag.load(Ordering::Relaxed) {
                return Err(S3nomiError::cancelled());
            }
            tokio::select! {
                biased;
                _ = &mut deadline => return Err(on_timeout()),
                out = &mut fut => {
                    if flag.load(Ordering::Relaxed) {
                        return Err(S3nomiError::cancelled());
                    }
                    return Ok(out);
                }
                _ = tokio::time::sleep(OOB_CANCEL_POLL_INTERVAL) => {
                    if flag.load(Ordering::Relaxed) {
                        return Err(S3nomiError::cancelled());
                    }
                }
            }
        },
        None => {
            tokio::select! {
                biased;
                _ = &mut deadline => Err(on_timeout()),
                out = &mut fut => Ok(out),
            }
        }
    }
}

/// Sleeps for `dur` while polling `cancel_flag` every `10ms` so cooperative transfer cancellation
/// never stalls behind retry backoff timers.
async fn sleep_cancellable(
    dur: Duration,
    cancel_flag: Option<&AtomicBool>,
) -> Result<(), S3nomiError> {
    check_cancelled(cancel_flag)?;
    if dur.is_zero() {
        return Ok(());
    }
    let step = Duration::from_millis(10);
    let mut remaining = dur;
    while !remaining.is_zero() {
        let slice = remaining.min(step);
        tokio::time::sleep(slice).await;
        check_cancelled(cancel_flag)?;
        remaining = remaining.saturating_sub(slice);
    }
    Ok(())
}

/// Parses a committed `autonomi://...` `DataMap` URI (JSON or hex-encoded bincode) into a
/// validated [`self_encryption::DataMap`] without echoing secret bearer `DataMap` contents into
/// error strings (`34.2`).
pub fn parse_autonomi_datamap_uri(raw: &str) -> Result<DataMap, S3nomiError> {
    let trimmed = raw.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("spooled") {
        return Err(S3nomiError::out_of_band_not_committed(
            "Object is still spooled on the s3nomi gateway and has no committed Autonomi DataMap yet",
        ));
    }
    if trimmed.contains('\u{FEFF}') {
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "DataMap URI contains unexpected embedded BOM character",
        ));
    }
    if trimmed.starts_with("enc:") || trimmed.starts_with("raw:") {
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "Server-sealed datamap token cannot be resolved client-side without decrypted DataMap coordinates",
        ));
    }
    if crate::s3_utils::is_tenant_sealed_datamap(trimmed) {
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "Tenant-sealed s3dm1: DataMap must be unsealed client-side with master_key before parsing",
        ));
    }
    if trimmed == "autonomi://"
        || trimmed.starts_with("autonomi://datamap/")
        || trimmed.starts_with("autonomi://folder-marker/")
    {
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "Synthetic or empty autonomi:// URI lacks self_encryption DataMap chunk identifiers",
        ));
    }

    let body = if let Some(rest) = trimmed.strip_prefix("autonomi://") {
        rest.trim()
    } else if trimmed.starts_with('{') {
        trimmed
    } else {
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "DataMap coordinate must begin with 'autonomi://'",
        ));
    };

    if body.is_empty() {
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "DataMap URI payload is empty",
        ));
    }
    if (body.len() as u64) > MAX_SERIALIZED_DATAMAP_BYTES {
        return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
            "Serialized DataMap URI ({} bytes) exceeds {} MiB safety limit",
            body.len(),
            MAX_SERIALIZED_DATAMAP_BYTES / (1024 * 1024)
        )));
    }

    let data_map = if body.starts_with('{') {
        serde_json::from_str::<DataMap>(body).map_err(|_| {
            S3nomiError::out_of_band_coordinate_invalid(
                "Malformed JSON in autonomi:// DataMap coordinate",
            )
        })?
    } else if body.len() % 2 == 0 && body.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut decoded = Zeroizing::new(Vec::new());
        if decoded.try_reserve_exact(body.len() / 2).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(
                "Unable to allocate decode buffer for hex DataMap",
            ));
        }
        decoded.resize(body.len() / 2, 0);
        hex::decode_to_slice(body, &mut decoded).map_err(|_| {
            S3nomiError::out_of_band_coordinate_invalid(
                "Malformed hex in autonomi:// DataMap coordinate",
            )
        })?;
        DataMap::from_bytes(&decoded)
            .or_else(|_| serde_json::from_slice::<DataMap>(&decoded))
            .map_err(|_| {
                S3nomiError::out_of_band_coordinate_invalid(
                    "Malformed binary DataMap payload in autonomi:// URI",
                )
            })?
    } else {
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "Unrecognized autonomi:// DataMap encoding (expected JSON object or even-length hex)",
        ));
    };

    // Validate monotonic non-empty chunk table immediately.
    let _ = DataMapIndex::new(&data_map).map_err(|e| {
        S3nomiError::out_of_band_coordinate_invalid(format!(
            "Invalid self_encryption DataMap chunk table: {e}"
        ))
    })?;
    Ok(data_map)
}

async fn fetch_chunk_with_retries(
    addr: XorName,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<Bytes, S3nomiError> {
    let attempts = policy.max_attempts.max(1);
    let mut last_err: Option<S3nomiError> = None;

    for attempt in 0..attempts {
        let fetch_res = await_with_idle_timeout_and_cancel(
            fetcher.fetch_chunk(addr),
            policy.idle_timeout,
            cancel_flag,
            || {
                S3nomiError::out_of_band_p2p_failed(format!(
                    "Autonomi chunk {} fetch timed out after {:?}",
                    hex::encode(addr),
                    policy.idle_timeout
                ))
            },
        )
        .await;

        match fetch_res {
            Ok(Ok(Some(bytes))) => return Ok(bytes),
            Ok(Ok(None)) => {
                last_err = Some(S3nomiError::out_of_band_p2p_failed(format!(
                    "Autonomi chunk {} not found across queried peers",
                    hex::encode(addr)
                )));
            }
            Ok(Err(e)) => {
                if e.code == S3nomiErrorCode::Cancelled
                    || e.code == S3nomiErrorCode::OutOfBandUdpBlocked
                    || e.code == S3nomiErrorCode::OutOfBandCoordinateInvalid
                {
                    return Err(e);
                }
                last_err = Some(e);
            }
            Err(timeout_or_cancel) => {
                if timeout_or_cancel.code == S3nomiErrorCode::Cancelled {
                    return Err(timeout_or_cancel);
                }
                last_err = Some(timeout_or_cancel);
            }
        }

        if attempt + 1 < attempts {
            let backoff = policy.base_backoff.saturating_mul((attempt as u32) + 1);
            sleep_cancellable(backoff, cancel_flag).await?;
        }
    }

    Err(last_err.unwrap_or_else(|| {
        S3nomiError::out_of_band_p2p_failed(format!(
            "Autonomi chunk {} retrieval exhausted {} attempts",
            hex::encode(addr),
            attempts
        ))
    }))
}

/// Appends a decrypted parent `DataMap` chunk into `serialized` after verifying `serialized.len() + decrypted.len() <= cap`
/// so `serialized` (`Zeroizing<Vec<u8>>`) can NEVER reallocate/move and leave un-zeroized bearer
/// `DataMap` bytes on the heap, then scrubs `decrypted` in place (`34.2`).
fn append_and_zeroize_parent_chunk(
    serialized: &mut Zeroizing<Vec<u8>>,
    cap: usize,
    decrypted: Bytes,
) -> Result<(), S3nomiError> {
    let next_len = match serialized.len().checked_add(decrypted.len()) {
        Some(n) if n <= cap => n,
        _ => {
            let dec_len = decrypted.len();
            zeroize_owned_bytes(decrypted);
            return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
                "Decrypted child DataMap chunks ({} + {dec_len} bytes) exceed declared parent size ({cap} bytes)",
                serialized.len()
            )));
        }
    };
    debug_assert!(next_len <= serialized.capacity());
    serialized.extend_from_slice(&decrypted);
    zeroize_owned_bytes(decrypted);
    Ok(())
}

/// Asynchronously unwraps a shrunk (`is_child()`) [`DataMap`] down to its root chunk-listing
/// `DataMap` (`!is_child()`), enforcing [`MAX_DATAMAP_CHILD_DEPTH`] (`8`),
/// [`MAX_SERIALIZED_DATAMAP_BYTES`] (`64 MiB`), bounded wave concurrency, idle timeouts, and
/// cooperative cancellation (`34.2`).
pub async fn resolve_root_datamap(
    mut current: DataMap,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<DataMap, S3nomiError> {
    let prefetch_limit = policy.prefetch_chunks.max(1);

    for _depth in 0..MAX_DATAMAP_CHILD_DEPTH {
        check_cancelled(cancel_flag)?;
        if !current.is_child() {
            return Ok(current);
        }

        let map_index = DataMapIndex::new(&current).map_err(|e| {
            S3nomiError::out_of_band_coordinate_invalid(format!("Invalid child DataMap index: {e}"))
        })?;
        let map_bytes_len = map_index.file_size();
        if map_bytes_len == 0 || map_bytes_len > MAX_SERIALIZED_DATAMAP_BYTES {
            return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
                "Invalid serialized parent DataMap size: {map_bytes_len} bytes (limit {} MiB)",
                MAX_SERIALIZED_DATAMAP_BYTES / (1024 * 1024)
            )));
        }

        let cap = usize::try_from(map_bytes_len).map_err(|_| {
            S3nomiError::object_too_large_for_buffer("Serialized parent DataMap exceeds usize")
        })?;
        let mut serialized: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        if serialized.try_reserve_exact(cap).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {cap} bytes for parent DataMap unwrap"
            )));
        }

        let infos = map_index.infos();
        let mut in_flight = FuturesOrdered::new();

        for (chunk_idx, info) in infos.iter().enumerate() {
            check_cancelled(cancel_flag)?;
            while in_flight.len() >= prefetch_limit {
                if let Some((idx, res)) = in_flight.next().await {
                    check_cancelled(cancel_flag)?;
                    let encrypted = res?;
                    let decrypted = map_index.decrypt_chunk(idx, &encrypted).map_err(|e| {
                        S3nomiError::aead_decryption_failed(format!(
                            "Failed to decrypt child DataMap chunk {idx}: {e}"
                        ))
                    })?;
                    append_and_zeroize_parent_chunk(&mut serialized, cap, decrypted)?;
                }
            }
            let addr: XorName = info.dst_hash.0;
            in_flight.push_back(async move {
                (
                    chunk_idx,
                    fetch_chunk_with_retries(addr, fetcher, policy, cancel_flag).await,
                )
            });
        }

        while let Some((idx, res)) = in_flight.next().await {
            check_cancelled(cancel_flag)?;
            let encrypted = res?;
            let decrypted = map_index.decrypt_chunk(idx, &encrypted).map_err(|e| {
                S3nomiError::aead_decryption_failed(format!(
                    "Failed to decrypt child DataMap chunk {idx}: {e}"
                ))
            })?;
            append_and_zeroize_parent_chunk(&mut serialized, cap, decrypted)?;
        }

        if (serialized.len() as u64) != map_bytes_len {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Truncated parent DataMap unwrap: expected {map_bytes_len} bytes, got {}",
                serialized.len()
            )));
        }

        // `self_encryption::shrink_data_map` serializes parent DataMaps via bincode (`DataMap::to_bytes()`);
        // fall back to UTF-8 JSON deserialization for synthetic test fixtures.
        current = DataMap::from_bytes(&serialized)
            .or_else(|_| serde_json::from_slice::<DataMap>(&serialized))
            .map_err(|_| {
                S3nomiError::out_of_band_coordinate_invalid(
                    "Failed to deserialize unwrapped parent DataMap",
                )
            })?;
    }

    if !current.is_child() {
        Ok(current)
    } else {
        Err(S3nomiError::out_of_band_coordinate_invalid(format!(
            "DataMap child nesting exceeds maximum depth ({MAX_DATAMAP_CHILD_DEPTH})"
        )))
    }
}

/// Validates `[batch_offset .. batch_offset + file_length)` against the unwrapped root
/// [`DataMapIndex`]'s total container size, returning `container_end` (`34.2`).
pub fn validate_container_window(
    index: &DataMapIndex,
    batch_offset: u64,
    file_length: u64,
) -> Result<u64, S3nomiError> {
    let container_end = batch_offset.checked_add(file_length).ok_or_else(|| {
        S3nomiError::out_of_band_coordinate_invalid("batch_offset + file_length u64 overflow")
    })?;
    let total_container_bytes = index.file_size();
    if container_end > total_container_bytes {
        return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
            "Object batch range [{batch_offset}..{container_end}) exceeds Autonomi container length {total_container_bytes}"
        )));
    }
    Ok(container_end)
}

/// Request parameters for streaming a relative subrange `[rel_range.start .. rel_range.end)` inside
/// an object slice `[batch_offset .. batch_offset + file_length)` on Autonomi (`34.2`).
pub struct OobContainerSubrangeRequest {
    pub initial_datamap: DataMap,
    pub batch_offset: u64,
    pub file_length: u64,
    pub rel_range: std::ops::Range<u64>,
}

pub(crate) struct IndexedSubrangeSpec<'a> {
    pub index: &'a DataMapIndex,
    pub batch_offset: u64,
    pub file_length: u64,
    pub rel_range: std::ops::Range<u64>,
}

/// Streams a validated `[rel_range.start .. rel_range.end)` subrange from an already-unwrapped root
/// [`DataMapIndex`], fetching **only** `index.chunks_overlapping` (`34.2`).
pub(crate) async fn stream_indexed_root_subrange_async<F>(
    spec: IndexedSubrangeSpec<'_>,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    mut on_slice: F,
) -> Result<u64, S3nomiError>
where
    F: FnMut(&[u8]) -> Result<(), S3nomiError>,
{
    let IndexedSubrangeSpec {
        index,
        batch_offset,
        file_length,
        rel_range,
    } = spec;
    check_cancelled(cancel_flag)?;
    if rel_range.start > rel_range.end || rel_range.end > file_length {
        return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
            "Requested object subrange [{}..{}) exceeds file_length {file_length}",
            rel_range.start, rel_range.end
        )));
    }
    let _ = validate_container_window(index, batch_offset, file_length)?;

    let window_start = batch_offset
        .checked_add(rel_range.start)
        .ok_or_else(|| S3nomiError::out_of_band_coordinate_invalid("window_start overflow"))?;
    let window_end = batch_offset
        .checked_add(rel_range.end)
        .ok_or_else(|| S3nomiError::out_of_band_coordinate_invalid("window_end overflow"))?;
    if window_start == window_end {
        return Ok(0);
    }

    let overlapping = index.chunks_overlapping(window_start..window_end);
    let infos = index.infos();
    let prefetch_limit = policy.prefetch_chunks.max(1);
    let mut in_flight = FuturesOrdered::new();
    let mut streamed: u64 = 0;

    let mut deliver_chunk = |chunk_idx: usize, encrypted: Bytes| -> Result<(), S3nomiError> {
        check_cancelled(cancel_flag)?;
        let decrypted = index.decrypt_chunk(chunk_idx, &encrypted).map_err(|e| {
            S3nomiError::aead_decryption_failed(format!(
                "Failed to decrypt Autonomi self_encryption chunk {chunk_idx}: {e}"
            ))
        })?;
        let span = index.chunk_range(chunk_idx);
        let slice_start_u64 = window_start.max(span.start) - span.start;
        let slice_end_u64 = window_end.min(span.end) - span.start;
        let from_res = usize::try_from(slice_start_u64)
            .map_err(|_| S3nomiError::out_of_band_coordinate_invalid("Chunk slice start overflow"));
        let to_res = usize::try_from(slice_end_u64)
            .map_err(|_| S3nomiError::out_of_band_coordinate_invalid("Chunk slice end overflow"));
        let (from, to) = match (from_res, to_res) {
            (Ok(f), Ok(t)) => (f, t),
            (Err(e), _) | (_, Err(e)) => {
                zeroize_owned_bytes(decrypted);
                return Err(e);
            }
        };
        if to > decrypted.len() || from > to {
            let dec_len = decrypted.len();
            zeroize_owned_bytes(decrypted);
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Decrypted chunk {chunk_idx} length {dec_len} shorter than expected slice [{from}..{to})"
            )));
        }
        let cb_res = if from < to {
            let res = on_slice(&decrypted[from..to]);
            if res.is_ok() {
                streamed = streamed.saturating_add((to - from) as u64);
            }
            res
        } else {
            Ok(())
        };
        zeroize_owned_bytes(decrypted);
        cb_res
    };

    for chunk_idx in overlapping {
        check_cancelled(cancel_flag)?;
        while in_flight.len() >= prefetch_limit {
            if let Some((done_idx, res)) = in_flight.next().await {
                check_cancelled(cancel_flag)?;
                let encrypted = res?;
                deliver_chunk(done_idx, encrypted)?;
            }
        }
        let addr: XorName = infos[chunk_idx].dst_hash.0;
        in_flight.push_back(async move {
            (
                chunk_idx,
                fetch_chunk_with_retries(addr, fetcher, policy, cancel_flag).await,
            )
        });
    }

    while let Some((done_idx, res)) = in_flight.next().await {
        check_cancelled(cancel_flag)?;
        let encrypted = res?;
        deliver_chunk(done_idx, encrypted)?;
    }

    let expected_len = window_end - window_start;
    if streamed != expected_len {
        return Err(S3nomiError::stream_interrupted(format!(
            "Truncated Autonomi P2P range read: expected {expected_len} bytes, received {streamed}"
        )));
    }
    Ok(streamed)
}

/// Fetches and decrypts **only** the `self_encryption` chunks overlapping
/// `[batch_offset + rel_start .. batch_offset + rel_end)` (`0 <= rel_start <= rel_end <= file_length`),
/// streaming exact sub-slices in order into `on_slice` (`34.2`).
pub async fn stream_container_subrange_async<F>(
    req: OobContainerSubrangeRequest,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
    on_slice: F,
) -> Result<u64, S3nomiError>
where
    F: FnMut(&[u8]) -> Result<(), S3nomiError>,
{
    let OobContainerSubrangeRequest {
        initial_datamap,
        batch_offset,
        file_length,
        rel_range,
    } = req;
    check_cancelled(cancel_flag)?;
    if rel_range.start > rel_range.end || rel_range.end > file_length {
        return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
            "Requested object subrange [{}..{}) exceeds file_length {file_length}",
            rel_range.start, rel_range.end
        )));
    }
    let root = resolve_root_datamap(initial_datamap, fetcher, policy, cancel_flag).await?;
    let index = DataMapIndex::new(&root).map_err(|e| {
        S3nomiError::out_of_band_coordinate_invalid(format!("Invalid root DataMap index: {e}"))
    })?;
    stream_indexed_root_subrange_async(
        IndexedSubrangeSpec {
            index: &index,
            batch_offset,
            file_length,
            rel_range,
        },
        fetcher,
        policy,
        cancel_flag,
        on_slice,
    )
    .await
}

/// Fetches a bounded `[rel_start..rel_end)` wire byte window from an Autonomi object into a
/// fallibly allocated [`Zeroizing<Vec<u8>>`] (`34.2`).
pub async fn fetch_oob_wire_range_async(
    datamap_uri: &str,
    batch_offset: u64,
    file_length: u64,
    rel_range: std::ops::Range<u64>,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    if rel_range.start > rel_range.end || rel_range.end > file_length {
        return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
            "Requested wire range [{}..{}) exceeds file_length {file_length}",
            rel_range.start, rel_range.end
        )));
    }
    let initial_dm = parse_autonomi_datamap_uri(datamap_uri)?;
    let expected_cap = usize::try_from(rel_range.end - rel_range.start).map_err(|_| {
        S3nomiError::object_too_large_for_buffer("Requested wire range exceeds usize")
    })?;
    let mut out = Zeroizing::new(Vec::new());
    if expected_cap > 0 && out.try_reserve_exact(expected_cap).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {expected_cap} bytes for Out-of-Band wire range buffer"
        )));
    }
    stream_container_subrange_async(
        OobContainerSubrangeRequest {
            initial_datamap: initial_dm,
            batch_offset,
            file_length,
            rel_range,
        },
        fetcher,
        policy,
        cancel_flag,
        |slice| {
            out.extend_from_slice(slice);
            Ok(())
        },
    )
    .await?;
    Ok(out)
}

fn csprng_uniform_index(len: usize) -> Result<usize, S3nomiError> {
    if len <= 1 {
        return Ok(0);
    }
    let range = len as u64;
    let zone = u64::MAX - (u64::MAX % range);
    let mut buf = [0u8; 8];
    loop {
        getrandom::getrandom(&mut buf)
            .map_err(|e| S3nomiError::internal(format!("CSPRNG entropy generation failed: {e}")))?;
        let candidate = u64::from_le_bytes(buf);
        if candidate < zone {
            return Ok((candidate % range) as usize);
        }
    }
}

/// Out-of-Band 1-chunk Autonomi `Verify-on-Commit` cryptographic spot-check (`38.1`).
///
/// Unwraps nested child `DataMap`s, verifies `batch_offset + file_length <= index.file_size()`,
/// selects `1` overlapping chunk uniformly at random via `getrandom`, fetches that single chunk
/// via `fetcher`, and verifies both `self_encryption::hash::content_hash(&encrypted).0 ==
/// info.dst_hash.0` and `index.decrypt_chunk(...)`.
///
/// Preserves [`S3nomiErrorCode::OutOfBandNotCommitted`], [`S3nomiErrorCode::OutOfBandUdpBlocked`],
/// and [`S3nomiErrorCode::Cancelled`] so callers can degrade offline/privacy/spooled paths cleanly,
/// while raising [`S3nomiErrorCode::ServerFakeCommitDetected`] on fabricated coordinates or
/// missing/corrupt chunk data when peers are reachable.
pub async fn verify_committed_datamap_spot_check_async(
    datamap_uri: &str,
    batch_offset: u64,
    file_length: u64,
    fetcher: &dyn ChunkFetcher,
    policy: &OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<[u8; 32], S3nomiError> {
    check_cancelled(cancel_flag)?;
    let initial_dm = match parse_autonomi_datamap_uri(datamap_uri) {
        Ok(dm) => dm,
        Err(e) if e.code == S3nomiErrorCode::OutOfBandNotCommitted => return Err(e),
        Err(e) => {
            return Err(S3nomiError::server_fake_commit_detected(format!(
                "Committed object returned malformed or fabricated Autonomi DataMap: {}",
                e.message
            )));
        }
    };

    let root = match resolve_root_datamap(initial_dm, fetcher, policy, cancel_flag).await {
        Ok(dm) => dm,
        Err(e)
            if e.code == S3nomiErrorCode::OutOfBandUdpBlocked
                || e.code == S3nomiErrorCode::Cancelled =>
        {
            return Err(e);
        }
        Err(e) => {
            return Err(S3nomiError::server_fake_commit_detected(format!(
                "Committed object failed root DataMap P2P verification: {}",
                e.message
            )));
        }
    };

    let index = DataMapIndex::new(&root).map_err(|e| {
        S3nomiError::server_fake_commit_detected(format!(
            "Committed object has invalid self_encryption DataMap table: {e}"
        ))
    })?;
    let _ = validate_container_window(&index, batch_offset, file_length).map_err(|e| {
        S3nomiError::server_fake_commit_detected(format!(
            "Committed object range exceeds Autonomi DataMap container size: {}",
            e.message
        ))
    })?;

    let infos = index.infos();
    let overlapping: std::ops::Range<usize> = if file_length > 0 {
        index.chunks_overlapping(batch_offset..batch_offset + file_length)
    } else if !infos.is_empty() {
        0..1
    } else {
        0..0
    };
    if overlapping.is_empty() {
        return Err(S3nomiError::server_fake_commit_detected(
            "Committed Autonomi DataMap covers zero chunks for declared object range",
        ));
    }

    let pick_slot = csprng_uniform_index(overlapping.len())?;
    let chunk_idx = overlapping.start + pick_slot;
    let info = infos.get(chunk_idx).ok_or_else(|| {
        S3nomiError::server_fake_commit_detected("Selected chunk index out of DataMap bounds")
    })?;
    let addr: XorName = info.dst_hash.0;

    let encrypted = match fetch_chunk_with_retries(addr, fetcher, policy, cancel_flag).await {
        Ok(bytes) => bytes,
        Err(e)
            if e.code == S3nomiErrorCode::OutOfBandUdpBlocked
                || e.code == S3nomiErrorCode::Cancelled =>
        {
            return Err(e);
        }
        Err(e) => {
            return Err(S3nomiError::server_fake_commit_detected(format!(
                "Autonomi spot-check chunk {} was missing or unretrievable on P2P network: {}",
                hex::encode(addr),
                e.message
            )));
        }
    };

    let actual_addr = self_encryption::hash::content_hash(&encrypted).0;
    if !crate::crypto_v3::ct_eq_bytes::<32>(&actual_addr, &addr) {
        zeroize_owned_bytes(encrypted);
        return Err(S3nomiError::server_fake_commit_detected(format!(
            "Autonomi spot-check chunk {} failed XorName content-hash verification",
            hex::encode(addr)
        )));
    }
    let dec_res = index.decrypt_chunk(chunk_idx, &encrypted);
    zeroize_owned_bytes(encrypted);
    match dec_res {
        Ok(decrypted) => {
            zeroize_owned_bytes(decrypted);
            Ok(addr)
        }
        Err(e) => Err(S3nomiError::server_fake_commit_detected(format!(
            "Autonomi spot-check chunk {chunk_idx} failed self_encryption verification: {e}"
        ))),
    }
}
