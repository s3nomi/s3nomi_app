//! Hierarchical `DataMap` resolution, chunk-selective range fetching via
//! `self_encryption::DataMapIndex::chunks_overlapping`, and bounded `4`-chunk (`<= 16 MiB`)
//! `Zeroizing` container cache management (`34.3`).

use crate::error::{OobWasmError, OobWasmErrorCode};
use bytes::Bytes;
use futures_util::future::{select, Either};
use futures_util::stream::{FuturesOrdered, StreamExt};
use lru::LruCache;
use self_encryption::{DataMap, DataMapIndex};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::rc::Rc;
use zeroize::{Zeroize, Zeroizing};

/// Bounded container chunk cache capacity (`4` chunks `<= 16 MiB`, never `0`) (`34.3`).
pub const OOB_WASM_CONTAINER_CACHE_CHUNKS: usize = 4;

/// Bounded concurrent WebRTC chunk fetch fan-out (`4` chunks) (`34.3`).
pub const OOB_WASM_ADAPTIVE_MAX_FETCH: usize = 4;

const _: () = {
    assert!(
        OOB_WASM_CONTAINER_CACHE_CHUNKS > 0,
        "WebRTC sidecar container chunk cache capacity must never be 0"
    );
    assert!(
        OOB_WASM_ADAPTIVE_MAX_FETCH > 0,
        "WebRTC sidecar adaptive max fetch must never be 0"
    );
};

/// Maximum recursion depth when unwrapping shrunk (`is_child()`) `DataMap`s (`34.2`, `34.3`).
pub const MAX_DATAMAP_CHILD_DEPTH: usize = 8;

/// Maximum serialized parent `DataMap` plaintext size (`64 MiB`) (`34.2`, `34.3`).
pub const MAX_SERIALIZED_DATAMAP_BYTES: u64 = 64 * 1024 * 1024;

/// Stricter maximum recursion depth when unwrapping shrunk `DataMap`s from share capsules (`35.2`).
pub const MAX_SHARE_DATAMAP_CHILD_DEPTH: usize = 4;

/// Stricter maximum serialized parent `DataMap` plaintext size (`16 MiB`) for share capsules (`35.2`).
pub const MAX_SHARE_SERIALIZED_DATAMAP_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum allowed chunk entries inside an untrusted share-capsule `DataMap` (`1,048,576`, `35.2`).
pub const MAX_SHARE_CHUNK_COUNT: usize = 1_048_576;

/// Default maximum retry attempts per Autonomi chunk fetch (`2` attempts) (`43.2`).
pub const OOB_WASM_CHUNK_MAX_ATTEMPTS: usize = 2;

/// Default linear retry backoff unit (`50ms`, `100ms`) between chunk fetch attempts (`34.3`).
pub const OOB_WASM_BASE_BACKOFF_MS: u32 = 50;

/// Per-attempt idle timeout (`20,000ms` = `20s`) before retrying or aborting a chunk fetch (`43.2`).
pub const OOB_WASM_IDLE_TIMEOUT_MS: u32 = 20_000;

/// Maximum single-call range read size (`16 MiB`) in 32-bit WASM linear memory (`34.3`).
/// Covers standard `8 MiB + 49B` `S3N\x03` wire frames up to maximum `chunk_shift == 24` (`16 MiB`).
pub const MAX_WASM_SINGLE_RANGE_READ_BYTES: usize = 16 * 1024 * 1024;

/// Maximum simultaneously open range reader handles in one browser sidecar instance (`34.3`).
pub const MAX_OPEN_OOB_RANGE_READERS: usize = 64;

pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Single-threaded async chunk-fetching & timer seam enabling both `wasm32` `ReadonlyBrowserClient`
/// execution and `< 50ms` deterministic host `cargo test` unit tests (`34.3`).
pub trait WasmChunkFetcher {
    fn fetch_chunk(
        &self,
        addr: [u8; 32],
    ) -> LocalBoxFuture<'_, Result<Option<Bytes>, OobWasmError>>;

    fn sleep_ms(&self, ms: u32) -> LocalBoxFuture<'_, ()>;

    fn evict_raw_chunk(&self, _addr: &[u8; 32]) {}
}

/// Cooperative cancellation signal (`AbortSignal` on `wasm32`, mock flag in unit tests) (`34.3`).
pub trait CancelSignal {
    fn is_cancelled(&self) -> bool;

    /// Optional future that resolves as soon as cancellation fires so mid-flight awaits abort
    /// immediately without waiting for `idle_timeout_ms`.
    fn cancelled_future(&self) -> Option<LocalBoxFuture<'_, ()>> {
        None
    }
}

/// No-op cancellation implementation when no `AbortSignal` was supplied.
pub struct NoCancel;

impl CancelSignal for NoCancel {
    #[inline]
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Configurable retry, backoff, idle-timeout, and prefetch policy (`34.3`).
#[derive(Debug, Clone, Copy)]
pub struct OobWasmRetryPolicy {
    pub max_attempts: usize,
    pub base_backoff_ms: u32,
    pub idle_timeout_ms: u32,
    pub prefetch_chunks: usize,
}

impl Default for OobWasmRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: OOB_WASM_CHUNK_MAX_ATTEMPTS,
            base_backoff_ms: OOB_WASM_BASE_BACKOFF_MS,
            idle_timeout_ms: OOB_WASM_IDLE_TIMEOUT_MS,
            prefetch_chunks: OOB_WASM_ADAPTIVE_MAX_FETCH,
        }
    }
}

#[inline]
pub fn check_cancelled(cancel: &dyn CancelSignal) -> Result<(), OobWasmError> {
    if cancel.is_cancelled() {
        return Err(OobWasmError::cancelled());
    }
    Ok(())
}

#[inline]
pub(crate) fn zeroize_owned_bytes(bytes: Bytes) {
    if let Ok(mut mut_buf) = bytes.try_into_mut() {
        mut_buf.zeroize();
    }
}

fn try_copy_into_zeroizing(src: &[u8]) -> Result<Zeroizing<Vec<u8>>, OobWasmError> {
    let mut guarded = Zeroizing::new(Vec::new());
    if guarded.try_reserve_exact(src.len()).is_err() {
        return Err(OobWasmError::too_large(format!(
            "Unable to reserve {} bytes in WASM container chunk cache",
            src.len()
        )));
    }
    guarded.extend_from_slice(src);
    Ok(guarded)
}

/// Awaits `fut` while racing both `idle_timeout_ms` and `cancel` (`AbortSignal`), aborting
/// immediately on cancellation without waiting out the `120s` idle timeout (`34.3`).
pub async fn await_with_timeout_and_cancel<'a, T>(
    fut: impl Future<Output = T> + 'a,
    idle_timeout_ms: u32,
    fetcher: &'a dyn WasmChunkFetcher,
    cancel: &'a dyn CancelSignal,
    on_timeout: impl FnOnce() -> OobWasmError,
) -> Result<T, OobWasmError> {
    check_cancelled(cancel)?;
    let timed = async {
        futures_util::pin_mut!(fut);
        let timer = fetcher.sleep_ms(idle_timeout_ms);
        futures_util::pin_mut!(timer);
        match select(fut, timer).await {
            Either::Left((out, _)) => Ok(out),
            Either::Right(((), _)) => Err(on_timeout()),
        }
    };

    if let Some(cancel_fut) = cancel.cancelled_future() {
        futures_util::pin_mut!(timed);
        futures_util::pin_mut!(cancel_fut);
        match select(timed, cancel_fut).await {
            Either::Left((res, _)) => {
                check_cancelled(cancel)?;
                res
            }
            Either::Right(((), _)) => Err(OobWasmError::cancelled()),
        }
    } else {
        let res = timed.await;
        check_cancelled(cancel)?;
        res
    }
}

async fn sleep_cancellable(
    ms: u32,
    fetcher: &dyn WasmChunkFetcher,
    cancel: &dyn CancelSignal,
) -> Result<(), OobWasmError> {
    check_cancelled(cancel)?;
    if ms == 0 {
        return Ok(());
    }
    if let Some(cancel_fut) = cancel.cancelled_future() {
        let timer = fetcher.sleep_ms(ms);
        futures_util::pin_mut!(timer);
        futures_util::pin_mut!(cancel_fut);
        match select(timer, cancel_fut).await {
            Either::Left(((), _)) => check_cancelled(cancel),
            Either::Right(((), _)) => Err(OobWasmError::cancelled()),
        }
    } else {
        let mut remaining = ms;
        while remaining > 0 {
            let step = remaining.min(10);
            fetcher.sleep_ms(step).await;
            check_cancelled(cancel)?;
            remaining = remaining.saturating_sub(step);
        }
        Ok(())
    }
}

/// Parses a committed `autonomi://...` `DataMap` URI (JSON or hex-encoded bincode) into a
/// validated [`DataMap`] without echoing secret bearer `DataMap` contents into error strings (`34.3`).
pub fn parse_autonomi_datamap_uri(raw: &str) -> Result<DataMap, OobWasmError> {
    parse_autonomi_datamap_uri_with_limits(raw, MAX_SERIALIZED_DATAMAP_BYTES, usize::MAX)
}

/// Validates chunk count and checked total chunk size prior to constructing `DataMapIndex` (`35.2`).
pub fn validate_datamap_chunk_bounds(
    data_map: &DataMap,
    max_chunks: usize,
) -> Result<(), OobWasmError> {
    let infos = data_map.infos();
    if infos.is_empty() {
        return Err(OobWasmError::coordinate_invalid(
            "self_encryption DataMap contains zero chunk entries",
        ));
    }
    if infos.len() > max_chunks {
        return Err(OobWasmError::too_large(format!(
            "DataMap chunk count ({}) exceeds safety limit ({max_chunks})",
            infos.len()
        )));
    }
    infos
        .iter()
        .try_fold(0u64, |acc, info| acc.checked_add(info.src_size as u64))
        .ok_or_else(|| {
            OobWasmError::coordinate_invalid("DataMap total chunk size arithmetic overflow")
        })?;
    Ok(())
}

/// Parses a committed `autonomi://...` `DataMap` URI with caller-specified size and chunk limits (`35.2`).
pub fn parse_autonomi_datamap_uri_with_limits(
    raw: &str,
    max_serialized_bytes: u64,
    max_chunks: usize,
) -> Result<DataMap, OobWasmError> {
    let trimmed = raw.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("spooled") {
        return Err(OobWasmError::not_committed(
            "Object is still spooled on the s3nomi gateway and has no committed Autonomi DataMap yet",
        ));
    }
    if trimmed.contains('\u{FEFF}') {
        return Err(OobWasmError::coordinate_invalid(
            "DataMap URI contains unexpected embedded BOM character",
        ));
    }
    if trimmed.starts_with("enc:") || trimmed.starts_with("raw:") {
        return Err(OobWasmError::coordinate_invalid(
            "Server-sealed datamap token cannot be resolved client-side without decrypted DataMap coordinates",
        ));
    }
    if trimmed == "autonomi://"
        || trimmed.starts_with("autonomi://datamap/")
        || trimmed.starts_with("autonomi://folder-marker/")
    {
        return Err(OobWasmError::coordinate_invalid(
            "Synthetic or empty autonomi:// URI lacks self_encryption DataMap chunk identifiers",
        ));
    }

    let body = if let Some(rest) = trimmed.strip_prefix("autonomi://") {
        rest.trim()
    } else if trimmed.starts_with('{') {
        trimmed
    } else {
        return Err(OobWasmError::coordinate_invalid(
            "DataMap coordinate must begin with 'autonomi://'",
        ));
    };

    if body.is_empty() {
        return Err(OobWasmError::coordinate_invalid(
            "DataMap URI payload is empty",
        ));
    }
    if (body.len() as u64) > max_serialized_bytes {
        return Err(OobWasmError::coordinate_invalid(format!(
            "Serialized DataMap URI ({} bytes) exceeds {} MiB safety limit",
            body.len(),
            max_serialized_bytes / (1024 * 1024)
        )));
    }

    let data_map = if body.starts_with('{') {
        serde_json::from_str::<DataMap>(body).map_err(|_| {
            OobWasmError::coordinate_invalid("Malformed JSON in autonomi:// DataMap coordinate")
        })?
    } else if body.len().is_multiple_of(2) && body.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut decoded = Zeroizing::new(Vec::new());
        if decoded.try_reserve_exact(body.len() / 2).is_err() {
            return Err(OobWasmError::too_large(
                "Unable to allocate decode buffer for hex DataMap",
            ));
        }
        decoded.resize(body.len() / 2, 0);
        hex::decode_to_slice(body, &mut decoded).map_err(|_| {
            OobWasmError::coordinate_invalid("Malformed hex in autonomi:// DataMap coordinate")
        })?;
        DataMap::from_bytes(&decoded)
            .or_else(|_| serde_json::from_slice::<DataMap>(&decoded))
            .map_err(|_| {
                OobWasmError::coordinate_invalid(
                    "Malformed binary DataMap payload in autonomi:// URI",
                )
            })?
    } else {
        return Err(OobWasmError::coordinate_invalid(
            "Unrecognized autonomi:// DataMap encoding (expected JSON object or even-length hex)",
        ));
    };

    validate_datamap_chunk_bounds(&data_map, max_chunks)?;
    let _ = DataMapIndex::new(&data_map).map_err(|e| {
        OobWasmError::coordinate_invalid(format!(
            "Invalid self_encryption DataMap chunk table: {e}"
        ))
    })?;
    Ok(data_map)
}

async fn fetch_chunk_with_retries(
    addr: [u8; 32],
    fetcher: &dyn WasmChunkFetcher,
    policy: &OobWasmRetryPolicy,
    cancel: &dyn CancelSignal,
) -> Result<Bytes, OobWasmError> {
    let attempts = policy.max_attempts.max(1);
    let mut last_err: Option<OobWasmError> = None;

    for attempt in 0..attempts {
        let fetch_res = await_with_timeout_and_cancel(
            fetcher.fetch_chunk(addr),
            policy.idle_timeout_ms,
            fetcher,
            cancel,
            || {
                OobWasmError::p2p_failed(format!(
                    "Autonomi WebRTC Direct chunk {} fetch timed out after {}ms",
                    hex::encode(addr),
                    policy.idle_timeout_ms
                ))
            },
        )
        .await;

        match fetch_res {
            Ok(Ok(Some(bytes))) => return Ok(bytes),
            Ok(Ok(None)) => {
                last_err = Some(OobWasmError::p2p_failed(format!(
                    "Autonomi chunk {} not found across queried WebRTC Direct peers",
                    hex::encode(addr)
                )));
            }
            Ok(Err(e)) => {
                if matches!(
                    e.code,
                    OobWasmErrorCode::Cancelled
                        | OobWasmErrorCode::OutOfBandUdpBlocked
                        | OobWasmErrorCode::OutOfBandCoordinateInvalid
                        | OobWasmErrorCode::InvalidEndpoint
                ) {
                    return Err(e);
                }
                last_err = Some(e);
            }
            Err(timeout_or_cancel) => {
                if timeout_or_cancel.code == OobWasmErrorCode::Cancelled {
                    return Err(timeout_or_cancel);
                }
                last_err = Some(timeout_or_cancel);
            }
        }

        if attempt + 1 < attempts {
            let backoff = policy
                .base_backoff_ms
                .saturating_mul((attempt as u32).saturating_add(1));
            sleep_cancellable(backoff, fetcher, cancel).await?;
        }
    }

    Err(last_err.unwrap_or_else(|| {
        OobWasmError::p2p_failed(format!(
            "Autonomi WebRTC Direct chunk {} retrieval exhausted {} attempts",
            hex::encode(addr),
            attempts
        ))
    }))
}

fn append_and_zeroize_parent_chunk(
    serialized: &mut Zeroizing<Vec<u8>>,
    cap: usize,
    decrypted: Bytes,
) -> Result<(), OobWasmError> {
    let next_len = match serialized.len().checked_add(decrypted.len()) {
        Some(n) if n <= cap => n,
        _ => {
            let dec_len = decrypted.len();
            zeroize_owned_bytes(decrypted);
            return Err(OobWasmError::coordinate_invalid(format!(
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
/// `DataMap`, enforcing [`MAX_DATAMAP_CHILD_DEPTH`] (`8`) and [`MAX_SERIALIZED_DATAMAP_BYTES`]
/// (`64 MiB`) with pre-reserved non-reallocating `Zeroizing` parent buffers (`34.3`).
pub async fn resolve_root_datamap(
    current: DataMap,
    fetcher: &dyn WasmChunkFetcher,
    policy: &OobWasmRetryPolicy,
    cancel: &dyn CancelSignal,
) -> Result<DataMap, OobWasmError> {
    resolve_root_datamap_with_limits(
        current,
        MAX_DATAMAP_CHILD_DEPTH,
        MAX_SERIALIZED_DATAMAP_BYTES,
        usize::MAX,
        fetcher,
        policy,
        cancel,
    )
    .await
}

/// Asynchronously unwraps a shrunk (`is_child()`) [`DataMap`] with explicit depth, serialized
/// byte, and chunk-count ceilings (`35.2`).
pub async fn resolve_root_datamap_with_limits(
    mut current: DataMap,
    max_depth: usize,
    max_serialized_bytes: u64,
    max_chunks: usize,
    fetcher: &dyn WasmChunkFetcher,
    policy: &OobWasmRetryPolicy,
    cancel: &dyn CancelSignal,
) -> Result<DataMap, OobWasmError> {
    let prefetch_limit = policy.prefetch_chunks.max(1);

    if let Some(level) = current.child() {
        if level > max_depth {
            return Err(OobWasmError::coordinate_invalid(format!(
                "DataMap child nesting level ({level}) exceeds maximum depth ({max_depth})"
            )));
        }
    }

    for _depth in 0..max_depth {
        check_cancelled(cancel)?;
        validate_datamap_chunk_bounds(&current, max_chunks)?;
        if !current.is_child() {
            return Ok(current);
        }

        let map_index = DataMapIndex::new(&current).map_err(|e| {
            OobWasmError::coordinate_invalid(format!("Invalid child DataMap index: {e}"))
        })?;
        let map_bytes_len = map_index.file_size();
        if map_bytes_len == 0 || map_bytes_len > max_serialized_bytes {
            return Err(OobWasmError::coordinate_invalid(format!(
                "Invalid serialized parent DataMap size: {map_bytes_len} bytes (limit {} MiB)",
                max_serialized_bytes / (1024 * 1024)
            )));
        }

        let cap = usize::try_from(map_bytes_len).map_err(|_| {
            OobWasmError::too_large("Serialized parent DataMap exceeds 32-bit WASM address space")
        })?;
        let mut serialized: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        if serialized.try_reserve_exact(cap).is_err() {
            return Err(OobWasmError::too_large(format!(
                "Unable to reserve {cap} bytes for parent DataMap unwrap"
            )));
        }

        let infos = map_index.infos();
        let mut in_flight = FuturesOrdered::new();

        for (chunk_idx, info) in infos.iter().enumerate() {
            check_cancelled(cancel)?;
            while in_flight.len() >= prefetch_limit {
                if let Some((idx, addr, res)) = in_flight.next().await {
                    check_cancelled(cancel)?;
                    let encrypted = res?;
                    let dec_res = map_index.decrypt_chunk(idx, &encrypted);
                    fetcher.evict_raw_chunk(&addr);
                    zeroize_owned_bytes(encrypted);
                    let decrypted = dec_res.map_err(|e| {
                        OobWasmError::p2p_failed(format!(
                            "Failed to decrypt child DataMap chunk {idx}: {e}"
                        ))
                    })?;
                    append_and_zeroize_parent_chunk(&mut serialized, cap, decrypted)?;
                }
            }
            let addr = info.dst_hash.0;
            in_flight.push_back(async move {
                (
                    chunk_idx,
                    addr,
                    fetch_chunk_with_retries(addr, fetcher, policy, cancel).await,
                )
            });
        }

        while let Some((idx, addr, res)) = in_flight.next().await {
            check_cancelled(cancel)?;
            let encrypted = res?;
            let dec_res = map_index.decrypt_chunk(idx, &encrypted);
            fetcher.evict_raw_chunk(&addr);
            zeroize_owned_bytes(encrypted);
            let decrypted = dec_res.map_err(|e| {
                OobWasmError::p2p_failed(format!(
                    "Failed to decrypt child DataMap chunk {idx}: {e}"
                ))
            })?;
            append_and_zeroize_parent_chunk(&mut serialized, cap, decrypted)?;
        }

        if (serialized.len() as u64) != map_bytes_len {
            return Err(OobWasmError::p2p_failed(format!(
                "Truncated parent DataMap unwrap: expected {map_bytes_len} bytes, got {}",
                serialized.len()
            )));
        }

        current = DataMap::from_bytes(&serialized)
            .or_else(|_| serde_json::from_slice::<DataMap>(&serialized))
            .map_err(|_| {
                OobWasmError::coordinate_invalid("Failed to deserialize unwrapped parent DataMap")
            })?;
    }

    validate_datamap_chunk_bounds(&current, max_chunks)?;
    if !current.is_child() {
        Ok(current)
    } else {
        Err(OobWasmError::coordinate_invalid(format!(
            "DataMap child nesting exceeds maximum depth ({max_depth})"
        )))
    }
}

/// Validates `[batch_offset .. batch_offset + file_length)` against the unwrapped root
/// [`DataMapIndex`]'s total container size, returning `container_end` (`34.3`).
pub fn validate_container_window(
    index: &DataMapIndex,
    batch_offset: u64,
    file_length: u64,
) -> Result<u64, OobWasmError> {
    let container_end = batch_offset.checked_add(file_length).ok_or_else(|| {
        OobWasmError::coordinate_invalid("batch_offset + file_length u64 overflow")
    })?;
    let total_container_bytes = index.file_size();
    if container_end > total_container_bytes {
        return Err(OobWasmError::coordinate_invalid(format!(
            "Object batch range [{batch_offset}..{container_end}) exceeds Autonomi container length {total_container_bytes}"
        )));
    }
    Ok(container_end)
}

/// Canonical BLAKE3 fingerprint of an unwrapped root `DataMap`'s chunk table so co-batched objects
/// referencing the same `__batch__` Autonomi container share a single `ContainerId` (`34.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContainerId([u8; 32]);

impl ContainerId {
    pub fn from_root_index(index: &DataMapIndex) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"s3nomi-oob-wasm-container-v1");
        hasher.update(&index.file_size().to_le_bytes());
        for info in index.infos() {
            hasher.update(&(info.index as u64).to_le_bytes());
            hasher.update(&info.dst_hash.0);
            hasher.update(&info.src_hash.0);
            hasher.update(&(info.src_size as u64).to_le_bytes());
        }
        Self(*hasher.finalize().as_bytes())
    }
}

#[derive(Clone)]
pub struct OobRangeReaderEntry {
    pub container_id: ContainerId,
    pub index: Rc<DataMapIndex>,
    pub batch_offset: u64,
    pub file_length: u64,
    pub seed_profile_key: String,
    pub is_blind: bool,
}

/// Stateful single-threaded sidecar registry managing open range-reader handles and the shared
/// bounded `4`-chunk (`<= 16 MiB`) `Zeroizing` container chunk LRU cache (`34.3`).
///
/// Invariant: Callers must NEVER hold a `RefCell` borrow on [`OobSidecarRegistry`] across `.await`.
pub struct OobSidecarRegistry {
    next_handle: u32,
    readers: HashMap<u32, OobRangeReaderEntry>,
    container_refcounts: HashMap<ContainerId, usize>,
    chunk_cache: LruCache<(ContainerId, usize), Zeroizing<Vec<u8>>>,
}

impl Default for OobSidecarRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl OobSidecarRegistry {
    pub fn new() -> Self {
        let cap = NonZeroUsize::new(OOB_WASM_CONTAINER_CACHE_CHUNKS).unwrap_or(NonZeroUsize::MIN);
        Self {
            next_handle: 1,
            readers: HashMap::new(),
            container_refcounts: HashMap::new(),
            chunk_cache: LruCache::new(cap),
        }
    }

    pub fn open_reader_count(&self) -> usize {
        self.readers.len()
    }

    pub fn cached_chunk_count(&self) -> usize {
        self.chunk_cache.len()
    }

    pub fn get_reader(&self, handle: u32) -> Result<OobRangeReaderEntry, OobWasmError> {
        self.readers.get(&handle).cloned().ok_or_else(|| {
            OobWasmError::coordinate_invalid(format!(
                "Out-of-band range reader handle {handle} is invalid or already closed"
            ))
        })
    }

    pub fn is_reader_open(&self, handle: u32) -> bool {
        self.readers.contains_key(&handle)
    }

    pub fn has_open_reader_for_seed_key(&self, seed_key: &str) -> bool {
        self.readers
            .values()
            .any(|entry| !entry.is_blind && entry.seed_profile_key == seed_key)
    }

    pub fn register_reader(
        &mut self,
        index: DataMapIndex,
        batch_offset: u64,
        file_length: u64,
        seed_profile_key: String,
    ) -> Result<u32, OobWasmError> {
        self.register_reader_inner(index, batch_offset, file_length, seed_profile_key, false)
    }

    pub fn register_blind_reader(
        &mut self,
        index: DataMapIndex,
        batch_offset: u64,
        file_length: u64,
    ) -> Result<u32, OobWasmError> {
        self.register_reader_inner(index, batch_offset, file_length, String::new(), true)
    }

    fn register_reader_inner(
        &mut self,
        index: DataMapIndex,
        batch_offset: u64,
        file_length: u64,
        seed_profile_key: String,
        is_blind: bool,
    ) -> Result<u32, OobWasmError> {
        if self.readers.len() >= MAX_OPEN_OOB_RANGE_READERS {
            return Err(OobWasmError::too_large(format!(
                "Too many open out-of-band range readers (limit {MAX_OPEN_OOB_RANGE_READERS})"
            )));
        }
        let _ = validate_container_window(&index, batch_offset, file_length)?;
        let container_id = ContainerId::from_root_index(&index);
        let handle = self.allocate_handle();
        *self.container_refcounts.entry(container_id).or_insert(0) += 1;
        self.readers.insert(
            handle,
            OobRangeReaderEntry {
                container_id,
                index: Rc::new(index),
                batch_offset,
                file_length,
                seed_profile_key,
                is_blind,
            },
        );
        Ok(handle)
    }

    fn allocate_handle(&mut self) -> u32 {
        loop {
            let candidate = self.next_handle;
            self.next_handle = self.next_handle.wrapping_add(1);
            if self.next_handle == 0 {
                self.next_handle = 1;
            }
            if candidate != 0 && !self.readers.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    /// Looks up a cached container chunk, refreshing its LRU position and copying only the
    /// requested `[slice_start .. slice_end)` subrange into `dest`.
    pub fn copy_cached_chunk_slice(
        &mut self,
        container_id: ContainerId,
        chunk_idx: usize,
        slice_start: usize,
        slice_end: usize,
        dest: &mut Vec<u8>,
    ) -> Result<bool, OobWasmError> {
        let Some(cached) = self.chunk_cache.get(&(container_id, chunk_idx)) else {
            return Ok(false);
        };
        if slice_end > cached.len() || slice_start > slice_end {
            return Err(OobWasmError::p2p_failed(format!(
                "Cached container chunk {chunk_idx} length ({}) is shorter than required slice [{slice_start}..{slice_end})",
                cached.len()
            )));
        }
        dest.extend_from_slice(&cached[slice_start..slice_end]);
        Ok(true)
    }

    /// Inserts a decrypted container chunk into the `4`-chunk `Zeroizing` cache ONLY if `handle` is
    /// still open (preventing zombie cache writes after a concurrent `close` / `scrub` across `.await`).
    pub fn put_cached_chunk_if_open(
        &mut self,
        handle: u32,
        container_id: ContainerId,
        chunk_idx: usize,
        plaintext: Zeroizing<Vec<u8>>,
    ) {
        if self
            .readers
            .get(&handle)
            .is_some_and(|r| r.container_id == container_id)
        {
            self.chunk_cache.put((container_id, chunk_idx), plaintext);
        }
    }

    /// Closes `handle`. When no other active reader references the same `ContainerId`, immediately
    /// removes and **zeroizes** every cached chunk for that container (`34.3`).
    pub fn close_reader(&mut self, handle: u32) -> bool {
        let Some(removed) = self.readers.remove(&handle) else {
            return false;
        };
        let should_evict_container = match self.container_refcounts.get_mut(&removed.container_id) {
            Some(rc) if *rc > 1 => {
                *rc -= 1;
                false
            }
            _ => {
                self.container_refcounts.remove(&removed.container_id);
                true
            }
        };
        if should_evict_container {
            let keys_to_purge: Vec<(ContainerId, usize)> = self
                .chunk_cache
                .iter()
                .filter_map(|(k, _)| (k.0 == removed.container_id).then_some(*k))
                .collect();
            for key in keys_to_purge {
                // Dropping the popped `Zeroizing<Vec<u8>>` scrubs all chunk bytes to 0x00.
                let _ = self.chunk_cache.pop(&key);
            }
        }
        true
    }

    /// Zeroizes all cached container chunks and closes all open reader handles (`34.3`).
    pub fn scrub_all(&mut self) {
        self.readers.clear();
        self.container_refcounts.clear();
        self.chunk_cache.clear();
    }
}

/// Coordinate parameters for opening a validated range reader inside [`OobSidecarRegistry`] (`34.3`).
pub struct OpenOobRangeReaderSpec<'a> {
    pub datamap_uri: &'a str,
    pub batch_offset: u64,
    pub file_length: u64,
    pub seed_profile_key: String,
}

/// Opens a validated range reader inside `registry` after unwrapping any hierarchical `is_child()`
/// `DataMap`s and checking `batch_offset + file_length <= index.file_size()` (`34.3`).
pub async fn open_oob_range_reader_with_fetcher(
    registry: &Rc<RefCell<OobSidecarRegistry>>,
    spec: OpenOobRangeReaderSpec<'_>,
    fetcher: &dyn WasmChunkFetcher,
    policy: &OobWasmRetryPolicy,
    cancel: &dyn CancelSignal,
) -> Result<u32, OobWasmError> {
    let OpenOobRangeReaderSpec {
        datamap_uri,
        batch_offset,
        file_length,
        seed_profile_key,
    } = spec;
    check_cancelled(cancel)?;
    {
        let reg = registry.borrow();
        if reg.open_reader_count() >= MAX_OPEN_OOB_RANGE_READERS {
            return Err(OobWasmError::too_large(format!(
                "Too many open out-of-band range readers (limit {MAX_OPEN_OOB_RANGE_READERS})"
            )));
        }
    }

    let initial_dm = parse_autonomi_datamap_uri(datamap_uri)?;
    let root_dm = resolve_root_datamap(initial_dm, fetcher, policy, cancel).await?;
    check_cancelled(cancel)?;

    let index = DataMapIndex::new(&root_dm).map_err(|e| {
        OobWasmError::coordinate_invalid(format!("Invalid unwrapped root DataMap index: {e}"))
    })?;
    let _ = validate_container_window(&index, batch_offset, file_length)?;

    registry
        .borrow_mut()
        .register_reader(index, batch_offset, file_length, seed_profile_key)
}

/// Reads `[rel_offset .. rel_offset + length)` relative to `handle`'s `[batch_offset .. batch_offset + file_length)`
/// window, fetching **only** uncached chunks in `DataMapIndex::chunks_overlapping` (`34.3`).
pub async fn read_oob_wire_range_with_fetcher(
    registry: &Rc<RefCell<OobSidecarRegistry>>,
    handle: u32,
    rel_offset: u64,
    length: u64,
    fetcher: &dyn WasmChunkFetcher,
    policy: &OobWasmRetryPolicy,
    cancel: &dyn CancelSignal,
) -> Result<Zeroizing<Vec<u8>>, OobWasmError> {
    check_cancelled(cancel)?;
    let reader = registry.borrow().get_reader(handle)?;

    let rel_end = rel_offset.checked_add(length).ok_or_else(|| {
        OobWasmError::coordinate_invalid("Relative range rel_offset + length u64 overflow")
    })?;
    if rel_end > reader.file_length {
        return Err(OobWasmError::coordinate_invalid(format!(
            "Requested relative range [{rel_offset}..{rel_end}) exceeds object file_length {}",
            reader.file_length
        )));
    }
    if length == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }

    let out_len = usize::try_from(length).map_err(|_| {
        OobWasmError::too_large("Requested range exceeds 32-bit WASM address space")
    })?;
    if out_len > MAX_WASM_SINGLE_RANGE_READ_BYTES {
        return Err(OobWasmError::too_large(format!(
            "Requested range ({out_len} bytes) exceeds {} MiB per-call WASM range ceiling; stream in <= 8 MiB frames",
            MAX_WASM_SINGLE_RANGE_READ_BYTES / (1024 * 1024)
        )));
    }

    let window_start = reader
        .batch_offset
        .checked_add(rel_offset)
        .ok_or_else(|| OobWasmError::coordinate_invalid("Container window_start overflow"))?;
    let window_end = reader
        .batch_offset
        .checked_add(rel_end)
        .ok_or_else(|| OobWasmError::coordinate_invalid("Container window_end overflow"))?;

    let mut out = Zeroizing::new(Vec::new());
    if out.try_reserve_exact(out_len).is_err() {
        return Err(OobWasmError::too_large(format!(
            "Unable to reserve {out_len} bytes for Out-of-Band wire range buffer"
        )));
    }

    let chunk_indices = reader.index.chunks_overlapping(window_start..window_end);
    if chunk_indices.is_empty() {
        return Err(OobWasmError::coordinate_invalid(format!(
            "DataMapIndex returned zero overlapping chunks for non-empty window [{window_start}..{window_end})"
        )));
    }

    let infos = reader.index.infos();
    let prefetch_limit = policy.prefetch_chunks.max(1);
    let mut cursor_idx = chunk_indices.start;

    while cursor_idx < chunk_indices.end {
        check_cancelled(cancel)?;
        if !registry.borrow().is_reader_open(handle) {
            return Err(OobWasmError::cancelled());
        }

        // Fast path: drain consecutive cache hits without spawning async fetch tasks.
        let chunk_byte_range = reader.index.chunk_range(cursor_idx);
        let copy_start = window_start.max(chunk_byte_range.start);
        let copy_end = window_end.min(chunk_byte_range.end);
        if copy_end > copy_start {
            let slice_start = usize::try_from(copy_start - chunk_byte_range.start)
                .map_err(|_| OobWasmError::coordinate_invalid("Chunk slice_start overflow"))?;
            let slice_end = usize::try_from(copy_end - chunk_byte_range.start)
                .map_err(|_| OobWasmError::coordinate_invalid("Chunk slice_end overflow"))?;
            let hit = registry.borrow_mut().copy_cached_chunk_slice(
                reader.container_id,
                cursor_idx,
                slice_start,
                slice_end,
                &mut out,
            )?;
            if hit {
                cursor_idx += 1;
                continue;
            }
        } else {
            cursor_idx += 1;
            continue;
        }

        // Collect a bounded wave of uncached chunks up to `prefetch_limit` (stopping early at any
        // already-cached chunk so we never re-fetch cached chunks).
        let mut wave_indices = Vec::with_capacity(prefetch_limit);
        {
            let reg = registry.borrow();
            let mut probe = cursor_idx;
            while probe < chunk_indices.end && wave_indices.len() < prefetch_limit {
                // Peek via `contains` so we don't perturb LRU order before reading.
                if reg.chunk_cache.contains(&(reader.container_id, probe)) {
                    break;
                }
                wave_indices.push(probe);
                probe += 1;
            }
        }

        let mut in_flight = FuturesOrdered::new();
        for &c_idx in &wave_indices {
            let info = infos.get(c_idx).ok_or_else(|| {
                OobWasmError::coordinate_invalid(format!(
                    "Overlapping chunk index {c_idx} out of bounds (len {})",
                    infos.len()
                ))
            })?;
            let addr = info.dst_hash.0;
            in_flight.push_back(async move {
                (
                    c_idx,
                    addr,
                    fetch_chunk_with_retries(addr, fetcher, policy, cancel).await,
                )
            });
        }

        while let Some((c_idx, addr, res)) = in_flight.next().await {
            check_cancelled(cancel)?;
            let encrypted = res?;
            if !registry.borrow().is_reader_open(handle) {
                fetcher.evict_raw_chunk(&addr);
                zeroize_owned_bytes(encrypted);
                return Err(OobWasmError::cancelled());
            }

            let dec_res = reader.index.decrypt_chunk(c_idx, &encrypted);
            fetcher.evict_raw_chunk(&addr);
            zeroize_owned_bytes(encrypted);
            let decrypted = dec_res.map_err(|e| {
                OobWasmError::p2p_failed(format!(
                    "Autonomi self_encryption chunk {c_idx} decryption/hash check failed: {e}"
                ))
            })?;

            let c_range = reader.index.chunk_range(c_idx);
            let c_start = window_start.max(c_range.start);
            let c_end = window_end.min(c_range.end);
            if c_end > c_start {
                let s_start = usize::try_from(c_start - c_range.start)
                    .map_err(|_| OobWasmError::coordinate_invalid("Chunk slice_start overflow"))?;
                let s_end = usize::try_from(c_end - c_range.start)
                    .map_err(|_| OobWasmError::coordinate_invalid("Chunk slice_end overflow"))?;
                if s_end > decrypted.len() {
                    let dec_len = decrypted.len();
                    zeroize_owned_bytes(decrypted);
                    return Err(OobWasmError::p2p_failed(format!(
                        "Decrypted chunk {c_idx} length ({dec_len} bytes) is shorter than expected slice end {s_end}"
                    )));
                }
                out.extend_from_slice(&decrypted[s_start..s_end]);
            }

            let guarded_chunk = try_copy_into_zeroizing(&decrypted);
            zeroize_owned_bytes(decrypted);
            if let Ok(guarded) = guarded_chunk {
                registry.borrow_mut().put_cached_chunk_if_open(
                    handle,
                    reader.container_id,
                    c_idx,
                    guarded,
                );
            }
        }

        cursor_idx += wave_indices.len();
    }

    if out.len() != out_len {
        return Err(OobWasmError::p2p_failed(format!(
            "Out-of-Band wire range read incomplete: expected {out_len} bytes, got {}",
            out.len()
        )));
    }

    Ok(out)
}

#[inline]
fn ct_eq_32_wasm(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

/// Out-of-Band 1-chunk Autonomi `Verify-on-Commit` cryptographic spot-check for Web (`38.1`).
///
/// Uses `random_u64` (sourced from `crypto.getRandomValues` in `wasm_api.rs`) to choose `1`
/// overlapping chunk uniformly across `[batch_offset .. batch_offset + file_length)`, fetches
/// that chunk via `fetcher`, and verifies both `self_encryption::hash::content_hash(&encrypted)`
/// and `index.decrypt_chunk(...)`.
///
/// Preserves [`OobWasmErrorCode::OutOfBandNotCommitted`], [`OobWasmErrorCode::OutOfBandUdpBlocked`],
/// and [`OobWasmErrorCode::Cancelled`], while raising [`OobWasmErrorCode::ServerFakeCommitDetected`]
/// on fabricated coordinates or missing/corrupt chunk data while WebRTC peers are reachable.
pub async fn verify_committed_datamap_spot_check_with_fetcher(
    datamap_json: &str,
    batch_offset: u64,
    file_length: u64,
    random_u64: u64,
    fetcher: &dyn WasmChunkFetcher,
    policy: &OobWasmRetryPolicy,
    cancel: &dyn CancelSignal,
) -> Result<[u8; 32], OobWasmError> {
    check_cancelled(cancel)?;
    let initial_dm = match parse_autonomi_datamap_uri(datamap_json) {
        Ok(dm) => dm,
        Err(e) if e.code == OobWasmErrorCode::OutOfBandNotCommitted => return Err(e),
        Err(e) => {
            return Err(OobWasmError::server_fake_commit_detected(format!(
                "Committed object returned malformed or fabricated Autonomi DataMap: {}",
                e.message
            )));
        }
    };

    let root = match resolve_root_datamap(initial_dm, fetcher, policy, cancel).await {
        Ok(dm) => dm,
        Err(e)
            if e.code == OobWasmErrorCode::OutOfBandUdpBlocked
                || e.code == OobWasmErrorCode::Cancelled =>
        {
            return Err(e);
        }
        Err(e) => {
            return Err(OobWasmError::server_fake_commit_detected(format!(
                "Committed object failed root DataMap P2P verification: {}",
                e.message
            )));
        }
    };

    let index = DataMapIndex::new(&root).map_err(|e| {
        OobWasmError::server_fake_commit_detected(format!(
            "Committed object has invalid self_encryption DataMap table: {e}"
        ))
    })?;
    let _ = validate_container_window(&index, batch_offset, file_length).map_err(|e| {
        OobWasmError::server_fake_commit_detected(format!(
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
        return Err(OobWasmError::server_fake_commit_detected(
            "Committed Autonomi DataMap covers zero chunks for declared object range",
        ));
    }

    // Lemire's fast fastrange reduction to select uniformly without bias from 64-bit entropy.
    let pick_slot = (((random_u64 as u128) * (overlapping.len() as u128)) >> 64) as usize;
    let chunk_idx = overlapping.start + pick_slot.min(overlapping.len() - 1);
    let info = infos.get(chunk_idx).ok_or_else(|| {
        OobWasmError::server_fake_commit_detected("Selected chunk index out of DataMap bounds")
    })?;
    let addr: [u8; 32] = info.dst_hash.0;

    let encrypted = match fetch_chunk_with_retries(addr, fetcher, policy, cancel).await {
        Ok(bytes) => bytes,
        Err(e)
            if e.code == OobWasmErrorCode::OutOfBandUdpBlocked
                || e.code == OobWasmErrorCode::Cancelled =>
        {
            return Err(e);
        }
        Err(e) => {
            return Err(S3nomiWasmWrap(e, &addr).into_err());
        }
    };

    let actual_addr = self_encryption::hash::content_hash(&encrypted).0;
    if !ct_eq_32_wasm(&actual_addr, &addr) {
        fetcher.evict_raw_chunk(&addr);
        zeroize_owned_bytes(encrypted);
        return Err(OobWasmError::server_fake_commit_detected(format!(
            "Autonomi spot-check chunk {} failed XorName content-hash verification",
            hex::encode(addr)
        )));
    }

    let dec_res = index.decrypt_chunk(chunk_idx, &encrypted);
    fetcher.evict_raw_chunk(&addr);
    zeroize_owned_bytes(encrypted);
    match dec_res {
        Ok(decrypted) => {
            zeroize_owned_bytes(decrypted);
            Ok(addr)
        }
        Err(e) => Err(OobWasmError::server_fake_commit_detected(format!(
            "Autonomi spot-check chunk {chunk_idx} failed self_encryption verification: {e}"
        ))),
    }
}

struct S3nomiWasmWrap<'a>(OobWasmError, &'a [u8; 32]);

impl<'a> S3nomiWasmWrap<'a> {
    fn into_err(self) -> OobWasmError {
        OobWasmError::server_fake_commit_detected(format!(
            "Autonomi spot-check chunk {} was missing or unretrievable on P2P network: {}",
            hex::encode(self.1),
            self.0.message
        ))
    }
}
