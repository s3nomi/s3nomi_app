//! `#[wasm_bindgen]` browser bindings for the standalone single-threaded `s3nomi_oob_wasm`
//! WebRTC Direct sidecar (`34.3`).

use crate::error::{
    classify_webrtc_connect_error, map_chunk_get_outcome, OobWasmError, OobWasmErrorCode,
};
use crate::reader::{
    await_with_timeout_and_cancel, parse_autonomi_datamap_uri, read_oob_wire_range_with_fetcher,
    resolve_root_datamap, validate_container_window, CancelSignal, LocalBoxFuture,
    OobSidecarRegistry, OobWasmRetryPolicy, WasmChunkFetcher, MAX_OPEN_OOB_RANGE_READERS,
    OOB_WASM_ADAPTIVE_MAX_FETCH, OOB_WASM_CONTAINER_CACHE_CHUNKS,
};
use crate::seeds::{
    resolve_effective_share_webrtc_seeds, resolve_effective_webrtc_seeds, validate_share_ice_or_sdp,
};
use crate::share_capsule::{
    stream_shared_object_with_fetcher, unseal_share_capsule_from_fragment, ShareCapsuleRegistry,
    SharePayloadMode, SharePlaintextSink,
};
use ant_core::browser::ReadonlyBrowserClient;
use bytes::Bytes;
use futures_channel::oneshot;
use gloo_timers::future::TimeoutFuture;
use js_sys::{Array, Function, Number, Promise, Uint8Array};
use self_encryption::DataMapIndex;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::AbortSignal;
use zeroize::Zeroize;

/// Maximum time (`45,000ms` = `45s`) allowed for initial WebRTC Direct bootstrap peer ICE/DTLS/PQ
/// session authentication before classifying the network as `OutOfBandUdpBlocked` (`34.3`).
const OOB_WASM_BOOTSTRAP_TIMEOUT_MS: u32 = 45_000;

struct PooledBrowserClient {
    client: Rc<ReadonlyBrowserClient>,
    bootstrapped: Cell<bool>,
    active_ops: Cell<usize>,
}

/// RAII in-flight operation lease preventing a cancelled sibling call from closing a shared
/// [`PooledBrowserClient`] while another concurrent `openOobRangeReader` / `readOobWireRange`
/// operation is actively using it (`34.3`).
struct PooledClientOpGuard {
    pooled: Rc<PooledBrowserClient>,
}

impl PooledClientOpGuard {
    fn acquire(pooled: &Rc<PooledBrowserClient>) -> Self {
        pooled
            .active_ops
            .set(pooled.active_ops.get().saturating_add(1));
        Self {
            pooled: Rc::clone(pooled),
        }
    }
}

impl Drop for PooledClientOpGuard {
    fn drop(&mut self) {
        self.pooled
            .active_ops
            .set(self.pooled.active_ops.get().saturating_sub(1));
    }
}

const MAX_BLIND_CHUNK_BYTES: usize = 4 * 1024 * 1024;

struct JsBlindChunkFetcher {
    fetch_callback: Function,
}

fn classify_blind_chunk_js_error(err: JsValue) -> OobWasmError {
    let raw = err
        .as_string()
        .or_else(|| {
            js_sys::Reflect::get(&err, &JsValue::from_str("message"))
                .ok()
                .and_then(|m| m.as_string())
        })
        .unwrap_or_else(|| "Blind gateway chunk fetch failed".to_string());
    let trimmed = raw.trim_start();
    if trimmed.starts_with("[s3nomi:cancelled]") {
        return OobWasmError::cancelled();
    }
    if trimmed.starts_with("[s3nomi:serverFakeCommitDetected]") {
        return OobWasmError::server_fake_commit_detected(raw);
    }
    if trimmed.starts_with("[s3nomi:outOfBandCoordinateInvalid]") {
        return OobWasmError::coordinate_invalid(raw);
    }
    if trimmed.starts_with("[s3nomi:aeadDecryptionFailed]") {
        return OobWasmError::aead_decryption_failed(raw);
    }
    OobWasmError::p2p_failed(raw)
}

impl WasmChunkFetcher for JsBlindChunkFetcher {
    fn fetch_chunk(
        &self,
        addr: [u8; 32],
    ) -> LocalBoxFuture<'_, Result<Option<Bytes>, OobWasmError>> {
        let hex_addr = hex::encode(addr);
        let cb = self.fetch_callback.clone();
        Box::pin(async move {
            let promise_val = cb
                .call1(&JsValue::NULL, &JsValue::from_str(&hex_addr))
                .map_err(classify_blind_chunk_js_error)?;
            let promise = promise_val.dyn_into::<Promise>().map_err(|_| {
                OobWasmError::p2p_failed("Blind chunk fetcher callback must return a Promise")
            })?;
            let val = JsFuture::from(promise)
                .await
                .map_err(classify_blind_chunk_js_error)?;
            if val.is_null() || val.is_undefined() {
                return Ok(None);
            }
            let arr = val.dyn_into::<Uint8Array>().map_err(|_| {
                OobWasmError::p2p_failed(
                    "Blind chunk fetcher callback must resolve to Uint8Array or null",
                )
            })?;
            let raw_len = arr.length();
            if raw_len == 0 {
                arr.fill(0, 0, raw_len);
                return Err(OobWasmError::server_fake_commit_detected(format!(
                    "Blind gateway returned an empty chunk for {hex_addr}"
                )));
            }
            if (raw_len as u64) > (MAX_BLIND_CHUNK_BYTES as u64) {
                arr.fill(0, 0, raw_len);
                return Err(OobWasmError::too_large(format!(
                    "Blind gateway chunk {hex_addr} exceeds 4 MiB limit ({raw_len} bytes)"
                )));
            }
            let mut buf = vec![0u8; raw_len as usize];
            arr.copy_to(&mut buf);
            arr.fill(0, 0, raw_len);
            let actual = blake3::hash(&buf);
            let mut diff: u8 = 0;
            for (a, b) in actual.as_bytes().iter().zip(addr.iter()) {
                diff |= a ^ b;
            }
            if diff != 0 {
                buf.zeroize();
                return Err(OobWasmError::server_fake_commit_detected(format!(
                    "Blind gateway chunk BLAKE3 integrity check failed for {hex_addr}"
                )));
            }
            Ok(Some(Bytes::from(buf)))
        })
    }

    fn sleep_ms(&self, ms: u32) -> LocalBoxFuture<'_, ()> {
        Box::pin(async move {
            TimeoutFuture::new(ms).await;
        })
    }
}

thread_local! {
    static OOB_REGISTRY: Rc<RefCell<OobSidecarRegistry>> =
        Rc::new(RefCell::new(OobSidecarRegistry::new()));
    static SHARE_CAPSULE_REGISTRY: Rc<RefCell<ShareCapsuleRegistry>> =
        Rc::new(RefCell::new(ShareCapsuleRegistry::new()));
    static OOB_BROWSER_CLIENTS: RefCell<HashMap<String, Rc<PooledBrowserClient>>> =
        RefCell::new(HashMap::new());
    static BLIND_FETCHERS: RefCell<HashMap<u32, Rc<dyn WasmChunkFetcher>>> =
        RefCell::new(HashMap::new());
}

fn to_js_error(err: OobWasmError) -> JsValue {
    js_sys::Error::new(&err.to_wire_string()).into()
}

/// Parses a non-negative integer from a JS `Number` (`0 ..= Number.MAX_SAFE_INTEGER`, covering up
/// to `8 PiB` >> s3nomi's `80 GiB` ceiling) or JS `BigInt`.
fn parse_nonneg_safe_u64(val: &JsValue, label: &str) -> Result<u64, OobWasmError> {
    if let Some(n) = val.as_f64() {
        if !n.is_finite() || n < 0.0 || !Number::is_safe_integer(val) {
            return Err(OobWasmError::coordinate_invalid(format!(
                "{label} must be a non-negative safe integer"
            )));
        }
        return Ok(n as u64);
    }
    if val.is_bigint() {
        return u64::try_from(val.clone()).map_err(|_| {
            OobWasmError::coordinate_invalid(format!(
                "{label} BigInt must fit in a non-negative u64"
            ))
        });
    }
    Err(OobWasmError::coordinate_invalid(format!(
        "{label} must be a non-negative safe Number or BigInt"
    )))
}

fn parse_optional_custom_seeds_js(raw: &JsValue) -> Result<Vec<String>, OobWasmError> {
    if raw.is_undefined() || raw.is_null() {
        return Ok(Vec::new());
    }
    if let Some(single) = raw.as_string() {
        return Ok(vec![single]);
    }
    if Array::is_array(raw) {
        let arr = Array::from(raw);
        let mut out = Vec::with_capacity(arr.length() as usize);
        for item in arr.iter() {
            if item.is_undefined() || item.is_null() {
                continue;
            }
            let s = item.as_string().ok_or_else(|| {
                OobWasmError::invalid_endpoint("customWebrtcSeeds array elements must be strings")
            })?;
            out.push(s);
        }
        return Ok(out);
    }
    Err(OobWasmError::invalid_endpoint(
        "customWebrtcSeeds must be undefined, null, a string, or an Array of strings",
    ))
}

struct AbortListenerGuard {
    signal: AbortSignal,
    callback: Closure<dyn FnMut()>,
}

impl Drop for AbortListenerGuard {
    fn drop(&mut self) {
        let _ = self
            .signal
            .remove_event_listener_with_callback("abort", self.callback.as_ref().unchecked_ref());
    }
}

/// Bridges an optional DOM [`AbortSignal`] to [`CancelSignal`], detaching each `"abort"` listener
/// immediately when its per-operation `select(...)` future drops (`34.3`).
struct JsAbortCancelSignal {
    signal: Option<AbortSignal>,
}

impl JsAbortCancelSignal {
    fn from_js(value: &JsValue) -> Result<Self, OobWasmError> {
        if value.is_undefined() || value.is_null() {
            return Ok(Self { signal: None });
        }
        let signal = value
            .clone()
            .dyn_into::<AbortSignal>()
            .map_err(|_| OobWasmError::coordinate_invalid("abortSignal must be an AbortSignal"))?;
        Ok(Self {
            signal: Some(signal),
        })
    }
}

impl CancelSignal for JsAbortCancelSignal {
    #[inline]
    fn is_cancelled(&self) -> bool {
        self.signal.as_ref().is_some_and(AbortSignal::aborted)
    }

    fn cancelled_future(&self) -> Option<LocalBoxFuture<'_, ()>> {
        let sig = self.signal.as_ref()?.clone();
        if sig.aborted() {
            return Some(Box::pin(async {}));
        }
        let (tx, rx) = oneshot::channel::<()>();
        let mut tx_opt = Some(tx);
        let cb = Closure::<dyn FnMut()>::new(move || {
            if let Some(sender) = tx_opt.take() {
                let _ = sender.send(());
            }
        });
        if sig
            .add_event_listener_with_callback("abort", cb.as_ref().unchecked_ref())
            .is_err()
        {
            return None;
        }
        let guard = AbortListenerGuard {
            signal: sig.clone(),
            callback: cb,
        };
        if sig.aborted() {
            drop(guard);
            return Some(Box::pin(async {}));
        }
        Some(Box::pin(async move {
            let _guard = guard;
            let _ = rx.await;
        }))
    }
}

struct AntCoreBrowserWasmFetcher {
    seed_key: String,
    pooled: Rc<PooledBrowserClient>,
}

impl WasmChunkFetcher for AntCoreBrowserWasmFetcher {
    fn fetch_chunk(
        &self,
        addr: [u8; 32],
    ) -> LocalBoxFuture<'_, Result<Option<Bytes>, OobWasmError>> {
        Box::pin(async move {
            let was_bootstrapped = self.pooled.bootstrapped.get();
            let raw_res = self
                .pooled
                .client
                .client()
                .chunk_get(&addr)
                .await
                .map(|opt| opt.map(|c| c.content));
            let connected = self.pooled.client.connected_peer_count();
            match map_chunk_get_outcome(raw_res, was_bootstrapped, connected) {
                Ok(Some(content)) => {
                    self.pooled.bootstrapped.set(true);
                    Ok(Some(content))
                }
                Ok(None) => Ok(None),
                Err(err) => {
                    if err.code == OobWasmErrorCode::OutOfBandUdpBlocked {
                        evict_pooled_browser_client(&self.seed_key, &self.pooled);
                    }
                    Err(err)
                }
            }
        })
    }

    fn sleep_ms(&self, ms: u32) -> LocalBoxFuture<'_, ()> {
        Box::pin(async move {
            TimeoutFuture::new(ms).await;
        })
    }

    fn evict_raw_chunk(&self, addr: &[u8; 32]) {
        self.pooled.client.remove_cached_chunk(addr);
    }
}

fn sweep_idle_other_seed_profiles(keep_key: &str) {
    let stale: Vec<Rc<PooledBrowserClient>> = OOB_BROWSER_CLIENTS.with(|map| {
        let mut guard = map.borrow_mut();
        let keys_to_evict: Vec<String> = guard
            .iter()
            .filter(|(k, entry)| {
                k.as_str() != keep_key
                    && entry.active_ops.get() == 0
                    && !OOB_REGISTRY.with(|reg| reg.borrow().has_open_reader_for_seed_key(k))
                    && !SHARE_CAPSULE_REGISTRY.with(|reg| reg.borrow().has_open_for_seed_key(k))
            })
            .map(|(k, _)| k.clone())
            .collect();
        keys_to_evict
            .into_iter()
            .filter_map(|k| guard.remove(&k))
            .collect()
    });
    for entry in stale {
        entry.client.scrub_and_close();
    }
}

fn get_or_create_pooled_browser_client_with_key(
    key: String,
    seeds: &[String],
) -> Result<(String, Rc<PooledBrowserClient>), OobWasmError> {
    sweep_idle_other_seed_profiles(&key);
    let existing = OOB_BROWSER_CLIENTS.with(|map| map.borrow().get(&key).cloned());
    if let Some(found) = existing {
        if !found.bootstrapped.get()
            || found.client.connected_peer_count() > 0
            || found.active_ops.get() > 0
        {
            return Ok((key, found));
        }
        // Previously bootstrapped client lost 100% of authenticated peer connections with no
        // concurrent operation in flight; evict it so stale 30-minute `EndpointFailureCache`
        // entries cannot poison fresh reconnect attempts.
        evict_pooled_browser_client(&key, &found);
    }

    let client = ReadonlyBrowserClient::new(
        seeds,
        OOB_WASM_CONTAINER_CACHE_CHUNKS,
        OOB_WASM_ADAPTIVE_MAX_FETCH,
    )
    .map_err(|e| {
        OobWasmError::invalid_endpoint(format!("Failed to initialize WebRTC client: {e}"))
    })?;

    let entry = Rc::new(PooledBrowserClient {
        client: Rc::new(client),
        bootstrapped: Cell::new(false),
        active_ops: Cell::new(0),
    });
    OOB_BROWSER_CLIENTS.with(|map| {
        map.borrow_mut().insert(key.clone(), Rc::clone(&entry));
    });
    Ok((key, entry))
}

fn evict_pooled_browser_client(seed_key: &str, expected: &Rc<PooledBrowserClient>) {
    let removed = OOB_BROWSER_CLIENTS.with(|map| {
        let mut guard = map.borrow_mut();
        if guard
            .get(seed_key)
            .is_some_and(|cur| Rc::ptr_eq(cur, expected))
        {
            guard.remove(seed_key)
        } else {
            None
        }
    });
    if let Some(entry) = removed {
        entry.client.scrub_and_close();
    }
}

fn evict_pooled_browser_client_if_idle_and_disconnected(
    seed_key: &str,
    pooled: &Rc<PooledBrowserClient>,
) {
    if pooled.active_ops.get() == 0
        && pooled.client.connected_peer_count() == 0
        && !OOB_REGISTRY.with(|reg| reg.borrow().has_open_reader_for_seed_key(seed_key))
        && !SHARE_CAPSULE_REGISTRY.with(|reg| reg.borrow().has_open_for_seed_key(seed_key))
    {
        evict_pooled_browser_client(seed_key, pooled);
    }
}

async fn acquire_bootstrapped_browser_client_with_key(
    pool_key: String,
    seeds: &[String],
    cancel: &JsAbortCancelSignal,
) -> Result<
    (
        String,
        Rc<PooledBrowserClient>,
        AntCoreBrowserWasmFetcher,
        PooledClientOpGuard,
    ),
    OobWasmError,
> {
    let (seed_key, pooled) = get_or_create_pooled_browser_client_with_key(pool_key, seeds)?;
    let op_guard = PooledClientOpGuard::acquire(&pooled);
    let fetcher = AntCoreBrowserWasmFetcher {
        seed_key: seed_key.clone(),
        pooled: Rc::clone(&pooled),
    };
    if pooled.bootstrapped.get() && pooled.client.connected_peer_count() > 0 {
        return Ok((seed_key, pooled, fetcher, op_guard));
    }
    pooled.bootstrapped.set(false);

    let res = await_with_timeout_and_cancel(
        pooled.client.ensure_connected(),
        OOB_WASM_BOOTSTRAP_TIMEOUT_MS,
        &fetcher,
        cancel,
        || {
            OobWasmError::udp_blocked(format!(
                "Timed out after {}ms waiting for Autonomi WebRTC Direct ICE/DTLS bootstrap handshake",
                OOB_WASM_BOOTSTRAP_TIMEOUT_MS
            ))
        },
    )
    .await;

    match res {
        Ok(Ok(())) => {
            pooled.bootstrapped.set(true);
            Ok((seed_key, pooled, fetcher, op_guard))
        }
        Ok(Err(raw_err)) => {
            drop(op_guard);
            evict_pooled_browser_client(&seed_key, &pooled);
            Err(classify_webrtc_connect_error(&raw_err))
        }
        Err(timeout_or_cancel) => {
            drop(op_guard);
            if timeout_or_cancel.code == OobWasmErrorCode::Cancelled {
                evict_pooled_browser_client_if_idle_and_disconnected(&seed_key, &pooled);
            } else {
                evict_pooled_browser_client(&seed_key, &pooled);
            }
            Err(timeout_or_cancel)
        }
    }
}

async fn acquire_bootstrapped_browser_client(
    seeds: &[String],
    cancel: &JsAbortCancelSignal,
) -> Result<
    (
        String,
        Rc<PooledBrowserClient>,
        AntCoreBrowserWasmFetcher,
        PooledClientOpGuard,
    ),
    OobWasmError,
> {
    acquire_bootstrapped_browser_client_with_key(seeds.join("\n"), seeds, cancel).await
}

async fn acquire_bootstrapped_share_browser_client(
    seeds: &[String],
    cancel: &JsAbortCancelSignal,
) -> Result<
    (
        String,
        Rc<PooledBrowserClient>,
        AntCoreBrowserWasmFetcher,
        PooledClientOpGuard,
    ),
    OobWasmError,
> {
    let pool_key = format!("share:{}", seeds.join("\n"));
    acquire_bootstrapped_browser_client_with_key(pool_key, seeds, cancel).await
}

/// Opens a chunk-selective Out-of-Band Autonomi WebRTC Direct range reader (`34.3`).
///
/// - Validates `datamap_json` (`"spooled"` -> `[s3nomi:outOfBandNotCommitted]`, malformed ->
///   `[s3nomi:outOfBandCoordinateInvalid]`) and `custom_webrtc_seeds` (`[s3nomi:invalidEndpoint]`)
///   before opening any `RTCPeerConnection`.
/// - Bootstraps certificate-pinned WebRTC Direct peers (`bundled_bootstrap_seeds()?.webrtc` by
///   default), failing with `[s3nomi:outOfBandUdpBlocked]` when 100% of WebRTC peers fail ICE/DTLS
///   handshake so `s3nomi_app` can fall back cleanly to gateway HTTP `Range` `GetObject`.
/// - Unwraps hierarchical `is_child()` `DataMap`s (`MAX_DATAMAP_CHILD_DEPTH = 8`,
///   `MAX_SERIALIZED_DATAMAP_BYTES = 64 MiB`), validates `batch_offset + file_length <= index.file_size()`,
///   and registers a reader handle sharing the bounded `4`-chunk (`<= 16 MiB`) `Zeroizing`
///   container cache across co-batched folder reads.
#[wasm_bindgen(js_name = openOobRangeReader)]
pub async fn open_oob_range_reader(
    datamap_json: String,
    batch_offset: JsValue,
    file_length: JsValue,
    custom_webrtc_seeds: JsValue,
    abort_signal: JsValue,
) -> Result<u32, JsValue> {
    open_oob_range_reader_inner(
        &datamap_json,
        &batch_offset,
        &file_length,
        &custom_webrtc_seeds,
        &abort_signal,
    )
    .await
    .map_err(to_js_error)
}

async fn open_oob_range_reader_inner(
    datamap_json: &str,
    batch_offset_js: &JsValue,
    file_length_js: &JsValue,
    custom_webrtc_seeds_js: &JsValue,
    abort_signal_js: &JsValue,
) -> Result<u32, OobWasmError> {
    let cancel = JsAbortCancelSignal::from_js(abort_signal_js)?;
    if cancel.is_cancelled() {
        return Err(OobWasmError::cancelled());
    }

    let open_count = OOB_REGISTRY.with(|reg| reg.borrow().open_reader_count());
    if open_count >= MAX_OPEN_OOB_RANGE_READERS {
        return Err(OobWasmError::too_large(format!(
            "Too many open out-of-band range readers (limit {MAX_OPEN_OOB_RANGE_READERS})"
        )));
    }

    let batch_offset = parse_nonneg_safe_u64(batch_offset_js, "batchOffset")?;
    let file_length = parse_nonneg_safe_u64(file_length_js, "fileLength")?;
    let initial_dm = parse_autonomi_datamap_uri(datamap_json)?;

    // Fast upfront window check when `initial_dm` is already a root DataMap so invalid coordinates
    // fail before opening WebRTC sockets.
    if !initial_dm.is_child() {
        let pre_index = DataMapIndex::new(&initial_dm)
            .map_err(|e| OobWasmError::coordinate_invalid(format!("Invalid DataMap index: {e}")))?;
        let _ = validate_container_window(&pre_index, batch_offset, file_length)?;
    }

    let raw_seeds = parse_optional_custom_seeds_js(custom_webrtc_seeds_js)?;
    let effective_seeds = resolve_effective_webrtc_seeds(&raw_seeds)?;

    #[cfg(s3nomi_it_hooks)]
    if it_hooks::is_mock_active() {
        let fetcher = it_hooks::ItMockWasmFetcher;
        let policy = it_hooks::current_retry_policy();
        let registry = OOB_REGISTRY.with(Rc::clone);
        let root_dm = resolve_root_datamap(initial_dm, &fetcher, &policy, &cancel).await?;
        if cancel.is_cancelled() {
            return Err(OobWasmError::cancelled());
        }
        let index = DataMapIndex::new(&root_dm).map_err(|e| {
            OobWasmError::coordinate_invalid(format!("Invalid unwrapped root DataMap index: {e}"))
        })?;
        let _ = validate_container_window(&index, batch_offset, file_length)?;
        return registry.borrow_mut().register_reader(
            index,
            batch_offset,
            file_length,
            effective_seeds.join("\n"),
        );
    }

    let (seed_key, pooled, fetcher, op_guard) =
        acquire_bootstrapped_browser_client(&effective_seeds, &cancel).await?;

    let policy = OobWasmRetryPolicy::default();
    let root_dm = match resolve_root_datamap(initial_dm, &fetcher, &policy, &cancel).await {
        Ok(dm) => dm,
        Err(err) => {
            drop(op_guard);
            if err.code == OobWasmErrorCode::Cancelled {
                evict_pooled_browser_client_if_idle_and_disconnected(&seed_key, &pooled);
            }
            return Err(err);
        }
    };
    if cancel.is_cancelled() {
        drop(op_guard);
        evict_pooled_browser_client_if_idle_and_disconnected(&seed_key, &pooled);
        return Err(OobWasmError::cancelled());
    }
    let index = DataMapIndex::new(&root_dm).map_err(|e| {
        OobWasmError::coordinate_invalid(format!("Invalid unwrapped root DataMap index: {e}"))
    })?;
    let _ = validate_container_window(&index, batch_offset, file_length)?;

    let handle = OOB_REGISTRY.with(|reg| {
        reg.borrow_mut()
            .register_reader(index, batch_offset, file_length, seed_key)
    })?;
    drop(op_guard);
    Ok(handle)
}

/// Opens a chunk-selective range reader backed by a JS-provided object-blind HTTPS chunk fetcher
/// calling SigV4-authenticated `GET /_s3nomi/chunks/{xorname_hex}`.
///
/// Bypasses WebRTC Direct and `ICE_GATHERING_TURN` completely so it operates safely under
/// `Privacy Proxy Read` (default on Web Vault) or when outbound UDP is blocked, while reusing
/// `resolve_root_datamap`, `DataMapIndex::chunks_overlapping`, `self_encryption` verification, and
/// the bounded `4`-chunk (`<= 16 MiB`) `Zeroizing` container cache.
#[wasm_bindgen(js_name = openBlindChunkRangeReader)]
pub async fn open_blind_chunk_range_reader(
    datamap_json: String,
    batch_offset: JsValue,
    file_length: JsValue,
    fetch_chunk_fn: Function,
    abort_signal: JsValue,
) -> Result<u32, JsValue> {
    open_blind_chunk_range_reader_inner(
        &datamap_json,
        &batch_offset,
        &file_length,
        fetch_chunk_fn,
        &abort_signal,
    )
    .await
    .map_err(to_js_error)
}

async fn open_blind_chunk_range_reader_inner(
    datamap_json: &str,
    batch_offset_js: &JsValue,
    file_length_js: &JsValue,
    fetch_chunk_fn: Function,
    abort_signal_js: &JsValue,
) -> Result<u32, OobWasmError> {
    let cancel = JsAbortCancelSignal::from_js(abort_signal_js)?;
    if cancel.is_cancelled() {
        return Err(OobWasmError::cancelled());
    }
    let open_count = OOB_REGISTRY.with(|reg| reg.borrow().open_reader_count());
    if open_count >= MAX_OPEN_OOB_RANGE_READERS {
        return Err(OobWasmError::too_large(format!(
            "Too many open out-of-band range readers (limit {MAX_OPEN_OOB_RANGE_READERS})"
        )));
    }
    let batch_offset = parse_nonneg_safe_u64(batch_offset_js, "batchOffset")?;
    let file_length = parse_nonneg_safe_u64(file_length_js, "fileLength")?;
    let initial_dm = parse_autonomi_datamap_uri(datamap_json)?;
    if !initial_dm.is_child() {
        let pre_index = DataMapIndex::new(&initial_dm)
            .map_err(|e| OobWasmError::coordinate_invalid(format!("Invalid DataMap index: {e}")))?;
        let _ = validate_container_window(&pre_index, batch_offset, file_length)?;
    }

    let fetcher: Rc<dyn WasmChunkFetcher> = Rc::new(JsBlindChunkFetcher {
        fetch_callback: fetch_chunk_fn,
    });
    let policy = OobWasmRetryPolicy::default();
    let root_dm = resolve_root_datamap(initial_dm, fetcher.as_ref(), &policy, &cancel).await?;
    if cancel.is_cancelled() {
        return Err(OobWasmError::cancelled());
    }
    let index = DataMapIndex::new(&root_dm).map_err(|e| {
        OobWasmError::coordinate_invalid(format!("Invalid unwrapped root DataMap index: {e}"))
    })?;
    let _ = validate_container_window(&index, batch_offset, file_length)?;

    let handle = OOB_REGISTRY.with(|reg| {
        reg.borrow_mut()
            .register_blind_reader(index, batch_offset, file_length)
    })?;
    BLIND_FETCHERS.with(|map| {
        map.borrow_mut().insert(handle, fetcher);
    });
    Ok(handle)
}

/// Fetches `[relOffset .. relOffset + length)` of the object slice registered under `handle`,
/// retrieving **only** `DataMapIndex::chunks_overlapping` over certificate-pinned WebRTC Direct and
/// returning a JS `Uint8Array` (`34.3`).
#[wasm_bindgen(js_name = readOobWireRange)]
pub async fn read_oob_wire_range(
    handle: u32,
    rel_offset: JsValue,
    length: JsValue,
    abort_signal: JsValue,
) -> Result<Uint8Array, JsValue> {
    read_oob_wire_range_inner(handle, &rel_offset, &length, &abort_signal)
        .await
        .map_err(to_js_error)
}

async fn read_oob_wire_range_inner(
    handle: u32,
    rel_offset_js: &JsValue,
    length_js: &JsValue,
    abort_signal_js: &JsValue,
) -> Result<Uint8Array, OobWasmError> {
    let cancel = JsAbortCancelSignal::from_js(abort_signal_js)?;
    if cancel.is_cancelled() {
        return Err(OobWasmError::cancelled());
    }

    let rel_offset = parse_nonneg_safe_u64(rel_offset_js, "relOffset")?;
    let length = parse_nonneg_safe_u64(length_js, "length")?;
    let registry = OOB_REGISTRY.with(Rc::clone);
    let reader = registry.borrow().get_reader(handle)?;

    #[cfg(s3nomi_it_hooks)]
    if it_hooks::is_mock_active() {
        let fetcher = it_hooks::ItMockWasmFetcher;
        let policy = it_hooks::current_retry_policy();
        let bytes = read_oob_wire_range_with_fetcher(
            &registry, handle, rel_offset, length, &fetcher, &policy, &cancel,
        )
        .await?;
        let out = Uint8Array::from(bytes.as_slice());
        drop(bytes);
        return Ok(out);
    }

    if reader.is_blind {
        let fetcher = BLIND_FETCHERS
            .with(|map| map.borrow().get(&handle).cloned())
            .ok_or_else(|| {
                OobWasmError::coordinate_invalid(format!(
                    "Blind chunk fetcher for reader handle {handle} is no longer available"
                ))
            })?;
        let policy = OobWasmRetryPolicy::default();
        let bytes = read_oob_wire_range_with_fetcher(
            &registry,
            handle,
            rel_offset,
            length,
            fetcher.as_ref(),
            &policy,
            &cancel,
        )
        .await?;
        let out = Uint8Array::from(bytes.as_slice());
        drop(bytes);
        return Ok(out);
    }

    let seeds: Vec<String> = reader
        .seed_profile_key
        .lines()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let (_seed_key, _pooled, fetcher, _op_guard) =
        acquire_bootstrapped_browser_client(&seeds, &cancel).await?;

    let policy = OobWasmRetryPolicy::default();
    let bytes = read_oob_wire_range_with_fetcher(
        &registry, handle, rel_offset, length, &fetcher, &policy, &cancel,
    )
    .await?;
    let out = Uint8Array::from(bytes.as_slice());
    // Deterministically scrub the WASM linear-memory staging buffer before returning to JS.
    drop(bytes);
    Ok(out)
}

fn web_csprng_u64() -> Result<u64, OobWasmError> {
    let global = js_sys::global();
    let crypto_val = js_sys::Reflect::get(&global, &JsValue::from_str("crypto")).map_err(|_| {
        OobWasmError::p2p_failed("Web Crypto API (globalThis.crypto) is unavailable")
    })?;
    if crypto_val.is_undefined() || crypto_val.is_null() {
        return Err(OobWasmError::p2p_failed(
            "Web Crypto API (globalThis.crypto) is unavailable",
        ));
    }
    let get_random = js_sys::Reflect::get(&crypto_val, &JsValue::from_str("getRandomValues"))
        .map_err(|_| {
            OobWasmError::p2p_failed("Web Crypto crypto.getRandomValues is unavailable")
        })?;
    let func = get_random.dyn_ref::<js_sys::Function>().ok_or_else(|| {
        OobWasmError::p2p_failed("Web Crypto crypto.getRandomValues is not callable")
    })?;
    let arr = Uint8Array::new_with_length(8);
    func.call1(&crypto_val, &arr)
        .map_err(|_| OobWasmError::p2p_failed("Web Crypto crypto.getRandomValues failed"))?;
    let mut bytes = [0u8; 8];
    arr.copy_to(&mut bytes);
    Ok(u64::from_le_bytes(bytes))
}

/// Performs Out-of-Band 1-chunk Autonomi `Verify-on-Commit` cryptographic spot-checking over
/// WebRTC Direct (`38.1`), returning one of:
/// - `"spooledPendingCommit"` if `datamapJson` is empty or `"spooled"`;
/// - `"skippedPrivacyProxyActive"` if `privacyProxyActive` is `true`;
/// - `"committedUnverifiedNoUdp"` if WebRTC P2P peers fail ICE/DTLS (`OutOfBandUdpBlocked`); or
/// - `"verifiedViaOutOfBandP2p"` when 1 CSPRNG-chosen chunk passes `XorName` + `self_encryption`
///   verification;
/// and rejecting with `[s3nomi:serverFakeCommitDetected]` if coordinates or P2P chunk data fail.
#[wasm_bindgen(js_name = verifyCommittedDatamapSpotCheck)]
pub async fn verify_committed_datamap_spot_check(
    datamap_json: String,
    batch_offset: JsValue,
    file_length: JsValue,
    privacy_proxy_active: bool,
    custom_webrtc_seeds: JsValue,
    abort_signal: JsValue,
) -> Result<String, JsValue> {
    verify_committed_datamap_spot_check_inner(
        &datamap_json,
        &batch_offset,
        &file_length,
        privacy_proxy_active,
        &custom_webrtc_seeds,
        &abort_signal,
    )
    .await
    .map_err(to_js_error)
}

async fn verify_committed_datamap_spot_check_inner(
    datamap_json: &str,
    batch_offset_js: &JsValue,
    file_length_js: &JsValue,
    privacy_proxy_active: bool,
    custom_webrtc_seeds_js: &JsValue,
    abort_signal_js: &JsValue,
) -> Result<String, OobWasmError> {
    let cancel = JsAbortCancelSignal::from_js(abort_signal_js)?;
    if cancel.is_cancelled() {
        return Err(OobWasmError::cancelled());
    }
    let trimmed_dm = datamap_json.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    if trimmed_dm.is_empty() || trimmed_dm.eq_ignore_ascii_case("spooled") {
        return Ok("spooledPendingCommit".to_string());
    }
    if privacy_proxy_active {
        return Ok("skippedPrivacyProxyActive".to_string());
    }

    let batch_offset = parse_nonneg_safe_u64(batch_offset_js, "batchOffset")?;
    let file_length = parse_nonneg_safe_u64(file_length_js, "fileLength")?;
    let rng = web_csprng_u64()?;

    #[cfg(s3nomi_it_hooks)]
    if it_hooks::is_mock_active() {
        let fetcher = it_hooks::ItMockWasmFetcher;
        let policy = it_hooks::current_retry_policy();
        match crate::reader::verify_committed_datamap_spot_check_with_fetcher(
            trimmed_dm,
            batch_offset,
            file_length,
            rng,
            &fetcher,
            &policy,
            &cancel,
        )
        .await
        {
            Ok(_) => return Ok("verifiedViaOutOfBandP2p".to_string()),
            Err(e) if e.code == OobWasmErrorCode::OutOfBandNotCommitted => {
                return Ok("spooledPendingCommit".to_string())
            }
            Err(e) if e.code == OobWasmErrorCode::OutOfBandUdpBlocked => {
                return Ok("committedUnverifiedNoUdp".to_string())
            }
            Err(e) => return Err(e),
        }
    }

    let raw_seeds = parse_optional_custom_seeds_js(custom_webrtc_seeds_js)?;
    let effective_seeds = resolve_effective_webrtc_seeds(&raw_seeds)?;
    let (_seed_key, _pooled, fetcher, _op_guard) =
        match acquire_bootstrapped_browser_client(&effective_seeds, &cancel).await {
            Ok(tuple) => tuple,
            Err(e) if e.code == OobWasmErrorCode::OutOfBandUdpBlocked => {
                return Ok("committedUnverifiedNoUdp".to_string());
            }
            Err(e) => return Err(e),
        };

    let policy = OobWasmRetryPolicy::default();
    match crate::reader::verify_committed_datamap_spot_check_with_fetcher(
        trimmed_dm,
        batch_offset,
        file_length,
        rng,
        &fetcher,
        &policy,
        &cancel,
    )
    .await
    {
        Ok(_) => Ok("verifiedViaOutOfBandP2p".to_string()),
        Err(e) if e.code == OobWasmErrorCode::OutOfBandNotCommitted => {
            Ok("spooledPendingCommit".to_string())
        }
        Err(e) if e.code == OobWasmErrorCode::OutOfBandUdpBlocked => {
            Ok("committedUnverifiedNoUdp".to_string())
        }
        Err(e) => Err(e),
    }
}

/// Returns the validated `fileLength` (as an exact JS safe integer `Number`) for an open `handle`.
#[wasm_bindgen(js_name = oobReaderFileLength)]
pub fn oob_reader_file_length(handle: u32) -> Result<f64, JsValue> {
    OOB_REGISTRY
        .with(|reg| reg.borrow().get_reader(handle))
        .map(|r| r.file_length as f64)
        .map_err(to_js_error)
}

/// Closes `handle` and zeroizes & releases its container's cached chunks when no sibling co-batched
/// reader handle remains open on that container (`34.3`).
#[wasm_bindgen(js_name = closeOobRangeReader)]
pub fn close_oob_range_reader(handle: u32) -> bool {
    BLIND_FETCHERS.with(|map| {
        map.borrow_mut().remove(&handle);
    });
    let (closed, remaining_open) = OOB_REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let closed = r.close_reader(handle);
        (closed, r.open_reader_count())
    });
    if closed && remaining_open == 0 {
        let idle_clients: Vec<Rc<PooledBrowserClient>> = OOB_BROWSER_CLIENTS.with(|map| {
            map.borrow()
                .values()
                .filter(|entry| entry.active_ops.get() == 0)
                .cloned()
                .collect()
        });
        for entry in idle_clients {
            entry.client.clear_chunk_cache();
        }
    }
    closed
}

/// Returns the deterministic 32-bit FNV-1a source hash embedded at compile time so
/// `./tool/dev.sh verify-web-pkg` and `test/repo_hygiene_test.dart` immediately detect stale
/// `web/pkg-oob/s3nomi_oob_wasm_bg.wasm` binaries (`34.3`).
#[wasm_bindgen(js_name = s3nomi_oob_get_rust_content_hash)]
pub fn s3nomi_oob_get_rust_content_hash() -> i32 {
    crate::S3NOMI_OOB_RUST_CONTENT_HASH
}

/// Unconditionally zeroizes all open reader handles, all open share capsule handles, all
/// `4`-chunk container caches, and closes all pooled WebRTC Direct `RTCPeerConnection` associations (`34.3`, `35.2`).
#[wasm_bindgen(js_name = scrubOobWebrtcCaches)]
pub fn scrub_oob_webrtc_caches() {
    BLIND_FETCHERS.with(|map| map.borrow_mut().clear());
    let oob_reg = OOB_REGISTRY.with(Rc::clone);
    SHARE_CAPSULE_REGISTRY.with(|reg| reg.borrow_mut().scrub_all(&oob_reg));
    oob_reg.borrow_mut().scrub_all();
    let drained: Vec<Rc<PooledBrowserClient>> =
        OOB_BROWSER_CLIENTS.with(|map| map.borrow_mut().drain().map(|(_, v)| v).collect());
    for entry in drained {
        entry.client.scrub_and_close();
    }
}

struct JsChunkCallbackSink {
    callback: Function,
}

impl SharePlaintextSink for JsChunkCallbackSink {
    fn emit_chunk<'a>(
        &'a mut self,
        chunk: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<(), OobWasmError>> {
        Box::pin(async move {
            let arr = Uint8Array::from(chunk);
            let ret = self
                .callback
                .call1(&JsValue::UNDEFINED, &arr)
                .map_err(|err| {
                    let msg = err.as_string().unwrap_or_else(|| {
                        "Share download sink callback threw an error".to_string()
                    });
                    OobWasmError::stream_interrupted(msg)
                })?;
            let is_thenable = ret.is_instance_of::<Promise>()
                || (ret.is_object()
                    && js_sys::Reflect::get(&ret, &JsValue::from_str("then"))
                        .is_ok_and(|t| t.is_function()));
            if is_thenable {
                let promise = Promise::resolve(&ret);
                JsFuture::from(promise).await.map_err(|err| {
                    let msg = err
                        .as_string()
                        .unwrap_or_else(|| "Async download sink rejected".to_string());
                    OobWasmError::stream_interrupted(msg)
                })?;
            }
            Ok(())
        })
    }
}

/// Probes pinned WebRTC Direct bootstrap seed reachability (`>= 1` `HELLO`) **before** issuing
/// a capsule-burning `GET /_s3nomi/shares/{share_id}` on `max_opens = 1` links (`43.2`).
///
/// Returns `Ok(true)` when at least one WebRTC Direct seed completes handshake, `Ok(false)` on
/// `OutOfBandUdpBlocked`, and propagates cancellation/seed-validation errors.
#[wasm_bindgen(js_name = probeShareWebrtcReachability)]
pub async fn probe_share_webrtc_reachability(
    abort_signal: JsValue,
    custom_webrtc_seeds: JsValue,
) -> Result<bool, JsValue> {
    probe_share_webrtc_reachability_inner(&abort_signal, &custom_webrtc_seeds)
        .await
        .map_err(to_js_error)
}

async fn probe_share_webrtc_reachability_inner(
    abort_signal_js: &JsValue,
    custom_webrtc_seeds_js: &JsValue,
) -> Result<bool, OobWasmError> {
    let cancel = JsAbortCancelSignal::from_js(abort_signal_js)?;
    if cancel.is_cancelled() {
        return Err(OobWasmError::cancelled());
    }
    let raw_seeds = parse_optional_custom_seeds_js(custom_webrtc_seeds_js)?;
    let effective_seeds = resolve_effective_share_webrtc_seeds(&raw_seeds)?;

    #[cfg(s3nomi_it_hooks)]
    if it_hooks::is_mock_active() {
        return Ok(true);
    }

    match acquire_bootstrapped_share_browser_client(&effective_seeds, &cancel).await {
        Ok((_seed_key, _pooled, _fetcher, op_guard)) => {
            drop(op_guard);
            Ok(true)
        }
        Err(e) if e.code == OobWasmErrorCode::OutOfBandUdpBlocked => Ok(false),
        Err(e) => Err(e),
    }
}

/// Validates an SDP offer/answer or ICE candidate line against strict public-unicast IPv4/IPv6/NAT64
/// LAN-SSRF guards in share drop-page mode (`35.2`).
#[wasm_bindgen(js_name = validateShareSdpAndIce)]
pub fn validate_share_sdp_and_ice(sdp_or_candidate: &str) -> Result<(), JsValue> {
    validate_share_ice_or_sdp(sdp_or_candidate).map_err(to_js_error)
}

/// Unseals and self-attests an `S3S\x01` sealed share capsule with `aad = b"S3S\x01:" || shareId`,
/// enforces client TTL against `nowUnixMs`, verifies root `DataMap` digest when unwrapped, and
/// returns a handle + redacted metadata object without transmitting keys (`35.2`).
#[wasm_bindgen(js_name = openSealedShareCapsule)]
pub fn open_sealed_share_capsule(
    sealed_bytes: &[u8],
    share_id: &str,
    fragment_token: &str,
    now_unix_ms: JsValue,
) -> Result<JsValue, JsValue> {
    open_sealed_share_capsule_inner(sealed_bytes, share_id, fragment_token, &now_unix_ms)
        .map_err(to_js_error)
}

fn open_sealed_share_capsule_inner(
    sealed_bytes: &[u8],
    share_id: &str,
    fragment_token: &str,
    now_unix_ms_js: &JsValue,
) -> Result<JsValue, OobWasmError> {
    let now_ms = if now_unix_ms_js.is_undefined() || now_unix_ms_js.is_null() {
        js_sys::Date::now().max(0.0) as u64
    } else {
        parse_nonneg_safe_u64(now_unix_ms_js, "nowUnixMs")?
    };

    let mut json_decoded: Option<zeroize::Zeroizing<Vec<u8>>> = None;
    let wire_bytes: &[u8] = if sealed_bytes.starts_with(b"S3S\x01") {
        if sealed_bytes.len() > crate::share_capsule::MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES {
            return Err(OobWasmError::share_capsule_invalid(
                "Share capsule response exceeds 8192-byte safety limit",
            ));
        }
        sealed_bytes
    } else {
        let decoded = crate::share_capsule::unwrap_json_share_capsule(sealed_bytes)?;
        json_decoded.insert(decoded).as_slice()
    };

    let capsule = unseal_share_capsule_from_fragment(wire_bytes, share_id, fragment_token, now_ms)?;

    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct OpenedShareCapsuleMeta {
        handle: u32,
        share_id: String,
        mode: &'static str,
        file_length: f64,
        plaintext_size: Option<f64>,
        has_expected_blake3_etag: bool,
        expected_blake3_etag_hex: Option<String>,
        expires_at_unix_ms: Option<f64>,
        display_filename: Option<String>,
        is_child_datamap: bool,
    }

    let (mode, plaintext_size, has_expected_blake3_etag, expected_blake3_etag_hex) =
        match &capsule.payload_mode {
            SharePayloadMode::V3Subkey { plaintext_size, .. } => {
                ("v3Subkey", Some(*plaintext_size as f64), false, None)
            }
            SharePayloadMode::RawCiphertext {
                expected_blake3_etag,
            } => (
                "rawCiphertext",
                None,
                expected_blake3_etag.is_some(),
                expected_blake3_etag.map(hex::encode),
            ),
        };
    let meta_share_id = capsule.share_id.clone();
    let file_length = capsule.file_length as f64;
    let expires_at_unix_ms = capsule.expires_at_unix_ms.map(|v| v as f64);
    let display_filename = capsule.display_filename.clone();
    let is_child_datamap = capsule.data_map.is_child();

    let handle =
        SHARE_CAPSULE_REGISTRY.with(|reg| reg.borrow_mut().register(capsule, String::new()))?;

    let meta = OpenedShareCapsuleMeta {
        handle,
        share_id: meta_share_id,
        mode,
        file_length,
        plaintext_size,
        has_expected_blake3_etag,
        expected_blake3_etag_hex,
        expires_at_unix_ms,
        display_filename,
        is_child_datamap,
    };

    serde_wasm_bindgen::to_value(&meta).map_err(|e| {
        SHARE_CAPSULE_REGISTRY.with(|reg| {
            let oob_reg = OOB_REGISTRY.with(Rc::clone);
            let _ = reg.borrow_mut().close(handle, &oob_reg);
        });
        OobWasmError::share_capsule_invalid(format!(
            "Failed to serialize share capsule metadata: {e}"
        ))
    })
}

/// Streams decrypted `S3N\x03` plaintext (or verified `RawCiphertext`) chunks exclusively via
/// certificate-pinned public-unicast Autonomi WebRTC Direct peers, invoking `onChunkBytes(Uint8Array)`
/// with bounded memory (`<= 8 MiB` / `4 MiB` slices) (`35.2`).
#[wasm_bindgen(js_name = streamSharedObject)]
pub async fn stream_shared_object(
    handle: u32,
    on_chunk_bytes: Function,
    abort_signal: JsValue,
    custom_webrtc_seeds: JsValue,
) -> Result<f64, JsValue> {
    stream_shared_object_inner(handle, on_chunk_bytes, &abort_signal, &custom_webrtc_seeds)
        .await
        .map_err(to_js_error)
}

async fn stream_shared_object_inner(
    handle: u32,
    on_chunk_bytes: Function,
    abort_signal_js: &JsValue,
    custom_webrtc_seeds_js: &JsValue,
) -> Result<f64, OobWasmError> {
    let cancel = JsAbortCancelSignal::from_js(abort_signal_js)?;
    if cancel.is_cancelled() {
        return Err(OobWasmError::cancelled());
    }

    let share_registry = SHARE_CAPSULE_REGISTRY.with(Rc::clone);
    let oob_registry = OOB_REGISTRY.with(Rc::clone);
    let _entry = share_registry.borrow().get(handle)?;

    let raw_seeds = parse_optional_custom_seeds_js(custom_webrtc_seeds_js)?;
    let effective_seeds = resolve_effective_share_webrtc_seeds(&raw_seeds)?;

    let now_ms = js_sys::Date::now().max(0.0) as u64;
    let mut sink = JsChunkCallbackSink {
        callback: on_chunk_bytes,
    };

    #[cfg(s3nomi_it_hooks)]
    if it_hooks::is_mock_active() {
        let seed_profile = format!("share:{}", effective_seeds.join("\n"));
        share_registry
            .borrow_mut()
            .set_seed_profile_key(handle, seed_profile);
        let fetcher = it_hooks::ItMockWasmFetcher;
        let policy = it_hooks::current_retry_policy();
        let streamed = stream_shared_object_with_fetcher(
            &share_registry,
            &oob_registry,
            handle,
            now_ms,
            &fetcher,
            &policy,
            &cancel,
            &mut sink,
        )
        .await?;
        return Ok(streamed as f64);
    }

    let (seed_key, pooled, fetcher, op_guard) =
        acquire_bootstrapped_share_browser_client(&effective_seeds, &cancel).await?;
    share_registry
        .borrow_mut()
        .set_seed_profile_key(handle, seed_key.clone());

    let policy = OobWasmRetryPolicy::default();
    let res = stream_shared_object_with_fetcher(
        &share_registry,
        &oob_registry,
        handle,
        now_ms,
        &fetcher,
        &policy,
        &cancel,
        &mut sink,
    )
    .await;

    drop(op_guard);
    if let Err(err) = &res {
        if err.code == OobWasmErrorCode::Cancelled {
            evict_pooled_browser_client_if_idle_and_disconnected(&seed_key, &pooled);
        }
    }
    res.map(|v| v as f64)
}

/// Closes an open share capsule handle, zeroizing `payload_key` and releasing cached Autonomi chunks (`35.2`).
#[wasm_bindgen(js_name = closeShareCapsule)]
pub fn close_share_capsule(handle: u32) -> bool {
    let oob_reg = OOB_REGISTRY.with(Rc::clone);
    let closed = SHARE_CAPSULE_REGISTRY.with(|reg| reg.borrow_mut().close(handle, &oob_reg));
    if closed
        && oob_reg.borrow().open_reader_count() == 0
        && SHARE_CAPSULE_REGISTRY.with(|reg| reg.borrow().open_count() == 0)
    {
        let idle_clients: Vec<Rc<PooledBrowserClient>> = OOB_BROWSER_CLIENTS.with(|map| {
            map.borrow()
                .values()
                .filter(|entry| entry.active_ops.get() == 0)
                .cloned()
                .collect()
        });
        for entry in idle_clients {
            entry.client.clear_chunk_cache();
        }
    }
    closed
}

/// Test-only integration hooks compiled **strictly** under `--cfg s3nomi_it_hooks` into
/// `test/web/pkg-oob-it/` (`tool/build_oob_wasm_it.sh`) and verified absent from production
/// `web/pkg-oob/` (`tool/build_oob_wasm.sh`) (`34.3`).
#[cfg(s3nomi_it_hooks)]
mod it_hooks {
    use super::*;

    struct ItMockState {
        active: bool,
        chunks: HashMap<[u8; 32], Vec<u8>>,
        fetch_log: Vec<String>,
        simulated_delay_ms: u32,
        fail_remaining_for_addr: HashMap<[u8; 32], usize>,
        idle_timeout_ms: u32,
    }

    impl Default for ItMockState {
        fn default() -> Self {
            Self {
                active: false,
                chunks: HashMap::new(),
                fetch_log: Vec::new(),
                simulated_delay_ms: 0,
                fail_remaining_for_addr: HashMap::new(),
                idle_timeout_ms: 120_000,
            }
        }
    }

    thread_local! {
        static IT_MOCK: RefCell<ItMockState> = RefCell::new(ItMockState::default());
    }

    pub(super) fn is_mock_active() -> bool {
        IT_MOCK.with(|m| m.borrow().active)
    }

    pub(super) fn current_retry_policy() -> OobWasmRetryPolicy {
        let timeout_ms = IT_MOCK.with(|m| m.borrow().idle_timeout_ms);
        OobWasmRetryPolicy {
            idle_timeout_ms: timeout_ms,
            base_backoff_ms: 5,
            ..OobWasmRetryPolicy::default()
        }
    }

    pub(super) struct ItMockWasmFetcher;

    impl WasmChunkFetcher for ItMockWasmFetcher {
        fn fetch_chunk(
            &self,
            addr: [u8; 32],
        ) -> LocalBoxFuture<'_, Result<Option<Bytes>, OobWasmError>> {
            Box::pin(async move {
                let delay = IT_MOCK.with(|m| {
                    let mut st = m.borrow_mut();
                    st.fetch_log.push(hex::encode(addr));
                    st.simulated_delay_ms
                });
                if delay > 0 {
                    TimeoutFuture::new(delay).await;
                }
                IT_MOCK.with(|m| {
                    let mut st = m.borrow_mut();
                    if let Some(rem) = st.fail_remaining_for_addr.get_mut(&addr) {
                        if *rem > 0 {
                            *rem -= 1;
                            return Err(OobWasmError::p2p_failed(
                                "simulated transient chunk fault",
                            ));
                        }
                    }
                    Ok(st.chunks.get(&addr).cloned().map(Bytes::from))
                })
            })
        }

        fn sleep_ms(&self, ms: u32) -> LocalBoxFuture<'_, ()> {
            Box::pin(async move {
                TimeoutFuture::new(ms).await;
            })
        }
    }

    #[wasm_bindgen(js_name = s3nomiItResetMockStore)]
    pub fn s3nomi_it_reset_mock_store(enable: bool, simulated_delay_ms: u32, idle_timeout_ms: u32) {
        scrub_oob_webrtc_caches();
        IT_MOCK.with(|m| {
            let mut st = m.borrow_mut();
            *st = ItMockState {
                active: enable,
                simulated_delay_ms,
                idle_timeout_ms: if idle_timeout_ms == 0 {
                    120_000
                } else {
                    idle_timeout_ms
                },
                ..ItMockState::default()
            };
        });
    }

    /// Encrypts `payload` with real `self_encryption::encrypt`, stores all encrypted chunks
    /// (including shrunk child DataMap chunks when `> 3` chunks!) into the mock store, and returns
    /// `{ datamapUri, totalBytes, rootChunkCount, isChild }` to Node.
    #[wasm_bindgen(js_name = s3nomiItSeedSelfEncryptedContainer)]
    pub fn s3nomi_it_seed_self_encrypted_container(payload: &[u8]) -> Result<JsValue, JsValue> {
        let (dm, chunks) = self_encryption::encrypt(Bytes::copy_from_slice(payload))
            .map_err(|e| JsValue::from_str(&format!("self_encryption failed: {e}")))?;
        let is_child = dm.is_child();
        let dm_json = serde_json::to_string(&dm)
            .map_err(|e| JsValue::from_str(&format!("serde_json failed: {e}")))?;

        IT_MOCK.with(|m| {
            let mut st = m.borrow_mut();
            st.active = true;
            for chunk in &chunks {
                let addr = ant_core::data::compute_address(&chunk.content);
                st.chunks.insert(addr, chunk.content.to_vec());
            }
        });

        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct SeededFixture {
            datamap_uri: String,
            total_bytes: usize,
            stored_chunk_count: usize,
            is_child: bool,
        }

        serde_wasm_bindgen::to_value(&SeededFixture {
            datamap_uri: format!("autonomi://{dm_json}"),
            total_bytes: payload.len(),
            stored_chunk_count: chunks.len(),
            is_child,
        })
        .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = s3nomiItInjectTransientFault)]
    pub fn s3nomi_it_inject_transient_fault(
        addr_hex: &str,
        fail_count: usize,
    ) -> Result<(), JsValue> {
        let mut addr = [0u8; 32];
        hex::decode_to_slice(addr_hex, &mut addr)
            .map_err(|e| JsValue::from_str(&format!("bad hex: {e}")))?;
        IT_MOCK.with(|m| {
            m.borrow_mut()
                .fail_remaining_for_addr
                .insert(addr, fail_count);
        });
        Ok(())
    }

    #[wasm_bindgen(js_name = s3nomiItDrainFetchLog)]
    pub fn s3nomi_it_drain_fetch_log() -> Result<JsValue, JsValue> {
        let drained = IT_MOCK.with(|m| std::mem::take(&mut m.borrow_mut().fetch_log));
        serde_wasm_bindgen::to_value(&drained).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Seeds a real `ReadonlyBrowserClient` marked `bootstrapped = true` with `0` active WebRTC
    /// peer connections (`IT_MOCK.active = false`) and registers a root `DataMap` reader handle so
    /// integration tests can drive post-bootstrap 100% WebRTC peer loss through the real
    /// `readOobWireRange` -> `acquire_bootstrapped_browser_client` -> `OutOfBandUdpBlocked` +
    /// dead-pool eviction path.
    #[wasm_bindgen(js_name = s3nomiItSeedPrebootstrappedReadonlyClient)]
    pub fn s3nomi_it_seed_prebootstrapped_readonly_client(
        datamap_uri: &str,
        batch_offset: u32,
        file_length: u32,
    ) -> Result<u32, JsValue> {
        IT_MOCK.with(|m| m.borrow_mut().active = false);
        let dm = parse_autonomi_datamap_uri(datamap_uri).map_err(to_js_error)?;
        let index = DataMapIndex::new(&dm)
            .map_err(|e| to_js_error(OobWasmError::coordinate_invalid(e.to_string())))?;
        let seeds = resolve_effective_webrtc_seeds(&[]).map_err(to_js_error)?;
        let (seed_key, pooled) =
            get_or_create_pooled_browser_client_with_key(seeds.join("\n"), &seeds)
                .map_err(to_js_error)?;
        pooled.bootstrapped.set(true);
        OOB_REGISTRY
            .with(|reg| {
                reg.borrow_mut().register_reader(
                    index,
                    u64::from(batch_offset),
                    u64::from(file_length),
                    seed_key,
                )
            })
            .map_err(to_js_error)
    }

    #[wasm_bindgen(js_name = s3nomiItRegistryStats)]
    pub fn s3nomi_it_registry_stats() -> Result<JsValue, JsValue> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Stats {
            open_readers: usize,
            open_share_capsules: usize,
            cached_chunks: usize,
            pooled_clients: usize,
        }
        let pooled_clients = OOB_BROWSER_CLIENTS.with(|map| map.borrow().len());
        let open_share_capsules = SHARE_CAPSULE_REGISTRY.with(|reg| reg.borrow().open_count());
        let stats = OOB_REGISTRY.with(|reg| {
            let r = reg.borrow();
            Stats {
                open_readers: r.open_reader_count(),
                open_share_capsules,
                cached_chunks: r.cached_chunk_count(),
                pooled_clients,
            }
        });
        serde_wasm_bindgen::to_value(&stats).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = s3nomiItSeedSealedShareFixture)]
    pub fn s3nomi_it_seed_sealed_share_fixture(
        payload: &[u8],
        share_id: &str,
        mode: &str,
        chunk_shift: u8,
        display_filename: Option<String>,
        expires_at_unix_ms: JsValue,
        corrupt_root_digest: bool,
        override_child_depth: u8,
    ) -> Result<JsValue, JsValue> {
        use crate::share_capsule::{
            compute_datamap_root_blake3_from_index, derive_share_id_from_token,
            encode_base64url_nopad, encrypt_v3_stream_envelope_for_test, seal_share_capsule_v1,
            SHARE_CAPSULE_NONCE_LEN,
        };
        use self_encryption::DataMap;

        let mut token = [0u8; 24];
        token.copy_from_slice(&blake3::hash(share_id.as_bytes()).as_bytes()[..24]);
        let effective_share_id = if share_id.is_empty() {
            derive_share_id_from_token(&token).map_err(to_js_error)?
        } else {
            share_id.to_string()
        };

        let effective_shift = if chunk_shift == 0 { 16 } else { chunk_shift };
        let payload_key = *blake3::derive_key("s3nomi-it-payload-key", b"test-payload-key")
            .as_slice()
            .first_chunk::<32>()
            .ok_or_else(|| JsValue::from_str("unreachable"))?;
        let capsule_key =
            blake3::derive_key("s3nomi-it-capsule-key", effective_share_id.as_bytes());
        let nonce_hash = blake3::hash(b"s3nomi-it-capsule-nonce");
        let mut nonce = [0u8; SHARE_CAPSULE_NONCE_LEN];
        nonce.copy_from_slice(&nonce_hash.as_bytes()[..SHARE_CAPSULE_NONCE_LEN]);
        let salt = [0x42u8; 16];
        let base_nonce = [0x24u8; 8];

        let (wire_bytes, share_mode) = match mode {
            "v3Subkey" => {
                let enc = encrypt_v3_stream_envelope_for_test(
                    payload,
                    &payload_key,
                    effective_shift,
                    salt,
                    base_nonce,
                )
                .map_err(to_js_error)?;
                let mut key_z = zeroize::Zeroizing::new([0u8; 32]);
                key_z.copy_from_slice(&payload_key);
                (
                    enc,
                    SharePayloadMode::V3Subkey {
                        payload_key: key_z,
                        plaintext_size: payload.len() as u64,
                    },
                )
            }
            "rawCiphertext" => (
                payload.to_vec(),
                SharePayloadMode::RawCiphertext {
                    expected_blake3_etag: None,
                },
            ),
            "rawCiphertextWithEtag" => (
                payload.to_vec(),
                SharePayloadMode::RawCiphertext {
                    expected_blake3_etag: Some(*blake3::hash(payload).as_bytes()),
                },
            ),
            other => {
                return Err(JsValue::from_str(&format!(
                    "Unsupported fixture mode '{other}'"
                )))
            }
        };

        let file_length = wire_bytes.len() as u64;
        let (published_dm, chunks) = self_encryption::encrypt(Bytes::from(wire_bytes))
            .map_err(|e| JsValue::from_str(&format!("self_encryption failed: {e}")))?;

        let stored_chunk_count = chunks.len();
        let mut by_addr: HashMap<[u8; 32], Bytes> = HashMap::with_capacity(stored_chunk_count);
        for chunk in &chunks {
            let addr = ant_core::data::compute_address(&chunk.content);
            by_addr.insert(addr, chunk.content.clone());
        }

        let mut unwrapped = published_dm.clone();
        while unwrapped.is_child() {
            let map_idx = DataMapIndex::new(&unwrapped)
                .map_err(|e| to_js_error(OobWasmError::coordinate_invalid(e.to_string())))?;
            let mut parent_bytes = Vec::new();
            for (ci, info) in map_idx.infos().iter().enumerate() {
                let enc = by_addr
                    .get(&info.dst_hash.0)
                    .ok_or_else(|| JsValue::from_str("Missing child DataMap chunk"))?;
                let pt = map_idx
                    .decrypt_chunk(ci, enc)
                    .map_err(|e| JsValue::from_str(&format!("Child decrypt failed: {e}")))?;
                parent_bytes.extend_from_slice(&pt);
            }
            unwrapped = DataMap::from_bytes(&parent_bytes)
                .or_else(|_| serde_json::from_slice::<DataMap>(&parent_bytes))
                .map_err(|e| JsValue::from_str(&format!("Parent DataMap decode failed: {e}")))?;
        }

        let mut root_digest = if published_dm.is_child() && override_child_depth == 0 {
            crate::share_capsule::compute_datamap_child_blake3_from_datamap(
                &published_dm,
                file_length,
            )
            .map_err(to_js_error)?
        } else {
            let root_index = DataMapIndex::new(&unwrapped)
                .map_err(|e| to_js_error(OobWasmError::coordinate_invalid(e.to_string())))?;
            compute_datamap_root_blake3_from_index(&root_index, file_length)
        };
        if corrupt_root_digest {
            root_digest[0] ^= 0xff;
        }

        let top_dm_json = if override_child_depth > 0 {
            let mut val = serde_json::to_value(&published_dm)
                .map_err(|e| JsValue::from_str(&format!("to_value failed: {e}")))?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "child".to_string(),
                    serde_json::Value::Number(serde_json::Number::from(override_child_depth)),
                );
            }
            serde_json::to_string(&val)
                .map_err(|e| JsValue::from_str(&format!("to_string failed: {e}")))?
        } else {
            serde_json::to_string(&published_dm)
                .map_err(|e| JsValue::from_str(&format!("serde_json failed: {e}")))?
        };

        IT_MOCK.with(|m| {
            let mut st = m.borrow_mut();
            st.active = true;
            for chunk in &chunks {
                let addr = ant_core::data::compute_address(&chunk.content);
                st.chunks.insert(addr, chunk.content.to_vec());
            }
        });

        let exp_ms = if expires_at_unix_ms.is_undefined() || expires_at_unix_ms.is_null() {
            None
        } else {
            Some(
                parse_nonneg_safe_u64(&expires_at_unix_ms, "expiresAtUnixMs")
                    .map_err(to_js_error)?,
            )
        };

        let datamap_uri = format!("autonomi://{top_dm_json}");
        let sealed = seal_share_capsule_v1(
            &effective_share_id,
            &capsule_key,
            &nonce,
            &datamap_uri,
            file_length,
            exp_ms,
            root_digest,
            display_filename.as_deref(),
            &share_mode,
        )
        .map_err(to_js_error)?;
        let frag = encode_base64url_nopad(&capsule_key).map_err(to_js_error)?;

        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct SeededShareFixture {
            share_id: String,
            fragment_token: String,
            sealed_bytes: Vec<u8>,
            datamap_uri: String,
            file_length: f64,
            plaintext_size: f64,
            datamap_root_blake3_hex: String,
            stored_chunk_count: usize,
            is_child: bool,
        }

        serde_wasm_bindgen::to_value(&SeededShareFixture {
            share_id: effective_share_id,
            fragment_token: frag.to_string(),
            sealed_bytes: sealed.to_vec(),
            datamap_uri,
            file_length: file_length as f64,
            plaintext_size: payload.len() as f64,
            datamap_root_blake3_hex: hex::encode(root_digest),
            stored_chunk_count,
            is_child: published_dm.is_child() || override_child_depth > 0,
        })
        .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = s3nomiItSeedPrebootstrappedShareClient)]
    pub fn s3nomi_it_seed_prebootstrapped_share_client() -> Result<(), JsValue> {
        IT_MOCK.with(|m| m.borrow_mut().active = false);
        let seeds = resolve_effective_share_webrtc_seeds(&[]).map_err(to_js_error)?;
        let pool_key = format!("share:{}", seeds.join("\n"));
        let (_k, pooled) =
            get_or_create_pooled_browser_client_with_key(pool_key, &seeds).map_err(to_js_error)?;
        pooled.bootstrapped.set(true);
        Ok(())
    }
}
