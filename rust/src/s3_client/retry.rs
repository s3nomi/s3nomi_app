use super::cancel::cancellable_sleep;
use super::types::{
    parse_devnet_gateway_header, parse_gateway_advisory_headers, parse_s3nomi_commit_headers,
    GatewayAdvisoryHeaders, PutObjectResult,
};
use super::xml::{classify_s3_xml_error_code, parse_s3_error_xml};
use super::{HttpResponse, HttpTransportError, S3HttpClient};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_utils::{ensure_endpoint_secure_transport, SPOOLED_DATAMAP};
use crate::utc_time::now_unix_millis;
use http::header::HeaderMap;
use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

fn format_clock_skew_hint_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw_date = headers.get("date").and_then(|v| v.to_str().ok())?;
    let server_ms = crate::utc_time::parse_http_date_to_epoch_millis(raw_date)?;
    let client_ms = now_unix_millis();
    format_clock_skew_offset_message(client_ms.saturating_sub(server_ms))
}

pub(crate) fn format_clock_skew_offset_message(diff_ms: i64) -> Option<String> {
    let abs_secs = diff_ms.unsigned_abs() / 1_000;
    if abs_secs < 60 {
        return None;
    }
    let direction = if diff_ms < 0 { "behind" } else { "ahead of" };
    let total_mins = abs_secs / 60;
    let hours = total_mins / 60;
    let mins = total_mins % 60;
    let span = if hours > 0 && mins > 0 {
        format!("{hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h")
    } else {
        format!("{mins}m")
    };
    Some(format!("System clock is {span} {direction} UTC"))
}

const MAX_GATEWAY_ADVISORY_STORE_ENTRIES: usize = 128;

fn gateway_advisory_store() -> &'static RwLock<HashMap<(String, String), GatewayAdvisoryHeaders>> {
    static STORE: OnceLock<RwLock<HashMap<(String, String), GatewayAdvisoryHeaders>>> =
        OnceLock::new();
    STORE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn endpoint_devnet_store() -> &'static RwLock<HashMap<String, bool>> {
    static STORE: OnceLock<RwLock<HashMap<String, bool>>> = OnceLock::new();
    STORE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn normalize_devnet_endpoint_key(endpoint: &str) -> Option<String> {
    let ep = endpoint.trim().trim_end_matches('/').to_ascii_lowercase();
    (!ep.is_empty()).then_some(ep)
}

pub(crate) fn record_devnet_gateway_flag_for_endpoint(endpoint: &str, is_devnet: bool) {
    let Some(key) = normalize_devnet_endpoint_key(endpoint) else {
        return;
    };
    let mut guard = endpoint_devnet_store()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if !guard.contains_key(&key) && guard.len() >= MAX_GATEWAY_ADVISORY_STORE_ENTRIES {
        if let Some(evict_key) = guard.keys().next().cloned() {
            guard.remove(&evict_key);
        }
    }
    guard.insert(key, is_devnet);
}

pub(crate) fn is_devnet_gateway_endpoint(endpoint: &str) -> bool {
    let Some(key) = normalize_devnet_endpoint_key(endpoint) else {
        return false;
    };
    let guard = endpoint_devnet_store()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    guard.get(&key).copied().unwrap_or(false)
}

#[cfg(test)]
pub(crate) fn clear_devnet_gateway_flag_for_endpoint(endpoint: &str) {
    let Some(key) = normalize_devnet_endpoint_key(endpoint) else {
        return;
    };
    let mut guard = endpoint_devnet_store()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    guard.remove(&key);
}

fn advisory_store_key(endpoint: &str, access_key: &str) -> Option<(String, String)> {
    let ep = endpoint.trim().trim_end_matches('/');
    let ak = access_key.trim();
    if ep.is_empty() || ak.is_empty() {
        return None;
    }
    Some((ep.to_string(), ak.to_string()))
}

pub(crate) fn get_gateway_advisory_for_client(
    endpoint: &str,
    access_key: &str,
) -> GatewayAdvisoryHeaders {
    let Some(key) = advisory_store_key(endpoint, access_key) else {
        return GatewayAdvisoryHeaders::default();
    };
    let guard = gateway_advisory_store()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    guard.get(&key).cloned().unwrap_or_default()
}

pub(crate) fn clear_gateway_advisory_for_client(endpoint: &str, access_key: &str) {
    let Some(key) = advisory_store_key(endpoint, access_key) else {
        return;
    };
    let mut guard = gateway_advisory_store()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    guard.remove(&key);
}

pub(crate) fn set_pending_notices_for_client(endpoint: &str, access_key: &str, count: u32) {
    let Some(key) = advisory_store_key(endpoint, access_key) else {
        return;
    };
    let mut guard = gateway_advisory_store()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if !guard.contains_key(&key) && guard.len() >= MAX_GATEWAY_ADVISORY_STORE_ENTRIES {
        if let Some(evict_key) = guard.keys().next().cloned() {
            guard.remove(&evict_key);
        }
    }
    let entry = guard.entry(key).or_default();
    entry.pending_notices = Some(count);
}

pub(crate) fn decrement_pending_notices_for_client(endpoint: &str, access_key: &str) {
    let Some(key) = advisory_store_key(endpoint, access_key) else {
        return;
    };
    let mut guard = gateway_advisory_store()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = guard.get_mut(&key) {
        if let Some(count) = entry.pending_notices.as_mut() {
            *count = count.saturating_sub(1);
        }
    }
}

pub(crate) fn is_lapsed_natural_expiry_header(headers: &HeaderMap) -> bool {
    headers
        .get("x-s3nomi-deactivation-reason")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("lapsed_natural_expiry"))
}

/// Hard cap on objects buffered in memory by `get_object` on native targets (1 GiB).
pub const MAX_OBJECT_BYTES: u64 = 1 << 30;

/// Hard cap on control-plane XML/JSON/metrics HTTP bodies buffered in memory on native
/// targets (256 MiB).
pub const MAX_CONTROL_PLANE_BODY_BYTES: u64 = 256 << 20;

/// `wasm32` control-plane body ceiling (64 MiB), enforced instead of
/// `MAX_CONTROL_PLANE_BODY_BYTES` on `wasm32` because the hard-capped `256 MiB`
/// (`4096` pages) shared `WebAssembly.Memory` (`tool/build_web_wasm.sh`) is simultaneously
/// shared across 2–4 FRB Web Workers, the `64 MiB` Argon2id KDF arena, `BucketCatalogStore`,
/// `S3nomiPayload` buffers, and concurrent `8 MiB` transfer chunk frames (`32.1`, `38.2` post-expiry rescue).
pub const MAX_WASM_CONTROL_PLANE_BODY_BYTES: u64 = 64 << 20;

/// `wasm32` ceiling for a single fully buffered object response (64 MiB), enforced instead of
/// `MAX_OBJECT_BYTES` on `wasm32` so a large buffered `GET` returns a clean
/// `ObjectTooLargeForBuffer` error rather than exhausting the shared WASM heap and trapping
/// the Web Worker under `panic = "abort"` (`32.1`).
pub const MAX_WASM_BUFFERED_OBJECT_BYTES: u64 = 64 << 20;

/// Target-aware control-plane body ceiling: `MAX_WASM_CONTROL_PLANE_BODY_BYTES` (`64 MiB`) on
/// `wasm32`, `MAX_CONTROL_PLANE_BODY_BYTES` (`256 MiB`) elsewhere (`32.1`, `38.2`).
pub const CONTROL_PLANE_BODY_LIMIT: u64 = if cfg!(target_arch = "wasm32") {
    MAX_WASM_CONTROL_PLANE_BODY_BYTES
} else {
    MAX_CONTROL_PLANE_BODY_BYTES
};

/// Target-aware fully buffered object ceiling: `MAX_WASM_BUFFERED_OBJECT_BYTES` (`64 MiB`) on
/// `wasm32`, `MAX_OBJECT_BYTES` (`1 GiB`) elsewhere (`32.1`).
pub const BUFFERED_OBJECT_LIMIT: u64 = if cfg!(target_arch = "wasm32") {
    MAX_WASM_BUFFERED_OBJECT_BYTES
} else {
    MAX_OBJECT_BYTES
};

/// Default total wall-clock timeout for lightweight control-plane S3 requests
/// (`ListBuckets`, `ListObjectsV2`, `HeadObject`, `DeleteObject`, `GET /_s3nomi/manifest/{bucket}`).
pub const DEFAULT_CONTROL_PLANE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default base wall-clock timeout for S3 object data transfers (`PutObject` and `GetObject`).
pub const DEFAULT_DATA_TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);

/// Additional wall-clock allowance for synchronous `PutObject` (`x-s3nomi-sync: true`)
/// while waiting for the s3nomi gateway's decentralized Autonomi commit window.
pub const DEFAULT_SYNC_COMMIT_EXTRA_TIMEOUT: Duration = Duration::from_secs(120);

/// Message marker prefixing a `CompleteMultipartUpload` failure whose outcome is INDETERMINATE:
/// the `POST ?uploadId=` was dispatched but a `502`/`504`/transport timeout prevented the client
/// from observing the gateway's verdict, and the `HeadObject` reconciliation probe could not
/// prove the object was materialized (`32.3`).
pub(crate) const INDETERMINATE_COMMIT_MARKER: &str = "[indeterminate-commit]";

/// Default timeout for `/metrics` telemetry probes.
pub const DEFAULT_METRICS_TIMEOUT: Duration = Duration::from_secs(5);

/// Conservative minimum throughput floor (512 KiB/s) used to scale data-transfer
/// timeouts upward for large payloads so 100 MiB–1 GiB transfers do not abort mid-stream.
pub const MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC: u64 = 512 * 1024;

/// Fixed read window used by `read_bounded_body_checked` (`32.1`) so buffered-body growth is
/// driven exclusively by fallible `Vec::try_reserve` calls instead of `read_to_end`'s
/// infallible doubling strategy (an allocator OOM mid-growth is a `panic = "abort"`
/// `unreachable` trap on `wasm32`).
const BOUNDED_READ_CHUNK_BYTES: usize = 64 * 1024;

pub(crate) enum RetryDecision<T> {
    Done(T),
    Retry,
    Fail(S3nomiError),
}

/// Returns `true` when the response body is NOT transparently decompressed by the transport
/// (i.e. `Content-Encoding` is absent or `identity`). Wire-vs-decoded sign-trichotomy (`32.1`):
/// `Content-Length` is the *compressed wire* size whenever a non-identity `Content-Encoding`
/// (gzip / br / zstd) is in effect — browsers (XHR) and decompressing HTTP stacks transparently
/// decode, so the decoded byte count `D` legitimately differs from the wire metadata `M` in BOTH
/// directions (`D > M` for typical compression, `D < M` for tiny payloads where the compression
/// framing overhead exceeds the savings). Enforcing `D < M` as truncation under a non-identity
/// `Content-Encoding` falsely rejects perfectly complete responses, so lower-bound completeness
/// checks are only sound for identity bodies; upper-bound ceiling checks remain valid in every
/// regime.
pub(crate) fn wire_completeness_checkable(headers: &HeaderMap) -> bool {
    // Native targets compile `reqwest` with `default-features = false` (NO gzip/brotli/zstd
    // decompression), so the body handed to us is the RAW WIRE stream: `D == M` regime even when
    // a non-identity `Content-Encoding` header is present. Skipping the `D < M` completeness check
    // on native would let a truncated encoded response pass as complete — a truncation-bypass
    // security regression — so completeness is ALWAYS checkable off `wasm32`.
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = headers;
        true
    }
    #[cfg(target_arch = "wasm32")]
    {
        headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                let s = s.trim().to_ascii_lowercase();
                !s.is_empty() && s != "identity"
            })
            .map(|encoded| !encoded)
            .unwrap_or(true)
    }
}

/// Reads an HTTP response body up to `max_bytes`, bounding initial `Vec::with_capacity`
/// preallocation to `max_prealloc_bytes`, failing permanently with
/// `S3nomiErrorCode::ObjectTooLargeForBuffer` if `Content-Length` or streamed bytes exceed
/// `max_bytes`, and retrying (`StreamInterrupted` on final attempt) on I/O failure or when
/// received wire bytes are truncated below a declared `Content-Length`.
pub(crate) fn read_bounded_body_checked<F>(
    resp: HttpResponse,
    attempt: u32,
    max_attempts: u32,
    max_bytes: u64,
    max_prealloc_bytes: usize,
    read_err_prefix: &str,
    too_large_msg: F,
) -> RetryDecision<Vec<u8>>
where
    F: Fn(Option<u64>, u64) -> String,
{
    let declared = resp.content_length();
    // Wire-vs-decoded sign-trichotomy (`32.1`): see `wire_completeness_checkable` — the
    // lower-bound `D < M` completeness check below is only sound for identity bodies.
    let completeness_checkable = wire_completeness_checkable(resp.headers());
    if let Some(len) = declared {
        if len > max_bytes {
            return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(too_large_msg(
                Some(len),
                max_bytes,
            )));
        }
    }

    let prealloc = declared
        .unwrap_or(0)
        .min(max_bytes)
        .min(max_prealloc_bytes as u64) as usize;
    // Fallible preallocation (`32.1`): on `wasm32` an infallible `Vec::with_capacity` OOM is a
    // `panic = "abort"` `unreachable` trap inside a Web Worker holding `dlmalloc`/session locks,
    // permanently deadlocking the tab. `try_reserve_exact` converts allocator pressure into a
    // clean `ObjectTooLargeForBuffer` error instead.
    let mut buf: Vec<u8> = Vec::new();
    if prealloc > 0 && buf.try_reserve_exact(prealloc).is_err() {
        return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(too_large_msg(
            declared, max_bytes,
        )));
    }

    // Bounded, fallible growth loop (`32.1`): `Read::read_to_end` grows the `Vec` infallibly
    // with a doubling strategy, so a missing/undersized `Content-Length` preallocation followed
    // by a long streamed body performs multiple infallible reallocations. Under `panic = "abort"`
    // on `wasm32` any allocation failure mid-growth is an `unreachable` trap inside the Web
    // Worker holding `dlmalloc`/session locks. Reading through a fixed 64 KiB window and
    // `try_reserve`-ing before each extend converts allocator pressure into a clean
    // `ObjectTooLargeForBuffer` error instead.
    let mut stream = resp.take(max_bytes.saturating_add(1));
    let mut chunk: Vec<u8> = Vec::new();
    if chunk.try_reserve_exact(BOUNDED_READ_CHUNK_BYTES).is_err() {
        return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(too_large_msg(
            declared, max_bytes,
        )));
    }
    chunk.resize(BOUNDED_READ_CHUNK_BYTES, 0);
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                // Ceiling BEFORE reserve (`32.1`): on the `(max_bytes + 1)` sentinel byte at
                // `len == capacity == max_bytes`, `Vec::try_reserve` would double capacity to
                // `2 * max_bytes` (e.g. 128 MiB for a 64 MiB limit) just to fail 2 lines later —
                // an allocator OOM `unreachable` trap under `panic = "abort"` on `wasm32`.
                if (buf.len() as u64).saturating_add(n as u64) > max_bytes {
                    return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(
                        too_large_msg(None, max_bytes),
                    ));
                }
                if buf.try_reserve(n).is_err() {
                    return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(
                        too_large_msg(None, max_bytes),
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return if attempt < max_attempts {
                    RetryDecision::Retry
                } else {
                    RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                        "{read_err_prefix}: {e}"
                    )))
                };
            }
        }
    }
    // Only enforce the lower-bound `D < M` completeness check for identity bodies (`32.1`).
    if completeness_checkable {
        if let Some(expected_len) = declared {
            if (buf.len() as u64) < expected_len {
                if attempt < max_attempts {
                    return RetryDecision::Retry;
                }
                return RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                    "Incomplete response body: received {} of {} bytes",
                    buf.len(),
                    expected_len
                )));
            }
        }
    }
    RetryDecision::Done(buf)
}

/// Reads at most `max_bytes` from an HTTP error response body using fallible bounded growth
/// (`Read::take` + `Vec::try_reserve`) and drops the remaining stream immediately, preventing a
/// hostile/compromised endpoint returning `4xx`/`5xx` with a multi-hundred-MiB body from causing
/// unbounded RAM allocation (`35.1`).
pub(crate) fn read_bounded_error_text(resp: HttpResponse, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let mut stream = resp.take(max_bytes as u64);
    let mut buf: Vec<u8> = Vec::new();
    let mut scratch = [0u8; 2048];
    while buf.len() < max_bytes {
        let want = (max_bytes - buf.len()).min(scratch.len());
        match stream.read(&mut scratch[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if buf.try_reserve(n).is_err() {
                    break;
                }
                buf.extend_from_slice(&scratch[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(not(target_arch = "wasm32"))]
fn rustls_error_is_strict_pq_failure(tls_err: &rustls::Error) -> bool {
    matches!(
        tls_err,
        rustls::Error::PeerIncompatible(_)
            | rustls::Error::PeerMisbehaved(_)
            | rustls::Error::InvalidCertificate(_)
            | rustls::Error::NoCertificatesPresented
            | rustls::Error::InvalidMessage(_)
            | rustls::Error::InappropriateMessage { .. }
            | rustls::Error::InappropriateHandshakeMessage { .. }
            | rustls::Error::NoApplicationProtocol
    ) || matches!(
        tls_err,
        rustls::Error::AlertReceived(alert) if *alert != rustls::AlertDescription::CloseNotify
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn find_strict_pq_rustls_error(
    root: &(dyn std::error::Error + 'static),
    depth: u8,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    let mut curr: Option<&(dyn std::error::Error + 'static)> = Some(root);
    while let Some(node) = curr {
        if let Some(tls_err) = node.downcast_ref::<rustls::Error>() {
            if rustls_error_is_strict_pq_failure(tls_err) {
                return Some(tls_err.to_string());
            }
        }
        if let Some(io_err) = node.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io_err.get_ref() {
                if let Some(found) = find_strict_pq_rustls_error(inner, depth + 1) {
                    return Some(found);
                }
            }
        }
        curr = node.source();
    }
    None
}

/// Detects non-transient transport security errors:
/// 1) XHR cross-origin / HTTPS-downgrade redirects (`"Security error: ..."`) -> `InvalidEndpoint` (`35.1`);
/// 2) Strict `*.s3nomi.net` WebPKI / TLS 1.3 `X25519MLKEM768` handshake, group, or unknown-issuer
///    rejections (`rustls::Error`) -> `TlsPostQuantumDowngraded` without futile retries (`37.1`).
pub(crate) fn extract_transport_security_error_for_endpoint(
    err: &(dyn std::error::Error + 'static),
    is_strict_pq: bool,
) -> Option<S3nomiError> {
    let mut full = err.to_string();
    let mut curr: &(dyn std::error::Error + 'static) = err;
    while let Some(src) = curr.source() {
        full.push_str(&format!(" (caused by: {src})"));
        curr = src;
    }
    if let Some(idx) = full.find("Security error:") {
        let redacted =
            crate::api::client::diagnostics::redact_diagnostic_text(full[idx..].to_string());
        return Some(S3nomiError::invalid_endpoint(redacted));
    }
    #[cfg(not(target_arch = "wasm32"))]
    if is_strict_pq {
        if let Some(tls_detail) = find_strict_pq_rustls_error(err, 0) {
            let combined = if full.contains(&tls_detail) {
                full
            } else {
                format!("{tls_detail}: {full}")
            };
            let redacted = crate::api::client::diagnostics::redact_diagnostic_text(combined);
            return Some(S3nomiError::tls_post_quantum_downgraded(redacted));
        }
    }
    #[cfg(target_arch = "wasm32")]
    let _ = is_strict_pq;
    None
}

/// Reads a bounded control-plane XML/JSON HTTP body, verifying wire `Content-Length`
/// completeness on raw bytes *before* lossy UTF-8 decoding (`1843`).
pub(crate) fn read_bounded_utf8_lossy_checked(
    resp: HttpResponse,
    attempt: u32,
    max_attempts: u32,
    op_label: &str,
    read_err_prefix: &str,
) -> RetryDecision<String> {
    match read_bounded_body_checked(
        resp,
        attempt,
        max_attempts,
        CONTROL_PLANE_BODY_LIMIT,
        4 << 20,
        read_err_prefix,
        |declared, cap| match declared {
            Some(len) => format!("{op_label} response exceeds size limit ({len} > {cap} bytes)"),
            None => format!("{op_label} response exceeds size limit ({cap} bytes)"),
        },
    ) {
        RetryDecision::Done(raw_bytes) => {
            let text = match String::from_utf8(raw_bytes) {
                Ok(valid) => valid,
                Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
            };
            RetryDecision::Done(text)
        }
        RetryDecision::Retry => RetryDecision::Retry,
        RetryDecision::Fail(err) => RetryDecision::Fail(err),
    }
}

struct BoundedResponseReader<'a> {
    inner: HttpResponse,
    max_bytes: u64,
    cancel_flag: &'a AtomicBool,
    bytes_read: u64,
    exceeded_limit: bool,
    cancelled: bool,
    io_error: Option<std::io::Error>,
}

impl Read for BoundedResponseReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel_flag.load(Ordering::Acquire) {
            self.cancelled = true;
            return Err(std::io::Error::other("request cancelled"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining_allowed = self
            .max_bytes
            .saturating_add(1)
            .saturating_sub(self.bytes_read);
        if remaining_allowed == 0 {
            self.exceeded_limit = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response exceeds size limit",
            ));
        }
        let cap = (buf.len() as u64).min(remaining_allowed) as usize;
        match self.inner.read(&mut buf[..cap]) {
            Ok(0) => Ok(0),
            Ok(n) => {
                self.bytes_read = self.bytes_read.saturating_add(n as u64);
                if self.bytes_read > self.max_bytes {
                    self.exceeded_limit = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "response exceeds size limit",
                    ));
                }
                Ok(n)
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                if self.cancel_flag.load(Ordering::Acquire) {
                    self.cancelled = true;
                    return Err(std::io::Error::other("request cancelled"));
                }
                Err(e)
            }
            Err(e) => {
                self.io_error = Some(std::io::Error::new(e.kind(), e.to_string()));
                Err(e)
            }
        }
    }
}

/// Streams and parses a control-plane HTTP response body over a `64 KiB` `BufReader` without
/// buffering the full body in RAM, while preserving target-aware `CONTROL_PLANE_BODY_LIMIT`
/// enforcement (`256 MiB` native / `32 MiB` `wasm32`, `32.1`), cancellation checks, transport
/// I/O retry semantics, wire `Content-Length` truncation detection (`31.1`), and structured
/// `S3nomiError` codes from `parse_fn` (`34.1`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_bounded_reader_checked<T, P>(
    resp: HttpResponse,
    attempt: u32,
    max_attempts: u32,
    op_label: &str,
    read_err_prefix: &str,
    cancel_flag: &AtomicBool,
    parse_fn: P,
) -> RetryDecision<T>
where
    P: FnOnce(&mut std::io::BufReader<&mut dyn Read>) -> Result<T, S3nomiError>,
{
    let max_cp_bytes = CONTROL_PLANE_BODY_LIMIT;
    let declared = resp.content_length();
    // Wire-vs-decoded sign-trichotomy (`32.1`, same class as `read_bounded_body_checked`):
    // under a non-identity `Content-Encoding` the transport transparently decompresses, so
    // `reader.bytes_read` (decoded `D`) legitimately differs from the wire `Content-Length`
    // `M` in BOTH directions and the lower-bound `D < M` truncation check below is unsound.
    let completeness_checkable = wire_completeness_checkable(resp.headers());
    if let Some(len) = declared {
        if len > max_cp_bytes {
            return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(format!(
                "{op_label} response exceeds size limit ({len} > {max_cp_bytes} bytes)"
            )));
        }
    }

    let mut reader = BoundedResponseReader {
        inner: resp,
        max_bytes: max_cp_bytes,
        cancel_flag,
        bytes_read: 0,
        exceeded_limit: false,
        cancelled: false,
        io_error: None,
    };

    let parse_res = {
        let dyn_reader: &mut dyn Read = &mut reader;
        let mut buf_reader = std::io::BufReader::with_capacity(64 * 1024, dyn_reader);
        parse_fn(&mut buf_reader)
    };

    if reader.cancelled || cancel_flag.load(Ordering::Acquire) {
        return RetryDecision::Fail(S3nomiError::cancelled());
    }
    if reader.exceeded_limit {
        return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(format!(
            "{op_label} response exceeds size limit ({max_cp_bytes} bytes)"
        )));
    }
    if let Some(io_err) = reader.io_error.take() {
        return if attempt < max_attempts {
            RetryDecision::Retry
        } else {
            RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                "{read_err_prefix}: {io_err}"
            )))
        };
    }

    if declared.is_some() || parse_res.is_ok() {
        let mut scratch = [0u8; 8192];
        loop {
            match reader.read(&mut scratch) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted && !reader.cancelled => {
                    continue;
                }
                Err(_) => break,
            }
        }
        if reader.cancelled || cancel_flag.load(Ordering::Acquire) {
            return RetryDecision::Fail(S3nomiError::cancelled());
        }
        if reader.exceeded_limit {
            return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(format!(
                "{op_label} response exceeds size limit ({max_cp_bytes} bytes)"
            )));
        }
        if let Some(io_err) = reader.io_error.take() {
            return if attempt < max_attempts {
                RetryDecision::Retry
            } else {
                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                    "{read_err_prefix}: {io_err}"
                )))
            };
        }
    }

    // Only enforce the lower-bound `D < M` completeness check for identity bodies (`32.1`).
    if completeness_checkable {
        if let Some(expected_len) = declared {
            if reader.bytes_read < expected_len {
                return if attempt < max_attempts {
                    RetryDecision::Retry
                } else {
                    RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                        "Incomplete response body: received {} of {} bytes",
                        reader.bytes_read, expected_len
                    )))
                };
            }
        }
    }

    match parse_res {
        Ok(val) => RetryDecision::Done(val),
        Err(err) => RetryDecision::Fail(err),
    }
}

impl S3HttpClient {
    /// Computes the total wall-clock timeout for a `PutObject` upload of `payload_len` bytes.
    /// Starts from `self.data_transfer_timeout` (default 300s), adds an extra commit window
    /// when `is_sync` is `true`, and scales linearly with `payload_len` assuming a conservative
    /// floor of `MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC` (512 KiB/s) so large fast-mode or
    /// sync-mode uploads (100 MiB–1 GiB) never time out prematurely.
    pub fn upload_timeout_for(&self, payload_len: u64, is_sync: bool) -> Duration {
        let size_allowance =
            Duration::from_secs(payload_len / MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC);
        let sync_allowance = if is_sync {
            if self.data_transfer_timeout >= DEFAULT_DATA_TRANSFER_TIMEOUT {
                DEFAULT_SYNC_COMMIT_EXTRA_TIMEOUT
            } else {
                self.data_transfer_timeout / 2
            }
        } else {
            Duration::ZERO
        };
        self.data_transfer_timeout
            .saturating_add(sync_allowance)
            .saturating_add(size_allowance)
    }

    /// Computes the total wall-clock timeout for a `GetObject` download, scaling
    /// linearly above `self.data_transfer_timeout` (default 300s) when `expected_size_bytes`
    /// is provided so uncached Autonomi P2P retrievals and large downloads (up to 1 GiB)
    /// do not abort at 30 seconds.
    pub fn download_timeout_for(&self, expected_size_bytes: u64) -> Duration {
        let size_allowance =
            Duration::from_secs(expected_size_bytes / MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC);
        self.data_transfer_timeout.saturating_add(size_allowance)
    }

    fn is_notice_carrying_route(op_label: &str) -> bool {
        op_label == "S3 ListObjectsV2"
            || op_label == "S3 HEAD"
            || op_label.starts_with("S3 GET manifest")
            || op_label == "S3 GET /_s3nomi/shares"
    }

    fn is_shares_eligibility_route(op_label: &str) -> bool {
        op_label == "S3 ListObjectsV2"
            || op_label == "S3 HeadBucket"
            || op_label == "S3 HEAD Bucket"
            || op_label == "S3 ListBuckets"
            || op_label.starts_with("S3 GET manifest")
    }

    pub(crate) fn record_advisory_headers_from_response(
        &self,
        op_label: &str,
        status: http::StatusCode,
        headers: &HeaderMap,
    ) -> bool {
        let had_maintenance_hdr = if !(300..400).contains(&status.as_u16()) {
            super::maintenance::record_maintenance_header_for_endpoint(&self.endpoint, headers)
        } else {
            false
        };
        if let Some(is_devnet) = parse_devnet_gateway_header(headers) {
            record_devnet_gateway_flag_for_endpoint(&self.endpoint, is_devnet);
        }
        let Some(key) = advisory_store_key(&self.endpoint, &self.access_key) else {
            return had_maintenance_hdr;
        };
        let adv = parse_gateway_advisory_headers(headers);
        let clear_pending_notices = status.is_success()
            && adv.pending_notices.is_none()
            && Self::is_notice_carrying_route(op_label);
        let clear_deactivation = status.is_success()
            && adv.deactivation_reason.is_none()
            && !op_label.contains("manifest")
            && !op_label.contains("notices");
        let clear_shares_eligible = status.is_success()
            && adv.shares_eligible.is_none()
            && Self::is_shares_eligibility_route(op_label);
        if adv.pending_notices.is_none()
            && adv.deactivation_reason.is_none()
            && adv.shares_eligible.is_none()
            && !clear_pending_notices
            && !clear_deactivation
            && !clear_shares_eligible
        {
            return had_maintenance_hdr;
        }
        let mut guard = gateway_advisory_store()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&key)
            && adv.pending_notices.is_none()
            && adv.deactivation_reason.is_none()
            && adv.shares_eligible.is_none()
        {
            return had_maintenance_hdr;
        }
        if !guard.contains_key(&key) && guard.len() >= MAX_GATEWAY_ADVISORY_STORE_ENTRIES {
            if let Some(evict_key) = guard.keys().next().cloned() {
                guard.remove(&evict_key);
            }
        }
        let entry = guard.entry(key).or_default();
        if let Some(count) = adv.pending_notices {
            entry.pending_notices = Some(count);
        } else if clear_pending_notices {
            entry.pending_notices = Some(0);
        }
        if let Some(reason) = adv.deactivation_reason {
            entry.deactivation_reason = Some(reason);
        } else if clear_deactivation {
            entry.deactivation_reason = None;
        }
        if let Some(is_devnet) = adv.is_devnet_gateway {
            entry.is_devnet_gateway = Some(is_devnet);
        }
        if status.is_success() {
            if let Some(eligible) = adv.shares_eligible {
                entry.shares_eligible = Some(eligible);
            } else if clear_shares_eligible {
                entry.shares_eligible = Some(false);
            }
        }
        had_maintenance_hdr
    }

    pub(crate) fn classify_s3_http_error_with_headers(
        op_prefix: &str,
        status: http::StatusCode,
        headers: &HeaderMap,
        err_text: &str,
    ) -> S3nomiError {
        let redacted =
            crate::api::client::diagnostics::redact_diagnostic_text(err_text.to_string());
        if status.as_u16() == 403 && is_lapsed_natural_expiry_header(headers) {
            return S3nomiError::subscription_lapsed_natural_expiry(format!(
                "{op_prefix} returned status {status} (lapsed_natural_expiry): {redacted}"
            ));
        }
        let err = Self::classify_s3_http_error(op_prefix, status, &redacted);
        if err.code == S3nomiErrorCode::ClockSkewed {
            if let Some(skew_note) = format_clock_skew_hint_from_headers(headers) {
                return S3nomiError::new(err.code, format!("{} ({skew_note})", err.message));
            }
        }
        err
    }

    pub(crate) fn classify_s3_http_error(
        op_prefix: &str,
        status: http::StatusCode,
        err_text: &str,
    ) -> S3nomiError {
        let redacted =
            crate::api::client::diagnostics::redact_diagnostic_text(err_text.to_string());
        let status_u16 = status.as_u16();
        if status_u16 == 403
            && redacted
                .to_ascii_lowercase()
                .contains("lapsed_natural_expiry")
        {
            return S3nomiError::subscription_lapsed_natural_expiry(format!(
                "{op_prefix} returned status {status} (lapsed_natural_expiry): {redacted}"
            ));
        }
        let code = match parse_s3_error_xml(&redacted) {
            Some(xml_err) => classify_s3_xml_error_code(status_u16, &xml_err.code),
            None => match status_u16 {
                // `32.10`, `32.13`: gateways/proxies also return HTTP `400` (not only `401`/`403`)
                // with a non-XML `RequestTimeTooSkewed` body — classify it as `ClockSkewed`, not
                // `Internal`, so the localized actionable guidance surfaces.
                400 | 401 | 403 if redacted.contains("RequestTimeTooSkewed") => {
                    S3nomiErrorCode::ClockSkewed
                }
                401 | 403 => S3nomiErrorCode::AuthFailed,
                404 => S3nomiErrorCode::NotFound,
                408 => S3nomiErrorCode::StreamInterrupted,
                429 | 503 => S3nomiErrorCode::RateLimited,
                _ if redacted.contains("Rate limit") || redacted.contains("Server busy") => {
                    S3nomiErrorCode::RateLimited
                }
                _ => S3nomiErrorCode::Internal,
            },
        };
        S3nomiError::new(
            code,
            format!("{op_prefix} returned status {status}: {redacted}"),
        )
    }

    pub(crate) fn is_slow_down_response(status: u16, err_text: &str) -> bool {
        if status == 503 || status == 429 {
            return true;
        }
        match parse_s3_error_xml(err_text) {
            Some(xml_err) => {
                classify_s3_xml_error_code(status, &xml_err.code) == S3nomiErrorCode::RateLimited
            }
            None => err_text.contains("Rate limit") || err_text.contains("Server busy"),
        }
    }

    /// Strict `43.1` sync-spool detector (`../s3nomi` `17.2`):
    ///
    /// A `400`/`408` sync error may ONLY be treated as `"spooled"` when the server explicitly
    /// sends `x-s3nomi-spooled: true` OR (for older servers that omit the header) the message
    /// explicitly confirms spooling without any abort/rollback/throughput-floor tokens.
    /// Bare `<Code>RequestTimeout</Code>` responses MUST NEVER be downgraded to `"spooled"`.
    pub(crate) fn is_sync_commit_timeout_response(
        is_sync: bool,
        status: u16,
        resp_headers: &HeaderMap,
        err_text: &str,
    ) -> bool {
        if !is_sync || (status != 400 && status != 408) {
            return false;
        }
        if let Some(hdr_val) = resp_headers
            .get("x-s3nomi-spooled")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return hdr_val.eq_ignore_ascii_case("true");
        }
        let msg = match parse_s3_error_xml(err_text) {
            Some(xml_err) => xml_err.message,
            None => err_text.to_string(),
        };
        let msg_lc = msg.to_ascii_lowercase();
        let has_abort_or_rollback_token = msg_lc.contains("rolled back")
            || msg_lc.contains("aborted")
            || msg_lc.contains("dropped below")
            || msg_lc.contains("idle connections");
        if has_abort_or_rollback_token {
            return false;
        }
        msg.contains("Upload spooled but timed out")
            || msg.contains("timed out waiting for decentralized Autonomi commit")
    }

    /// Returns `true` when an upload HTTP response is a transient non-spooled `RequestTimeout`
    /// (`400`/`408`) eligible for bounded per-part / replayable-PUT retry (`43.1`).
    pub(crate) fn is_retryable_upload_timeout_response(
        status: u16,
        resp_headers: &HeaderMap,
        err_text: &str,
    ) -> bool {
        if status != 400 && status != 408 {
            return false;
        }
        if resp_headers
            .get("x-s3nomi-spooled")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        {
            return false;
        }
        if Self::is_sync_commit_timeout_response(true, status, resp_headers, err_text) {
            return false;
        }
        match parse_s3_error_xml(err_text) {
            Some(xml_err) => {
                matches!(
                    xml_err.code.trim(),
                    "RequestTimeout" | "RequestTimeoutException"
                ) || status == 408
            }
            None => status == 408 || err_text.contains("RequestTimeout"),
        }
    }

    /// `408 Request Timeout` / `502 Bad Gateway` / `504 Gateway Time-out` / Cloudflare
    /// `520 Web Server Returns an Unknown Error`, `522 Connection Timed Out` and `524 A Timeout
    /// Occurred` (`100s` origin response timeout) returned by an intermediate reverse proxy or
    /// load balancer while the s3nomi gateway is still assembling parts and committing to
    /// Autonomi P2P + EVM settlement: the `POST ?uploadId=` was delivered, so the commit outcome
    /// is INDETERMINATE and MUST be reconciled via `HeadObject` before any abort (`32.3`, `32.13`).
    pub(crate) fn is_indeterminate_commit_status(status: u16) -> bool {
        matches!(status, 408 | 502 | 504 | 520 | 522 | 524)
    }

    /// `true` when `err` was produced by `mark_indeterminate_commit_error`: the
    /// `CompleteMultipartUpload` verdict is unknown (proxy `502`/`504` or post-dispatch
    /// transport timeout) and the `HeadObject` probe could not prove rejection. Callers MUST
    /// suppress `AbortMultipartUpload` so an in-progress or completed gateway commit is never
    /// destroyed; the `24h` `abort_stale_multipart_uploads` sweep reaps genuine orphans (`32.3`).
    pub(crate) fn is_indeterminate_commit_error(err: &S3nomiError) -> bool {
        err.message.contains(INDETERMINATE_COMMIT_MARKER)
    }

    /// Marks an already-classified `CompleteMultipartUpload` failure as INDETERMINATE: the
    /// `POST ?uploadId=` was dispatched but a `502`/`504`/transport timeout prevented the client
    /// from observing the gateway's verdict, and the `HeadObject` reconciliation probe could not
    /// prove the object was materialized. Callers MUST suppress `AbortMultipartUpload` for such
    /// errors (the gateway may still be assembling/committing; the `24h`
    /// `abort_stale_multipart_uploads` sweep reaps genuinely orphaned uploads) (`32.3`).
    pub(crate) fn mark_indeterminate_commit_error(err: S3nomiError) -> S3nomiError {
        if err.message.contains(INDETERMINATE_COMMIT_MARKER) {
            return err;
        }
        S3nomiError::new(
            err.code,
            format!("{INDETERMINATE_COMMIT_MARKER} {}", err.message),
        )
    }

    pub(crate) fn try_downgrade_sync_commit_timeout(
        is_sync: bool,
        requested_standalone: bool,
        status: u16,
        resp_headers: &HeaderMap,
        err_text: &str,
        clean_key: &str,
        fallback_file_length: u64,
    ) -> Option<PutObjectResult> {
        if !Self::is_sync_commit_timeout_response(is_sync, status, resp_headers, err_text) {
            return None;
        }
        let commit_hdrs = parse_s3nomi_commit_headers(resp_headers);
        let is_standalone =
            !clean_key.ends_with('/') && commit_hdrs.standalone.unwrap_or(requested_standalone);
        Some(PutObjectResult {
            key: clean_key.to_string(),
            etag: commit_hdrs.etag,
            data_map: SPOOLED_DATAMAP.to_string(),
            batch_offset: 0,
            file_length: fallback_file_length,
            is_standalone,
            s3n_bind: None,
            is_devnet_gateway: commit_hdrs.is_devnet_gateway,
        })
    }

    fn format_transport_error(op_label: &str, err: &dyn std::error::Error) -> String {
        let mut msg = format!("{} failed: {}", op_label, err);
        let mut curr = err;
        while let Some(src) = curr.source() {
            msg.push_str(&format!(" (caused by: {})", src));
            curr = src;
        }
        msg
    }

    pub(crate) fn ensure_secure_transport(&self) -> Result<(), S3nomiError> {
        ensure_endpoint_secure_transport(&self.endpoint)
    }

    pub(crate) fn execute_with_retry<T, F, H>(
        &self,
        op_label: &str,
        max_attempts: u32,
        mut send_attempt: F,
        mut handle_response: H,
    ) -> Result<T, S3nomiError>
    where
        F: FnMut(u32) -> Result<HttpResponse, HttpTransportError>,
        H: FnMut(u32, u32, HttpResponse) -> RetryDecision<T>,
    {
        self.ensure_secure_transport()?;
        let mut attempt = 0u32;
        loop {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            attempt += 1;

            match send_attempt(attempt) {
                Ok(resp) => {
                    let status_u16 = resp.status().as_u16();
                    let had_maintenance_hdr = self.record_advisory_headers_from_response(
                        op_label,
                        resp.status(),
                        resp.headers(),
                    );
                    let gateway_error_without_maintenance_hdr =
                        (status_u16 == 502 || status_u16 == 503) && !had_maintenance_hdr;
                    match handle_response(attempt, max_attempts, resp) {
                        RetryDecision::Done(val) => return Ok(val),
                        RetryDecision::Fail(err) => {
                            if gateway_error_without_maintenance_hdr
                                && op_label != "S3 GET /_s3nomi/maintenance"
                            {
                                self.maybe_probe_maintenance_on_gateway_error();
                            }
                            return Err(err);
                        }
                        RetryDecision::Retry => {
                            if attempt < max_attempts {
                                let base_ms = 100u64 * (1 << (attempt - 1));
                                let jitter_ms = now_unix_millis().rem_euclid(50) as u64;
                                if cancellable_sleep(
                                    Duration::from_millis(base_ms + jitter_ms),
                                    &self.cancel_flag,
                                ) {
                                    return Err(S3nomiError::cancelled());
                                }
                                continue;
                            }
                            if gateway_error_without_maintenance_hdr
                                && op_label != "S3 GET /_s3nomi/maintenance"
                            {
                                self.maybe_probe_maintenance_on_gateway_error();
                            }
                            return Err(S3nomiError::internal(format!(
                                "{} exceeded maximum retry attempts",
                                op_label
                            )));
                        }
                    }
                }
                Err(e) => {
                    if self.is_cancelled() {
                        return Err(S3nomiError::cancelled());
                    }
                    if let Some(sec_err) = extract_transport_security_error_for_endpoint(
                        &e,
                        self.is_strict_pq_transport(),
                    ) {
                        return Err(sec_err);
                    }
                    let transient = e.is_connect() || e.is_timeout() || e.is_request();
                    if transient && attempt < max_attempts {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if cancellable_sleep(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err(S3nomiError::cancelled());
                        }
                        continue;
                    }
                    if self.is_cancelled() {
                        return Err(S3nomiError::cancelled());
                    }
                    let code = if e.is_connect() || e.is_timeout() {
                        S3nomiErrorCode::StreamInterrupted
                    } else {
                        S3nomiErrorCode::Internal
                    };
                    return Err(S3nomiError::new(
                        code,
                        Self::format_transport_error(op_label, &e),
                    ));
                }
            }
        }
    }
}
