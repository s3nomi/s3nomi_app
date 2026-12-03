use super::*;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::time::Duration;
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpErrorKind {
    Connect,
    Timeout,
    Request,
}

#[derive(Debug, Clone)]
pub struct HttpError {
    msg: String,
    kind: HttpErrorKind,
    /// `true` when the failure occurred AFTER `xhr.send()` was invoked (`32.13`): the request
    /// bytes were handed to the browser/network stack, so a write's outcome is INDETERMINATE
    /// even though the transport reports a connect-style failure (`status == 0`).
    post_dispatch: bool,
}

impl HttpError {
    pub fn new(msg: impl Into<String>) -> Self {
        let msg = msg.into();
        let lower = msg.to_ascii_lowercase();
        let kind = if lower.contains("timeout") || lower.contains("timed out") {
            HttpErrorKind::Timeout
        } else if lower.contains("connect")
            || lower.contains("network")
            || lower.contains("status 0")
        {
            HttpErrorKind::Connect
        } else {
            HttpErrorKind::Request
        };
        Self {
            msg,
            kind,
            post_dispatch: false,
        }
    }
    pub fn connect(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            kind: HttpErrorKind::Connect,
            post_dispatch: false,
        }
    }
    /// Connect-classified failure raised AFTER `xhr.send()` dispatched the request body
    /// (`32.13`): `is_connect()` stays `true` for pre-dispatch retry policy, but
    /// `post_dispatched()` lets commit paths (e.g. `CompleteMultipartUpload`) treat the
    /// outcome as INDETERMINATE instead of blindly retrying.
    pub fn post_send_connect(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            kind: HttpErrorKind::Connect,
            post_dispatch: true,
        }
    }
    pub fn timeout(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            kind: HttpErrorKind::Timeout,
            post_dispatch: false,
        }
    }
    pub fn request(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            kind: HttpErrorKind::Request,
            post_dispatch: false,
        }
    }
    pub fn is_connect(&self) -> bool {
        self.kind == HttpErrorKind::Connect
    }
    pub fn is_timeout(&self) -> bool {
        self.kind == HttpErrorKind::Timeout
    }
    pub fn is_request(&self) -> bool {
        self.kind == HttpErrorKind::Request
    }
    /// `true` when this error proves the request bytes were already handed to the network
    /// stack after `send()` (`32.13`).
    pub fn post_dispatched(&self) -> bool {
        self.post_dispatch
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.msg)
    }
}

impl std::error::Error for HttpError {}

#[derive(Clone, Default)]
pub struct ReqwestClient {
    default_timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
}

#[derive(Default)]
pub struct ClientBuilder {
    default_timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
}

impl ClientBuilder {
    pub fn timeout(mut self, d: Duration) -> Self {
        self.default_timeout = Some(d);
        self
    }
    pub fn connect_timeout(mut self, d: Duration) -> Self {
        self.connect_timeout = Some(d);
        self
    }
    pub fn pool_max_idle_per_host(self, _n: usize) -> Self {
        self
    }
    pub fn pool_idle_timeout(self, _d: Duration) -> Self {
        self
    }
    pub fn tcp_keepalive(self, _d: Duration) -> Self {
        self
    }
    pub fn build(self) -> Result<ReqwestClient, HttpError> {
        Ok(ReqwestClient {
            default_timeout: self.default_timeout,
            connect_timeout: self.connect_timeout,
        })
    }
}

impl ReqwestClient {
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }
    pub fn get(&self, url: &str) -> RequestBuilder {
        RequestBuilder::new("GET", url, self.default_timeout, self.connect_timeout)
    }
    pub fn put(&self, url: &str) -> RequestBuilder {
        RequestBuilder::new("PUT", url, self.default_timeout, self.connect_timeout)
    }
    pub fn post(&self, url: &str) -> RequestBuilder {
        RequestBuilder::new("POST", url, self.default_timeout, self.connect_timeout)
    }
    pub fn head(&self, url: &str) -> RequestBuilder {
        RequestBuilder::new("HEAD", url, self.default_timeout, self.connect_timeout)
    }
    pub fn delete(&self, url: &str) -> RequestBuilder {
        RequestBuilder::new("DELETE", url, self.default_timeout, self.connect_timeout)
    }
}

pub struct RequestBuilder {
    method: String,
    url: String,
    headers: HeaderMap,
    body: Option<bytes::Bytes>,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
}

impl RequestBuilder {
    fn new(
        method: &str,
        url: &str,
        timeout: Option<Duration>,
        connect_timeout: Option<Duration>,
    ) -> Self {
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers: HeaderMap::new(),
            body: None,
            timeout,
            connect_timeout,
        }
    }
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        self.headers.extend(headers);
        self
    }
    pub fn header<K>(mut self, key: K, val: HeaderValue) -> Self
    where
        HeaderName: TryFrom<K>,
    {
        if let Ok(name) = HeaderName::try_from(key) {
            self.headers.insert(name, val);
        }
        self
    }
    pub fn body(mut self, body: impl Into<bytes::Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }
    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = Some(d);
        self
    }

    pub fn send(self) -> Result<Response, HttpError> {
        let global = js_sys::global();
        let is_worker = js_sys::Reflect::get(&global, &JsValue::from_str("document"))
            .map(|v| v.is_undefined() || v.is_null())
            .unwrap_or(true);

        let xhr_ctor = js_sys::Reflect::get(&global, &JsValue::from_str("XMLHttpRequest"))
            .map_err(|e| HttpError::request(format!("XMLHttpRequest unavailable: {:?}", e)))?;
        let xhr_fn: js_sys::Function = xhr_ctor.into();
        let xhr = js_sys::Reflect::construct(&xhr_fn, &js_sys::Array::new()).map_err(|e| {
            HttpError::request(format!("Failed to construct XMLHttpRequest: {:?}", e))
        })?;

        let open_fn: js_sys::Function = js_sys::Reflect::get(&xhr, &JsValue::from_str("open"))
            .map_err(|e| HttpError::request(format!("XHR.open missing: {:?}", e)))?
            .into();
        open_fn
            .call3(
                &xhr,
                &JsValue::from_str(&self.method),
                &JsValue::from_str(&self.url),
                &JsValue::from_bool(false),
            )
            .map_err(|e| HttpError::request(format!("XHR.open failed: {:?}", e)))?;

        let effective_timeout = self.timeout.or(self.connect_timeout);
        if is_worker {
            // Inside a DedicatedWorkerGlobalScope (FRB's Web Worker pool), WHATWG XHR
            // supports `responseType = "arraybuffer"` and `timeout` on synchronous XHR.
            let _ = js_sys::Reflect::set(
                &xhr,
                &JsValue::from_str("responseType"),
                &JsValue::from_str("arraybuffer"),
            );
            if let Some(dur) = effective_timeout {
                let timeout_ms = dur.as_millis().min(u32::MAX as u128) as f64;
                let _ = js_sys::Reflect::set(
                    &xhr,
                    &JsValue::from_str("timeout"),
                    &JsValue::from_f64(timeout_ms),
                );
            }
        } else if let Ok(override_fn_val) =
            js_sys::Reflect::get(&xhr, &JsValue::from_str("overrideMimeType"))
        {
            // Fallback when invoked on `Window`: `x-user-defined` preserves raw 0x00..0xFF
            // octets in the low 8 bits of each UTF-16 code unit without UTF-8 lossy corruption.
            if override_fn_val.is_function() {
                let override_fn: js_sys::Function = override_fn_val.into();
                let _ = override_fn.call1(
                    &xhr,
                    &JsValue::from_str("text/plain; charset=x-user-defined"),
                );
            }
        }

        let set_header_fn: js_sys::Function =
            js_sys::Reflect::get(&xhr, &JsValue::from_str("setRequestHeader"))
                .map_err(|e| HttpError::request(format!("XHR.setRequestHeader missing: {:?}", e)))?
                .into();
        for (name, value) in &self.headers {
            let k = name.as_str();
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            if let Ok(v) = value.to_str() {
                let _ = set_header_fn.call2(&xhr, &JsValue::from_str(k), &JsValue::from_str(v));
            }
        }
        // Force browser HTTP cache revalidation on `GET` / `Range` requests (`LOAD_VALIDATE_CACHE`
        // via `no-cache` + `max-age=0` and `no-store` to discourage disk persistence) so overwritten
        // S3 objects are never served stale from a prior `206 Partial Content` sparse cache entry.
        if self.method.eq_ignore_ascii_case("GET") {
            if !self.headers.contains_key("cache-control") {
                let _ = set_header_fn.call2(
                    &xhr,
                    &JsValue::from_str("cache-control"),
                    &JsValue::from_str("no-cache, no-store, max-age=0"),
                );
            }
            if !self.headers.contains_key("pragma") {
                let _ = set_header_fn.call2(
                    &xhr,
                    &JsValue::from_str("pragma"),
                    &JsValue::from_str("no-cache"),
                );
            }
        }

        let send_fn: js_sys::Function = js_sys::Reflect::get(&xhr, &JsValue::from_str("send"))
            .map_err(|e| HttpError::request(format!("XHR.send missing: {:?}", e)))?
            .into();
        let body_val = match &self.body {
            Some(b) if !b.is_empty() => js_sys::Uint8Array::from(b.as_ref()).into(),
            _ => JsValue::NULL,
        };
        let page_origin = js_sys::Reflect::get(&global, &JsValue::from_str("location"))
            .ok()
            .filter(|v| !v.is_undefined() && !v.is_null())
            .and_then(|loc| js_sys::Reflect::get(&loc, &JsValue::from_str("origin")).ok())
            .and_then(|v| v.as_string());
        let cors_hint = if is_cross_origin_request_url(&self.url, page_origin.as_deref()) {
            " (cross-origin request blocked or gateway unreachable: verify S3nomi reverse-proxy CORS headers Access-Control-Allow-Origin, Access-Control-Allow-Methods, Access-Control-Allow-Headers, and Cross-Origin-Resource-Policy: cross-origin)"
        } else {
            ""
        };

        let start_ms = js_sys::Date::now();
        if let Err(e) = send_fn.call1(&xhr, &body_val) {
            let elapsed_ms = (js_sys::Date::now() - start_ms).max(0.0) as u128;
            if let Some(dur) = effective_timeout {
                if elapsed_ms >= dur.as_millis() {
                    return Err(HttpError::timeout(format!(
                        "XHR request timed out after {}ms: {:?}",
                        elapsed_ms, e
                    )));
                }
            }
            let err_str = format!("{:?}", e);
            if err_str.to_ascii_lowercase().contains("timeout") {
                return Err(HttpError::timeout(format!(
                    "XHR timeout error: {}",
                    err_str
                )));
            }
            // Post-`send()` drop (`32.13`): `xhr.send()` was already invoked, so the request
            // bytes were handed to the browser/network stack — mark post-dispatch so commit
            // paths treat the outcome as INDETERMINATE rather than blindly retrying.
            return Err(HttpError::post_send_connect(format!(
                "XHR network error: {}{}",
                err_str, cors_hint
            )));
        }

        let status_code = js_sys::Reflect::get(&xhr, &JsValue::from_str("status"))
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as u16;
        if status_code == 0 {
            let elapsed_ms = (js_sys::Date::now() - start_ms).max(0.0) as u128;
            if let Some(dur) = effective_timeout {
                if elapsed_ms >= dur.as_millis() {
                    return Err(HttpError::timeout(format!(
                        "Request timed out after {}ms (status 0)",
                        elapsed_ms
                    )));
                }
            }
            // Post-`send()` `status == 0` drop (`32.13`): the browser already dispatched the
            // request body before the connection dropped — mark post-dispatch so commit paths
            // treat the outcome as INDETERMINATE rather than blindly retrying.
            return Err(HttpError::post_send_connect(format!(
                "Network request failed (status 0){}",
                cors_hint
            )));
        }
        let status = reqwest::StatusCode::from_u16(status_code)
            .unwrap_or(reqwest::StatusCode::INTERNAL_SERVER_ERROR);

        let response_url = js_sys::Reflect::get(&xhr, &JsValue::from_str("responseURL"))
            .ok()
            .and_then(|v| v.as_string());
        if let Err(redirect_err) =
            super::validate_xhr_response_url(&self.url, response_url.as_deref())
        {
            return Err(HttpError::request(redirect_err.message));
        }

        let mut resp_headers = HeaderMap::new();
        if let Ok(get_all_fn_val) =
            js_sys::Reflect::get(&xhr, &JsValue::from_str("getAllResponseHeaders"))
        {
            let get_all_fn: js_sys::Function = get_all_fn_val.into();
            if let Ok(raw_headers_val) = get_all_fn.call0(&xhr) {
                if let Some(raw_headers) = raw_headers_val.as_string() {
                    resp_headers = parse_raw_response_headers(&raw_headers);
                }
            }
        }

        // Retain the XHR response as a JS-side view (`32.1`): the `ArrayBuffer` / JS string stays
        // in the JS engine's heap, OUTSIDE the hard-capped 256 MiB shared `WebAssembly.Memory`,
        // and is copied into caller buffers only in bounded slices by `std::io::Read::read`
        // (`Uint8Array::subarray(..).copy_to(..)`). Eagerly materializing the full body into a
        // Rust `Vec` upfront previously exhausted the shared WASM heap during 60 s manifest
        // polling and, under
        // `panic = "abort"`, trapped the Web Worker while holding `dlmalloc`/session locks.
        let body = js_sys::Reflect::get(&xhr, &JsValue::from_str("response"))
            .ok()
            .filter(|v| !v.is_null() && !v.is_undefined())
            .map(|v| {
                if v.is_instance_of::<js_sys::ArrayBuffer>() {
                    ResponseBody::ArrayBuffer(js_sys::Uint8Array::new(&v))
                } else if v.js_typeof() == JsValue::from_str("string") {
                    // `Window` `x-user-defined` fallback: `XMLHttpRequest.response` is a
                    // *primitive* string here, for which `instanceof String` is `false`, so the
                    // discriminator must be `typeof` (`32.1`). Keep the JS string itself (never
                    // `as_string()`, which would copy the full body into the WASM heap) and mask
                    // each UTF-16 code unit to its low 8 bits lazily during `read`.
                    ResponseBody::Text(v.unchecked_into::<js_sys::JsString>())
                } else {
                    ResponseBody::Empty
                }
            })
            .unwrap_or(ResponseBody::Empty);

        Ok(Response {
            status,
            headers: resp_headers,
            body,
            pos: 0,
        })
    }
}

/// JS-side view over an `XMLHttpRequest` response body kept outside WASM linear memory (`32.1`).
enum ResponseBody {
    /// View over the XHR `ArrayBuffer` (`responseType = "arraybuffer"`, Web Worker path).
    ArrayBuffer(js_sys::Uint8Array),
    /// `x-user-defined` text response on `Window`; bytes are the low 8 bits of each code unit.
    Text(js_sys::JsString),
    Empty,
}

pub struct Response {
    status: reqwest::StatusCode,
    headers: HeaderMap,
    body: ResponseBody,
    pos: usize,
}

impl Response {
    pub fn status(&self) -> reqwest::StatusCode {
        self.status
    }
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Byte length of the retained JS-side body view without copying any bytes into WASM memory.
    fn body_byte_len(&self) -> usize {
        match &self.body {
            ResponseBody::ArrayBuffer(view) => view.byte_length() as usize,
            ResponseBody::Text(text) => text.length() as usize,
            ResponseBody::Empty => 0,
        }
    }

    /// Effective body length for ceiling and completeness guards (`32.1`).
    ///
    /// Browser `XMLHttpRequest` **always** transparently decompresses non-identity
    /// `Content-Encoding` (`gzip` / `br` / `zstd`) into `xhr.response`, so the wire
    /// `Content-Length` header (compressed size `M`) is unsound metadata for the decoded
    /// stream `D` in BOTH directions (`D > M` typical, `D < M` for tiny payloads where
    /// framing overhead exceeds savings). Whenever a non-identity `Content-Encoding` is
    /// present, report the retained JS-side `Uint8Array::byte_length()` / string length
    /// (the actual decoded size) instead, so `read_bounded_body_checked` /
    /// `stream_bounded_json_checked` enforce their ceilings against `D` in `O(1)` before
    /// any WASM allocation and never falsely flag `D < M` as truncation.
    pub fn content_length(&self) -> Option<u64> {
        let transparently_decoded = self
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                let s = s.trim().to_ascii_lowercase();
                !s.is_empty() && s != "identity"
            })
            .unwrap_or(false);
        if transparently_decoded {
            return Some(self.body_byte_len() as u64);
        }
        // Identity (or absent) encoding: clamp the parsed header UP to the retained JS-side
        // byte length (`32.1`). A lying understated `Content-Length` (`16` on a 70 MiB identity
        // body) must NOT bypass the `O(1)` pre-read `len > max_bytes` ceiling rejection and copy
        // 64 MiB into irreversible WASM linear memory before the streamed check fires. The
        // `.max` clamp still preserves `actual < hdr_len` truncation detection, because
        // `body_byte_len()` is the FULL retained XHR body length (an XHR response is complete by
        // the time `send()` returns), so a genuinely truncated body reports its true short length
        // only when the transport itself delivered fewer bytes than the header promised — which
        // the lower-bound `D < M` completeness guard in `read_bounded_body_checked` catches.
        let hdr_len = self
            .headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body_len = self.body_byte_len() as u64;
        Some(hdr_len.map(|h| h.max(body_len)).unwrap_or(body_len))
    }

    /// Materializes the full body into a Rust `Vec<u8>` only after checking the retained JS
    /// `Uint8Array::byte_length()` against `limit` and pre-reserving fallibly, so an oversized
    /// buffered response yields a clean `ObjectTooLargeForBuffer` error instead of an allocator
    /// OOM `unreachable` trap under `panic = "abort"` (`32.1`). The fill loop reads through a
    /// fixed 8 KiB window and `try_reserve`s before every extend — never `read_to_end`, whose
    /// infallible doubling growth would itself be a `panic = "abort"` trap point.
    fn read_all_bounded(&mut self, limit: u64, what: &str) -> Result<Vec<u8>, S3nomiError> {
        let len = self.body_byte_len();
        if (len as u64) > limit {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "{what} body ({len} bytes) exceeds the {limit} byte in-memory ceiling"
            )));
        }
        let mut vec: Vec<u8> = Vec::new();
        if len > 0 && vec.try_reserve_exact(len).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {len} bytes for {what} body"
            )));
        }
        let mut scratch = [0u8; 8192];
        loop {
            match std::io::Read::read(self, &mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    if vec.try_reserve(n).is_err() {
                        return Err(S3nomiError::object_too_large_for_buffer(format!(
                            "Unable to reserve memory while reading {what} body"
                        )));
                    }
                    vec.extend_from_slice(&scratch[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(S3nomiError::stream_interrupted(format!(
                        "Failed to read {what} body: {e}"
                    )))
                }
            }
        }
        Ok(vec)
    }

    pub fn bytes(mut self) -> Result<bytes::Bytes, S3nomiError> {
        Ok(bytes::Bytes::from(self.read_all_bounded(
            BUFFERED_OBJECT_LIMIT,
            "buffered response",
        )?))
    }

    pub fn text(mut self) -> Result<String, S3nomiError> {
        let raw = self.read_all_bounded(CONTROL_PLANE_BODY_LIMIT, "control-plane response")?;
        // Zero-copy valid-UTF-8 path (`32.13`): `String::from_utf8_lossy(&raw).into_owned()`
        // allocates a SECOND full-size copy even when the body is valid UTF-8; `from_utf8`
        // consumes the owned `Vec` in place, and only the invalid-UTF-8 fallback pays for a
        // lossy re-encode (from the borrowed error's valid prefix slices).
        Ok(String::from_utf8(raw)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }
}

impl std::io::Read for Response {
    /// Copies at most `buf.len()` bytes from the JS-side view into `buf` via
    /// `Uint8Array::subarray(pos, end).copy_to(..)` (`32.1`), so streaming consumers such as
    /// `stream_bounded_json_checked` / `fold_bucket_manifest` touch only the bounded read
    /// window (e.g. `64 KiB`) of WASM linear memory regardless of the raw response size.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &self.body {
            ResponseBody::Empty => Ok(0),
            ResponseBody::ArrayBuffer(view) => {
                let len = view.byte_length() as usize;
                if self.pos >= len {
                    return Ok(0);
                }
                let end = len.min(self.pos.saturating_add(buf.len()));
                let n = end - self.pos;
                view.subarray(self.pos as u32, end as u32)
                    .copy_to(&mut buf[..n]);
                self.pos = end;
                Ok(n)
            }
            ResponseBody::Text(text) => {
                let len = text.length() as usize;
                if self.pos >= len {
                    return Ok(0);
                }
                let end = len.min(self.pos.saturating_add(buf.len()));
                let n = end - self.pos;
                for (i, out) in buf[..n].iter_mut().enumerate() {
                    *out = ((text.char_code_at((self.pos + i) as u32) as u32) & 0xFF) as u8;
                }
                self.pos = end;
                Ok(n)
            }
        }
    }
}

/// `--cfg s3nomi_it_hooks`-gated `#[wasm_bindgen]` integration hooks (`32.1`).
///
/// Compiled ONLY when the crate is built with `RUSTFLAGS="--cfg s3nomi_it_hooks"`, which is
/// NEVER used by the shipped `web/pkg/` release bundle (`tool/build_web_wasm.sh` fails closed
/// if any `s3nomiIt*` export leaks into the production glue or WASM binary). Only
/// `tool/build_web_wasm_it.sh` passes the cfg to produce the test-only `test/web/pkg-it/`
/// artifact exercised end-to-end by `test/web/wasm_xhr_stream_it.mjs`, which injects a mock
/// `XMLHttpRequest` on `globalThis` and drives the genuine `send()` → `ResponseBody`
/// classification → bounded `Uint8Array::subarray(..).copy_to(..)` streaming path, the
/// `Response::bytes()` / `Response::text()` wasm32 heap ceilings, and the primitive-string
/// `Window` `x-user-defined` fallback inside the compiled WASM binary. They perform no
/// privileged work: they only read a caller-supplied URL through the same XHR shim the app
/// uses and return checksums/lengths/error tags as strings.
#[allow(unexpected_cfgs)] // `s3nomi_it_hooks` is injected via RUSTFLAGS by tool/build_web_wasm_it.sh
mod it_hooks_gate {
    #[cfg(s3nomi_it_hooks)]
    pub mod integration_hooks {
        use super::super::ReqwestClient;
        use crate::s3_client::retry::{BUFFERED_OBJECT_LIMIT, CONTROL_PLANE_BODY_LIMIT};
        use wasm_bindgen::prelude::wasm_bindgen;

        /// 32-bit FNV-1a, mirrored by the Node integration test to verify byte-exact reassembly.
        fn fnv1a32(mut hash: u32, bytes: &[u8]) -> u32 {
            for &b in bytes {
                hash ^= u32::from(b);
                hash = hash.wrapping_mul(0x0100_0193);
            }
            hash
        }

        /// Reports the compiled-in target-aware ceilings: `"cp=<CONTROL_PLANE_BODY_LIMIT>;obj=<BUFFERED_OBJECT_LIMIT>"`.
        #[wasm_bindgen(js_name = s3nomiItLimits)]
        pub fn it_limits() -> String {
            format!("cp={CONTROL_PLANE_BODY_LIMIT};obj={BUFFERED_OBJECT_LIMIT}")
        }

        /// Streams the XHR response for `url` through `std::io::Read::read` in `chunk_len`-byte
        /// windows (the real bounded `subarray`/`copy_to` path) and returns
        /// `"ok:<status>:<totalBytes>:<fnv1a32-hex>"` or `"err:<detail>"`.
        #[wasm_bindgen(js_name = s3nomiItStreamXhr)]
        pub fn it_stream_xhr(url: &str, chunk_len: u32) -> String {
            let window = (chunk_len.max(1) as usize).min(1 << 20);
            let mut buf: Vec<u8> = Vec::new();
            if buf.try_reserve_exact(window).is_err() {
                return "err:reserve".to_string();
            }
            buf.resize(window, 0);
            let client = ReqwestClient::default();
            let mut resp = match client.get(url).send() {
                Ok(r) => r,
                Err(e) => return format!("err:send:{e}"),
            };
            let mut total: usize = 0;
            let mut hash: u32 = 0x811c_9dc5;
            loop {
                match std::io::Read::read(&mut resp, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        hash = fnv1a32(hash, &buf[..n]);
                    }
                    Err(e) => return format!("err:read:{e}"),
                }
            }
            format!("ok:{}:{}:{:08x}", resp.status().as_u16(), total, hash)
        }

        /// Buffers the XHR response for `url` via `Response::bytes()` (or `Response::text()` when
        /// `as_text`) and returns `"ok:<len>"` or `"err:<wireTag>:<message>"` — a clean
        /// `objectTooLargeForBuffer` error (never an allocator trap) above the wasm32 ceilings.
        #[wasm_bindgen(js_name = s3nomiItBufferXhr)]
        pub fn it_buffer_xhr(url: &str, as_text: bool) -> String {
            let client = ReqwestClient::default();
            let resp = match client.get(url).send() {
                Ok(r) => r,
                Err(e) => return format!("err:send:{e}"),
            };
            let outcome = if as_text {
                resp.text()
                    .map(|s| s.len())
                    .map_err(|e| (e.code.as_wire_tag().to_string(), e.message))
            } else {
                resp.bytes()
                    .map(|b| b.len())
                    .map_err(|e| (e.code.as_wire_tag().to_string(), e.message))
            };
            match outcome {
                Ok(len) => format!("ok:{len}"),
                Err((tag, msg)) => format!("err:{tag}:{msg}"),
            }
        }
    }
}
