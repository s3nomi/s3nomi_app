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
        Self { msg, kind }
    }
    pub fn connect(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            kind: HttpErrorKind::Connect,
        }
    }
    pub fn timeout(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            kind: HttpErrorKind::Timeout,
        }
    }
    pub fn request(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            kind: HttpErrorKind::Request,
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
            return Err(HttpError::connect(format!(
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
            return Err(HttpError::connect(format!(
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

        let resp_bytes = js_sys::Reflect::get(&xhr, &JsValue::from_str("response"))
            .ok()
            .filter(|v| !v.is_null() && !v.is_undefined())
            .map(|v| {
                if v.is_instance_of::<js_sys::ArrayBuffer>() {
                    js_sys::Uint8Array::new(&v).to_vec()
                } else if let Some(s) = v.as_string() {
                    s.encode_utf16().map(|u| (u & 0xff) as u8).collect()
                } else {
                    Vec::new()
                }
            })
            .unwrap_or_default();

        Ok(Response {
            status,
            headers: resp_headers,
            body: std::io::Cursor::new(bytes::Bytes::from(resp_bytes)),
        })
    }
}

pub struct Response {
    status: reqwest::StatusCode,
    headers: HeaderMap,
    body: std::io::Cursor<bytes::Bytes>,
}

impl Response {
    pub fn status(&self) -> reqwest::StatusCode {
        self.status
    }
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
    pub fn content_length(&self) -> Option<u64> {
        self.headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .or_else(|| Some(self.body.get_ref().len() as u64))
    }
    pub fn bytes(self) -> Result<bytes::Bytes, HttpError> {
        Ok(self.body.into_inner())
    }
    pub fn text(self) -> Result<String, HttpError> {
        Ok(String::from_utf8_lossy(self.body.get_ref()).into_owned())
    }
}

impl std::io::Read for Response {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.body.read(buf)
    }
}
