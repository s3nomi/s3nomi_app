use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
#[cfg(not(target_arch = "wasm32"))]
use reqwest::blocking::{Client as ReqwestClient, Response as HttpResponse};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
type HttpTransportError = reqwest::Error;
use crate::errors::{S3nomiError, S3nomiErrorCode};
pub use crate::s3_utils::{
    bucket_list_path, bucket_manifest_path, hex_encode, is_empty_or_slash_only_key,
    is_vault_canary_key, normalize_bucket_name, normalize_etag, normalize_object_key, object_path,
    resolve_put_response_datamap, sha256_hex, uri_encode, validate_bucket_name,
    validate_object_key, SPOOLED_DATAMAP, VAULT_CANARY_OBJECT_KEY,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::Sha256;
#[cfg(target_arch = "wasm32")]
use wasm_http::{HttpError as HttpTransportError, ReqwestClient, Response as HttpResponse};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(not(target_arch = "wasm32"))]
fn sleep_cancellable(dur: Duration, cancel_flag: &std::sync::atomic::AtomicBool) -> bool {
    use std::sync::atomic::Ordering;
    if cancel_flag.load(Ordering::Relaxed) {
        return true;
    }
    let step = Duration::from_millis(20);
    let mut remaining = dur;
    while !remaining.is_zero() {
        let slice = remaining.min(step);
        std::thread::sleep(slice);
        if cancel_flag.load(Ordering::Relaxed) {
            return true;
        }
        remaining = remaining.saturating_sub(slice);
    }
    false
}

#[cfg(target_arch = "wasm32")]
fn sleep_cancellable(dur: Duration, cancel_flag: &std::sync::atomic::AtomicBool) -> bool {
    use std::sync::atomic::Ordering;
    if cancel_flag.load(Ordering::Relaxed) {
        return true;
    }
    if dur.is_zero() {
        return false;
    }

    let step = Duration::from_millis(20);
    let mut remaining = dur;

    // In FRB's Web Worker pool (with Cross-Origin-Isolation enabled by mini-coi.js),
    // `Atomics.wait` on a 4-byte `SharedArrayBuffer` suspends the worker thread
    // with 0% CPU spin while checking `cancel_flag` every 20ms.
    let global = js_sys::global();
    let is_worker = js_sys::Reflect::get(&global, &wasm_bindgen::JsValue::from_str("document"))
        .map(|v| v.is_undefined() || v.is_null())
        .unwrap_or(true);
    let wait_resources = if is_worker {
        js_sys::Reflect::get(&global, &wasm_bindgen::JsValue::from_str("Atomics"))
            .ok()
            .filter(|a| !a.is_undefined() && !a.is_null())
            .and_then(|atomics| {
                let wait_val =
                    js_sys::Reflect::get(&atomics, &wasm_bindgen::JsValue::from_str("wait"))
                        .ok()?;
                if !wait_val.is_function() {
                    return None;
                }
                let sab_ctor = js_sys::Reflect::get(
                    &global,
                    &wasm_bindgen::JsValue::from_str("SharedArrayBuffer"),
                )
                .ok()?;
                if !sab_ctor.is_function() {
                    return None;
                }
                let sab_ctor_fn: js_sys::Function = sab_ctor.into();
                let sab_args = js_sys::Array::of1(&wasm_bindgen::JsValue::from_f64(4.0));
                let sab_val = js_sys::Reflect::construct(&sab_ctor_fn, &sab_args).ok()?;
                let sab: js_sys::SharedArrayBuffer = sab_val.into();
                let wait_fn: js_sys::Function = wait_val.into();
                let i32_arr = js_sys::Int32Array::new(&sab);
                Some((atomics, wait_fn, i32_arr))
            })
    } else {
        None
    };

    while !remaining.is_zero() {
        let slice = remaining.min(step);
        let slice_ms = slice.as_millis().max(1) as f64;
        let slept_via_atomics =
            if let Some((ref atomics, ref wait_fn, ref i32_arr)) = wait_resources {
                let args = js_sys::Array::new();
                args.push(i32_arr.as_ref());
                args.push(&wasm_bindgen::JsValue::from_f64(0.0));
                args.push(&wasm_bindgen::JsValue::from_f64(0.0));
                args.push(&wasm_bindgen::JsValue::from_f64(slice_ms));
                js_sys::Reflect::apply(wait_fn, atomics, &args).is_ok()
            } else {
                false
            };

        if !slept_via_atomics {
            let deadline = js_sys::Date::now() + slice_ms;
            while js_sys::Date::now() < deadline {
                if cancel_flag.load(Ordering::Relaxed) {
                    return true;
                }
                std::hint::spin_loop();
            }
        }

        if cancel_flag.load(Ordering::Relaxed) {
            return true;
        }
        remaining = remaining.saturating_sub(slice);
    }
    false
}

fn endpoint_cancel_registry(
) -> &'static std::sync::Mutex<BTreeMap<String, std::sync::Arc<std::sync::atomic::AtomicBool>>> {
    static REGISTRY: std::sync::OnceLock<
        std::sync::Mutex<BTreeMap<String, std::sync::Arc<std::sync::atomic::AtomicBool>>>,
    > = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

pub fn current_endpoint_cancel_flag(
    endpoint: &str,
) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let clean = endpoint.trim().trim_end_matches('/').to_string();
    if clean.is_empty() {
        return std::sync::Arc::new(AtomicBool::new(false));
    }
    let mut guard = endpoint_cancel_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(existing) = guard.get(&clean) {
        if !existing.load(Ordering::Relaxed) {
            return existing.clone();
        }
    }
    let fresh = std::sync::Arc::new(AtomicBool::new(false));
    guard.insert(clean, fresh.clone());
    fresh
}

pub fn cancel_endpoint_transfers(endpoint: &str) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let clean = endpoint.trim().trim_end_matches('/').to_string();
    let fresh = std::sync::Arc::new(AtomicBool::new(false));
    if clean.is_empty() {
        return fresh;
    }
    let mut guard = endpoint_cancel_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(prev) = guard.insert(clean, fresh.clone()) {
        prev.store(true, Ordering::Relaxed);
    }
    fresh
}

#[cfg(target_arch = "wasm32")]
pub mod wasm_http;

type HmacSha256 = Hmac<Sha256>;

/// Hard cap on objects buffered in memory by `get_object` (1 GiB).
pub const MAX_OBJECT_BYTES: u64 = 1 << 30;

/// Default total wall-clock timeout for lightweight control-plane S3 requests
/// (`ListBuckets`, `ListObjectsV2`, `HeadObject`, `DeleteObject`, `GET /_s3nomi/manifest/{bucket}`).
pub const DEFAULT_CONTROL_PLANE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default base wall-clock timeout for S3 object data transfers (`PutObject` and `GetObject`).
pub const DEFAULT_DATA_TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);

/// Additional wall-clock allowance for synchronous `PutObject` (`x-s3nomi-sync: true`)
/// while waiting for the S3nomi gateway's decentralized Autonomi commit window.
pub const DEFAULT_SYNC_COMMIT_EXTRA_TIMEOUT: Duration = Duration::from_secs(120);

/// Default timeout for `/metrics` telemetry probes.
pub const DEFAULT_METRICS_TIMEOUT: Duration = Duration::from_secs(5);

/// Conservative minimum throughput floor (512 KiB/s) used to scale data-transfer
/// timeouts upward for large payloads so 100 MiB–1 GiB transfers do not abort mid-stream.
pub const MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC: u64 = 512 * 1024;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[derive(Debug, Clone, Default)]
pub struct S3ObjectRecord {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified: i64,
    pub etag: String,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
}

#[derive(Debug, Clone, Default)]
pub struct S3ObjectPage {
    pub objects: Vec<S3ObjectRecord>,
    pub next_continuation_token: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PutObjectResult {
    pub key: String,
    pub etag: String,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantQuotaHeaders {
    pub tenant_id: Option<String>,
    pub used_bytes: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub monthly_used_bytes: Option<u64>,
    pub monthly_quota_bytes: Option<u64>,
}

fn parse_tenant_quota_headers(headers: &HeaderMap) -> TenantQuotaHeaders {
    let get_u64 = |name: &str| -> Option<u64> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    };
    let tenant_id = headers
        .get("x-s3nomi-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    TenantQuotaHeaders {
        tenant_id,
        used_bytes: get_u64("x-s3nomi-tenant-used-bytes"),
        quota_bytes: get_u64("x-s3nomi-tenant-quota-bytes"),
        monthly_used_bytes: get_u64("x-s3nomi-tenant-monthly-used-bytes"),
        monthly_quota_bytes: get_u64("x-s3nomi-tenant-monthly-quota-bytes"),
    }
}

#[derive(Debug, Clone, Default)]
pub struct HeadObjectResult {
    pub key: String,
    pub etag: String,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RangeObjectResult {
    pub bytes: Vec<u8>,
    pub total_object_size: u64,
    pub etag: String,
}

/// Parses `Content-Range: bytes <start>-<end>/<total>` returning `<total>` when numeric.
pub fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let trimmed = header_val.trim();
    let (_, total_part) = trimmed.rsplit_once('/')?;
    let clean_total = total_part.trim();
    if clean_total == "*" || clean_total.is_empty() {
        return None;
    }
    clean_total.parse::<u64>().ok()
}

/// Authoritative list of non-CORS-safelisted response headers that MUST be listed explicitly in
/// `Access-Control-Expose-Headers` on any cross-origin reverse proxy fronting `s3nomi` for Web
/// browsers (note: the WHATWG Fetch Standard does NOT treat `x-s3nomi-*` as a prefix wildcard).
pub const S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS: &str = "ETag, Content-Range, Accept-Ranges, Content-Length, x-amz-request-id, x-amz-meta-datamap, x-amz-meta-batch-offset, x-amz-meta-file-length, x-s3nomi-tenant-id, x-s3nomi-tenant-used-bytes, x-s3nomi-tenant-quota-bytes, x-s3nomi-tenant-monthly-used-bytes, x-s3nomi-tenant-monthly-quota-bytes";

/// Resolves the authoritative total object wire size from an HTTP `206 Partial Content` response.
/// On `wasm32` (`require_exposed_content_range == true`), browsers strip `Content-Range` from
/// `xhr.getAllResponseHeaders()` unless the gateway's reverse proxy exposes `Content-Range` via
/// `Access-Control-Expose-Headers`; silently falling back to `start + received_len` would treat
/// Chunk 0 (`8 MiB + 48 B`) of any multi-chunk object as `total_chunks == 1` (`is_final = true`)
/// and fail Poly1305 AEAD tag verification with a misleading decryption error.
pub(crate) fn resolve_206_total_object_size(
    resp_headers: &HeaderMap,
    start: u64,
    received_len: u64,
    require_exposed_content_range: bool,
) -> Result<u64, S3nomiError> {
    if let Some(total) = resp_headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range_total)
    {
        return Ok(total);
    }
    if require_exposed_content_range {
        let raw_cr = resp_headers
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if raw_cr.is_empty() {
            return Err(S3nomiError::cors_header_missing(format!(
                "S3 GET Range received 206 Partial Content without an exposed Content-Range header \
                 (CORS configuration error: configure your S3nomi reverse proxy to include \
                 {S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS} in Access-Control-Expose-Headers)"
            )));
        }
        return Err(S3nomiError::internal(format!(
            "S3 GET Range received 206 Partial Content with invalid or unknown-total Content-Range '{raw_cr}' \
             (expected 'bytes start-end/total')"
        )));
    }
    Ok(start.saturating_add(received_len))
}

/// Returns `true` when `request_url` targets a different `(scheme, host, port)` origin than
/// `page_origin` (used on `wasm32` to attach actionable CORS diagnostics to XHR status-0 errors).
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn is_cross_origin_request_url(request_url: &str, page_origin: Option<&str>) -> bool {
    let Some(origin_str) = page_origin
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "null")
    else {
        return false;
    };
    let (Ok(req_u), Ok(page_u)) = (url::Url::parse(request_url), url::Url::parse(origin_str))
    else {
        return false;
    };
    req_u.scheme() != page_u.scheme()
        || req_u.host_str() != page_u.host_str()
        || req_u.port_or_known_default() != page_u.port_or_known_default()
}

/// Verifies that a completed browser `XMLHttpRequest` (`xhr.responseURL`) was not redirected
/// to a different `(scheme, host, port)` origin or an SSRF / cleartext non-loopback `http://` URL.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn validate_xhr_response_url(
    request_url: &str,
    response_url: Option<&str>,
) -> Result<(), S3nomiError> {
    let Some(resp_str) = response_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Ok(resp_u) = url::Url::parse(resp_str) else {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Security error: HTTP response returned an invalid final URL ('{resp_str}')"
        )));
    };
    if is_cross_origin_request_url(resp_str, Some(request_url)) {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Security error: HTTP redirect to a different origin ('{resp_str}') is forbidden"
        )));
    }
    let origin_endpoint = match (resp_u.host_str(), resp_u.port()) {
        (Some(h), Some(p)) => format!("{}://{}:{}", resp_u.scheme(), h, p),
        (Some(h), None) => format!("{}://{}", resp_u.scheme(), h),
        _ => {
            return Err(S3nomiError::invalid_endpoint(format!(
                "Security error: HTTP response URL missing host ('{resp_str}')"
            )))
        }
    };
    crate::api::client::config::ensure_endpoint_secure_transport(&origin_endpoint)
}

fn deserialize_non_negative_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct NonNegativeU64Visitor;

    impl<'de> serde::de::Visitor<'de> for NonNegativeU64Visitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a signed or unsigned 64-bit integer")
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(if value < 0 { 0 } else { value as u64 })
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(value)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(0)
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(0)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let trimmed = value.trim();
            if let Ok(v) = trimmed.parse::<u64>() {
                Ok(v)
            } else if let Ok(v) = trimmed.parse::<i64>() {
                Ok(if v < 0 { 0 } else { v as u64 })
            } else {
                Err(E::custom(format!("invalid integer '{}'", value)))
            }
        }
    }

    deserializer.deserialize_any(NonNegativeU64Visitor)
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn parse_raw_response_headers(raw_headers: &str) -> HeaderMap {
    let mut resp_headers = HeaderMap::new();
    for line in raw_headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.trim().as_bytes()),
                HeaderValue::from_bytes(v.trim().as_bytes()),
            ) {
                resp_headers.append(hn, hv);
            }
        }
    }
    resp_headers
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManifestEntry {
    #[serde(default)]
    pub key: String,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub size: u64,
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub datamap: String,
    #[serde(default)]
    pub datamap_json: serde_json::Value,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub batch_offset: u64,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub file_length: u64,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub is_latest: Option<bool>,
}

fn get_shared_client() -> ReqwestClient {
    static CLIENT: std::sync::OnceLock<ReqwestClient> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let builder = ReqwestClient::builder()
                .connect_timeout(Duration::from_secs(5))
                .pool_max_idle_per_host(32)
                .pool_idle_timeout(Duration::from_secs(90))
                .tcp_keepalive(Duration::from_secs(60));
            // Disable automatic 3xx redirect following (`29.48`): S3nomi path-style S3, manifest,
            // and `/metrics` endpoints never issue HTTP redirects, and following unvalidated
            // `Location` targets would bypass SSRF (`169.254.169.254`) and HTTPS-only checks.
            #[cfg(not(target_arch = "wasm32"))]
            let builder = builder.redirect(reqwest::redirect::Policy::none());
            builder.build().unwrap_or_default()
        })
        .clone()
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct S3HttpClient {
    pub endpoint: String,
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub region: String,
    #[zeroize(skip)]
    pub control_plane_timeout: Duration,
    #[zeroize(skip)]
    pub data_transfer_timeout: Duration,
    #[zeroize(skip)]
    pub cancel_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[zeroize(skip)]
    client: ReqwestClient,
}

impl std::fmt::Debug for S3HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3HttpClient")
            .field("endpoint", &self.endpoint)
            .field("access_key", &self.access_key)
            .field("secret_key", &"***REDACTED***")
            .field("region", &self.region)
            .field("control_plane_timeout", &self.control_plane_timeout)
            .field("data_transfer_timeout", &self.data_transfer_timeout)
            .field(
                "cancelled",
                &self.cancel_flag.load(std::sync::atomic::Ordering::Relaxed),
            )
            .finish()
    }
}

impl S3HttpClient {
    pub fn new(endpoint: String, access_key: String, mut secret_key: String) -> Self {
        let clean_endpoint = endpoint.trim().trim_end_matches('/').to_string();
        let clean_secret = Zeroizing::new(secret_key.trim().to_string());
        secret_key.zeroize();
        let cancel_flag = current_endpoint_cancel_flag(&clean_endpoint);
        Self {
            endpoint: clean_endpoint,
            access_key: access_key.trim().to_string(),
            secret_key: clean_secret,
            region: "us-east-1".to_string(),
            control_plane_timeout: DEFAULT_CONTROL_PLANE_TIMEOUT,
            data_transfer_timeout: DEFAULT_DATA_TRANSFER_TIMEOUT,
            cancel_flag,
            client: get_shared_client(),
        }
    }

    pub fn with_cancel_flag(
        mut self,
        cancel_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.cancel_flag = cancel_flag;
        self
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_cancelled(&self, cancelled: bool) {
        self.cancel_flag
            .store(cancelled, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn cancel_and_reset(&mut self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        self.cancel_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let fresh = cancel_endpoint_transfers(&self.endpoint);
        self.cancel_flag = fresh.clone();
        fresh
    }

    pub fn with_timeouts(
        mut self,
        control_plane_timeout: Duration,
        data_transfer_timeout: Duration,
    ) -> Self {
        self.control_plane_timeout = control_plane_timeout;
        self.data_transfer_timeout = data_transfer_timeout;
        self
    }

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

    pub fn is_configured(&self) -> bool {
        !self.endpoint.trim().is_empty()
            && !self.access_key.trim().is_empty()
            && !self.secret_key.trim().is_empty()
    }

    fn derive_signing_key(&self, date_stamp: &str) -> Zeroizing<Vec<u8>> {
        let mut aws4_secret = Zeroizing::new(String::with_capacity(4 + self.secret_key.len()));
        aws4_secret.push_str("AWS4");
        aws4_secret.push_str(&self.secret_key);
        let k_date = Zeroizing::new(hmac_sha256(aws4_secret.as_bytes(), date_stamp.as_bytes()));
        let k_region = Zeroizing::new(hmac_sha256(&k_date, self.region.as_bytes()));
        let k_service = Zeroizing::new(hmac_sha256(&k_region, b"s3"));
        Zeroizing::new(hmac_sha256(&k_service, b"aws4_request"))
    }

    pub fn sign_request(
        &self,
        method: &str,
        path: &str,
        query: &str,
        extra_headers: &[(&str, &str)],
        payload: &[u8],
        date_time: Option<DateTime<Utc>>,
    ) -> HeaderMap {
        let payload_hash = sha256_hex(payload);
        self.sign_request_with_payload_hash(
            method,
            path,
            query,
            extra_headers,
            &payload_hash,
            date_time,
        )
    }

    fn sign_request_with_payload_hash(
        &self,
        method: &str,
        path: &str,
        query: &str,
        extra_headers: &[(&str, &str)],
        payload_hash: &str,
        date_time: Option<DateTime<Utc>>,
    ) -> HeaderMap {
        let now = date_time.unwrap_or_else(Utc::now);
        let date_iso = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let is_https =
            self.endpoint.len() >= 8 && self.endpoint[..8].eq_ignore_ascii_case("https://");
        let is_http = !is_https
            && self.endpoint.len() >= 7
            && self.endpoint[..7].eq_ignore_ascii_case("http://");
        let without_scheme = if is_https {
            &self.endpoint[8..]
        } else if is_http {
            &self.endpoint[7..]
        } else {
            self.endpoint.as_str()
        };
        let raw_host = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
        // Strip default port (:80 for http, :443 for https) and lowercase to match HTTP client Host header normalization.
        let host = if is_http {
            raw_host.strip_suffix(":80").unwrap_or(raw_host)
        } else if is_https {
            raw_host.strip_suffix(":443").unwrap_or(raw_host)
        } else {
            raw_host
        }
        .to_ascii_lowercase();

        let mut headers_map: BTreeMap<String, String> = BTreeMap::new();
        headers_map.insert("host".to_string(), host);
        headers_map.insert("x-amz-date".to_string(), date_iso.clone());
        headers_map.insert("x-amz-content-sha256".to_string(), payload_hash.to_string());

        for (k, v) in extra_headers {
            headers_map.insert(k.to_lowercase(), v.trim().to_string());
        }

        let signed_headers = headers_map.keys().cloned().collect::<Vec<_>>().join(";");

        let canonical_headers = headers_map
            .iter()
            .map(|(k, v)| format!("{}:{}\n", k, v))
            .collect::<String>();

        let canonical_uri: Cow<'_, str> = if path.is_empty() {
            Cow::Borrowed("/")
        } else if path.starts_with('/') {
            Cow::Borrowed(path)
        } else {
            Cow::Owned(format!("/{}", path))
        };

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.to_uppercase(),
            canonical_uri,
            query,
            canonical_headers,
            signed_headers,
            payload_hash
        );

        let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
        let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            date_iso, credential_scope, canonical_request_hash
        );

        let signing_key = self.derive_signing_key(&date_stamp);
        let sig_bytes = Zeroizing::new(hmac_sha256(&signing_key, string_to_sign.as_bytes()));
        let signature = hex_encode(&*sig_bytes);

        let auth_value = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key, credential_scope, signed_headers, signature
        );

        let mut req_headers = HeaderMap::new();
        for (k, v) in &headers_map {
            if k == "host" {
                continue;
            }
            if let (Ok(h_name), Ok(h_val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                req_headers.insert(h_name, h_val);
            }
        }
        if let Ok(auth_header) = HeaderValue::from_str(&auth_value) {
            req_headers.insert(reqwest::header::AUTHORIZATION, auth_header);
        }

        req_headers
    }

    /// Builds SigV4-authenticated headers for `GET` byte-range requests.
    ///
    /// On Native targets (`sign_transport_range_headers == true`), `range` and `if-match` are
    /// included in SigV4 `SignedHeaders`. On `wasm32` (`sign_transport_range_headers == false`),
    /// browser HTTP partial-content caches (`HttpCache` / `PartialData`) clamp `Range: bytes=0-8388655`
    /// to `Range: bytes=0-<size-1>` from a prior `206 Content-Range` or split sub-ranges with
    /// `If-None-Match` / `If-Range` *after* `XMLHttpRequest` headers are signed; keeping `range`
    /// and `if-match` as unsigned transport headers (matching `@aws-sdk/client-s3`) prevents
    /// false `403 SignatureDoesNotMatch` errors while v3 `S3N\x03` STREAM AEAD cryptographically
    /// binds every chunk's exact sequence index and finality.
    pub(crate) fn build_range_request_headers(
        &self,
        path: &str,
        range_val: &str,
        quoted_if_match: Option<&str>,
        sign_transport_range_headers: bool,
    ) -> HeaderMap {
        if sign_transport_range_headers {
            let mut extra: Vec<(&str, &str)> = vec![("range", range_val)];
            if let Some(im) = quoted_if_match {
                extra.push(("if-match", im));
            }
            return self.sign_request("GET", path, "", &extra, &[], None);
        }

        let mut headers = self.sign_request("GET", path, "", &[], &[], None);
        if let Ok(rv) = HeaderValue::from_str(range_val) {
            headers.insert(reqwest::header::RANGE, rv);
        }
        if let Some(im) = quoted_if_match {
            if let Ok(iv) = HeaderValue::from_str(im) {
                headers.insert(reqwest::header::IF_MATCH, iv);
            }
        }
        headers
    }

    fn classify_s3_http_error(
        op_prefix: &str,
        status: reqwest::StatusCode,
        err_text: &str,
    ) -> S3nomiError {
        let status_u16 = status.as_u16();
        let code = match parse_s3_error_xml(err_text) {
            Some(xml_err) => classify_s3_xml_error_code(status_u16, &xml_err.code),
            None => match status_u16 {
                401 | 403 => S3nomiErrorCode::AuthFailed,
                404 => S3nomiErrorCode::NotFound,
                408 => S3nomiErrorCode::StreamInterrupted,
                429 | 503 => S3nomiErrorCode::RateLimited,
                _ if err_text.contains("Rate limit") || err_text.contains("Server busy") => {
                    S3nomiErrorCode::RateLimited
                }
                _ => S3nomiErrorCode::Internal,
            },
        };
        S3nomiError::new(
            code,
            format!("{op_prefix} returned status {status}: {err_text}"),
        )
    }

    fn is_slow_down_response(status: u16, err_text: &str) -> bool {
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

    fn is_sync_commit_timeout_response(is_sync: bool, status: u16, err_text: &str) -> bool {
        if !is_sync || (status != 400 && status != 408) {
            return false;
        }
        match parse_s3_error_xml(err_text) {
            Some(xml_err) => {
                xml_err.code == "RequestTimeout"
                    || xml_err.message.contains("Upload spooled but timed out")
                    || xml_err
                        .message
                        .contains("timed out waiting for decentralized Autonomi commit")
            }
            None => {
                err_text.contains("RequestTimeout")
                    || err_text.contains("Upload spooled but timed out")
                    || err_text.contains("timed out waiting for decentralized Autonomi commit")
            }
        }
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

    fn ensure_secure_transport(&self) -> Result<(), S3nomiError> {
        crate::api::client::config::ensure_endpoint_secure_transport(&self.endpoint)
    }

    fn execute_with_retry<T, F, H>(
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
                Ok(resp) => match handle_response(attempt, max_attempts, resp) {
                    RetryDecision::Done(val) => return Ok(val),
                    RetryDecision::Fail(err) => return Err(err),
                    RetryDecision::Retry => {
                        if attempt < max_attempts {
                            let base_ms = 100u64 * (1 << (attempt - 1));
                            let jitter_ms = (Utc::now().timestamp_subsec_nanos() % 50) as u64;
                            if sleep_cancellable(
                                Duration::from_millis(base_ms + jitter_ms),
                                &self.cancel_flag,
                            ) {
                                return Err(S3nomiError::cancelled());
                            }
                            continue;
                        }
                        return Err(S3nomiError::internal(format!(
                            "{} exceeded maximum retry attempts",
                            op_label
                        )));
                    }
                },
                Err(e) => {
                    let transient = e.is_connect() || e.is_timeout() || e.is_request();
                    if !self.is_cancelled() && transient && attempt < max_attempts {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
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

    pub fn put_object(
        &self,
        bucket: &str,
        key: &str,
        payload: impl Into<bytes::Bytes>,
        is_sync: bool,
    ) -> Result<PutObjectResult, S3nomiError> {
        self.put_object_advanced(bucket, key, payload.into(), is_sync)
    }

    pub fn put_object_advanced(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
    ) -> Result<PutObjectResult, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let payload_len = payload_bytes.len() as u64;
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let mut extra_headers = vec![("content-type", "application/octet-stream")];
        if is_sync {
            extra_headers.push(("x-s3nomi-sync", "true"));
        }
        if clean_key.ends_with('/') {
            extra_headers.push(("x-amz-meta-x-amz-key", "folder-marker"));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "folder-marker"));
        } else {
            extra_headers.push(("x-amz-meta-x-amz-key", "chacha20-poly1305"));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "chacha20-poly1305"));
        }

        let payload_hash = sha256_hex(&payload_bytes);
        let req_timeout = self.upload_timeout_for(payload_len, is_sync);

        self.execute_with_retry(
            "S3 PUT",
            6,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "PUT",
                    &path,
                    "",
                    &extra_headers,
                    &payload_hash,
                    None,
                );
                self.client
                    .put(&url)
                    .headers(headers)
                    .body(payload_bytes.clone())
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let resp_headers = resp.headers();
                    let etag = normalize_etag(
                        resp_headers
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let data_map = resolve_put_response_datamap(
                        resp_headers
                            .get("x-amz-meta-datamap")
                            .and_then(|v| v.to_str().ok()),
                        clean_key,
                        is_sync,
                    );
                    let batch_offset = resp_headers
                        .get("x-amz-meta-batch-offset")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let file_length = resp_headers
                        .get("x-amz-meta-file-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(payload_len);

                    return RetryDecision::Done(PutObjectResult {
                        key: clean_key.to_string(),
                        etag,
                        data_map,
                        batch_offset,
                        file_length,
                    });
                }

                let etag = normalize_etag(
                    resp.headers()
                        .get("etag")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or(""),
                );
                let err_text = resp.text().unwrap_or_default();
                if Self::is_sync_commit_timeout_response(is_sync, status.as_u16(), &err_text) {
                    return RetryDecision::Done(PutObjectResult {
                        key: clean_key.to_string(),
                        etag,
                        data_map: SPOOLED_DATAMAP.to_string(),
                        batch_offset: 0,
                        file_length: payload_len,
                    });
                }

                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }

                RetryDecision::Fail(Self::classify_s3_http_error("S3 PUT", status, &err_text))
            },
        )
    }

    /// Initiates an S3 Multipart Upload (`POST /{bucket}/{key}?uploads=`) carrying S3nomi CSE metadata.
    pub fn create_multipart_upload(&self, bucket: &str, key: &str) -> Result<String, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let query = "uploads=";
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let extra_headers = [
            ("content-type", "application/octet-stream"),
            ("x-amz-meta-x-amz-key", "chacha20-poly1305"),
            ("x-amz-meta-x-amz-key-v2", "chacha20-poly1305"),
        ];

        let xml = self.execute_with_retry(
            "S3 CreateMultipartUpload",
            4,
            |_| {
                let headers = self.sign_request("POST", &path, query, &extra_headers, &[], None);
                self.client
                    .post(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    return match resp.bytes() {
                        Ok(raw) => RetryDecision::Done(String::from_utf8_lossy(&raw).into_owned()),
                        Err(e) => {
                            if attempt < max_attempts {
                                RetryDecision::Retry
                            } else {
                                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                    "Failed reading CreateMultipartUpload response: {e}"
                                )))
                            }
                        }
                    };
                }
                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 CreateMultipartUpload",
                    status,
                    &err_text,
                ))
            },
        )?;

        parse_initiate_multipart_upload_xml(&xml)
    }

    /// Uploads a single encrypted multipart frame (`PUT /{bucket}/{key}?partNumber=N&uploadId=ID`),
    /// returning the part's normalized `ETag`.
    pub fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        part_bytes: bytes::Bytes,
    ) -> Result<String, S3nomiError> {
        if !(1..=10_000).contains(&part_number) {
            return Err(S3nomiError::internal(format!(
                "Invalid multipart partNumber {part_number} (expected 1..=10000)"
            )));
        }
        if upload_id.trim().is_empty() {
            return Err(S3nomiError::internal("Multipart uploadId cannot be empty"));
        }
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        // Sorted canonical query parameters: `partNumber` < `uploadId`
        let query = format!(
            "partNumber={}&uploadId={}",
            part_number,
            uri_encode(upload_id.trim(), false)
        );
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let payload_hash = sha256_hex(&part_bytes);
        let req_timeout = self.upload_timeout_for(part_bytes.len() as u64, false);

        self.execute_with_retry(
            "S3 UploadPart",
            6,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "PUT",
                    &path,
                    &query,
                    &[("content-type", "application/octet-stream")],
                    &payload_hash,
                    None,
                );
                self.client
                    .put(&url)
                    .headers(headers)
                    .body(part_bytes.clone())
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let etag = normalize_etag(
                        resp.headers()
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let _ = resp.bytes();
                    if etag.is_empty() {
                        return RetryDecision::Fail(S3nomiError::cors_header_missing(format!(
                            "S3 UploadPart succeeded without an ETag header \
                             (on Web, ensure your S3nomi reverse proxy exposes ETag via \
                             Access-Control-Expose-Headers: {S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS})"
                        )));
                    }
                    return RetryDecision::Done(etag);
                }
                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    &format!("S3 UploadPart (part {})", part_number),
                    status,
                    &err_text,
                ))
            },
        )
    }

    /// Finalizes a multipart upload (`POST /{bucket}/{key}?uploadId=ID`), honoring `is_sync`
    /// (`x-s3nomi-sync: true`) and returning committed or spooled S3nomi durability metadata.
    pub fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[(i32, String)],
        is_sync: bool,
        total_wire_bytes: u64,
    ) -> Result<PutObjectResult, S3nomiError> {
        if parts.is_empty() {
            return Err(S3nomiError::internal(
                "CompleteMultipartUpload requires at least one uploaded part",
            ));
        }
        if upload_id.trim().is_empty() {
            return Err(S3nomiError::internal("Multipart uploadId cannot be empty"));
        }
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let query = format!("uploadId={}", uri_encode(upload_id.trim(), false));
        let url = format!("{}{}?{}", self.endpoint, path, query);

        let xml_body = bytes::Bytes::from(format_complete_multipart_upload_xml(parts));
        let payload_hash = sha256_hex(&xml_body);
        let mut extra_headers = vec![("content-type", "application/xml")];
        if is_sync {
            extra_headers.push(("x-s3nomi-sync", "true"));
        }
        let req_timeout = self.upload_timeout_for(total_wire_bytes, is_sync);

        self.execute_with_retry(
            "S3 CompleteMultipartUpload",
            4,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "POST",
                    &path,
                    &query,
                    &extra_headers,
                    &payload_hash,
                    None,
                );
                self.client
                    .post(&url)
                    .headers(headers)
                    .body(xml_body.clone())
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let resp_headers = resp.headers().clone();
                    let body_str = match resp.bytes() {
                        Ok(raw) => String::from_utf8_lossy(&raw).into_owned(),
                        Err(e) => {
                            if attempt < max_attempts {
                                return RetryDecision::Retry;
                            }
                            return RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                "Failed reading CompleteMultipartUpload XML: {e}"
                            )));
                        }
                    };
                    let xml_etag = match parse_complete_multipart_upload_xml(&body_str) {
                        Ok(t) => t,
                        Err(e) => return RetryDecision::Fail(e),
                    };
                    let header_etag = normalize_etag(
                        resp_headers
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let etag = if !xml_etag.is_empty() {
                        xml_etag
                    } else {
                        header_etag
                    };
                    let data_map = resolve_put_response_datamap(
                        resp_headers
                            .get("x-amz-meta-datamap")
                            .and_then(|v| v.to_str().ok()),
                        clean_key,
                        is_sync,
                    );
                    let batch_offset = resp_headers
                        .get("x-amz-meta-batch-offset")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let file_length = resp_headers
                        .get("x-amz-meta-file-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(total_wire_bytes);

                    return RetryDecision::Done(PutObjectResult {
                        key: clean_key.to_string(),
                        etag,
                        data_map,
                        batch_offset,
                        file_length,
                    });
                }

                let etag = normalize_etag(
                    resp.headers()
                        .get("etag")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or(""),
                );
                let err_text = resp.text().unwrap_or_default();
                if Self::is_sync_commit_timeout_response(is_sync, status.as_u16(), &err_text) {
                    return RetryDecision::Done(PutObjectResult {
                        key: clean_key.to_string(),
                        etag,
                        data_map: SPOOLED_DATAMAP.to_string(),
                        batch_offset: 0,
                        file_length: total_wire_bytes,
                    });
                }
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 CompleteMultipartUpload",
                    status,
                    &err_text,
                ))
            },
        )
    }

    /// Best-effort `AbortMultipartUpload` (`DELETE /{bucket}/{key}?uploadId=ID`) that executes
    /// EVEN WHEN `self.is_cancelled()` is true so user cancellations and failed uploads clean up
    /// orphaned `.part` spool files on the gateway.
    pub fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), S3nomiError> {
        if upload_id.trim().is_empty() {
            return Ok(());
        }
        self.ensure_secure_transport()?;
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let query = format!("uploadId={}", uri_encode(upload_id.trim(), false));
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let abort_timeout = self.control_plane_timeout.min(Duration::from_secs(10));

        for attempt in 1..=2u32 {
            let headers = self.sign_request("DELETE", &path, &query, &[], &[], None);
            match self
                .client
                .delete(&url)
                .headers(headers)
                .timeout(abort_timeout)
                .send()
            {
                Ok(resp) => {
                    let status_code = resp.status();
                    let status = status_code.as_u16();
                    let err_text = resp.text().unwrap_or_default();
                    if (200..300).contains(&status) || status == 404 {
                        return Ok(());
                    }
                    if attempt == 2 {
                        let classified = Self::classify_s3_http_error(
                            "S3 AbortMultipartUpload",
                            status_code,
                            &err_text,
                        );
                        return Err(S3nomiError::new(
                            classified.code,
                            format!("S3 AbortMultipartUpload returned status {status}"),
                        ));
                    }
                }
                Err(e) => {
                    if attempt == 2 {
                        return Err(S3nomiError::internal(format!(
                            "S3 AbortMultipartUpload failed: {e}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Fetches a bounded byte range `[start..=end_inclusive]` (`Range: bytes=start-end`) with an
    /// optional `If-Match` precondition so mid-download overwrites fail immediately with `412`.
    pub fn get_object_range(
        &self,
        bucket: &str,
        key: &str,
        start: u64,
        end_inclusive: u64,
        if_match_etag: Option<&str>,
    ) -> Result<RangeObjectResult, S3nomiError> {
        use std::io::Read;

        if end_inclusive < start {
            return Err(S3nomiError::internal(format!(
                "Invalid byte range {start}..={end_inclusive}"
            )));
        }
        let max_slice = end_inclusive.saturating_sub(start).saturating_add(1);
        if max_slice > MAX_OBJECT_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Requested Range slice ({max_slice} bytes) exceeds limit {MAX_OBJECT_BYTES}"
            )));
        }
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let range_val = format!("bytes={start}-{end_inclusive}");
        let quoted_if_match = if_match_etag
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(|e| {
                if e.starts_with('"') && e.ends_with('"') {
                    e.to_string()
                } else {
                    format!("\"{}\"", e.trim_matches('"'))
                }
            });
        let req_timeout = self.download_timeout_for(max_slice);

        self.execute_with_retry(
            "S3 GET Range",
            4,
            |_| {
                let headers = self.build_range_request_headers(
                    &path,
                    &range_val,
                    quoted_if_match.as_deref(),
                    !cfg!(target_arch = "wasm32"),
                );
                self.client
                    .get(&url)
                    .headers(headers)
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.as_u16() == 412 {
                    let err_text = resp.text().unwrap_or_default();
                    return RetryDecision::Fail(S3nomiError::internal(format!(
                        "Object '{clean_key}' changed concurrently during streaming download (412 Precondition Failed): {err_text}"
                    )));
                }
                if status.as_u16() == 206 {
                    let resp_headers = resp.headers().clone();
                    let etag = normalize_etag(
                        resp_headers
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let declared = resp.content_length();
                    let mut buf = Vec::with_capacity(declared.unwrap_or(0).min(16 << 20) as usize);
                    return match resp.take(max_slice + 1).read_to_end(&mut buf) {
                        Ok(_) => {
                            if let Some(expected_len) = declared {
                                if (buf.len() as u64) < expected_len {
                                    if attempt < max_attempts {
                                        return RetryDecision::Retry;
                                    }
                                    return RetryDecision::Fail(S3nomiError::stream_interrupted(
                                        format!(
                                            "Incomplete 206 Range body: received {} of {} bytes",
                                            buf.len(),
                                            expected_len
                                        ),
                                    ));
                                }
                            }
                            let total_object_size = match resolve_206_total_object_size(
                                &resp_headers,
                                start,
                                buf.len() as u64,
                                cfg!(target_arch = "wasm32"),
                            ) {
                                Ok(total) => total,
                                Err(cors_err) => return RetryDecision::Fail(cors_err),
                            };
                            RetryDecision::Done(RangeObjectResult {
                                bytes: buf,
                                total_object_size,
                                etag,
                            })
                        }
                        Err(e) => {
                            if attempt < max_attempts {
                                RetryDecision::Retry
                            } else {
                                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                    "Failed reading Range body: {e}"
                                )))
                            }
                        }
                    };
                }
                if status.as_u16() == 200 {
                    // Fallback if a lightweight test server ignores Range and returns 200 OK full body
                    let resp_headers = resp.headers().clone();
                    let etag = normalize_etag(
                        resp_headers
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let declared = resp.content_length();
                    let mut full = Vec::new();
                    return match resp.take(MAX_OBJECT_BYTES + 1).read_to_end(&mut full) {
                        Ok(_) => {
                            if let Some(expected_len) = declared {
                                if (full.len() as u64) < expected_len {
                                    if attempt < max_attempts {
                                        return RetryDecision::Retry;
                                    }
                                    return RetryDecision::Fail(S3nomiError::stream_interrupted(
                                        format!(
                                            "Incomplete 200 GET body: received {} of {} bytes",
                                            full.len(),
                                            expected_len
                                        ),
                                    ));
                                }
                            }
                            let total_len = full.len() as u64;
                            if start >= total_len {
                                return RetryDecision::Fail(S3nomiError::internal(format!(
                                    "Range start {start} exceeds object size {total_len}"
                                )));
                            }
                            let slice_end =
                                (end_inclusive.saturating_add(1)).min(total_len) as usize;
                            let sliced = full[start as usize..slice_end].to_vec();
                            RetryDecision::Done(RangeObjectResult {
                                bytes: sliced,
                                total_object_size: total_len,
                                etag,
                            })
                        }
                        Err(e) => {
                            if attempt < max_attempts {
                                RetryDecision::Retry
                            } else {
                                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                    "Failed reading GET body: {e}"
                                )))
                            }
                        }
                    };
                }

                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 GET Range",
                    status,
                    &err_text,
                ))
            },
        )
    }

    /// Streams and authenticates a v3 encrypted S3 object directly into `part_file` on Native
    /// targets with bounded single-chunk (~8 MiB) memory. On transient network retry, rewinds
    /// and truncates `part_file` to byte 0 before re-streaming.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn stream_v3_object_to_file(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
        master_key: [u8; 32],
        part_file: &mut std::fs::File,
    ) -> Result<u64, S3nomiError> {
        use std::io::{Seek, SeekFrom};

        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let req_timeout = self.download_timeout_for(expected_size_bytes);
        let key_guard = Zeroizing::new(master_key);

        self.execute_with_retry(
            "S3 GET stream",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, "", &[], &[], None);
                self.client
                    .get(&url)
                    .headers(headers)
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    if let Err(e) = part_file
                        .set_len(0)
                        .and_then(|()| part_file.seek(SeekFrom::Start(0)).map(|_| ()))
                    {
                        return RetryDecision::Fail(S3nomiError::internal(format!(
                            "Failed resetting download part file: {e}"
                        )));
                    }
                    let declared = resp.content_length();
                    return match crate::api::payload::decrypt_v3_reader_to_writer(
                        resp,
                        part_file,
                        *key_guard,
                        declared,
                        Some(&self.cancel_flag),
                    ) {
                        Ok(plain_bytes) => RetryDecision::Done(plain_bytes),
                        Err(e) => {
                            let retryable_io = e.code == S3nomiErrorCode::StreamInterrupted
                                && !self.is_cancelled();
                            if retryable_io && attempt < max_attempts {
                                RetryDecision::Retry
                            } else {
                                RetryDecision::Fail(
                                    e.with_prefix(format!("Failed to decrypt '{clean_key}'")),
                                )
                            }
                        }
                    };
                }

                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 GET", status, &err_text))
            },
        )
    }

    pub fn head_object(&self, bucket: &str, key: &str) -> Result<HeadObjectResult, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        self.execute_with_retry(
            "S3 HEAD",
            4,
            |_| {
                let headers = self.sign_request("HEAD", &path, "", &[], &[], None);
                self.client
                    .head(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let resp_headers = resp.headers();
                    let etag = normalize_etag(
                        resp_headers
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let data_map = resp_headers
                        .get("x-amz-meta-datamap")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string())
                        .unwrap_or_default();
                    let batch_offset = resp_headers
                        .get("x-amz-meta-batch-offset")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let file_length = resp_headers
                        .get("x-amz-meta-file-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);

                    return RetryDecision::Done(HeadObjectResult {
                        key: clean_key.to_string(),
                        etag,
                        data_map,
                        batch_offset,
                        file_length,
                    });
                }

                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 HEAD", status, &err_text))
            },
        )
    }

    pub fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, S3nomiError> {
        self.get_object_with_size_hint(bucket, key, 0)
    }

    /// Fetches an S3 object up to `max_bytes`, returning `Ok(None)` when the bucket or key
    /// does not exist (`404 NoSuchKey` / `404 NoSuchBucket`) instead of failing.
    pub fn get_object_optional(
        &self,
        bucket: &str,
        key: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, S3nomiError> {
        use std::io::Read;
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let cap = max_bytes.clamp(1, MAX_OBJECT_BYTES);

        self.execute_with_retry(
            "S3 GET optional",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, "", &[], &[], None);
                self.client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.as_u16() == 404 {
                    let _ = resp.bytes();
                    return RetryDecision::Done(None);
                }
                if status.is_success() {
                    let declared = resp.content_length();
                    if let Some(len) = declared {
                        if len > cap {
                            return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(
                                format!(
                                    "Object '{clean_key}' exceeds maximum expected size ({len} > {cap} bytes)"
                                ),
                            ));
                        }
                    }
                    let mut buf = Vec::with_capacity(
                        declared.unwrap_or(0).min(cap).min(64 << 10) as usize,
                    );
                    return match resp.take(cap + 1).read_to_end(&mut buf) {
                        Ok(_) => {
                            if buf.len() as u64 > cap {
                                return RetryDecision::Fail(
                                    S3nomiError::object_too_large_for_buffer(format!(
                                        "Object '{clean_key}' exceeds maximum expected size ({cap} bytes)"
                                    )),
                                );
                            }
                            if let Some(expected_len) = declared {
                                if (buf.len() as u64) < expected_len {
                                    if attempt < max_attempts {
                                        return RetryDecision::Retry;
                                    }
                                    return RetryDecision::Fail(S3nomiError::stream_interrupted(
                                        format!(
                                            "Incomplete response body: received {} of {} bytes",
                                            buf.len(),
                                            expected_len
                                        ),
                                    ));
                                }
                            }
                            RetryDecision::Done(Some(buf))
                        }
                        Err(e) => {
                            if attempt < max_attempts {
                                RetryDecision::Retry
                            } else {
                                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                    "Failed to read response body: {e}"
                                )))
                            }
                        }
                    };
                }

                let err_text = resp.text().unwrap_or_default();
                if parse_s3_error_xml(&err_text).is_some_and(|x| {
                    matches!(x.code.as_str(), "NoSuchBucket" | "NoSuchKey" | "NotFound")
                }) {
                    return RetryDecision::Done(None);
                }
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 GET", status, &err_text))
            },
        )
    }

    pub fn get_object_with_size_hint(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
    ) -> Result<Vec<u8>, S3nomiError> {
        use std::io::Read;
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let req_timeout = self.download_timeout_for(expected_size_bytes);

        self.execute_with_retry(
            "S3 GET",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, "", &[], &[], None);
                self.client
                    .get(&url)
                    .headers(headers)
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let declared = resp.content_length();
                    if let Some(len) = declared {
                        if len > MAX_OBJECT_BYTES {
                            return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(
                                format!(
                                    "Object too large to buffer in memory ({} bytes, limit {})",
                                    len, MAX_OBJECT_BYTES
                                ),
                            ));
                        }
                    }
                    let mut buf = Vec::with_capacity(
                        declared.unwrap_or(0).min(MAX_OBJECT_BYTES).min(64 << 20) as usize,
                    );
                    match resp.take(MAX_OBJECT_BYTES + 1).read_to_end(&mut buf) {
                        Ok(_) => {
                            if buf.len() as u64 > MAX_OBJECT_BYTES {
                                return RetryDecision::Fail(
                                    S3nomiError::object_too_large_for_buffer(format!(
                                        "Object too large to buffer in memory (limit {} bytes)",
                                        MAX_OBJECT_BYTES
                                    )),
                                );
                            }
                            if let Some(expected_len) = declared {
                                if (buf.len() as u64) < expected_len {
                                    if attempt < max_attempts {
                                        return RetryDecision::Retry;
                                    }
                                    return RetryDecision::Fail(S3nomiError::stream_interrupted(
                                        format!(
                                            "Incomplete response body: received {} of {} bytes",
                                            buf.len(),
                                            expected_len
                                        ),
                                    ));
                                }
                            }
                            return RetryDecision::Done(buf);
                        }
                        Err(e) => {
                            if attempt < max_attempts {
                                return RetryDecision::Retry;
                            }
                            return RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                "Failed to read response body: {}",
                                e
                            )));
                        }
                    }
                }

                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 GET", status, &err_text))
            },
        )
    }

    pub fn delete_object(&self, bucket: &str, key: &str) -> Result<(), S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        self.execute_with_retry(
            "S3 DELETE",
            5,
            |_| {
                let headers = self.sign_request("DELETE", &path, "", &[], &[], None);
                self.client
                    .delete(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() || status.as_u16() == 404 || status.as_u16() == 204 {
                    let _ = resp.bytes();
                    return RetryDecision::Done(());
                }

                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }

                RetryDecision::Fail(Self::classify_s3_http_error("S3 DELETE", status, &err_text))
            },
        )
    }

    pub fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<S3ObjectRecord>, S3nomiError> {
        let mut all_records = Vec::new();
        self.list_objects_paged(bucket, prefix, |page| {
            all_records.extend(page);
            Ok(())
        })?;
        Ok(all_records)
    }

    pub fn list_objects_page(
        &self,
        bucket: &str,
        continuation_token: Option<&str>,
        max_keys: u32,
    ) -> Result<S3ObjectPage, S3nomiError> {
        Ok(self
            .fetch_list_objects_page(bucket, "", continuation_token, max_keys)?
            .unwrap_or_default())
    }

    fn fetch_list_objects_page(
        &self,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
        max_keys: u32,
    ) -> Result<Option<S3ObjectPage>, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            validate_bucket_name(clean_bucket)?;
        }
        let has_continuation = continuation_token.filter(|t| !t.is_empty()).is_some();
        let path = bucket_list_path(clean_bucket);
        let mut parts: Vec<String> = Vec::new();
        if let Some(token) = continuation_token.filter(|t| !t.is_empty()) {
            parts.push(format!("continuation-token={}", uri_encode(token, false)));
        }
        parts.push("list-type=2".to_string());
        if max_keys > 0 {
            parts.push(format!("max-keys={}", max_keys));
        }
        if !prefix.is_empty() {
            parts.push(format!("prefix={}", uri_encode(prefix, false)));
        }
        // SigV4 requires canonical query params sorted by name.
        parts.sort();
        let query = parts.join("&");
        let url = format!("{}{}?{}", self.endpoint, path, query);

        let xml_opt = self.execute_with_retry(
            "S3 ListObjectsV2",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, &query, &[], &[], None);
                self.client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if !status.is_success() {
                    let err_text = resp.text().unwrap_or_default();
                    let parsed_xml = parse_s3_error_xml(&err_text);
                    let is_lazy_missing_bucket = match parsed_xml.as_ref() {
                        Some(xml_err) => {
                            xml_err.code == "NoSuchBucket"
                                || (status.as_u16() == 400
                                    && xml_err.code == "InvalidBucketName"
                                    && validate_bucket_name(clean_bucket).is_ok())
                        }
                        None => status.as_u16() == 404 && err_text.contains("not found for tenant"),
                    };
                    if !has_continuation && is_lazy_missing_bucket {
                        // s3nomi provisions buckets lazily on first PutObject; an unmaterialized
                        // bucket returns 404 NoSuchBucket on ListObjectsV2 and has no objects.
                        return RetryDecision::Done(None);
                    }
                    if Self::is_slow_down_response(status.as_u16(), &err_text)
                        && attempt < max_attempts
                    {
                        return RetryDecision::Retry;
                    }
                    return RetryDecision::Fail(Self::classify_s3_http_error(
                        "S3 ListObjectsV2",
                        status,
                        &err_text,
                    ));
                }

                let declared = resp.content_length();
                match resp.bytes() {
                    Ok(raw_bytes) => {
                        if let Some(expected_len) = declared {
                            if (raw_bytes.len() as u64) < expected_len {
                                if attempt < max_attempts {
                                    return RetryDecision::Retry;
                                }
                                return RetryDecision::Fail(S3nomiError::stream_interrupted(
                                    format!(
                                        "Incomplete response body: received {} of {} bytes",
                                        raw_bytes.len(),
                                        expected_len
                                    ),
                                ));
                            }
                        }
                        let t = String::from_utf8_lossy(&raw_bytes).into_owned();
                        RetryDecision::Done(Some(t))
                    }
                    Err(e) => {
                        if attempt < max_attempts {
                            RetryDecision::Retry
                        } else {
                            RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                "Failed to parse response: {}",
                                e
                            )))
                        }
                    }
                }
            },
        )?;

        let Some(xml) = xml_opt else {
            return Ok(None);
        };
        let page = parse_list_objects_page_xml(&xml, bucket)?;
        Ok(Some(page))
    }

    /// Lists objects one ListObjectsV2 page at a time, handing each parsed page to
    /// `on_page` so callers never need to buffer the whole catalog. Returning `Err`
    /// from `on_page` aborts the listing.
    pub fn list_objects_paged<F>(
        &self,
        bucket: &str,
        prefix: &str,
        mut on_page: F,
    ) -> Result<(), S3nomiError>
    where
        F: FnMut(Vec<S3ObjectRecord>) -> Result<(), S3nomiError>,
    {
        let mut continuation: Option<String> = None;
        let mut seen_tokens: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Hard cap on pages to guard against a misbehaving server looping forever.
        const MAX_PAGES: usize = 100_000;

        for _ in 0..MAX_PAGES {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            let Some(page) =
                self.fetch_list_objects_page(bucket, prefix, continuation.as_deref(), 0)?
            else {
                return Ok(());
            };
            on_page(page.objects)?;

            match page.next_continuation_token {
                Some(next) => {
                    if !seen_tokens.insert(next.clone()) {
                        return Err(S3nomiError::internal(format!(
                            "S3 ListObjectsV2 returned duplicate continuation token '{}'",
                            next
                        )));
                    }
                    continuation = Some(next);
                }
                None => return Ok(()),
            }
        }
        Err(S3nomiError::internal(
            "S3 ListObjectsV2 exceeded maximum page count",
        ))
    }

    pub fn fetch_metrics(&self, metrics_token: Option<&str>) -> Result<(u16, String), S3nomiError> {
        self.ensure_secure_transport()?;
        let url = format!("{}/metrics", self.endpoint);
        let mut req = self
            .client
            .get(&url)
            .timeout(self.control_plane_timeout.min(DEFAULT_METRICS_TIMEOUT));
        if let Some(token) = metrics_token.map(str::trim).filter(|t| !t.is_empty()) {
            if let Ok(val) = HeaderValue::from_str(&format!("Bearer {}", token)) {
                req = req.header(reqwest::header::AUTHORIZATION, val);
            }
        }
        let resp = req
            .send()
            .map_err(|e| S3nomiError::internal(format!("Metrics request failed: {}", e)))?;
        let status = resp.status().as_u16();
        let body = resp.text().unwrap_or_default();
        Ok((status, body))
    }

    pub fn list_buckets(&self) -> Result<Vec<String>, S3nomiError> {
        Ok(self.list_buckets_with_quota()?.0)
    }

    pub fn list_buckets_with_quota(
        &self,
    ) -> Result<(Vec<String>, TenantQuotaHeaders), S3nomiError> {
        let path = "/";
        let url = format!("{}{}", self.endpoint, path);

        let (xml, quota_headers) = self.execute_with_retry(
            "S3 ListBuckets",
            4,
            |_| {
                let headers = self.sign_request("GET", path, "", &[], &[], None);
                self.client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let quota_hdrs = parse_tenant_quota_headers(resp.headers());
                    let declared = resp.content_length();
                    return match resp.bytes() {
                        Ok(raw_bytes) => {
                            if let Some(expected_len) = declared {
                                if (raw_bytes.len() as u64) < expected_len {
                                    if attempt < max_attempts {
                                        return RetryDecision::Retry;
                                    }
                                    return RetryDecision::Fail(S3nomiError::stream_interrupted(
                                        format!(
                                            "Incomplete response body: received {} of {} bytes",
                                            raw_bytes.len(),
                                            expected_len
                                        ),
                                    ));
                                }
                            }
                            let body = String::from_utf8_lossy(&raw_bytes).into_owned();
                            RetryDecision::Done((body, quota_hdrs))
                        }
                        Err(e) => {
                            if attempt < max_attempts {
                                RetryDecision::Retry
                            } else {
                                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                    "Failed to parse response: {}",
                                    e
                                )))
                            }
                        }
                    };
                }
                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 ListBuckets",
                    status,
                    &err_text,
                ))
            },
        )?;

        let (buckets, owner_id) = parse_list_buckets_xml_with_owner(&xml)?;
        let mut resolved_quota = quota_headers;
        if resolved_quota.tenant_id.is_none() {
            if let Some(oid) =
                owner_id.filter(|id| crate::s3_utils::validate_tenant_name(id).is_ok())
            {
                resolved_quota.tenant_id = Some(oid);
            }
        }
        Ok((buckets, resolved_quota))
    }

    /// Fetches the SigV4-authenticated bucket manifest (`GET /_s3nomi/manifest/{bucket}?versions=true`)
    /// returning metadata and committed `DataMap` coordinates for all objects in a single request.
    /// Queries `versions=true` so `s3nomi` sets `is_latest: Some(is_first_committed && !shadowed_by_spool)`.
    /// Treats `404 NoSuchBucket` / unmaterialized lazy buckets as `Ok(Vec::new())`.
    pub fn get_bucket_manifest(&self, bucket: &str) -> Result<Vec<ManifestEntry>, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return Ok(Vec::new());
        }
        validate_bucket_name(clean_bucket)?;
        let path = bucket_manifest_path(clean_bucket);
        let query = "versions=true";
        let url = format!("{}{}?{}", self.endpoint, path, query);

        let json_body_opt = self.execute_with_retry(
            "S3 GET manifest",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, query, &[], &[], None);
                self.client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let declared = resp.content_length();
                    return match resp.bytes() {
                        Ok(raw_bytes) => {
                            if let Some(expected_len) = declared {
                                if (raw_bytes.len() as u64) < expected_len {
                                    if attempt < max_attempts {
                                        return RetryDecision::Retry;
                                    }
                                    return RetryDecision::Fail(S3nomiError::stream_interrupted(
                                        format!(
                                            "Incomplete response body: received {} of {} bytes",
                                            raw_bytes.len(),
                                            expected_len
                                        ),
                                    ));
                                }
                            }
                            let body = String::from_utf8_lossy(&raw_bytes).into_owned();
                            RetryDecision::Done(Some(body))
                        }
                        Err(e) => {
                            if attempt < max_attempts {
                                RetryDecision::Retry
                            } else {
                                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                    "Failed to read manifest response: {}",
                                    e
                                )))
                            }
                        }
                    };
                }
                let err_text = resp.text().unwrap_or_default();
                let is_lazy_missing_bucket = status.as_u16() == 404
                    && (parse_s3_error_xml(&err_text).is_some_and(|x| x.code == "NoSuchBucket")
                        || err_text.contains("not found for tenant"));
                if is_lazy_missing_bucket {
                    return RetryDecision::Done(None);
                }
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 GET manifest",
                    status,
                    &err_text,
                ))
            },
        )?;

        let Some(json_body) = json_body_opt else {
            return Ok(Vec::new());
        };

        let entries: Vec<ManifestEntry> = serde_json::from_str(&json_body).map_err(|e| {
            S3nomiError::internal(format!("Failed to parse bucket manifest JSON: {}", e))
        })?;

        let mut sanitized = Vec::with_capacity(entries.len());
        for mut entry in entries {
            let raw_key = entry.key.clone();
            entry.key = normalize_object_key(&raw_key).to_string();
            entry.etag = normalize_etag(&entry.etag);
            if validate_object_key(&raw_key).is_ok() {
                sanitized.push(entry);
            }
        }
        Ok(sanitized)
    }

    /// Lists and deletes all objects in `bucket` (plus any `extra_keys` known locally).
    /// Because `s3nomi` provisions buckets lazily and does not implement `DELETE /{bucket}`,
    /// deleting a bucket requires deleting every object inside it via `DELETE /{bucket}/{key}`.
    pub fn delete_all_objects_in_bucket(
        &self,
        bucket: &str,
        extra_keys: &[String],
    ) -> Result<usize, S3nomiError> {
        let mut key_set = std::collections::BTreeSet::new();
        self.list_objects_paged(bucket, "", |page| {
            for rec in page {
                let k = normalize_object_key(&rec.key).to_string();
                if !is_empty_or_slash_only_key(&k) {
                    key_set.insert(k);
                }
            }
            Ok(())
        })?;
        for k in extra_keys {
            let clean = normalize_object_key(k).to_string();
            if !is_empty_or_slash_only_key(&clean) {
                key_set.insert(clean);
            }
        }
        let keys: Vec<String> = key_set.into_iter().collect();
        if keys.is_empty() {
            return Ok(0);
        }

        #[cfg(target_arch = "wasm32")]
        {
            for key in &keys {
                if self.is_cancelled() {
                    return Err(S3nomiError::cancelled());
                }
                self.delete_object(bucket, key)?;
            }
            return Ok(keys.len());
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            const MAX_WORKERS: usize = 8;
            let workers = keys.len().min(MAX_WORKERS);
            let next = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let first_err: std::sync::Mutex<Option<S3nomiError>> = std::sync::Mutex::new(None);
            let keys_ref = &keys;
            let abort_ref = &abort;
            let err_ref = &first_err;

            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        if abort_ref.load(Ordering::Relaxed) || self.is_cancelled() {
                            if self.is_cancelled() {
                                abort_ref.store(true, Ordering::Relaxed);
                                let mut guard = err_ref.lock().unwrap_or_else(|p| p.into_inner());
                                if guard.is_none() {
                                    *guard = Some(S3nomiError::cancelled());
                                }
                            }
                            break;
                        }
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(key) = keys_ref.get(i) else {
                            break;
                        };
                        if let Err(e) = self.delete_object(bucket, key) {
                            abort_ref.store(true, Ordering::Relaxed);
                            let mut guard = err_ref.lock().unwrap_or_else(|p| p.into_inner());
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                            break;
                        }
                    });
                }
            });

            if let Some(err) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
                return Err(err);
            }

            Ok(keys.len())
        }
    }
}

enum RetryDecision<T> {
    Done(T),
    Retry,
    Fail(S3nomiError),
}

pub mod xml;
pub use xml::*;

#[cfg(test)]
pub(crate) mod tests;
