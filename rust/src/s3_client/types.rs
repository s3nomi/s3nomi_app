use crate::errors::S3nomiError;
#[cfg(any(target_arch = "wasm32", test))]
use crate::s3_utils::ensure_endpoint_secure_transport;
use crate::s3_utils::{
    normalize_bucket_name, normalize_etag, resolve_put_response_datamap, validate_bucket_name,
};
use http::header::HeaderMap;
#[cfg(any(target_arch = "wasm32", test))]
use http::header::{HeaderName, HeaderValue};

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartUploadRecord {
    pub key: String,
    pub upload_id: String,
    pub initiated_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartUploadPage {
    pub uploads: Vec<MultipartUploadRecord>,
    pub is_truncated: bool,
    pub next_key_marker: Option<String>,
    pub next_upload_id_marker: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartCleanupSummary {
    pub listed_count: u64,
    pub aborted_count: u64,
    pub skipped_active_count: u64,
    pub skipped_recent_count: u64,
    pub failed_count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PutObjectResult {
    pub key: String,
    pub etag: String,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
    pub is_standalone: bool,
    pub s3n_bind: Option<String>,
    pub is_devnet_gateway: bool,
}

pub type S3PutResult = PutObjectResult;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantQuotaHeaders {
    pub tenant_id: Option<String>,
    pub used_bytes: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub monthly_used_bytes: Option<u64>,
    pub monthly_quota_bytes: Option<u64>,
}

pub(crate) fn parse_tenant_quota_headers(headers: &HeaderMap) -> TenantQuotaHeaders {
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
    pub is_standalone: bool,
    /// Parsed `Content-Length` header (the authoritative wire size of the stored object),
    /// used by the `32.3` indeterminate-commit `HeadObject` reconciliation probe.
    pub content_length: Option<u64>,
    /// Optional 64-hex `x-amz-meta-s3n-bind` key-to-header binding tag (`38.1`).
    pub s3n_bind: Option<String>,
    /// Optional `Content-Type` header returned by `HEAD`.
    pub content_type: Option<String>,
    /// Whether the gateway response carried `x-s3nomi-devnet: 1` / `true`.
    pub is_devnet_gateway: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RangeObjectResult {
    pub bytes: Vec<u8>,
    pub total_object_size: u64,
    pub etag: String,
}

/// Parsed s3nomi commit coordinates and normalized ETag extracted from `PutObject`,
/// `CompleteMultipartUpload`, or `HeadObject` HTTP response headers (`30.10`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct S3nomiCommitHeaders {
    pub etag: String,
    pub raw_datamap: Option<String>,
    pub batch_offset: u64,
    pub file_length: Option<u64>,
    pub standalone: Option<bool>,
    pub s3n_bind: Option<String>,
    pub is_devnet_gateway: bool,
}

/// Parses `x-s3nomi-devnet` (`"1"` or `"true"`, ASCII case-insensitive -> `Some(true)`;
/// `"0"` or `"false"` -> `Some(false)`; otherwise `None`).
pub(crate) fn parse_devnet_gateway_header(headers: &HeaderMap) -> Option<bool> {
    let raw = headers.get("x-s3nomi-devnet")?.to_str().ok()?.trim();
    if raw == "1" || raw.eq_ignore_ascii_case("true") {
        Some(true)
    } else if raw == "0" || raw.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn parse_optional_bool_header(headers: &HeaderMap, name: &str) -> Option<bool> {
    let raw = headers.get(name)?.to_str().ok()?.trim();
    if raw.eq_ignore_ascii_case("true") || raw == "1" || raw.eq_ignore_ascii_case("yes") {
        Some(true)
    } else if raw.eq_ignore_ascii_case("false") || raw == "0" || raw.eq_ignore_ascii_case("no") {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn parse_s3nomi_commit_headers(headers: &HeaderMap) -> S3nomiCommitHeaders {
    let etag = normalize_etag(
        headers
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
    );
    let raw_datamap = headers
        .get("x-amz-meta-datamap")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let batch_offset = headers
        .get("x-amz-meta-batch-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let file_length = headers
        .get("x-amz-meta-file-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let standalone = parse_optional_bool_header(headers, "x-amz-meta-standalone");
    let s3n_bind = headers
        .get("x-amz-meta-s3n-bind")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let is_devnet_gateway = parse_devnet_gateway_header(headers).unwrap_or(false);
    S3nomiCommitHeaders {
        etag,
        raw_datamap,
        batch_offset,
        file_length,
        standalone,
        s3n_bind,
        is_devnet_gateway,
    }
}

impl S3nomiCommitHeaders {
    pub(crate) fn into_put_result(
        self,
        clean_key: &str,
        is_sync: bool,
        requested_standalone: bool,
        fallback_file_length: u64,
        etag_override: Option<String>,
    ) -> PutObjectResult {
        let etag = match etag_override {
            Some(override_tag) if !override_tag.is_empty() => override_tag,
            _ => self.etag,
        };
        let data_map =
            resolve_put_response_datamap(self.raw_datamap.as_deref(), clean_key, is_sync);
        let is_standalone = self.batch_offset == 0
            && !clean_key.ends_with('/')
            && self.standalone.unwrap_or(requested_standalone);
        PutObjectResult {
            key: clean_key.to_string(),
            etag,
            data_map,
            batch_offset: self.batch_offset,
            file_length: self.file_length.unwrap_or(fallback_file_length),
            is_standalone,
            s3n_bind: self.s3n_bind,
            is_devnet_gateway: self.is_devnet_gateway,
        }
    }

    #[cfg(test)]
    pub(crate) fn into_head_result(
        self,
        clean_key: &str,
        content_length: Option<u64>,
    ) -> HeadObjectResult {
        self.into_head_result_with_content_type(clean_key, content_length, None)
    }

    pub(crate) fn into_head_result_with_content_type(
        self,
        clean_key: &str,
        content_length: Option<u64>,
        content_type: Option<String>,
    ) -> HeadObjectResult {
        let is_standalone =
            self.batch_offset == 0 && !clean_key.ends_with('/') && self.standalone.unwrap_or(false);
        HeadObjectResult {
            key: clean_key.to_string(),
            etag: self.etag,
            data_map: self.raw_datamap.unwrap_or_default(),
            batch_offset: self.batch_offset,
            file_length: self.file_length.unwrap_or(0),
            is_standalone,
            content_length,
            s3n_bind: self.s3n_bind,
            content_type,
            is_devnet_gateway: self.is_devnet_gateway,
        }
    }
}

pub(crate) fn validate_non_empty_bucket(bucket: &str) -> Result<&str, S3nomiError> {
    let clean_bucket = normalize_bucket_name(bucket);
    if !clean_bucket.is_empty() {
        validate_bucket_name(clean_bucket)?;
    }
    Ok(clean_bucket)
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
pub const S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS: &str = "ETag, Date, Retry-After, Content-Range, Accept-Ranges, Content-Length, x-amz-request-id, x-amz-meta-datamap, x-amz-meta-batch-offset, x-amz-meta-file-length, x-amz-meta-standalone, x-amz-meta-s3n-bind, x-s3nomi-tenant-id, x-s3nomi-tenant-used-bytes, x-s3nomi-tenant-quota-bytes, x-s3nomi-tenant-monthly-used-bytes, x-s3nomi-tenant-monthly-quota-bytes, x-s3nomi-has-more, x-s3nomi-next-cursor, x-s3nomi-stream, x-s3nomi-pending-notices, x-s3nomi-maintenance, x-s3nomi-deactivation-reason, x-s3nomi-versioning-mode, x-s3nomi-spooled, x-s3nomi-share-expires-at-ms, x-s3nomi-share-remaining-opens, x-s3nomi-shares-eligible, x-s3nomi-datamap-encryption, x-s3nomi-devnet";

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
                 (CORS configuration error: configure your s3nomi reverse proxy to include \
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
    ensure_endpoint_secure_transport(&origin_endpoint)
}

pub(crate) fn deserialize_non_negative_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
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

#[cfg(test)]
pub(crate) fn collect_wasm_xhr_request_headers(
    method: &str,
    headers: &HeaderMap,
) -> Vec<(String, String)> {
    collect_wasm_xhr_request_headers_for_url(method, "", headers)
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn collect_wasm_xhr_request_headers_for_url(
    method: &str,
    url: &str,
    headers: &HeaderMap,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let k = name.as_str();
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        if let Ok(v) = value.to_str() {
            out.push((k.to_string(), v.to_string()));
        }
    }
    // Skip injecting `cache-control` on `/api/pair/*` relay calls because `Cache-Control` is NOT
    // a CORS-safelisted request header under Fetch/XHR and can trigger unnecessary preflight
    // rejections against relay endpoints (`43.3`). For S3 `GET` / `Range` requests, gateway CORS
    // explicitly allows `Cache-Control` to force HTTP cache revalidation without unsigned query params.
    let is_pairing_relay = url::Url::parse(url)
        .ok()
        .is_some_and(|p| p.path() == "/api/pair" || p.path().starts_with("/api/pair/"))
        || url == "/api/pair"
        || url.starts_with("/api/pair/");
    if method.eq_ignore_ascii_case("GET")
        && !is_pairing_relay
        && !headers.contains_key("cache-control")
    {
        out.push((
            "cache-control".to_string(),
            "no-cache, no-store, max-age=0".to_string(),
        ));
    }
    out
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

/// Deserialized object/version metadata record from `GET /_s3nomi/manifest/{bucket}`.
///
/// Intentionally omits `datamap_json` so `serde` skips nested chunk-tree JSON tokens via
/// `serde::de::IgnoredAny` without allocating `serde_json::Value` ASTs (`31.1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManifestEntry {
    pub key: String,
    #[serde(deserialize_with = "deserialize_non_negative_u64")]
    pub size: u64,
    pub etag: String,
    pub datamap: String,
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
    #[serde(default)]
    pub standalone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3n_bind: Option<String>,
}

/// Query and bounding options for `GET /_s3nomi/manifest/{bucket}` (`34.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestQueryOptions {
    /// Optional key prefix filter (`?prefix=...`).
    pub prefix: Option<String>,
    /// When `true`, passes `versions=true` so `s3nomi` sets `is_latest: Some(...)`.
    pub versions: bool,
    /// Optional per-page item limit (`?limit=1..=10000`). When `None`, omits `limit` on the
    /// initial request so single-page wire URLs stay `?versions=true` while still following any
    /// `x-s3nomi-has-more: true` / `x-s3nomi-next-cursor` pages.
    pub page_limit: Option<usize>,
    /// Optional maximum number of accepted entries folded across all pages before stopping early.
    pub max_items: Option<usize>,
}

impl Default for ManifestQueryOptions {
    fn default() -> Self {
        Self {
            prefix: None,
            versions: true,
            page_limit: None,
            max_items: None,
        }
    }
}

/// Authoritative committed Autonomi coordinates resolved for an object (`34.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedObjectCoordinates {
    pub key: String,
    pub size_bytes: u64,
    pub etag: String,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
    pub is_standalone: bool,
    pub s3n_bind: Option<String>,
}

/// Scrubs all heap-backed `String` fields and scalar coordinates of a [`ManifestEntry`] in place (`34.1`).
pub(crate) fn zeroize_manifest_entry(entry: &mut ManifestEntry) {
    use zeroize::Zeroize;
    entry.key.zeroize();
    entry.size = 0;
    entry.etag.zeroize();
    entry.datamap.zeroize();
    entry.batch_offset = 0;
    entry.file_length = 0;
    entry.created_at.zeroize();
    if let Some(v) = entry.version_id.as_mut() {
        v.zeroize();
    }
    entry.version_id = None;
    entry.is_latest = None;
    entry.standalone = false;
    if let Some(b) = entry.s3n_bind.as_mut() {
        b.zeroize();
    }
    entry.s3n_bind = None;
}

/// Fallibly-allocated single-page `ManifestEntry` staging buffer that zeroizes every object key,
/// ETag, DataMap, timestamp, and version ID on consumption or drop (`34.1`).
#[derive(Default)]
pub(crate) struct ZeroizingManifestPage {
    entries: Vec<ManifestEntry>,
}

impl ZeroizingManifestPage {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub(crate) fn try_push(&mut self, mut entry: ManifestEntry) -> Result<(), S3nomiError> {
        if self.entries.len() == self.entries.capacity() {
            let grow = self.entries.capacity().clamp(64, 4096);
            if self.entries.try_reserve(grow).is_err() {
                zeroize_manifest_entry(&mut entry);
                return Err(S3nomiError::object_too_large_for_buffer(
                    "Unable to reserve manifest page staging buffer",
                ));
            }
        }
        self.entries.push(entry);
        Ok(())
    }

    pub(crate) fn for_each_ref_and_zeroize<F>(&mut self, mut f: F) -> Result<(), S3nomiError>
    where
        F: FnMut(&ManifestEntry) -> Result<(), S3nomiError>,
    {
        for idx in 0..self.entries.len() {
            let res = f(&self.entries[idx]);
            zeroize_manifest_entry(&mut self.entries[idx]);
            res?;
        }
        self.entries.clear();
        Ok(())
    }

    pub(crate) fn drain_into<F>(&mut self, mut f: F)
    where
        F: FnMut(ManifestEntry),
    {
        for entry in self.entries.drain(..) {
            f(entry);
        }
    }
}

impl Drop for ZeroizingManifestPage {
    fn drop(&mut self) {
        for entry in &mut self.entries {
            zeroize_manifest_entry(entry);
        }
        self.entries.clear();
    }
}

/// Result of [`S3HttpClient::stream_bucket_manifest_pages_for_export`] (`34.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteManifestStreamOutcome {
    Completed,
    /// Returned strictly on Page 0 (before any page callback is invoked) when the gateway rejects
    /// `?format=ndjson` with HTTP `400` or `501`.
    UnsupportedNdjsonOnFirstPage(u16),
    /// Returned strictly on Page 0 (before any page callback is invoked) when an unpaged NDJSON
    /// response exceeds the bounded HTTP buffer (`ObjectTooLargeForBuffer`).
    NdjsonTooLargeOnFirstPage,
}

/// Maximum response body size (`8 KiB`) accepted from `GET /_s3nomi/shares/{share_id}` (`35.1`).
pub const MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES: u64 = 8 * 1024;

/// Maximum length (`128` ASCII characters) of a gateway `share_id` path token (`35.1`).
pub const MAX_SHARE_ID_LEN: usize = 128;

/// Validates a `/_s3nomi/shares/{share_id}` identifier against path-traversal, query/fragment
/// smuggling, and control characters (`[A-Za-z0-9_-]{1,128}`) (`35.1`).
pub fn validate_share_id(raw: &str) -> Result<&str, S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link ID cannot be empty",
        ));
    }
    if trimmed.len() > MAX_SHARE_ID_LEN {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share link ID exceeds maximum length ({MAX_SHARE_ID_LEN} characters)"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        // Never echo raw `trimmed` back into `S3nomiError.message`: if a caller accidentally
        // passed `<share_id>#<43-char-capsule_key>` or a full `/s/<id>#<key>` URL, echoing
        // the input would risk leaking the 256-bit `#fragment` secret into error logs (`35.1`).
        return Err(S3nomiError::share_capsule_invalid(
            "Share link ID contains invalid characters (expected 1..=128 ASCII [A-Za-z0-9_-] characters)",
        ));
    }
    Ok(trimmed)
}

/// Request header carrying the 32-byte `revoke_token` (43-char `base64url_nopad`) for
/// capability-authenticated `DELETE /_s3nomi/shares/{share_id}` (`42.2`).
pub const SHARE_REVOKE_TOKEN_HEADER: &str = "x-s3nomi-share-revoke-token";

/// Default bounded share capsule TTL (`30` days = `2_592_000` seconds) when omitted (`42.2`).
pub const SHARE_DEFAULT_TTL_SECS: u64 = 2_592_000;

/// Maximum share capsule TTL (`365` days = `31_536_000` seconds) accepted by `/_s3nomi/shares` (`42.2`).
pub const SHARE_MAX_TTL_SECS: u64 = 31_536_000;

/// Maximum number of capability status probes permitted in one `POST /_s3nomi/shares/status` request (`42.2`).
pub const SHARE_MAX_STATUS_PROBES_PER_REQUEST: usize = 32;

/// Object-blind SigV4 request payload for `POST /_s3nomi/shares` (`42.2`).
///
/// Sends zero `bucket`, zero `key`, and zero raw `revoke_token` fields on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct CreateShareCapsuleRequest {
    pub capsule_id_token: [u8; crate::share_links::SHARE_ID_TOKEN_LEN],
    pub revoke_verifier: [u8; 32],
    pub sealed_capsule: Vec<u8>,
    pub ttl_secs: u64,
    pub max_opens: Option<u64>,
}

impl std::fmt::Debug for CreateShareCapsuleRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateShareCapsuleRequest")
            .field("capsule_id_token", &"***REDACTED***")
            .field("revoke_verifier", &"***REDACTED***")
            .field("sealed_capsule_len", &self.sealed_capsule.len())
            .field("ttl_secs", &self.ttl_secs)
            .field("max_opens", &self.max_opens)
            .finish()
    }
}

/// One capability-authenticated probe inside `POST /_s3nomi/shares/status` (`42.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct ShareStatusProbe {
    pub share_id: String,
    pub revoke_token: [u8; 32],
}

impl std::fmt::Debug for ShareStatusProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareStatusProbe")
            .field("share_id", &self.share_id)
            .field("revoke_token", &"***REDACTED***")
            .finish()
    }
}

impl Drop for ShareStatusProbe {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.revoke_token.zeroize();
    }
}

/// Status returned for a single probe in `POST /_s3nomi/shares/status` (`42.2`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShareStatusProbeResult {
    pub share_id: String,
    pub status: String,
    #[serde(default)]
    pub created_day_utc: Option<u32>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub max_opens: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub open_count: u64,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub restore_eligible_after_ms: Option<u64>,
}

/// Gateway metadata record returned by object-blind `POST /_s3nomi/shares` (`42.2`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShareCapsuleRecord {
    pub share_id: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub created_day_utc: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub created_at_ms: u64,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub max_opens: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub open_count: u64,
}

/// In-band zero-email advisory headers (`x-s3nomi-pending-notices`,
/// `x-s3nomi-deactivation-reason`, `x-s3nomi-shares-eligible`) captured across gateway HTTP
/// responses (`38.2`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayAdvisoryHeaders {
    pub pending_notices: Option<u32>,
    pub deactivation_reason: Option<String>,
    pub shares_eligible: Option<bool>,
    pub is_devnet_gateway: Option<bool>,
}

pub(crate) fn parse_gateway_advisory_headers(headers: &HeaderMap) -> GatewayAdvisoryHeaders {
    let pending_notices = headers
        .get("x-s3nomi-pending-notices")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok());
    let deactivation_reason = headers
        .get("x-s3nomi-deactivation-reason")
        .and_then(|v| v.to_str().ok())
        .map(|s| crate::s3_utils::sanitize_wire_error_text(s.trim(), 128))
        .filter(|s| !s.is_empty());
    let shares_eligible = headers
        .get("x-s3nomi-shares-eligible")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|s| {
            if s.eq_ignore_ascii_case("true") {
                Some(true)
            } else if s.eq_ignore_ascii_case("false") {
                Some(false)
            } else {
                None
            }
        });
    let is_devnet_gateway = parse_devnet_gateway_header(headers);
    GatewayAdvisoryHeaders {
        pending_notices,
        deactivation_reason,
        shares_eligible,
        is_devnet_gateway,
    }
}

/// Request header bootstrapping a bucket's hybrid-PQ tenant DataMap public key (`1,216 B`
/// unpadded base64url) on `CreateBucket`, `PutObject`, and `CreateMultipartUpload`.
pub const DATAMAP_PUBKEY_HEADER: &str = "x-s3nomi-datamap-pubkey";

/// Response header indicating a stored object or policy uses `s3dm1:` tenant-sealed DataMaps.
pub const DATAMAP_ENCRYPTION_HEADER: &str = "x-s3nomi-datamap-encryption";

/// Value of [`DATAMAP_ENCRYPTION_HEADER`] for `X25519 + ML-KEM-768` `s3dm1:` sealed DataMaps.
pub const DATAMAP_ENCRYPTION_TENANT_SEALED_V1: &str = "tenant-sealed-v1";

/// Maximum request/response JSON body size (`16 KiB`) for `/_s3nomi/datamap-key/{bucket}`.
pub const MAX_DATAMAP_KEY_BODY_BYTES: usize = 16 * 1024;

/// Maximum encrypted Autonomi chunk payload size (`4 MiB`) returned by `GET /_s3nomi/chunks/{xorname}`.
pub const MAX_AUTONOMI_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Per-bucket DataMap encryption policy reported by `/_s3nomi/datamap-key/{bucket}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BucketDataMapPolicyMode {
    #[default]
    Unconfigured,
    GatewayInterop,
    TenantSealed,
}

impl BucketDataMapPolicyMode {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::GatewayInterop => "gateway_interop",
            Self::TenantSealed => "tenant_sealed",
        }
    }
}

/// Parsed response body from `PUT`/`GET /_s3nomi/datamap-key/{bucket}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BucketDataMapPolicy {
    pub bucket: String,
    pub mode: BucketDataMapPolicyMode,
    #[serde(default)]
    pub pubkey: Option<String>,
    #[serde(default)]
    pub fingerprint_hex: Option<String>,
}
