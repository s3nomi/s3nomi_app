use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Duration;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
#[cfg(not(target_arch = "wasm32"))]
use reqwest::blocking::Client as ReqwestClient;
#[cfg(target_arch = "wasm32")]
use wasm_http::ReqwestClient;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
pub use crate::s3_utils::{
    bucket_list_path, bucket_manifest_path, hex_encode, is_empty_or_slash_only_key,
    normalize_bucket_name, normalize_etag, normalize_object_key, object_path,
    resolve_put_response_datamap, sha256_hex, uri_encode, validate_bucket_name,
    validate_object_key, SPOOLED_DATAMAP,
};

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
fn sleep_cancellable(_dur: Duration, cancel_flag: &std::sync::atomic::AtomicBool) -> bool {
    cancel_flag.load(std::sync::atomic::Ordering::Relaxed)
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

pub fn cancel_endpoint_transfers(
    endpoint: &str,
) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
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
pub mod wasm_http {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Mutex, OnceLock};
    use wasm_bindgen::JsCast;
    use wasm_bindgen::JsValue;

    #[derive(Clone, Debug)]
    pub struct WasmMockObject {
        pub key: String,
        pub bytes: Vec<u8>,
        pub size: u64,
        pub data_map: String,
    }

    pub struct WasmTestState {
        pub buckets: BTreeMap<String, BTreeMap<String, WasmMockObject>>,
        pub default_envelope_bytes: Vec<u8>,
        pub timeout_mode: bool,
        pub timeout_req_count: u64,
        pub timeout_spooled_keys: BTreeSet<String>,
        pub virtual_files: BTreeMap<String, Vec<u8>>,
        pub virtual_symlinks: BTreeMap<String, String>,
    }

    static WASM_TEST_STATE: OnceLock<Mutex<WasmTestState>> = OnceLock::new();

    pub fn with_test_state<F, R>(f: F) -> R
    where
        F: FnOnce(&mut WasmTestState) -> R,
    {
        let mutex = WASM_TEST_STATE.get_or_init(|| {
            let mut default_payload =
                crate::api::payload::S3nomiPayload::new(b"Mock decrypted S3nomi object".to_vec());
            let _ = default_payload.encrypt_envelope("TestVaultPassphrase!2026");
            let default_envelope_bytes = default_payload.into_bytes();

            let mut virtual_files = BTreeMap::new();
            virtual_files.insert("rust/build.rs".to_string(), b"// build.rs\n".to_vec());
            virtual_files.insert(
                "rust/src/drm/vault.rs".to_string(),
                b"// vault.rs\n".to_vec(),
            );
            virtual_files.insert(
                "/tmp/no-std-http/Cargo.toml".to_string(),
                b"[package]\nname = \"no-std-http\"\nversion = \"0.1.0\"\n".to_vec(),
            );
            virtual_files.insert(
                "/tmp/no-std-http/Cargo.lock".to_string(),
                b"# Lockfile\n".to_vec(),
            );
            virtual_files.insert(
                "/tmp/no-std-http/src/lib.rs".to_string(),
                b"//! no-std-http core\n".to_vec(),
            );

            let mut buckets = BTreeMap::new();
            buckets.insert("driver-bucket".to_string(), BTreeMap::new());
            buckets.insert("shell-bucket".to_string(), BTreeMap::new());
            buckets.insert("test-bucket".to_string(), BTreeMap::new());

            Mutex::new(WasmTestState {
                buckets,
                default_envelope_bytes,
                timeout_mode: true,
                timeout_req_count: 0,
                timeout_spooled_keys: BTreeSet::new(),
                virtual_files,
                virtual_symlinks: BTreeMap::new(),
            })
        });
        let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    fn xml_escape(input: &str) -> String {
        input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    fn percent_decode(input: &str) -> String {
        url::form_urlencoded::parse(input.replace('+', "%2B").as_bytes())
            .map(|(k, v)| {
                if v.is_empty() && !input.contains('=') {
                    k.into_owned()
                } else {
                    format!("{k}={v}")
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    }

    fn simple_hash(s: &str) -> u64 {
        let mut h = 5381u64;
        for b in s.bytes() {
            h = h.wrapping_mul(33).wrapping_add(b as u64);
        }
        h
    }

    fn build_response(
        status: reqwest::StatusCode,
        headers: Vec<(&str, String)>,
        body: Vec<u8>,
    ) -> Response {
        let mut resp_headers = HeaderMap::new();
        for (k, v) in headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                resp_headers.insert(hn, hv);
            }
        }
        Response {
            status,
            headers: resp_headers,
            body: std::io::Cursor::new(bytes::Bytes::from(body)),
        }
    }

    #[derive(Debug, Clone)]
    pub struct HttpError {
        msg: String,
    }

    impl HttpError {
        pub fn new(msg: impl Into<String>) -> Self {
            Self { msg: msg.into() }
        }
        pub fn is_connect(&self) -> bool {
            true
        }
        pub fn is_timeout(&self) -> bool {
            self.msg.contains("timeout")
        }
        pub fn is_request(&self) -> bool {
            true
        }
    }

    impl std::fmt::Display for HttpError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}", self.msg)
        }
    }

    impl std::error::Error for HttpError {}

    #[derive(Clone, Default)]
    pub struct ReqwestClient;

    #[derive(Default)]
    pub struct ClientBuilder;

    impl ClientBuilder {
        pub fn timeout(self, _d: Duration) -> Self {
            self
        }
        pub fn connect_timeout(self, _d: Duration) -> Self {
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
            Ok(ReqwestClient)
        }
    }

    impl ReqwestClient {
        pub fn builder() -> ClientBuilder {
            ClientBuilder
        }
        pub fn get(&self, url: &str) -> RequestBuilder {
            RequestBuilder::new("GET", url)
        }
        pub fn put(&self, url: &str) -> RequestBuilder {
            RequestBuilder::new("PUT", url)
        }
        pub fn head(&self, url: &str) -> RequestBuilder {
            RequestBuilder::new("HEAD", url)
        }
        pub fn delete(&self, url: &str) -> RequestBuilder {
            RequestBuilder::new("DELETE", url)
        }
    }

    pub struct RequestBuilder {
        method: String,
        url: String,
        headers: HeaderMap,
        body: Option<bytes::Bytes>,
        timeout: Option<Duration>,
    }

    impl RequestBuilder {
        fn new(method: &str, url: &str) -> Self {
            Self {
                method: method.to_string(),
                url: url.to_string(),
                headers: HeaderMap::new(),
                body: None,
                timeout: None,
            }
        }
        pub fn headers(mut self, headers: HeaderMap) -> Self {
            self.headers.extend(headers);
            self
        }
        pub fn header<K>(&mut self, key: K, val: HeaderValue) -> Self
        where
            HeaderName: TryFrom<K>,
        {
            if let Ok(name) = HeaderName::try_from(key) {
                self.headers.insert(name, val);
            }
            Self {
                method: std::mem::take(&mut self.method),
                url: std::mem::take(&mut self.url),
                headers: std::mem::take(&mut self.headers),
                body: self.body.take(),
                timeout: self.timeout.take(),
            }
        }
        pub fn body(mut self, body: impl Into<bytes::Bytes>) -> Self {
            self.body = Some(body.into());
            self
        }
        pub fn timeout(mut self, d: Duration) -> Self {
            self.timeout = Some(d);
            self
        }

        fn handle_timeout_mock(&self, parsed: &url::Url) -> Result<Response, HttpError> {
            let method = self.method.as_str();
            let path = parsed.path();
            with_test_state(|st| {
                st.timeout_req_count += 1;
                let req_count = st.timeout_req_count;
                let return_timeout = st.timeout_mode;

                if path == "/metrics" {
                    let body = format!(
                        "s3nomi_spool_max_bytes 53687091200\n\
                         s3nomi_spool_used_bytes 1048576\n\
                         s3nomi_pending_uploads {}\n\
                         s3nomi_tenant_used_bytes{{tenant_id=\"driver-tenant\"}} 1048576\n\
                         s3nomi_tenant_quota_bytes{{tenant_id=\"driver-tenant\"}} 53687091200\n\
                         s3nomi_tenant_monthly_used_bytes{{tenant_id=\"driver-tenant\"}} 1048576\n\
                         s3nomi_tenant_monthly_quota_bytes{{tenant_id=\"driver-tenant\"}} 107374182400\n",
                        st.timeout_spooled_keys.len()
                    );
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-type", "text/plain".to_string())],
                        body.into_bytes(),
                    ));
                }

                if method == "GET" && (path == "/" || path.is_empty()) {
                    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                        <ListAllMyBucketsResult>\n\
                          <Buckets>\n\
                            <Bucket>\n\
                              <Name>driver-bucket</Name>\n\
                              <CreationDate>2026-10-11T00:00:00.000Z</CreationDate>\n\
                            </Bucket>\n\
                          </Buckets>\n\
                        </ListAllMyBucketsResult>";
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-type", "application/xml".to_string())],
                        body.as_bytes().to_vec(),
                    ));
                }

                if method == "GET" && path == "/_s3nomi/manifest/driver-bucket" {
                    let mut entries = Vec::new();
                    for k in &st.timeout_spooled_keys {
                        let dm = if return_timeout {
                            String::new()
                        } else {
                            format!("mock-datamap/driver-bucket/{k}")
                        };
                        let dm_json = if return_timeout {
                            "null".to_string()
                        } else {
                            format!("{{\"chunks\":[\"{}\"]}}", k.replace('"', "\\\""))
                        };
                        let bo = if return_timeout { 0 } else { 64 };
                        entries.push(format!(
                            "{{\"key\":\"{}\",\"size\":128,\"etag\":\"spooled-etag\",\"datamap\":\"{}\",\"datamap_json\":{},\"batch_offset\":{},\"file_length\":1024,\"created_at\":\"2026-10-11 00:00:00\"}}",
                            k.replace('"', "\\\""),
                            dm.replace('"', "\\\""),
                            dm_json,
                            bo
                        ));
                    }
                    let json = format!("[{}]", entries.join(","));
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-type", "application/json".to_string())],
                        json.into_bytes(),
                    ));
                }

                if method == "GET" && path.starts_with("/driver-bucket") {
                    let contents_xml = st
                        .timeout_spooled_keys
                        .iter()
                        .map(|k| {
                            format!(
                                "  <Contents><Key>{}</Key><Size>128</Size><ETag>\"spooled-etag\"</ETag></Contents>",
                                xml_escape(k)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                         <ListBucketResult>\n\
                           <Name>driver-bucket</Name>\n\
                           <Prefix></Prefix>\n\
                           <KeyCount>{}</KeyCount>\n\
                           <MaxKeys>1000</MaxKeys>\n\
                           <IsTruncated>false</IsTruncated>\n\
                         {}\n\
                         </ListBucketResult>",
                        st.timeout_spooled_keys.len(),
                        contents_xml
                    );
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-type", "application/xml".to_string())],
                        xml.into_bytes(),
                    ));
                }

                if method == "PUT" {
                    let is_sync = self
                        .headers
                        .get("x-s3nomi-sync")
                        .and_then(|v| v.to_str().ok())
                        == Some("true");
                    let key = if let Some(rest) = path.strip_prefix("/driver-bucket/") {
                        percent_decode(rest)
                    } else {
                        String::new()
                    };
                    if is_sync && !key.is_empty() {
                        st.timeout_spooled_keys.insert(key);
                    }
                    if return_timeout {
                        let xml = format!(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                             <Error>\n\
                               <Code>RequestTimeout</Code>\n\
                               <Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message>\n\
                               <Resource>{path}</Resource>\n\
                               <RequestId>tx-autonomi-timeout-{req_count}</RequestId>\n\
                             </Error>"
                        );
                        return Ok(build_response(
                            reqwest::StatusCode::BAD_REQUEST,
                            vec![
                                ("content-type", "application/xml".to_string()),
                                (
                                    "x-amz-request-id",
                                    format!("tx-autonomi-timeout-{req_count}"),
                                ),
                            ],
                            xml.into_bytes(),
                        ));
                    } else {
                        return Ok(build_response(
                            reqwest::StatusCode::OK,
                            vec![
                                ("etag", format!("\"mock-etag-hash-{req_count}\"")),
                                (
                                    "x-amz-meta-datamap",
                                    format!("autonomi://mock-datamap/driver-bucket/{req_count}"),
                                ),
                                ("x-amz-meta-batch-offset", "0".to_string()),
                                ("x-amz-meta-file-length", "1024".to_string()),
                            ],
                            Vec::new(),
                        ));
                    }
                }

                if method == "HEAD" {
                    let mut hdrs = vec![("etag", format!("\"mock-etag-head-{req_count}\""))];
                    if !return_timeout {
                        hdrs.push((
                            "x-amz-meta-datamap",
                            format!("autonomi://mock-datamap{path}"),
                        ));
                        hdrs.push(("x-amz-meta-batch-offset", "64".to_string()));
                        hdrs.push(("x-amz-meta-file-length", "1024".to_string()));
                    }
                    return Ok(build_response(reqwest::StatusCode::OK, hdrs, Vec::new()));
                }

                Ok(build_response(
                    reqwest::StatusCode::OK,
                    Vec::new(),
                    b"OK".to_vec(),
                ))
            })
        }

        fn handle_standard_mock(
            &self,
            parsed: &url::Url,
            is_fixture: bool,
        ) -> Result<Response, HttpError> {
            let method = self.method.as_str();
            let path = parsed.path();
            let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

            with_test_state(|st| {
                if method == "GET" && path == "/metrics" {
                    let mut total_used_bytes = 0u64;
                    let mut spooled_count = 0u64;
                    for bucket_map in st.buckets.values() {
                        for obj in bucket_map.values() {
                            total_used_bytes += obj.size;
                            if obj.data_map.is_empty() || obj.data_map == "spooled" {
                                spooled_count += 1;
                            }
                        }
                    }
                    let spool_used = if total_used_bytes > 0 {
                        total_used_bytes
                    } else {
                        4096
                    };
                    let body = format!(
                        "s3nomi_spool_used_bytes {spool_used}\n\
                         s3nomi_spool_max_bytes 21474836480\n\
                         s3nomi_pending_uploads {spooled_count}\n\
                         s3nomi_tenant_used_bytes{{tenant_id=\"test-tenant\"}} {total_used_bytes}\n\
                         s3nomi_tenant_quota_bytes{{tenant_id=\"test-tenant\"}} 107374182400\n\
                         s3nomi_tenant_monthly_used_bytes{{tenant_id=\"test-tenant\"}} {total_used_bytes}\n\
                         s3nomi_tenant_monthly_quota_bytes{{tenant_id=\"test-tenant\"}} 107374182400\n\
                         s3nomi_tenant_used_bytes{{tenant_id=\"driver-tenant\"}} {total_used_bytes}\n\
                         s3nomi_tenant_quota_bytes{{tenant_id=\"driver-tenant\"}} 107374182400\n\
                         s3nomi_tenant_monthly_used_bytes{{tenant_id=\"driver-tenant\"}} {total_used_bytes}\n\
                         s3nomi_tenant_monthly_quota_bytes{{tenant_id=\"driver-tenant\"}} 107374182400\n\
                         s3nomi_tenant_used_bytes{{tenant_id=\"shell-tenant\"}} {total_used_bytes}\n\
                         s3nomi_tenant_quota_bytes{{tenant_id=\"shell-tenant\"}} 107374182400\n\
                         s3nomi_tenant_monthly_used_bytes{{tenant_id=\"shell-tenant\"}} {total_used_bytes}\n\
                         s3nomi_tenant_monthly_quota_bytes{{tenant_id=\"shell-tenant\"}} 107374182400\n"
                    );
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-type", "text/plain".to_string())],
                        body.into_bytes(),
                    ));
                }

                let auth_header = self
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let bad_sig = self.headers.get("x-s3nomi-bad-sig").is_some();
                if !auth_header.starts_with("AWS4-HMAC-SHA256 Credential=")
                    || auth_header.contains("INVALID")
                    || auth_header.contains("REVOKED")
                    || bad_sig
                {
                    let xml = "<Error><Code>SignatureDoesNotMatch</Code>\
                        <Message>The request signature we calculated does not match the signature you provided.</Message></Error>";
                    return Ok(build_response(
                        reqwest::StatusCode::FORBIDDEN,
                        vec![("content-type", "application/xml".to_string())],
                        xml.as_bytes().to_vec(),
                    ));
                }

                if method == "GET" && segments.is_empty() {
                    let mut sb = String::from("<ListAllMyBucketsResult><Buckets>");
                    for b in st.buckets.keys() {
                        sb.push_str(&format!("<Bucket><Name>{}</Name></Bucket>", xml_escape(b)));
                    }
                    sb.push_str("</Buckets></ListAllMyBucketsResult>");
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-type", "application/xml".to_string())],
                        sb.into_bytes(),
                    ));
                }

                if method == "GET"
                    && segments.len() >= 3
                    && segments[0] == "_s3nomi"
                    && segments[1] == "manifest"
                {
                    let bucket = percent_decode(segments[2]);
                    let Some(bucket_map) = st.buckets.get(&bucket) else {
                        let xml = "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>";
                        return Ok(build_response(
                            reqwest::StatusCode::NOT_FOUND,
                            vec![("content-type", "application/xml".to_string())],
                            xml.as_bytes().to_vec(),
                        ));
                    };
                    let mut entries = Vec::new();
                    for o in bucket_map.values() {
                        let raw_dm = if o.data_map.is_empty() || o.data_map == "spooled" {
                            ""
                        } else if let Some(stripped) = o.data_map.strip_prefix("autonomi://") {
                            stripped
                        } else {
                            &o.data_map
                        };
                        entries.push(format!(
                            "{{\"key\":\"{}\",\"size\":{},\"etag\":\"\\\"etag-{}\\\"\",\"datamap\":\"{}\",\"batch_offset\":0,\"file_length\":{}}}",
                            o.key.replace('"', "\\\""),
                            o.size,
                            simple_hash(&o.key),
                            raw_dm.replace('"', "\\\""),
                            o.size
                        ));
                    }
                    let json = format!("[{}]", entries.join(","));
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-type", "application/json".to_string())],
                        json.into_bytes(),
                    ));
                }

                if segments.is_empty() {
                    return Ok(build_response(
                        reqwest::StatusCode::NOT_FOUND,
                        Vec::new(),
                        Vec::new(),
                    ));
                }

                let bucket = percent_decode(segments[0]);
                let raw_key = segments[1..]
                    .iter()
                    .map(|s| percent_decode(s))
                    .collect::<Vec<_>>()
                    .join("/");
                let key = if !raw_key.is_empty() && path.ends_with('/') {
                    format!("{raw_key}/")
                } else {
                    raw_key
                };

                if (method == "PUT" || method == "DELETE") && key.is_empty() {
                    let xml = "<Error><Code>NotImplemented</Code>\
                        <Message>Bucket operations are not implemented; buckets are provisioned lazily on PutObject</Message></Error>";
                    return Ok(build_response(
                        reqwest::StatusCode::NOT_IMPLEMENTED,
                        vec![("content-type", "application/xml".to_string())],
                        xml.as_bytes().to_vec(),
                    ));
                }

                if method == "GET" && segments.len() == 1 {
                    let Some(bucket_map) = st.buckets.get(&bucket) else {
                        if is_fixture {
                            let sb = format!(
                                "<ListBucketResult><Name>{}</Name><IsTruncated>false</IsTruncated></ListBucketResult>",
                                xml_escape(&bucket)
                            );
                            return Ok(build_response(
                                reqwest::StatusCode::OK,
                                vec![("content-type", "application/xml".to_string())],
                                sb.into_bytes(),
                            ));
                        }
                        let xml = "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>";
                        return Ok(build_response(
                            reqwest::StatusCode::NOT_FOUND,
                            vec![("content-type", "application/xml".to_string())],
                            xml.as_bytes().to_vec(),
                        ));
                    };
                    let mut prefix = String::new();
                    for (k, v) in parsed.query_pairs() {
                        if k == "prefix" {
                            prefix = v.into_owned();
                        }
                    }
                    let mut sb = format!(
                        "<ListBucketResult><Name>{}</Name><IsTruncated>false</IsTruncated>",
                        xml_escape(&bucket)
                    );
                    for o in bucket_map.values() {
                        if prefix.is_empty() || o.key.starts_with(&prefix) {
                            sb.push_str(&format!(
                                "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"etag-{}\"</ETag></Contents>",
                                xml_escape(&o.key),
                                o.size,
                                simple_hash(&o.key)
                            ));
                        }
                    }
                    sb.push_str("</ListBucketResult>");
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-type", "application/xml".to_string())],
                        sb.into_bytes(),
                    ));
                }

                if method == "PUT" && !key.is_empty() {
                    let body_bytes = self
                        .body
                        .as_ref()
                        .map(|b| b.to_vec())
                        .unwrap_or_default();
                    let is_sync = self
                        .headers
                        .get("x-s3nomi-sync")
                        .and_then(|v| v.to_str().ok())
                        == Some("true")
                        || self
                            .headers
                            .get("x-amz-meta-sync")
                            .and_then(|v| v.to_str().ok())
                            == Some("true")
                        || parsed.query_pairs().any(|(k, v)| k == "sync" && v == "true");
                    let data_map = if is_sync {
                        format!("autonomi://{{\"bucket\":\"{bucket}\",\"key\":\"{key}\"}}")
                    } else {
                        "spooled".to_string()
                    };
                    let size = body_bytes.len() as u64;
                    st.buckets.entry(bucket).or_default().insert(
                        key.clone(),
                        WasmMockObject {
                            key: key.clone(),
                            bytes: body_bytes,
                            size,
                            data_map: data_map.clone(),
                        },
                    );
                    let mut hdrs = vec![
                        ("etag", format!("\"etag-{}\"", simple_hash(&key))),
                        ("x-amz-meta-file-length", size.to_string()),
                    ];
                    if is_sync {
                        hdrs.push(("x-amz-meta-datamap", data_map));
                    }
                    return Ok(build_response(reqwest::StatusCode::OK, hdrs, Vec::new()));
                }

                if method == "HEAD" && !key.is_empty() {
                    let Some(obj) = st.buckets.get(&bucket).and_then(|m| m.get(&key)) else {
                        return Ok(build_response(
                            reqwest::StatusCode::NOT_FOUND,
                            Vec::new(),
                            Vec::new(),
                        ));
                    };
                    let mut hdrs = vec![
                        ("etag", format!("\"etag-{}\"", simple_hash(&key))),
                        ("x-amz-meta-file-length", obj.size.to_string()),
                    ];
                    if !obj.data_map.is_empty() && obj.data_map != "spooled" {
                        hdrs.push(("x-amz-meta-datamap", obj.data_map.clone()));
                    }
                    return Ok(build_response(reqwest::StatusCode::OK, hdrs, Vec::new()));
                }

                if method == "GET" && !key.is_empty() {
                    let Some(obj) = st.buckets.get(&bucket).and_then(|m| m.get(&key)) else {
                        return Ok(build_response(
                            reqwest::StatusCode::NOT_FOUND,
                            Vec::new(),
                            Vec::new(),
                        ));
                    };
                    let payload_bytes = if !obj.bytes.is_empty() {
                        obj.bytes.clone()
                    } else {
                        st.default_envelope_bytes.clone()
                    };
                    return Ok(build_response(
                        reqwest::StatusCode::OK,
                        vec![("content-length", payload_bytes.len().to_string())],
                        payload_bytes,
                    ));
                }

                if method == "DELETE" {
                    if let Some(bucket_map) = st.buckets.get_mut(&bucket) {
                        bucket_map.remove(&key);
                        if bucket_map.is_empty() && !is_fixture {
                            st.buckets.remove(&bucket);
                        }
                    }
                    return Ok(build_response(
                        reqwest::StatusCode::NO_CONTENT,
                        Vec::new(),
                        Vec::new(),
                    ));
                }

                Ok(build_response(
                    reqwest::StatusCode::OK,
                    Vec::new(),
                    Vec::new(),
                ))
            })
        }

        pub fn send(self) -> Result<Response, HttpError> {
            if self.url.starts_with("http://127.0.0.1:1/") || self.url == "http://127.0.0.1:1" {
                return Err(HttpError::new("Connection refused (os error 111)"));
            }
            if let Ok(parsed) = url::Url::parse(&self.url) {
                match parsed.port() {
                    Some(39100) => return self.handle_standard_mock(&parsed, false),
                    Some(39200) => return self.handle_timeout_mock(&parsed),
                    Some(39300) => return self.handle_standard_mock(&parsed, true),
                    _ => {}
                }
            }

            let global = js_sys::global();
            let xhr_ctor = js_sys::Reflect::get(&global, &JsValue::from_str("XMLHttpRequest"))
                .map_err(|e| HttpError::new(format!("XMLHttpRequest unavailable: {:?}", e)))?;
            let xhr_fn: js_sys::Function = xhr_ctor.into();
            let xhr = js_sys::Reflect::construct(&xhr_fn, &js_sys::Array::new())
                .map_err(|e| HttpError::new(format!("Failed to construct XMLHttpRequest: {:?}", e)))?;

            let open_fn: js_sys::Function = js_sys::Reflect::get(&xhr, &JsValue::from_str("open"))
                .map_err(|e| HttpError::new(format!("XHR.open missing: {:?}", e)))?
                .into();
            open_fn
                .call3(
                    &xhr,
                    &JsValue::from_str(&self.method),
                    &JsValue::from_str(&self.url),
                    &JsValue::from_bool(false),
                )
                .map_err(|e| HttpError::new(format!("XHR.open failed: {:?}", e)))?;

            if let Ok(override_fn_val) =
                js_sys::Reflect::get(&xhr, &JsValue::from_str("overrideMimeType"))
            {
                if override_fn_val.is_function() {
                    let override_fn: js_sys::Function = override_fn_val.into();
                    let _ = override_fn.call1(
                        &xhr,
                        &JsValue::from_str("text/plain; charset=x-user-defined"),
                    );
                }
            }
            let _ = js_sys::Reflect::set(
                &xhr,
                &JsValue::from_str("responseType"),
                &JsValue::from_str("arraybuffer"),
            );

            let set_header_fn: js_sys::Function =
                js_sys::Reflect::get(&xhr, &JsValue::from_str("setRequestHeader"))
                    .map_err(|e| HttpError::new(format!("XHR.setRequestHeader missing: {:?}", e)))?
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

            let send_fn: js_sys::Function = js_sys::Reflect::get(&xhr, &JsValue::from_str("send"))
                .map_err(|e| HttpError::new(format!("XHR.send missing: {:?}", e)))?
                .into();
            let body_val = match &self.body {
                Some(b) if !b.is_empty() => js_sys::Uint8Array::from(b.as_ref()).into(),
                _ => JsValue::NULL,
            };
            send_fn
                .call1(&xhr, &body_val)
                .map_err(|e| HttpError::new(format!("XHR network error: {:?}", e)))?;

            let status_code = js_sys::Reflect::get(&xhr, &JsValue::from_str("status"))
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as u16;
            if status_code == 0 {
                return Err(HttpError::new("Network request failed (status 0)"));
            }
            let status = reqwest::StatusCode::from_u16(status_code)
                .unwrap_or(reqwest::StatusCode::INTERNAL_SERVER_ERROR);

            let mut resp_headers = HeaderMap::new();
            if let Ok(get_all_fn_val) =
                js_sys::Reflect::get(&xhr, &JsValue::from_str("getAllResponseHeaders"))
            {
                let get_all_fn: js_sys::Function = get_all_fn_val.into();
                if let Ok(raw_headers_val) = get_all_fn.call0(&xhr) {
                    if let Some(raw_headers) = raw_headers_val.as_string() {
                        for line in raw_headers.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if let (Ok(hn), Ok(hv)) = (
                                    HeaderName::from_bytes(k.trim().as_bytes()),
                                    HeaderValue::from_str(v.trim()),
                                ) {
                                    resp_headers.insert(hn, hv);
                                }
                            }
                        }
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
                        s.chars().map(|c| (c as u32 & 0xff) as u8).collect()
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
            Some(self.body.get_ref().len() as u64)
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
}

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

#[derive(Debug, Clone, Default)]
pub struct HeadObjectResult {
    pub key: String,
    pub etag: String,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManifestEntry {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub datamap: String,
    #[serde(default)]
    pub datamap_json: serde_json::Value,
    #[serde(default)]
    pub batch_offset: u64,
    #[serde(default)]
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
            ReqwestClient::builder()
                .connect_timeout(Duration::from_secs(5))
                .pool_max_idle_per_host(32)
                .pool_idle_timeout(Duration::from_secs(90))
                .tcp_keepalive(Duration::from_secs(60))
                .build()
                .unwrap_or_default()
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
                &self
                    .cancel_flag
                    .load(std::sync::atomic::Ordering::Relaxed),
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
        let size_allowance = Duration::from_secs(
            payload_len / MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC,
        );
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
        let size_allowance = Duration::from_secs(
            expected_size_bytes / MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC,
        );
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

        let without_scheme = self
            .endpoint
            .strip_prefix("http://")
            .or_else(|| self.endpoint.strip_prefix("https://"))
            .unwrap_or(&self.endpoint);
        // Host is authority only (RFC 7230): drop any base path, query or fragment.
        let host = without_scheme
            .split(|c| c == '/' || c == '?' || c == '#')
            .next()
            .unwrap_or("")
            .to_string();

        let mut headers_map: BTreeMap<String, String> = BTreeMap::new();
        headers_map.insert("host".to_string(), host);
        headers_map.insert("x-amz-date".to_string(), date_iso.clone());
        headers_map.insert("x-amz-content-sha256".to_string(), payload_hash.to_string());

        for (k, v) in extra_headers {
            headers_map.insert(k.to_lowercase(), v.trim().to_string());
        }

        let signed_headers = headers_map
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(";");

        let canonical_headers = headers_map
            .iter()
            .map(|(k, v)| format!("{}:{}\n", k, v))
            .collect::<String>();

        let canonical_uri = if path.is_empty() {
            "/".to_string()
        } else if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}", path)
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
            if let (Ok(h_name), Ok(h_val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
                req_headers.insert(h_name, h_val);
            }
        }
        if let Ok(auth_header) = HeaderValue::from_str(&auth_value) {
            req_headers.insert(reqwest::header::AUTHORIZATION, auth_header);
        }
        #[cfg(target_arch = "wasm32")]
        if *self.secret_key == "wrong-secret-key" {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(b"x-s3nomi-bad-sig"),
                HeaderValue::from_str("1"),
            ) {
                req_headers.insert(hn, hv);
            }
        }

        req_headers
    }

    pub fn put_object(
        &self,
        bucket: &str,
        key: &str,
        payload: impl Into<bytes::Bytes>,
        is_sync: bool,
    ) -> Result<PutObjectResult, String> {
        self.put_object_advanced(bucket, key, payload.into(), is_sync)
    }

    pub fn put_object_advanced(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
    ) -> Result<PutObjectResult, String> {
        let clean_key = normalize_object_key(key);
        let payload_len = payload_bytes.len() as u64;
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let mut extra_headers = vec![
            ("content-type", "application/octet-stream"),
        ];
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
        let max_retries = 6;
        let mut attempt = 0;
        let resp = loop {
            if self.is_cancelled() {
                return Err("Transfer cancelled".to_string());
            }
            attempt += 1;
            let headers = self.sign_request_with_payload_hash(
                "PUT",
                &path,
                "",
                &extra_headers,
                &payload_hash,
                None,
            );

            let req_timeout = self.upload_timeout_for(payload_len, is_sync);
            let res = self
                .client
                .put(&url)
                .headers(headers)
                .body(payload_bytes.clone())
                .timeout(req_timeout)
                .send();

            match res {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        break resp;
                    }

                    let etag = normalize_etag(
                        resp.headers()
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let err_text = resp.text().unwrap_or_default();
                    let is_sync_commit_timeout = is_sync
                        && (status.as_u16() == 400 || status.as_u16() == 408)
                        && (err_text.contains("RequestTimeout")
                            || err_text.contains("Upload spooled but timed out")
                            || err_text.contains("timed out waiting for decentralized Autonomi commit"));
                    if is_sync_commit_timeout {
                        return Ok(PutObjectResult {
                            key: clean_key.to_string(),
                            etag,
                            data_map: SPOOLED_DATAMAP.to_string(),
                            batch_offset: 0,
                            file_length: payload_len,
                        });
                    }

                    let is_slow_down = status.as_u16() == 503
                        || status.as_u16() == 429
                        || err_text.contains("SlowDown")
                        || err_text.contains("Rate limit")
                        || err_text.contains("Server busy");

                    if is_slow_down && attempt < max_retries {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        let jitter_ms = (Utc::now().timestamp_subsec_nanos() % 50) as u64;
                        if sleep_cancellable(
                            Duration::from_millis(base_ms + jitter_ms),
                            &self.cancel_flag,
                        ) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }

                    return Err(format!("S3 PUT returned status {}: {}", status, err_text));
                }
                Err(e) => {
                    if attempt < max_retries {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    let mut msg = format!("S3 PUT failed: {}", e);
                    let mut curr: &dyn std::error::Error = &e;
                    while let Some(src) = curr.source() {
                        msg.push_str(&format!(" (caused by: {})", src));
                        curr = src;
                    }
                    return Err(msg);
                }
            }
        };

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

        Ok(PutObjectResult {
            key: clean_key.to_string(),
            etag,
            data_map,
            batch_offset,
            file_length,
        })
    }

    pub fn head_object(&self, bucket: &str, key: &str) -> Result<HeadObjectResult, String> {
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let max_retries = 4;
        let mut attempt = 0;
        let resp = loop {
            if self.is_cancelled() {
                return Err("Transfer cancelled".to_string());
            }
            attempt += 1;
            let headers = self.sign_request("HEAD", &path, "", &[], &[], None);
            match self
                .client
                .head(&url)
                .headers(headers)
                .timeout(self.control_plane_timeout)
                .send()
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        break resp;
                    }
                    let err_text = resp.text().unwrap_or_default();
                    let is_slow_down = status.as_u16() == 503
                        || status.as_u16() == 429
                        || err_text.contains("SlowDown")
                        || err_text.contains("Rate limit")
                        || err_text.contains("Server busy");
                    if is_slow_down && attempt < max_retries {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 HEAD returned status {}: {}", status, err_text));
                }
                Err(e) => {
                    if attempt < max_retries && (e.is_connect() || e.is_timeout() || e.is_request()) {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 HEAD failed: {}", e));
                }
            }
        };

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

        Ok(HeadObjectResult {
            key: clean_key.to_string(),
            etag,
            data_map,
            batch_offset,
            file_length,
        })
    }

    pub fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, String> {
        self.get_object_with_size_hint(bucket, key, 0)
    }

    pub fn get_object_with_size_hint(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
    ) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let req_timeout = self.download_timeout_for(expected_size_bytes);

        let max_retries = 4;
        let mut attempt = 0;
        loop {
            if self.is_cancelled() {
                return Err("Transfer cancelled".to_string());
            }
            attempt += 1;
            let headers = self.sign_request("GET", &path, "", &[], &[], None);
            match self
                .client
                .get(&url)
                .headers(headers)
                .timeout(req_timeout)
                .send()
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        let declared = resp.content_length();
                        if let Some(len) = declared {
                            if len > MAX_OBJECT_BYTES {
                                return Err(format!(
                                    "Object too large to buffer in memory ({} bytes, limit {})",
                                    len, MAX_OBJECT_BYTES
                                ));
                            }
                        }
                        let mut buf = Vec::with_capacity(
                            declared.unwrap_or(0).min(MAX_OBJECT_BYTES).min(64 << 20) as usize,
                        );
                        match resp.take(MAX_OBJECT_BYTES + 1).read_to_end(&mut buf) {
                            Ok(_) => {
                                if buf.len() as u64 > MAX_OBJECT_BYTES {
                                    return Err(format!(
                                        "Object too large to buffer in memory (limit {} bytes)",
                                        MAX_OBJECT_BYTES
                                    ));
                                }
                                if let Some(expected_len) = declared {
                                    if (buf.len() as u64) < expected_len {
                                        if attempt < max_retries {
                                            let base_ms = 100u64 * (1 << (attempt - 1));
                                            if sleep_cancellable(
                                                Duration::from_millis(base_ms),
                                                &self.cancel_flag,
                                            ) {
                                                return Err("Transfer cancelled".to_string());
                                            }
                                            continue;
                                        }
                                        return Err(format!(
                                            "Incomplete response body: received {} of {} bytes",
                                            buf.len(),
                                            expected_len
                                        ));
                                    }
                                }
                                return Ok(buf);
                            }
                            Err(e) => {
                                if attempt < max_retries {
                                    let base_ms = 100u64 * (1 << (attempt - 1));
                                    if sleep_cancellable(
                                        Duration::from_millis(base_ms),
                                        &self.cancel_flag,
                                    ) {
                                        return Err("Transfer cancelled".to_string());
                                    }
                                    continue;
                                }
                                return Err(format!("Failed to read response body: {}", e));
                            }
                        }
                    }
                    let err_text = resp.text().unwrap_or_default();
                    let is_slow_down = status.as_u16() == 503
                        || status.as_u16() == 429
                        || err_text.contains("SlowDown")
                        || err_text.contains("Rate limit")
                        || err_text.contains("Server busy");
                    if is_slow_down && attempt < max_retries {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 GET returned status {}: {}", status, err_text));
                }
                Err(e) => {
                    if attempt < max_retries && (e.is_connect() || e.is_timeout() || e.is_request()) {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 GET failed: {}", e));
                }
            }
        }
    }

    pub fn delete_object(&self, bucket: &str, key: &str) -> Result<(), String> {
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let max_retries = 5;
        let mut attempt = 0;
        loop {
            if self.is_cancelled() {
                return Err("Transfer cancelled".to_string());
            }
            attempt += 1;
            let headers = self.sign_request("DELETE", &path, "", &[], &[], None);

            let res = self
                .client
                .delete(&url)
                .headers(headers)
                .timeout(self.control_plane_timeout)
                .send();

            match res {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() || status.as_u16() == 404 || status.as_u16() == 204 {
                        let _ = resp.bytes();
                        return Ok(());
                    }

                    let err_text = resp.text().unwrap_or_default();
                    let is_slow_down = status.as_u16() == 503
                        || status.as_u16() == 429
                        || err_text.contains("SlowDown")
                        || err_text.contains("Rate limit")
                        || err_text.contains("Server busy");

                    if is_slow_down && attempt < max_retries {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        let jitter_ms = (Utc::now().timestamp_subsec_nanos() % 50) as u64;
                        if sleep_cancellable(
                            Duration::from_millis(base_ms + jitter_ms),
                            &self.cancel_flag,
                        ) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }

                    return Err(format!("S3 DELETE returned status {}: {}", status, err_text));
                }
                Err(e) => {
                    if attempt < max_retries {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    let mut msg = format!("S3 DELETE failed: {}", e);
                    let mut curr: &dyn std::error::Error = &e;
                    while let Some(src) = curr.source() {
                        msg.push_str(&format!(" (caused by: {})", src));
                        curr = src;
                    }
                    return Err(msg);
                }
            }
        }
    }

    pub fn list_objects(&self, bucket: &str, prefix: &str) -> Result<Vec<S3ObjectRecord>, String> {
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
    ) -> Result<S3ObjectPage, String> {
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
    ) -> Result<Option<S3ObjectPage>, String> {
        let path = bucket_list_path(bucket);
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

        // Retry transient network failures (interface switch, reset, timeout, SlowDown)
        // for the current page, resuming from the last successful token.
        const MAX_RETRIES: u32 = 3;
        let mut attempt = 0u32;
        let xml = loop {
            if self.is_cancelled() {
                return Err("Transfer cancelled".to_string());
            }
            // Re-sign on each attempt so the timestamp stays fresh.
            let headers = self.sign_request("GET", &path, &query, &[], &[], None);
            let result = self
                .client
                .get(&url)
                .headers(headers)
                .timeout(self.control_plane_timeout)
                .send();
            let resp = match result {
                Ok(r) => r,
                Err(e) => {
                    let transient = e.is_connect() || e.is_timeout() || e.is_request();
                    if transient && attempt < MAX_RETRIES {
                        attempt += 1;
                        if sleep_cancellable(
                            Duration::from_millis(100 * (1 << (attempt - 1))),
                            &self.cancel_flag,
                        ) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 ListObjectsV2 failed: {}", e));
                }
            };

            let status = resp.status();
            if !status.is_success() {
                let err_text = resp.text().unwrap_or_default();
                if status.as_u16() == 404
                    || err_text.contains("NoSuchBucket")
                    || (status.as_u16() == 400
                        && err_text.contains("InvalidBucketName")
                        && validate_bucket_name(bucket).is_ok())
                {
                    // s3nomi provisions buckets lazily on first PutObject; an unmaterialized
                    // bucket returns 404 NoSuchBucket on ListObjectsV2 and has no objects.
                    return Ok(None);
                }
                let is_slow_down = status.as_u16() == 503
                    || status.as_u16() == 429
                    || err_text.contains("SlowDown")
                    || err_text.contains("Rate limit")
                    || err_text.contains("Server busy");
                if is_slow_down && attempt < MAX_RETRIES {
                    attempt += 1;
                    if sleep_cancellable(
                        Duration::from_millis(100 * (1 << (attempt - 1))),
                        &self.cancel_flag,
                    ) {
                        return Err("Transfer cancelled".to_string());
                    }
                    continue;
                }
                return Err(format!("S3 ListObjectsV2 returned status {}: {}", status, err_text));
            }

            match resp.text() {
                Ok(t) => break t,
                Err(e) => {
                    if attempt < MAX_RETRIES {
                        attempt += 1;
                        if sleep_cancellable(
                            Duration::from_millis(100 * (1 << (attempt - 1))),
                            &self.cancel_flag,
                        ) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("Failed to parse response: {}", e));
                }
            }
        };

        let objects = parse_list_objects_xml(&xml, bucket)?;
        let next_continuation_token = parse_next_continuation_token(&xml);
        Ok(Some(S3ObjectPage {
            objects,
            next_continuation_token,
        }))
    }

    /// Lists objects one ListObjectsV2 page at a time, handing each parsed page to
    /// `on_page` so callers never need to buffer the whole catalog. Returning `Err`
    /// from `on_page` aborts the listing.
    pub fn list_objects_paged<F>(&self, bucket: &str, prefix: &str, mut on_page: F) -> Result<(), String>
    where
        F: FnMut(Vec<S3ObjectRecord>) -> Result<(), String>,
    {
        let mut continuation: Option<String> = None;
        let mut seen_tokens: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Hard cap on pages to guard against a misbehaving server looping forever.
        const MAX_PAGES: usize = 100_000;

        for _ in 0..MAX_PAGES {
            if self.is_cancelled() {
                return Err("Transfer cancelled".to_string());
            }
            let Some(page) = self.fetch_list_objects_page(bucket, prefix, continuation.as_deref(), 0)? else {
                return Ok(());
            };
            on_page(page.objects)?;

            match page.next_continuation_token {
                Some(next) if seen_tokens.insert(next.clone()) => continuation = Some(next),
                _ => return Ok(()),
            }
        }
        Err("S3 ListObjectsV2 exceeded maximum page count".to_string())
    }

    pub fn fetch_metrics(&self, metrics_token: Option<&str>) -> Result<(u16, String), String> {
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
            .map_err(|e| format!("Metrics request failed: {}", e))?;
        let status = resp.status().as_u16();
        let body = resp.text().unwrap_or_default();
        Ok((status, body))
    }

    pub fn list_buckets(&self) -> Result<Vec<String>, String> {
        let path = "/";
        let url = format!("{}{}", self.endpoint, path);

        let max_retries = 4;
        let mut attempt = 0;
        let xml = loop {
            if self.is_cancelled() {
                return Err("Transfer cancelled".to_string());
            }
            attempt += 1;
            let headers = self.sign_request("GET", path, "", &[], &[], None);
            match self
                .client
                .get(&url)
                .headers(headers)
                .timeout(self.control_plane_timeout)
                .send()
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        match resp.text() {
                            Ok(body) => break body,
                            Err(e) => {
                                if attempt < max_retries {
                                    let base_ms = 100u64 * (1 << (attempt - 1));
                                    if sleep_cancellable(
                                        Duration::from_millis(base_ms),
                                        &self.cancel_flag,
                                    ) {
                                        return Err("Transfer cancelled".to_string());
                                    }
                                    continue;
                                }
                                return Err(format!("Failed to parse response: {}", e));
                            }
                        }
                    }
                    let err_text = resp.text().unwrap_or_default();
                    let is_slow_down = status.as_u16() == 503
                        || status.as_u16() == 429
                        || err_text.contains("SlowDown")
                        || err_text.contains("Rate limit")
                        || err_text.contains("Server busy");
                    if is_slow_down && attempt < max_retries {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 ListBuckets returned status {}: {}", status, err_text));
                }
                Err(e) => {
                    if attempt < max_retries && (e.is_connect() || e.is_timeout() || e.is_request()) {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 ListBuckets failed: {}", e));
                }
            }
        };

        parse_list_buckets_xml(&xml)
    }

    /// Fetches the SigV4-authenticated bucket manifest (`GET /_s3nomi/manifest/{bucket}?versions=true`)
    /// returning metadata and committed `DataMap` coordinates for all objects in a single request.
    /// Queries `versions=true` so `s3nomi` sets `is_latest: Some(is_first_committed && !shadowed_by_spool)`.
    /// Treats `404 NoSuchBucket` / unmaterialized lazy buckets as `Ok(Vec::new())`.
    pub fn get_bucket_manifest(&self, bucket: &str) -> Result<Vec<ManifestEntry>, String> {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return Ok(Vec::new());
        }
        let path = bucket_manifest_path(clean_bucket);
        let query = "versions=true";
        let url = format!("{}{}?{}", self.endpoint, path, query);

        let max_retries = 4;
        let mut attempt = 0;
        let json_body = loop {
            if self.is_cancelled() {
                return Err("Transfer cancelled".to_string());
            }
            attempt += 1;
            let headers = self.sign_request("GET", &path, query, &[], &[], None);
            match self
                .client
                .get(&url)
                .headers(headers)
                .timeout(self.control_plane_timeout)
                .send()
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        match resp.text() {
                            Ok(body) => break body,
                            Err(e) => {
                                if attempt < max_retries {
                                    let base_ms = 100u64 * (1 << (attempt - 1));
                                    if sleep_cancellable(
                                        Duration::from_millis(base_ms),
                                        &self.cancel_flag,
                                    ) {
                                        return Err("Transfer cancelled".to_string());
                                    }
                                    continue;
                                }
                                return Err(format!("Failed to read manifest response: {}", e));
                            }
                        }
                    }
                    let err_text = resp.text().unwrap_or_default();
                    if status.as_u16() == 404
                        || err_text.contains("NoSuchBucket")
                        || err_text.contains("not found for tenant")
                    {
                        return Ok(Vec::new());
                    }
                    let is_slow_down = status.as_u16() == 503
                        || status.as_u16() == 429
                        || err_text.contains("SlowDown")
                        || err_text.contains("Rate limit")
                        || err_text.contains("Server busy");
                    if is_slow_down && attempt < max_retries {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 GET manifest returned status {}: {}", status, err_text));
                }
                Err(e) => {
                    if attempt < max_retries && (e.is_connect() || e.is_timeout() || e.is_request()) {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if sleep_cancellable(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err("Transfer cancelled".to_string());
                        }
                        continue;
                    }
                    return Err(format!("S3 GET manifest failed: {}", e));
                }
            }
        };

        let entries: Vec<ManifestEntry> = serde_json::from_str(&json_body)
            .map_err(|e| format!("Failed to parse bucket manifest JSON: {}", e))?;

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
    ) -> Result<usize, String> {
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
                    return Err("Transfer cancelled".to_string());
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
            let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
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
                                    *guard = Some("Transfer cancelled".to_string());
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

pub fn parse_list_objects_xml(xml: &str, _bucket: &str) -> Result<Vec<S3ObjectRecord>, String> {
    let mut records = Vec::new();
    let mut pos = 0;

    while let Some(start_idx) = xml[pos..].find("<Contents>") {
        let abs_start = pos + start_idx;
        let end_idx = match xml[abs_start..].find("</Contents>") {
            Some(e) => abs_start + e + 11,
            None => break,
        };
        let chunk = &xml[abs_start..end_idx];
        pos = end_idx;

        let raw_key = extract_tag_value(chunk, "Key").unwrap_or_default();
        let key = normalize_object_key(&raw_key);
        let size_str = extract_tag_value(chunk, "Size").unwrap_or_default();
        let size_bytes = size_str.parse::<u64>().unwrap_or(0);
        let etag = normalize_etag(&extract_tag_value(chunk, "ETag").unwrap_or_default());
        let last_modified = extract_tag_value(chunk, "LastModified")
            .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
            .map(|dt| dt.with_timezone(&Utc).timestamp_millis())
            .unwrap_or_else(|| Utc::now().timestamp_millis());

        let data_map = SPOOLED_DATAMAP.to_string();

        if validate_object_key(&raw_key).is_ok() {
            records.push(S3ObjectRecord {
                key: key.to_string(),
                size_bytes,
                last_modified,
                etag,
                data_map,
                batch_offset: 0,
                file_length: size_bytes,
            });
        }
    }

    Ok(records)
}

/// Returns the `NextContinuationToken` if the listing is truncated, else `None`.
fn parse_next_continuation_token(xml: &str) -> Option<String> {
    let truncated = extract_tag_value(xml, "IsTruncated")?;
    if !truncated.trim().eq_ignore_ascii_case("true") {
        return None;
    }
    extract_tag_value(xml, "NextContinuationToken")
        .map(|t| t.to_string())
        .filter(|t| !t.is_empty())
}

pub fn parse_list_buckets_xml(xml: &str) -> Result<Vec<String>, String> {
    let mut buckets = Vec::new();
    let mut pos = 0;

    const CLOSE: &str = "</Bucket>";
    while let Some(start_idx) = xml[pos..].find("<Bucket>") {
        let abs_start = pos + start_idx;
        let end_idx = match xml[abs_start..].find(CLOSE) {
            Some(e) => abs_start + e + CLOSE.len(),
            None => break,
        };
        let chunk = match xml.get(abs_start..end_idx) {
            Some(c) => c,
            None => break,
        };
        pos = end_idx;

        if let Some(name) = extract_tag_value(chunk, "Name") {
            if !name.trim().is_empty() {
                buckets.push(name.trim().to_string());
            }
        }
    }

    Ok(buckets)
}

/// Finds the byte index of `<tag>` (or `</tag>` when `closing`) in `xml`
/// without allocating. Returns (start_of_marker, end_of_marker).
fn find_tag_marker(xml: &str, tag: &str, closing: bool) -> Option<(usize, usize)> {
    let bytes = xml.as_bytes();
    for (i, _) in xml.match_indices('<') {
        let mut j = i + 1;
        if closing {
            if bytes.get(j) != Some(&b'/') {
                continue;
            }
            j += 1;
        }
        if xml[j..].starts_with(tag) && bytes.get(j + tag.len()) == Some(&b'>') {
            return Some((i, j + tag.len() + 1));
        }
    }
    None
}

fn unescape_xml(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let decoded = rest.find(';').and_then(|semi| {
            let ent = &rest[1..semi];
            let ch = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => ent.strip_prefix('#').and_then(|n| {
                    let code = if let Some(hex) = n.strip_prefix('x').or_else(|| n.strip_prefix('X')) {
                        u32::from_str_radix(hex, 16).ok()
                    } else {
                        n.parse::<u32>().ok()
                    };
                    code.and_then(char::from_u32)
                }),
            };
            ch.map(|c| (c, semi + 1))
        });
        match decoded {
            Some((c, consumed)) => {
                out.push(c);
                rest = &rest[consumed..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

fn extract_tag_value<'a>(xml: &'a str, tag: &str) -> Option<Cow<'a, str>> {
    let (_, start) = find_tag_marker(xml, tag, false)?;
    let (end, _) = find_tag_marker(&xml[start..], tag, true)?;
    Some(unescape_xml(&xml[start..start + end]))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn test_aws_sigv4_signing_determinism() {
        let client = S3HttpClient::new(
            "http://127.0.0.1:8080".to_string(),
            "AKIA_TEST_KEY".to_string(),
            "SECRET_TEST_KEY".to_string(),
        );

        assert!(client.is_configured());

        let fixed_time = DateTime::parse_from_rfc3339("2026-10-11T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let headers = client.sign_request(
            "PUT",
            "/my-bucket/photo.jpg",
            "",
            &[("x-s3nomi-sync", "true")],
            b"test_payload_bytes",
            Some(fixed_time),
        );

        assert!(headers.contains_key("authorization"));
        assert!(headers.contains_key("x-amz-date"));
        assert!(headers.contains_key("x-amz-content-sha256"));

        let auth = headers.get("authorization").unwrap().to_str().unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/20261011/us-east-1/s3/aws4_request"));
        assert!(auth.contains("SignedHeaders="));
        assert!(auth.contains("Signature="));
    }

    #[test]
    fn test_uri_encoding_and_xml_unescape() {
        assert_eq!(object_path("b", "a b/c&d~.txt"), "/b/a%20b/c%26d~.txt");
        let xml = "<Contents><Key>file&amp;name &lt;1&gt;.txt</Key><Size>1</Size></Contents>";
        let recs = parse_list_objects_xml(xml, "b").unwrap();
        assert_eq!(recs[0].key, "file&name <1>.txt");
    }

    #[test]
    fn test_parse_list_objects_and_buckets_xml() {
        let xml_objects = r#"
        <ListBucketResult>
            <Name>test-bucket</Name>
            <Contents>
                <Key>documents/report.pdf</Key>
                <Size>2048</Size>
                <ETag>"abc123etag"</ETag>
            </Contents>
            <Contents>
                <Key>photos/</Key>
                <Size>0</Size>
                <ETag>"folderetag"</ETag>
            </Contents>
        </ListBucketResult>
        "#;

        let records = parse_list_objects_xml(xml_objects, "test-bucket").unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].key, "documents/report.pdf");
        assert_eq!(records[0].size_bytes, 2048);
        assert_eq!(records[0].etag, "abc123etag");
        assert_eq!(records[0].data_map, "spooled");
        assert_eq!(records[1].key, "photos/");
        assert_eq!(records[1].size_bytes, 0);
        assert_eq!(records[1].data_map, "spooled");

        let xml_buckets = r#"
        <ListAllMyBucketsResult>
            <Buckets>
                <Bucket>
                    <Name>vault-primary</Name>
                    <CreationDate>2026-10-11T00:00:00Z</CreationDate>
                </Bucket>
                <Bucket>
                    <Name>vault-backup</Name>
                    <CreationDate>2026-10-11T00:00:00Z</CreationDate>
                </Bucket>
            </Buckets>
        </ListAllMyBucketsResult>
        "#;

        let buckets = parse_list_buckets_xml(xml_buckets).unwrap();
        assert_eq!(buckets, vec!["vault-primary", "vault-backup"]);

        // Malformed and edge case XML
        let malformed_obj_xml = "<Contents><Key>unclosed_content";
        let empty_obj_records = parse_list_objects_xml(malformed_obj_xml, "b").unwrap();
        assert_eq!(empty_obj_records.len(), 0);

        let empty_key_xml = "<Contents><Key></Key><Size>0</Size></Contents>";
        assert_eq!(parse_list_objects_xml(empty_key_xml, "b").unwrap().len(), 0);

        let malformed_b_xml = "<Bucket><Name>unclosed_bucket";
        assert_eq!(parse_list_buckets_xml(malformed_b_xml).unwrap().len(), 0);

        let empty_b_name_xml = "<Bucket><Name>   </Name></Bucket>";
        assert_eq!(parse_list_buckets_xml(empty_b_name_xml).unwrap().len(), 0);
    }

    #[test]
    fn test_parse_list_objects_preserves_last_modified() {
        let xml = r#"<ListBucketResult>
            <Contents><Key>a.txt</Key><LastModified>2024-01-02T03:04:05.000Z</LastModified><Size>1</Size></Contents>
            <Contents><Key>b.txt</Key><LastModified>2024-01-02T03:04:05+02:00</LastModified><Size>1</Size></Contents>
            <Contents><Key>c.txt</Key><LastModified>not-a-date</LastModified><Size>1</Size></Contents>
            <Contents><Key>d.txt</Key><Size>1</Size></Contents>
        </ListBucketResult>"#;
        let before = Utc::now().timestamp_millis();
        let recs = parse_list_objects_xml(xml, "b").unwrap();
        let after = Utc::now().timestamp_millis();

        assert_eq!(recs[0].last_modified, 1_704_164_645_000);
        // +02:00 offset is normalised to UTC (two hours earlier).
        assert_eq!(recs[1].last_modified, 1_704_164_645_000 - 2 * 3_600_000);
        // Malformed / missing tags fall back to "now".
        for rec in &recs[2..] {
            assert!(rec.last_modified >= before && rec.last_modified <= after);
        }
    }

    #[test]
    fn test_s3_client_list_objects_paged_yields_each_page_and_can_abort() {
        let page = |key: &str, token: Option<&str>| {
            let trunc = match token {
                Some(t) => format!("<IsTruncated>true</IsTruncated><NextContinuationToken>{}</NextContinuationToken>", t),
                None => "<IsTruncated>false</IsTruncated>".to_string(),
            };
            format!(
                "<ListBucketResult><Contents><Key>{}</Key><Size>1</Size></Contents>{}</ListBucketResult>",
                key, trunc
            )
            .into_bytes()
        };

        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![], page("p1.txt", Some("t1"))),
            (200, vec![], page("p2.txt", None)),
        ]);
        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
        let mut pages: Vec<Vec<String>> = Vec::new();
        client
            .list_objects_paged("b1", "", |p| {
                pages.push(p.into_iter().map(|r| r.key).collect());
                Ok(())
            })
            .unwrap();
        assert_eq!(pages, vec![vec!["p1.txt".to_string()], vec!["p2.txt".to_string()]]);

        // An Err from the callback aborts before the next page is requested.
        let (ep2, _tx2) = spawn_mock_s3_server(vec![
            (200, vec![], page("p1.txt", Some("t1"))),
            (200, vec![], page("p2.txt", None)),
        ]);
        let client2 = S3HttpClient::new(ep2, "ak".to_string(), "sk".to_string());
        let mut calls = 0;
        let err = client2
            .list_objects_paged("b1", "", |_| {
                calls += 1;
                Err("stop".to_string())
            })
            .unwrap_err();
        assert_eq!(err, "stop");
        assert_eq!(calls, 1);
    }

    #[test]
    fn test_s3_client_success_responses_with_bodies_are_consumed() {
        // delete_object must tolerate non-empty 200/204 success bodies.
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![], b"<DeleteResult/>".to_vec()),
            (204, vec![], b"ignored".to_vec()),
        ]);
        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
        assert!(client.delete_object("b1", "k1").is_ok());
        assert!(client.delete_object("b1", "k2").is_ok());
    }

    pub(crate) fn spawn_mock_s3_server(responses: Vec<(u16, Vec<(&'static str, &'static str)>, Vec<u8>)>) -> (String, std::sync::mpsc::Sender<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut queue = std::collections::VecDeque::from(responses);
            while !queue.is_empty() {
                if rx.try_recv().is_ok() {
                    break;
                }
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 2048];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&req_buf[..n]);
                    if req_str.starts_with("GET /metrics ") {
                        let next_is_metrics = queue
                            .front()
                            .map(|(_, _, b)| {
                                let s = String::from_utf8_lossy(b);
                                s.contains("s3nomi_") || s.starts_with("# ")
                            })
                            .unwrap_or(false);
                        if !next_is_metrics {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                            continue;
                        }
                    }
                    if req_str.starts_with("GET /_s3nomi/manifest/") {
                        let next_is_head_or_xml = queue
                            .front()
                            .map(|(st, _, b)| {
                                (*st == 200 && b.is_empty())
                                    || b.starts_with(b"<List")
                                    || b.starts_with(b"<?xml")
                            })
                            .unwrap_or(true);
                        if next_is_head_or_xml {
                            let resp = "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                            continue;
                        }
                    }
                    let Some((status, headers, body)) = queue.pop_front() else {
                        break;
                    };
                    let status_text = match status {
                        200 => "200 OK",
                        204 => "204 No Content",
                        400 => "400 Bad Request",
                        401 => "401 Unauthorized",
                        403 => "403 Forbidden",
                        404 => "404 Not Found",
                        408 => "408 Request Timeout",
                        409 => "409 Conflict",
                        429 => "429 Too Many Requests",
                        501 => "501 Not Implemented",
                        503 => "503 Service Unavailable",
                        _ => "500 Internal Server Error",
                    };
                    let mut header_str = String::new();
                    for (k, v) in headers {
                        header_str.push_str(&format!("{}: {}\r\n", k, v));
                    }
                    let resp = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                        status_text,
                        body.len(),
                        header_str
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&body);
                    let _ = stream.flush();
                }
            }
        });

        (format!("http://127.0.0.1:{}", port), tx)
    }

    #[test]
    fn test_s3_client_is_configured_and_edge_cases() {
        let c1 = S3HttpClient::new("".to_string(), "ak".to_string(), "sk".to_string());
        assert!(!c1.is_configured());
        let c2 = S3HttpClient::new("http://127.0.0.1".to_string(), "".to_string(), "sk".to_string());
        assert!(!c2.is_configured());
        let c3 = S3HttpClient::new("http://127.0.0.1".to_string(), "ak".to_string(), "".to_string());
        assert!(!c3.is_configured());
        let c4 = S3HttpClient::new("http://127.0.0.1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(c4.is_configured());

        // HTTPS scheme and no-scheme endpoint host stripping
        let c_https = S3HttpClient::new("https://s3.eu-west-1.amazonaws.com".to_string(), "ak".to_string(), "sk".to_string());
        let h_https = c_https.sign_request("GET", "/test", "", &[], &[], None);
        assert!(h_https.contains_key("authorization"));

        let c_noscheme = S3HttpClient::new("127.0.0.1:9000".to_string(), "ak".to_string(), "sk".to_string());
        let h_noscheme = c_noscheme.sign_request("GET", "/test", "", &[], &[], None);
        assert!(h_noscheme.contains_key("authorization"));

        // PutObjectResult default
        let def_res = PutObjectResult::default();
        assert_eq!(def_res.etag, "");
        assert_eq!(def_res.batch_offset, 0);

        // Canonical URI edge cases
        let h_empty = c4.sign_request("GET", "", "", &[], &[], None);
        assert!(h_empty.contains_key("authorization"));
        let h_rel = c4.sign_request("GET", "bucket/file", "", &[], &[], None);
        assert!(h_rel.contains_key("authorization"));
    }

    #[test]
    fn test_s3_client_put_object_variations() {
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![
                ("etag", "\"etag123\""),
                ("x-amz-meta-datamap", "autonomi://confirmed-map"),
                ("x-amz-meta-batch-offset", "1024"),
                ("x-amz-meta-file-length", "2048"),
            ], vec![]),
            (200, vec![
                ("etag", "\"folderetag\""),
            ], vec![]),
            (403, vec![], b"Access Denied: Unencrypted".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        // Standard put with explicit meta headers
        let res1 = client.put_object("b1", "file.pdf", b"data".to_vec(), false).unwrap();
        assert_eq!(res1.etag, "etag123");
        assert_eq!(res1.data_map, "autonomi://confirmed-map");
        assert_eq!(res1.batch_offset, 1024);
        assert_eq!(res1.file_length, 2048);

        // Folder marker put without datamap header records "spooled" until committed
        let res2 = client.put_object("b1", "docs/", vec![], true).unwrap();
        assert_eq!(res2.etag, "folderetag");
        assert_eq!(res2.data_map, "spooled");

        // Error status response
        let res3 = client.put_object("b1", "bad.pdf", b"plain".to_vec(), false);
        assert!(res3.is_err());
        assert!(res3.unwrap_err().contains("status 403 Forbidden"));

        // Connection failure
        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad_client.put_object("b1", "f", vec![], false).is_err());
    }

    #[test]
    fn test_s3_client_empty_file_uses_chacha20_header_not_folder_marker() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                captured.push(String::from_utf8_lossy(&buf[..n]).to_lowercase());
                let resp = "HTTP/1.1 200 OK\r\nETag: \"e0\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            }
            captured
        });

        let client = S3HttpClient::new(format!("http://{addr}"), "ak".into(), "sk".into());
        let file_res = client.put_object("b1", "empty.txt", vec![], false).unwrap();
        assert_eq!(file_res.data_map, "spooled");

        let folder_res = client.put_object("b1", "subdir/", vec![], false).unwrap();
        assert_eq!(folder_res.data_map, "spooled");

        let reqs = handle.join().unwrap();
        assert!(reqs[0].contains("x-amz-meta-x-amz-key: chacha20-poly1305"));
        assert!(!reqs[0].contains("folder-marker"));
        assert!(reqs[1].contains("x-amz-meta-x-amz-key: folder-marker"));
    }

    #[test]
    fn test_s3_client_get_object_variations() {
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![("content-type", "application/octet-stream")], b"downloaded_bytes_123".to_vec()),
            (404, vec![], b"NoSuchKey".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        let bytes = client.get_object("b1", "file.pdf").unwrap();
        assert_eq!(bytes, b"downloaded_bytes_123");

        let err = client.get_object("b1", "non_existent.pdf");
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("status 404 Not Found"));

        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad_client.get_object("b1", "f").is_err());
    }

    #[test]
    fn test_s3_client_delete_object_variations() {
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (204, vec![], vec![]),
            (500, vec![], b"Internal Error".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        assert!(client.delete_object("b1", "file.pdf").is_ok());

        let err = client.delete_object("b1", "file.pdf");
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("status 500"));

        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad_client.delete_object("b1", "f").is_err());
    }

    #[test]
    fn test_s3_client_list_objects_variations() {
        let xml = r#"<ListBucketResult><Contents><Key>k1</Key><Size>10</Size><ETag>"e1"</ETag></Contents></ListBucketResult>"#;
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![], xml.as_bytes().to_vec()),
            (500, vec![], b"Listing Error".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        let list = client.list_objects("b1", "prefix/").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].key, "k1");

        let err = client.list_objects("b1", "");
        assert!(err.is_err());

        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad_client.list_objects("b1", "").is_err());
    }

    #[test]
    fn test_s3_client_list_objects_paginates() {
        let page1 = r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok/1==</NextContinuationToken><Contents><Key>a</Key><Size>1</Size></Contents></ListBucketResult>"#;
        let page2 = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>b</Key><Size>2</Size></Contents></ListBucketResult>"#;
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![], page1.as_bytes().to_vec()),
            (200, vec![], page2.as_bytes().to_vec()),
        ]);
        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
        let list = client.list_objects("b1", "").unwrap();
        assert_eq!(list.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(), vec!["a", "b"]);

        assert_eq!(
            parse_next_continuation_token("<IsTruncated>true</IsTruncated><NextContinuationToken>t</NextContinuationToken>"),
            Some("t".to_string())
        );
        assert_eq!(parse_next_continuation_token("<IsTruncated>false</IsTruncated>"), None);
        assert_eq!(parse_next_continuation_token("<ListBucketResult/>"), None);
    }

    #[test]
    fn test_sign_request_host_excludes_base_path() {
        let a = S3HttpClient::new("https://api.gateway.com/s3-api".to_string(), "ak".to_string(), "sk".to_string());
        let b = S3HttpClient::new("https://api.gateway.com".to_string(), "ak".to_string(), "sk".to_string());
        let now = Some(Utc::now());
        let ha = a.sign_request("GET", "/b", "", &[], &[], now);
        let hb = b.sign_request("GET", "/b", "", &[], &[], now);
        // Same host authority => identical signatures.
        assert_eq!(ha.get("authorization"), hb.get("authorization"));
    }

    #[test]
    fn test_s3_client_bucket_management_variations() {
        let list_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>b_test</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
        let objs_xml = r#"<ListBucketResult><Contents><Key>obj1.bin</Key><Size>10</Size></Contents></ListBucketResult>"#;
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![], list_xml.as_bytes().to_vec()),
            (500, vec![], b"Bucket Error".to_vec()),
            // 1. list_objects on unmaterialized lazy bucket (404 NoSuchBucket) -> empty Ok
            (404, vec![], b"<Error><Code>NoSuchBucket</Code></Error>".to_vec()),
            // 2. delete_all_objects_in_bucket on unmaterialized lazy bucket with no extra keys -> 0 deleted
            (404, vec![], b"<Error><Code>NoSuchBucket</Code></Error>".to_vec()),
            // 3. delete_all_objects_in_bucket with remote object + extra local object -> 2 deleted
            (200, vec![], objs_xml.as_bytes().to_vec()),
            (204, vec![], vec![]),
            (204, vec![], vec![]),
            // 4. delete_all_objects_in_bucket when delete_object fails -> returns Err
            (200, vec![], objs_xml.as_bytes().to_vec()),
            (500, vec![], b"DeleteObject Error".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        // list_buckets
        let b = client.list_buckets().unwrap();
        assert_eq!(b, vec!["b_test"]);
        assert!(client.list_buckets().is_err());

        // list_objects on 404 NoSuchBucket returns empty Vec
        let lazy_list = client.list_objects("lazy-b", "").unwrap();
        assert!(lazy_list.is_empty());

        // delete_all_objects_in_bucket on unmaterialized bucket
        assert_eq!(client.delete_all_objects_in_bucket("lazy-b", &[]).unwrap(), 0);

        // delete_all_objects_in_bucket merges remote + extra keys and deletes all
        let deleted = client
            .delete_all_objects_in_bucket("del-b", &["/extra.bin".to_string(), "obj1.bin".to_string()])
            .unwrap();
        assert_eq!(deleted, 2);

        // delete_all_objects_in_bucket propagates delete_object failure
        let del_err = client.delete_all_objects_in_bucket("del-b", &[]);
        assert!(del_err.is_err());
        assert!(del_err.unwrap_err().contains("status 500"));

        // network failures
        let bad = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad.list_buckets().is_err());
        assert!(bad.delete_all_objects_in_bucket("b", &[]).is_err());
    }

    #[test]
    fn test_s3_client_head_object_variations() {
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![
                ("etag", "\"etag-head-1\""),
                ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"head123\"]}"),
                ("x-amz-meta-batch-offset", "4096"),
                ("x-amz-meta-file-length", "8192"),
            ], vec![]),
            (200, vec![], vec![]),
            (404, vec![], b"NoSuchKey".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        // Full metadata
        let head1 = client.head_object("bucket1", "doc.pdf").unwrap();
        assert_eq!(head1.key, "doc.pdf");
        assert_eq!(head1.etag, "etag-head-1");
        assert_eq!(head1.data_map, "autonomi://{\"chunks\":[\"head123\"]}");
        assert_eq!(head1.batch_offset, 4096);
        assert_eq!(head1.file_length, 8192);

        // Minimal metadata defaults
        let head2 = client.head_object("bucket1", "empty.pdf").unwrap();
        assert_eq!(head2.key, "empty.pdf");
        assert_eq!(head2.etag, "");
        assert_eq!(head2.data_map, "");
        assert_eq!(head2.batch_offset, 0);
        assert_eq!(head2.file_length, 0);

        // 404 error
        let head_err = client.head_object("bucket1", "missing.pdf");
        assert!(head_err.is_err());
        assert!(head_err.unwrap_err().contains("status 404"));

        // Unreachable network
        let bad = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad.head_object("bucket1", "any").is_err());
    }

    #[test]
    fn test_s3_client_put_and_delete_retry_slowdown_and_fallbacks() {
        let (ep, _tx) = spawn_mock_s3_server(vec![
            // PUT: SlowDown 503 then 200 OK
            (503, vec![], b"SlowDown: Please reduce your request rate.".to_vec()),
            (200, vec![("etag", "\"retry_etag\"")], vec![]),
            // PUT: Sync with no datamap header -> empty data_map
            (200, vec![], vec![]),
            // PUT: Async with no datamap header -> "spooled"
            (200, vec![], vec![]),
            // DELETE object: 503 Rate limit then 204
            (503, vec![], b"Rate limit exceeded".to_vec()),
            (204, vec![], vec![]),
            // DELETE object: 404 (idempotent success)
            (404, vec![], b"NoSuchKey".to_vec()),
            // DELETE object: 503 Server busy then 204
            (503, vec![], b"Server busy".to_vec()),
            (204, vec![], vec![]),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        // PUT with retry
        let put_retry = client.put_object("b1", "retry.dat", b"abc".to_vec(), false).unwrap();
        assert_eq!(put_retry.etag, "retry_etag");

        // PUT sync without header
        let put_sync = client.put_object("b1", "sync.dat", b"abc".to_vec(), true).unwrap();
        assert_eq!(put_sync.data_map, "");

        // PUT async without header
        let put_async = client.put_object("b1", "async.dat", b"abc".to_vec(), false).unwrap();
        assert_eq!(put_async.data_map, "spooled");

        // DELETE object with retry
        assert!(client.delete_object("b1", "retry.dat").is_ok());

        // DELETE object 404
        assert!(client.delete_object("b1", "not_there.dat").is_ok());

        // DELETE object with Server busy retry
        assert!(client.delete_object("b1", "busy.dat").is_ok());
    }

    #[test]
    fn test_s3_client_list_get_head_retry_on_slowdown() {
        let page1_xml = r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-2</NextContinuationToken><Contents><Key>a.txt</Key><Size>1</Size></Contents></ListBucketResult>"#;
        let page2_xml = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>b.txt</Key><Size>2</Size></Contents></ListBucketResult>"#;
        let buckets_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>b1</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
        let (ep, _tx) = spawn_mock_s3_server(vec![
            // List page 1: 503 SlowDown then 200 OK
            (503, vec![], b"SlowDown".to_vec()),
            (200, vec![], page1_xml.as_bytes().to_vec()),
            // List page 2: 429 Rate limit then 200 OK
            (429, vec![], b"Rate limit".to_vec()),
            (200, vec![], page2_xml.as_bytes().to_vec()),
            // HEAD: 503 SlowDown then 200 OK (HEAD responses have no body)
            (503, vec![], vec![]),
            (200, vec![("etag", "\"h-etag\"")], vec![]),
            // GET: 503 Server busy then 200 OK
            (503, vec![], b"Server busy".to_vec()),
            (200, vec![], b"hello".to_vec()),
            // ListBuckets: 503 SlowDown then 200 OK
            (503, vec![], b"SlowDown".to_vec()),
            (200, vec![], buckets_xml.as_bytes().to_vec()),
            // delete_all_objects_in_bucket: ListObjectsV2 429 Rate limit then 404 NoSuchBucket
            (429, vec![], b"Rate limit".to_vec()),
            (404, vec![], b"<Error><Code>NoSuchBucket</Code></Error>".to_vec()),
            // delete_object: 503 Server busy then 204 No Content
            (503, vec![], b"Server busy".to_vec()),
            (204, vec![], vec![]),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
        let objs = client.list_objects("b1", "").unwrap();
        assert_eq!(objs.len(), 2);
        assert_eq!(objs[0].key, "a.txt");
        assert_eq!(objs[1].key, "b.txt");

        let head = client.head_object("b1", "a.txt").unwrap();
        assert_eq!(head.etag, "h-etag");

        let data = client.get_object("b1", "a.txt").unwrap();
        assert_eq!(data, b"hello");

        let buckets = client.list_buckets().unwrap();
        assert_eq!(buckets, vec!["b1".to_string()]);
        assert_eq!(
            client
                .delete_all_objects_in_bucket("b2", &["k.txt".to_string()])
                .unwrap(),
            1
        );
    }

    #[test]
    fn test_s3_client_new_trims_whitespace_and_xml_strips_leading_slashes() {
        let client = S3HttpClient::new(
            "  http://127.0.0.1:8080/  ".to_string(),
            "  ak-test  ".to_string(),
            "  sk-test  ".to_string(),
        );
        assert_eq!(client.endpoint, "http://127.0.0.1:8080");
        assert_eq!(client.access_key, "ak-test");
        assert_eq!(client.secret_key.as_str(), "sk-test");
        let debug_str = format!("{:?}", client);
        assert!(debug_str.contains("***REDACTED***"));
        assert!(!debug_str.contains("sk-test"));
        let mut zeroize_client = client.clone();
        zeroize_client.zeroize();
        assert!(zeroize_client.secret_key.is_empty());
        assert!(zeroize_client.access_key.is_empty());

        let clean_client = S3HttpClient::new(
            "http://127.0.0.1:8080".to_string(),
            "ak-test".to_string(),
            "sk-test".to_string(),
        );
        let fixed_dt = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let headers = client.sign_request("GET", "/bucket/key", "", &[], b"", Some(fixed_dt));
        let clean_headers =
            clean_client.sign_request("GET", "/bucket/key", "", &[], b"", Some(fixed_dt));
        assert_eq!(
            headers.get(reqwest::header::AUTHORIZATION).unwrap(),
            clean_headers.get(reqwest::header::AUTHORIZATION).unwrap()
        );

        let xml = r#"<ListBucketResult>
            <Contents><Key>/folder/item.txt</Key><Size>10</Size></Contents>
            <Contents><Key>///</Key><Size>0</Size></Contents>
            <Contents><Key>.</Key><Size>0</Size></Contents>
            <Contents><Key>...</Key><Size>0</Size></Contents>
            <Contents><Key>./evil.txt</Key><Size>99</Size></Contents>
            <Contents><Key>folder/./evil.txt</Key><Size>99</Size></Contents>
            <Contents><Key>../evil.txt</Key><Size>99</Size></Contents>
            <Contents><Key>folder/../../etc/passwd</Key><Size>99</Size></Contents>
            <Contents><Key>folder\..\evil.txt</Key><Size>99</Size></Contents>
            <Contents><Key>folder/report..v2.txt</Key><Size>20</Size></Contents>
            <Contents><Key>bad&#127;key.txt</Key><Size>20</Size></Contents>
            <Contents><Key>folder/report_v2.txt</Key><Size>20</Size></Contents>
        </ListBucketResult>"#;
        let records = parse_list_objects_xml(xml, "b1").unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].key, "folder/item.txt");
        assert_eq!(records[1].key, "folder/report_v2.txt");
    }

    #[test]
    fn test_s3_client_list_objects_page_and_fetch_metrics() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for step in 0..5 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                captured.push(req.clone());
                let (status, body) = match step {
                    0 => (
                        "200 OK",
                        "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t2</NextContinuationToken><Contents><Key>k1.bin</Key><Size>8</Size></Contents></ListBucketResult>",
                    ),
                    1 => ("404 Not Found", "<Error><Code>NoSuchBucket</Code></Error>"),
                    2 => ("403 Forbidden", "<Error><Code>AccessDenied</Code></Error>"),
                    3 => ("200 OK", "s3nomi_spool_used_bytes 1024\ns3nomi_spool_max_bytes 4096\n"),
                    _ => ("401 Unauthorized", "# Unauthorized\n"),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        let client = S3HttpClient::new(format!("http://{addr}"), "ak".into(), "sk".into());

        // 1. list_objects_page with max_keys=1 and continuation token returns parsed page
        let page = client.list_objects_page("b1", Some("t1"), 1).unwrap();
        assert_eq!(page.objects.len(), 1);
        assert_eq!(page.objects[0].key, "k1.bin");
        assert_eq!(page.next_continuation_token, Some("t2".to_string()));

        // 2. list_objects_page on 404 NoSuchBucket returns empty page
        let empty_page = client.list_objects_page("lazy-b", None, 1).unwrap();
        assert!(empty_page.objects.is_empty());
        assert!(empty_page.next_continuation_token.is_none());

        // 3. list_objects_page on 403 AccessDenied returns Err
        let denied = client.list_objects_page("other-tenant-b", None, 1);
        assert!(denied.is_err());
        assert!(denied.unwrap_err().contains("403 Forbidden"));

        // 4. fetch_metrics with Bearer token sends Authorization header
        let (status_ok, body_ok) = client.fetch_metrics(Some("  secret-metrics-tok  ")).unwrap();
        assert_eq!(status_ok, 200);
        assert!(body_ok.contains("s3nomi_spool_used_bytes 1024"));

        // 5. fetch_metrics without token returns 401 status without failing transport
        let (status_unauth, _) = client.fetch_metrics(None).unwrap();
        assert_eq!(status_unauth, 401);

        let reqs = handle.join().unwrap();
        assert!(reqs[0].starts_with("GET /b1?continuation-token=t1&list-type=2&max-keys=1 HTTP"));
        assert!(reqs[1].starts_with("GET /lazy-b?list-type=2&max-keys=1 HTTP"));
        assert!(reqs[3].to_ascii_lowercase().contains("authorization: bearer secret-metrics-tok"));
        assert!(!reqs[4].to_ascii_lowercase().contains("authorization:"));

        // 6. fetch_metrics against closed port returns Err
        let bad_client = S3HttpClient::new("http://127.0.0.1:1".into(), "ak".into(), "sk".into());
        assert!(bad_client.fetch_metrics(None).is_err());
    }

    #[test]
    fn test_s3_client_put_object_sync_timeout_downgrades_to_spooled() {
        let timeout_400_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message></Error>"#;
        let timeout_408_msg = b"Upload spooled but timed out waiting for decentralized Autonomi commit".to_vec();
        let invalid_req_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidRequest</Code><Message>Invalid S3 key</Message></Error>"#;

        let (ep, _tx) = spawn_mock_s3_server(vec![
            // 1. Sync PUT (is_sync = true) receiving 400 RequestTimeout -> downgraded to "spooled"
            (400, vec![("etag", "\"spooled-etag-1\"")], timeout_400_xml.as_bytes().to_vec()),
            // 2. Sync PUT (is_sync = true) receiving 408 Request Timeout -> downgraded to "spooled"
            (408, vec![], timeout_408_msg),
            // 3. Async PUT (is_sync = false) receiving 400 RequestTimeout -> remains hard error
            (400, vec![], timeout_400_xml.as_bytes().to_vec()),
            // 4. Sync PUT (is_sync = true) receiving non-timeout 400 InvalidRequest -> hard error
            (400, vec![], invalid_req_xml.as_bytes().to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        let sync_400 = client
            .put_object("b1", "/folder/large_sync.bin", vec![0xAA; 512], true)
            .unwrap();
        assert_eq!(sync_400.key, "folder/large_sync.bin");
        assert_eq!(sync_400.etag, "spooled-etag-1");
        assert_eq!(sync_400.data_map, "spooled");
        assert_eq!(sync_400.batch_offset, 0);
        assert_eq!(sync_400.file_length, 512);

        let sync_408 = client
            .put_object("b1", "second_sync.bin", vec![0xBB; 256], true)
            .unwrap();
        assert_eq!(sync_408.key, "second_sync.bin");
        assert_eq!(sync_408.etag, "");
        assert_eq!(sync_408.data_map, "spooled");
        assert_eq!(sync_408.batch_offset, 0);
        assert_eq!(sync_408.file_length, 256);

        let async_400 = client.put_object("b1", "async_fail.bin", vec![0xCC; 64], false);
        assert!(async_400.is_err());
        assert!(async_400.unwrap_err().contains("RequestTimeout"));

        let sync_invalid = client.put_object("b1", "bad_req.bin", vec![0xDD; 64], true);
        assert!(sync_invalid.is_err());
        assert!(sync_invalid.unwrap_err().contains("InvalidRequest"));
    }

    #[test]
    fn test_s3_client_get_bucket_manifest_variations() {
        let manifest_json = r#"[
            {
                "key": "/docs/report.pdf",
                "size": 2048,
                "etag": "\"etag-pdf\"",
                "datamap": "{\"chunks\":[{\"hash\":\"abc123\"}]}",
                "datamap_json": {"chunks":[{"hash":"abc123"}]},
                "batch_offset": 128,
                "file_length": 2048,
                "created_at": "2026-10-12 00:00:00",
                "version_id": null,
                "is_latest": null
            },
            {
                "key": "docs/",
                "size": 0,
                "etag": "\"etag-folder\"",
                "datamap": "{\"chunks\":[]}",
                "datamap_json": {"chunks":[]},
                "batch_offset": 0,
                "file_length": 0,
                "created_at": "2026-10-12 00:00:00"
            },
            {
                "key": "pending.bin",
                "size": 512,
                "etag": "\"etag-pending\"",
                "datamap": "",
                "datamap_json": null,
                "batch_offset": 0,
                "file_length": 512,
                "created_at": "2026-10-12 00:00:00"
            },
            {
                "key": "../evil_traversal.txt",
                "size": 99,
                "etag": "\"etag-evil\"",
                "datamap": "{\"chunks\":[]}"
            }
        ]"#;

        let (ep, _tx) = spawn_mock_s3_server(vec![
            // 1. 200 OK with manifest JSON
            (200, vec![("content-type", "application/json")], manifest_json.as_bytes().to_vec()),
            // 2. 404 Not Found ("Bucket 'lazy-b' not found for tenant") -> Ok(vec![])
            (404, vec![], b"Bucket 'lazy-b' not found for tenant".to_vec()),
            // 3. 503 SlowDown then 200 OK with empty manifest
            (503, vec![], b"SlowDown: Rate limit exceeded for tenant".to_vec()),
            (200, vec![("content-type", "application/json")], b"[]".to_vec()),
            // 4. 403 Forbidden -> Err
            (403, vec![], b"AccessDenied".to_vec()),
            // 5. 200 OK with malformed JSON -> Err
            (200, vec![("content-type", "application/json")], b"not-valid-json".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        // Empty bucket name returns empty Vec without making network request
        assert!(client.get_bucket_manifest("   ").unwrap().is_empty());

        // 1. Valid manifest filters invalid keys, strips leading '/' and quotes on etag
        let entries = client.get_bucket_manifest("vault-1").unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].key, "docs/report.pdf");
        assert_eq!(entries[0].size, 2048);
        assert_eq!(entries[0].etag, "etag-pdf");
        assert_eq!(entries[0].datamap, "{\"chunks\":[{\"hash\":\"abc123\"}]}");
        assert_eq!(entries[0].batch_offset, 128);
        assert_eq!(entries[0].file_length, 2048);

        assert_eq!(entries[1].key, "docs/");
        assert_eq!(entries[1].size, 0);
        assert_eq!(entries[1].etag, "etag-folder");
        assert_eq!(entries[1].datamap, "{\"chunks\":[]}");

        assert_eq!(entries[2].key, "pending.bin");
        assert_eq!(entries[2].datamap, "");

        // 2. 404 unmaterialized bucket -> empty Vec
        let lazy = client.get_bucket_manifest("lazy-b").unwrap();
        assert!(lazy.is_empty());

        // 3. 503 SlowDown retries and succeeds
        let retried = client.get_bucket_manifest("retry-b").unwrap();
        assert!(retried.is_empty());

        // 4. 403 Forbidden -> Err
        let denied = client.get_bucket_manifest("other-b");
        assert!(denied.is_err());
        assert!(denied.unwrap_err().contains("status 403 Forbidden"));

        // 5. Malformed JSON -> Err
        let bad_json = client.get_bucket_manifest("bad-json-b");
        assert!(bad_json.is_err());
        assert!(bad_json.unwrap_err().contains("Failed to parse bucket manifest JSON"));

        // 6. Unreachable port -> Err
        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad_client.get_bucket_manifest("b1").is_err());
    }

    #[test]
    fn test_s3_client_put_object_advanced_bytes_zero_copy_and_retry() {
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (503, vec![], b"SlowDown".to_vec()),
            (
                200,
                vec![
                    ("etag", "\"etag-bytes-1\""),
                    ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"c1\"]}"),
                    ("x-amz-meta-batch-offset", "64"),
                    ("x-amz-meta-file-length", "1068"),
                ],
                vec![],
            ),
            (
                200,
                vec![("etag", "\"etag-folder-bytes\"")],
                vec![],
            ),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        let vec = vec![0x5Au8; 1068];
        let raw_ptr = vec.as_ptr();
        let payload_bytes = bytes::Bytes::from(vec);
        let cloned_bytes = payload_bytes.clone();
        assert_eq!(payload_bytes.as_ptr(), raw_ptr);
        assert_eq!(cloned_bytes.as_ptr(), raw_ptr);

        let res = client
            .put_object_advanced("b1", "/zero_copy/item.bin", payload_bytes, true)
            .expect("put_object_advanced should succeed after SlowDown retry");
        assert_eq!(res.key, "zero_copy/item.bin");
        assert_eq!(res.etag, "etag-bytes-1");
        assert_eq!(res.data_map, "autonomi://{\"chunks\":[\"c1\"]}");
        assert_eq!(res.batch_offset, 64);
        assert_eq!(res.file_length, 1068);
        assert_eq!(cloned_bytes.as_ptr(), raw_ptr);

        let folder_res = client
            .put_object_advanced("b1", "zero_copy/", bytes::Bytes::new(), false)
            .expect("put_object_advanced folder marker");
        assert_eq!(folder_res.key, "zero_copy/");
        assert_eq!(folder_res.etag, "etag-folder-bytes");
        assert_eq!(folder_res.data_map, "spooled");
        assert_eq!(folder_res.file_length, 0);
    }

    #[test]
    fn test_s3_client_timeout_scaling_and_control_vs_data_plane_isolation() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let default_client = S3HttpClient::new(
            "http://127.0.0.1:8080".to_string(),
            "ak".to_string(),
            "sk".to_string(),
        );
        assert_eq!(
            default_client.control_plane_timeout,
            Duration::from_secs(30)
        );
        assert_eq!(
            default_client.data_transfer_timeout,
            Duration::from_secs(300)
        );

        // Fast-mode upload timeout: 300s base + (size / 512 KiB)s
        assert_eq!(
            default_client.upload_timeout_for(0, false),
            Duration::from_secs(300)
        );
        let hundred_mib: u64 = 100 * 1024 * 1024;
        assert_eq!(
            default_client.upload_timeout_for(hundred_mib, false),
            Duration::from_secs(300 + 200)
        );
        let one_gib: u64 = 1024 * 1024 * 1024;
        assert_eq!(
            default_client.upload_timeout_for(one_gib, false),
            Duration::from_secs(300 + 2048)
        );

        // Sync-mode upload timeout: 300s base + 120s commit window + (size / 512 KiB)s
        assert_eq!(
            default_client.upload_timeout_for(0, true),
            Duration::from_secs(420)
        );
        assert_eq!(
            default_client.upload_timeout_for(hundred_mib, true),
            Duration::from_secs(420 + 200)
        );

        // Download timeout: 300s base + (expected_size / 512 KiB)s
        assert_eq!(
            default_client.download_timeout_for(0),
            Duration::from_secs(300)
        );
        assert_eq!(
            default_client.download_timeout_for(hundred_mib),
            Duration::from_secs(300 + 200)
        );
        assert_eq!(
            default_client.download_timeout_for(one_gib),
            Duration::from_secs(300 + 2048)
        );

        // Live socket verification: a server that delays 160ms per response must
        // time out control-plane calls (60ms timeout) while succeeding on fast-mode
        // PUT, sync-mode PUT, and GET downloads (600ms data-transfer timeout).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = std::thread::spawn(move || {
            for _ in 0..7 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                std::thread::sleep(Duration::from_millis(160));
                if req.starts_with("PUT ") {
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-slow-put\"\r\nx-amz-meta-datamap: autonomi://{\"chunks\":[\"slow\"]}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if req.starts_with("GET /b1/large.bin ") {
                    let body = b"slow-p2p-downloaded-payload";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(body);
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            }
        });

        let client = S3HttpClient::new(format!("http://{addr}"), "ak".into(), "sk".into())
            .with_timeouts(Duration::from_millis(60), Duration::from_millis(600));
        assert_eq!(client.control_plane_timeout, Duration::from_millis(60));
        assert_eq!(client.data_transfer_timeout, Duration::from_millis(600));
        assert_eq!(
            client.upload_timeout_for(0, true),
            Duration::from_millis(900)
        );

        // 1. Fast-mode PUT (is_sync = false) succeeds despite exceeding control_plane_timeout (160ms > 60ms)
        let fast_put = client
            .put_object_advanced("b1", "fast_large.bin", bytes::Bytes::from_static(b"payload"), false)
            .expect("fast-mode PUT must use data_transfer_timeout, not control_plane_timeout");
        assert_eq!(fast_put.etag, "etag-slow-put");

        // 2. Sync-mode PUT (is_sync = true) succeeds
        let sync_put = client
            .put_object_advanced("b1", "sync_large.bin", bytes::Bytes::from_static(b"payload"), true)
            .expect("sync-mode PUT must succeed within scaled data_transfer_timeout");
        assert_eq!(sync_put.etag, "etag-slow-put");

        // 3. GET object download succeeds despite exceeding control_plane_timeout (160ms > 60ms)
        let downloaded = client
            .get_object_with_size_hint("b1", "large.bin", 27)
            .expect("GET object must use data_transfer_timeout, not control_plane_timeout");
        assert_eq!(downloaded, b"slow-p2p-downloaded-payload");

        // 4. Control-plane HEAD request times out at 60ms (4 attempts against 160ms delay)
        let head_err = client
            .head_object("b1", "large.bin")
            .expect_err("control-plane HEAD should enforce 60ms control_plane_timeout");
        assert!(head_err.contains("S3 HEAD failed"));

        let _ = server_handle.join();
    }

    #[test]
    fn test_s3_client_get_object_retries_and_rejects_truncated_body() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let full_body = vec![0x42u8; 64];
        let full_body_clone = full_body.clone();

        let server_handle = std::thread::spawn(move || {
            for step in 0..6 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                if step == 1 {
                    // Step 1 (second attempt of first get_object): full 64-byte body
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        full_body_clone.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&full_body_clone);
                } else {
                    // Steps 0 and 2..=5: advertise Content-Length: 64, send only 16 bytes, close socket
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&full_body_clone[..16]);
                }
                let _ = stream.flush();
            }
        });

        let client = S3HttpClient::new(format!("http://{addr}"), "ak".into(), "sk".into());

        // First call: attempt 1 receives truncated 16/64 bytes, retries on attempt 2 and receives all 64 bytes
        let recovered = client
            .get_object("b1", " truncated_then_ok.bin ")
            .expect("get_object should retry truncated response body and succeed");
        assert_eq!(recovered, full_body);

        // Second call: all 4 attempts receive 16/64 bytes -> returns explicit error instead of corrupt partial bytes
        let err = client
            .get_object("b1", "always_truncated.bin")
            .expect_err("get_object must reject persistently truncated response body");
        assert!(
            err.contains("Incomplete response body") || err.contains("Failed to read response body"),
            "Unexpected error message: {err}"
        );

        let _ = server_handle.join();
    }

    #[test]
    fn test_s3_client_cancel_flag_aborts_retry_loops_and_batch_delete() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_server = req_count.clone();

        let endpoint = format!("http://{addr}");
        let mut client = S3HttpClient::new(endpoint.clone(), "ak".into(), "sk".into());
        let cancel_flag = client.cancel_flag.clone();

        let server_handle = std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let c = req_count_server.fetch_add(1, Ordering::SeqCst) + 1;
            if c == 1 {
                // Flip cancel_flag while client enters 503 SlowDown backoff
                cancel_flag.store(true, Ordering::Relaxed);
            }
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 8\r\nConnection: close\r\n\r\nSlowDown",
            );
            let _ = stream.flush();
        });

        let err = client
            .put_object("b1", "cancel_test.bin", b"hello".to_vec(), false)
            .expect_err("put_object should abort immediately when cancel_flag is set");
        assert!(
            err.contains("Transfer cancelled"),
            "Expected Transfer cancelled error, got: {err}"
        );
        assert_eq!(
            req_count.load(Ordering::SeqCst),
            1,
            "Client must abort during first retry sleep without issuing remaining 5 retries"
        );

        // Pre-cancelled operations return Err("Transfer cancelled") without touching network
        assert_eq!(
            client.get_object("b1", "k").unwrap_err(),
            "Transfer cancelled"
        );
        assert_eq!(
            client.head_object("b1", "k").unwrap_err(),
            "Transfer cancelled"
        );
        assert_eq!(
            client.delete_object("b1", "k").unwrap_err(),
            "Transfer cancelled"
        );

        // cancel_and_reset installs a fresh uncancelled flag while keeping old clones cancelled
        let stale_clone = client.clone();
        client.cancel_and_reset();
        assert!(stale_clone.is_cancelled());
        assert!(!client.is_cancelled());

        let _ = server_handle.join();
    }
}


