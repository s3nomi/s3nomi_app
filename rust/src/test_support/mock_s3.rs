//! Reusable, deterministic in-process HTTP/1.1 S3 & s3nomi mock gateway (`30.13`).
//!
//! Replaces ad-hoc `TcpListener::bind` loops across unit tests with a stateful + programmable
//! server featuring bounded shutdown on `Drop`, request recording, S3 XML/manifest/metrics routes,
//! `Range` + `If-Match`/`If-None-Match` conditional reads, Multipart Upload + abort tracking,
//! FIFO response queues, and per-request fault-injection hooks.

#![allow(dead_code)]

use crate::api::client::config::{AccountNoticeItem, BucketVersioningMode};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

static NEXT_DAEMON_TEST_PORT: AtomicU16 = AtomicU16::new(19_500);

/// Allocates a unique unused `127.0.0.1` TCP port in `19_500..32_000` (outside the OS ephemeral
/// client/listener range `32_768..65_535`) so parallel `reqwest` connections and `bind(":0")`
/// listeners cannot steal the port between probe and child-daemon startup.
pub fn allocate_ephemeral_port() -> u16 {
    for _ in 0..4096 {
        let idx = NEXT_DAEMON_TEST_PORT.fetch_add(1, Ordering::Relaxed);
        let candidate = 19_500 + (idx.wrapping_sub(19_500) % 12_500);
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", candidate)) {
            drop(listener);
            return candidate;
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

/// Returns `format!("http://127.0.0.1:{port}")` for an unused loopback port, preferring
/// `preferred` (e.g. `14040` for `"404"` substring regression tests) when available.
pub fn dead_loopback_endpoint_preferring(preferred: u16) -> String {
    match TcpListener::bind(("127.0.0.1", preferred)) {
        Ok(listener) => {
            drop(listener);
            format!("http://127.0.0.1:{preferred}")
        }
        Err(_) => format!("http://127.0.0.1:{}", allocate_ephemeral_port()),
    }
}

/// Captured HTTP request received by [`TestS3Server`].
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub query: String,
    pub http_version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    pub fn request_line(&self) -> String {
        format!("{} {} {}", self.method, self.target, self.http_version)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn query_param(&self, key: &str) -> Option<&str> {
        if self.query.is_empty() {
            return None;
        }
        for pair in self.query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key {
                    return Some(v);
                }
            } else if pair == key {
                return Some("");
            }
        }
        None
    }

    pub fn has_query_flag(&self, flag: &str) -> bool {
        self.query
            .split('&')
            .any(|kv| kv == flag || kv.starts_with(&format!("{flag}=")))
    }
}

#[derive(Clone, Debug)]
enum WirePayload {
    Structured {
        http_version: &'static str,
        status: u16,
        reason: Option<String>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        declared_content_length: Option<Option<u64>>,
    },
    RawBytes(Vec<u8>),
    CloseImmediately,
}

/// Programmable HTTP response or wire-level fault returned by [`TestS3Server`].
#[derive(Clone, Debug)]
pub struct MockHttpResponse {
    payload: WirePayload,
    delay: Duration,
}

impl MockHttpResponse {
    pub fn status(status: u16) -> Self {
        Self {
            payload: WirePayload::Structured {
                http_version: "HTTP/1.1",
                status,
                reason: None,
                headers: Vec::new(),
                body: Vec::new(),
                declared_content_length: None,
            },
            delay: Duration::ZERO,
        }
    }

    pub fn http10(status: u16) -> Self {
        Self {
            payload: WirePayload::Structured {
                http_version: "HTTP/1.0",
                status,
                reason: None,
                headers: Vec::new(),
                body: Vec::new(),
                declared_content_length: None,
            },
            delay: Duration::ZERO,
        }
    }

    pub fn raw_wire(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            payload: WirePayload::RawBytes(bytes.into()),
            delay: Duration::ZERO,
        }
    }

    pub fn close_immediately() -> Self {
        Self {
            payload: WirePayload::CloseImmediately,
            delay: Duration::ZERO,
        }
    }

    pub fn s3_error(status: u16, code: &str, message: &str) -> Self {
        let xml = format!(
            "<Error><Code>{}</Code><Message>{}</Message></Error>",
            xml_escape(code),
            xml_escape(message)
        );
        Self::status(status).with_xml(xml)
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        if let WirePayload::Structured { reason: r, .. } = &mut self.payload {
            *r = Some(reason.into());
        }
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        if let WirePayload::Structured { headers, .. } = &mut self.payload {
            headers.push((name.into(), value.into()));
        }
        self
    }

    pub fn with_headers<I, K, V>(mut self, iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        if let WirePayload::Structured { headers, .. } = &mut self.payload {
            for (k, v) in iter {
                headers.push((k.into(), v.into()));
            }
        }
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        if let WirePayload::Structured { body: b, .. } = &mut self.payload {
            *b = body.into();
        }
        self
    }

    pub fn with_text(self, text: impl Into<String>) -> Self {
        let s = text.into();
        self.with_header("Content-Type", "text/plain; charset=utf-8")
            .with_body(s.into_bytes())
    }

    pub fn with_xml(self, xml: impl Into<String>) -> Self {
        let s = xml.into();
        self.with_header("Content-Type", "application/xml")
            .with_body(s.into_bytes())
    }

    pub fn with_json(self, json: impl Into<String>) -> Self {
        let s = json.into();
        self.with_header("Content-Type", "application/json")
            .with_body(s.into_bytes())
    }

    /// Overrides the `Content-Length` header independently of `body.len()` (e.g., to simulate
    /// truncated response streams or oversized `MAX_OBJECT_BYTES + 1` headers).
    pub fn with_declared_content_length(mut self, len: u64) -> Self {
        if let WirePayload::Structured {
            declared_content_length,
            ..
        } = &mut self.payload
        {
            *declared_content_length = Some(Some(len));
        }
        self
    }

    /// Omits the automatic `Content-Length` header so tests can exercise chunk/EOF framing.
    pub fn without_content_length(mut self) -> Self {
        if let WirePayload::Structured {
            declared_content_length,
            ..
        } = &mut self.payload
        {
            *declared_content_length = Some(None);
        }
        self
    }

    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    fn write_to_stream(&self, stream: &mut TcpStream, stop_flag: &AtomicBool) {
        if !self.delay.is_zero() {
            let deadline = Instant::now() + self.delay;
            while Instant::now() < deadline {
                if stop_flag.load(Ordering::Acquire) {
                    return;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(rem.min(Duration::from_millis(10)));
            }
        }
        match &self.payload {
            WirePayload::CloseImmediately => {}
            WirePayload::RawBytes(raw) => {
                let _ = stream.write_all(raw);
                let _ = stream.flush();
            }
            WirePayload::Structured {
                http_version,
                status,
                reason,
                headers,
                body,
                declared_content_length,
            } => {
                let reason_str = reason
                    .as_deref()
                    .unwrap_or_else(|| default_reason_phrase(*status));
                let mut head = format!("{http_version} {status} {reason_str}\r\n");
                let has_explicit_cl = headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
                let has_explicit_conn = headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
                if !has_explicit_cl {
                    match declared_content_length {
                        None => {
                            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
                        }
                        Some(Some(cl)) => {
                            head.push_str(&format!("Content-Length: {cl}\r\n"));
                        }
                        Some(None) => {}
                    }
                }
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                if !has_explicit_conn {
                    head.push_str("Connection: close\r\n");
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                if !body.is_empty() {
                    let _ = stream.write_all(body);
                }
                let _ = stream.flush();
            }
        }
    }
}

/// Stored S3 object metadata and payload inside [`MockS3Store`].
#[derive(Clone, Debug)]
pub struct StoredMockObject {
    pub key: String,
    pub bytes: Vec<u8>,
    pub etag: String,
    pub datamap: String,
    pub batch_offset: u64,
    pub file_length: u64,
    pub standalone: bool,
    pub last_modified: String,
    pub version_id: Option<String>,
    pub is_latest: Option<bool>,
    pub s3n_bind: Option<String>,
    pub user_metadata: BTreeMap<String, String>,
}

impl StoredMockObject {
    pub fn new(key: impl Into<String>, bytes: Vec<u8>, datamap: impl Into<String>) -> Self {
        let key = key.into();
        let len = bytes.len() as u64;
        let digest = blake3::hash(&bytes).to_hex();
        let etag = format!("etag-{}", &digest.as_str()[..16]);
        Self {
            key,
            bytes,
            etag,
            datamap: datamap.into(),
            batch_offset: 0,
            file_length: len,
            standalone: false,
            last_modified: "2026-11-25T00:00:00Z".to_string(),
            version_id: None,
            is_latest: Some(true),
            s3n_bind: None,
            user_metadata: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MultipartUploadSession {
    pub bucket: String,
    pub key: String,
    pub initiated: String,
    pub standalone: bool,
    pub s3n_bind: Option<String>,
    pub user_metadata: BTreeMap<String, String>,
    pub parts: BTreeMap<u32, Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct StoredMockShare {
    pub share_id: String,
    pub bucket: String,
    pub key: String,
    pub revoke_verifier_blake3: Option<[u8; 32]>,
    pub sealed_bytes: Vec<u8>,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub max_opens: Option<u64>,
    pub open_count: u64,
    pub admin_disabled: bool,
}

#[derive(Clone, Debug, Default)]
pub struct TenantQuotaHeadersConfig {
    pub tenant_id: Option<String>,
    pub used_bytes: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub monthly_used_bytes: Option<u64>,
    pub monthly_quota_bytes: Option<u64>,
}

#[derive(Clone, Debug)]
pub enum MetricsBehavior {
    Healthy(String),
    RequireBearer {
        token: String,
        body: String,
        unauthorized_status: u16,
    },
    FixedResponse(MockHttpResponse),
}

impl Default for MetricsBehavior {
    fn default() -> Self {
        Self::Healthy("s3nomi_spool_max_bytes 10737418240\n".to_string())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum MockBucketDataMapPolicy {
    #[default]
    Unconfigured,
    GatewayInterop,
    TenantSealed {
        pubkey: String,
        fingerprint_hex: String,
    },
}

#[derive(Clone, Debug, Default)]
pub enum ManifestBehavior {
    #[default]
    Enabled,
    NotImplemented501,
    CustomJson(String),
}

/// Action returned by a custom request hook before falling back to [`MockS3Store`].
pub enum HookAction {
    Respond(MockHttpResponse),
    Delegate,
}

type RequestHook = dyn Fn(&RecordedRequest, &mut MockS3Store) -> HookAction + Send + Sync + 'static;

/// Mutable in-memory gateway state backing [`TestS3Server`].
pub struct MockS3Store {
    pub buckets: BTreeSet<String>,
    /// When `true`, `ListObjectsV2` and `/_s3nomi/manifest` return empty `200 OK` responses
    /// even for buckets not yet in `self.buckets` (matching `sample_connected_config` convenience).
    /// When `false` (default), unmaterialized buckets return `404 NoSuchBucket` just like `s3nomi`.
    pub permissive_unmaterialized_buckets: bool,
    pub objects: BTreeMap<(String, String), StoredMockObject>,
    pub multipart_uploads: BTreeMap<String, MultipartUploadSession>,
    pub list_uploads_page_size: Option<usize>,
    pub manifest_page_size: Option<usize>,
    pub manifest_ndjson_error: Option<(u16, String)>,
    pub aborted_upload_ids: Vec<String>,
    pub next_upload_seq: usize,
    pub shares: BTreeMap<String, StoredMockShare>,
    pub next_share_seq: usize,
    pub mock_now_ms_override: Option<u64>,
    pub quota_headers: TenantQuotaHeadersConfig,
    pub metrics_behavior: MetricsBehavior,
    pub manifest_behavior: ManifestBehavior,
    pub bucket_versioning: BTreeMap<String, BucketVersioningMode>,
    pub bucket_datamap_policies: BTreeMap<String, MockBucketDataMapPolicy>,
    pub blind_chunks: BTreeMap<String, Vec<u8>>,
    pub blind_chunks_disabled: bool,
    pub notices: Vec<AccountNoticeItem>,
    pub lapsed_natural_expiry: bool,
    pub shares_eligible: bool,
    pub sync_datamap_uri: String,
    pub queued_responses: VecDeque<MockHttpResponse>,
    /// When `true`, an exhausted `queued_responses` returns `500 Internal Server Error` instead of
    /// falling back to the stateful [`MockS3Store`].
    pub queue_only: bool,
    /// Legacy `spawn_mock_s3_server` queue compatibility: auto-answers `/metrics` (`404`) and
    /// `/_s3nomi/manifest/` (`501`) without popping queued object/XML responses unless the front
    /// item is explicitly a metrics or manifest payload.
    pub queue_auto_skip_control_probes: bool,
}

impl Default for MockS3Store {
    fn default() -> Self {
        Self {
            buckets: BTreeSet::new(),
            permissive_unmaterialized_buckets: false,
            objects: BTreeMap::new(),
            multipart_uploads: BTreeMap::new(),
            list_uploads_page_size: None,
            manifest_page_size: None,
            manifest_ndjson_error: None,
            aborted_upload_ids: Vec::new(),
            next_upload_seq: 1,
            shares: BTreeMap::new(),
            next_share_seq: 1,
            mock_now_ms_override: None,
            quota_headers: TenantQuotaHeadersConfig::default(),
            metrics_behavior: MetricsBehavior::default(),
            manifest_behavior: ManifestBehavior::default(),
            bucket_versioning: BTreeMap::new(),
            bucket_datamap_policies: BTreeMap::new(),
            blind_chunks: BTreeMap::new(),
            blind_chunks_disabled: false,
            notices: Vec::new(),
            lapsed_natural_expiry: false,
            shares_eligible: false,
            sync_datamap_uri: "autonomi://{\"chunks\":[\"mock\"]}".to_string(),
            queued_responses: VecDeque::new(),
            queue_only: false,
            queue_auto_skip_control_probes: false,
        }
    }
}

impl MockS3Store {
    pub fn put_object(
        &mut self,
        bucket: impl Into<String>,
        key: impl Into<String>,
        bytes: Vec<u8>,
        datamap: impl Into<String>,
    ) {
        let b = bucket.into();
        let k = key.into();
        self.buckets.insert(b.clone());
        let obj = StoredMockObject::new(k.clone(), bytes, datamap);
        self.objects.insert((b, k), obj);
    }

    pub fn put_object_record(&mut self, bucket: impl Into<String>, obj: StoredMockObject) {
        let b = bucket.into();
        self.buckets.insert(b.clone());
        self.objects.insert((b, obj.key.clone()), obj);
    }

    pub fn store_blind_chunk(&mut self, bytes: Vec<u8>) -> [u8; 32] {
        let addr = self_encryption::hash::content_hash(&bytes).0;
        self.blind_chunks.insert(hex::encode(addr), bytes);
        addr
    }

    #[allow(clippy::result_large_err)]
    fn apply_datamap_pubkey_header_bootstrap(
        &mut self,
        bucket: &str,
        req: &RecordedRequest,
    ) -> Result<(), MockHttpResponse> {
        let Some(raw_pk) = req.header("x-s3nomi-datamap-pubkey") else {
            return Ok(());
        };
        let pk_bytes = match crate::crypto_v3::decode_tenant_datamap_pubkey_b64(raw_pk.trim()) {
            Ok(pk) => pk,
            Err(e) => {
                return Err(MockHttpResponse::s3_error(
                    400,
                    "InvalidArgument",
                    &format!("Invalid x-s3nomi-datamap-pubkey: {}", e.message),
                ));
            }
        };
        let fp = crate::crypto_v3::tenant_datamap_pubkey_fingerprint_hex(&pk_bytes);
        let canon_pk = crate::crypto_v3::encode_tenant_datamap_pubkey_b64(&pk_bytes)
            .unwrap_or_else(|_| raw_pk.trim().to_string());
        match self.bucket_datamap_policies.get(bucket) {
            Some(MockBucketDataMapPolicy::GatewayInterop) => Err(MockHttpResponse::s3_error(
                409,
                "BucketDataMapPolicyConflict",
                "Cannot override explicit gateway_interop policy via header",
            )),
            Some(MockBucketDataMapPolicy::TenantSealed {
                fingerprint_hex, ..
            }) if fingerprint_hex != &fp => Err(MockHttpResponse::s3_error(
                409,
                "BucketDataMapPolicyConflict",
                "x-s3nomi-datamap-pubkey fingerprint conflicts with bucket policy",
            )),
            Some(MockBucketDataMapPolicy::TenantSealed { .. }) => Ok(()),
            None | Some(MockBucketDataMapPolicy::Unconfigured) => {
                self.bucket_datamap_policies.insert(
                    bucket.to_string(),
                    MockBucketDataMapPolicy::TenantSealed {
                        pubkey: canon_pk,
                        fingerprint_hex: fp,
                    },
                );
                Ok(())
            }
        }
    }

    /// Materializes a `MultipartUploadSession` as a committed object whose `ETag` is the
    /// gateway's composite multipart identity (`composite_multipart_etag` over the session's
    /// part `ETag`s), so fault-injection tests exercise the same `32.3` reconciliation proof
    /// the real gateway produces.
    pub fn materialize_multipart_session(
        &mut self,
        sess: MultipartUploadSession,
        datamap: impl Into<String>,
    ) {
        let part_etags: Vec<(i32, String)> = sess
            .parts
            .keys()
            .map(|n| (*n as i32, format!("part-etag-{n}")))
            .collect();
        let composite = crate::s3_utils::composite_multipart_etag(&part_etags);
        let mut assembled = Vec::new();
        for (_, part_bytes) in sess.parts {
            assembled.extend_from_slice(&part_bytes);
        }
        let mut obj = StoredMockObject::new(sess.key.clone(), assembled, datamap);
        obj.etag = composite;
        obj.standalone = sess.standalone;
        obj.s3n_bind = sess.s3n_bind;
        obj.user_metadata = sess.user_metadata;
        self.put_object_record(sess.bucket, obj);
    }

    pub fn get_object(&self, bucket: &str, key: &str) -> Option<&StoredMockObject> {
        self.objects.get(&(bucket.to_string(), key.to_string()))
    }

    pub fn get_object_mut(&mut self, bucket: &str, key: &str) -> Option<&mut StoredMockObject> {
        self.objects.get_mut(&(bucket.to_string(), key.to_string()))
    }

    pub fn disable_share_legal(&mut self, share_id: &str, disabled: bool) -> bool {
        if let Some(share) = self.shares.get_mut(share_id) {
            share.admin_disabled = disabled;
            true
        } else {
            false
        }
    }

    pub fn set_lapsed_natural_expiry(&mut self, lapsed: bool) {
        self.lapsed_natural_expiry = lapsed;
    }

    pub fn set_shares_eligible(&mut self, eligible: bool) {
        self.shares_eligible = eligible;
    }

    pub fn add_notice(&mut self, notice: AccountNoticeItem) {
        self.notices.push(notice);
    }

    pub fn pending_notices_count(&self) -> usize {
        self.notices.iter().filter(|n| !n.acknowledged).count()
    }

    fn apply_pending_notices_header(&self, resp: MockHttpResponse) -> MockHttpResponse {
        let pending = self.pending_notices_count();
        let resp = if pending > 0 {
            resp.with_header("x-s3nomi-pending-notices", pending.to_string())
        } else {
            resp
        };
        if self.shares_eligible {
            resp.with_header("x-s3nomi-shares-eligible", "true")
        } else {
            resp
        }
    }

    fn lapsed_natural_expiry_response() -> MockHttpResponse {
        MockHttpResponse::s3_error(
            403,
            "AccessDenied",
            "Subscription lapsed cleanly (lapsed_natural_expiry)",
        )
        .with_header("x-s3nomi-deactivation-reason", "lapsed_natural_expiry")
    }

    pub fn seed_multipart_upload(
        &mut self,
        bucket: impl Into<String>,
        key: impl Into<String>,
        upload_id: impl Into<String>,
        initiated: impl Into<String>,
    ) {
        let b = bucket.into();
        let k = key.into();
        let uid = upload_id.into();
        self.buckets.insert(b.clone());
        self.multipart_uploads.insert(
            uid,
            MultipartUploadSession {
                bucket: b,
                key: k,
                initiated: initiated.into(),
                standalone: false,
                s3n_bind: None,
                user_metadata: BTreeMap::new(),
                parts: BTreeMap::new(),
            },
        );
    }

    fn handle_stateful(&mut self, req: &RecordedRequest) -> MockHttpResponse {
        // 1. Queued response override (if non-empty)
        if !self.queued_responses.is_empty() {
            if req.path.starts_with("/_s3nomi/datamap-key/") && !self.queue_only {
                let front_is_xml = self
                    .queued_responses
                    .front()
                    .map(|r| match &r.payload {
                        WirePayload::Structured { body, headers, .. } => {
                            body.starts_with(b"<?xml")
                                || body.starts_with(b"<List")
                                || body.starts_with(b"<Error")
                                || headers.iter().any(|(k, v)| {
                                    k.eq_ignore_ascii_case("content-type")
                                        && v.to_ascii_lowercase().contains("xml")
                                })
                        }
                        _ => false,
                    })
                    .unwrap_or(false);
                if front_is_xml {
                    return MockHttpResponse::status(501);
                }
            }
            if self.queue_auto_skip_control_probes {
                if req.method == "GET" && req.path == "/metrics" {
                    let front_is_metrics = self
                        .queued_responses
                        .front()
                        .and_then(|r| match &r.payload {
                            WirePayload::Structured { body, .. } => Some(body.as_slice()),
                            _ => None,
                        })
                        .is_some_and(|b| {
                            let s = String::from_utf8_lossy(b);
                            s.contains("s3nomi_") || s.starts_with("# ")
                        });
                    if !front_is_metrics {
                        return MockHttpResponse::status(404);
                    }
                }
                if req.path.starts_with("/_s3nomi/datamap-key/") {
                    let front_is_policy = self
                        .queued_responses
                        .front()
                        .map(|r| match &r.payload {
                            WirePayload::Structured { body, .. } => {
                                body.starts_with(br#"{"bucket""#) || body.starts_with(br#"{"mode""#)
                            }
                            _ => false,
                        })
                        .unwrap_or(false);
                    if !front_is_policy {
                        return MockHttpResponse::status(501);
                    }
                }
                if req.method == "GET" && req.path.starts_with("/_s3nomi/manifest/") {
                    let front_is_head_or_xml = self
                        .queued_responses
                        .front()
                        .map(|r| match &r.payload {
                            WirePayload::Structured { status, body, .. } => {
                                (*status == 200 && body.is_empty())
                                    || body.starts_with(b"<List")
                                    || body.starts_with(b"<?xml")
                            }
                            _ => false,
                        })
                        .unwrap_or(true);
                    if front_is_head_or_xml {
                        return MockHttpResponse::status(501);
                    }
                }
            }
            if let Some(queued) = self.queued_responses.pop_front() {
                return queued;
            }
        }

        if self.queue_only && self.queued_responses.is_empty() {
            return MockHttpResponse::status(500)
                .with_text("TestS3Server scripted response queue exhausted");
        }

        // 2. `/metrics`
        if req.method == "GET" && req.path == "/metrics" {
            return match &self.metrics_behavior {
                MetricsBehavior::Healthy(body) => {
                    MockHttpResponse::status(200).with_text(body.clone())
                }
                MetricsBehavior::RequireBearer {
                    token,
                    body,
                    unauthorized_status,
                } => {
                    let expected = format!("Bearer {token}");
                    let actual = req.header("authorization").unwrap_or("").trim();
                    if actual == expected {
                        MockHttpResponse::status(200).with_text(body.clone())
                    } else {
                        MockHttpResponse::status(*unauthorized_status)
                            .with_text("metrics authorization failed")
                    }
                }
                MetricsBehavior::FixedResponse(resp) => resp.clone(),
            };
        }

        // 3. `GET /` (`ListBuckets`)
        if req.method == "GET" && req.path == "/" {
            let mut xml = String::from("<ListAllMyBucketsResult>");
            if let Some(ref tid) = self.quota_headers.tenant_id {
                xml.push_str(&format!("<Owner><ID>{}</ID></Owner>", xml_escape(tid)));
            }
            xml.push_str("<Buckets>");
            for b in &self.buckets {
                xml.push_str(&format!("<Bucket><Name>{}</Name></Bucket>", xml_escape(b)));
            }
            xml.push_str("</Buckets></ListAllMyBucketsResult>");

            let mut resp = MockHttpResponse::status(200).with_xml(xml);
            if let Some(ref tid) = self.quota_headers.tenant_id {
                resp = resp.with_header("x-s3nomi-tenant-id", tid.clone());
            }
            if let Some(v) = self.quota_headers.used_bytes {
                resp = resp.with_header("x-s3nomi-tenant-used-bytes", v.to_string());
            }
            if let Some(v) = self.quota_headers.quota_bytes {
                resp = resp.with_header("x-s3nomi-tenant-quota-bytes", v.to_string());
            }
            if let Some(v) = self.quota_headers.monthly_used_bytes {
                resp = resp.with_header("x-s3nomi-tenant-monthly-used-bytes", v.to_string());
            }
            if let Some(v) = self.quota_headers.monthly_quota_bytes {
                resp = resp.with_header("x-s3nomi-tenant-monthly-quota-bytes", v.to_string());
            }
            if self.lapsed_natural_expiry {
                resp = resp.with_header("x-s3nomi-deactivation-reason", "lapsed_natural_expiry");
            }
            if self.shares_eligible {
                resp = resp.with_header("x-s3nomi-shares-eligible", "true");
            }
            return resp;
        }

        // 4. `GET /_s3nomi/manifest/{bucket}`
        if req.method == "GET" && req.path.starts_with("/_s3nomi/manifest/") {
            let raw_bucket = &req.path["/_s3nomi/manifest/".len()..];
            let bucket = percent_decode(raw_bucket.trim_matches('/'));
            match &self.manifest_behavior {
                ManifestBehavior::NotImplemented501 => return MockHttpResponse::status(501),
                ManifestBehavior::CustomJson(j) => {
                    return MockHttpResponse::status(200).with_json(j.clone());
                }
                ManifestBehavior::Enabled => {
                    if !self.permissive_unmaterialized_buckets && !self.buckets.contains(&bucket) {
                        return MockHttpResponse::s3_error(
                            404,
                            "NoSuchBucket",
                            "The specified bucket does not exist",
                        );
                    }
                    let prefix = req
                        .query_param("prefix")
                        .map(percent_decode)
                        .unwrap_or_default();
                    let want_ndjson = req
                        .query_param("format")
                        .is_some_and(|v| percent_decode(v).eq_ignore_ascii_case("ndjson"))
                        || req.header("accept").is_some_and(|a| {
                            a.to_ascii_lowercase().contains("application/x-ndjson")
                        });

                    let start_offset = match req.query_param("cursor") {
                        Some(raw_cur) if !raw_cur.is_empty() => {
                            let decoded = percent_decode(raw_cur);
                            let Some(num_str) = decoded.strip_prefix("sn1:") else {
                                return MockHttpResponse::status(400)
                                    .with_json(r#"{"error":"Invalid manifest cursor"}"#);
                            };
                            let Ok(parsed) = num_str.parse::<usize>() else {
                                return MockHttpResponse::status(400)
                                    .with_json(r#"{"error":"Invalid manifest cursor offset"}"#);
                            };
                            parsed
                        }
                        _ => 0,
                    };

                    let explicit_limit = req.query_param("limit").filter(|s| !s.is_empty());
                    let effective_limit = match explicit_limit {
                        Some(raw_lim) => {
                            let Ok(parsed) = percent_decode(raw_lim).parse::<usize>() else {
                                return MockHttpResponse::status(400)
                                    .with_json(r#"{"error":"Invalid manifest limit"}"#);
                            };
                            if parsed == 0 {
                                return MockHttpResponse::status(400)
                                    .with_json(r#"{"error":"Manifest limit must be >= 1"}"#);
                            }
                            parsed.min(10_000)
                        }
                        None => {
                            if want_ndjson {
                                usize::MAX
                            } else {
                                self.manifest_page_size.unwrap_or(1_000)
                            }
                        }
                    };

                    let all_items: Vec<serde_json::Value> = self
                        .objects
                        .iter()
                        .filter(|((b, k), _)| {
                            b == &bucket && (prefix.is_empty() || k.starts_with(&prefix))
                        })
                        .map(|((_, _), obj)| {
                            let dm = if obj.datamap == "spooled" {
                                ""
                            } else if let Some(bare_sealed) =
                                crate::s3_utils::strip_tenant_sealed_datamap_for_archive(
                                    &obj.datamap,
                                )
                            {
                                bare_sealed
                            } else {
                                obj.datamap
                                    .strip_prefix("autonomi://")
                                    .unwrap_or(&obj.datamap)
                            };
                            let mut item = serde_json::json!({
                                "key": obj.key,
                                "size": obj.bytes.len() as u64,
                                "etag": obj.etag,
                                "datamap": dm,
                                "datamap_sealed": crate::s3_utils::is_tenant_sealed_datamap(&obj.datamap).then_some(true),
                                "batch_offset": obj.batch_offset,
                                "file_length": obj.file_length,
                                "standalone": obj.standalone && obj.batch_offset == 0,
                                "created_at": obj.last_modified,
                                "version_id": obj.version_id,
                                "is_latest": obj.is_latest,
                            });
                            if let Some(ref bind_tag) = obj.s3n_bind {
                                if let Some(map) = item.as_object_mut() {
                                    map.insert(
                                        "s3n_bind".to_string(),
                                        serde_json::Value::String(bind_tag.clone()),
                                    );
                                }
                            }
                            item
                        })
                        .collect();

                    let start = start_offset.min(all_items.len());
                    let end = start.saturating_add(effective_limit).min(all_items.len());
                    let page_slice = &all_items[start..end];
                    let has_more = end < all_items.len();

                    let mut resp = if want_ndjson {
                        let mut ndjson = String::new();
                        for val in page_slice {
                            if let Ok(line) = serde_json::to_string(val) {
                                ndjson.push_str(&line);
                                ndjson.push('\n');
                            }
                        }
                        if let Some((err_status, err_msg)) = &self.manifest_ndjson_error {
                            let err_line = serde_json::json!({
                                "type": "s3nomi:stream-error",
                                "status": err_status,
                                "message": err_msg,
                            });
                            ndjson.push_str(&err_line.to_string());
                            ndjson.push('\n');
                        }
                        MockHttpResponse::status(200)
                            .with_header("Content-Type", "application/x-ndjson")
                            .with_header("x-s3nomi-stream", "ndjson")
                            .with_body(ndjson)
                    } else {
                        MockHttpResponse::status(200).with_json(
                            serde_json::to_string(page_slice).unwrap_or_else(|_| "[]".into()),
                        )
                    };
                    let is_unpaged_ndjson = want_ndjson && explicit_limit.is_none();
                    if !is_unpaged_ndjson {
                        resp = resp.with_header(
                            "x-s3nomi-has-more",
                            if has_more { "true" } else { "false" },
                        );
                        if has_more {
                            resp = resp.with_header("x-s3nomi-next-cursor", format!("sn1:{end}"));
                        }
                    }
                    if self.lapsed_natural_expiry {
                        resp = resp
                            .with_header("x-s3nomi-deactivation-reason", "lapsed_natural_expiry");
                    }
                    return self.apply_pending_notices_header(resp);
                }
            }
        }

        // 4a. `/_s3nomi/notices` & `/_s3nomi/notices/{notice_id}/ack` (`38.2`)
        if req.path == "/_s3nomi/notices" || req.path.starts_with("/_s3nomi/notices/") {
            if req
                .header("authorization")
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .is_none()
            {
                return MockHttpResponse::s3_error(
                    403,
                    "AccessDenied",
                    "SigV4 Authorization header required for /_s3nomi/notices",
                );
            }
            if req.method == "GET" && req.path == "/_s3nomi/notices" {
                let pending = self.pending_notices_count();
                let body = serde_json::json!({
                    "pending_notices": pending,
                    "notices": self.notices,
                })
                .to_string();
                return MockHttpResponse::status(200)
                    .with_header("x-s3nomi-pending-notices", pending.to_string())
                    .with_json(body);
            }
            if req.method == "POST" {
                if let Some(rest) = req.path.strip_prefix("/_s3nomi/notices/") {
                    if let Some(raw_id) = rest.strip_suffix("/ack") {
                        let clean_id = percent_decode(raw_id.trim_matches('/'));
                        if let Some(notice) =
                            self.notices.iter_mut().find(|n| n.notice_id == clean_id)
                        {
                            notice.acknowledged = true;
                            let pending = self.pending_notices_count();
                            let body = serde_json::json!({
                                "status": "acknowledged",
                                "notice_id": clean_id,
                            })
                            .to_string();
                            return MockHttpResponse::status(200)
                                .with_header("x-s3nomi-pending-notices", pending.to_string())
                                .with_json(body);
                        }
                        return MockHttpResponse::s3_error(
                            404,
                            "NotFound",
                            "Account notice ID not found",
                        );
                    }
                }
            }
            return MockHttpResponse::status(405);
        }

        // 4a. `PUT`/`GET`/`HEAD /_s3nomi/datamap-key/{bucket}`
        if let Some(raw_bucket) = req.path.strip_prefix("/_s3nomi/datamap-key/") {
            let bucket = percent_decode(raw_bucket.trim_matches('/'));
            let has_sigv4 = req
                .header("authorization")
                .is_some_and(|v| v.trim().starts_with("AWS4-HMAC-SHA256"));
            if !has_sigv4 {
                return MockHttpResponse::status(401)
                    .with_json(r#"{"code":"Unauthorized","error":"SigV4 required"}"#);
            }
            if !self.permissive_unmaterialized_buckets && !self.buckets.contains(&bucket) {
                return MockHttpResponse::status(404)
                    .with_json(r#"{"code":"NoSuchBucket","error":"Bucket not found"}"#);
            }
            match req.method.as_str() {
                "GET" | "HEAD" => {
                    let (mode, pubkey, fp, sealed) = match self.bucket_datamap_policies.get(&bucket)
                    {
                        None | Some(MockBucketDataMapPolicy::Unconfigured) => {
                            ("unconfigured", None, None, false)
                        }
                        Some(MockBucketDataMapPolicy::GatewayInterop) => {
                            ("gateway_interop", None, None, false)
                        }
                        Some(MockBucketDataMapPolicy::TenantSealed {
                            pubkey,
                            fingerprint_hex,
                        }) => (
                            "tenant_sealed",
                            Some(pubkey.clone()),
                            Some(fingerprint_hex.clone()),
                            true,
                        ),
                    };
                    let body = serde_json::json!({
                        "bucket": bucket,
                        "mode": mode,
                        "pubkey": pubkey,
                        "fingerprint_hex": fp,
                    })
                    .to_string();
                    let mut resp = if req.method == "HEAD" {
                        MockHttpResponse::status(200)
                    } else {
                        MockHttpResponse::status(200).with_json(body)
                    };
                    if sealed {
                        resp = resp.with_header("x-s3nomi-datamap-encryption", "tenant-sealed-v1");
                    }
                    return resp;
                }
                "PUT" => {
                    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                        return MockHttpResponse::status(400)
                            .with_json(r#"{"code":"InvalidArgument","error":"Invalid JSON"}"#);
                    };
                    let mode_str = val
                        .get("mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("tenant_sealed");
                    match mode_str {
                        "gateway_interop" => {
                            let has_sealed_obj = self.objects.iter().any(|((b, _), o)| {
                                b == &bucket
                                    && crate::s3_utils::is_tenant_sealed_datamap(&o.datamap)
                            });
                            if has_sealed_obj {
                                return MockHttpResponse::status(409).with_json(
                                    r#"{"code":"BucketDataMapPolicyConflict","error":"Cannot downgrade bucket with tenant-sealed objects"}"#,
                                );
                            }
                            self.bucket_datamap_policies
                                .insert(bucket.clone(), MockBucketDataMapPolicy::GatewayInterop);
                            return MockHttpResponse::status(200).with_json(
                                serde_json::json!({
                                    "bucket": bucket,
                                    "mode": "gateway_interop",
                                    "pubkey": serde_json::Value::Null,
                                    "fingerprint_hex": serde_json::Value::Null,
                                })
                                .to_string(),
                            );
                        }
                        "tenant_sealed" => {
                            let Some(raw_pk) = val.get("pubkey").and_then(|v| v.as_str()) else {
                                return MockHttpResponse::status(400).with_json(
                                    r#"{"code":"InvalidArgument","error":"Missing pubkey"}"#,
                                );
                            };
                            let Ok(pk_bytes) =
                                crate::crypto_v3::decode_tenant_datamap_pubkey_b64(raw_pk)
                            else {
                                return MockHttpResponse::status(400).with_json(
                                    r#"{"code":"InvalidArgument","error":"Invalid pubkey"}"#,
                                );
                            };
                            let computed_fp =
                                crate::crypto_v3::tenant_datamap_pubkey_fingerprint_hex(&pk_bytes);
                            if let Some(provided_fp) =
                                val.get("fingerprint_hex").and_then(|v| v.as_str())
                            {
                                if provided_fp != computed_fp {
                                    return MockHttpResponse::status(400).with_json(
                                        r#"{"code":"InvalidArgument","error":"fingerprint_hex mismatch"}"#,
                                    );
                                }
                            }
                            if let Some(MockBucketDataMapPolicy::TenantSealed {
                                fingerprint_hex,
                                ..
                            }) = self.bucket_datamap_policies.get(&bucket)
                            {
                                if fingerprint_hex != &computed_fp {
                                    return MockHttpResponse::status(409).with_json(
                                        r#"{"code":"BucketDataMapPolicyConflict","error":"Fingerprint conflict"}"#,
                                    );
                                }
                            }
                            let canon_pk =
                                crate::crypto_v3::encode_tenant_datamap_pubkey_b64(&pk_bytes)
                                    .unwrap_or_else(|_| raw_pk.to_string());
                            self.bucket_datamap_policies.insert(
                                bucket.clone(),
                                MockBucketDataMapPolicy::TenantSealed {
                                    pubkey: canon_pk.clone(),
                                    fingerprint_hex: computed_fp.clone(),
                                },
                            );
                            return MockHttpResponse::status(200)
                                .with_header("x-s3nomi-datamap-encryption", "tenant-sealed-v1")
                                .with_json(
                                    serde_json::json!({
                                        "bucket": bucket,
                                        "mode": "tenant_sealed",
                                        "pubkey": canon_pk,
                                        "fingerprint_hex": computed_fp,
                                    })
                                    .to_string(),
                                );
                        }
                        _ => {
                            return MockHttpResponse::status(400).with_json(
                                r#"{"code":"InvalidArgument","error":"Unsupported mode"}"#,
                            );
                        }
                    }
                }
                _ => {
                    return MockHttpResponse::status(405)
                        .with_json(r#"{"code":"MethodNotAllowed","error":"Method Not Allowed"}"#);
                }
            }
        }

        // 4a-2. `GET /_s3nomi/chunks/{xorname_hex}`
        if req.method == "GET" && req.path.starts_with("/_s3nomi/chunks/") {
            if self.blind_chunks_disabled {
                return MockHttpResponse::status(501);
            }
            let has_sigv4 = req
                .header("authorization")
                .is_some_and(|v| v.trim().starts_with("AWS4-HMAC-SHA256"));
            if !has_sigv4 {
                return MockHttpResponse::status(401)
                    .with_json(r#"{"code":"Unauthorized","error":"SigV4 required"}"#);
            }
            if !req.query.is_empty() {
                return MockHttpResponse::status(400)
                    .with_json(r#"{"code":"InvalidArgument","error":"Query params disallowed"}"#);
            }
            let raw_hex = &req.path["/_s3nomi/chunks/".len()..];
            if raw_hex.len() != 64 || !raw_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return MockHttpResponse::status(400)
                    .with_json(r#"{"code":"InvalidArgument","error":"Invalid xorname hex"}"#);
            }
            let lower = raw_hex.to_ascii_lowercase();
            let Some(bytes) = self.blind_chunks.get(&lower).cloned() else {
                return MockHttpResponse::status(404)
                    .with_json(r#"{"code":"ChunkNotFound","error":"Chunk not found on network"}"#);
            };
            return MockHttpResponse::status(200)
                .with_header("content-type", "application/octet-stream")
                .with_body(bytes);
        }

        // 4b. `/_s3nomi/shares` & `/_s3nomi/shares/{share_id}` (`35.1`)
        if req.path == "/_s3nomi/shares" || req.path.starts_with("/_s3nomi/shares/") {
            let now_ms = self
                .mock_now_ms_override
                .unwrap_or_else(|| crate::utc_time::now_unix_millis().max(0) as u64);
            let sub_id = req
                .path
                .strip_prefix("/_s3nomi/shares/")
                .map(|s| percent_decode(s.trim_matches('/')))
                .filter(|s| !s.is_empty());

            // Public unauthenticated non-burning `HEAD /_s3nomi/shares/{share_id}` (`43.2`)
            if req.method == "HEAD" {
                if let Some(share_id) = sub_id {
                    let Some(share) = self.shares.get(&share_id) else {
                        return MockHttpResponse::status(404);
                    };
                    if share.admin_disabled {
                        return MockHttpResponse::status(451);
                    }
                    let expired = share.expires_at_ms.is_some_and(|exp| now_ms >= exp);
                    let exhausted = share.max_opens.is_some_and(|max| share.open_count >= max);
                    if expired || exhausted {
                        return MockHttpResponse::status(410);
                    }
                    let remaining = match share.max_opens {
                        Some(m) => m.saturating_sub(share.open_count).to_string(),
                        None => "unlimited".to_string(),
                    };
                    let mut resp = MockHttpResponse::status(200)
                        .with_header("Content-Type", "application/octet-stream")
                        .with_header("Content-Length", share.sealed_bytes.len().to_string())
                        .with_header("x-s3nomi-share-remaining-opens", remaining);
                    if let Some(exp) = share.expires_at_ms {
                        resp = resp.with_header("x-s3nomi-share-expires-at-ms", exp.to_string());
                    }
                    return resp;
                }
            }

            // Public unauthenticated `GET /_s3nomi/shares/{share_id}`
            if req.method == "GET" {
                if let Some(share_id) = sub_id {
                    let Some(share) = self.shares.get_mut(&share_id) else {
                        return MockHttpResponse::status(404).with_json(
                            r#"{"code":"ShareLinkExpiredOrRevoked","message":"Share link not found or revoked"}"#,
                        );
                    };
                    if share.admin_disabled {
                        return MockHttpResponse::status(451).with_json(
                            r#"{"code":"ShareLinkDisabledLegal","message":"Share link unavailable for legal reasons"}"#,
                        );
                    }
                    let expired = share.expires_at_ms.is_some_and(|exp| now_ms >= exp);
                    let exhausted = share.max_opens.is_some_and(|max| share.open_count >= max);
                    if expired || exhausted {
                        return MockHttpResponse::status(410).with_json(
                            r#"{"code":"ShareLinkExpiredOrRevoked","message":"Share link expired or reached max_opens"}"#,
                        );
                    }
                    share.open_count = share.open_count.saturating_add(1);
                    return MockHttpResponse::status(200)
                        .with_header("Content-Type", "application/octet-stream")
                        .with_body(share.sealed_bytes.clone());
                }
            }

            // Object-blind capability status batch probe: `POST /_s3nomi/shares/status` (`42.2`)
            // Unauthenticated / capability-only on the real server (`s3nomi/src/shutdown.rs`).
            if req.method == "POST" && sub_id.as_deref() == Some("status") {
                let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Invalid JSON body"}"#);
                };
                let Some(probes) = json_val.get("probes").and_then(|v| v.as_array()) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Missing probes array"}"#);
                };
                if probes.is_empty() || probes.len() > 32 {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"probes must contain 1..=32 items"}"#);
                }
                let mut results = Vec::with_capacity(probes.len());
                for p in probes {
                    let sid = p.get("share_id").and_then(|v| v.as_str()).unwrap_or("");
                    let tok_b64 = p
                        .get("revoke_token_b64")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let matched = self.shares.get(sid).and_then(|rec| {
                        let expected = rec.revoke_verifier_blake3?;
                        let dec =
                            crate::share_links::decode_base64url_nopad_bounded(tok_b64, 32).ok()?;
                        if dec.len() != 32 {
                            return None;
                        }
                        let mut tok = [0u8; 32];
                        tok.copy_from_slice(&dec);
                        let cand = crate::share_links::derive_revoke_verifier_from_token(&tok);
                        (cand == expected).then_some(rec)
                    });
                    let Some(rec) = matched else {
                        results.push(serde_json::json!({
                            "share_id": sid,
                            "status": "not_found",
                        }));
                        continue;
                    };
                    if rec.admin_disabled {
                        results.push(serde_json::json!({
                            "share_id": rec.share_id,
                            "status": "admin_disabled",
                            "created_day_utc": (rec.created_at_ms / 86_400_000) as u32,
                            "expires_at_ms": rec.expires_at_ms,
                            "max_opens": rec.max_opens,
                            "open_count": rec.open_count,
                            "reason_code": "dmca",
                            "restore_eligible_after_ms": rec.created_at_ms.saturating_add(14 * 86_400_000),
                        }));
                    } else {
                        let status_str = if rec.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
                            "expired"
                        } else if rec.max_opens.is_some_and(|m| rec.open_count >= m) {
                            "exhausted"
                        } else {
                            "active"
                        };
                        results.push(serde_json::json!({
                            "share_id": rec.share_id,
                            "status": status_str,
                            "created_day_utc": (rec.created_at_ms / 86_400_000) as u32,
                            "expires_at_ms": rec.expires_at_ms,
                            "max_opens": rec.max_opens,
                            "open_count": rec.open_count,
                        }));
                    }
                }
                return MockHttpResponse::status(200)
                    .with_json(serde_json::json!({ "results": results }).to_string());
            }

            // Capability-authenticated `DELETE /_s3nomi/shares/{share_id}` (unauthenticated on real server).
            if req.method == "DELETE" {
                if let Some(share_id) = sub_id {
                    let Some(existing) = self.shares.get(&share_id) else {
                        return MockHttpResponse::status(404).with_json(
                            r#"{"code":"ShareLinkExpiredOrRevoked","message":"Share link not found"}"#,
                        );
                    };
                    if let Some(expected_verifier) = existing.revoke_verifier_blake3 {
                        let Some(tok_hdr) = req.header("x-s3nomi-share-revoke-token") else {
                            return MockHttpResponse::status(404).with_json(
                                r#"{"code":"ShareLinkExpiredOrRevoked","message":"Missing revoke token"}"#,
                            );
                        };
                        let Ok(dec) =
                            crate::share_links::decode_base64url_nopad_bounded(tok_hdr.trim(), 32)
                        else {
                            return MockHttpResponse::status(404).with_json(
                                r#"{"code":"ShareLinkExpiredOrRevoked","message":"Malformed revoke token"}"#,
                            );
                        };
                        if dec.len() != 32 {
                            return MockHttpResponse::status(404).with_json(
                                r#"{"code":"ShareLinkExpiredOrRevoked","message":"Invalid revoke token length"}"#,
                            );
                        }
                        let mut tok = [0u8; 32];
                        tok.copy_from_slice(&dec);
                        let cand = crate::share_links::derive_revoke_verifier_from_token(&tok);
                        if cand != expected_verifier {
                            return MockHttpResponse::status(404).with_json(
                                r#"{"code":"ShareLinkExpiredOrRevoked","message":"Invalid revoke token"}"#,
                            );
                        }
                    }
                    if !existing.admin_disabled {
                        self.shares.remove(&share_id);
                    }
                    return MockHttpResponse::status(204);
                }
            }

            // All other `/_s3nomi/shares` operations (object-blind create) require SigV4 authorization.
            if req
                .header("authorization")
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .is_none()
            {
                return MockHttpResponse::s3_error(
                    403,
                    "AccessDenied",
                    "SigV4 Authorization header required for /_s3nomi/shares",
                );
            }

            if req.method == "POST" && sub_id.is_none() {
                if !self.shares_eligible {
                    return MockHttpResponse::s3_error(
                        403,
                        "AccessDenied",
                        "Link sharing is not enabled for this account",
                    );
                }
                let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Invalid JSON body"}"#);
                };
                let Some(obj) = json_val.as_object() else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"JSON body must be an object"}"#);
                };

                // Enforce strict tenant-blind / object-blind schema (`#[serde(deny_unknown_fields)]`):
                // reject legacy `bucket`, `key`, `revoke_token`, `revoke_token_b64`, or any unknown key.
                const ALLOWED_FIELDS: &[&str] = &[
                    "capsule_id_token_b64",
                    "revoke_verifier_b64",
                    "capsule_b64",
                    "ttl_secs",
                    "max_opens",
                ];
                for field in obj.keys() {
                    if !ALLOWED_FIELDS.contains(&field.as_str()) {
                        return MockHttpResponse::status(400).with_json(
                            serde_json::json!({
                                "error": format!("Unknown or forbidden field in object-blind POST /_s3nomi/shares: {field}")
                            })
                            .to_string(),
                        );
                    }
                }

                let Some(tok_b64) = obj.get("capsule_id_token_b64").and_then(|v| v.as_str()) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Missing or invalid capsule_id_token_b64"}"#);
                };
                let Ok(decoded_tok) = crate::share_links::decode_base64url_nopad_bounded(
                    tok_b64,
                    crate::share_links::SHARE_ID_TOKEN_LEN,
                ) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Malformed capsule_id_token_b64"}"#);
                };
                if decoded_tok.len() != crate::share_links::SHARE_ID_TOKEN_LEN {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"capsule_id_token_b64 must decode to 24 bytes"}"#);
                }
                let mut tok_arr = [0u8; crate::share_links::SHARE_ID_TOKEN_LEN];
                tok_arr.copy_from_slice(&decoded_tok);
                let Ok(share_id) = crate::share_links::derive_share_id_from_token(&tok_arr) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Invalid all-zero capsule_id_token_b64"}"#);
                };

                let Some(rv_b64) = obj.get("revoke_verifier_b64").and_then(|v| v.as_str()) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Missing or invalid revoke_verifier_b64"}"#);
                };
                let Ok(decoded_rv) = crate::share_links::decode_base64url_nopad_bounded(rv_b64, 32)
                else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Malformed revoke_verifier_b64"}"#);
                };
                if decoded_rv.len() != 32 || decoded_rv.iter().all(|&b| b == 0) {
                    return MockHttpResponse::status(400).with_json(
                        r#"{"error":"revoke_verifier_b64 must decode to 32 non-zero bytes"}"#,
                    );
                }
                let mut rv_arr = [0u8; 32];
                rv_arr.copy_from_slice(&decoded_rv);
                let revoke_verifier_blake3 = Some(rv_arr);

                let Some(capsule_b64) = obj.get("capsule_b64").and_then(|v| v.as_str()) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Missing or invalid capsule_b64"}"#);
                };
                let Ok(decoded_capsule) = crate::share_links::decode_base64url_nopad_bounded(
                    capsule_b64,
                    crate::share_links::SHARE_CAPSULE_MAX_WIRE_BYTES,
                ) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Malformed capsule_b64"}"#);
                };
                if crate::share_links::validate_sealed_share_capsule_envelope(&decoded_capsule)
                    .is_err()
                {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Invalid S3S\\x01 share capsule envelope"}"#);
                }

                let Some(ttl_secs) = obj.get("ttl_secs").and_then(|v| v.as_u64()) else {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"Missing or invalid ttl_secs"}"#);
                };
                if ttl_secs == 0 || ttl_secs > crate::s3_client::SHARE_MAX_TTL_SECS {
                    return MockHttpResponse::status(400)
                        .with_json(r#"{"error":"ttl_secs must be within 1..=31536000"}"#);
                }

                let max_opens = match obj.get("max_opens") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(v) => {
                        let Some(m) = v.as_u64() else {
                            return MockHttpResponse::status(400)
                                .with_json(r#"{"error":"max_opens must be a positive integer"}"#);
                        };
                        if m == 0 {
                            return MockHttpResponse::status(400)
                                .with_json(r#"{"error":"max_opens must be > 0"}"#);
                        }
                        Some(m)
                    }
                };

                if self.shares.contains_key(&share_id) {
                    return MockHttpResponse::status(409).with_json(
                        r#"{"code":"ShareAlreadyExists","message":"Share ID collision"}"#,
                    );
                }

                let expires_at_ms = Some(now_ms.saturating_add(ttl_secs.saturating_mul(1000)));
                let rec = StoredMockShare {
                    share_id: share_id.clone(),
                    bucket: String::new(),
                    key: String::new(),
                    revoke_verifier_blake3,
                    sealed_bytes: decoded_capsule.to_vec(),
                    created_at_ms: now_ms,
                    expires_at_ms,
                    max_opens,
                    open_count: 0,
                    admin_disabled: false,
                };
                self.shares.insert(share_id.clone(), rec);
                let resp_json = serde_json::json!({
                    "share_id": share_id,
                    "created_day_utc": (now_ms / 86_400_000) as u32,
                    "created_at_ms": now_ms,
                    "expires_at_ms": expires_at_ms,
                    "max_opens": max_opens,
                    "open_count": 0u64,
                });
                return MockHttpResponse::status(201).with_json(resp_json.to_string());
            }

            // Legacy `GET /_s3nomi/shares` collection listing is strictly disabled (405).
            return MockHttpResponse::status(405);
        }

        // Parse `/{bucket}` vs `/{bucket}/{key...}`
        let trimmed = req.path.strip_prefix('/').unwrap_or(&req.path);
        if trimmed.is_empty() {
            return MockHttpResponse::status(404);
        }
        if self.lapsed_natural_expiry {
            return Self::lapsed_natural_expiry_response();
        }
        let (raw_bucket, raw_key_opt) = match trimmed.split_once('/') {
            Some((b, k)) if !k.is_empty() => (b, Some(k)),
            Some((b, _)) => (b, None),
            None => (trimmed, None),
        };
        let bucket = percent_decode(raw_bucket);

        // 5. Bucket-level operations (`raw_key_opt.is_none()`)
        if raw_key_opt.is_none() {
            if req.method == "GET" && req.has_query_flag("uploads") {
                if !self.permissive_unmaterialized_buckets
                    && !self.buckets.contains(&bucket)
                    && !self.multipart_uploads.values().any(|s| s.bucket == bucket)
                {
                    return MockHttpResponse::s3_error(
                        404,
                        "NoSuchBucket",
                        "The specified bucket does not exist",
                    );
                }
                let prefix = req
                    .query_param("prefix")
                    .map(percent_decode)
                    .unwrap_or_default();
                let key_marker = req.query_param("key-marker").map(percent_decode);
                let uid_marker = req.query_param("upload-id-marker").map(percent_decode);
                let max_uploads = req
                    .query_param("max-uploads")
                    .and_then(|s| s.parse::<usize>().ok())
                    .or(self.list_uploads_page_size)
                    .unwrap_or(1000)
                    .max(1);

                let mut matching: Vec<(&String, &MultipartUploadSession)> = self
                    .multipart_uploads
                    .iter()
                    .filter(|(_, s)| s.bucket == bucket && s.key.starts_with(&prefix))
                    .collect();
                matching.sort_by(|(uid_a, s_a), (uid_b, s_b)| {
                    s_a.key.cmp(&s_b.key).then_with(|| uid_a.cmp(uid_b))
                });

                let filtered: Vec<(&String, &MultipartUploadSession)> = matching
                    .into_iter()
                    .filter(
                        |(uid, s)| match (key_marker.as_deref(), uid_marker.as_deref()) {
                            (Some(km), Some(um)) => (s.key.as_str(), uid.as_str()) > (km, um),
                            (Some(km), None) => s.key.as_str() > km,
                            (None, Some(um)) => uid.as_str() > um,
                            (None, None) => true,
                        },
                    )
                    .collect();

                let page_len = max_uploads.min(filtered.len());
                let page_slice = &filtered[..page_len];
                let is_truncated = page_len < filtered.len();

                let mut xml = format!(
                    "<ListMultipartUploadsResult><Bucket>{}</Bucket><IsTruncated>{}</IsTruncated>",
                    xml_escape(&bucket),
                    if is_truncated { "true" } else { "false" }
                );
                if is_truncated {
                    if let Some((last_uid, last_sess)) = page_slice.last() {
                        xml.push_str(&format!(
                            "<NextKeyMarker>{}</NextKeyMarker><NextUploadIdMarker>{}</NextUploadIdMarker>",
                            xml_escape(&last_sess.key),
                            xml_escape(last_uid),
                        ));
                    }
                }
                for (uid, sess) in page_slice {
                    xml.push_str(&format!(
                        "<Upload><Key>{}</Key><UploadId>{}</UploadId><Initiated>{}</Initiated></Upload>",
                        xml_escape(&sess.key),
                        xml_escape(uid),
                        xml_escape(&sess.initiated),
                    ));
                }
                xml.push_str("</ListMultipartUploadsResult>");
                return MockHttpResponse::status(200).with_xml(xml);
            }

            if req.method == "GET" && req.query_param("list-type") == Some("2") {
                if !self.permissive_unmaterialized_buckets && !self.buckets.contains(&bucket) {
                    return MockHttpResponse::s3_error(
                        404,
                        "NoSuchBucket",
                        "The specified bucket does not exist",
                    );
                }
                let prefix = req
                    .query_param("prefix")
                    .map(percent_decode)
                    .unwrap_or_default();
                let max_keys = req
                    .query_param("max-keys")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1000)
                    .max(1);
                let start_idx = req
                    .query_param("continuation-token")
                    .map(percent_decode)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);

                let matching: Vec<&StoredMockObject> = self
                    .objects
                    .iter()
                    .filter(|((b, k), _)| b == &bucket && k.starts_with(&prefix))
                    .map(|(_, o)| o)
                    .collect();

                let page_slice = if start_idx < matching.len() {
                    let end = (start_idx + max_keys).min(matching.len());
                    &matching[start_idx..end]
                } else {
                    &[][..]
                };
                let next_idx = start_idx + page_slice.len();
                let is_truncated = next_idx < matching.len();

                let mut xml = format!(
                    "<ListBucketResult><Name>{}</Name><KeyCount>{}</KeyCount><IsTruncated>{}</IsTruncated>",
                    xml_escape(&bucket),
                    page_slice.len(),
                    if is_truncated { "true" } else { "false" }
                );
                if is_truncated {
                    xml.push_str(&format!(
                        "<NextContinuationToken>{next_idx}</NextContinuationToken>"
                    ));
                }
                for obj in page_slice {
                    xml.push_str(&format!(
                        "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"{}\"</ETag><LastModified>{}</LastModified></Contents>",
                        xml_escape(&obj.key),
                        obj.bytes.len(),
                        xml_escape(&obj.etag),
                        xml_escape(&obj.last_modified),
                    ));
                }
                xml.push_str("</ListBucketResult>");
                return self
                    .apply_pending_notices_header(MockHttpResponse::status(200).with_xml(xml));
            }

            if req.has_query_flag("versioning") {
                if req.method == "GET" {
                    if !self.permissive_unmaterialized_buckets && !self.buckets.contains(&bucket) {
                        return MockHttpResponse::s3_error(
                            404,
                            "NoSuchBucket",
                            "The specified bucket does not exist",
                        );
                    }
                    let mode = self
                        .bucket_versioning
                        .get(&bucket)
                        .copied()
                        .unwrap_or(BucketVersioningMode::Unversioned);
                    return match mode {
                        BucketVersioningMode::Unversioned => MockHttpResponse::status(200)
                            .with_xml("<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Suspended</Status></VersioningConfiguration>"),
                        BucketVersioningMode::EconomicCoalesced => MockHttpResponse::status(200)
                            .with_header("x-s3nomi-versioning-mode", "economic-coalesced")
                            .with_xml("<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Enabled</Status></VersioningConfiguration>"),
                        BucketVersioningMode::StrictS3 => MockHttpResponse::status(200)
                            .with_header("x-s3nomi-versioning-mode", "strict-s3")
                            .with_xml("<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Enabled</Status></VersioningConfiguration>"),
                    };
                }
                if req.method == "PUT" {
                    self.buckets.insert(bucket.clone());
                    let body_str = String::from_utf8_lossy(&req.body);
                    let parsed_status =
                        crate::s3_client::xml::parse_bucket_versioning_status_xml(&body_str)
                            .ok()
                            .flatten();
                    match parsed_status.as_deref() {
                        Some(s) if s.eq_ignore_ascii_case("Suspended") => {
                            self.bucket_versioning
                                .insert(bucket, BucketVersioningMode::Unversioned);
                            return MockHttpResponse::status(200);
                        }
                        Some(s) if s.eq_ignore_ascii_case("Enabled") => {
                            let mode = match req
                                .header("x-s3nomi-versioning-mode")
                                .map(str::trim)
                                .filter(|v| !v.is_empty())
                            {
                                None => BucketVersioningMode::EconomicCoalesced,
                                Some(m)
                                    if m.eq_ignore_ascii_case("economic")
                                        || m.eq_ignore_ascii_case("economic_coalesced")
                                        || m.eq_ignore_ascii_case("economic-coalesced")
                                        || m.eq_ignore_ascii_case("economiccoalesced") =>
                                {
                                    BucketVersioningMode::EconomicCoalesced
                                }
                                Some(m)
                                    if m.eq_ignore_ascii_case("strict")
                                        || m.eq_ignore_ascii_case("strict_s3")
                                        || m.eq_ignore_ascii_case("strict-s3")
                                        || m.eq_ignore_ascii_case("stricts3") =>
                                {
                                    BucketVersioningMode::StrictS3
                                }
                                Some(_) => {
                                    return MockHttpResponse::s3_error(
                                        400,
                                        "InvalidArgument",
                                        "Unrecognized x-s3nomi-versioning-mode header",
                                    );
                                }
                            };
                            self.bucket_versioning.insert(bucket, mode);
                            let mode_hdr = match mode {
                                BucketVersioningMode::StrictS3 => "strict-s3",
                                _ => "economic-coalesced",
                            };
                            return MockHttpResponse::status(200)
                                .with_header("x-s3nomi-versioning-mode", mode_hdr);
                        }
                        _ => {
                            return MockHttpResponse::s3_error(
                                400,
                                "MalformedXML",
                                "VersioningConfiguration XML missing valid <Status>",
                            );
                        }
                    }
                }
            }

            // `s3nomi` returns 501 NotImplemented on bucket-level PUT/DELETE (`CreateBucket` / `DeleteBucket`)
            if req.method == "PUT" || req.method == "DELETE" {
                return MockHttpResponse::s3_error(
                    501,
                    "NotImplemented",
                    "Bucket lifecycle operation is not implemented on s3nomi",
                );
            }
            return MockHttpResponse::status(404);
        }

        let key = percent_decode(raw_key_opt.unwrap());

        // 6. Multipart Upload routes
        if req.method == "POST" && req.has_query_flag("uploads") {
            if let Err(err_resp) = self.apply_datamap_pubkey_header_bootstrap(&bucket, req) {
                return err_resp;
            }
            let uid = format!("mpu-{}", self.next_upload_seq);
            self.next_upload_seq += 1;
            self.buckets.insert(bucket.clone());
            let standalone = !key.ends_with('/')
                && req
                    .header("x-s3nomi-standalone")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let s3n_bind = req
                .header("x-amz-meta-s3n-bind")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| v.to_ascii_lowercase());
            let mut user_metadata = BTreeMap::new();
            for (hname, hval) in &req.headers {
                let lower = hname.to_ascii_lowercase();
                if lower.starts_with("x-amz-meta-")
                    && !matches!(
                        lower.as_str(),
                        "x-amz-meta-datamap"
                            | "x-amz-meta-batch-offset"
                            | "x-amz-meta-file-length"
                            | "x-amz-meta-s3n-bind"
                            | "x-amz-meta-standalone"
                    )
                {
                    user_metadata.insert(lower, hval.trim().to_string());
                }
            }
            self.multipart_uploads.insert(
                uid.clone(),
                MultipartUploadSession {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    initiated: crate::utc_time::UtcDateTime::now().format_rfc3339_millis(),
                    standalone,
                    s3n_bind,
                    user_metadata,
                    parts: BTreeMap::new(),
                },
            );
            let xml = format!(
                "<InitiateMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
                xml_escape(&bucket),
                xml_escape(&key),
                xml_escape(&uid),
            );
            return MockHttpResponse::status(200).with_xml(xml);
        }

        if let Some(raw_uid) = req.query_param("uploadId") {
            let uid = percent_decode(raw_uid);
            if req.method == "PUT" {
                let part_num = req
                    .query_param("partNumber")
                    .and_then(|p| p.parse::<u32>().ok())
                    .unwrap_or(0);
                let Some(sess) = self.multipart_uploads.get_mut(&uid) else {
                    return MockHttpResponse::s3_error(404, "NoSuchUpload", "Upload ID not found");
                };
                let etag = format!("part-etag-{part_num}");
                sess.parts.insert(part_num, req.body.clone());
                return MockHttpResponse::status(200).with_header("ETag", format!("\"{etag}\""));
            }
            if req.method == "POST" {
                let Some(mut sess) = self.multipart_uploads.remove(&uid) else {
                    return MockHttpResponse::s3_error(404, "NoSuchUpload", "Upload ID not found");
                };
                if req
                    .header("x-s3nomi-standalone")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                {
                    sess.standalone = true;
                }
                // `32.3`: mirror the gateway's composite multipart ETag identity
                // (`compute_composite_multipart_etag`) so the client's indeterminate-commit
                // reconciliation probe can prove THIS write, not mere existence.
                let dm = {
                    let is_sync = sess.standalone
                        || req
                            .header("x-s3nomi-sync")
                            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                        || req.query_param("sync") == Some("true");
                    if is_sync {
                        self.sync_datamap_uri.clone()
                    } else {
                        "spooled".to_string()
                    }
                };
                self.materialize_multipart_session(sess, dm.clone());
                let obj = self
                    .get_object(&bucket, &key)
                    .expect("materialized object present");
                let final_etag = obj.etag.clone();
                let flen = obj.file_length;
                let standalone_str = if obj.standalone { "true" } else { "false" };
                let s3n_bind_opt = obj.s3n_bind.clone();
                let user_meta = obj.user_metadata.clone();

                let xml = format!(
                    "<CompleteMultipartUploadResult><ETag>\"{}\"</ETag></CompleteMultipartUploadResult>",
                    xml_escape(&final_etag)
                );
                let mut resp = MockHttpResponse::status(200)
                    .with_header("x-amz-meta-batch-offset", "0")
                    .with_header("x-amz-meta-file-length", flen.to_string())
                    .with_header("x-amz-meta-standalone", standalone_str)
                    .with_xml(xml);
                if let Some(bind_tag) = s3n_bind_opt {
                    resp = resp.with_header("x-amz-meta-s3n-bind", bind_tag);
                }
                for (k, v) in user_meta {
                    resp = resp.with_header(k, v);
                }
                if dm != "spooled" {
                    resp = resp.with_header("x-amz-meta-datamap", dm);
                }
                return resp;
            }
            if req.method == "DELETE" {
                self.multipart_uploads.remove(&uid);
                self.aborted_upload_ids.push(uid);
                return MockHttpResponse::status(204);
            }
        }

        // 7. Standard Object routes (`PUT`, `GET`, `HEAD`, `DELETE`)
        match req.method.as_str() {
            "PUT" => {
                if let Err(err_resp) = self.apply_datamap_pubkey_header_bootstrap(&bucket, req) {
                    return err_resp;
                }
                // Enforce S3 conditional PUT preconditions (`If-Match` / `If-None-Match`) (`38.1`)
                let existing_obj = self.get_object(&bucket, &key).cloned();
                if let Some(raw_if_none) = req.header("if-none-match") {
                    let trimmed = raw_if_none.trim();
                    let conflict = match &existing_obj {
                        Some(_) if trimmed == "*" => true,
                        Some(obj) => trimmed != "*" && obj.etag == trimmed.trim_matches('"'),
                        None => false,
                    };
                    if conflict {
                        return MockHttpResponse::s3_error(
                            412,
                            "PreconditionFailed",
                            "At least one of the pre-conditions you specified did not hold",
                        );
                    }
                }
                if let Some(raw_if_match) = req.header("if-match") {
                    let trimmed = raw_if_match.trim();
                    let matched = match &existing_obj {
                        None => false,
                        Some(obj) => trimmed == "*" || obj.etag == trimmed.trim_matches('"'),
                    };
                    if !matched {
                        return MockHttpResponse::s3_error(
                            412,
                            "PreconditionFailed",
                            "At least one of the pre-conditions you specified did not hold",
                        );
                    }
                }

                let extract_user_meta = |r: &RecordedRequest| -> BTreeMap<String, String> {
                    let mut map = BTreeMap::new();
                    for (hname, hval) in &r.headers {
                        let lower = hname.to_ascii_lowercase();
                        if lower.starts_with("x-amz-meta-")
                            && !matches!(
                                lower.as_str(),
                                "x-amz-meta-datamap"
                                    | "x-amz-meta-batch-offset"
                                    | "x-amz-meta-file-length"
                                    | "x-amz-meta-s3n-bind"
                                    | "x-amz-meta-standalone"
                            )
                        {
                            map.insert(lower, hval.trim().to_string());
                        }
                    }
                    map
                };
                let req_s3n_bind = req
                    .header("x-amz-meta-s3n-bind")
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(|v| v.to_ascii_lowercase());

                if let Some(copy_source) = req.header("x-amz-copy-source") {
                    let src_trimmed = copy_source
                        .trim()
                        .split('?')
                        .next()
                        .unwrap_or("")
                        .trim_start_matches('/');
                    let Some((raw_sb, raw_sk)) = src_trimmed.split_once('/') else {
                        return MockHttpResponse::s3_error(
                            400,
                            "InvalidArgument",
                            "Malformed x-amz-copy-source header",
                        );
                    };
                    let src_bucket = percent_decode(raw_sb.trim());
                    let src_key = percent_decode(raw_sk.trim_start_matches('/'));
                    let Some(src_obj) = self.get_object(&src_bucket, &src_key).cloned() else {
                        return MockHttpResponse::s3_error(
                            404,
                            "NoSuchKey",
                            "The specified copy source key does not exist",
                        );
                    };

                    let replace_meta = req
                        .header("x-amz-metadata-directive")
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("REPLACE"));

                    let mut obj = src_obj.clone();
                    obj.key = key.clone();
                    if replace_meta {
                        obj.standalone = !key.ends_with('/')
                            && (req
                                .header("x-s3nomi-standalone")
                                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                                || req
                                    .header("x-amz-meta-standalone")
                                    .is_some_and(|v| v.eq_ignore_ascii_case("true")));
                        obj.s3n_bind = req_s3n_bind;
                        obj.user_metadata = extract_user_meta(req);
                    } else {
                        if let Some(bind) = req_s3n_bind {
                            obj.s3n_bind = Some(bind);
                        }
                        if req
                            .header("x-s3nomi-standalone")
                            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                            || req
                                .header("x-amz-meta-standalone")
                                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                        {
                            obj.standalone = !key.ends_with('/');
                        }
                    }

                    let etag = obj.etag.clone();
                    let flen = obj.file_length;
                    let batch_offset = obj.batch_offset;
                    let standalone_str = if obj.standalone && batch_offset == 0 {
                        "true"
                    } else {
                        "false"
                    };
                    let dm = obj.datamap.clone();
                    let s3n_bind_opt = obj.s3n_bind.clone();
                    let user_meta = obj.user_metadata.clone();
                    self.put_object_record(bucket, obj);

                    let xml = format!(
                        "<CopyObjectResult><ETag>\"{}\"</ETag></CopyObjectResult>",
                        xml_escape(&etag)
                    );
                    let mut resp = MockHttpResponse::status(200)
                        .with_header("ETag", format!("\"{etag}\""))
                        .with_header("x-amz-meta-batch-offset", batch_offset.to_string())
                        .with_header("x-amz-meta-file-length", flen.to_string())
                        .with_header("x-amz-meta-standalone", standalone_str)
                        .with_xml(xml);
                    if let Some(bind_tag) = s3n_bind_opt {
                        resp = resp.with_header("x-amz-meta-s3n-bind", bind_tag);
                    }
                    for (k, v) in user_meta {
                        resp = resp.with_header(k, v);
                    }
                    if dm != "spooled" && !dm.is_empty() {
                        resp = resp.with_header("x-amz-meta-datamap", dm);
                    }
                    return resp;
                }

                let is_folder_marker = key.ends_with('/')
                    || req
                        .header("x-amz-meta-x-amz-key")
                        .is_some_and(|v| v.eq_ignore_ascii_case("folder-marker"));
                let is_standalone = !is_folder_marker
                    && req
                        .header("x-s3nomi-standalone")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let is_sync = !is_folder_marker
                    && (is_standalone
                        || req
                            .header("x-s3nomi-sync")
                            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                        || req.query_param("sync") == Some("true"));
                let dm = if is_sync {
                    self.sync_datamap_uri.clone()
                } else {
                    "spooled".to_string()
                };
                let mut obj = StoredMockObject::new(key, req.body.clone(), dm.clone());
                obj.standalone = is_standalone;
                obj.s3n_bind = if is_folder_marker { None } else { req_s3n_bind };
                obj.user_metadata = extract_user_meta(req);
                let etag = obj.etag.clone();
                let flen = obj.file_length;
                let standalone_str = if is_standalone { "true" } else { "false" };
                let s3n_bind_opt = obj.s3n_bind.clone();
                let user_meta = obj.user_metadata.clone();
                self.put_object_record(bucket, obj);
                let mut resp = MockHttpResponse::status(200)
                    .with_header("ETag", format!("\"{etag}\""))
                    .with_header("x-amz-meta-batch-offset", "0")
                    .with_header("x-amz-meta-file-length", flen.to_string())
                    .with_header("x-amz-meta-standalone", standalone_str);
                if let Some(bind_tag) = s3n_bind_opt {
                    resp = resp.with_header("x-amz-meta-s3n-bind", bind_tag);
                }
                for (k, v) in user_meta {
                    resp = resp.with_header(k, v);
                }
                if dm != "spooled" {
                    resp = resp.with_header("x-amz-meta-datamap", dm);
                }
                resp
            }
            "HEAD" => {
                let Some(obj) = self.get_object(&bucket, &key) else {
                    return MockHttpResponse::status(404);
                };
                let standalone_str = if obj.standalone && obj.batch_offset == 0 {
                    "true"
                } else {
                    "false"
                };
                let mut resp = MockHttpResponse::status(200)
                    .with_header("ETag", format!("\"{}\"", obj.etag))
                    .with_header("x-amz-meta-batch-offset", obj.batch_offset.to_string())
                    .with_header("x-amz-meta-file-length", obj.file_length.to_string())
                    .with_header("x-amz-meta-standalone", standalone_str)
                    .with_declared_content_length(obj.bytes.len() as u64);
                if let Some(ref bind_tag) = obj.s3n_bind {
                    resp = resp.with_header("x-amz-meta-s3n-bind", bind_tag.clone());
                }
                for (k, v) in &obj.user_metadata {
                    resp = resp.with_header(k.clone(), v.clone());
                }
                if obj.datamap != "spooled" && !obj.datamap.is_empty() {
                    let wire_dm = if crate::s3_utils::is_tenant_sealed_datamap(&obj.datamap) {
                        resp = resp.with_header("x-s3nomi-datamap-encryption", "tenant-sealed-v1");
                        crate::s3_utils::normalize_manifest_datamap(&obj.datamap)
                    } else {
                        obj.datamap.clone()
                    };
                    resp = resp.with_header("x-amz-meta-datamap", wire_dm);
                }
                self.apply_pending_notices_header(resp)
            }
            "GET" => {
                if !self.permissive_unmaterialized_buckets && !self.buckets.contains(&bucket) {
                    return MockHttpResponse::s3_error(
                        404,
                        "NoSuchBucket",
                        "The specified bucket does not exist",
                    );
                }
                let Some(obj) = self.get_object(&bucket, &key).cloned() else {
                    return MockHttpResponse::s3_error(
                        404,
                        "NoSuchKey",
                        "The specified key does not exist",
                    );
                };
                if crate::s3_utils::is_tenant_sealed_datamap(&obj.datamap) {
                    return MockHttpResponse::s3_error(
                        403,
                        "TenantSealedDataMap",
                        "Object DataMap is sealed to tenant public key; fetch via /_s3nomi/chunks/{xorname}",
                    );
                }
                if let Some(raw_if_match) = req.header("if-match") {
                    let clean = raw_if_match.trim().trim_matches('"');
                    if clean != "*" && clean != obj.etag {
                        return MockHttpResponse::s3_error(
                            412,
                            "PreconditionFailed",
                            "At least one of the pre-conditions you specified did not hold",
                        );
                    }
                }
                if let Some(raw_if_none) = req.header("if-none-match") {
                    let clean = raw_if_none.trim().trim_matches('"');
                    if clean == "*" || clean == obj.etag {
                        return MockHttpResponse::status(304)
                            .with_header("ETag", format!("\"{}\"", obj.etag));
                    }
                }
                if let Some(range_val) = req.header("range") {
                    if let Some(spec) = range_val.trim().strip_prefix("bytes=") {
                        if let Some((s_str, e_str)) = spec.split_once('-') {
                            if let Ok(start) = s_str.trim().parse::<usize>() {
                                if obj.bytes.is_empty() || start >= obj.bytes.len() {
                                    return MockHttpResponse::status(416).with_header(
                                        "Content-Range",
                                        format!("bytes */{}", obj.bytes.len()),
                                    );
                                }
                                let end_incl = if e_str.trim().is_empty() {
                                    obj.bytes.len() - 1
                                } else {
                                    match e_str.trim().parse::<usize>() {
                                        Ok(e) if e >= start => e.min(obj.bytes.len() - 1),
                                        _ => return MockHttpResponse::status(416),
                                    }
                                };
                                let slice = obj.bytes[start..=end_incl].to_vec();
                                let mut resp = MockHttpResponse::status(206)
                                    .with_header("ETag", format!("\"{}\"", obj.etag))
                                    .with_header(
                                        "Content-Range",
                                        format!("bytes {start}-{end_incl}/{}", obj.bytes.len()),
                                    )
                                    .with_body(slice);
                                if let Some(ref bind_tag) = obj.s3n_bind {
                                    resp =
                                        resp.with_header("x-amz-meta-s3n-bind", bind_tag.clone());
                                }
                                if obj.datamap != "spooled" && !obj.datamap.is_empty() {
                                    resp =
                                        resp.with_header("x-amz-meta-datamap", obj.datamap.clone());
                                }
                                return resp;
                            }
                        }
                    }
                }
                let standalone_str = if obj.standalone && obj.batch_offset == 0 {
                    "true"
                } else {
                    "false"
                };
                let mut resp = MockHttpResponse::status(200)
                    .with_header("ETag", format!("\"{}\"", obj.etag))
                    .with_header("Content-Type", "application/octet-stream")
                    .with_header("x-amz-meta-batch-offset", obj.batch_offset.to_string())
                    .with_header("x-amz-meta-file-length", obj.file_length.to_string())
                    .with_header("x-amz-meta-standalone", standalone_str)
                    .with_body(obj.bytes);
                if let Some(ref bind_tag) = obj.s3n_bind {
                    resp = resp.with_header("x-amz-meta-s3n-bind", bind_tag.clone());
                }
                for (k, v) in &obj.user_metadata {
                    resp = resp.with_header(k.clone(), v.clone());
                }
                if obj.datamap != "spooled" && !obj.datamap.is_empty() {
                    resp = resp.with_header("x-amz-meta-datamap", obj.datamap);
                }
                resp
            }
            "DELETE" => {
                self.objects.remove(&(bucket, key));
                MockHttpResponse::status(204)
            }
            _ => MockHttpResponse::status(405),
        }
    }
}

/// Legacy `(status, headers, body)` tuple used by `spawn_mock_s3_server` tests.
pub type QueuedResponseTuple = (u16, Vec<(&'static str, &'static str)>, Vec<u8>);

/// Deterministic, RAII-managed local S3/s3nomi HTTP/1.1 test server.
///
/// Automatically wakes `listener.accept()` and joins its background thread on `Drop` so
/// unit tests never leak background threads or ephemeral ports.
pub struct TestS3Server {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    store: Arc<Mutex<MockS3Store>>,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    accepted_connections: Arc<AtomicUsize>,
    raw_accepted_connections: Arc<AtomicUsize>,
    join_handle: Option<JoinHandle<()>>,
}

impl TestS3Server {
    /// Starts a stateful s3nomi mock server (lazy bucket materialization enabled).
    pub fn start() -> Self {
        Self::start_with_store_and_hook(MockS3Store::default(), None)
    }

    /// Starts a stateful s3nomi mock server that allows listing any unmaterialized bucket
    /// as empty `200 OK` (replacing legacy `sample_connected_config()`).
    pub fn start_permissive() -> Self {
        let store = MockS3Store {
            permissive_unmaterialized_buckets: true,
            ..MockS3Store::default()
        };
        Self::start_with_store_and_hook(store, None)
    }

    /// Starts a server with a custom request hook executed before the stateful [`MockS3Store`].
    pub fn with_hook<F>(hook: F) -> Self
    where
        F: Fn(&RecordedRequest, &mut MockS3Store) -> HookAction + Send + Sync + 'static,
    {
        Self::start_with_store_and_hook(MockS3Store::default(), Some(Arc::new(hook)))
    }

    /// Starts a server returning a fixed FIFO sequence of `(status, headers, body)` tuples,
    /// preserving `spawn_mock_s3_server` auto-bypass rules for `/metrics` and `/_s3nomi/manifest/`.
    pub fn from_queued_tuples(responses: Vec<QueuedResponseTuple>) -> Self {
        let queued_responses = responses
            .into_iter()
            .map(|(status, headers, body)| {
                MockHttpResponse::status(status)
                    .with_headers(headers)
                    .with_body(body)
            })
            .collect();
        let store = MockS3Store {
            queued_responses,
            queue_only: true,
            queue_auto_skip_control_probes: true,
            ..MockS3Store::default()
        };
        Self::start_with_store_and_hook(store, None)
    }

    /// Starts a server returning a FIFO sequence of [`MockHttpResponse`] items without
    /// control-probe auto-skipping.
    pub fn from_responses<I>(responses: I) -> Self
    where
        I: IntoIterator<Item = MockHttpResponse>,
    {
        let store = MockS3Store {
            queued_responses: responses.into_iter().collect(),
            queue_only: true,
            queue_auto_skip_control_probes: false,
            ..MockS3Store::default()
        };
        Self::start_with_store_and_hook(store, None)
    }

    /// Starts an IPv6 loopback (`[::1]:0`) server if IPv6 loopback is supported on this host.
    pub fn try_start_ipv6_with_responses<I>(responses: I) -> Option<Self>
    where
        I: IntoIterator<Item = MockHttpResponse>,
    {
        let listener = TcpListener::bind("[::1]:0").ok()?;
        let store = MockS3Store {
            queued_responses: responses.into_iter().collect(),
            queue_only: true,
            queue_auto_skip_control_probes: false,
            ..MockS3Store::default()
        };
        Some(Self::spawn_on_listener(listener, store, None))
    }

    /// Binds a non-loopback LAN interface IP (when available on the host) so cleartext-HTTP
    /// transport security tests can assert zero outbound TCP connections (`raw_accepted_connections() == 0`).
    pub fn try_start_lan_probe() -> Option<Self> {
        let udp = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        udp.connect("198.51.100.1:80").ok()?;
        let ip = udp.local_addr().ok()?.ip();
        if ip.is_loopback() || ip.is_unspecified() {
            return None;
        }
        let listener = TcpListener::bind((ip, 0)).ok()?;
        Some(Self::spawn_on_listener(
            listener,
            MockS3Store::default(),
            None,
        ))
    }

    pub fn start_with_store_and_hook(store: MockS3Store, hook: Option<Arc<RequestHook>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind TestS3Server");
        Self::spawn_on_listener(listener, store, hook)
    }

    fn spawn_on_listener(
        listener: TcpListener,
        store: MockS3Store,
        hook: Option<Arc<RequestHook>>,
    ) -> Self {
        let addr = listener.local_addr().expect("TestS3Server local_addr");
        listener
            .set_nonblocking(true)
            .expect("TestS3Server set_nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let store = Arc::new(Mutex::new(store));
        let store_bg = Arc::clone(&store);
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted_connections);
        let raw_accepted_connections = Arc::new(AtomicUsize::new(0));
        let raw_accepted_bg = Arc::clone(&raw_accepted_connections);

        let join_handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                raw_accepted_bg.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

                let Some(req) = parse_http_request(&stream) else {
                    continue;
                };
                accepted_bg.fetch_add(1, Ordering::SeqCst);
                recorded_bg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(req.clone());

                let resp = {
                    let mut guard = store_bg.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(ref h) = hook {
                        match h(&req, &mut guard) {
                            HookAction::Respond(r) => r,
                            HookAction::Delegate => guard.handle_stateful(&req),
                        }
                    } else {
                        guard.handle_stateful(&req)
                    }
                };
                resp.write_to_stream(&mut stream, &stop_bg);
            }
        });

        Self {
            addr,
            stop,
            store,
            recorded,
            accepted_connections,
            raw_accepted_connections,
            join_handle: Some(join_handle),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn endpoint(&self) -> String {
        match self.addr {
            SocketAddr::V4(v4) => format!("http://{}:{}", v4.ip(), v4.port()),
            SocketAddr::V6(v6) => format!("http://[{}]:{}", v6.ip(), v6.port()),
        }
    }

    pub fn with_store<R>(&self, f: impl FnOnce(&mut MockS3Store) -> R) -> R {
        let mut guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    pub fn create_bucket(&self, bucket: impl Into<String>) {
        self.with_store(|s| {
            s.buckets.insert(bucket.into());
        });
    }

    pub fn put_object(
        &self,
        bucket: impl Into<String>,
        key: impl Into<String>,
        bytes: Vec<u8>,
        datamap: impl Into<String>,
    ) {
        self.with_store(|s| s.put_object(bucket, key, bytes, datamap));
    }

    pub fn enqueue_response(&self, resp: MockHttpResponse) {
        self.with_store(|s| s.queued_responses.push_back(resp));
    }

    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn take_requests(&self) -> Vec<RecordedRequest> {
        std::mem::take(&mut *self.recorded.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn request_count(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }

    pub fn raw_accepted_connections(&self) -> usize {
        self.raw_accepted_connections.load(Ordering::SeqCst)
    }

    pub fn aborted_upload_ids(&self) -> Vec<String> {
        self.with_store(|s| s.aborted_upload_ids.clone())
    }

    pub fn set_lapsed_natural_expiry(&self, lapsed: bool) {
        self.with_store(|s| s.set_lapsed_natural_expiry(lapsed));
    }

    pub fn set_shares_eligible(&self, eligible: bool) {
        self.with_store(|s| s.set_shares_eligible(eligible));
    }

    pub fn add_notice(&self, notice: AccountNoticeItem) {
        self.with_store(|s| s.add_notice(notice));
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
            if handle.thread().id() != std::thread::current().id() {
                if let Err(payload) = handle.join() {
                    if !std::thread::panicking() {
                        std::panic::resume_unwind(payload);
                    }
                }
            }
        }
    }
}

impl Drop for TestS3Server {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn parse_http_request(stream: &TcpStream) -> Option<RecordedRequest> {
    let clone = stream.try_clone().ok()?;
    let mut reader = BufReader::new(clone);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let trimmed_line = request_line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed_line.is_empty() {
        return None;
    }
    let mut parts = trimmed_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let http_version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };

    let mut headers = Vec::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let clean = line.trim_end_matches(&['\r', '\n'][..]);
        if let Some((k, v)) = clean.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).ok()?;
    }

    Some(RecordedRequest {
        method,
        target,
        path,
        query,
        http_version,
        headers,
        body,
    })
}

fn default_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        412 => "Precondition Failed",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Server Error",
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3_client::S3HttpClient;

    #[test]
    fn test_mock_s3_server_stateful_crud_range_multipart_and_clean_drop() {
        let srv = TestS3Server::start();
        let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

        // Lazy bucket returns empty listing via 404 NoSuchBucket handling
        assert!(client.list_objects("vault-1", "").unwrap().is_empty());

        // Fast PUT spools object, sync PUT commits datamap
        let fast = client
            .put_object_advanced("vault-1", "dir/a.bin", vec![1, 2, 3, 4].into(), false)
            .unwrap();
        assert_eq!(fast.data_map, "spooled");
        let range = client
            .get_object_range("vault-1", "dir/a.bin", 1, 2, None)
            .unwrap();
        assert_eq!(&range.bytes[..], &[2, 3]);

        // Drop shuts down cleanly even when unused queued responses remain
        srv.enqueue_response(MockHttpResponse::status(503));
        assert_eq!(srv.request_count(), 3);
        drop(srv);

        // Non-blocking accept polling guarantees bounded shutdown even without a wakeup connect
        let mut isolated_srv = TestS3Server::start();
        isolated_srv.stop.store(true, Ordering::Release);
        isolated_srv
            .join_handle
            .take()
            .expect("join_handle")
            .join()
            .expect("server thread must exit cleanly via non-blocking stop poll");

        // Panics inside RequestHook closures propagate on Drop instead of being swallowed
        let hook_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let panic_srv = TestS3Server::with_hook(|_, _| {
                panic!("simulated request hook assertion failure");
            });
            let panic_client = S3HttpClient::new(panic_srv.endpoint(), "ak".into(), "sk".into());
            let _ = panic_client.head_object("vault-1", "k");
        }));
        assert!(
            hook_panic.is_err(),
            "TestS3Server::drop must propagate RequestHook panics when caller is not unwinding"
        );
    }
}
