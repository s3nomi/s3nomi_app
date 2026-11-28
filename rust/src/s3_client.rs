#[cfg(test)]
use chrono::{DateTime, Utc};
#[cfg(not(target_arch = "wasm32"))]
use reqwest::blocking::{Client as ReqwestClient, Response as HttpResponse};
#[cfg(not(target_arch = "wasm32"))]
type HttpTransportError = reqwest::Error;
#[cfg(target_arch = "wasm32")]
use wasm_http::{HttpError as HttpTransportError, ReqwestClient, Response as HttpResponse};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod cancel;
mod control_plane;
mod data_plane;
pub(crate) mod retry;
mod sigv4;
pub mod types;
#[cfg(target_arch = "wasm32")]
pub mod wasm_http;
pub mod xml;

#[cfg(test)]
pub(crate) mod tests;

pub use crate::s3_utils::{
    bucket_list_path, bucket_manifest_path, hex_encode, is_empty_or_slash_only_key,
    is_vault_canary_key, normalize_bucket_name, normalize_etag, normalize_object_key, object_path,
    resolve_put_response_datamap, sha256_hex, uri_encode, validate_bucket_name,
    validate_object_key, SPOOLED_DATAMAP, VAULT_CANARY_OBJECT_KEY,
};
pub use cancel::{
    cancel_bucket_transfers, cancel_endpoint_transfers, cancel_transfer_group,
    current_bucket_cancel_flag, current_endpoint_cancel_flag, register_transfer_group_flag,
    release_transfer_group, run_cancellable_work_queue,
};
pub use retry::{
    DEFAULT_CONTROL_PLANE_TIMEOUT, DEFAULT_DATA_TRANSFER_TIMEOUT, DEFAULT_METRICS_TIMEOUT,
    DEFAULT_SYNC_COMMIT_EXTRA_TIMEOUT, MAX_CONTROL_PLANE_BODY_BYTES, MAX_OBJECT_BYTES,
    MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC,
};
pub use types::*;
pub use xml::*;

fn get_shared_client() -> ReqwestClient {
    static CLIENT: OnceLock<ReqwestClient> = OnceLock::new();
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
    pub cancel_flag: Arc<AtomicBool>,
    #[zeroize(skip)]
    pub(crate) client: ReqwestClient,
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
            .field("cancelled", &self.cancel_flag.load(Ordering::Acquire))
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

    pub fn with_cancel_flag(mut self, cancel_flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = cancel_flag;
        self
    }

    pub fn with_bucket_scope(&self, bucket: &str) -> Self {
        let mut cloned = self.clone();
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            cloned.cancel_flag = current_bucket_cancel_flag(&cloned.endpoint, clean_bucket);
        }
        cloned
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Acquire)
    }

    pub fn set_cancelled(&self, cancelled: bool) {
        self.cancel_flag.store(cancelled, Ordering::Release);
    }

    pub fn cancel_and_reset(&mut self) -> Arc<AtomicBool> {
        self.cancel_flag.store(true, Ordering::Release);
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

    pub fn is_configured(&self) -> bool {
        !self.endpoint.trim().is_empty()
            && !self.access_key.trim().is_empty()
            && !self.secret_key.trim().is_empty()
    }
}
