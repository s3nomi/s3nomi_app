use crate::errors::S3nomiError;
#[cfg(test)]
use crate::utc_time::UtcDateTime;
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
pub use control_plane::fetch_public_share_capsule_from_endpoint;
pub use retry::{
    BUFFERED_OBJECT_LIMIT, CONTROL_PLANE_BODY_LIMIT, DEFAULT_CONTROL_PLANE_TIMEOUT,
    DEFAULT_DATA_TRANSFER_TIMEOUT, DEFAULT_METRICS_TIMEOUT, DEFAULT_SYNC_COMMIT_EXTRA_TIMEOUT,
    MAX_CONTROL_PLANE_BODY_BYTES, MAX_OBJECT_BYTES, MAX_WASM_BUFFERED_OBJECT_BYTES,
    MAX_WASM_CONTROL_PLANE_BODY_BYTES, MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC,
};
pub use types::*;
pub use xml::*;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn is_loopback_url(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Some(url::Host::Domain(domain)) => {
            let clean = domain.trim_end_matches('.').to_ascii_lowercase();
            clean == "localhost" || clean.ends_with(".localhost")
        }
        None => false,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn matches_ip_cidr(target_ip: std::net::IpAddr, cidr: &str) -> bool {
    let Some((net_raw, prefix_raw)) = cidr.split_once('/') else {
        return false;
    };
    let net_clean = net_raw.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(net_ip) = net_clean.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_raw.trim().parse::<u8>() else {
        return false;
    };
    match (target_ip, net_ip) {
        (std::net::IpAddr::V4(t4), std::net::IpAddr::V4(n4)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(t4) & mask) == (u32::from(n4) & mask)
        }
        (std::net::IpAddr::V6(t6), std::net::IpAddr::V6(n6)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(t6) & mask) == (u128::from(n6) & mask)
        }
        _ => false,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn url_ip_addr(url: &url::Url) -> Option<std::net::IpAddr> {
    match url.host()? {
        url::Host::Ipv4(v4) => Some(std::net::IpAddr::V4(v4)),
        url::Host::Ipv6(v6) => Some(std::net::IpAddr::V6(v6)),
        url::Host::Domain(_) => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn matches_no_proxy(url: &url::Url, no_proxy_list: &str) -> bool {
    let Some(host_str) = url.host_str() else {
        return false;
    };
    let target_ip = url_ip_addr(url);
    let target_port = url.port_or_known_default();
    let clean_domain = host_str
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    for raw_entry in no_proxy_list.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if entry.contains('/') {
            if let Some(ip) = target_ip {
                if matches_ip_cidr(ip, entry) {
                    return true;
                }
            }
            continue;
        }

        let stripped = entry.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip_entry) = stripped.parse::<std::net::IpAddr>() {
            if target_ip == Some(ip_entry) {
                return true;
            }
            continue;
        }

        let (entry_host, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
            if let Some((ip_part, port_part)) = rest.split_once("]:") {
                match port_part.parse::<u16>() {
                    Ok(p) => (ip_part, Some(p)),
                    Err(_) => continue,
                }
            } else {
                continue;
            }
        } else if let Some((h, p_str)) = entry.rsplit_once(':') {
            if !h.contains(':') {
                match p_str.parse::<u16>() {
                    Ok(p) => (h, Some(p)),
                    Err(_) => (entry, None),
                }
            } else {
                (entry, None)
            }
        } else {
            (entry, None)
        };

        if let Some(ep) = entry_port {
            if target_port != Some(ep) {
                continue;
            }
        }

        if let Ok(ip_entry) = entry_host.parse::<std::net::IpAddr>() {
            if target_ip == Some(ip_entry) {
                return true;
            }
            continue;
        }

        if target_ip.is_none() {
            let pat = entry_host
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !pat.is_empty()
                && (clean_domain == pat || clean_domain.ends_with(&format!(".{pat}")))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(not(target_arch = "wasm32"))]
fn first_non_empty_env<F>(names: &[&str], get_env: &F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    for name in names {
        if let Some(val) = get_env(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn resolve_proxy_for_url_with<F>(url: &url::Url, get_env: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    if is_loopback_url(url) {
        return None;
    }
    if let Some(no_proxy) = first_non_empty_env(&["NO_PROXY", "no_proxy"], &get_env) {
        if matches_no_proxy(url, &no_proxy) {
            return None;
        }
    }
    match url.scheme() {
        "http" => first_non_empty_env(
            &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"],
            &get_env,
        ),
        "https" => first_non_empty_env(
            &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"],
            &get_env,
        ),
        _ => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn resolve_proxy_for_url(url: &url::Url) -> Option<String> {
    resolve_proxy_for_url_with(url, |name| std::env::var(name).ok())
}

/// `true` when a transport error proves the request bytes were already handed to the network
/// stack after `send()` (`32.13`). On `wasm32` this is the explicit post-`xhr.send()` marker;
/// native `reqwest` non-connect errors already imply dispatch and are handled via
/// `!err.is_connect()` at the call sites, so it reports `false` here.
#[cfg(target_arch = "wasm32")]
pub(crate) fn transport_error_post_dispatched(err: &HttpTransportError) -> bool {
    err.post_dispatched()
}

/// Native counterpart of [`transport_error_post_dispatched`] (`32.13`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn transport_error_post_dispatched(_err: &HttpTransportError) -> bool {
    false
}

static ALLOW_ENTERPRISE_OS_ROOTS: AtomicBool = AtomicBool::new(false);

/// Returns `true` when the user has explicitly opted in to trusting OS enterprise/MDM root CAs
/// instead of enforcing strict WebPKI + TLS 1.3 `X25519MLKEM768` pinning on `*.s3nomi.net` (`37.1`).
pub fn allow_enterprise_os_roots_global() -> bool {
    ALLOW_ENTERPRISE_OS_ROOTS.load(Ordering::Acquire)
}

/// Enables (`true`) or disables (`false`, default) OS enterprise root CA trust globally (`37.1`).
pub fn set_allow_enterprise_os_roots_global(allow: bool) {
    ALLOW_ENTERPRISE_OS_ROOTS.store(allow, Ordering::Release);
}

#[cfg(test)]
pub(crate) struct AllowEnterpriseRootsTestGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev: bool,
}

#[cfg(test)]
impl AllowEnterpriseRootsTestGuard {
    pub(crate) fn acquire(allow: bool) -> Self {
        static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = allow_enterprise_os_roots_global();
        set_allow_enterprise_os_roots_global(allow);
        Self { _lock: lock, prev }
    }
}

#[cfg(test)]
impl Drop for AllowEnterpriseRootsTestGuard {
    fn drop(&mut self) {
        set_allow_enterprise_os_roots_global(self.prev);
    }
}

/// Returns `true` when `endpoint_or_url` targets an official `s3nomi.net` host
/// (`s3nomi.net` or any `*.s3nomi.net` subdomain after trimming trailing dots and lowercasing) (`37.1`).
pub(crate) fn is_strict_s3nomi_official_endpoint(endpoint_or_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(endpoint_or_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    normalized == "s3nomi.net"
        || (!normalized.starts_with('.') && normalized.ends_with(".s3nomi.net"))
}

/// Returns `true` when native strict TLS 1.3 `X25519MLKEM768` + WebPKI-only enforcement applies
/// to `endpoint_or_url` (`37.1`).
pub(crate) fn is_strict_pq_transport_for_endpoint(endpoint_or_url: &str) -> bool {
    !cfg!(target_arch = "wasm32")
        && is_strict_s3nomi_official_endpoint(endpoint_or_url)
        && !allow_enterprise_os_roots_global()
}

#[cfg(not(target_arch = "wasm32"))]
fn build_reqwest_client_with_tls(
    tls_config: rustls::ClientConfig,
) -> Result<ReqwestClient, String> {
    // Disable automatic 3xx redirect following (`29.48`): S3nomi path-style S3, manifest,
    // and `/metrics` endpoints never issue HTTP redirects, and following unvalidated
    // `Location` targets would bypass SSRF (`169.254.169.254`) and HTTPS-only checks.
    // Also bypass system proxies unconditionally for loopback targets (`31.9`) while
    // respecting `NO_PROXY` / `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` for non-loopback hosts.
    ReqwestClient::builder()
        .connect_timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(32)
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_keepalive(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .proxy(reqwest::Proxy::custom(resolve_proxy_for_url))
        .use_preconfigured_tls(tls_config)
        .build()
        .map_err(|e| e.to_string())
}

#[cfg(not(target_arch = "wasm32"))]
fn build_strict_s3nomi_pq_tls_config(
    roots: rustls::RootCertStore,
) -> Result<rustls::ClientConfig, String> {
    let mut strict_provider = rustls::crypto::aws_lc_rs::default_provider();
    strict_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    // CRITICAL (`37.1`): `X25519MLKEM768` is TLS 1.3-only in `rustls 0.23.46`, so TLS 1.3 must
    // be selected explicitly via `with_protocol_versions(&[&rustls::version::TLS13])`.
    let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(strict_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("Failed to configure strict TLS 1.3 protocol version: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // `use_preconfigured_tls` bypasses reqwest's default ALPN setup; advertise HTTP/1.1 explicitly.
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tls_config)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn build_strict_s3nomi_pq_client_with_roots(
    roots: rustls::RootCertStore,
) -> Result<ReqwestClient, String> {
    let tls_config = build_strict_s3nomi_pq_tls_config(roots)?;
    build_reqwest_client_with_tls(tls_config)
}

#[cfg(not(target_arch = "wasm32"))]
fn build_strict_s3nomi_pq_client() -> Result<ReqwestClient, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = build_strict_s3nomi_pq_tls_config(roots)?;
    build_reqwest_client_with_tls(tls_config)
}

#[cfg(not(target_arch = "wasm32"))]
fn build_standard_pq_preferred_tls_config(
    extra_roots: impl IntoIterator<Item = rustls::pki_types::CertificateDer<'static>>,
    include_os_roots: bool,
) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if include_os_roots {
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
    }
    for cert in extra_roots {
        let _ = roots.add(cert);
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to configure standard TLS protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tls_config)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn build_standard_pq_preferred_client_with_extra_roots(
    extra_roots: impl IntoIterator<Item = rustls::pki_types::CertificateDer<'static>>,
) -> Result<ReqwestClient, String> {
    let tls_config = build_standard_pq_preferred_tls_config(extra_roots, true)?;
    build_reqwest_client_with_tls(tls_config)
}

#[cfg(not(target_arch = "wasm32"))]
fn build_standard_pq_preferred_client() -> Result<ReqwestClient, String> {
    let tls_config = build_standard_pq_preferred_tls_config(std::iter::empty(), true)?;
    build_reqwest_client_with_tls(tls_config)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn get_strict_s3nomi_pq_client() -> Result<&'static ReqwestClient, S3nomiError> {
    static STRICT_S3NOMI_PQ_CLIENT: OnceLock<Result<ReqwestClient, String>> = OnceLock::new();
    match STRICT_S3NOMI_PQ_CLIENT.get_or_init(build_strict_s3nomi_pq_client) {
        Ok(client) => Ok(client),
        Err(err) => Err(S3nomiError::internal(format!(
            "Failed to initialize strict PQ HTTP client: {err}"
        ))),
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn get_standard_pq_preferred_client() -> Result<&'static ReqwestClient, S3nomiError> {
    static STANDARD_PQ_PREFERRED_CLIENT: OnceLock<Result<ReqwestClient, String>> = OnceLock::new();
    match STANDARD_PQ_PREFERRED_CLIENT.get_or_init(build_standard_pq_preferred_client) {
        Ok(client) => Ok(client),
        Err(err) => Err(S3nomiError::internal(format!(
            "Failed to initialize HTTP client: {err}"
        ))),
    }
}

#[cfg(target_arch = "wasm32")]
fn build_shared_client() -> Result<ReqwestClient, String> {
    ReqwestClient::builder()
        .connect_timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(32)
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_keepalive(Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())
}

pub(crate) fn get_shared_client() -> Result<&'static ReqwestClient, S3nomiError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        get_standard_pq_preferred_client()
    }
    #[cfg(target_arch = "wasm32")]
    {
        static CLIENT: OnceLock<Result<ReqwestClient, String>> = OnceLock::new();
        match CLIENT.get_or_init(build_shared_client) {
            Ok(client) => Ok(client),
            Err(err) => Err(S3nomiError::internal(format!(
                "Failed to initialize HTTP client: {err}"
            ))),
        }
    }
}

pub(crate) fn select_shared_client_with_strict_pq_for_endpoint(
    endpoint_or_url: &str,
) -> Result<(&'static ReqwestClient, bool), S3nomiError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if is_strict_pq_transport_for_endpoint(endpoint_or_url) {
            Ok((get_strict_s3nomi_pq_client()?, true))
        } else {
            Ok((get_shared_client()?, false))
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = endpoint_or_url;
        Ok((get_shared_client()?, false))
    }
}

pub(crate) fn select_shared_client_for_endpoint(
    endpoint_or_url: &str,
) -> Result<&'static ReqwestClient, S3nomiError> {
    select_shared_client_with_strict_pq_for_endpoint(endpoint_or_url).map(|(client, _)| client)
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
    pub(crate) client: Result<ReqwestClient, S3nomiError>,
    #[cfg(test)]
    #[zeroize(skip)]
    pub(crate) custom_client_override: Option<ReqwestClient>,
    #[cfg(test)]
    #[zeroize(skip)]
    pub(crate) strict_pq_override: Option<bool>,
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
        let client = select_shared_client_for_endpoint(&clean_endpoint).cloned();
        Self {
            endpoint: clean_endpoint,
            access_key: access_key.trim().to_string(),
            secret_key: clean_secret,
            region: "us-east-1".to_string(),
            control_plane_timeout: DEFAULT_CONTROL_PLANE_TIMEOUT,
            data_transfer_timeout: DEFAULT_DATA_TRANSFER_TIMEOUT,
            cancel_flag,
            client,
            #[cfg(test)]
            custom_client_override: None,
            #[cfg(test)]
            strict_pq_override: None,
        }
    }

    pub(crate) fn is_strict_pq_transport(&self) -> bool {
        #[cfg(test)]
        if let Some(strict) = self.strict_pq_override {
            return strict;
        }
        is_strict_pq_transport_for_endpoint(&self.endpoint)
    }

    pub(crate) fn http_client(&self) -> Result<&ReqwestClient, S3nomiError> {
        if let Err(ref err) = self.client {
            return Err(err.clone());
        }
        #[cfg(test)]
        if let Some(ref custom) = self.custom_client_override {
            return Ok(custom);
        }
        select_shared_client_for_endpoint(&self.endpoint)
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
