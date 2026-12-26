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
pub mod maintenance;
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
pub(crate) use control_plane::{
    cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
    clear_bucket_datamap_policy, record_bucket_datamap_policy,
};
pub use control_plane::{
    fetch_public_share_capsule_from_endpoint, parse_structured_http_error_prefix,
};
pub use maintenance::*;
pub(crate) use retry::is_devnet_gateway_endpoint;
#[cfg(test)]
pub(crate) use retry::{
    clear_devnet_gateway_flag_for_endpoint, record_devnet_gateway_flag_for_endpoint,
};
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
#[derive(Clone, Debug, PartialEq, Eq)]
struct ExplicitProxyConfig {
    url: String,
    allow_loopback_target: bool,
}

#[cfg(not(target_arch = "wasm32"))]
fn explicit_proxy_store() -> &'static std::sync::RwLock<Option<ExplicitProxyConfig>> {
    static STORE: OnceLock<std::sync::RwLock<Option<ExplicitProxyConfig>>> = OnceLock::new();
    STORE.get_or_init(|| std::sync::RwLock::new(None))
}

/// Validates an explicit proxy URL (`socks5://`, `socks5h://`, `http://`, or `https://`)
/// against empty/control/fragment inputs and missing hosts (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn validate_explicit_proxy_url(raw: &str) -> Result<String, S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::invalid_endpoint("Proxy URL cannot be empty"));
    }
    if trimmed.contains('\0')
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c == '\x7f')
    {
        return Err(S3nomiError::invalid_endpoint(
            "Proxy URL cannot contain whitespace or control characters",
        ));
    }
    if trimmed.contains('#') {
        return Err(S3nomiError::invalid_endpoint(
            "Proxy URL cannot contain a fragment",
        ));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| S3nomiError::invalid_endpoint(format!("Invalid proxy URL: {e}")))?;
    if !matches!(parsed.scheme(), "socks5" | "socks5h" | "http" | "https") {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Unsupported proxy scheme '{}': expected socks5, socks5h, http, or https",
            parsed.scheme()
        )));
    }
    let Some(host) = parsed.host_str() else {
        return Err(S3nomiError::invalid_endpoint(
            "Proxy URL must include a non-empty host",
        ));
    };
    if host.trim().is_empty() {
        return Err(S3nomiError::invalid_endpoint(
            "Proxy URL must include a non-empty host",
        ));
    }
    Ok(parsed.to_string())
}

#[cfg(not(target_arch = "wasm32"))]
fn explicit_proxy_config_global() -> Option<ExplicitProxyConfig> {
    explicit_proxy_store()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[cfg(not(target_arch = "wasm32"))]
fn explicit_proxy_config_global_nonblocking() -> Option<ExplicitProxyConfig> {
    match explicit_proxy_store().try_read() {
        Ok(guard) => guard.clone(),
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

/// Sets or clears the runtime explicit proxy override (`socks5`, `socks5h`, `http`, `https`),
/// preserving loopback target bypass unless `allow_loopback_target` is true (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn set_explicit_proxy_url_global_with_loopback(
    proxy_url: Option<&str>,
    allow_loopback_target: bool,
) -> Result<(), S3nomiError> {
    let next = match proxy_url {
        Some(raw) => Some(ExplicitProxyConfig {
            url: validate_explicit_proxy_url(raw)?,
            allow_loopback_target,
        }),
        None => None,
    };
    let mut guard = explicit_proxy_store()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = next;
    Ok(())
}

/// Sets or clears the runtime explicit proxy override (always bypassing loopback targets) (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn set_explicit_proxy_url_global(proxy_url: Option<&str>) -> Result<(), S3nomiError> {
    set_explicit_proxy_url_global_with_loopback(proxy_url, false)
}

/// Returns the active runtime explicit proxy override URL, if configured (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn explicit_proxy_url_global() -> Option<String> {
    explicit_proxy_config_global().map(|cfg| cfg.url)
}

/// Returns whether the active explicit proxy override permits proxying loopback targets (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn explicit_proxy_allows_loopback_global() -> bool {
    explicit_proxy_config_global().is_some_and(|cfg| cfg.allow_loopback_target)
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OsSystemProxyConfig {
    pub(crate) http: Option<String>,
    pub(crate) https: Option<String>,
    pub(crate) socks: Option<String>,
    pub(crate) bypass_list: Vec<String>,
}

#[cfg(not(target_arch = "wasm32"))]
fn matches_simple_wildcard(pattern: &str, value: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let v_bytes = value.as_bytes();
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while vi < v_bytes.len() {
        if pi < p_bytes.len() && p_bytes[pi].eq_ignore_ascii_case(&v_bytes[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < p_bytes.len() && p_bytes[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = vi;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            vi = match_idx;
        } else {
            return false;
        }
    }
    while pi < p_bytes.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }
    pi == p_bytes.len()
}

#[cfg(not(target_arch = "wasm32"))]
fn expand_short_ipv4_cidr(cidr: &str) -> Option<String> {
    let (net_raw, prefix_raw) = cidr.split_once('/')?;
    let net_trim = net_raw.trim();
    if net_trim.contains(':') || net_trim.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(cidr.trim().to_string());
    }
    let prefix = prefix_raw.trim().parse::<u8>().ok()?;
    if prefix > 32 {
        return None;
    }
    let octets: Vec<&str> = net_trim.split('.').collect();
    if octets.is_empty() || octets.len() > 4 || octets.iter().any(|o| o.parse::<u8>().is_err()) {
        return None;
    }
    let mut full = octets;
    while full.len() < 4 {
        full.push("0");
    }
    Some(format!("{}/{prefix}", full.join(".")))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn matches_os_proxy_bypass(url: &url::Url, bypass_list: &[String]) -> bool {
    let Some(host_str) = url.host_str() else {
        return false;
    };
    let target_ip = url_ip_addr(url);
    let target_port = url.port_or_known_default();
    let clean_host = host_str
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    for raw_entry in bypass_list {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if entry.eq_ignore_ascii_case("<local>") {
            if target_ip.is_none() && !clean_host.contains('.') {
                return true;
            }
            continue;
        }
        if entry.contains('/') {
            if let Some(ip) = target_ip {
                if let Some(expanded) = expand_short_ipv4_cidr(entry) {
                    if matches_ip_cidr(ip, &expanded) {
                        return true;
                    }
                }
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
                (rest.trim_end_matches(']'), None)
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

        let clean_entry = entry_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean_entry.is_empty() {
            continue;
        }
        if clean_entry.contains('*') {
            if matches_simple_wildcard(&clean_entry, &clean_host) {
                return true;
            }
            continue;
        }
        if let Ok(ip_entry) = clean_entry.parse::<std::net::IpAddr>() {
            if target_ip == Some(ip_entry) {
                return true;
            }
            continue;
        }
        if target_ip.is_none() {
            let pat = clean_entry.trim_start_matches('.');
            if !pat.is_empty() && (clean_host == pat || clean_host.ends_with(&format!(".{pat}"))) {
                return true;
            }
        }
    }
    false
}

#[cfg(all(not(target_arch = "wasm32"), any(test, windows)))]
fn normalize_os_proxy_value(raw: &str, default_scheme: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c == '\x7f')
    {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        if trimmed
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("socks://"))
        {
            format!("socks5h://{}", &trimmed[8..])
        } else {
            trimmed.to_string()
        }
    } else {
        format!("{default_scheme}://{trimmed}")
    };
    validate_explicit_proxy_url(&candidate).ok()
}

#[cfg(all(not(target_arch = "wasm32"), any(test, target_os = "macos")))]
fn format_host_port_proxy(scheme: &str, host: &str, port: Option<u16>) -> Option<String> {
    let trimmed_host = host.trim();
    if trimmed_host.is_empty() {
        return None;
    }
    let formatted_host = if trimmed_host.contains(':') && !trimmed_host.starts_with('[') {
        format!("[{trimmed_host}]")
    } else {
        trimmed_host.to_string()
    };
    let raw = match port {
        Some(p) => format!("{scheme}://{formatted_host}:{p}"),
        None => format!("{scheme}://{formatted_host}"),
    };
    validate_explicit_proxy_url(&raw).ok()
}

/// Parses Windows WinINET `ProxyServer` and optional `ProxyOverride` registry values into an
/// [`OsSystemProxyConfig`].
#[cfg(all(not(target_arch = "wasm32"), any(test, windows)))]
pub(crate) fn parse_windows_wininet_proxy_config(
    proxy_server: &str,
    proxy_override: Option<&str>,
) -> Option<OsSystemProxyConfig> {
    let trimmed = proxy_server.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut cfg = OsSystemProxyConfig {
        bypass_list: proxy_override
            .map(|raw| {
                raw.split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        ..Default::default()
    };

    let is_per_scheme_list = trimmed.split(';').any(|part| {
        let entry = part.trim();
        let Some((scheme_raw, _addr_raw)) = entry.split_once('=') else {
            return false;
        };
        let key = scheme_raw.trim();
        !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric())
    });

    if is_per_scheme_list {
        for part in trimmed.split(';') {
            let entry = part.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((scheme_raw, addr_raw)) = entry.split_once('=') else {
                continue;
            };
            match scheme_raw.trim().to_ascii_lowercase().as_str() {
                "http" => cfg.http = normalize_os_proxy_value(addr_raw, "http"),
                "https" => cfg.https = normalize_os_proxy_value(addr_raw, "http"),
                "socks" | "socks5" | "socks5h" => {
                    cfg.socks = normalize_os_proxy_value(addr_raw, "socks5h");
                }
                _ => {}
            }
        }
    } else {
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("socks://")
            || lower.starts_with("socks5://")
            || lower.starts_with("socks5h://")
        {
            cfg.socks = normalize_os_proxy_value(trimmed, "socks5h");
        } else {
            let url = normalize_os_proxy_value(trimmed, "http");
            cfg.http = url.clone();
            cfg.https = url;
        }
    }

    (cfg.http.is_some() || cfg.https.is_some() || cfg.socks.is_some()).then_some(cfg)
}

/// Parses macOS `scutil --proxy` output into an [`OsSystemProxyConfig`].
#[cfg(all(not(target_arch = "wasm32"), any(test, target_os = "macos")))]
pub(crate) fn parse_macos_scutil_proxy_output(output: &str) -> Option<OsSystemProxyConfig> {
    let mut http_enabled = false;
    let mut http_host: Option<&str> = None;
    let mut http_port: Option<u16> = None;
    let mut https_enabled = false;
    let mut https_host: Option<&str> = None;
    let mut https_port: Option<u16> = None;
    let mut socks_enabled = false;
    let mut socks_host: Option<&str> = None;
    let mut socks_port: Option<u16> = None;
    let mut bypass_list = Vec::new();
    let mut in_exceptions_array = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if in_exceptions_array {
            if trimmed == "}" {
                in_exceptions_array = false;
            } else if let Some((_, val)) = trimmed.split_once(':') {
                let entry = val.trim();
                if !entry.is_empty() {
                    bypass_list.push(entry.to_string());
                }
            }
            continue;
        }
        let Some((key_raw, val_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key_raw.trim();
        let val = val_raw.trim();
        match key {
            "ExceptionsList" if val.starts_with("<array>") && val.contains('{') => {
                in_exceptions_array = !val.contains('}');
            }
            "HTTPEnable" => http_enabled = val == "1",
            "HTTPProxy" if !val.is_empty() => http_host = Some(val),
            "HTTPPort" => http_port = val.parse::<u16>().ok(),
            "HTTPSEnable" => https_enabled = val == "1",
            "HTTPSProxy" if !val.is_empty() => https_host = Some(val),
            "HTTPSPort" => https_port = val.parse::<u16>().ok(),
            "SOCKSEnable" => socks_enabled = val == "1",
            "SOCKSProxy" if !val.is_empty() => socks_host = Some(val),
            "SOCKSPort" => socks_port = val.parse::<u16>().ok(),
            _ => {}
        }
    }

    let cfg = OsSystemProxyConfig {
        http: if http_enabled {
            http_host.and_then(|h| format_host_port_proxy("http", h, http_port))
        } else {
            None
        },
        https: if https_enabled {
            https_host.and_then(|h| format_host_port_proxy("http", h, https_port))
        } else {
            None
        },
        socks: if socks_enabled {
            socks_host.and_then(|h| format_host_port_proxy("socks5h", h, socks_port))
        } else {
            None
        },
        bypass_list,
    };

    (cfg.http.is_some() || cfg.https.is_some() || cfg.socks.is_some()).then_some(cfg)
}

#[cfg(not(target_arch = "wasm32"))]
impl OsSystemProxyConfig {
    pub(crate) fn proxy_for_url(&self, url: &url::Url) -> Option<String> {
        if matches_os_proxy_bypass(url, &self.bypass_list) {
            return None;
        }
        match url.scheme() {
            "http" => self.http.clone().or_else(|| self.socks.clone()),
            "https" => self.https.clone().or_else(|| self.socks.clone()),
            _ => None,
        }
    }

    pub(crate) fn any_proxy(&self) -> Option<String> {
        if self.bypass_list.iter().any(|e| e.trim() == "*") {
            return None;
        }
        self.socks
            .clone()
            .or_else(|| self.https.clone())
            .or_else(|| self.http.clone())
    }
}

/// Sign-extended `HKEY_CURRENT_USER` (`0x8000_0001` as signed 32-bit `LONG`, then widened to
/// `isize` so 64-bit Windows sees `0xFFFF_FFFF_8000_0001`, matching `winreg.h`).
#[cfg(all(not(target_arch = "wasm32"), any(test, windows)))]
pub(crate) const WIN32_HKEY_CURRENT_USER_BITS: isize = 0x8000_0001u32 as i32 as isize;

#[cfg(all(not(target_arch = "wasm32"), any(test, windows, target_os = "macos")))]
type OsProxyCacheEntry = (std::time::Instant, Option<OsSystemProxyConfig>);

#[cfg(all(not(target_arch = "wasm32"), any(test, windows, target_os = "macos")))]
fn os_proxy_cache() -> &'static std::sync::RwLock<Option<OsProxyCacheEntry>> {
    static CACHE: OnceLock<std::sync::RwLock<Option<OsProxyCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(None))
}

#[cfg(all(not(target_arch = "wasm32"), any(test, windows, target_os = "macos")))]
fn cached_os_system_proxy_nonblocking() -> Option<OsSystemProxyConfig> {
    let guard = match os_proxy_cache().try_read() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return None,
    };
    guard
        .as_ref()
        .and_then(|(_captured_at, cached)| cached.clone())
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(any(test, windows, target_os = "macos"))
))]
fn cached_os_system_proxy_nonblocking() -> Option<OsSystemProxyConfig> {
    None
}

#[cfg(all(not(target_arch = "wasm32"), unix, any(test, target_os = "macos")))]
#[allow(dead_code)]
const OS_PROXY_CMD_TIMEOUT: Duration = Duration::from_millis(1500);

#[cfg(all(not(target_arch = "wasm32"), unix, any(test, target_os = "macos")))]
const MAX_OS_PROXY_CMD_STDOUT_BYTES: u64 = 64 * 1024;

#[cfg(all(not(target_arch = "wasm32"), unix, any(test, target_os = "macos")))]
pub(crate) fn run_command_stdout_with_timeout(
    cmd: &mut std::process::Command,
    timeout: Duration,
) -> Option<String> {
    use std::io::Read;
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::Instant;

    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(1);
    if std::thread::Builder::new()
        .name("s3nomi-os-proxy-read".to_string())
        .spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout
                .take(MAX_OS_PROXY_CMD_STDOUT_BYTES)
                .read_to_end(&mut buf);
            let _ = tx.send(buf);
        })
        .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15).min(deadline - now));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };

    if !status.success() {
        return None;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let bytes = rx.recv_timeout(remaining).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(all(any(windows, target_os = "macos"), not(test)))]
const OS_PROXY_CACHE_TTL: Duration = Duration::from_secs(5);

#[cfg(all(windows, not(test)))]
fn run_os_system_proxy_probe() -> Option<OsSystemProxyConfig> {
    use std::ffi::c_void;

    type Hkey = *mut c_void;
    const HKEY_CURRENT_USER: Hkey = WIN32_HKEY_CURRENT_USER_BITS as Hkey;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const ERROR_SUCCESS: i32 = 0;
    const MAX_REG_STR_BYTES: u32 = 8192;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            sub_key: *const u16,
            options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            value_name: *const u16,
            reserved: *const u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    struct RegKeyGuard(Hkey);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_dword(hkey: Hkey, name: &str) -> Option<u32> {
        let name_w = to_wide_nul(name);
        let mut reg_type = 0u32;
        let mut data = [0u8; 4];
        let mut data_len = data.len() as u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if status == ERROR_SUCCESS && reg_type == REG_DWORD && data_len == 4 {
            Some(u32::from_le_bytes(data))
        } else {
            None
        }
    }

    fn query_string(hkey: Hkey, name: &str) -> Option<String> {
        let name_w = to_wide_nul(name);
        let mut reg_type = 0u32;
        let mut data_len = 0u32;
        let size_status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut data_len,
            )
        };
        if size_status != ERROR_SUCCESS
            || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
            || data_len == 0
            || data_len > MAX_REG_STR_BYTES
        {
            return None;
        }
        let mut buf = vec![0u8; data_len as usize];
        let mut actual_len = data_len;
        let read_status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut actual_len,
            )
        };
        if read_status != ERROR_SUCCESS
            || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
            || actual_len == 0
        {
            return None;
        }
        let used = (actual_len as usize).min(buf.len()) & !1;
        let wide: Vec<u16> = buf[..used]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let trimmed_len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        Some(String::from_utf16_lossy(&wide[..trimmed_len]))
    }

    let subkey = to_wide_nul("Software\\Microsoft\\CurrentVersion\\Internet Settings");
    let mut hkey: Hkey = std::ptr::null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let _key_guard = RegKeyGuard(hkey);
    if query_dword(hkey, "ProxyEnable").unwrap_or(0) == 0 {
        return None;
    }
    let server = query_string(hkey, "ProxyServer")?;
    let override_list = query_string(hkey, "ProxyOverride");
    parse_windows_wininet_proxy_config(&server, override_list.as_deref())
}

#[cfg(all(target_os = "macos", not(test)))]
fn run_os_system_proxy_probe() -> Option<OsSystemProxyConfig> {
    let mut cmd = std::process::Command::new("/usr/sbin/scutil");
    cmd.arg("--proxy");
    let stdout = run_command_stdout_with_timeout(&mut cmd, OS_PROXY_CMD_TIMEOUT)?;
    parse_macos_scutil_proxy_output(&stdout)
}

#[cfg(all(any(windows, target_os = "macos"), not(test)))]
fn probe_os_system_proxy() -> Option<OsSystemProxyConfig> {
    use std::time::Instant;

    let cache = os_proxy_cache();
    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some((captured_at, ref cached)) = *guard {
            if captured_at.elapsed() < OS_PROXY_CACHE_TTL {
                return cached.clone();
            }
        }
    }

    // Run OS subprocess/registry probe strictly outside the cache lock so concurrent callers
    // and non-blocking UI-thread `try_read()` readers never stall on OS I/O.
    let started_at = Instant::now();
    let parsed = run_os_system_proxy_probe();

    {
        let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_none_or(|(prev, _)| *prev <= started_at) {
            *guard = Some((started_at, parsed.clone()));
        }
    }
    parsed
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(test, not(any(windows, target_os = "macos")))
))]
fn probe_os_system_proxy() -> Option<OsSystemProxyConfig> {
    None
}

/// Warms the cached OS system proxy snapshot on worker/async threads so synchronous
/// UI-thread callers can read it without blocking on subprocess or registry I/O.
#[cfg(not(target_arch = "wasm32"))]
pub fn warm_os_system_proxy_cache() {
    let _ = probe_os_system_proxy();
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_proxy_for_url_with_inputs<F>(
    url: &url::Url,
    explicit: Option<ExplicitProxyConfig>,
    get_env: F,
    os_proxy: Option<&OsSystemProxyConfig>,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let allow_loopback = explicit
        .as_ref()
        .is_some_and(|cfg| cfg.allow_loopback_target);
    if !allow_loopback && is_loopback_url(url) {
        return None;
    }
    if let Some(cfg) = explicit {
        return Some(cfg.url);
    }
    if let Some(no_proxy) = first_non_empty_env(&["NO_PROXY", "no_proxy"], &get_env) {
        if matches_no_proxy(url, &no_proxy) {
            return None;
        }
    }
    let any_env_proxy_set = first_non_empty_env(
        &[
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ],
        &get_env,
    )
    .is_some();
    if any_env_proxy_set {
        return match url.scheme() {
            "http" => first_non_empty_env(
                &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"],
                &get_env,
            ),
            "https" => first_non_empty_env(
                &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"],
                &get_env,
            ),
            _ => None,
        };
    }
    os_proxy.and_then(|cfg| cfg.proxy_for_url(url))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn resolve_proxy_for_url_with_os<F>(
    url: &url::Url,
    get_env: F,
    os_proxy: Option<&OsSystemProxyConfig>,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    resolve_proxy_for_url_with_inputs(url, explicit_proxy_config_global(), get_env, os_proxy)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn resolve_proxy_for_url_with<F>(url: &url::Url, get_env: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    resolve_proxy_for_url_with_os(url, get_env, None)
}

#[cfg(not(target_arch = "wasm32"))]
fn active_endpoint_store() -> &'static std::sync::RwLock<Option<String>> {
    static STORE: OnceLock<std::sync::RwLock<Option<String>>> = OnceLock::new();
    STORE.get_or_init(|| std::sync::RwLock::new(None))
}

/// Records or clears the active endpoint used when evaluating environment proxy suppression
/// (`privacy_proxy_read_global()`) with loopback and `NO_PROXY` bypass parity.
#[cfg(not(target_arch = "wasm32"))]
pub fn set_active_endpoint_global(endpoint: Option<&str>) {
    let next = endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut guard = active_endpoint_store()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = next;
}

/// Returns the active endpoint recorded for environment proxy suppression checks, if any.
#[cfg(not(target_arch = "wasm32"))]
pub fn active_endpoint_global() -> Option<String> {
    active_endpoint_store()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[cfg(not(target_arch = "wasm32"))]
fn active_env_or_explicit_proxy_for_endpoint_with_inputs<F>(
    endpoint: Option<&str>,
    explicit: Option<ExplicitProxyConfig>,
    get_env: F,
    os_proxy: Option<&OsSystemProxyConfig>,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw_ep) = endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(parsed) = url::Url::parse(raw_ep) {
            return resolve_proxy_for_url_with_inputs(&parsed, explicit, get_env, os_proxy);
        }
    }
    if let Some(cfg) = explicit {
        return Some(cfg.url);
    }
    if let Some(no_proxy) = first_non_empty_env(&["NO_PROXY", "no_proxy"], &get_env) {
        if no_proxy.split(',').any(|entry| entry.trim() == "*") {
            return None;
        }
    }
    if let Some(env_proxy) = first_non_empty_env(
        &[
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ],
        &get_env,
    ) {
        return Some(env_proxy);
    }
    os_proxy.and_then(|cfg| cfg.any_proxy())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn active_env_or_explicit_proxy_for_endpoint_with_os<F>(
    endpoint: Option<&str>,
    get_env: F,
    os_proxy: Option<&OsSystemProxyConfig>,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    active_env_or_explicit_proxy_for_endpoint_with_inputs(
        endpoint,
        explicit_proxy_config_global(),
        get_env,
        os_proxy,
    )
}

/// Resolves an active explicit or environment proxy URL (`ALL_PROXY`, `HTTPS_PROXY`,
/// `HTTP_PROXY` and lowercase variants) for `endpoint`, matching `resolve_proxy_for_url_with`
/// loopback and `NO_PROXY` bypass rules when `endpoint` is a parseable URL.
#[cfg(not(target_arch = "wasm32"))]
pub fn active_env_or_explicit_proxy_for_endpoint_with<F>(
    endpoint: Option<&str>,
    get_env: F,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    active_env_or_explicit_proxy_for_endpoint_with_os(endpoint, get_env, None)
}

/// Process-environment wrapper around [`active_env_or_explicit_proxy_for_endpoint_with`].
#[cfg(not(target_arch = "wasm32"))]
pub fn active_env_or_explicit_proxy_for_endpoint(endpoint: Option<&str>) -> Option<String> {
    let os_proxy = probe_os_system_proxy();
    active_env_or_explicit_proxy_for_endpoint_with_os(
        endpoint,
        |name| std::env::var(name).ok(),
        os_proxy.as_ref(),
    )
}

/// Non-blocking variant of [`active_env_or_explicit_proxy_for_endpoint`] safe for
/// `#[frb(sync)]` UI threads: uses `try_read()` for explicit proxy and cached OS proxy state
/// without spawning subprocesses or querying the Windows registry on cache miss or expiry.
#[cfg(not(target_arch = "wasm32"))]
pub fn active_env_or_explicit_proxy_for_endpoint_nonblocking(
    endpoint: Option<&str>,
) -> Option<String> {
    let explicit = explicit_proxy_config_global_nonblocking();
    let os_proxy = cached_os_system_proxy_nonblocking();
    active_env_or_explicit_proxy_for_endpoint_with_inputs(
        endpoint,
        explicit,
        |name| std::env::var(name).ok(),
        os_proxy.as_ref(),
    )
}

/// Returns `true` when an explicit or applicable environment proxy suppresses direct Autonomi
/// QUIC UDP traffic for `endpoint` (unless `allow_direct_udp_with_proxy_global()` is `true`).
#[cfg(not(target_arch = "wasm32"))]
pub fn effective_proxy_suppresses_direct_udp_for_endpoint(endpoint: Option<&str>) -> bool {
    if crate::s3_utils::allow_direct_udp_with_proxy_global() {
        return false;
    }
    active_env_or_explicit_proxy_for_endpoint(endpoint).is_some()
}

/// Non-blocking variant of [`effective_proxy_suppresses_direct_udp_for_endpoint`] safe for
/// `#[frb(sync)]` UI threads.
#[cfg(not(target_arch = "wasm32"))]
pub fn effective_proxy_suppresses_direct_udp_for_endpoint_nonblocking(
    endpoint: Option<&str>,
) -> bool {
    if crate::s3_utils::allow_direct_udp_with_proxy_global() {
        return false;
    }
    active_env_or_explicit_proxy_for_endpoint_nonblocking(endpoint).is_some()
}

/// Returns `true` when an explicit or applicable environment proxy suppresses direct Autonomi
/// QUIC UDP traffic for the currently recorded active endpoint (or unconditionally for env
/// proxies when no active endpoint is recorded and `NO_PROXY` is not `*`).
#[cfg(not(target_arch = "wasm32"))]
pub fn effective_proxy_suppresses_direct_udp() -> bool {
    if crate::s3_utils::allow_direct_udp_with_proxy_global() {
        return false;
    }
    let active_ep = active_endpoint_global();
    active_env_or_explicit_proxy_for_endpoint(active_ep.as_deref()).is_some()
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn resolve_proxy_for_url(url: &url::Url) -> Option<String> {
    let os_proxy = probe_os_system_proxy();
    resolve_proxy_for_url_with_os(url, |name| std::env::var(name).ok(), os_proxy.as_ref())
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

/// Returns `true` when `endpoint_or_url` targets an official `s3nomi.net` or `s3nomi.link` host
/// (`s3nomi.net`, `*.s3nomi.net`, `s3nomi.link`, or `*.s3nomi.link` after trimming trailing dots
/// and lowercasing) (`37.1`, `42.3`).
pub(crate) fn is_strict_s3nomi_official_endpoint(endpoint_or_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(endpoint_or_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(normalized.as_str(), "s3nomi.net" | "s3nomi.link")
        || (!normalized.starts_with('.')
            && (normalized.ends_with(".s3nomi.net") || normalized.ends_with(".s3nomi.link")))
}

/// Canonicalizes `https://www.s3nomi.net` -> `https://s3nomi.net` and
/// `https://www.s3nomi.link` -> `https://s3nomi.link` before issuing `Policy::none()` HTTPS
/// requests so `308` apex redirects never fail closed (`43.3`).
pub fn canonicalize_official_www_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let Ok(mut parsed) = url::Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return trimmed.to_string();
    }
    let Some(host) = parsed.host_str() else {
        return trimmed.to_string();
    };
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    let target_host = match norm.as_str() {
        "www.s3nomi.net" => Some("s3nomi.net"),
        "www.s3nomi.link" => Some("s3nomi.link"),
        _ => None,
    };
    if let Some(apex) = target_host {
        if parsed.set_host(Some(apex)).is_ok() {
            let mut out = parsed.to_string();
            if !trimmed.ends_with('/')
                && parsed.path() == "/"
                && parsed.query().is_none()
                && parsed.fragment().is_none()
            {
                out = out.trim_end_matches('/').to_string();
            }
            return out;
        }
    }
    trimmed.to_string()
}

/// Returns `true` when native strict TLS 1.3 `X25519MLKEM768` + WebPKI-only enforcement applies
/// to `endpoint_or_url` under an explicit `allow_enterprise_os_roots` policy (`37.1`).
pub(crate) fn is_strict_pq_transport_for_endpoint_with_policy(
    endpoint_or_url: &str,
    allow_enterprise_os_roots: bool,
) -> bool {
    !cfg!(target_arch = "wasm32")
        && is_strict_s3nomi_official_endpoint(endpoint_or_url)
        && !allow_enterprise_os_roots
}

/// Returns `true` when native strict TLS 1.3 `X25519MLKEM768` + WebPKI-only enforcement applies
/// to `endpoint_or_url` (`37.1`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn is_strict_pq_transport_for_endpoint(endpoint_or_url: &str) -> bool {
    is_strict_pq_transport_for_endpoint_with_policy(
        endpoint_or_url,
        allow_enterprise_os_roots_global(),
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn build_reqwest_client_with_tls(
    tls_config: rustls::ClientConfig,
) -> Result<ReqwestClient, String> {
    // Disable automatic 3xx redirect following (`29.48`): s3nomi path-style S3, manifest,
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

pub(crate) fn select_shared_client_with_strict_pq_for_endpoint_with_policy(
    endpoint_or_url: &str,
    allow_enterprise_os_roots: bool,
) -> Result<(&'static ReqwestClient, bool), S3nomiError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if is_strict_pq_transport_for_endpoint_with_policy(
            endpoint_or_url,
            allow_enterprise_os_roots,
        ) {
            Ok((get_strict_s3nomi_pq_client()?, true))
        } else {
            Ok((get_shared_client()?, false))
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (endpoint_or_url, allow_enterprise_os_roots);
        Ok((get_shared_client()?, false))
    }
}

pub(crate) fn select_shared_client_with_strict_pq_for_endpoint(
    endpoint_or_url: &str,
) -> Result<(&'static ReqwestClient, bool), S3nomiError> {
    select_shared_client_with_strict_pq_for_endpoint_with_policy(
        endpoint_or_url,
        allow_enterprise_os_roots_global(),
    )
}

pub(crate) fn select_shared_client_for_endpoint_with_policy(
    endpoint_or_url: &str,
    allow_enterprise_os_roots: bool,
) -> Result<&'static ReqwestClient, S3nomiError> {
    select_shared_client_with_strict_pq_for_endpoint_with_policy(
        endpoint_or_url,
        allow_enterprise_os_roots,
    )
    .map(|(client, _)| client)
}

/// Builds a fresh proxy-aware, redirect-disabled (`Policy::none()`), TLS-PQ-hardened (when
/// `*.s3nomi.net` and enterprise OS roots are disabled) blocking HTTP client for CLI tools (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn build_cli_http_client_for_url(
    endpoint_or_url: &str,
) -> Result<(ReqwestClient, bool), S3nomiError> {
    if is_strict_pq_transport_for_endpoint(endpoint_or_url) {
        let client = build_strict_s3nomi_pq_client().map_err(|err| {
            S3nomiError::internal(format!("Failed to initialize strict PQ HTTP client: {err}"))
        })?;
        Ok((client, true))
    } else {
        let client = build_standard_pq_preferred_client().map_err(|err| {
            S3nomiError::internal(format!("Failed to initialize HTTP client: {err}"))
        })?;
        Ok((client, false))
    }
}

/// Extracts actionable TLS/WebPKI/PQ handshake error diagnostics from a `reqwest::Error` (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn extract_cli_transport_security_error(
    err: &reqwest::Error,
    is_strict_pq: bool,
) -> Option<S3nomiError> {
    retry::extract_transport_security_error_for_endpoint(err, is_strict_pq)
}

/// Probes `endpoint_or_url` using strict TLS 1.3 + `X25519MLKEM768` (`0x11ec`) + WebPKI-only
/// certificate roots (redirect-disabled, proxy-aware), returning the HTTP status code on
/// successful PQ TLS handshake (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn probe_tls13_pq_endpoint(
    endpoint_or_url: &str,
    timeout: Duration,
) -> Result<u16, S3nomiError> {
    crate::s3_utils::ensure_endpoint_secure_transport(endpoint_or_url)?;
    let client = build_strict_s3nomi_pq_client().map_err(|err| {
        S3nomiError::internal(format!("Failed to initialize strict PQ HTTP client: {err}"))
    })?;
    let effective_timeout = if timeout.is_zero() {
        DEFAULT_METRICS_TIMEOUT
    } else {
        timeout
    };
    match client
        .head(endpoint_or_url.trim())
        .timeout(effective_timeout)
        .send()
    {
        Ok(resp) => {
            let status_u16 = resp.status().as_u16();
            if !(300..400).contains(&status_u16) {
                let _ = maintenance::record_maintenance_header_for_endpoint(
                    endpoint_or_url.trim(),
                    resp.headers(),
                );
            }
            Ok(status_u16)
        }
        Err(err) => {
            if let Some(sec_err) = retry::extract_transport_security_error_for_endpoint(&err, true)
            {
                return Err(sec_err);
            }
            let safe_err = crate::api::client::diagnostics::redact_diagnostic_text(err.to_string());
            Err(S3nomiError::stream_interrupted(format!(
                "Strict TLS 1.3 X25519MLKEM768 probe failed: {safe_err}"
            )))
        }
    }
}

/// Deletes an object (or a specific `?versionId=` when provided) with SigV4 signing and retry (`39.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn delete_object_with_version(
    s3: &S3HttpClient,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
) -> Result<(), S3nomiError> {
    let Some(raw_vid) = version_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return s3.delete_object(bucket, key);
    };
    if raw_vid.contains('\0') || raw_vid.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(S3nomiError::invalid_object_key(
            "Version ID cannot contain whitespace or control characters",
        ));
    }
    let clean_bucket = types::validate_non_empty_bucket(bucket)?;
    let clean_key = normalize_object_key(key);
    validate_object_key(clean_key)?;
    let path = object_path(clean_bucket, clean_key);
    let query = format!("versionId={}", uri_encode(raw_vid, false));
    let url = format!("{}{}?{}", s3.endpoint, path, query);
    let (client, _strict_pq) = build_cli_http_client_for_url(&s3.endpoint)?;

    s3.execute_with_retry(
        "S3 DELETE version",
        5,
        |_| {
            let headers = s3.sign_request("DELETE", &path, &query, &[], &[], None);
            client
                .delete(&url)
                .headers(headers)
                .timeout(s3.control_plane_timeout)
                .send()
        },
        |attempt, max_attempts, resp| {
            let status = resp.status();
            if status.is_success() || status.as_u16() == 404 || status.as_u16() == 204 {
                let _ = resp.bytes();
                return retry::RetryDecision::Done(());
            }
            let resp_headers = resp.headers().clone();
            let err_text = retry::read_bounded_error_text(resp, 64 * 1024);
            if S3HttpClient::is_slow_down_response(status.as_u16(), &err_text)
                && attempt < max_attempts
            {
                return retry::RetryDecision::Retry;
            }
            retry::RetryDecision::Fail(S3HttpClient::classify_s3_http_error_with_headers(
                "S3 DELETE version",
                status,
                &resp_headers,
                &err_text,
            ))
        },
    )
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
    #[zeroize(skip)]
    pub(crate) allow_enterprise_os_roots_override: Option<bool>,
    #[zeroize(skip)]
    pub(crate) datamap_pubkey: Option<String>,
    #[zeroize(skip)]
    pub(crate) datamap_pubkey_error: Option<String>,
    #[zeroize(skip)]
    pub(crate) datamap_pubkey_explicit: bool,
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
    pub fn new(endpoint: String, access_key: String, secret_key: String) -> Self {
        Self::new_inner(endpoint, access_key, secret_key, None)
    }

    /// Creates an `S3HttpClient` with an explicit per-client OS enterprise root CA trust policy
    /// without mutating the process-global `ALLOW_ENTERPRISE_OS_ROOTS` flag.
    pub fn new_with_enterprise_os_roots(
        endpoint: String,
        access_key: String,
        secret_key: String,
        allow_enterprise_os_roots: bool,
    ) -> Self {
        Self::new_inner(
            endpoint,
            access_key,
            secret_key,
            Some(allow_enterprise_os_roots),
        )
    }

    fn new_inner(
        endpoint: String,
        access_key: String,
        mut secret_key: String,
        allow_enterprise_os_roots_override: Option<bool>,
    ) -> Self {
        let clean_endpoint = endpoint.trim().trim_end_matches('/').to_string();
        let clean_secret = Zeroizing::new(secret_key.trim().to_string());
        secret_key.zeroize();
        let cancel_flag = current_endpoint_cancel_flag(&clean_endpoint);
        let effective_allow_roots =
            allow_enterprise_os_roots_override.unwrap_or_else(allow_enterprise_os_roots_global);
        let client =
            select_shared_client_for_endpoint_with_policy(&clean_endpoint, effective_allow_roots)
                .cloned();
        Self {
            endpoint: clean_endpoint,
            access_key: access_key.trim().to_string(),
            secret_key: clean_secret,
            region: "eu-north-1".to_string(),
            control_plane_timeout: DEFAULT_CONTROL_PLANE_TIMEOUT,
            data_transfer_timeout: DEFAULT_DATA_TRANSFER_TIMEOUT,
            cancel_flag,
            client,
            allow_enterprise_os_roots_override,
            datamap_pubkey: None,
            datamap_pubkey_error: None,
            datamap_pubkey_explicit: false,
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
        let effective_allow_roots = self
            .allow_enterprise_os_roots_override
            .unwrap_or_else(allow_enterprise_os_roots_global);
        is_strict_pq_transport_for_endpoint_with_policy(&self.endpoint, effective_allow_roots)
    }

    pub(crate) fn http_client(&self) -> Result<&ReqwestClient, S3nomiError> {
        if let Err(ref err) = self.client {
            return Err(err.clone());
        }
        #[cfg(test)]
        if let Some(ref custom) = self.custom_client_override {
            return Ok(custom);
        }
        let effective_allow_roots = self
            .allow_enterprise_os_roots_override
            .unwrap_or_else(allow_enterprise_os_roots_global);
        select_shared_client_for_endpoint_with_policy(&self.endpoint, effective_allow_roots)
    }

    pub fn with_cancel_flag(mut self, cancel_flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = cancel_flag;
        self
    }

    /// Attaches (or clears) the canonical unpadded base64url `1,216 B` tenant DataMap public key
    /// (`x-s3nomi-datamap-pubkey`) emitted on v3 vault `PutObject` and `CreateMultipartUpload`.
    pub fn with_datamap_pubkey(mut self, pubkey_b64: Option<String>) -> Self {
        self.datamap_pubkey = pubkey_b64
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.datamap_pubkey_error = None;
        self.datamap_pubkey_explicit = self.datamap_pubkey.is_some();
        self
    }

    /// Attaches the tenant DataMap public key derived from `master_key` unless `bucket` has a
    /// cached explicit `gateway_interop` or `unconfigured` policy. Fails closed on key-derivation
    /// errors.
    pub fn with_cached_datamap_pubkey_for_bucket(
        mut self,
        bucket: &str,
        master_key: &[u8; 32],
    ) -> Result<Self, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty()
            && matches!(
                cached_bucket_datamap_policy(&self.endpoint, &self.access_key, clean_bucket),
                Some(
                    BucketDataMapPolicyMode::GatewayInterop | BucketDataMapPolicyMode::Unconfigured
                )
            )
        {
            self.datamap_pubkey = None;
            self.datamap_pubkey_error = None;
            self.datamap_pubkey_explicit = false;
            return Ok(self);
        }
        let kp = crate::crypto_v3::derive_tenant_datamap_keypair_v1(master_key)?;
        self.datamap_pubkey = Some(kp.pubkey_b64()?);
        self.datamap_pubkey_error = None;
        self.datamap_pubkey_explicit = false;
        Ok(self)
    }

    pub fn datamap_pubkey(&self) -> Option<&str> {
        self.datamap_pubkey.as_deref()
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

    pub fn is_devnet_gateway(&self) -> bool {
        is_devnet_gateway_endpoint(&self.endpoint)
    }
}
