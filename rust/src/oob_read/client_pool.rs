//! Reusable read-only Autonomi QUIC [`Client`] pool, bounded `ChunkCache`, `--devnet` discovery,
//! off-thread teardown, and `OutOfBandUdpBlocked` vs `OutOfBandP2pFailed` classification (`34.2`).

use super::datamap_range::ChunkFetcher;
use crate::api::client::diagnostics::redact_diagnostic_text;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::fs_security::open_verified_regular_file_read;
use crate::s3_utils::{validate_endpoint, validate_endpoint_ip};
use ant_core::data::{ChunkCache, Client, ClientConfig, DevnetManifest, MultiAddr, XorName};
use bytes::Bytes;
use std::collections::HashMap;
use std::future::Future;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Dedicated OS/worker thread stack size (`8 MiB`) for native Rust futures, QUIC/TLS 1.3
/// `X25519MLKEM768`, and `FIPS 204 ML-DSA-65` verification. Windows PE and Android Bionic default
/// to `1 MiB` stacks which can overflow deep crypto or async state machines.
pub const NATIVE_WORKER_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Bounded `ant-core` in-memory `ChunkCache` capacity on desktop (`8` chunks = `<= 32 MiB`).
///
/// CRITICAL: Must NEVER be `0`, because `ant-core 0.14.0`'s `ChunkCache::new(0)` silently
/// allocates `DEFAULT_CACHE_CAPACITY = 1024` chunks (`~4 GiB` max RSS).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const OOB_CHUNK_CACHE_CAPACITY: usize = 8;

/// Bounded `ant-core` in-memory `ChunkCache` capacity on mobile (`4` chunks = `<= 16 MiB`).
///
/// CRITICAL: Must NEVER be `0`, because `ant-core 0.14.0`'s `ChunkCache::new(0)` silently
/// allocates `DEFAULT_CACHE_CAPACITY = 1024` chunks (`~4 GiB` max RSS).
#[cfg(any(target_os = "android", target_os = "ios"))]
pub const OOB_CHUNK_CACHE_CAPACITY: usize = 4;

const _: () = assert!(
    OOB_CHUNK_CACHE_CAPACITY > 0,
    "OOB_CHUNK_CACHE_CAPACITY must never be 0 (ChunkCache::new(0) allocates 1024 chunks / ~4 GiB)"
);

/// Bounded ceiling on `ant-core` adaptive per-client chunk fetch concurrency on desktop (`8` = `<= 32 MiB`),
/// overriding `ant-core 0.14.0`'s `ChannelMax::default().fetch = 256` (`~1 GiB` in-flight).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const OOB_ADAPTIVE_MAX_FETCH: usize = 8;

/// Bounded ceiling on `ant-core` adaptive per-client chunk fetch concurrency on mobile (`4` = `<= 16 MiB`),
/// overriding `ant-core 0.14.0`'s `ChannelMax::default().fetch = 256` (`~1 GiB` in-flight).
#[cfg(any(target_os = "android", target_os = "ios"))]
pub const OOB_ADAPTIVE_MAX_FETCH: usize = 4;

const _: () = assert!(OOB_ADAPTIVE_MAX_FETCH > 0);

/// Maximum lifetime of a pooled read-only QUIC [`Client`] before background rotation (`24h`),
/// bounding peer-capability and `reconnect_locks` growth across multi-day sessions.
pub const OOB_MAX_CLIENT_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Upper bound (`4 MiB`) when reading local `devnet-manifest.json` or `bootstrap_peers.toml`.
const MAX_LOCAL_DEVNET_DISCOVERY_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Bounded `2 MiB` head + `2 MiB` tail read window (`<= 4 MiB` total RAM) when scanning an active
/// `server.log` (`local_daemon` rotates at `16 MiB`) for `LocalDevnet` `bootstrap: [...]` lines.
const SERVER_LOG_HEAD_TAIL_WINDOW_BYTES: u64 = 2 * 1024 * 1024;

/// Standard filename written by `ant_core::data::LocalDevnet` / `s3nomi --devnet`.
pub const DEVNET_MANIFEST_FILENAME: &str = "devnet-manifest.json";

/// Default `runit` / bare-metal service path for `devnet-manifest.json`.
pub const SERVICE_DEVNET_MANIFEST_PATH: &str =
    "/var/lib/s3nomi/.local/share/autonomi/devnet-manifest.json";

/// Unix UID ownership policy applied after opening discovery/config files via
/// [`open_verified_regular_file_read`] (`O_NOFOLLOW` + `(dev, ino)` verified).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscoveryFileTrust {
    /// Files inside shared `/tmp` sandbox directories (`s3nomi_srv_{port}`)
    /// MUST be owned strictly by the calling process's effective UID (`geteuid()`).
    CurrentUidOnly,
    /// User/service config & manifest files (`S3NOMI_DEVNET_MANIFEST`, `ant_core::config`,
    /// `/var/lib/s3nomi/...`, `bootstrap_peers.toml`) must be owned by `geteuid()` or `root` (`0`).
    CurrentUidOrRoot,
}

/// Bootstrap peer selection policy for Out-of-Band Autonomi QUIC connections (`34.2`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OobBootstrapSource {
    /// Production live Autonomi network (`bootstrap_peers.toml` or `bundled_bootstrap_seeds()?.quic`)
    /// with `allow_loopback = false` (mandatory for mainnet QUIC handshake acceptance).
    Mainnet,
    /// Local `s3nomi --devnet` sandbox (`allow_loopback = true`), discovered via `devnet-manifest.json`
    /// or `s3nomi_srv_{port}/server.log` without ever leaking loopback requests to mainnet.
    LocalDevnet { port_hint: Option<u16> },
    /// Explicit caller-supplied QUIC multiaddrs or `ip:port` seeds (parsed via `parse_quic_seed`
    /// and validated against SSRF + homogeneous loopback/non-loopback constraints).
    CustomSeeds(Vec<String>),
}

impl OobBootstrapSource {
    /// Selects the appropriate [`OobBootstrapSource`] from an optional S3 gateway endpoint URL and
    /// optional custom bootstrap multiaddr list (`34.2`).
    pub fn from_endpoint_and_custom_seeds(
        endpoint: Option<&str>,
        custom_seeds: &[String],
    ) -> Result<Self, S3nomiError> {
        let parsed_custom = parse_custom_quic_seeds(custom_seeds)?;
        if !parsed_custom.is_empty() {
            let canonical: Vec<String> = parsed_custom.into_iter().map(|m| m.to_string()).collect();
            return Ok(Self::CustomSeeds(canonical));
        }
        if let Some(ep) = endpoint.map(str::trim).filter(|s| !s.is_empty()) {
            validate_endpoint(ep)?;
            if let Some(port_hint) = detect_loopback_endpoint_port(ep) {
                return Ok(Self::LocalDevnet { port_hint });
            }
        }
        Ok(Self::Mainnet)
    }
}

/// Builds a read-only `ant-core` [`ClientConfig`] with explicit `allow_loopback` policy and bounded
/// [`OOB_ADAPTIVE_MAX_FETCH`] fetch concurrency (`8` desktop / `4` mobile) (`34.2`).
pub fn build_oob_client_config(allow_loopback: bool) -> ClientConfig {
    let mut cfg = ClientConfig {
        allow_loopback,
        ..ClientConfig::default()
    };
    cfg.adaptive.min_concurrency = cfg.adaptive.min_concurrency.min(OOB_ADAPTIVE_MAX_FETCH);
    cfg.adaptive.max.fetch = OOB_ADAPTIVE_MAX_FETCH;
    cfg
}

/// Applies the platform-bounded [`OOB_CHUNK_CACHE_CAPACITY`] (`8` desktop / `4` mobile, never `0`)
/// to a newly connected `ant_core::data::Client`.
#[inline]
pub fn apply_oob_chunk_cache(client: Client) -> Client {
    client.with_chunk_cache(ChunkCache::new(OOB_CHUNK_CACHE_CAPACITY))
}

/// Returns `true` if `ip` is an IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`), or
/// IPv4-mapped IPv6 loopback (`::ffff:127.0.0.0/104`).
#[inline]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Extracts `(IpAddr, u16)` from a `/ip4/<ip>/udp/<port>/...` or `/ip6/<ip>/udp/<port>/...` [`MultiAddr`].
pub fn extract_multiaddr_udp_socket(addr: &MultiAddr) -> Option<SocketAddr> {
    if let Some(sa) = addr.socket_addr() {
        return Some(sa);
    }
    let s = addr.to_string();
    let mut parts = s.split('/').filter(|p| !p.is_empty());
    let mut ip: Option<IpAddr> = None;
    let mut port: Option<u16> = None;
    while let Some(proto) = parts.next() {
        match proto {
            "ip4" | "ip6" => {
                ip = parts.next()?.parse().ok();
            }
            "udp" => {
                port = parts.next()?.parse().ok();
            }
            _ => {}
        }
    }
    Some(SocketAddr::new(ip?, port?))
}

/// Validates a QUIC bootstrap [`MultiAddr`]'s UDP socket address against unspecified (`0.0.0.0`, `::`),
/// link-local / cloud metadata IMDS (`169.254.169.254`, `100.100.100.200`, `fe80::/10`, `fd00:ec2::`),
/// multicast, broadcast, and NAT64/embedded-IPv4 SSRF ranges via [`validate_endpoint_ip`].
pub fn validate_quic_seed_multiaddr(addr: &MultiAddr) -> Result<SocketAddr, S3nomiError> {
    let sock = extract_multiaddr_udp_socket(addr).ok_or_else(|| {
        S3nomiError::invalid_endpoint(
            "Autonomi QUIC bootstrap multiaddr must specify a concrete IPv4/IPv6 UDP socket address",
        )
    })?;
    if sock.port() == 0 {
        return Err(S3nomiError::invalid_endpoint(
            "Autonomi QUIC bootstrap multiaddr UDP port cannot be 0",
        ));
    }
    validate_endpoint_ip(sock.ip())?;
    Ok(sock)
}

/// Parses and validates optional custom QUIC bootstrap seed strings (accepting
/// `/ip4/.../udp/.../quic[/p2p/...]` multiaddrs and `ip:port` socket addresses via
/// `ant_core::network_defaults::parse_quic_seed`), rejecting SSRF addresses and mixed loopback +
/// non-loopback seed lists (`allow_loopback = true` is rejected by mainnet QUIC peers).
pub fn parse_custom_quic_seeds(raw_seeds: &[String]) -> Result<Vec<MultiAddr>, S3nomiError> {
    let mut out = Vec::new();
    let mut saw_loopback = false;
    let mut saw_remote = false;

    for raw in raw_seeds {
        for token in raw.split([',', '\n', ';']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let addr = ant_core::network_defaults::parse_quic_seed(trimmed).map_err(|e| {
                S3nomiError::invalid_endpoint(format!(
                    "Invalid custom Autonomi QUIC bootstrap multiaddr '{}': {}",
                    redact_diagnostic_text(trimmed.to_string()),
                    redact_diagnostic_text(e.to_string())
                ))
            })?;
            let sock = validate_quic_seed_multiaddr(&addr)?;
            if is_loopback_ip(sock.ip()) {
                saw_loopback = true;
            } else {
                saw_remote = true;
            }
            if saw_loopback && saw_remote {
                return Err(S3nomiError::invalid_endpoint(
                    "Cannot mix loopback and remote Autonomi QUIC bootstrap seeds in the same configuration",
                ));
            }
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    Ok(out)
}

/// Returns `Some(optional_port)` if `endpoint` points to a loopback host (`127.0.0.0/8`, `::1`,
/// `[::ffff:127.0.0.1]`, `localhost`, or FQDN `localhost.`), or `None` for non-loopback endpoints.
pub fn detect_loopback_endpoint_port(endpoint: &str) -> Option<Option<u16>> {
    let parsed = url::Url::parse(endpoint.trim()).ok()?;
    let host = parsed.host_str()?;
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let host_no_dot = stripped.trim_end_matches('.');
    let is_loopback = host_no_dot.eq_ignore_ascii_case("localhost")
        || stripped.parse::<IpAddr>().is_ok_and(is_loopback_ip);
    if is_loopback {
        Some(parsed.port())
    } else {
        None
    }
}

/// Checks whether `addr` is a strictly loopback local devnet QUIC peer whose UDP port is actively
/// bound by a running process (`AddrInUse`). Non-loopback IPs always return `false` so local
/// `--devnet` discovery can NEVER dial external hosts.
pub fn is_local_devnet_peer_reachable(addr: &MultiAddr) -> bool {
    let Some(sock_addr) = extract_multiaddr_udp_socket(addr) else {
        return false;
    };
    if sock_addr.port() == 0 || !is_loopback_ip(sock_addr.ip()) {
        return false;
    }
    let probe_addr = match sock_addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), sock_addr.port()),
            None => sock_addr,
        },
        IpAddr::V4(_) => sock_addr,
    };
    match UdpSocket::bind(probe_addr) {
        Ok(_probe) => false,
        Err(e) => e.kind() == std::io::ErrorKind::AddrInUse,
    }
}

#[cfg(unix)]
#[inline]
fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
pub(crate) fn verify_discovery_file_uid_meta(
    file_uid: u32,
    effective_uid: u32,
    trust: DiscoveryFileTrust,
    display_label: &str,
) -> Result<(), String> {
    let trusted = match trust {
        DiscoveryFileTrust::CurrentUidOnly => file_uid == effective_uid,
        DiscoveryFileTrust::CurrentUidOrRoot => file_uid == effective_uid || file_uid == 0,
    };
    if !trusted {
        return Err(format!(
            "Security error: refusing discovery file '{display_label}' owned by untrusted UID {file_uid} (expected {effective_uid})"
        ));
    }
    Ok(())
}

/// Securely opens and reads up to `MAX_LOCAL_DEVNET_DISCOVERY_FILE_BYTES` (`4 MiB`) of a discovery
/// or bootstrap config file through [`open_verified_regular_file_read`] (full parent symlink walk,
/// `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`, and `(dev, ino)` TOCTOU verification) plus Unix
/// UID ownership enforcement.
pub(crate) fn read_verified_discovery_file_utf8(
    path: &Path,
    trust: DiscoveryFileTrust,
) -> Result<Option<String>, String> {
    #[cfg(not(unix))]
    let _ = trust;

    let Some(path_str) = path.to_str() else {
        return Err("Refusing non-UTF-8 discovery file path".to_string());
    };
    let redacted_label = redact_diagnostic_text(path_str.to_string());

    let (file, verified_len) =
        match open_verified_regular_file_read(path_str, MAX_LOCAL_DEVNET_DISCOVERY_FILE_BYTES) {
            Ok(pair) => pair,
            Err(e) if e.code == S3nomiErrorCode::NotFound => return Ok(None),
            Err(e) => return Err(redact_diagnostic_text(e.message)),
        };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let fd_meta = file.metadata().map_err(|e| {
            format!(
                "Failed to inspect opened descriptor '{redacted_label}': {}",
                redact_diagnostic_text(e.to_string())
            )
        })?;
        verify_discovery_file_uid_meta(
            fd_meta.uid(),
            current_effective_uid(),
            trust,
            &redacted_label,
        )?;
    }

    let cap = usize::try_from(verified_len)
        .unwrap_or(MAX_LOCAL_DEVNET_DISCOVERY_FILE_BYTES as usize)
        .min(MAX_LOCAL_DEVNET_DISCOVERY_FILE_BYTES as usize);
    let mut buf = Vec::new();
    if cap > 0 && buf.try_reserve_exact(cap).is_err() {
        return Err(format!(
            "Unable to reserve {cap} bytes for discovery file '{redacted_label}'"
        ));
    }
    let mut limited = file.take(MAX_LOCAL_DEVNET_DISCOVERY_FILE_BYTES + 1);
    limited.read_to_end(&mut buf).map_err(|e| {
        format!(
            "Failed to read '{redacted_label}': {}",
            redact_diagnostic_text(e.to_string())
        )
    })?;
    if (buf.len() as u64) > MAX_LOCAL_DEVNET_DISCOVERY_FILE_BYTES {
        return Err(format!(
            "Discovery file '{redacted_label}' grew past {} bytes",
            MAX_LOCAL_DEVNET_DISCOVERY_FILE_BYTES
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("Invalid UTF-8 in '{redacted_label}': {e}"))
}

/// Securely opens `server.log` via [`open_verified_regular_file_read`] + Unix UID ownership check
/// and reads a bounded `<= 4 MiB` window (`2 MiB` head + `2 MiB` tail when `server.log` exceeds
/// `4 MiB`, up to `SERVER_LOG_MAX_BYTES = 16 MiB`) using lossy UTF-8 decoding so active long-lived
/// `--devnet` logs (> `4 MiB` or containing arbitrary byte output) remain discoverable without
/// allocating unbounded RAM.
pub(crate) fn read_verified_server_log_window_lossy(
    path: &Path,
    trust: DiscoveryFileTrust,
) -> Result<Option<String>, String> {
    #[cfg(not(unix))]
    let _ = trust;

    let Some(path_str) = path.to_str() else {
        return Err("Refusing non-UTF-8 server.log path".to_string());
    };
    let redacted_label = redact_diagnostic_text(path_str.to_string());

    let (mut file, verified_len) = match open_verified_regular_file_read(path_str, u64::MAX) {
        Ok(pair) => pair,
        Err(e) if e.code == S3nomiErrorCode::NotFound => return Ok(None),
        Err(e) => return Err(redact_diagnostic_text(e.message)),
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let fd_meta = file.metadata().map_err(|e| {
            format!(
                "Failed to inspect opened descriptor '{redacted_label}': {}",
                redact_diagnostic_text(e.to_string())
            )
        })?;
        verify_discovery_file_uid_meta(
            fd_meta.uid(),
            current_effective_uid(),
            trust,
            &redacted_label,
        )?;
    }

    let max_full = SERVER_LOG_HEAD_TAIL_WINDOW_BYTES * 2;
    if verified_len <= max_full {
        let cap = usize::try_from(verified_len).unwrap_or(max_full as usize);
        let mut buf = Vec::new();
        if cap > 0 && buf.try_reserve_exact(cap).is_err() {
            return Err(format!(
                "Unable to reserve {cap} bytes for '{redacted_label}'"
            ));
        }
        file.take(max_full).read_to_end(&mut buf).map_err(|e| {
            format!(
                "Failed to read '{redacted_label}': {}",
                redact_diagnostic_text(e.to_string())
            )
        })?;
        return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
    }

    let window_cap = (max_full as usize) + 1;
    let mut combined = Vec::new();
    if combined.try_reserve_exact(window_cap).is_err() {
        return Err(format!(
            "Unable to reserve {window_cap} bytes for '{redacted_label}' head+tail window"
        ));
    }
    (&mut file)
        .take(SERVER_LOG_HEAD_TAIL_WINDOW_BYTES)
        .read_to_end(&mut combined)
        .map_err(|e| {
            format!(
                "Failed to read head of '{redacted_label}': {}",
                redact_diagnostic_text(e.to_string())
            )
        })?;
    combined.push(b'\n');
    let tail_offset = verified_len.saturating_sub(SERVER_LOG_HEAD_TAIL_WINDOW_BYTES);
    if file.seek(SeekFrom::Start(tail_offset)).is_ok() {
        let _ = file
            .take(SERVER_LOG_HEAD_TAIL_WINDOW_BYTES)
            .read_to_end(&mut combined);
    }
    Ok(Some(String::from_utf8_lossy(&combined).into_owned()))
}

fn load_devnet_manifest_multiaddrs_safe(
    path: &Path,
    trust: DiscoveryFileTrust,
) -> Result<Option<Vec<MultiAddr>>, String> {
    let Some(raw) = read_verified_discovery_file_utf8(path, trust)? else {
        return Ok(None);
    };
    let redacted_path = redact_diagnostic_text(path.display().to_string());
    let manifest: DevnetManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("Failed to parse devnet manifest '{redacted_path}': {e}"))?;
    let peers =
        ant_core::config::resolve_bootstrap_multiaddrs(&[], Some(&manifest)).map_err(|e| {
            format!("Failed to resolve devnet bootstrap peers from '{redacted_path}': {e}")
        })?;
    if peers.is_empty() {
        Ok(None)
    } else {
        Ok(Some(peers))
    }
}

/// Extracts QUIC bootstrap multiaddrs logged by `LocalDevnet::start` (`bootstrap: [...]`) from a
/// local `s3nomi_srv_{port}/server.log` file when `devnet-manifest.json` was not written separately.
pub(crate) fn parse_devnet_multiaddrs_from_server_log(log_text: &str) -> Vec<MultiAddr> {
    let mut latest = Vec::new();
    for line in log_text.lines() {
        let Some(idx) = line.find("bootstrap:") else {
            continue;
        };
        let tail = &line[idx + "bootstrap:".len()..];
        let Some(open_bracket) = tail.find('[') else {
            continue;
        };
        let after_open = &tail[open_bracket + 1..];
        let Some(close_bracket) = after_open.find(']') else {
            continue;
        };
        let list_body = &after_open[..close_bracket];
        let mut parsed_line = Vec::new();
        for item in list_body.split(',') {
            let token = item.trim().trim_matches('"').trim_matches('\'');
            let token = token
                .strip_prefix("MultiAddr(")
                .and_then(|s| s.strip_suffix(')'))
                .unwrap_or(token)
                .trim_matches('"');
            if token.is_empty() {
                continue;
            }
            if let Ok(addr) = ant_core::network_defaults::parse_quic_seed(token) {
                if validate_quic_seed_multiaddr(&addr).is_ok_and(|sa| is_loopback_ip(sa.ip()))
                    && !parsed_line.contains(&addr)
                {
                    parsed_line.push(addr);
                }
            }
        }
        if !parsed_line.is_empty() {
            latest = parsed_line;
        }
    }
    latest
}

/// Builds the ordered, deduplicated list of candidate `devnet-manifest.json` paths for `--devnet`.
///
/// When `port_hint` is a non-default port (`Some(p)` with `p != 8080`), strictly checks only
/// port-scoped manifests (`devnet-manifest-{p}.json` and `{temp_dir}/{prefix}_{p}/devnet-manifest*.json`)
/// so an unrelated host process's unscoped `~/.local/share/autonomi/devnet-manifest.json` is never
/// loaded for a different loopback port.
pub fn candidate_devnet_manifest_paths_for_port(
    explicit_manifest: Option<&Path>,
    port_hint: Option<u16>,
    temp_dir: &Path,
    ant_data_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Vec<PathBuf> {
    if let Some(exp) = explicit_manifest {
        return vec![exp.to_path_buf()];
    }
    let mut out = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    let port_scoped_filename = port_hint.map(|p| format!("devnet-manifest-{p}.json"));
    if let Some(port) = port_hint {
        for prefix in ["s3nomi_srv", "s3nomi_test", "s3nomi_fixture"] {
            let port_dir = temp_dir.join(format!("{prefix}_{port}"));
            if let Some(ref scoped_name) = port_scoped_filename {
                push_unique(port_dir.join(scoped_name));
            }
            push_unique(port_dir.join(DEVNET_MANIFEST_FILENAME));
        }
        if let Some(ref scoped_name) = port_scoped_filename {
            if let Some(dir) = ant_data_dir {
                push_unique(dir.join(scoped_name));
            }
            if let Some(dir) = cwd {
                push_unique(
                    dir.join(".local")
                        .join("share")
                        .join("autonomi")
                        .join(scoped_name),
                );
            }
        }
    }
    let allow_unscoped_fallback = matches!(port_hint, None | Some(8080));
    if allow_unscoped_fallback {
        if let Some(dir) = ant_data_dir {
            push_unique(dir.join(DEVNET_MANIFEST_FILENAME));
        }
        push_unique(PathBuf::from(SERVICE_DEVNET_MANIFEST_PATH));
        if let Some(dir) = cwd {
            push_unique(
                dir.join(".local")
                    .join("share")
                    .join("autonomi")
                    .join(DEVNET_MANIFEST_FILENAME),
            );
        }
    }
    out
}

/// Discovers active, UDP-reachable local `--devnet` QUIC bootstrap multiaddrs without ever falling
/// back to mainnet (`34.2`). Returns [`S3nomiErrorCode::OutOfBandUdpBlocked`] when no active local
/// devnet QUIC peers are reachable (e.g. unit tests running against `MockS3Server`).
pub fn discover_local_devnet_peers(port_hint: Option<u16>) -> Result<Vec<MultiAddr>, S3nomiError> {
    let explicit_env = std::env::var("S3NOMI_DEVNET_MANIFEST")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let temp_dir = std::env::temp_dir();
    let ant_data_dir = ant_core::config::data_dir().ok();
    let cwd = std::env::current_dir().ok();
    discover_local_devnet_peers_with_dirs(
        explicit_env.as_deref(),
        port_hint,
        &temp_dir,
        ant_data_dir.as_deref(),
        cwd.as_deref(),
    )
}

pub(crate) fn discover_local_devnet_peers_with_dirs(
    explicit_manifest: Option<&Path>,
    port_hint: Option<u16>,
    temp_dir: &Path,
    ant_data_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<Vec<MultiAddr>, S3nomiError> {
    if let Some(exp) = explicit_manifest {
        let redacted_exp = redact_diagnostic_text(exp.display().to_string());
        let peers = load_devnet_manifest_multiaddrs_safe(exp, DiscoveryFileTrust::CurrentUidOrRoot)
            .map_err(|e| S3nomiError::out_of_band_udp_blocked(redact_diagnostic_text(e)))?
            .ok_or_else(|| {
                S3nomiError::out_of_band_udp_blocked(format!(
                    "Explicit S3NOMI_DEVNET_MANIFEST '{redacted_exp}' does not exist or contains no QUIC bootstrap peers"
                ))
            })?;
        let reachable: Vec<MultiAddr> = peers
            .into_iter()
            .filter(is_local_devnet_peer_reachable)
            .collect();
        if reachable.is_empty() {
            return Err(S3nomiError::out_of_band_udp_blocked(format!(
                "Explicit S3NOMI_DEVNET_MANIFEST '{redacted_exp}' has no reachable active local loopback QUIC peers"
            )));
        }
        return Ok(reachable);
    }

    let candidates =
        candidate_devnet_manifest_paths_for_port(None, port_hint, temp_dir, ant_data_dir, cwd);
    for path in &candidates {
        let trust = if path.starts_with(temp_dir) {
            DiscoveryFileTrust::CurrentUidOnly
        } else {
            DiscoveryFileTrust::CurrentUidOrRoot
        };
        if let Ok(Some(peers)) = load_devnet_manifest_multiaddrs_safe(path, trust) {
            let reachable: Vec<MultiAddr> = peers
                .into_iter()
                .filter(is_local_devnet_peer_reachable)
                .collect();
            if !reachable.is_empty() {
                return Ok(reachable);
            }
        }
    }

    if let Some(port) = port_hint {
        for dir_name in [
            format!("s3nomi_srv_{port}"),
            format!("s3nomi_fixture_{port}"),
        ] {
            let log_path = temp_dir.join(dir_name).join("server.log");
            if let Ok(Some(log_text)) =
                read_verified_server_log_window_lossy(&log_path, DiscoveryFileTrust::CurrentUidOnly)
            {
                let peers = parse_devnet_multiaddrs_from_server_log(&log_text);
                let reachable: Vec<MultiAddr> = peers
                    .into_iter()
                    .filter(is_local_devnet_peer_reachable)
                    .collect();
                if !reachable.is_empty() {
                    return Ok(reachable);
                }
            }
        }
    }

    Err(S3nomiError::out_of_band_udp_blocked(
        "No active local Autonomi --devnet QUIC peers reachable for loopback endpoint",
    ))
}

pub(crate) fn parse_and_validate_mainnet_bootstrap_toml(
    toml_text: &str,
) -> Result<Option<Vec<MultiAddr>>, S3nomiError> {
    let seeds = ant_core::network_defaults::parse_bootstrap_seeds(toml_text).map_err(|e| {
        S3nomiError::out_of_band_p2p_failed(format!(
            "Invalid bootstrap_peers.toml: {}",
            redact_diagnostic_text(e.to_string())
        ))
    })?;
    if seeds.quic.is_empty() {
        return Ok(None);
    }
    let mut validated = Vec::with_capacity(seeds.quic.len());
    for addr in seeds.quic {
        let sock = validate_quic_seed_multiaddr(&addr)?;
        if is_loopback_ip(sock.ip()) {
            return Err(S3nomiError::invalid_endpoint(
                "Mainnet bootstrap_peers.toml must not contain loopback QUIC peer addresses",
            ));
        }
        if !validated.contains(&addr) {
            validated.push(addr);
        }
    }
    Ok(Some(validated))
}

fn resolve_mainnet_bootstrap_peers() -> Result<Vec<MultiAddr>, S3nomiError> {
    if let Ok(cfg_dir) = ant_core::config::config_dir() {
        let toml_path = cfg_dir.join("bootstrap_peers.toml");
        if let Ok(Some(toml_text)) =
            read_verified_discovery_file_utf8(&toml_path, DiscoveryFileTrust::CurrentUidOrRoot)
        {
            if let Some(validated) = parse_and_validate_mainnet_bootstrap_toml(&toml_text)? {
                return Ok(validated);
            }
        }
    }
    let bundled = ant_core::network_defaults::bundled_bootstrap_seeds().map_err(|e| {
        S3nomiError::out_of_band_p2p_failed(format!(
            "Failed to load bundled Autonomi QUIC bootstrap seeds: {}",
            redact_diagnostic_text(e.to_string())
        ))
    })?;
    if bundled.quic.is_empty() {
        return Err(S3nomiError::out_of_band_udp_blocked(
            "No Autonomi QUIC bootstrap seeds available",
        ));
    }
    Ok(bundled.quic)
}

/// Resolves `(bootstrap_peers, allow_loopback)` for the given [`OobBootstrapSource`].
pub fn resolve_oob_bootstrap_peers(
    source: &OobBootstrapSource,
) -> Result<(Vec<MultiAddr>, bool), S3nomiError> {
    match source {
        OobBootstrapSource::Mainnet => {
            let peers = resolve_mainnet_bootstrap_peers()?;
            Ok((peers, false))
        }
        OobBootstrapSource::LocalDevnet { port_hint } => {
            let peers = discover_local_devnet_peers(*port_hint)?;
            Ok((peers, true))
        }
        OobBootstrapSource::CustomSeeds(raw_seeds) => {
            let peers = parse_custom_quic_seeds(raw_seeds)?;
            if peers.is_empty() {
                return Err(S3nomiError::invalid_endpoint(
                    "Custom Autonomi QUIC bootstrap seed list is empty",
                ));
            }
            // `parse_custom_quic_seeds` guarantees homogeneous loopback vs remote seeds, so
            // `allow_loopback` is `true` if and only if ALL seeds are loopback.
            let allow_loopback = peers.iter().all(|addr| {
                extract_multiaddr_udp_socket(addr).is_some_and(|sa| is_loopback_ip(sa.ip()))
            });
            Ok((peers, allow_loopback))
        }
    }
}

/// Classifies an initial `Client::connect_multiaddrs` error: 100% unreachable UDP handshakes map to
/// [`S3nomiErrorCode::OutOfBandUdpBlocked`] so callers can deterministically fall back to HTTP `Range`
/// when a firewall blocks all outbound UDP, while config/argument errors map to `OutOfBandP2pFailed`.
pub fn classify_ant_connect_error(err: ant_core::data::Error) -> S3nomiError {
    let detail = redact_diagnostic_text(err.to_string());
    match err {
        ant_core::data::Error::Network(_)
        | ant_core::data::Error::Timeout(_)
        | ant_core::data::Error::InsufficientPeers(_)
        | ant_core::data::Error::Io(_) => S3nomiError::out_of_band_udp_blocked(format!(
            "Direct Autonomi QUIC handshake unreachable across all bootstrap peers: {detail}"
        )),
        _ => S3nomiError::out_of_band_p2p_failed(format!(
            "Failed to initialize Autonomi QUIC client: {detail}"
        )),
    }
}

/// Classifies a `client.chunk_get` failure given the live connected-peer count (`connected_peers == 0`
/// on transport/timeout errors indicates 100% UDP loss -> [`S3nomiErrorCode::OutOfBandUdpBlocked`];
/// otherwise [`S3nomiErrorCode::OutOfBandP2pFailed`]).
pub fn classify_ant_chunk_error(err: ant_core::data::Error, connected_peers: u32) -> S3nomiError {
    let detail = redact_diagnostic_text(err.to_string());
    let transport_failure = matches!(
        err,
        ant_core::data::Error::Network(_)
            | ant_core::data::Error::Timeout(_)
            | ant_core::data::Error::InsufficientPeers(_)
            | ant_core::data::Error::Io(_)
    );
    if transport_failure && connected_peers == 0 {
        S3nomiError::out_of_band_udp_blocked(format!(
            "Autonomi QUIC network lost all peer connections (0 connected peers): {detail}"
        ))
    } else {
        S3nomiError::out_of_band_p2p_failed(format!("Autonomi P2P chunk fetch failed: {detail}"))
    }
}

/// Drops an `Arc<T>` on a detached background thread named `"s3nomi-oob-retire"` so potentially
/// blocking resource teardown (`P2PNode` / QUIC endpoint shutdown) never blocks UI, FRB worker,
/// or `s3nomi-oob-quic` Tokio runtime threads (`34.2`).
pub(crate) fn retire_arc_off_thread<T>(handle: Arc<T>)
where
    T: Send + Sync + 'static,
{
    let spawn_res = std::thread::Builder::new()
        .name("s3nomi-oob-retire".to_string())
        .spawn(move || {
            drop(handle);
        });
    if let Err(_fallback_err) = spawn_res {
        // Fallback only under OS thread exhaustion (`EAGAIN`).
    }
}

/// Clears `client.chunk_cache()` immediately and drops `client` on a detached background thread so
/// `P2PNode` / QUIC endpoint teardown never blocks UI or FRB worker threads (`34.2`).
pub fn retire_client_off_thread(client: Arc<Client>) {
    client.chunk_cache().clear();
    retire_arc_off_thread(client);
}

#[derive(Clone)]
struct PooledClientEntry {
    client: Arc<Client>,
    created_at: Instant,
}

/// Process-wide reusable pool of read-only Autonomi QUIC [`Client`] instances (`34.2`).
///
/// Keyed by [`OobBootstrapSource`] (`Mainnet`, `LocalDevnet`, or `CustomSeeds`) with single-flight
/// async connection establishment so concurrent multi-worker folder downloads share one QUIC node
/// and one bounded [`ChunkCache`].
pub struct OobClientPool {
    entries: Mutex<HashMap<OobBootstrapSource, PooledClientEntry>>,
    connect_gate: tokio::sync::Mutex<()>,
    max_client_age: Duration,
}

impl Default for OobClientPool {
    fn default() -> Self {
        Self::new()
    }
}

impl OobClientPool {
    pub fn new() -> Self {
        Self::with_max_client_age(OOB_MAX_CLIENT_AGE)
    }

    pub fn with_max_client_age(max_client_age: Duration) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            connect_gate: tokio::sync::Mutex::new(()),
            max_client_age,
        }
    }

    fn lock_entries(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<OobBootstrapSource, PooledClientEntry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns a healthy pooled read-only `Arc<Client>` for `source`, connecting and caching one
    /// (with zero EVM wallet keys and bounded `ChunkCache`) if absent or rotated past `max_client_age`.
    pub async fn get_or_connect(
        &self,
        source: &OobBootstrapSource,
    ) -> Result<Arc<Client>, S3nomiError> {
        let mut expired_to_retire: Option<Arc<Client>> = None;
        {
            let mut guard = self.lock_entries();
            if let Some(existing) = guard.get(source) {
                if existing.created_at.elapsed() < self.max_client_age {
                    return Ok(Arc::clone(&existing.client));
                }
                if let Some(removed) = guard.remove(source) {
                    expired_to_retire = Some(removed.client);
                }
            }
        }
        if let Some(old) = expired_to_retire {
            retire_client_off_thread(old);
        }

        // Single-flight concurrent connects without holding `std::sync::Mutex` across `.await`.
        let _connect_guard = self.connect_gate.lock().await;
        {
            let guard = self.lock_entries();
            if let Some(existing) = guard.get(source) {
                if existing.created_at.elapsed() < self.max_client_age {
                    return Ok(Arc::clone(&existing.client));
                }
            }
        }

        let (peers, allow_loopback) = resolve_oob_bootstrap_peers(source)?;
        let cfg = build_oob_client_config(allow_loopback);
        let raw_client = Client::connect_multiaddrs(&peers, cfg)
            .await
            .map_err(classify_ant_connect_error)?;
        let client = Arc::new(apply_oob_chunk_cache(raw_client));

        let displaced = {
            let mut guard = self.lock_entries();
            guard
                .insert(
                    source.clone(),
                    PooledClientEntry {
                        client: Arc::clone(&client),
                        created_at: Instant::now(),
                    },
                )
                .map(|old| old.client)
        };
        if let Some(old) = displaced {
            retire_client_off_thread(old);
        }
        Ok(client)
    }

    /// Immediately clears every pooled `Client`'s in-memory `ChunkCache` (`O(cap)`, `< 10 µs`,
    /// zero blocking I/O) directly through borrowed `&entry.client` references under `self.entries`
    /// so zero `Arc<Client>` clones are ever dropped synchronously on a `#[frb(sync)]` UI thread.
    pub fn scrub_chunk_caches(&self) -> usize {
        let guard = self.lock_entries();
        for entry in guard.values() {
            entry.client.chunk_cache().clear();
        }
        guard.len()
    }

    /// Returns `true` when `candidate` is currently the active pooled `Client` for `source`.
    pub fn is_active_client(&self, source: &OobBootstrapSource, candidate: &Arc<Client>) -> bool {
        let guard = self.lock_entries();
        guard
            .get(source)
            .is_some_and(|e| Arc::ptr_eq(&e.client, candidate))
    }

    /// Atomically releases an external `Arc<Client>` handle without TOCTOU races:
    /// - If `client` is still the active pooled entry for `source`, drops `client` **while** the
    ///   pool mutex is held (`strong_count >= 2 -> >= 1`, guaranteed non-blocking refcount
    ///   decrement with zero possibility of invoking `Client::drop` on the caller thread).
    /// - Otherwise, releases the pool mutex and delegates `client` to [`retire_client_off_thread`].
    pub fn release_client_handle(&self, source: &OobBootstrapSource, client: Arc<Client>) {
        let guard = self.lock_entries();
        if guard
            .get(source)
            .is_some_and(|e| Arc::ptr_eq(&e.client, &client))
        {
            drop(client);
            drop(guard);
        } else {
            drop(guard);
            retire_client_off_thread(client);
        }
    }

    /// Evicts `source` if `expected_client` is still the active entry and retires it off-thread.
    pub fn evict_if_same(&self, source: &OobBootstrapSource, expected_client: &Arc<Client>) {
        let removed = {
            let mut guard = self.lock_entries();
            if guard
                .get(source)
                .is_some_and(|e| Arc::ptr_eq(&e.client, expected_client))
            {
                guard.remove(source).map(|e| e.client)
            } else {
                None
            }
        };
        if let Some(old) = removed {
            retire_client_off_thread(old);
        }
    }

    /// Evicts and retires all pooled QUIC clients off-thread (clearing their chunk caches first).
    pub fn evict_and_retire_all(&self) -> usize {
        let drained: Vec<Arc<Client>> = {
            let mut guard = self.lock_entries();
            guard.drain().map(|(_, e)| e.client).collect()
        };
        let count = drained.len();
        for client in drained {
            retire_client_off_thread(client);
        }
        count
    }

    #[cfg(test)]
    pub(crate) fn pooled_client_count(&self) -> usize {
        self.lock_entries().len()
    }
}

static GLOBAL_OOB_POOL: OnceLock<Arc<OobClientPool>> = OnceLock::new();
static GLOBAL_OOB_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

#[cfg(test)]
thread_local! {
    static THREAD_OOB_SCRUB_INVOCATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Returns the process-wide [`OobClientPool`].
pub fn global_oob_client_pool() -> &'static Arc<OobClientPool> {
    GLOBAL_OOB_POOL.get_or_init(|| Arc::new(OobClientPool::new()))
}

/// Immediately clears all cached container chunks in the global [`OobClientPool`] (`34.2`).
/// Invoked automatically on `VaultAuthState::lock_vault`, `forget_credentials`, and primary
/// session `Drop`.
pub fn scrub_oob_chunk_caches() -> usize {
    #[cfg(test)]
    THREAD_OOB_SCRUB_INVOCATIONS.with(|c| c.set(c.get().saturating_add(1)));
    match GLOBAL_OOB_POOL.get() {
        Some(pool) => pool.scrub_chunk_caches(),
        None => 0,
    }
}

/// Thread-local counter of [`scrub_oob_chunk_caches`] calls on the current test thread (isolated
/// from parallel test threads dropping their own sessions).
#[cfg(test)]
pub(crate) fn oob_cache_scrub_invocation_count() -> u64 {
    THREAD_OOB_SCRUB_INVOCATIONS.with(|c| c.get())
}

/// Evicts and off-thread retires all pooled QUIC clients in the global [`OobClientPool`] (`34.2`).
pub fn evict_and_retire_all_oob_clients() -> usize {
    match GLOBAL_OOB_POOL.get() {
        Some(pool) => pool.evict_and_retire_all(),
        None => 0,
    }
}

fn oob_tokio_runtime() -> Result<&'static tokio::runtime::Runtime, S3nomiError> {
    let init_res = GLOBAL_OOB_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("s3nomi-oob-quic")
            .thread_stack_size(NATIVE_WORKER_STACK_BYTES)
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to initialize Out-of-Band QUIC Tokio runtime: {e}"))
    });
    match init_res {
        Ok(rt) => Ok(rt),
        Err(msg) => Err(S3nomiError::internal(msg.clone())),
    }
}

/// Fallibly drives an async Out-of-Band P2P future to completion on the bounded OOB Tokio runtime.
///
/// Always dispatches via [`std::thread::scope`] onto a dedicated `s3nomi-oob-bridge` thread with
/// an [`NATIVE_WORKER_STACK_BYTES`] (`8 MiB`) stack and zero thread-local Tokio context so:
/// - deep `ant-core`/`saorsa-core` async state machines never run on `1 MiB` FRB/JNI/Win32 stacks,
/// - nested `block_on` / `block_in_place` panics inside active Tokio runtimes are impossible.
pub fn run_on_oob_runtime<T, F>(fut: F) -> Result<T, S3nomiError>
where
    F: Future<Output = Result<T, S3nomiError>> + Send,
    T: Send,
{
    let rt = oob_tokio_runtime()?;
    std::thread::scope(|s| {
        let builder = std::thread::Builder::new()
            .name("s3nomi-oob-bridge".to_string())
            .stack_size(NATIVE_WORKER_STACK_BYTES);
        let handle = builder
            .spawn_scoped(s, move || rt.block_on(fut))
            .map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed to spawn Out-of-Band Tokio runtime bridge thread: {e}"
                ))
            })?;
        match handle.join() {
            Ok(res) => res,
            Err(panic_payload) => std::panic::resume_unwind(panic_payload),
        }
    })
}

/// Convenience wrapper driving a `Send` future on the bounded OOB Tokio runtime via a dedicated
/// [`NATIVE_WORKER_STACK_BYTES`] (`8 MiB`) `s3nomi-oob-bridge` thread (safe across plain OS
/// threads, `1 MiB` FRB/JNI/Win32 workers, `CurrentThread` runtimes, `MultiThread` workers, and
/// `Handle::enter()` contexts).
pub fn block_on_oob<F>(fut: F) -> F::Output
where
    F: Future + Send,
    F::Output: Send,
{
    std::thread::scope(|s| {
        let builder = std::thread::Builder::new()
            .name("s3nomi-oob-bridge".to_string())
            .stack_size(NATIVE_WORKER_STACK_BYTES);
        let handle = builder
            .spawn_scoped(s, move || match oob_tokio_runtime() {
                Ok(rt) => rt.block_on(fut),
                Err(e) => tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap_or_else(|_| panic!("{e}"))
                    .block_on(fut),
            })
            .unwrap_or_else(|e| {
                panic!("Failed to spawn Out-of-Band Tokio runtime bridge thread: {e}")
            });
        match handle.join() {
            Ok(out) => out,
            Err(panic_payload) => std::panic::resume_unwind(panic_payload),
        }
    })
}

/// Production [`ChunkFetcher`] backed by a pooled read-only `ant_core::data::Client` (`34.2`).
///
/// Implements [`Drop`] so that if its `Arc<Client>` was evicted or rotated out of [`OobClientPool`]
/// mid-flight (or constructed without a backing pool), the final `Arc<Client>` drop is delegated to
/// [`retire_client_off_thread`] rather than running `Client::drop` synchronously on
/// `s3nomi-oob-quic` or the caller thread.
pub struct AntCoreChunkFetcher {
    client: Option<Arc<Client>>,
    pool: Option<Arc<OobClientPool>>,
    source: OobBootstrapSource,
}

impl Drop for AntCoreChunkFetcher {
    fn drop(&mut self) {
        let Some(client) = self.client.take() else {
            return;
        };
        match self.pool.as_ref() {
            Some(pool) => pool.release_client_handle(&self.source, client),
            None => retire_client_off_thread(client),
        }
    }
}

impl AntCoreChunkFetcher {
    pub fn new(
        client: Arc<Client>,
        pool: Option<Arc<OobClientPool>>,
        source: OobBootstrapSource,
    ) -> Self {
        Self {
            client: Some(client),
            pool,
            source,
        }
    }

    pub async fn connect_from_global_pool(source: OobBootstrapSource) -> Result<Self, S3nomiError> {
        let pool = Arc::clone(global_oob_client_pool());
        let client = pool.get_or_connect(&source).await?;
        Ok(Self::new(client, Some(pool), source))
    }

    pub fn client(&self) -> Option<&Arc<Client>> {
        self.client.as_ref()
    }
}

impl ChunkFetcher for AntCoreChunkFetcher {
    fn fetch_chunk<'a>(
        &'a self,
        addr: XorName,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.client.as_ref().ok_or_else(|| {
                S3nomiError::internal("AntCoreChunkFetcher accessed after client retirement")
            })?;
            match client.chunk_get(&addr).await {
                Ok(Some(chunk)) => Ok(Some(chunk.content)),
                Ok(None) => Ok(None),
                Err(err) => {
                    let health = client.network_health().await;
                    let classified = classify_ant_chunk_error(err, health.connected_peers);
                    if classified.code == S3nomiErrorCode::OutOfBandUdpBlocked {
                        if let Some(ref pool) = self.pool {
                            pool.evict_if_same(&self.source, client);
                        }
                    }
                    Err(classified)
                }
            }
        })
    }
}
