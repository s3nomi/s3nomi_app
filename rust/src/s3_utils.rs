use crate::errors::S3nomiError;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};

/// Global opt-in toggle routing authenticated vault downloads via Gateway HTTPS
/// instead of direct Autonomi P2P and skipping direct P2P `Verify-on-Commit` UDP probes (`38.1.3`).
/// Never applies to public `/s/<share_id>` links.
static PRIVACY_PROXY_READ_ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOW_DIRECT_UDP_WITH_PROXY: AtomicBool = AtomicBool::new(false);

/// Returns the raw stored opt-in Privacy Proxy Read toggle without consulting active
/// explicit or environment proxies.
#[inline]
pub fn explicit_privacy_proxy_read_global() -> bool {
    PRIVACY_PROXY_READ_ENABLED.load(Ordering::Acquire)
}

/// Returns `true` when the user has explicitly opted in to allowing direct Autonomi QUIC UDP
/// traffic alongside an active proxy (`--allow-direct-udp-with-proxy`).
#[inline]
pub fn allow_direct_udp_with_proxy_global() -> bool {
    ALLOW_DIRECT_UDP_WITH_PROXY.load(Ordering::Acquire)
}

/// Enables or disables the explicit direct-UDP bypass override alongside an active proxy.
#[inline]
pub fn set_allow_direct_udp_with_proxy_global(allow: bool) {
    ALLOW_DIRECT_UDP_WITH_PROXY.store(allow, Ordering::Release);
}

#[inline]
pub fn privacy_proxy_read_for_endpoint(endpoint: Option<&str>) -> bool {
    if explicit_privacy_proxy_read_global() {
        return true;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::s3_client::effective_proxy_suppresses_direct_udp_for_endpoint(endpoint)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = endpoint;
        false
    }
}

/// Non-blocking variant of [`privacy_proxy_read_for_endpoint`] safe for `#[frb(sync)]`
/// UI threads: consults the explicit toggle, environment variables, and cached OS proxy
/// snapshot without performing subprocess or registry I/O.
#[inline]
pub fn privacy_proxy_read_for_endpoint_nonblocking(endpoint: Option<&str>) -> bool {
    if explicit_privacy_proxy_read_global() {
        return true;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::s3_client::effective_proxy_suppresses_direct_udp_for_endpoint_nonblocking(endpoint)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = endpoint;
        false
    }
}

#[inline]
pub fn privacy_proxy_read_global() -> bool {
    if PRIVACY_PROXY_READ_ENABLED.load(Ordering::Acquire) {
        return true;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::s3_client::effective_proxy_suppresses_direct_udp()
    }
    #[cfg(target_arch = "wasm32")]
    {
        false
    }
}

pub fn set_privacy_proxy_read_global(enabled: bool) {
    PRIVACY_PROXY_READ_ENABLED.store(enabled, Ordering::Release);
    #[cfg(not(target_arch = "wasm32"))]
    if enabled {
        // Scrub in-memory chunk caches synchronously, then evict and retire all pooled
        // QUIC clients off-thread so live P2P sockets never keep sending UDP packets.
        let _ = crate::oob_read::scrub_oob_chunk_caches();
        let _ = crate::oob_read::evict_and_retire_all_oob_clients();
    }
}

#[cfg(test)]
fn privacy_proxy_test_rwlock() -> &'static std::sync::RwLock<()> {
    static LOCK: std::sync::OnceLock<std::sync::RwLock<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::RwLock::new(()))
}

#[cfg(test)]
pub(crate) fn privacy_proxy_test_read_lock() -> std::sync::RwLockReadGuard<'static, ()> {
    privacy_proxy_test_rwlock()
        .read()
        .unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) fn privacy_proxy_test_write_lock() -> std::sync::RwLockWriteGuard<'static, ()> {
    privacy_proxy_test_rwlock()
        .write()
        .unwrap_or_else(|e| e.into_inner())
}

/// Canonical datamap sentinel for objects spooled on the s3nomi gateway awaiting
/// decentralized Autonomi P2P commit.
pub const SPOOLED_DATAMAP: &str = "spooled";

/// Canonical URI scheme prefix for committed Autonomi DataMap coordinates.
pub const AUTONOMI_URI_PREFIX: &str = "autonomi://";

/// Reserved per-bucket v3 zero-knowledge vault canary object key (`29.5`, `29.35`).
pub const VAULT_CANARY_OBJECT_KEY: &str = ".s3nomi-vault-canary.v3";

/// Reserved per-bucket `S3N\x03`-encrypted multi-device monotonic vector-clock sentinel (`38.1`).
pub const VAULT_EPOCH_OBJECT_KEY: &str = ".s3nomi-vault-epoch.v3";

/// Canonical default tenant identifier for local s3nomi daemon provisioning (`29.6`).
pub const DEFAULT_LOCAL_SERVER_TENANT: &str = "dev-tenant";

/// Canonical default bucket name for local s3nomi daemon provisioning (`29.6`).
pub const DEFAULT_LOCAL_SERVER_BUCKET: &str = "dev-bucket";

/// Canonical error message returned when a non-loopback `http://` gateway endpoint is rejected.
pub const INSECURE_ENDPOINT_ERROR: &str =
    "Gateway endpoint is not secure (HTTPS or loopback required)";

/// Maximum UTF-8 byte length retained for sanitized wire/XML error excerpts (`36.2`).
pub const MAX_WIRE_ERROR_TEXT_BYTES: usize = 512;

/// Returns `true` for Unicode bidirectional formatting/override/isolate/mark codepoints
/// (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`) that can spoof
/// filename extensions (e.g. RLO `invoice_\u{202e}fdp.exe`) or reorder log lines (`36.2`).
#[inline]
pub fn is_unicode_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` for zero-width spoofing, invisible Unicode `Cf` format characters,
/// and Unicode Tag codepoints (`U+00AD`, `U+034F`, `U+180E`, `U+200B..=U+200D`,
/// `U+2060..=U+2064`, `U+206A..=U+206F`, `U+FEFF`, `U+FFF9..=U+FFFB`,
/// `U+E0000..=U+E007F`) that can disguise filenames, inject hidden tags, or split secret
/// tokens (`36.2`).
#[inline]
pub fn is_zero_width_spoof_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlSanitizeMode {
    /// Strip 7-bit ANSI/ECMA-48 and 8-bit C1 escape sequences only (preserving slashes/backslashes
    /// outside escape payloads so path splitting runs safely afterwards).
    EscapesOnly,
    /// Strip all C0/C1/DEL controls, ANSI/ECMA-48 sequences, bidi controls, and zero-width chars.
    StripAllControls,
    /// Collapse `\r`/`\n`/`\t` to single `' '`, strip all other C0/C1/DEL controls, ANSI/ECMA-48
    /// sequences, bidi controls, and zero-width chars.
    SingleLineSpace,
    /// Normalize `\r\n` -> `\n` and lone `\r` -> `' '`, preserve `\n` and `\t`, and strip all
    /// other C0/C1/DEL controls, ANSI/ECMA-48 sequences, bidi controls, and zero-width chars.
    MultilinePreserveNewlineTab,
}

#[inline]
fn skip_csi_sequence(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], 0x20..=0x3F) {
        i += 1;
    }
    if i < bytes.len() && matches!(bytes[i], 0x40..=0x7E) {
        i += 1;
    }
    i
}

#[inline]
fn skip_string_escape_sequence(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x07 || b == 0x18 || b == 0x1A {
            return i + 1;
        }
        if b == b'\n' || b == b'\r' {
            // Stop before line breaks so an unterminated OSC/DCS/PM/APC never swallows trailing lines.
            return i;
        }
        if b == 0x1B {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                return i + 2;
            }
            // Non-ST ESC starts a new escape sequence; stop here so the outer scanner processes it.
            return i;
        }
        if b == 0xC2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9C {
            // 8-bit C1 ST (`U+009C`)
            return i + 2;
        }
        let step = s[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    i
}

#[inline]
fn skip_esc_sequence(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    i += 1; // skip 0x1B
    if i >= bytes.len() {
        return i;
    }
    match bytes[i] {
        b'[' => skip_csi_sequence(bytes, i + 1),
        b']' | b'P' | b'X' | b'^' | b'_' => skip_string_escape_sequence(s, i + 1),
        0x20..=0x2F => {
            while i < bytes.len() && matches!(bytes[i], 0x20..=0x2F) {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], 0x30..=0x7E) {
                i += 1;
            }
            i
        }
        0x30..=0x7E => i + 1,
        _ => i,
    }
}

/// Truncates `s` to at most `max_bytes` UTF-8 bytes on a valid char boundary, appending `suffix`
/// when `s.len() > max_bytes` (or always when `force_suffix == true`), unless `max_bytes < suffix.len()`.
fn truncate_utf8_with_ellipsis_impl(
    s: &str,
    max_bytes: usize,
    suffix: &str,
    force_suffix: bool,
) -> String {
    if !force_suffix && s.len() <= max_bytes {
        return s.to_string();
    }
    let effective_suffix = if max_bytes >= suffix.len() {
        suffix
    } else {
        ""
    };
    let budget = max_bytes.saturating_sub(effective_suffix.len());
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::new();
    let total = end + effective_suffix.len();
    if out.try_reserve(total).is_err() {
        return String::new();
    }
    out.push_str(&s[..end]);
    out.push_str(effective_suffix);
    out
}

/// Truncates `s` to at most `max_bytes` UTF-8 bytes on a valid char boundary, appending `suffix`
/// when truncated (unless `max_bytes < suffix.len()`, in which case only a valid prefix is returned).
pub fn truncate_utf8_safe_with_suffix(s: &str, max_bytes: usize, suffix: &str) -> String {
    truncate_utf8_with_ellipsis_impl(s, max_bytes, suffix, false)
}

fn sanitize_untrusted_text_impl(
    input: &str,
    mode: ControlSanitizeMode,
    max_bytes: Option<usize>,
) -> String {
    if input.is_empty() || max_bytes == Some(0) {
        return String::new();
    }
    let bytes = input.as_bytes();
    let mut out = String::new();
    let prealloc = max_bytes
        .map(|m| m.saturating_add(4))
        .unwrap_or(input.len())
        .min(64 * 1024);
    if prealloc > 0 && out.try_reserve(prealloc).is_err() {
        return String::new();
    }

    let mut truncated = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i = skip_esc_sequence(input, i);
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        let next_i = i + ch.len_utf8();

        match ch {
            '\u{009B}' => {
                i = skip_csi_sequence(bytes, next_i);
                continue;
            }
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                i = skip_string_escape_sequence(input, next_i);
                continue;
            }
            _ => {}
        }
        if mode != ControlSanitizeMode::EscapesOnly
            && (is_unicode_bidi_control(ch) || is_zero_width_spoof_char(ch))
        {
            i = next_i;
            continue;
        }

        let mapped: Option<char> = match mode {
            ControlSanitizeMode::EscapesOnly => Some(ch),
            ControlSanitizeMode::StripAllControls => {
                if ch.is_control() {
                    None
                } else {
                    Some(ch)
                }
            }
            ControlSanitizeMode::SingleLineSpace => match ch {
                '\r' | '\n' | '\t' => {
                    if out.as_bytes().last() == Some(&b' ') {
                        None
                    } else {
                        Some(' ')
                    }
                }
                _ if ch.is_control() => None,
                _ => Some(ch),
            },
            ControlSanitizeMode::MultilinePreserveNewlineTab => match ch {
                '\r' => {
                    if next_i < bytes.len() && bytes[next_i] == b'\n' {
                        i = next_i + 1;
                        let push_ch = '\n';
                        if let Some(limit) = max_bytes {
                            if out.len() + push_ch.len_utf8() > limit {
                                truncated = true;
                                break;
                            }
                        }
                        if out.try_reserve(push_ch.len_utf8()).is_err() {
                            truncated = true;
                            break;
                        }
                        out.push(push_ch);
                        continue;
                    }
                    if out.as_bytes().last() == Some(&b' ') {
                        None
                    } else {
                        Some(' ')
                    }
                }
                '\n' | '\t' => Some(ch),
                _ if ch.is_control() => None,
                _ => Some(ch),
            },
        };

        if let Some(out_ch) = mapped {
            let need = out_ch.len_utf8();
            if let Some(limit) = max_bytes {
                if out.len() + need > limit {
                    truncated = true;
                    break;
                }
            }
            if out.try_reserve(need).is_err() {
                truncated = true;
                break;
            }
            out.push(out_ch);
        }
        i = next_i;
    }

    if truncated {
        if let Some(limit) = max_bytes {
            return truncate_utf8_with_ellipsis_impl(&out, limit, "...", true);
        }
    }
    out
}

/// Sanitizes untrusted wire/XML error text into a single-line, terminal-escape-free,
/// bidi-free, zero-width-free UTF-8 excerpt bounded strictly to `<= max_bytes` bytes (`36.2`).
pub fn sanitize_wire_error_text(input: &str, max_bytes: usize) -> String {
    sanitize_untrusted_text_impl(input, ControlSanitizeMode::SingleLineSpace, Some(max_bytes))
}

/// Sanitizes single-line diagnostic fields (`source`, `summary`, `app_version`, `platform`),
/// stripping ANSI/ECMA-48 escapes, C0/C1 controls, bidi overrides, and zero-width chars while
/// collapsing `\r`/`\n`/`\t` to single spaces so attackers cannot forge fake log lines (`36.2`).
pub fn sanitize_diagnostic_single_line_text(input: &str) -> String {
    sanitize_untrusted_text_impl(input, ControlSanitizeMode::SingleLineSpace, None)
}

/// Sanitizes multiline diagnostic details (`redact_diagnostic_text`, `details`), stripping
/// ANSI/ECMA-48 escapes, `\r` line-overwrite smuggling, C0/C1 controls, bidi overrides, and
/// zero-width chars while preserving `\n` and `\t` (`36.2`).
pub fn sanitize_diagnostic_multiline_text(input: &str) -> String {
    sanitize_untrusted_text_impl(
        input,
        ControlSanitizeMode::MultilinePreserveNewlineTab,
        None,
    )
}

/// Strips ANSI/ECMA-48 escape sequences, C0/C1 controls, Unicode bidi formatting/override
/// codepoints, and zero-width spoofing characters from an untrusted filename/path segment (`36.2`).
pub fn strip_escapes_bidi_zw_controls(input: &str) -> String {
    sanitize_untrusted_text_impl(input, ControlSanitizeMode::StripAllControls, None)
}

pub(crate) fn extract_embedded_ipv4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    if !v6.is_loopback() && !v6.is_unspecified() {
        if let Some(v4) = v6.to_ipv4() {
            return Some(v4);
        }
    }
    let segs = v6.segments();
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(std::net::Ipv4Addr::from(
            ((segs[6] as u32) << 16) | (segs[7] as u32),
        ));
    }
    None
}

fn validate_endpoint_ipv4(v4: std::net::Ipv4Addr) -> Result<(), S3nomiError> {
    if v4.octets()[0] == 0 {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Forbidden: Unspecified IPv4 address ({v4}) is rejected"
        )));
    }
    if v4.is_link_local() {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Forbidden: Cloud metadata service or link-local IP ({v4}) is rejected"
        )));
    }
    if v4 == std::net::Ipv4Addr::new(100, 100, 100, 200) {
        return Err(S3nomiError::invalid_endpoint(
            "Forbidden: Cloud metadata service IP (100.100.100.200) is rejected",
        ));
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Forbidden: Multicast or broadcast IPv4 address ({v4}) is rejected"
        )));
    }
    Ok(())
}

fn validate_endpoint_ipv6(v6: std::net::Ipv6Addr) -> Result<(), S3nomiError> {
    if v6.is_unspecified() {
        return Err(S3nomiError::invalid_endpoint(
            "Forbidden: Unspecified IPv6 address (::) is rejected",
        ));
    }
    if v6.is_multicast() {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Forbidden: Multicast IPv6 address ({v6}) is rejected"
        )));
    }
    let segs = v6.segments();
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Forbidden: Link-local IPv6 address ({v6}) is rejected"
        )));
    }
    if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Forbidden: Cloud metadata service IPv6 address ({v6}) is rejected"
        )));
    }
    if let Some(v4) = extract_embedded_ipv4(v6) {
        validate_endpoint_ipv4(v4)?;
    }
    Ok(())
}

pub(crate) fn validate_endpoint_ip(ip: std::net::IpAddr) -> Result<(), S3nomiError> {
    match ip {
        std::net::IpAddr::V4(v4) => validate_endpoint_ipv4(v4),
        std::net::IpAddr::V6(v6) => validate_endpoint_ipv6(v6),
    }
}

fn validate_endpoint_domain(domain: &str) -> Result<(), S3nomiError> {
    let clean = domain.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Err(S3nomiError::invalid_endpoint(
            "Endpoint must include a host name or IP address",
        ));
    }
    if matches!(
        clean.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
    ) || clean.ends_with(".metadata.google.internal")
        || clean.ends_with(".metadata.goog")
        || clean.contains("169.254.169.254")
    {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Forbidden: Cloud metadata service host ({domain}) is rejected"
        )));
    }
    Ok(())
}

fn parse_and_validate_endpoint(endpoint: &str) -> Result<url::Url, S3nomiError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::invalid_endpoint("Endpoint cannot be empty"));
    }
    if trimmed.contains('\0') {
        return Err(S3nomiError::invalid_endpoint(
            "Forbidden: Endpoint contains null bytes",
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c == '\x7f')
    {
        return Err(S3nomiError::invalid_endpoint(
            "Endpoint cannot contain whitespace or control characters",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return Err(S3nomiError::invalid_endpoint(
            "Endpoint must start with http:// or https://",
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(S3nomiError::invalid_endpoint(
            "Endpoint must include a host name or IP address",
        ));
    }
    if authority.contains('\\') {
        return Err(S3nomiError::invalid_endpoint(
            "Forbidden: Endpoint authority cannot contain backslashes",
        ));
    }
    if authority.contains('@') {
        return Err(S3nomiError::invalid_endpoint(
            "Forbidden: Endpoint URL cannot contain userinfo credentials",
        ));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| S3nomiError::invalid_endpoint(format!("Invalid endpoint URL: {e}")))?;
    if parsed.path() != "/" {
        return Err(S3nomiError::invalid_endpoint(
            "Endpoint URL cannot contain a path component",
        ));
    }
    if parsed.query().is_some() || trimmed.contains('?') {
        return Err(S3nomiError::invalid_endpoint(
            "Endpoint URL cannot contain a query string",
        ));
    }
    if parsed.fragment().is_some() || trimmed.contains('#') {
        return Err(S3nomiError::invalid_endpoint(
            "Endpoint URL cannot contain a URL fragment",
        ));
    }
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => {
            validate_endpoint_ip(std::net::IpAddr::V4(v4))?;
            let raw_host = authority.split(':').next().unwrap_or("");
            if raw_host.parse::<std::net::Ipv4Addr>() != Ok(v4) {
                return Err(S3nomiError::invalid_endpoint(format!(
                    "Forbidden: Non-canonical IPv4 address encoding ({raw_host}) is rejected"
                )));
            }
            Ok(parsed)
        }
        Some(url::Host::Ipv6(v6)) => {
            validate_endpoint_ip(std::net::IpAddr::V6(v6))?;
            Ok(parsed)
        }
        Some(url::Host::Domain(domain)) => {
            validate_endpoint_domain(domain)?;
            Ok(parsed)
        }
        None => Err(S3nomiError::invalid_endpoint(
            "Endpoint must include a host name or IP address",
        )),
    }
}

/// Validates an s3nomi gateway endpoint URL against SSRF, cloud metadata IPs/hosts,
/// non-canonical IPv4 encodings, userinfo, and path/query/fragment injection (`3.4`, `30.10`).
pub fn validate_endpoint(endpoint: &str) -> Result<(), S3nomiError> {
    parse_and_validate_endpoint(endpoint).map(|_| ())
}

/// Returns `true` if `endpoint` passes `validate_endpoint` and uses either `https://`
/// or a loopback host (`127.0.0.0/8`, `[::1]`, or `localhost`).
pub fn is_endpoint_secure(endpoint: &str) -> bool {
    let Ok(parsed) = parse_and_validate_endpoint(endpoint) else {
        return false;
    };
    if parsed.scheme() == "https" {
        return true;
    }
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(d)) => d.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validates `endpoint` and requires HTTPS or loopback transport (`29.8`, `29.47`, `30.10`).
pub fn ensure_endpoint_secure_transport(endpoint: &str) -> Result<(), S3nomiError> {
    validate_endpoint(endpoint)?;
    if !is_endpoint_secure(endpoint) {
        return Err(S3nomiError::insecure_endpoint(INSECURE_ENDPOINT_ERROR));
    }
    Ok(())
}

/// Returns `true` if `key` matches the reserved per-bucket vault canary sentinel (`29.5`, `29.35`).
pub fn is_vault_canary_key(key: &str) -> bool {
    normalize_object_key(key) == VAULT_CANARY_OBJECT_KEY
}

/// Returns `true` if `key` matches the reserved per-bucket `.s3nomi-vault-epoch.v3` sentinel (`38.1`).
pub fn is_vault_epoch_key(key: &str) -> bool {
    normalize_object_key(key) == VAULT_EPOCH_OBJECT_KEY
}

/// Returns `true` if `key` matches any reserved internal vault sentinel
/// (`.s3nomi-vault-canary.v3` or `.s3nomi-vault-epoch.v3`) (`38.1`).
pub fn is_reserved_vault_sentinel_key(key: &str) -> bool {
    let clean = normalize_object_key(key);
    clean == VAULT_CANARY_OBJECT_KEY || clean == VAULT_EPOCH_OBJECT_KEY
}

/// Rejects direct user upload, download, sharing, or deletion of reserved vault sentinels
/// (`.s3nomi-vault-canary.v3` and `.s3nomi-vault-epoch.v3`) (`38.1`).
pub fn reject_reserved_vault_sentinel_key(key: &str) -> Result<(), S3nomiError> {
    let clean = normalize_object_key(key);
    if clean == VAULT_CANARY_OBJECT_KEY {
        return Err(S3nomiError::invalid_object_key(format!(
            "Object key '{VAULT_CANARY_OBJECT_KEY}' is reserved for s3nomi vault key verification"
        )));
    }
    if clean == VAULT_EPOCH_OBJECT_KEY {
        return Err(S3nomiError::invalid_object_key(format!(
            "Object key '{VAULT_EPOCH_OBJECT_KEY}' is reserved for s3nomi vault anti-rollback epoch tracking"
        )));
    }
    Ok(())
}

/// Encodes arbitrary bytes as a lowercase hexadecimal string.
pub fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes.as_ref())
}

/// Computes the SHA-256 digest of `data` and returns it as a lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(hasher.finalize())
}

/// Formats an RGB color triple as a `#rrggbb` lowercase hex string.
pub fn format_rgb_hex(r: u8, g: u8, b: u8) -> String {
    format!("#{}", hex_encode([r, g, b]))
}

/// RFC 3986 percent-encoding as required by AWS SigV4 (unreserved characters kept;
/// `'/'` preserved when `keep_slash` is `true`).
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Normalizes a bucket name segment by trimming surrounding whitespace and slashes.
pub fn normalize_bucket_name(name: &str) -> &str {
    name.trim().trim_matches('/')
}

#[inline]
fn is_ws_or_bom(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

/// Normalizes an S3 object key by stripping leading `'/'` (and leading UTF-8 BOM `U+FEFF`)
/// characters while preserving valid leading and trailing spaces in S3 object keys.
pub fn normalize_object_key(key: &str) -> &str {
    key.trim_start_matches(['/', '\u{FEFF}'])
}

/// Returns `true` if `key` is empty or consists solely of whitespace, `U+FEFF`, and `'/'` characters.
pub fn is_empty_or_slash_only_key(key: &str) -> bool {
    key.trim_matches(|c: char| is_ws_or_bom(c) || c == '/')
        .is_empty()
}

/// Normalizes an S3 folder prefix: strips leading `'/'`, returns `None` if empty or
/// whitespace/slash-only, and ensures a trailing `'/'` while preserving valid spaces.
pub fn normalize_folder_prefix(folder_prefix: &str) -> Option<String> {
    let clean_slice = normalize_object_key(folder_prefix);
    if is_empty_or_slash_only_key(clean_slice) {
        return None;
    }
    let mut clean = clean_slice.to_string();
    if !clean.ends_with('/') {
        clean.push('/');
    }
    Some(clean)
}

/// Normalizes an explorer listing prefix (`"/"` becomes `""`, otherwise strips leading `'/'`).
pub fn normalize_listing_prefix(prefix: &str) -> String {
    if prefix == "/" {
        String::new()
    } else {
        prefix.trim_start_matches('/').to_string()
    }
}

/// Strips surrounding whitespace and double quotes from an S3 ETag header or XML value.
pub fn normalize_etag(etag: &str) -> String {
    etag.trim().trim_matches('"').to_string()
}

/// Computes the s3nomi gateway's composite multipart `ETag` identity for the exact part list
/// the client submitted to `CompleteMultipartUpload` (`32.3`). Mirrors the gateway's
/// `compute_composite_multipart_etag` byte-for-byte: parts sorted by `part_number` ascending,
/// each part `ETag` trimmed of surrounding double quotes, hex-decoded when valid hex (raw
/// UTF-8 bytes otherwise), fed into a single BLAKE3 hash, producing
/// `"<blake3_hex>-<part_count>"` (unquoted). An indeterminate post-`CompleteMultipartUpload`
/// `HeadObject` reconciliation probe MUST match this value against the observed object `ETag`
/// to prove the object at the key is the result of *this* write — size alone is ambiguous
/// under routine same-size overwrites.
pub fn composite_multipart_etag(parts: &[(i32, String)]) -> String {
    let mut sorted = parts.to_vec();
    sorted.sort_by_key(|(pn, _)| *pn);
    let mut combined_hasher = blake3::Hasher::new();
    for (_pn, etag) in &sorted {
        let trimmed = etag.trim().trim_matches('"');
        if let Ok(raw_bytes) = hex::decode(trimmed) {
            combined_hasher.update(&raw_bytes);
        } else {
            combined_hasher.update(trimmed.as_bytes());
        }
    }
    let combined_hash_hex = combined_hasher.finalize().to_hex().to_string();
    format!("{combined_hash_hex}-{}", sorted.len())
}

/// Returns `true` if `stem` (case-insensitively) matches a reserved Windows DOS/Win32
/// device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, and superscript
/// variants `COM¹`/`COM²`/`COM³`/`LPT¹`/`LPT²`/`LPT³`).
pub fn is_windows_reserved_device_stem(stem: &str) -> bool {
    let trimmed = stem.trim_matches(is_ws_or_bom);
    if trimmed.is_empty() {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

fn replace_unsafe_filename_chars_fallible(input: &str) -> String {
    let mut out = String::new();
    if out.try_reserve(input.len()).is_err() {
        return String::new();
    }
    for c in input.chars() {
        let mapped = if matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            '_'
        } else {
            c
        };
        if out.try_reserve(mapped.len_utf8()).is_err() {
            return String::new();
        }
        out.push(mapped);
    }
    out
}

fn prefix_underscore_fallible(s: &str, fallback_literal: &str) -> String {
    let mut out = String::new();
    if out.try_reserve(1 + s.len()).is_err() {
        return fallback_literal.to_string();
    }
    out.push('_');
    out.push_str(s);
    out
}

/// Sanitizes a single local filesystem path segment so it is safe across POSIX, macOS,
/// mobile, and Windows/NTFS/FAT32/exFAT filesystems: strips ANSI/ECMA-48 escape sequences,
/// C0/C1/DEL controls, Unicode bidi overrides/isolates/marks, and zero-width/Tag/Cf spoofing
/// characters, replaces `< > : " / \ | ? *` with `_`, strips trailing dots/spaces, and
/// prefixes `_` onto Windows DOS device names (`29.63`, `36.2`).
pub fn sanitize_local_path_segment(segment: &str, fallback: &str) -> String {
    let clean_fallback_raw = strip_escapes_bidi_zw_controls(fallback);
    let clean_fallback_trimmed = clean_fallback_raw.trim_matches(is_ws_or_bom);
    let clean_fallback_replaced = replace_unsafe_filename_chars_fallible(clean_fallback_trimmed);
    let eff_fallback_slice = clean_fallback_replaced
        .trim_end_matches(['.', ' '])
        .trim_start_matches(is_ws_or_bom);
    let eff_fallback =
        if eff_fallback_slice.is_empty() || eff_fallback_slice == "." || eff_fallback_slice == ".."
        {
            "downloaded_object".to_string()
        } else {
            let stem = eff_fallback_slice.split('.').next().unwrap_or("");
            if is_windows_reserved_device_stem(stem) {
                prefix_underscore_fallible(eff_fallback_slice, "downloaded_object")
            } else {
                eff_fallback_slice.to_string()
            }
        };

    let stripped = strip_escapes_bidi_zw_controls(segment);
    let trimmed = stripped.trim_matches(is_ws_or_bom);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return eff_fallback;
    }
    let replaced = replace_unsafe_filename_chars_fallible(trimmed);
    let cleaned = replaced
        .trim_end_matches(['.', ' '])
        .trim_start_matches(is_ws_or_bom);
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return eff_fallback;
    }
    let stem = cleaned.split('.').next().unwrap_or("");
    if is_windows_reserved_device_stem(stem) {
        prefix_underscore_fallible(cleaned, &eff_fallback)
    } else {
        cleaned.to_string()
    }
}

/// Sanitizes a relative download path for `os_name` (stripping 7-bit ANSI/ECMA-48 & 8-bit C1
/// escape sequences, normalizing `\` to `/`, stripping C0/C1 controls, Unicode bidi overrides,
/// and zero-width/Tag/Cf spoofing chars on ALL OSes, stripping `.`/`..` segments, and applying
/// Win32 filename sanitization on `"windows"` while preserving valid POSIX segments/whitespace on
/// Linux/macOS/iOS/Android) (`36.2`).
pub fn sanitize_download_relative_path(rel_path: &str, os_name: &str) -> String {
    let is_win = os_name.trim().eq_ignore_ascii_case("windows");
    let escape_stripped =
        sanitize_untrusted_text_impl(rel_path, ControlSanitizeMode::EscapesOnly, None);
    let normalized = escape_stripped.replace('\\', "/");
    let mut out = String::new();
    for raw_seg in normalized.split('/') {
        let seg_clean = strip_escapes_bidi_zw_controls(raw_seg);
        if seg_clean.is_empty() || seg_clean == "." || seg_clean == ".." {
            continue;
        }
        let next_seg = if is_win {
            sanitize_local_path_segment(&seg_clean, "unnamed")
        } else {
            seg_clean
        };
        let extra = usize::from(!out.is_empty()) + next_seg.len();
        if out.try_reserve(extra).is_err() {
            return out;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(&next_seg);
    }
    out
}

/// Extracts and sanitizes a safe local download filename from an S3 object key across
/// Linux, Windows (`Path::join("D:...")` drive prefixes, NTFS `:` Alternate Data Streams,
/// `< > " | ? *`, trailing dots/spaces, and DOS device names), macOS, mobile, and Web,
/// stripping ANSI/C1 escape sequences, C0/C1 controls, Unicode bidi overrides, and
/// zero-width/Tag/Cf spoofing chars BEFORE splitting on `'/'` while leaving canonical
/// remote `s3_key` addressing unaltered (`36.2`).
pub fn sanitize_download_filename(key: &str) -> String {
    let clean = strip_escapes_bidi_zw_controls(key);
    let trimmed_key = normalize_object_key(clean.trim());
    let leaf = trimmed_key
        .trim_end_matches('/')
        .split('/')
        .rfind(|s| !s.is_empty() && *s != "." && *s != "..")
        .unwrap_or("");
    sanitize_local_path_segment(leaf, "downloaded_object")
}

/// Sanitizes a suggested local download filename or host path (`/` or `\`) for native
/// mobile/browser export bridges (`AndroidSafBridge`, `AppleStorageBridge`, `platform_io_web`),
/// stripping ANSI/C1 escapes, C0/C1 controls, bidi/zero-width/Tag/Cf spoofing chars BEFORE
/// splitting on `'/'`/`'\\'`, skipping `.` and `..` segments, neutralizing Win32/POSIX
/// hazardous characters and DOS device stems, and returning `fallback` (defaulting to
/// `"download.bin"`) when empty.
pub fn sanitize_bridge_download_filename(path_or_name: &str, fallback: &str) -> String {
    let eff_fallback = if strip_escapes_bidi_zw_controls(fallback)
        .trim_matches(is_ws_or_bom)
        .is_empty()
    {
        "download.bin"
    } else {
        fallback
    };
    let clean = strip_escapes_bidi_zw_controls(path_or_name);
    let leaf = clean
        .split(['/', '\\'])
        .rfind(|s| !s.is_empty() && *s != "." && *s != "..")
        .unwrap_or("");
    sanitize_local_path_segment(leaf, eff_fallback)
}

/// Builds the canonical S3 object request path `/{bucket}/{key}` with RFC 3986 encoding.
pub fn object_path(bucket: &str, key: &str) -> String {
    format!(
        "/{}/{}",
        uri_encode(normalize_bucket_name(bucket), false),
        uri_encode(normalize_object_key(key), true)
    )
}

/// Builds the canonical S3 bucket listing path `/{bucket}` with RFC 3986 encoding.
pub fn bucket_list_path(bucket: &str) -> String {
    format!("/{}", uri_encode(normalize_bucket_name(bucket), false))
}

/// Builds the canonical s3nomi bucket manifest path `/_s3nomi/manifest/{bucket}`.
pub fn bucket_manifest_path(bucket: &str) -> String {
    format!(
        "/_s3nomi/manifest/{}",
        uri_encode(normalize_bucket_name(bucket), false)
    )
}

/// Validates a bucket name against `s3nomi::gateway::S3Gateway::validate_s3_bucket_name`.
pub fn validate_bucket_name(name: &str) -> Result<(), S3nomiError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name must be between 1 and 63 bytes long",
        ));
    }
    if trimmed == "__batch__" || trimmed == "__system__" {
        return Err(S3nomiError::invalid_bucket_name(format!(
            "Bucket name '{trimmed}' is reserved by s3nomi"
        )));
    }
    if trimmed == "." || trimmed.contains("..") {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be '.' or contain '..'",
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot contain path separators or null bytes",
        ));
    }
    if name.chars().any(|c| c.is_control())
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Returns `true` strictly when `bucket` satisfies DNS bucket naming rules enforced by
/// `/_s3nomi/datamap-key/{bucket}` (`3..=63` lowercase ASCII alphanumeric, `-`, `.`; no `..`;
/// not an IPv4 dotted quad).
pub(crate) fn is_strict_dns_datamap_bucket_name(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    if !(3..=63).contains(&bytes.len()) {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    if !bytes.iter().all(|&b| is_alnum(b) || b == b'-' || b == b'.') {
        return false;
    }
    if bucket.contains("..") || bucket.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    true
}

/// Validates a tenant identifier against `s3nomi-onboard` / `QuotaActor::onboard_subscriber_sync` rules
/// and safe CLI/shell identifier constraints.
pub fn validate_tenant_name(name: &str) -> Result<(), S3nomiError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant name must be between 1 and 63 bytes long",
        ));
    }
    if trimmed == "__batch__" || trimmed == "__system__" || trimmed == "__autonomi_batch__" {
        return Err(S3nomiError::invalid_tenant_name(format!(
            "Tenant name '{trimmed}' is reserved by s3nomi"
        )));
    }
    if trimmed == "." || trimmed.contains("..") {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant name cannot be '.' or contain '..'",
        ));
    }
    if trimmed.starts_with('-') {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant name cannot start with a hyphen",
        ));
    }
    if name.chars().any(|c| c.is_control())
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant name may only contain ASCII alphanumeric characters, hyphens, underscores, or dots",
        ));
    }
    Ok(())
}

/// Escapes special characters (`\`, `"`, `$`, `` ` ``) for safe interpolation inside double-quoted POSIX shell `export` statements.
pub fn escape_shell_double_quoted(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for c in val.chars() {
        match c {
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Unescapes a double-quoted POSIX shell value produced by `escape_shell_double_quoted`.
pub fn unescape_shell_double_quoted(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    let mut chars = val.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            } else {
                out.push('\\');
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Validates an S3 object key against `s3nomi::gateway::validate_and_sanitize_s3_key`.
pub fn validate_object_key(key: &str) -> Result<(), S3nomiError> {
    if key.contains('\0') {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot contain null bytes",
        ));
    }
    if key.chars().any(|c| c.is_ascii_control() || c == '\u{FEFF}') {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot contain control characters",
        ));
    }
    let trimmed = normalize_object_key(key);
    if is_empty_or_slash_only_key(trimmed) {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }
    if trimmed.len() > 1024 {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot exceed 1024 bytes",
        ));
    }
    if trimmed.trim_matches('.').is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot consist solely of dots",
        ));
    }
    if trimmed
        .split(['/', '\\'])
        .any(|seg| seg == "." || seg == "..")
        || trimmed.contains("..")
    {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot contain '.' or '..' path traversal sequences",
        ));
    }
    Ok(())
}

/// Validates `key` and returns the normalized key (trimmed, leading `'/'` removed).
pub fn validate_and_normalize_object_key(key: &str) -> Result<String, S3nomiError> {
    validate_object_key(key)?;
    Ok(normalize_object_key(key).to_string())
}

/// Validates and normalizes an S3 file object key for payload upload, rejecting folder-marker
/// trailing `'/'` keys and the reserved `.s3nomi-vault-canary.v3` sentinel (`29.43`, `30.8`).
pub fn validate_upload_file_key(key: &str) -> Result<String, S3nomiError> {
    let clean = validate_and_normalize_object_key(key)?;
    if clean.ends_with('/') {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot end with \"/\" when uploading a file payload",
        ));
    }
    reject_reserved_vault_sentinel_key(&clean)?;
    Ok(clean)
}

/// Normalizes `folder_path` to a trailing-slash folder marker key and validates it.
pub fn validate_and_normalize_folder_key(folder_path: &str) -> Result<String, S3nomiError> {
    let clean = normalize_folder_prefix(folder_path)
        .ok_or_else(|| S3nomiError::invalid_object_key("Folder path cannot be empty"))?;
    validate_object_key(&clean)?;
    Ok(clean)
}

/// Prefix identifying raw stored tenant-sealed hybrid-PQ `DataMap` tokens (`s3dm1:<base64url>`).
pub const TENANT_SEALED_DATAMAP_PREFIX: &str = "s3dm1:";

/// URI scheme prefix wrapped around `s3dm1:` tokens in S3 response headers (`autonomi-sealed://s3dm1:...`).
pub const TENANT_SEALED_DATAMAP_URI_PREFIX: &str = "autonomi-sealed://";

/// Returns `true` if `data_map` is a structurally non-empty tenant-sealed `s3dm1:` token
/// (either bare `"s3dm1:<payload>"` or URI-wrapped `"autonomi-sealed://s3dm1:<payload>"`).
pub fn is_tenant_sealed_datamap(data_map: &str) -> bool {
    let trimmed = data_map.trim_matches(is_ws_or_bom);
    if trimmed.is_empty() || trimmed.contains('\u{FEFF}') {
        return false;
    }
    let bare = trimmed
        .strip_prefix(TENANT_SEALED_DATAMAP_URI_PREFIX)
        .unwrap_or(trimmed);
    bare.strip_prefix(TENANT_SEALED_DATAMAP_PREFIX)
        .is_some_and(|rest| !rest.is_empty())
}

/// If `data_map` is a tenant-sealed `s3dm1:` token (bare or `autonomi-sealed://` URI-wrapped),
/// returns the raw `"s3dm1:<payload>"` token suitable for opaque `.ndjson` / `.s3nomi-manifest.v3`
/// coordinate archives.
pub fn strip_tenant_sealed_datamap_for_archive(data_map: &str) -> Option<&str> {
    let trimmed = data_map.trim_matches(is_ws_or_bom);
    if !is_tenant_sealed_datamap(trimmed) {
        return None;
    }
    Some(
        trimmed
            .strip_prefix(TENANT_SEALED_DATAMAP_URI_PREFIX)
            .unwrap_or(trimmed),
    )
}

/// Unseals a tenant-sealed `"s3dm1:..."` or `"autonomi-sealed://s3dm1:..."` coordinate strictly
/// in client RAM into a zeroizing `"autonomi://<json>"` URI. Plain `"autonomi://..."` URIs are
/// returned unchanged in a `Zeroizing<String>`.
pub fn unseal_datamap_uri_if_sealed(
    raw_uri: &str,
    master_key: Option<&[u8; 32]>,
) -> Result<zeroize::Zeroizing<String>, S3nomiError> {
    let trimmed = raw_uri.trim_matches(is_ws_or_bom);
    if !is_tenant_sealed_datamap(trimmed) {
        return Ok(zeroize::Zeroizing::new(trimmed.to_string()));
    }
    let mk = master_key.ok_or_else(|| {
        S3nomiError::missing_vault_key(
            "Tenant master key is required to unseal tenant-sealed s3dm1: DataMap coordinates",
        )
    })?;
    let unsealed_json = crate::crypto_v3::open_tenant_sealed_datamap_v1(mk, trimmed)?;
    let mut uri = zeroize::Zeroizing::new(String::with_capacity(
        AUTONOMI_URI_PREFIX.len() + unsealed_json.len(),
    ));
    uri.push_str(AUTONOMI_URI_PREFIX);
    uri.push_str(&unsealed_json);
    Ok(uri)
}

/// Returns `true` if and only if `data_map` is a committed `autonomi://` or tenant-sealed
/// `s3dm1:` / `autonomi-sealed://s3dm1:` DataMap URI (excluding empty strings, `"spooled"`,
/// and legacy synthetic prefixes).
pub fn is_committed_datamap(data_map: &str) -> bool {
    let trimmed = data_map.trim_matches(is_ws_or_bom);
    if is_tenant_sealed_datamap(trimmed) {
        return true;
    }
    !trimmed.is_empty()
        && trimmed != SPOOLED_DATAMAP
        && !trimmed.contains('\u{FEFF}')
        && trimmed.starts_with(AUTONOMI_URI_PREFIX)
        && trimmed.len() > AUTONOMI_URI_PREFIX.len()
        && !trimmed.starts_with("autonomi://datamap/")
        && !trimmed.starts_with("autonomi://folder-marker/")
}

/// Normalizes a raw `datamap` field from `GET /_s3nomi/manifest/{bucket}` into either
/// a canonical `autonomi://` URI, `autonomi-sealed://s3dm1:...` URI, or `"spooled"`.
pub fn normalize_manifest_datamap(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == SPOOLED_DATAMAP
        || trimmed.starts_with("enc:")
        || trimmed.starts_with("raw:")
        || trimmed.starts_with("autonomi://datamap/")
        || trimmed.starts_with("autonomi://folder-marker/")
    {
        SPOOLED_DATAMAP.to_string()
    } else if is_tenant_sealed_datamap(trimmed) {
        if trimmed.starts_with(TENANT_SEALED_DATAMAP_URI_PREFIX) {
            trimmed.to_string()
        } else {
            format!("{TENANT_SEALED_DATAMAP_URI_PREFIX}{trimmed}")
        }
    } else if trimmed.starts_with(TENANT_SEALED_DATAMAP_URI_PREFIX)
        || trimmed.starts_with(TENANT_SEALED_DATAMAP_PREFIX)
    {
        SPOOLED_DATAMAP.to_string()
    } else if trimmed.starts_with(AUTONOMI_URI_PREFIX) {
        if is_committed_datamap(trimmed) {
            trimmed.to_string()
        } else {
            SPOOLED_DATAMAP.to_string()
        }
    } else {
        let candidate = format!("{AUTONOMI_URI_PREFIX}{trimmed}");
        if is_committed_datamap(&candidate) {
            candidate
        } else {
            SPOOLED_DATAMAP.to_string()
        }
    }
}

/// Returns the trimmed `data_map` if it is a committed `autonomi://` URI, or `"spooled"` otherwise.
pub fn committed_or_spooled_datamap(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_committed_datamap(trimmed) {
        trimmed.to_string()
    } else {
        SPOOLED_DATAMAP.to_string()
    }
}

/// Resolves the `PutObjectResult.data_map` from an optional `x-amz-meta-datamap` header,
/// defaulting to `"spooled"` for folder markers or fast-mode (`!is_sync`) uploads.
pub fn resolve_put_response_datamap(
    header_datamap: Option<&str>,
    key: &str,
    is_sync: bool,
) -> String {
    match header_datamap {
        Some(dm) => dm.to_string(),
        None if normalize_object_key(key).ends_with('/') || !is_sync => SPOOLED_DATAMAP.to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_and_sha256_and_rgb_encoding() {
        assert_eq!(hex_encode(b""), "");
        assert_eq!(hex_encode([0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(format_rgb_hex(0x0f, 0x17, 0x2a), "#0f172a");
        assert_eq!(format_rgb_hex(0xff, 0x00, 0x80), "#ff0080");
    }

    #[test]
    fn test_composite_multipart_etag_matches_gateway_formula() {
        // Mirrors the gateway's `compute_composite_multipart_etag`: parts sorted by
        // part_number, quoted ETags trimmed, valid-hex ETags hex-decoded (raw bytes
        // otherwise), single BLAKE3 over the concatenation, suffixed `-<part_count>`.
        let single = composite_multipart_etag(&[(1, "part-etag-1".to_string())]);
        let expected_single = format!("{}-1", blake3::hash(b"part-etag-1").to_hex());
        assert_eq!(single, expected_single);

        // Hex-decodable ETags hash as raw bytes, and ordering is by part_number, not input order.
        let multi =
            composite_multipart_etag(&[(2, "\"aabb\"".to_string()), (1, "ccdd".to_string())]);
        let expected_multi = format!(
            "{}-2",
            blake3::hash(&[0xccu8, 0xddu8, 0xaau8, 0xbbu8]).to_hex()
        );
        assert_eq!(multi, expected_multi);

        // Different part sets (e.g. a stale prior write) produce different identities.
        assert_ne!(
            composite_multipart_etag(&[(1, "part-etag-1".to_string())]),
            composite_multipart_etag(&[(1, "stale-etag-1".to_string())])
        );
    }

    #[test]
    fn test_uri_encoding_and_s3_paths() {
        assert_eq!(uri_encode("a b/c&d~.txt", true), "a%20b/c%26d~.txt");
        assert_eq!(uri_encode("a b/c&d~.txt", false), "a%20b%2Fc%26d~.txt");
        assert_eq!(object_path("b", "a b/c&d~.txt"), "/b/a%20b/c%26d~.txt");
        assert_eq!(
            object_path(" /my_bucket/ ", "///nested/file name.bin "),
            "/my_bucket/nested/file%20name.bin%20"
        );
        assert_eq!(
            object_path(" /my_bucket/ ", " leading and trailing.txt "),
            "/my_bucket/%20leading%20and%20trailing.txt%20"
        );
        assert_eq!(bucket_list_path(" /vault_1/ "), "/vault_1");
        assert_eq!(
            bucket_manifest_path(" /vault_1/ "),
            "/_s3nomi/manifest/vault_1"
        );
    }

    #[test]
    fn test_key_folder_etag_and_filename_normalization() {
        assert_eq!(normalize_bucket_name("  /my-bucket/  "), "my-bucket");
        assert_eq!(
            normalize_object_key("///folder/item.txt"),
            "folder/item.txt"
        );
        assert_eq!(
            normalize_object_key("/// folder/item.txt  "),
            " folder/item.txt  "
        );
        assert_eq!(normalize_object_key("  spaced.txt "), "  spaced.txt ");
        assert_eq!(normalize_object_key("///"), "");

        assert_eq!(normalize_folder_prefix(""), None);
        assert_eq!(normalize_folder_prefix("   "), None);
        assert_eq!(normalize_folder_prefix("   ///   "), None);
        assert_eq!(
            normalize_folder_prefix("/docs/reports"),
            Some("docs/reports/".to_string())
        );
        assert_eq!(
            normalize_folder_prefix("  docs/reports  "),
            Some("  docs/reports  /".to_string())
        );
        assert_eq!(
            normalize_folder_prefix("docs/reports/"),
            Some("docs/reports/".to_string())
        );

        assert_eq!(normalize_listing_prefix("/"), "");
        assert_eq!(normalize_listing_prefix("///photos/2026/"), "photos/2026/");
        assert_eq!(normalize_listing_prefix(""), "");

        assert_eq!(normalize_etag("  \"abc123etag\" "), "abc123etag");
        assert_eq!(normalize_etag("plain-etag"), "plain-etag");

        assert_eq!(
            sanitize_download_filename("  /folder/sub/report.pdf "),
            "report.pdf"
        );
        assert_eq!(
            sanitize_download_filename("folder/sub/ spaced report.pdf "),
            "spaced report.pdf"
        );
        assert_eq!(sanitize_download_filename(""), "downloaded_object");
        assert_eq!(sanitize_download_filename("///"), "downloaded_object");
        assert_eq!(sanitize_download_filename("."), "downloaded_object");
        assert_eq!(sanitize_download_filename(".."), "downloaded_object");
        // Windows drive-prefix traversal, NTFS ADS `:`, Win32 wildcards, trailing dots/spaces, and DOS devices (29.63)
        assert_eq!(sanitize_download_filename("D:evil.exe"), "D_evil.exe");
        assert_eq!(
            sanitize_download_filename("logs/2026-11-22T10:00:00Z.json"),
            "2026-11-22T10_00_00Z.json"
        );
        assert_eq!(
            sanitize_download_filename("docs/what?<*>|\"file.txt"),
            "what______file.txt"
        );
        assert_eq!(sanitize_download_filename("docs/NUL.txt"), "_NUL.txt");
        assert_eq!(sanitize_download_filename("docs/con"), "_con");
        assert_eq!(sanitize_download_filename("docs/aux.tar.gz"), "_aux.tar.gz");
        assert_eq!(sanitize_download_filename("docs/lpt9.log"), "_lpt9.log");
        assert_eq!(
            sanitize_download_filename("docs/console.txt"),
            "console.txt"
        );
        assert_eq!(sanitize_download_filename("docs/report. ."), "report");
        assert_eq!(sanitize_download_filename("docs/..."), "downloaded_object");
        assert_eq!(
            sanitize_download_relative_path("logs:2026/NUL.txt", "windows"),
            "logs_2026/_NUL.txt"
        );
        assert_eq!(
            sanitize_download_relative_path("logs:2026/NUL.txt", "linux"),
            "logs:2026/NUL.txt"
        );

        assert_eq!(
            sanitize_bridge_download_filename(
                r"C:\Users\Alice\Downloads\report.pdf",
                "download.bin"
            ),
            "report.pdf"
        );
        assert_eq!(
            sanitize_bridge_download_filename(r"sub\NUL.txt", "download.bin"),
            "_NUL.txt"
        );
        assert_eq!(
            sanitize_bridge_download_filename("secret_parent/   ", "download.bin"),
            "download.bin"
        );
        for empty_like in ["", "///", r"\\", ".", "..", "..."] {
            assert_eq!(
                sanitize_bridge_download_filename(empty_like, "download.bin"),
                "download.bin"
            );
        }
        assert_eq!(sanitize_local_path_segment("unnamed.", "folder"), "unnamed");
        assert_eq!(sanitize_local_path_segment("...", "folder"), "folder");
    }

    #[test]
    fn test_validate_and_normalize_key_and_folder_helpers() {
        assert_eq!(
            validate_and_normalize_object_key("///docs/notes.txt"),
            Ok("docs/notes.txt".to_string())
        );
        assert_eq!(
            validate_and_normalize_object_key("/// docs/notes.txt "),
            Ok(" docs/notes.txt ".to_string())
        );
        assert_eq!(
            validate_and_normalize_object_key("  leading and trailing.txt  "),
            Ok("  leading and trailing.txt  ".to_string())
        );
        assert!(validate_and_normalize_object_key("   ").is_err());
        assert!(validate_and_normalize_object_key("   ///  ").is_err());
        assert!(validate_and_normalize_object_key("docs/../secret.txt").is_err());

        assert_eq!(
            validate_and_normalize_folder_key("/team/archive"),
            Ok("team/archive/".to_string())
        );
        assert_eq!(
            validate_and_normalize_folder_key("  team/archive  "),
            Ok("  team/archive  /".to_string())
        );
        assert_eq!(
            validate_and_normalize_folder_key("team/archive/"),
            Ok("team/archive/".to_string())
        );
        assert_eq!(
            validate_and_normalize_folder_key("   ///   "),
            Err(S3nomiError::invalid_object_key(
                "Folder path cannot be empty"
            ))
        );
        assert!(validate_and_normalize_folder_key("team/../escape").is_err());

        // validate_bucket_name validates trimmed consistently
        assert!(validate_bucket_name("  valid-bucket  ").is_ok());
        assert!(validate_bucket_name(&format!("  {}  ", "a".repeat(63))).is_ok());
        assert!(validate_bucket_name(&format!("  {}  ", "a".repeat(64))).is_err());
        assert!(validate_bucket_name("  bad bucket  ").is_err());
        assert!(validate_bucket_name("\nbucket").is_err());
    }

    #[test]
    fn test_datamap_helpers() {
        assert!(is_committed_datamap("autonomi://{\"chunks\":[\"c1\"]}"));
        assert!(!is_committed_datamap(""));
        assert!(!is_committed_datamap("spooled"));
        assert!(!is_committed_datamap("autonomi://"));
        assert!(!is_committed_datamap("enc:deadbeef"));
        assert!(!is_committed_datamap("raw:cafebabe"));
        assert!(!is_committed_datamap("autonomi://datamap/legacy"));
        assert!(!is_committed_datamap("autonomi://folder-marker/legacy"));

        assert_eq!(
            normalize_manifest_datamap("{\"chunks\":[\"c1\"]}"),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(
            normalize_manifest_datamap("autonomi://{\"chunks\":[\"c1\"]}"),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(normalize_manifest_datamap(""), "spooled");
        assert_eq!(normalize_manifest_datamap("spooled"), "spooled");
        assert_eq!(normalize_manifest_datamap("autonomi://"), "spooled");
        assert_eq!(normalize_manifest_datamap("enc:deadbeef"), "spooled");

        assert_eq!(
            committed_or_spooled_datamap("  autonomi://{\"chunks\":[\"c1\"]} "),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(committed_or_spooled_datamap(""), "spooled");
        assert_eq!(committed_or_spooled_datamap("spooled"), "spooled");

        assert_eq!(
            resolve_put_response_datamap(Some("autonomi://{\"c\":1}"), "file.bin", true),
            "autonomi://{\"c\":1}"
        );
        assert_eq!(
            resolve_put_response_datamap(None, "folder/", true),
            "spooled"
        );
        assert_eq!(
            resolve_put_response_datamap(None, "file.bin", false),
            "spooled"
        );
        assert_eq!(resolve_put_response_datamap(None, "file.bin", true), "");
    }

    #[test]
    fn test_validate_tenant_name_and_shell_double_quoted_escaping() {
        assert!(validate_tenant_name("dev-tenant").is_ok());
        assert!(validate_tenant_name("tenant_01.prod").is_ok());
        assert!(validate_tenant_name(&"a".repeat(63)).is_ok());

        assert!(validate_tenant_name("").is_err());
        assert!(validate_tenant_name("   ").is_err());
        assert!(validate_tenant_name(&"a".repeat(64)).is_err());
        assert!(validate_tenant_name("__system__").is_err());
        assert!(validate_tenant_name("-leading-hyphen").is_err());
        assert!(validate_tenant_name("bad\"$(id)\"").is_err());
        assert!(validate_tenant_name("bad;rm -rf").is_err());
        assert!(validate_tenant_name("bad/slash").is_err());

        let raw = "secret\"with\\special$chars`and`quotes";
        let escaped = escape_shell_double_quoted(raw);
        assert_eq!(escaped, "secret\\\"with\\\\special\\$chars\\`and\\`quotes");
        assert_eq!(unescape_shell_double_quoted(&escaped), raw);

        assert!(validate_object_key(VAULT_CANARY_OBJECT_KEY).is_ok());
        assert!(is_vault_canary_key(VAULT_CANARY_OBJECT_KEY));
        assert!(is_vault_canary_key("///.s3nomi-vault-canary.v3"));
        assert!(!is_vault_canary_key("nested/.s3nomi-vault-canary.v3"));
        assert!(!is_vault_canary_key("doc.bin"));

        // 30.8: validate_upload_file_key positive & negative invariants
        assert_eq!(
            validate_upload_file_key("///vault/docs/report.pdf"),
            Ok("vault/docs/report.pdf".to_string())
        );
        assert_eq!(
            validate_upload_file_key("  spaced file.bin "),
            Ok("  spaced file.bin ".to_string())
        );
        assert_eq!(
            validate_upload_file_key("nested/.s3nomi-vault-canary.v3"),
            Ok("nested/.s3nomi-vault-canary.v3".to_string())
        );
        for bad in [
            "",
            "///",
            "vault/bin/",
            ".s3nomi-vault-canary.v3",
            "///.s3nomi-vault-canary.v3",
            "vault/../escape.bin",
            "bad\0null.bin",
        ] {
            let err = validate_upload_file_key(bad).expect_err(bad);
            assert_eq!(err.code, crate::errors::S3nomiErrorCode::InvalidObjectKey);
        }
    }

    #[test]
    fn test_endpoint_ssrf_and_secure_transport_validators() {
        use crate::errors::S3nomiErrorCode;

        // Positive: HTTPS remote endpoints and HTTP/HTTPS loopback endpoints pass both validators
        for valid_secure in [
            "https://s3nomi.example.com",
            "https://s3nomi.example.com:9443",
            "https://203.0.113.10:8443/",
            "http://127.0.0.1:8080",
            "http://127.0.0.42:9120",
            "http://[::1]:8080",
            "http://localhost:8080",
            "http://localhost.:8080",
        ] {
            assert!(
                validate_endpoint(valid_secure).is_ok(),
                "expected valid endpoint: {valid_secure}"
            );
            assert!(
                is_endpoint_secure(valid_secure),
                "expected secure endpoint: {valid_secure}"
            );
            assert!(
                ensure_endpoint_secure_transport(valid_secure).is_ok(),
                "expected secure transport ok: {valid_secure}"
            );
        }

        // Valid syntax + non-SSRF remote cleartext HTTP passes `validate_endpoint`
        // but is rejected by `is_endpoint_secure` / `ensure_endpoint_secure_transport`
        let remote_http = "http://203.0.113.10:8080";
        assert!(validate_endpoint(remote_http).is_ok());
        assert!(!is_endpoint_secure(remote_http));
        let insecure_err = ensure_endpoint_secure_transport(remote_http).unwrap_err();
        assert_eq!(insecure_err.code, S3nomiErrorCode::InsecureEndpoint);
        assert_eq!(insecure_err.message, INSECURE_ENDPOINT_ERROR);

        // Negative: SSRF, metadata hosts, non-canonical IPv4, userinfo, paths/queries/fragments
        for forbidden in [
            "",
            "   ",
            "ftp://s3nomi.example.com",
            "https://user:pass@s3nomi.example.com",
            "https://s3nomi.example.com/v1",
            "https://s3nomi.example.com?x=1",
            "https://s3nomi.example.com#frag",
            "https://s3nomi.example.com\\evil",
            "https://s3nomi.example.com\0",
            "http://0.0.0.0:8080",
            "https://169.254.169.254",
            "https://100.100.100.200",
            "https://224.0.0.1",
            "https://255.255.255.255",
            "http://0177.0.0.1:8080",
            "http://2130706433:8080",
            "https://[::]",
            "https://[fe80::1]:8080",
            "https://[fd00:ec2::254]",
            "https://[::ffff:169.254.169.254]",
            "https://[64:ff9b::a9fe:a9fe]",
            "https://metadata.google.internal",
            "https://sub.metadata.goog.",
            "https://instance-data.ec2.internal",
            "https://metadata.azure.internal",
        ] {
            let err = validate_endpoint(forbidden).expect_err(forbidden);
            assert_eq!(err.code, S3nomiErrorCode::InvalidEndpoint, "{forbidden}");
            assert!(!is_endpoint_secure(forbidden), "{forbidden}");
            assert_eq!(
                ensure_endpoint_secure_transport(forbidden)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::InvalidEndpoint,
                "{forbidden}"
            );
        }
    }

    #[test]
    fn test_bidi_ansi_control_and_zero_width_filename_and_wire_sanitizers() {
        // 1. Bidi RLO / isolate / mark spoofing in local download filenames while remote key stays exact
        let rlo_key = "docs/invoice_\u{202e}fdp.exe";
        assert_eq!(sanitize_download_filename(rlo_key), "invoice_fdp.exe");
        assert_eq!(normalize_object_key(rlo_key), rlo_key);
        assert_eq!(
            object_path("b", rlo_key),
            "/b/docs/invoice_%E2%80%AEfdp.exe"
        );

        let isolate_key = "reports/\u{2067}annual\u{2069}_\u{2068}2026\u{200e}\u{200f}\u{061c}.pdf";
        assert_eq!(sanitize_download_filename(isolate_key), "annual_2026.pdf");

        // 2. Zero-width and ANSI/C1 escape sequences stripped; DOS-device evasion caught
        assert_eq!(
            sanitize_download_filename(
                "docs/report\u{200b}\u{200c}\u{200d}\u{2060}\u{feff}\u{00ad}\u{034f}\u{180e}\u{2061}\u{fff9}\u{e0041}.pdf"
            ),
            "report.pdf"
        );
        assert_eq!(
            sanitize_download_filename("docs/COM\u{200b}1.txt"),
            "_COM1.txt"
        );
        assert_eq!(
            sanitize_download_filename("docs/N\u{202e}UL.txt"),
            "_NUL.txt"
        );
        assert_eq!(
            sanitize_download_filename("docs/\x1b[31mred\x1b[0m\u{009b}2J.txt"),
            "red.txt"
        );
        assert_eq!(
            sanitize_download_filename("docs/\x1b]52;c;c2VjcmV0\x07safe.txt"),
            "safe.txt"
        );
        assert_eq!(
            sanitize_download_filename("docs/\x1b]52;c;c2VjcmV0\x1b\\safe.txt"),
            "safe.txt"
        );
        // Escape / bidi / zero-width stripping runs BEFORE path splitting on `/` and `\`
        assert_eq!(
            sanitize_download_filename("docs/invoice.pdf/\x1b[31m"),
            "invoice.pdf"
        );
        assert_eq!(
            sanitize_download_filename("docs/a\x1b]0;hdr/evil.exe\x07"),
            "a"
        );
        assert_eq!(sanitize_download_filename("docs/.\x1b[0m."), "docs");
        assert_eq!(
            sanitize_bridge_download_filename("docs/invoice.pdf/\x1b[31m", "download.bin"),
            "invoice.pdf"
        );
        assert_eq!(
            sanitize_bridge_download_filename("docs\\a\x1b]0;hdr\\evil.exe\x07", "download.bin"),
            "a"
        );
        assert_eq!(
            sanitize_bridge_download_filename("docs/a\x1b]0;hdr/evil.exe\x07", "download.bin"),
            "a"
        );
        assert_eq!(
            sanitize_bridge_download_filename("docs/.\x1b[0m.", "download.bin"),
            "docs"
        );
        // 8-bit C1 sequences stripped under EscapesOnly in relative paths too
        assert_eq!(
            sanitize_download_relative_path(
                "docs/\u{009d}0;hdr/evil.exe\u{009c}\u{009b}31msub/report.pdf",
                "linux"
            ),
            "docs/sub/report.pdf"
        );

        // 3. Fallbacks when stripped filename becomes empty or traversal dots
        for empty_or_dots in [
            "\u{202e}",
            "\u{202e}..",
            "\u{200b}.\u{202c}.",
            "\u{e0041}\u{e0042}\u{00ad}\u{2062}",
            "\x1b[31m",
            "\x1b]52;c;AAAA\x07",
            "\u{009b}31m",
            "\x07\x08\x7f",
        ] {
            assert_eq!(
                sanitize_download_filename(empty_or_dots),
                "downloaded_object",
                "failed for {empty_or_dots:?}"
            );
            assert_eq!(
                sanitize_bridge_download_filename(empty_or_dots, "download.bin"),
                "download.bin",
                "bridge failed for {empty_or_dots:?}"
            );
        }

        // 4. Relative folder download paths strip bidi/ANSI/ZW on BOTH Windows and POSIX,
        //    preserving valid §25.2 POSIX spaces while dropping disguised `..` segments.
        assert_eq!(
            sanitize_download_relative_path(
                "docs/\u{202e}../sub/\x1b]52;c;a/b\x1b\\invoice_\u{202e}fdp.exe",
                "linux"
            ),
            "docs/sub/invoice_fdp.exe"
        );
        assert_eq!(
            sanitize_download_relative_path("docs/\u{202e}../sub/COM\u{200b}1.txt", "windows"),
            "docs/sub/_COM1.txt"
        );
        assert_eq!(
            sanitize_download_relative_path(" sub / spaced file.txt ", "linux"),
            " sub / spaced file.txt "
        );

        // 5. Wire error & diagnostic text sanitizers neutralize CSI/OSC/DCS/PM/APC/SS2/SS3,
        //    C1 CSI, \r overwrite, BEL/BS, bidi, and zero-width chars while respecting UTF-8 bounds.
        let hostile_wire = concat!(
            "Prefix\x1b[2J\x1b]52;c;c2VjcmV0\x07\x1b]0;st\x1b\\\x1b]1;c1\u{009c}",
            "\x1bPdcs\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1bN\x1bO",
            "\u{009b}31m\r\nNext\rOverwrite\x07\x08\u{202e}RLO\u{200b}ZW"
        );
        assert_eq!(
            sanitize_wire_error_text(hostile_wire, 512),
            "Prefix Next OverwriteRLOZW"
        );
        assert_eq!(
            sanitize_diagnostic_multiline_text(hostile_wire),
            "Prefix\nNext OverwriteRLOZW"
        );

        // Char-boundary-safe UTF-8 truncation <= 512 bytes
        let huge_emoji = "🔒".repeat(200);
        let bounded = sanitize_wire_error_text(&huge_emoji, MAX_WIRE_ERROR_TEXT_BYTES);
        assert!(bounded.len() <= MAX_WIRE_ERROR_TEXT_BYTES);
        assert!(bounded.ends_with("..."));
        assert_eq!(bounded.len(), 508 + 3); // 127 * 4 = 508 + 3 = 511 <= 512
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod s3_utils_proptests {
        use super::*;
        use proptest::prelude::*;

        fn has_forbidden_local_char(s: &str) -> bool {
            s.chars().any(|c| {
                c.is_control() || is_unicode_bidi_control(c) || is_zero_width_spoof_char(c)
            })
        }

        fn arb_poisoned_string() -> impl Strategy<Value = String> {
            prop_oneof![
                any::<String>(),
                (any::<String>(), any::<String>(), any::<String>()).prop_map(|(a, b, c)| {
                    format!(
                        "{a}\x1b[31m\x1b]52;c;{b}\x07\u{009b}2J\u{202e}\u{2067}\u{200b}\u{feff}\u{00ad}\u{2061}\u{e0041}\r\n\x07\x08{c}"
                    )
                }),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 256,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_local_filename_and_wire_sanitizers_never_panic_or_leak_bidi_ansi_controls(
                raw in arb_poisoned_string(),
                fallback in any::<String>(),
                os_name in prop_oneof![Just("windows"), Just("linux"), Just("macos")],
            ) {
                let dl_name = sanitize_download_filename(&raw);
                prop_assert!(!dl_name.is_empty());
                prop_assert!(dl_name != "." && dl_name != "..");
                prop_assert!(!has_forbidden_local_char(&dl_name));

                let seg = sanitize_local_path_segment(&raw, &fallback);
                prop_assert!(!seg.is_empty());
                prop_assert!(seg != "." && seg != "..");
                prop_assert!(!has_forbidden_local_char(&seg));

                let bridge = sanitize_bridge_download_filename(&raw, &fallback);
                prop_assert!(!bridge.is_empty());
                prop_assert!(bridge != "." && bridge != "..");
                prop_assert!(!has_forbidden_local_char(&bridge));

                let rel = sanitize_download_relative_path(&raw, os_name);
                prop_assert!(!has_forbidden_local_char(&rel));
                prop_assert!(!rel.split('/').any(|s| s == "." || s == ".."));

                let wire = sanitize_wire_error_text(&raw, MAX_WIRE_ERROR_TEXT_BYTES);
                prop_assert!(wire.len() <= MAX_WIRE_ERROR_TEXT_BYTES);
                prop_assert!(!has_forbidden_local_char(&wire));

                let multi = sanitize_diagnostic_multiline_text(&raw);
                let has_bad_multi = multi.chars().any(|c| {
                    is_unicode_bidi_control(c)
                        || is_zero_width_spoof_char(c)
                        || (c.is_control() && c != '\n' && c != '\t')
                });
                prop_assert!(!has_bad_multi);
            }
        }
    }
}
